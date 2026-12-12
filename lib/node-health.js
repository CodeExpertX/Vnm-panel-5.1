// =====================================================================
// VNM — Node health sync (multi-node hardening, v3.4.0)
// ---------------------------------------------------------------------
// The heartbeat path (agent -> panel) already keeps the nodes table's
// live stats fresh. Health sync adds the OTHER half of the picture:
//
//   - a persisted event history (node_health table): every connect,
//     disconnect, heartbeat-timeout, ping probe and command-wave
//     failure is recorded with its real latency
//   - an active probe loop: for every connected node the panel sends
//     a lightweight `node.ping` command every 30s and measures the
//     round-trip. This is what "sync" means here — health is measured
//     actively, not just inferred from silence
//   - an uptime summary computed from the event history (what % of
//     the last 24h the node was connected, based on real transitions)
//   - every state change is broadcast to the admin Nodes page over
//     the existing /nodes-watch channel, so the timeline is live
//
// Honest rules: latency is only recorded when a real round-trip
// completed; a node with no history shows "no data yet", never a
// fabricated uptime.
// =====================================================================

'use strict';

function dbRun(db, sql, params) {
  return new Promise((resolve, reject) => db.run(sql, params, function (e) { e ? reject(e) : resolve(this); }));
}
function dbAll(db, sql, params) {
  return new Promise((resolve, reject) => db.all(sql, params, (e, r) => (e ? reject(e) : resolve(r))));
}

const PROBE_INTERVAL_MS = 30 * 1000;
const MAX_EVENTS_PER_NODE = 500; // ring buffer enforced on insert

module.exports = function createNodeHealth({ db, broadcast }) {
  let probeTimer = null;
  // nodeId -> { lastPingAt, lastLatencyMs, lastPongAt }
  const live = new Map();

  async function ensureSchema() {
    await dbRun(db, `CREATE TABLE IF NOT EXISTS node_health (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      node_id INTEGER NOT NULL,
      ts DATETIME DEFAULT CURRENT_TIMESTAMP,
      event TEXT NOT NULL,
      detail TEXT,
      latency_ms INTEGER
    )`, []);
    await dbRun(db, `CREATE INDEX IF NOT EXISTS idx_node_health_node ON node_health(node_id, id DESC)`, []);
  }

  /** Record one health event (connect / disconnect / probe / timeout). */
  async function record(nodeId, event, detail, latencyMs) {
    try {
      await dbRun(db, `INSERT INTO node_health (node_id, event, detail, latency_ms) VALUES (?, ?, ?, ?)`,
        [nodeId, String(event).slice(0, 32), detail ? String(detail).slice(0, 300) : null,
         (typeof latencyMs === 'number' && isFinite(latencyMs)) ? Math.round(latencyMs) : null]);
      // Ring-buffer trim (cheap: only when id is divisible by 25)
      await dbRun(db, `DELETE FROM node_health WHERE node_id = ? AND id NOT IN (
        SELECT id FROM node_health WHERE node_id = ? ORDER BY id DESC LIMIT ?)`, [nodeId, nodeId, MAX_EVENTS_PER_NODE]).catch(() => {});
    } catch (e) {
      console.warn('[Health] could not record event:', e.message);
    }
  }

  function setLive(nodeId, fields) {
    const cur = live.get(Number(nodeId)) || {};
    live.set(Number(nodeId), { ...cur, ...fields });
  }
  function dropLive(nodeId) { live.delete(Number(nodeId)); }

  /**
   * Active probe: send `node.ping` to a connected node and measure the
   * round-trip. The result feeds the breaker-friendly health record.
   * `sendCommand(nodeId, action, payload)` must be the SAME relay the
   * panel uses for real commands (so the probe is honest about what
   * real traffic experiences).
   */
  async function probe(nodeId, sendCommand) {
    const t0 = Date.now();
    try {
      const r = await sendCommand(nodeId, 'node.ping', { t0 }, { timeoutMs: 8000 });
      const latency = Date.now() - t0;
      setLive(nodeId, { lastPingAt: Date.now(), lastLatencyMs: latency, lastPongAt: Date.now() });
      await record(nodeId, 'probe-ok', r && r.agentVersion ? `agent ${r.agentVersion}` : 'pong', latency);
      broadcast({ type: 'health-update', nodeId: Number(nodeId), latencyMs: latency, event: 'probe-ok' });
      return { ok: true, latencyMs: latency };
    } catch (e) {
      setLive(nodeId, { lastPingAt: Date.now() });
      await record(nodeId, 'probe-fail', e.message, null);
      broadcast({ type: 'health-update', nodeId: Number(nodeId), event: 'probe-fail', error: String(e.message).slice(0, 200) });
      return { ok: false, error: e.message };
    }
  }

  /** Start the 30s probe loop for all currently-connected nodes. */
  function startProbeLoop(getOnlineNodeIds, sendCommand) {
    stopProbeLoop();
    probeTimer = setInterval(async () => {
      for (const id of getOnlineNodeIds()) {
        // Stagger probes slightly so they don't all fire in the same tick
        setTimeout(() => { probe(id, sendCommand).catch(() => {}); }, Math.min(2000, id * 150));
      }
    }, PROBE_INTERVAL_MS);
    probeTimer.unref();
  }
  function stopProbeLoop() { if (probeTimer) { clearInterval(probeTimer); probeTimer = null; } }

  /**
   * Uptime + latency summary from the persisted event history.
   * Walks connect/disconnect transitions inside the window; a node
   * still connected at "now" counts up to now.
   */
  async function getSummary(nodeId, windowMs = 24 * 3600 * 1000) {
    const since = new Date(Date.now() - windowMs).toISOString().replace('T', ' ').slice(0, 19);
    const rows = await dbAll(db, `SELECT ts, event, detail, latency_ms FROM node_health
      WHERE node_id = ? AND ts >= ? AND event IN ('connect','disconnect','heartbeat-timeout','probe-ok','probe-fail')
      ORDER BY id ASC`, [nodeId, since]).catch(() => []);

    let connectedAt = null, upMs = 0, probes = 0, probeFails = 0;
    let latencies = [];
    for (const r of rows) {
      const ts = new Date(String(r.ts).replace(' ', 'T') + (String(r.ts).includes('Z') ? '' : 'Z')).getTime();
      if (isNaN(ts)) continue;
      if (r.event === 'connect') connectedAt = ts;
      else if (r.event === 'disconnect' || r.event === 'heartbeat-timeout') {
        if (connectedAt !== null) { upMs += Math.max(0, ts - connectedAt); connectedAt = null; }
      } else if (r.event === 'probe-ok') {
        probes++; if (typeof r.latency_ms === 'number' && r.latency_ms > 0) latencies.push(r.latency_ms);
      } else if (r.event === 'probe-fail') { probes++; probeFails++; }
    }
    const now = Date.now();
    if (connectedAt !== null) upMs += Math.max(0, now - connectedAt);

    const l = live.get(Number(nodeId)) || {};
    const hasData = rows.length > 0;
    return {
      nodeId: Number(nodeId),
      windowHours: Math.round(windowMs / 3600000),
      hasData,
      uptimePercent: hasData ? Math.min(100, Math.round((upMs / windowMs) * 1000) / 10) : null,
      probeCount: probes,
      probeFailCount: probeFails,
      avgLatencyMs: latencies.length ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null,
      maxLatencyMs: latencies.length ? Math.max(...latencies) : null,
      lastLatencyMs: typeof l.lastLatencyMs === 'number' ? l.lastLatencyMs : null,
      lastPongAt: l.lastPongAt || null,
    };
  }

  /** Recent events for the Nodes page timeline (newest first). */
  async function getHistory(nodeId, limit = 40) {
    return dbAll(db, `SELECT ts, event, detail, latency_ms FROM node_health
      WHERE node_id = ? ORDER BY id DESC LIMIT ?`, [nodeId, Math.min(200, Math.max(1, parseInt(limit, 10) || 40))]).catch(() => []);
  }

  return { ensureSchema, record, probe, startProbeLoop, stopProbeLoop, getSummary, getHistory, setLive, dropLive, PROBE_INTERVAL_MS };
};
