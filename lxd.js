// =====================================================================
// VNM — LXD container dispatcher (panel side)
// ---------------------------------------------------------------------
// Same dispatch model as lxc.js, but for the LXD (daemon) engine:
//   - Local Node  -> direct in-process lxd-core calls
//   - Remote Node -> relayed to the node's agent (lxd.* actions)
//
// Owns the lxd_containers / lxd_port_forwards schema and the host-port
// allocator. Port ranges are DISJOINT from the LXC engine so the two
// engines can never steal each other's ports on the same node:
//   LXC engine:  SSH 2330-2829, custom 2400-3399
//   LXD engine:  SSH 2830-3329, custom 3400-4399
// Allocation is NODE-SCOPED (a port taken on node A does not block the
// same port on node B) and verified with a real bind probe.
//
// HONEST-IP RULE: same as everywhere - the IPv4 is only what the node's
// LXD actually reported. No address, no "ready" claim.
// =====================================================================

const net = require('net');
const lxdCore = require('./lxd-core');

const LXD_SSH_PORT_START = 2830;   // host ports forwarded to container:22
const LXD_CUSTOM_PORT_START = 3400; // custom port-forward range
const LXD_CUSTOM_PORT_END = 4399;

function dbGet(db, sql, params) {
  return new Promise((resolve, reject) => db.get(sql, params, (e, r) => (e ? reject(e) : resolve(r))));
}
function dbAll(db, sql, params) {
  return new Promise((resolve, reject) => db.all(sql, params, (e, r) => (e ? reject(e) : resolve(r))));
}
function dbRun(db, sql, params) {
  return new Promise((resolve, reject) => db.run(sql, params, function (e) { e ? reject(e) : resolve(this); }));
}

function localIsPortFree(port) {
  return new Promise((resolve) => {
    const tester = net.createServer();
    tester.once('error', () => resolve(false));
    tester.once('listening', () => tester.close(() => resolve(true)));
    tester.listen(port, '0.0.0.0');
  });
}

module.exports = function createLxdManager({ db, nodeManager, auditLog }) {

  async function ensureSchema() {
    await dbRun(db, `CREATE TABLE IF NOT EXISTS lxd_containers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      hostname TEXT,
      user_id INTEGER,
      node_id INTEGER NOT NULL DEFAULT 1,
      image TEXT,
      cpu_cores INTEGER DEFAULT 1,
      memory_mb INTEGER DEFAULT 256,
      status TEXT DEFAULT 'creating',
      ipv4 TEXT,
      ssh_host_port INTEGER,
      error TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    await dbRun(db, `CREATE UNIQUE INDEX IF NOT EXISTS idx_lxd_containers_name ON lxd_containers(name)`);
    await dbRun(db, `CREATE TABLE IF NOT EXISTS lxd_port_forwards (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      container_id INTEGER NOT NULL,
      protocol TEXT DEFAULT 'tcp',
      host_port INTEGER NOT NULL,
      guest_port INTEGER NOT NULL,
      label TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
  }

  // -----------------------------------------------------------------
  // Node dispatch: run fn locally (Local Node) or via the agent
  // -----------------------------------------------------------------
  async function onNode(nodeId, action, payload = {}, opts = {}) {
    const node = await nodeManager.getNode(nodeId);
    if (!node) { const e = new Error('Node not found'); e.httpStatus = 404; e.code = 'NODE_NOT_FOUND'; throw e; }
    if (node.mode === 'remote') {
      const online = nodeManager.isNodeOnline(node.id);
      if (!online) { const e = new Error(`Node "${node.name}" is offline`); e.httpStatus = 409; e.code = 'NODE_OFFLINE'; throw e; }
      // DEEP FIX (v3.4.0): a first-use image download can legitimately
      // take minutes - lxd-core allows up to 10 minutes for `lxc init`.
      // The old flat 120s cap made every remote-node create over a slow
      // link time out at the panel WHILE THE AGENT KEPT BUILDING the
      // container: the DB row flipped to error and the retry collided
      // with an instance that actually existed on the node.
      const LONG_RUNNING = { 'lxd.create': 10 * 60 * 1000 };
      return nodeManager.sendNodeCommand(node.id, action, payload, { timeoutMs: opts.timeoutMs || LONG_RUNNING[action] || 120000 });
    }
    // Local node - direct dispatch to the shared core
    switch (action) {
      case 'lxd.capabilities': return lxdCore.capabilities({ refresh: true });
      case 'lxd.list': return { containers: await lxdCore.listContainers() };
      case 'lxd.info': return lxdCore.inspectContainer(payload.name);
      case 'lxd.create': return lxdCore.createContainer(payload);
      case 'lxd.action': {
        switch (payload.action) {
          case 'start': return lxdCore.startContainer(payload.name);
          case 'stop': return lxdCore.stopContainer(payload.name, payload.force === true);
          case 'restart': return lxdCore.restartContainer(payload.name);
          case 'destroy': return lxdCore.destroyContainer(payload.name);
          default: { const e = new Error(`Unsupported action: ${payload.action}`); e.httpStatus = 400; throw e; }
        }
      }
      case 'lxd.password': return lxdCore.setRootPassword(payload.name, payload.password);
      case 'lxd.sshkey': return lxdCore.injectSshPublicKey(payload.name, payload.sshPublicKey);
      case 'lxd.exec': return lxdCore.execInContainer(payload.name, payload.argv, payload.timeoutMs);
      case 'lxd.ports.add': return lxdCore.addPortForward(payload.name, payload);
      case 'lxd.ports.remove': return lxdCore.removePortForward(payload.name, payload);
      case 'lxd.ports.list': return { forwards: await lxdCore.listPortForwards(payload.name) };
      default: { const e = new Error(`Unknown local action: ${action}`); e.httpStatus = 400; throw e; }
    }
  }

  // -----------------------------------------------------------------
  // Host-port allocation — NODE-SCOPED (deep fix: the LXC engine's
  // allocator considered ports across ALL nodes, which both blocked
  // valid same-port uses on different nodes and made the panel's view
  // of "used" wrong; here the range is per-node from the start).
  // -----------------------------------------------------------------
  async function isHostPortFree(nodeId, port) {
    const node = await nodeManager.getNode(nodeId);
    if (node && node.mode === 'remote') {
      try {
        const r = await nodeManager.sendNodeCommand(node.id, 'port.check', { port }, { timeoutMs: 10000 });
        return r.free === true;
      } catch (e) { return false; }
    }
    return localIsPortFree(port);
  }

  // DEEP FIX (v3.4.0, cross-engine port collision): mirrors the LXC
  // engine's fix. The LXC custom range (2400-3399) OVERLAPS this engine's
  // SSH range (2830-3329), and the allocators only looked at their own
  // tables - a DNAT-style forward never binds its port, so the bind probe
  // cannot catch the clash either. One shared NODE-SCOPED used-set across
  // all three engines (LXC, LXD, VM) is the real fix.
  async function usedHostPortsOnNode(nodeId) {
    const used = new Set();
    const addRows = (rows, col) => { for (const r of rows) if (r[col] !== null && r[col] !== undefined) used.add(r[col]); };
    try { addRows(await dbAll(db, `SELECT pf.host_port FROM lxd_port_forwards pf JOIN lxd_containers lc ON lc.id = pf.container_id WHERE lc.node_id = ?`, [nodeId]), 'host_port'); } catch (e) { /* sibling tables may not exist yet on first boot */ }
    try { addRows(await dbAll(db, `SELECT pf.host_port FROM container_port_forwards pf JOIN containers c ON c.id = pf.container_id WHERE c.node_id = ?`, [nodeId]), 'host_port'); } catch (e) {}
    try { addRows(await dbAll(db, `SELECT ssh_host_port FROM lxd_containers WHERE node_id = ? AND ssh_host_port IS NOT NULL`, [nodeId]), 'ssh_host_port'); } catch (e) {}
    try { addRows(await dbAll(db, `SELECT ssh_host_port FROM containers WHERE node_id = ? AND ssh_host_port IS NOT NULL`, [nodeId]), 'ssh_host_port'); } catch (e) {}
    try { addRows(await dbAll(db, `SELECT vf.host_port FROM vm_port_forwards vf JOIN vms v ON v.vm_id = vf.vm_id WHERE v.node_id = ?`, [nodeId]), 'host_port'); } catch (e) {}
    return used;
  }

  async function allocateSshHostPort(nodeId) {
    const used = await usedHostPortsOnNode(nodeId);
    for (let p = LXD_SSH_PORT_START; p < LXD_SSH_PORT_START + 500; p++) {
      if (used.has(p)) continue;
      if (await isHostPortFree(nodeId, p)) return p;
    }
    const e = new Error('No free host port in the LXD container SSH range (2830-3329)');
    e.httpStatus = 503; e.code = 'NO_FREE_PORT';
    throw e;
  }

  // -----------------------------------------------------------------
  // High-level operations used by the routes
  // -----------------------------------------------------------------
  async function nodeCapabilities(nodeId) {
    return onNode(nodeId, 'lxd.capabilities');
  }

  async function listContainers() {
    return dbAll(db, `
      SELECT c.*, u.username AS owner_name, n.name AS node_name, n.mode AS node_mode
      FROM lxd_containers c
      LEFT JOIN users u ON u.id = c.user_id
      LEFT JOIN nodes n ON n.id = c.node_id
      ORDER BY c.id DESC`);
  }

  async function getContainer(id) {
    const row = await dbGet(db, `
      SELECT c.*, u.username AS owner_name, n.name AS node_name, n.mode AS node_mode, n.address AS node_address
      FROM lxd_containers c
      LEFT JOIN users u ON u.id = c.user_id
      LEFT JOIN nodes n ON n.id = c.node_id
      WHERE c.id = ?`, [id]);
    return row || null;
  }

  /**
   * Create an LXD container end-to-end (same honest contract as the LXC
   * engine): capability gate -> DB row -> node-side create (image
   * download, limits, start, DHCP wait) -> SSH proxy device -> status
   * from the node's own answer. On failure the partial node-side
   * instance is destroyed and the real error is kept on the row.
   */
  async function createContainer({ name, hostname, node_id, image, cpu_cores, memory_mb, user_id, rootPassword, sshPublicKey, req }) {
    const cleanName = String(name || '').trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/.test(cleanName)) {
      const e = new Error('Container name: 1-39 chars, letters/numbers/dash/underscore, must start alphanumeric');
      e.httpStatus = 400; throw e;
    }
    const imgSpec = lxdCore.LXD_IMAGES[String(image || '')];
    if (!imgSpec) { const e = new Error('Unknown LXD image'); e.httpStatus = 400; throw e; }

    const dupe = await dbGet(db, `SELECT id FROM lxd_containers WHERE name = ?`, [cleanName]);
    if (dupe) { const e = new Error(`A container named "${cleanName}" already exists`); e.httpStatus = 409; e.code = 'EXISTS'; throw e; }

    const nodeId = parseInt(node_id, 10) || 1;
    // 1. Honest capability gate
    const caps = await nodeCapabilities(nodeId);
    if (!caps.lxdAvailable) {
      const e = new Error(`This node cannot run LXD containers (lxd daemon not reachable). Install "lxd" on the node first (apt install lxd && lxd init).`);
      e.httpStatus = 503; e.code = 'LXD_UNAVAILABLE'; throw e;
    }

    const ins = await dbRun(db, `INSERT INTO lxd_containers (name, hostname, user_id, node_id, image, cpu_cores, memory_mb, status)
      VALUES (?, ?, ?, ?, ?, ?, ?, 'creating')`,
      [cleanName, hostname || cleanName, user_id || null, nodeId, String(image),
       Math.max(1, parseInt(cpu_cores, 10) || 1), Math.max(64, parseInt(memory_mb, 10) || 256)]);
    const containerId = ins.lastID;

    try {
      // 2. Node-side creation
      const info = await onNode(nodeId, 'lxd.create', {
        containerName: cleanName,
        hostname: hostname || cleanName,
        image: String(image),
        cpuCores: Math.max(1, parseInt(cpu_cores, 10) || 1),
        ramMb: Math.max(64, parseInt(memory_mb, 10) || 256),
        autostart: true,
        rootPassword: rootPassword || undefined,
        sshPublicKey: sshPublicKey || undefined,
      });

      const ipv4 = info.ipv4 || (info.ips && info.ips[0]) || null;

      // 3. SSH proxy device (only once LXD reports an address)
      let sshPort = null;
      if (ipv4 && info.state === 'running') {
        try {
          sshPort = await allocateSshHostPort(nodeId);
          await onNode(nodeId, 'lxd.ports.add', { name: cleanName, hostPort: sshPort, guestPort: 22, protocol: 'tcp', guestIp: ipv4 });
          await dbRun(db, `INSERT INTO lxd_port_forwards (container_id, protocol, host_port, guest_port, label) VALUES (?, 'tcp', ?, 22, 'SSH')`, [containerId, sshPort]);
        } catch (e) {
          console.error(`[LXD] SSH forward for ${cleanName} failed: ${e.message}`);
          sshPort = null;
        }
      }

      const status = info.state === 'running' ? 'running' : (info.state === 'missing' ? 'error' : info.state);
      await dbRun(db, `UPDATE lxd_containers SET ipv4 = ?, status = ?, ssh_host_port = ?, error = ? WHERE id = ?`,
        [ipv4, status, sshPort, info.startupWarning || null, containerId]);

      if (auditLog && req) {
        auditLog.log({ ...auditLog.fromReq(req), action: 'lxd_container_create', targetType: 'container', targetId: String(containerId), details: `${cleanName} on node ${nodeId} (${image}) ipv4=${ipv4 || 'none'}` });
      }

      return { container: await getContainer(containerId), nodeInfo: info };
    } catch (e) {
      // Failure path: destroy the partial node-side instance, keep the
      // honest error on the row (audit trail).
      await onNode(nodeId, 'lxd.action', { action: 'destroy', name: cleanName }).catch(() => undefined);
      await dbRun(db, `UPDATE lxd_containers SET status = 'error', error = ? WHERE id = ?`, [e.message, containerId]);
      throw e;
    }
  }

  async function containerAction(containerId, action, { force, req } = {}) {
    const c = await getContainer(containerId);
    if (!c) { const e = new Error('Container not found'); e.httpStatus = 404; throw e; }
    if (action === 'destroy') {
      await onNode(c.node_id, 'lxd.action', { action: 'destroy', name: c.name }).catch(() => undefined);
      await dbRun(db, `DELETE FROM lxd_port_forwards WHERE container_id = ?`, [containerId]);
      await dbRun(db, `DELETE FROM lxd_containers WHERE id = ?`, [containerId]);
      if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: 'lxd_container_destroy', targetType: 'container', targetId: String(containerId), details: c.name });
      return { destroyed: true };
    }
    const info = await onNode(c.node_id, 'lxd.action', { action, name: c.name, force: force === true });
    await dbRun(db, `UPDATE lxd_containers SET status = ?, ipv4 = COALESCE(?, ipv4) WHERE id = ?`, [info.state, info.ipv4 || null, containerId]);
    if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: `lxd_container_${action}`, targetType: 'container', targetId: String(containerId), details: c.name });
    return info;
  }

  /** Refresh a container's real state/IP from its node. */
  async function refreshContainer(containerId) {
    const c = await getContainer(containerId);
    if (!c) return null;
    const info = await onNode(c.node_id, 'lxd.info', { name: c.name });
    const ipv4 = info.ipv4 || (info.ips && info.ips[0]) || c.ipv4;
    await dbRun(db, `UPDATE lxd_containers SET status = ?, ipv4 = ? WHERE id = ?`, [info.state, ipv4 || null, containerId]);
    return getContainer(containerId);
  }

  async function portForwards(containerId) {
    const c = await getContainer(containerId);
    if (!c) return { db: [], live: [] };
    const dbRows = await dbAll(db, `SELECT * FROM lxd_port_forwards WHERE container_id = ? ORDER BY host_port`, [containerId]);
    const live = await onNode(c.node_id, 'lxd.ports.list', { name: c.name }).catch(() => ({ forwards: [] }));
    return { db: dbRows, live: live.forwards || [] };
  }

  async function addPortForward(containerId, { protocol, guest_port, label, req }) {
    const c = await getContainer(containerId);
    if (!c) { const e = new Error('Container not found'); e.httpStatus = 404; throw e; }
    const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
    const gp = parseInt(guest_port, 10);
    if (!(gp >= 1 && gp <= 65535)) { const e = new Error('Guest port must be 1-65535'); e.httpStatus = 400; throw e; }

    // NODE-SCOPED used set across ALL engines (LXD + LXC + VM) - the
    // ranges must never collide on the same node (see the deep-fix note
    // on usedHostPortsOnNode above)
    const used = await usedHostPortsOnNode(c.node_id);
    let hp = null;
    for (let p = LXD_CUSTOM_PORT_START; p <= LXD_CUSTOM_PORT_END; p++) {
      if (used.has(p)) continue;
      if (await isHostPortFree(c.node_id, p)) { hp = p; break; }
    }
    if (!hp) { const e = new Error('No free host port available'); e.httpStatus = 503; throw e; }

    await onNode(c.node_id, 'lxd.ports.add', { name: c.name, hostPort: hp, guestPort: gp, protocol: proto });
    await dbRun(db, `INSERT INTO lxd_port_forwards (container_id, protocol, host_port, guest_port, label) VALUES (?, ?, ?, ?, ?)`,
      [containerId, proto, hp, gp, label || null]);
    if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: 'lxd_container_port_add', targetType: 'container', targetId: String(containerId), details: `${proto} ${hp} -> ${gp}` });
    return { host_port: hp, guest_port: gp, protocol: proto };
  }

  async function removePortForward(containerId, forwardId, { req } = {}) {
    const c = await getContainer(containerId);
    if (!c) { const e = new Error('Container not found'); e.httpStatus = 404; throw e; }
    const row = await dbGet(db, `SELECT * FROM lxd_port_forwards WHERE id = ? AND container_id = ?`, [forwardId, containerId]);
    if (!row) { const e = new Error('Port forward not found'); e.httpStatus = 404; throw e; }
    await onNode(c.node_id, 'lxd.ports.remove', { name: c.name, hostPort: row.host_port, guestPort: row.guest_port, protocol: row.protocol });
    await dbRun(db, `DELETE FROM lxd_port_forwards WHERE id = ?`, [forwardId]);
    if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: 'lxd_container_port_remove', targetType: 'container', targetId: String(containerId), details: `${row.protocol} ${row.host_port}` });
    return { removed: true };
  }

  return {
    ensureSchema, onNode, nodeCapabilities, listContainers, getContainer,
    createContainer, containerAction, refreshContainer, portForwards,
    addPortForward, removePortForward, allocateSshHostPort,
    LXD_SSH_PORT_START, LXD_CUSTOM_PORT_START, LXD_IMAGES: lxdCore.LXD_IMAGES,
  };
};
