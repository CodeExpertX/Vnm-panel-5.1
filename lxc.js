// =====================================================================
// VNM — LXC container dispatcher (panel side)
// ---------------------------------------------------------------------
// One API for container operations that hides WHERE the container
// lives:
//   - Local Node  -> direct in-process lxc-core calls (same shared
//                    module the agent uses)
//   - Remote Node -> the same operations relayed to the node's agent
//                    over its authenticated reverse WebSocket
// ("lxc.*" actions). Results are identical in shape.
//
// Also owns the containers DB schema (containers +
// container_port_forwards) and the host-port allocator for container
// SSH forwards (dedicated 2330+ range, checked for real with a bind
// probe locally / via the agent remotely).
//
// HONEST-IP RULE: a container's IPv4 is only ever read back from what
// the node actually configured (lxc config / lxc-info). If no address
// exists, callers show "not assigned yet" - nothing is invented.
// =====================================================================

const net = require('net');
const lxcCore = require('./lxc-core');

const CONTAINER_SSH_PORT_START = 2330; // host ports forwarded to container:22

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

// Curated download-template catalog (distro/release/arch for
// `lxc-create -t download`). The agent validates everything again.
const CONTAINER_TEMPLATES = [
  { key: 'ubuntu-24.04',  distro: 'ubuntu',  release: '24.04',  label: 'Ubuntu 24.04 LTS (Noble)',   arch: 'amd64' },
  { key: 'ubuntu-22.04',  distro: 'ubuntu',  release: '22.04',  label: 'Ubuntu 22.04 LTS (Jammy)',   arch: 'amd64' },
  { key: 'ubuntu-20.04',  distro: 'ubuntu',  release: '20.04',  label: 'Ubuntu 20.04 LTS (Focal)',   arch: 'amd64' },
  { key: 'debian-12',     distro: 'debian',  release: 'bookworm', label: 'Debian 12 (Bookworm)',     arch: 'amd64' },
  { key: 'debian-11',     distro: 'debian',  release: 'bullseye', label: 'Debian 11 (Bullseye)',     arch: 'amd64' },
  { key: 'alpine-3.20',   distro: 'alpine',  release: '3.20',   label: 'Alpine Linux 3.20',          arch: 'amd64' },
  { key: 'alpine-3.19',   distro: 'alpine',  release: '3.19',   label: 'Alpine Linux 3.19',          arch: 'amd64' },
  { key: 'centos-9',      distro: 'centos',  release: '9-Stream', label: 'CentOS 9 Stream',          arch: 'amd64' },
  { key: 'rockylinux-9',  distro: 'rockylinux', release: '9',   label: 'Rocky Linux 9',              arch: 'amd64' },
  { key: 'archlinux',     distro: 'archlinux', release: 'current', label: 'Arch Linux (current)',    arch: 'amd64' },
];

module.exports = function createContainerManager({ db, nodeManager, auditLog }) {

  async function ensureSchema() {
    await dbRun(db, `CREATE TABLE IF NOT EXISTS containers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      hostname TEXT,
      user_id INTEGER,
      node_id INTEGER NOT NULL DEFAULT 1,
      template TEXT,
      distro TEXT,
      release TEXT,
      cpu_cores INTEGER DEFAULT 1,
      memory_mb INTEGER DEFAULT 256,
      disk_gb INTEGER DEFAULT 8,
      ipv4 TEXT,
      gateway TEXT,
      bridge TEXT,
      status TEXT DEFAULT 'creating',
      ssh_host_port INTEGER,
      error TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    await dbRun(db, `CREATE UNIQUE INDEX IF NOT EXISTS idx_containers_name ON containers(name)`);
    await dbRun(db, `CREATE TABLE IF NOT EXISTS container_port_forwards (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      container_id INTEGER NOT NULL,
      protocol TEXT DEFAULT 'tcp',
      host_port INTEGER NOT NULL,
      guest_port INTEGER NOT NULL,
      label TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    // Additive columns for future-proofing (safe on existing DBs)
    const cols = await dbAll(db, `PRAGMA table_info(containers)`);
    const have = new Set(cols.map((c) => c.name));
    if (!have.has('lxc_name')) await dbRun(db, `ALTER TABLE containers ADD COLUMN lxc_name TEXT`);
    if (!have.has('host_key')) await dbRun(db, `ALTER TABLE containers ADD COLUMN host_key TEXT`);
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
      // DEEP FIX (v3.4.0): template downloads can legitimately take
      // minutes on a slow link - the old flat 120s cap made remote-node
      // creates time out at the panel while the agent kept building the
      // container (DB row -> error, retry collides with the real one).
      const LONG_RUNNING = { 'lxc.create': 10 * 60 * 1000 };
      return nodeManager.sendNodeCommand(node.id, action, payload, { timeoutMs: opts.timeoutMs || LONG_RUNNING[action] || 120000 });
    }
    // Local node - direct dispatch to the shared core
    switch (action) {
      case 'lxc.capabilities': return lxcCore.capabilities({ refresh: true });
      case 'lxc.list': return { containers: await lxcCore.listContainers() };
      case 'lxc.info': return lxcCore.inspectContainer(payload.name);
      case 'lxc.create': return lxcCore.createContainer(payload);
      case 'lxc.action': {
        switch (payload.action) {
          case 'start': return lxcCore.startContainer(payload.name);
          case 'stop': return lxcCore.stopContainer(payload.name, payload.force === true);
          case 'restart': return lxcCore.restartContainer(payload.name);
          case 'destroy': return lxcCore.destroyContainer(payload.name);
          default: { const e = new Error(`Unsupported action: ${payload.action}`); e.httpStatus = 400; throw e; }
        }
      }
      case 'lxc.password': return lxcCore.setRootPassword(payload.name, payload.password);
      case 'lxc.sshkey': return lxcCore.injectSshPublicKey(payload.name, payload.sshPublicKey);
      case 'lxc.exec': return lxcCore.execInContainer(payload.name, payload.argv, payload.timeoutMs);
      case 'lxc.ports.add': return lxcCore.addPortForward(payload.name, payload);
      case 'lxc.ports.remove': return lxcCore.removePortForward(payload.name, payload);
      case 'lxc.ports.list': return { forwards: await lxcCore.listPortForwards(payload.name) };
      case 'node.capabilities': return lxcCore.capabilities({ refresh: payload.refresh === true });
      default: { const e = new Error(`Unknown local action: ${action}`); e.httpStatus = 400; throw e; }
    }
  }

  // -----------------------------------------------------------------
  // Host-port allocation for container SSH forwards (2330+)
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

  // DEEP FIX (v3.4.0, cross-engine port collision): the LXC custom range
  // (2400-3399) OVERLAPS the LXD engine's SSH range (2830-3329), and each
  // engine's allocator only ever looked at its OWN tables - so an LXC
  // custom forward could silently take a port an LXD container's SSH
  // forward (or a VM forward) needed on the same node. The bind probe
  // cannot catch this for DNAT-style forwards: an iptables rule never
  // binds the port, so both allocators would "succeed" and the two
  // forwards would fight over the same packets. One shared NODE-SCOPED
  // used-set across all three engines (LXC, LXD, VM) fixes it for real.
  async function usedHostPortsOnNode(nodeId) {
    const used = new Set();
    const addRows = (rows, col) => { for (const r of rows) if (r[col] !== null && r[col] !== undefined) used.add(r[col]); };
    try { addRows(await dbAll(db, `SELECT pf.host_port FROM container_port_forwards pf JOIN containers c ON c.id = pf.container_id WHERE c.node_id = ?`, [nodeId]), 'host_port'); } catch (e) { /* lxd/vm tables may not exist yet on first boot */ }
    try { addRows(await dbAll(db, `SELECT pf.host_port FROM lxd_port_forwards pf JOIN lxd_containers lc ON lc.id = pf.container_id WHERE lc.node_id = ?`, [nodeId]), 'host_port'); } catch (e) {}
    try { addRows(await dbAll(db, `SELECT ssh_host_port FROM containers WHERE node_id = ? AND ssh_host_port IS NOT NULL`, [nodeId]), 'ssh_host_port'); } catch (e) {}
    try { addRows(await dbAll(db, `SELECT ssh_host_port FROM lxd_containers WHERE node_id = ? AND ssh_host_port IS NOT NULL`, [nodeId]), 'ssh_host_port'); } catch (e) {}
    try { addRows(await dbAll(db, `SELECT vf.host_port FROM vm_port_forwards vf JOIN vms v ON v.vm_id = vf.vm_id WHERE v.node_id = ?`, [nodeId]), 'host_port'); } catch (e) {}
    return used;
  }

  async function allocateSshHostPort(nodeId) {
    // DEEP FIX (v3.4.0): this used to be GLOBAL across all nodes (no
    // node_id filter), which both blocked valid same-port uses on other
    // nodes and never saw LXD/VM ports at all. Now: node-scoped and
    // cross-engine.
    const used = await usedHostPortsOnNode(nodeId);
    for (let p = CONTAINER_SSH_PORT_START; p < CONTAINER_SSH_PORT_START + 500; p++) {
      if (used.has(p)) continue;
      if (await isHostPortFree(nodeId, p)) return p;
    }
    const e = new Error('No free host port in the container SSH range (2330-2829)');
    e.httpStatus = 503; e.code = 'NO_FREE_PORT';
    throw e;
  }

  // -----------------------------------------------------------------
  // High-level operations used by the routes
  // -----------------------------------------------------------------
  async function nodeCapabilities(nodeId) {
    return onNode(nodeId, 'lxc.capabilities');
  }

  async function listContainers() {
    const rows = await dbAll(db, `
      SELECT c.*, u.username AS owner_name, n.name AS node_name, n.mode AS node_mode
      FROM containers c
      LEFT JOIN users u ON u.id = c.user_id
      LEFT JOIN nodes n ON n.id = c.node_id
      ORDER BY c.id DESC`);
    return rows;
  }

  async function getContainer(id) {
    const row = await dbGet(db, `
      SELECT c.*, u.username AS owner_name, n.name AS node_name, n.mode AS node_mode, n.address AS node_address
      FROM containers c
      LEFT JOIN users u ON u.id = c.user_id
      LEFT JOIN nodes n ON n.id = c.node_id
      WHERE c.id = ?`, [id]);
    return row || null;
  }

  /**
   * Create a container end-to-end:
   *   1. capability check (honest refusal when the node can't run LXC)
   *   2. DB row (status 'creating')
   *   3. node-side create (template download, config, static IP, boot)
   *   4. SSH host-port forward (real iptables DNAT on the node)
   *   5. status refresh from the node's own answer
   * On failure the row records the real error and the node-side
   * partial container is destroyed - a retry never inherits a
   * half-built container.
   */
  async function createContainer({ name, hostname, node_id, template, cpu_cores, memory_mb, disk_gb, user_id, rootPassword, sshPublicKey, req }) {
    const cleanName = String(name || '').trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/.test(cleanName)) {
      const e = new Error('Container name: 1-39 chars, letters/numbers/dash/underscore, must start alphanumeric');
      e.httpStatus = 400; throw e;
    }
    const tpl = CONTAINER_TEMPLATES.find((t) => t.key === template);
    if (!tpl) { const e = new Error('Unknown container template'); e.httpStatus = 400; throw e; }

    const dupe = await dbGet(db, `SELECT id FROM containers WHERE name = ?`, [cleanName]);
    if (dupe) { const e = new Error(`A container named "${cleanName}" already exists`); e.httpStatus = 409; e.code = 'EXISTS'; throw e; }

    const nodeId = parseInt(node_id, 10) || 1;
    // 1. Honest capability gate
    const caps = await nodeCapabilities(nodeId);
    if (!caps.lxcAvailable) {
      const e = new Error(`This node cannot run LXC containers (lxc tools not found${caps.root === false ? ' and the agent is not root' : ''}). Install "lxc lxc-templates" on the node first.`);
      e.httpStatus = 503; e.code = 'LXC_UNAVAILABLE'; throw e;
    }

    const lxcName = cleanName; // lxc dir name == panel name (validated identically)
    const ins = await dbRun(db, `INSERT INTO containers (name, hostname, user_id, node_id, template, distro, release, cpu_cores, memory_mb, disk_gb, status, lxc_name)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'creating', ?)`,
      [cleanName, hostname || cleanName, user_id || null, nodeId, tpl.key, tpl.distro, tpl.release,
       Math.max(1, parseInt(cpu_cores, 10) || 1), Math.max(64, parseInt(memory_mb, 10) || 256),
       Math.max(1, parseInt(disk_gb, 10) || 8), lxcName]);
    const containerId = ins.lastID;

    try {
      // 3. Node-side creation
      const info = await onNode(nodeId, 'lxc.create', {
        containerName: lxcName,
        hostname: hostname || cleanName,
        distro: tpl.distro, release: tpl.release, arch: tpl.arch,
        cpuCores: Math.max(1, parseInt(cpu_cores, 10) || 1),
        ramMb: Math.max(64, parseInt(memory_mb, 10) || 256),
        bridge: caps.bridge || undefined,
        autostart: true,
        rootPassword: rootPassword || undefined,
      });

      const ipv4 = info.ipv4 || (info.ips && info.ips[0]) || null;
      const netInfo = info.managedNetwork || {};

      // Optional SSH key injection into the running container
      if (sshPublicKey && info.state === 'running') {
        await onNode(nodeId, 'lxc.sshkey', { name: lxcName, sshPublicKey }).catch((e) => {
          console.error(`[LXC] ssh key injection failed for ${lxcName}: ${e.message}`);
        });
      }

      // 4. Real SSH forward (only possible once the container has an IP)
      let sshPort = null;
      if (ipv4 && info.state === 'running') {
        try {
          sshPort = await allocateSshHostPort(nodeId);
          await onNode(nodeId, 'lxc.ports.add', { name: lxcName, hostPort: sshPort, guestPort: 22, protocol: 'tcp', guestIp: ipv4 });
          await dbRun(db, `INSERT INTO container_port_forwards (container_id, protocol, host_port, guest_port, label) VALUES (?, 'tcp', ?, 22, 'SSH')`, [containerId, sshPort]);
        } catch (e) {
          console.error(`[LXC] SSH forward for ${lxcName} failed: ${e.message}`);
          sshPort = null;
        }
      }

      const status = info.state === 'running' ? 'running' : (info.state === 'missing' ? 'error' : info.state);
      await dbRun(db, `UPDATE containers SET ipv4 = ?, gateway = ?, bridge = ?, status = ?, ssh_host_port = ?, error = ? WHERE id = ?`,
        [ipv4, netInfo.gateway || null, netInfo.bridge || caps.bridge || null, status, sshPort, info.startupWarning || null, containerId]);

      if (auditLog && req) {
        auditLog.log({ ...auditLog.fromReq(req), action: 'container_create', targetType: 'container', targetId: String(containerId), details: `${cleanName} on node ${nodeId} (${tpl.key}) ipv4=${ipv4 || 'none'}` });
      }

      const row = await getContainer(containerId);
      return { container: row, nodeInfo: info };
    } catch (e) {
      // Failure path: destroy the partial node-side container, keep the
      // honest error in the DB (row stays for the audit trail).
      await onNode(nodeId, 'lxc.action', { action: 'destroy', name: lxcName }).catch(() => undefined);
      await dbRun(db, `UPDATE containers SET status = 'error', error = ? WHERE id = ?`, [e.message, containerId]);
      throw e;
    }
  }

  async function containerAction(containerId, action, { force, req } = {}) {
    const c = await getContainer(containerId);
    if (!c) { const e = new Error('Container not found'); e.httpStatus = 404; throw e; }
    if (action === 'destroy') {
      await onNode(c.node_id, 'lxc.action', { action: 'destroy', name: c.lxc_name || c.name, force: true }).catch(() => undefined);
      await dbRun(db, `DELETE FROM container_port_forwards WHERE container_id = ?`, [containerId]);
      await dbRun(db, `DELETE FROM containers WHERE id = ?`, [containerId]);
      if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: 'container_destroy', targetType: 'container', targetId: String(containerId), details: c.name });
      return { destroyed: true };
    }
    const info = await onNode(c.node_id, 'lxc.action', { action, name: c.lxc_name || c.name, force: force === true });
    await dbRun(db, `UPDATE containers SET status = ?, ipv4 = COALESCE(?, ipv4) WHERE id = ?`, [info.state, info.ipv4 || null, containerId]);
    if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: `container_${action}`, targetType: 'container', targetId: String(containerId), details: c.name });
    return info;
  }

  /** Refresh a container's real state/IP from its node. */
  async function refreshContainer(containerId) {
    const c = await getContainer(containerId);
    if (!c) return null;
    const info = await onNode(c.node_id, 'lxc.info', { name: c.lxc_name || c.name });
    const ipv4 = info.ipv4 || (info.ips && info.ips[0]) || c.ipv4;
    await dbRun(db, `UPDATE containers SET status = ?, ipv4 = ? WHERE id = ?`, [info.state, ipv4 || null, containerId]);
    return getContainer(containerId);
  }

  async function portForwards(containerId) {
    const c = await getContainer(containerId);
    if (!c) return { db: [], live: [] };
    const dbRows = await dbAll(db, `SELECT * FROM container_port_forwards WHERE container_id = ? ORDER BY host_port`, [containerId]);
    const live = await onNode(c.node_id, 'lxc.ports.list', { name: c.lxc_name || c.name }).catch(() => ({ forwards: [] }));
    return { db: dbRows, live: live.forwards || [] };
  }

  async function addPortForward(containerId, { protocol, guest_port, label, req }) {
    const c = await getContainer(containerId);
    if (!c) { const e = new Error('Container not found'); e.httpStatus = 404; throw e; }
    const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
    const gp = parseInt(guest_port, 10);
    if (!(gp >= 1 && gp <= 65535)) { const e = new Error('Guest port must be 1-65535'); e.httpStatus = 400; throw e; }

    // find a free host port in the custom range that is truly free ON
    // THIS NODE across every engine (LXC + LXD + VM) - see the deep-fix
    // note on usedHostPortsOnNode above
    const used = await usedHostPortsOnNode(c.node_id);
    let hp = null;
    for (let p = 2400; p < 3400; p++) {
      if (used.has(p)) continue;
      if (await isHostPortFree(c.node_id, p)) { hp = p; break; }
    }
    if (!hp) { const e = new Error('No free host port available'); e.httpStatus = 503; throw e; }

    await onNode(c.node_id, 'lxc.ports.add', { name: c.lxc_name || c.name, hostPort: hp, guestPort: gp, protocol: proto });
    await dbRun(db, `INSERT INTO container_port_forwards (container_id, protocol, host_port, guest_port, label) VALUES (?, ?, ?, ?, ?)`,
      [containerId, proto, hp, gp, label || null]);
    if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: 'container_port_add', targetType: 'container', targetId: String(containerId), details: `${proto} ${hp} -> ${gp}` });
    return { host_port: hp, guest_port: gp, protocol: proto };
  }

  async function removePortForward(containerId, forwardId, { req } = {}) {
    const c = await getContainer(containerId);
    if (!c) { const e = new Error('Container not found'); e.httpStatus = 404; throw e; }
    const row = await dbGet(db, `SELECT * FROM container_port_forwards WHERE id = ? AND container_id = ?`, [forwardId, containerId]);
    if (!row) { const e = new Error('Port forward not found'); e.httpStatus = 404; throw e; }
    await onNode(c.node_id, 'lxc.ports.remove', { name: c.lxc_name || c.name, hostPort: row.host_port, guestPort: row.guest_port, protocol: row.protocol });
    await dbRun(db, `DELETE FROM container_port_forwards WHERE id = ?`, [forwardId]);
    if (auditLog && req) auditLog.log({ ...auditLog.fromReq(req), action: 'container_port_remove', targetType: 'container', targetId: String(containerId), details: `${row.protocol} ${row.host_port}` });
    return { removed: true };
  }

  return {
    ensureSchema, onNode, nodeCapabilities, listContainers, getContainer,
    createContainer, containerAction, refreshContainer, portForwards,
    addPortForward, removePortForward, allocateSshHostPort,
    CONTAINER_TEMPLATES, CONTAINER_SSH_PORT_START,
  };
};
