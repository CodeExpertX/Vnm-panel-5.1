// =====================================================================
// VNM — IP Manager (IPAM, v3.5.0)
// ---------------------------------------------------------------------
// Admin-declared pools of REAL public IPv4 addresses + per-node SSH/RDP
// port ranges, wired into the VM create flow.
//
//   Dedicated pool — the hoster routes a block (e.g. 203.0.113.16/29)
//     to the node. A new VM that did not pin a static IP itself gets
//     its own public IPv4 from the pool; the address, gateway, netmask,
//     bridge and DNS flow into the vms row, the cloud-init seed and the
//     remote provisioning payload like a hand-typed static config.
//
//   Shared pool — one public IP, many VMs. The pool itself is
//     bookkeeping (which IP is "the" IP); the per-VM uniqueness lives in
//     the port ranges below (the panel's unique host-port model).
//
//   Port ranges — admin-declared SSH/RDP ranges (defaults 2221-2999 /
//     3391-3699 seeded at first boot). NAT VMs take their SSH port from
//     the matching range instead of the blind DEFAULT_SSH_PORT scan, and
//     every handout is recorded in ip_port_allocations (reserved while
//     the create is in flight, allocated once the row exists, released
//     when the VM is deleted).
//
// HARD RULES:
//   1. Never invent an address. Only addresses the ADMIN added to a
//      pool are ever assigned. No pool -> legacy NAT behavior, untouched.
//   2. All claims are race-safe: BEGIN IMMEDIATE transactions for pool
//      addresses, a partial UNIQUE(node_id, host_port) index for ports,
//      with retry-on-race loops. Two concurrent creators can never get
//      the same resource.
//   3. Every reservation is reversible: failed creates release what
//      they took, deleted VMs return their address and port. Retry
//      never inherits a dead VM's resources.
// =====================================================================

'use strict';

const MAX_POOL_SEED = 65536;  // a /16 seeds at most this many rows (view documents this)
const MAX_RANGE_SPAN = 10000; // sanity: one range declaration may not span more than this

function dbGet(db, sql, params) {
  return new Promise((resolve, reject) => db.get(sql, params, (e, r) => (e ? reject(e) : resolve(r))));
}
function dbAll(db, sql, params) {
  return new Promise((resolve, reject) => db.all(sql, params, (e, r) => (e ? reject(e) : resolve(r || []))));
}
function dbRun(db, sql, params) {
  return new Promise((resolve, reject) => db.run(sql, params, function (e) { e ? reject(e) : resolve(this); }));
}
function tx(db, fn) {
  return new Promise((resolve, reject) => {
    db.run('BEGIN IMMEDIATE', [], function (beginErr) {
      if (beginErr) return reject(beginErr);
      const done = (err, val) => db.run('COMMIT', [], (cErr) => {
        if (cErr && !err) return reject(cErr);
        if (err) return reject(err);
        resolve(val);
      });
      const fail = (err) => db.run('ROLLBACK', [], () => reject(err));
      Promise.resolve(fn({ done, fail })).catch(fail);
    });
  });
}

function httpError(status, message, code) {
  const e = new Error(message);
  e.httpStatus = status;
  if (code) e.code = code;
  return e;
}

function ipv4ToUint32(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || '').trim());
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}
function uint32ToIpv4(u) {
  return [((u >>> 24) & 255), ((u >>> 16) & 255), ((u >>> 8) & 255), (u & 255)].join('.');
}

/** Expand "a.b.c.d/prefix" into usable host addresses (net+bcast excluded). */
function expandCidr(cidr) {
  const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(String(cidr || '').trim());
  if (!m) return { error: 'Format must be a.b.c.d/prefix (e.g. 203.0.113.16/29)' };
  const base = ipv4ToUint32(m[1]);
  const prefix = parseInt(m[2], 10);
  if (!base) return { error: 'Invalid IPv4 address' };
  if (!(prefix >= 8 && prefix <= 32)) return { error: 'Prefix must be 8-32' };
  const first = (base >>> 24) & 255;
  if (first === 0) return { error: 'Refusing 0.0.0.0/8 (this-network range)' };
  if (first === 127) return { error: 'Refusing 127.0.0.0/8 (loopback)' };
  if (first >= 224) return { error: 'Refusing multicast/reserved range (224.0.0.0/4+)' };
  if (first === 10) return { error: 'Refusing 10.0.0.0/8 (private range - pools hold PUBLIC addresses)' };
  if (first === 172 && ((base >>> 16) & 255) >= 16 && ((base >>> 16) & 255) <= 31) return { error: 'Refusing 172.16.0.0/12 (private range)' };
  if (first === 192 && ((base >>> 16) & 255) === 168) return { error: 'Refusing 192.168.0.0/16 (private range)' };
  if (first === 169 && ((base >>> 16) & 255) === 254) return { error: 'Refusing 169.254.0.0/16 (link-local)' };

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (base & mask) >>> 0;
  const hostBits = 32 - prefix;
  const total = prefix >= 31 ? (prefix === 32 ? 1 : 2) : (Math.pow(2, hostBits) - 2);
  if (total > MAX_POOL_SEED) return { error: `Range too large (${total} hosts) - seed at most ${MAX_POOL_SEED} addresses at a time` };

  const out = [];
  if (prefix === 32) { out.push(uint32ToIpv4(network)); return { ips: out }; }
  if (prefix === 31) { out.push(uint32ToIpv4(network), uint32ToIpv4((network + 1) >>> 0)); return { ips: out }; }
  for (let i = 1; i <= total; i++) out.push(uint32ToIpv4((network + i) >>> 0));
  return { ips: out };
}

function isPlainIpv4(s) { return ipv4ToUint32(s) !== null; }

module.exports = function createIpManager({ db, nodeManager }) {

  // -----------------------------------------------------------------
  // Schema
  // -----------------------------------------------------------------
  async function ensureSchema() {
    await dbRun(db, `CREATE TABLE IF NOT EXISTS ip_pools (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      allocation_mode TEXT NOT NULL DEFAULT 'dedicated' CHECK(allocation_mode IN ('dedicated','shared')),
      node_id INTEGER,
      cidr TEXT,
      gateway TEXT,
      netmask TEXT,
      bridge_name TEXT NOT NULL DEFAULT 'vmbr0',
      dns_servers TEXT DEFAULT '1.1.1.1,8.8.8.8',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`, []);
    await dbRun(db, `CREATE TABLE IF NOT EXISTS ip_pool_addresses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      pool_id INTEGER NOT NULL,
      address TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL DEFAULT 'available' CHECK(status IN ('available','allocated','reserved')),
      vm_id INTEGER,
      notes TEXT,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`, []);
    await dbRun(db, `CREATE INDEX IF NOT EXISTS idx_ipa_pool_status ON ip_pool_addresses(pool_id, status)`, []);
    await dbRun(db, `CREATE TABLE IF NOT EXISTS ip_port_ranges (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT NOT NULL CHECK(kind IN ('ssh','rdp')),
      node_id INTEGER,
      first_port INTEGER NOT NULL,
      last_port INTEGER NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`, []);
    await dbRun(db, `CREATE TABLE IF NOT EXISTS ip_port_allocations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      kind TEXT NOT NULL CHECK(kind IN ('ssh','rdp')),
      node_id INTEGER,
      host_port INTEGER NOT NULL,
      vm_id INTEGER,
      status TEXT NOT NULL DEFAULT 'reserved' CHECK(status IN ('reserved','allocated','released')),
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`, []);
    // Partial unique index: a port may only be held by ONE live
    // allocation per node at a time; 'released' rows (history) never
    // block reuse.
    await dbRun(db, `CREATE UNIQUE INDEX IF NOT EXISTS idx_ipalloc_live_port
      ON ip_port_allocations(node_id, host_port) WHERE status != 'released'`, []).catch(() => {});

    // Default port ranges at first boot (the IP Manager page documents
    // these exact defaults).
    const existing = await dbGet(db, `SELECT COUNT(*) AS c FROM ip_port_ranges`, []);
    if (!existing || !existing.c) {
      await dbRun(db, `INSERT INTO ip_port_ranges (kind, node_id, first_port, last_port, enabled) VALUES ('ssh', NULL, 2221, 2999, 1)`, []);
      await dbRun(db, `INSERT INTO ip_port_ranges (kind, node_id, first_port, last_port, enabled) VALUES ('rdp', NULL, 3391, 3699, 1)`, []);
    }
  }

  // -----------------------------------------------------------------
  // Overview (page bootstrap payload)
  // -----------------------------------------------------------------
  async function overview() {
    const pools = await dbAll(db, `
      SELECT p.*, n.name AS node_name FROM ip_pools p
      LEFT JOIN nodes n ON n.id = p.node_id
      ORDER BY p.id`, []);
    const counts = await dbAll(db, `SELECT pool_id, status, COUNT(*) AS c FROM ip_pool_addresses GROUP BY pool_id, status`, []);
    const countBy = {};
    for (const c of counts) {
      countBy[c.pool_id] = countBy[c.pool_id] || {};
      countBy[c.pool_id][c.status] = c.c;
    }
    const addrTotals = await dbGet(db, `SELECT
      COUNT(*) AS total,
      SUM(CASE WHEN status = 'available' THEN 1 ELSE 0 END) AS available,
      SUM(CASE WHEN status = 'allocated' THEN 1 ELSE 0 END) AS allocated,
      SUM(CASE WHEN status = 'reserved' THEN 1 ELSE 0 END) AS reserved
      FROM ip_pool_addresses`, []) || {};
    const portTotals = await dbGet(db, `SELECT
      SUM(CASE WHEN status = 'allocated' THEN 1 ELSE 0 END) AS allocated,
      SUM(CASE WHEN status = 'reserved' THEN 1 ELSE 0 END) AS reserved
      FROM ip_port_allocations`, []) || {};
    const ranges = await dbAll(db, `SELECT * FROM ip_port_ranges ORDER BY kind, first_port`, []);
    const nodes = await dbAll(db, `SELECT id, name, address, mode FROM nodes ORDER BY id`, []);
    // The panel host's own public address = the Local node's address
    // (that is where NAT/shared-IP VMs are reachable).
    const local = nodes.find((n) => n.mode === 'local');
    const allocsByRange = await dbAll(db, `
      SELECT r.id AS range_id, COUNT(a.id) AS c
      FROM ip_port_ranges r
      LEFT JOIN ip_port_allocations a
        ON a.status != 'released' AND a.kind = r.kind
        AND a.host_port BETWEEN r.first_port AND r.last_port
        AND (r.node_id IS NULL OR a.node_id = r.node_id)
      GROUP BY r.id`, []);
    const portAllocCountByRange = {};
    for (const a of allocsByRange) portAllocCountByRange[a.range_id] = a.c;

    return {
      pools: pools.map((p) => {
        const c = countBy[p.id] || {};
        return Object.assign({}, p, {
          counts: {
            total: (c.available || 0) + (c.allocated || 0) + (c.reserved || 0),
            available: c.available || 0,
            allocated: c.allocated || 0,
            reserved: c.reserved || 0,
          },
        });
      }),
      ranges,
      nodes,
      portAllocCountByRange,
      stats: {
        pools: pools.filter((p) => p.enabled).length,
        ip: {
          total: addrTotals.total || 0,
          available: addrTotals.available || 0,
          allocated: addrTotals.allocated || 0,
          reserved: addrTotals.reserved || 0,
        },
        ports: {
          allocated: portTotals.allocated || 0,
          reserved: portTotals.reserved || 0,
        },
      },
      host: { public_address: (local && local.address) || null },
    };
  }

  // -----------------------------------------------------------------
  // Pool management (admin)
  // -----------------------------------------------------------------
  async function createPool(body) {
    const name = String(body.name || '').trim().slice(0, 100);
    if (!name) throw httpError(400, 'Pool name is required');
    const mode = String(body.allocation_mode) === 'shared' ? 'shared' : 'dedicated';
    let nodeId = body.node_id ? parseInt(body.node_id, 10) : null;
    if (nodeId !== null && !(nodeId > 0)) nodeId = null;
    if (nodeId !== null) {
      const n = await dbGet(db, `SELECT id FROM nodes WHERE id = ?`, [nodeId]);
      if (!n) throw httpError(400, `Node ${nodeId} does not exist`);
    }
    const cidr = body.cidr ? String(body.cidr).trim() : null;
    const gateway = body.gateway ? String(body.gateway).trim() : null;
    const netmask = body.netmask ? String(body.netmask).trim() : null;
    const bridge = String(body.bridge_name || 'vmbr0').trim().slice(0, 20) || 'vmbr0';
    const dns = String(body.dns_servers || '1.1.1.1,8.8.8.8').trim().slice(0, 200) || '1.1.1.1,8.8.8.8';
    if (gateway && !isPlainIpv4(gateway)) throw httpError(400, 'Gateway is not a valid IPv4 address');
    if (netmask && !isPlainIpv4(netmask)) throw httpError(400, 'Netmask is not a valid IPv4 address');
    if (!/^[a-z0-9._-]{1,20}$/.test(bridge)) throw httpError(400, 'Invalid bridge name (lowercase letters/digits/dots/dashes/underscores)');

    let seeded = 0;
    let seedTotal = 0;
    if (cidr && body.seed_from_cidr !== false) {
      const exp = expandCidr(cidr);
      if (exp.error) throw httpError(400, exp.error);
      seedTotal = exp.ips.length;
      // Seed inside the transaction that creates the pool so a failure
      // never leaves a pool with half its addresses.
      const r = await tx(db, async ({ done, fail }) => {
        try {
          const ins = await dbRun(db, `INSERT INTO ip_pools (name, allocation_mode, node_id, cidr, gateway, netmask, bridge_name, dns_servers, enabled)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`,
            [name, mode, nodeId, cidr, gateway, netmask, bridge, dns]);
          const poolId = ins.lastID;
          for (const ip of exp.ips) {
            const a = await dbRun(db, `INSERT OR IGNORE INTO ip_pool_addresses (pool_id, address) VALUES (?, ?)`, [poolId, ip]);
            if (a.changes > 0) seeded++;
          }
          done(null, { id: poolId });
        } catch (e) { fail(e); }
      });
      return { pool: { id: r.id, name, allocation_mode: mode, cidr, seeded } };
    }

    const ins = await dbRun(db, `INSERT INTO ip_pools (name, allocation_mode, node_id, cidr, gateway, netmask, bridge_name, dns_servers, enabled)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)`,
      [name, mode, nodeId, cidr, gateway, netmask, bridge, dns]);
    return { pool: { id: ins.lastID, name, allocation_mode: mode, cidr: null, seeded: 0 } };
  }

  async function setPoolEnabled(id, enabled) {
    const r = await dbRun(db, `UPDATE ip_pools SET enabled = ? WHERE id = ?`, [enabled ? 1 : 0, parseInt(id, 10)]);
    if (r.changes !== 1) throw httpError(404, 'Pool not found');
    return { id: parseInt(id, 10), enabled: !!enabled };
  }

  async function deletePool(id) {
    const pid = parseInt(id, 10);
    const pool = await dbGet(db, `SELECT * FROM ip_pools WHERE id = ?`, [pid]);
    if (!pool) throw httpError(404, 'Pool not found');
    const held = await dbGet(db, `SELECT COUNT(*) AS c FROM ip_pool_addresses WHERE pool_id = ? AND status != 'available'`, [pid]);
    if (held && held.c) throw httpError(409, `Pool still holds ${held.c} allocated/reserved address(es) - free them first`);
    await dbRun(db, `DELETE FROM ip_pool_addresses WHERE pool_id = ?`, [pid]);
    await dbRun(db, `DELETE FROM ip_pools WHERE id = ?`, [pid]);
    return { deleted: pid };
  }

  // -----------------------------------------------------------------
  // Addresses
  // -----------------------------------------------------------------
  /** Parse "ip\nip,ip" or a single "a.b.c.d/prefix" into plain IPs. */
  function parseAddressInput(raw) {
    const text = String(raw || '').trim();
    if (!text) return { error: 'Nothing to add' };
    const tokens = text.split(/[\s,]+/).filter(Boolean);
    if (tokens.length === 1 && tokens[0].includes('/')) {
      const exp = expandCidr(tokens[0]);
      if (exp.error) return { error: exp.error };
      return { ips: exp.ips, fromCidr: tokens[0] };
    }
    for (const t of tokens) {
      if (!isPlainIpv4(t)) return { error: `"${t}" is not a valid IPv4 address` };
    }
    return { ips: tokens };
  }

  async function addAddresses(poolId, raw) {
    const pid = parseInt(poolId, 10);
    const pool = await dbGet(db, `SELECT * FROM ip_pools WHERE id = ?`, [pid]);
    if (!pool) throw httpError(404, 'Pool not found');
    const parsed = parseAddressInput(raw);
    if (parsed.error) throw httpError(400, parsed.error);
    let added = 0;
    for (const ip of parsed.ips) {
      const r = await dbRun(db, `INSERT OR IGNORE INTO ip_pool_addresses (pool_id, address) VALUES (?, ?)`, [pid, ip]);
      if (r.changes > 0) added++;
    }
    return { added, total: parsed.ips.length, fromCidr: parsed.fromCidr || null };
  }

  async function listAddresses(poolId) {
    const pid = parseInt(poolId, 10);
    const rows = await dbAll(db, `
      SELECT a.id, a.address, a.status, a.vm_id, a.notes, a.updated_at, v.vm_name
      FROM ip_pool_addresses a LEFT JOIN vms v ON v.vm_id = a.vm_id
      WHERE a.pool_id = ? ORDER BY a.address`, [pid]);
    return { addresses: rows };
  }

  async function reserveAddress(id, note) {
    const r = await dbRun(db, `UPDATE ip_pool_addresses SET status = 'reserved', notes = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND status = 'available'`, [note ? String(note).slice(0, 200) : 'reserved by admin', parseInt(id, 10)]);
    if (r.changes !== 1) {
      const row = await dbGet(db, `SELECT status FROM ip_pool_addresses WHERE id = ?`, [parseInt(id, 10)]);
      if (!row) throw httpError(404, 'Address not found');
      throw httpError(409, `Address is ${row.status} - only available addresses can be reserved`);
    }
    return { reserved: parseInt(id, 10) };
  }

  async function releaseAddress(id) {
    const row = await dbGet(db, `SELECT * FROM ip_pool_addresses WHERE id = ?`, [parseInt(id, 10)]);
    if (!row) throw httpError(404, 'Address not found');
    if (row.status === 'allocated' && row.vm_id) {
      throw httpError(409, 'Address is allocated to a VM - delete that VM (or reassign) first');
    }
    await dbRun(db, `UPDATE ip_pool_addresses SET status = 'available', vm_id = NULL, notes = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, [row.id]);
    return { released: row.address };
  }

  // -----------------------------------------------------------------
  // Port ranges
  // -----------------------------------------------------------------
  async function addPortRange(body) {
    const kind = String(body.kind || '') === 'rdp' ? 'rdp' : 'ssh';
    let nodeId = body.node_id ? parseInt(body.node_id, 10) : null;
    if (nodeId !== null && !(nodeId > 0)) nodeId = null;
    if (nodeId !== null) {
      const n = await dbGet(db, `SELECT id FROM nodes WHERE id = ?`, [nodeId]);
      if (!n) throw httpError(400, `Node ${nodeId} does not exist`);
    }
    const first = parseInt(body.first_port, 10);
    const last = parseInt(body.last_port, 10);
    if (!(first >= 1024 && first <= 65535) || !(last >= 1024 && last <= 65535)) throw httpError(400, 'Ports must be 1024-65535');
    if (first > last) throw httpError(400, 'First port must be <= last port');
    if (last - first + 1 > MAX_RANGE_SPAN) throw httpError(400, `A range may span at most ${MAX_RANGE_SPAN} ports`);
    // Refuse an overlapping range on the same kind so allocation order
    // stays deterministic: an all-nodes range conflicts with everything,
    // a node-specific one with all-nodes ranges and its own node's.
    const overlapping = await dbGet(db, `
      SELECT id, first_port, last_port FROM ip_port_ranges
      WHERE kind = ?
        AND (? IS NULL OR node_id IS NULL OR node_id = ?)
        AND first_port <= ? AND last_port >= ?`,
      [kind, nodeId, nodeId, last, first]);
    if (overlapping) throw httpError(409, `Overlaps existing ${kind.toUpperCase()} range ${overlapping.first_port}-${overlapping.last_port}`);
    const ins = await dbRun(db, `INSERT INTO ip_port_ranges (kind, node_id, first_port, last_port, enabled) VALUES (?, ?, ?, ?, 1)`,
      [kind, nodeId, first, last]);
    return { range: { id: ins.lastID, kind, node_id: nodeId, first_port: first, last_port: last } };
  }

  async function deletePortRange(id) {
    const r = await dbRun(db, `DELETE FROM ip_port_ranges WHERE id = ?`, [parseInt(id, 10)]);
    if (r.changes !== 1) throw httpError(404, 'Range not found');
    return { deleted: parseInt(id, 10) };
  }

  async function listPortAllocations() {
    const rows = await dbAll(db, `
      SELECT a.id, a.kind, a.node_id, a.host_port, a.vm_id, a.status, a.created_at, a.updated_at, v.vm_name
      FROM ip_port_allocations a LEFT JOIN vms v ON v.vm_id = a.vm_id
      ORDER BY a.host_port LIMIT 500`, []);
    return { allocations: rows };
  }

  // -----------------------------------------------------------------
  // Create-flow hooks
  // -----------------------------------------------------------------
  /**
   * Reserve a real public IPv4 from the first enabled DEDICATED pool
   * that matches the node and still has an available address. Called
   * BEFORE the vms INSERT so the row, cloud-init and remote payload all
   * carry the real address. Returns null when no pool applies (=> the
   * create flow keeps its legacy behavior untouched).
   */
  async function reserveDedicatedForCreate({ nodeId }) {
    const pools = await dbAll(db, `
      SELECT * FROM ip_pools
      WHERE enabled = 1 AND allocation_mode = 'dedicated'
        AND (node_id IS NULL OR node_id = ?)
      ORDER BY node_id IS NULL, id`, [nodeId || null]); // node-specific pools first
    for (const pool of pools) {
      const claimed = await tx(db, async ({ done, fail }) => {
        try {
          const cand = await dbGet(db, `SELECT id, address FROM ip_pool_addresses WHERE pool_id = ? AND status = 'available' ORDER BY id LIMIT 1`, [pool.id]);
          if (!cand) return done(null, null);
          const upd = await dbRun(db, `UPDATE ip_pool_addresses SET status = 'reserved', notes = 'VM create in progress', updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND status = 'available'`, [cand.id]);
          if (upd.changes !== 1) return done(null, null); // raced - next pool
          done(null, { addressId: cand.id, address: cand.address });
        } catch (e) { fail(e); }
      });
      if (claimed) {
        const dns = String(pool.dns_servers || '1.1.1.1,8.8.8.8').split(',').map((s) => s.trim()).filter(Boolean);
        return {
          kind: 'dedicated',
          addressId: claimed.addressId,
          poolId: pool.id,
          poolName: pool.name,
          address: claimed.address,
          gateway: pool.gateway || null,
          netmask: pool.netmask || '255.255.255.0',
          bridge: pool.bridge_name || 'vmbr0',
          dns_servers: String(pool.dns_servers || '1.1.1.1,8.8.8.8'),
          dns_primary: dns[0] || '1.1.1.1',
          dns_secondary: dns[1] || '8.8.8.8',
        };
      }
    }
    return null;
  }

  /** Bind a dedicated reservation to the new VM row (INSERT succeeded). */
  async function commitDedicatedReservation(reservation, vmId) {
    if (!reservation || reservation.kind !== 'dedicated') return { committed: false };
    await dbRun(db, `UPDATE ip_pool_addresses SET status = 'allocated', vm_id = ?, notes = NULL, updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND status = 'reserved'`, [vmId, reservation.addressId]);
    return { committed: true, address: reservation.address };
  }

  /** Give a dedicated reservation back (create failed before the row existed). */
  async function releaseDedicatedReservation(reservation) {
    if (!reservation || reservation.kind !== 'dedicated') return { released: false };
    await dbRun(db, `UPDATE ip_pool_addresses SET status = 'available', notes = NULL, updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND status = 'reserved' AND vm_id IS NULL`, [reservation.addressId]);
    return { released: true };
  }

  /**
   * Take the first free port from the enabled ranges of `kind` that
   * match the node. `used` (the caller's live set: this node's VM ports
   * + in-flight reservations) and `probe` (optional async port-liveness
   * check for local nodes) are honored. Returns { port, allocId,
   * rangeId } or null when no range applies.
   *
   * Race-safe: each candidate INSERT is guarded by the partial UNIQUE
   * index; a UNIQUE violation moves to the next candidate.
   */
  async function pickPortFromRange({ kind, nodeId, used, probe }) {
    const k = kind === 'rdp' ? 'rdp' : 'ssh';
    const ranges = await dbAll(db, `
      SELECT * FROM ip_port_ranges
      WHERE kind = ? AND enabled = 1 AND (node_id IS NULL OR node_id = ?)
      ORDER BY node_id IS NULL, first_port`, [k, nodeId || null]); // node-specific ranges first
    if (!ranges.length) return null;
    const taken = await dbAll(db, `
      SELECT host_port FROM ip_port_allocations
      WHERE status != 'released' AND node_id = ?`, [nodeId || null]);
    const takenSet = new Set(taken.map((r) => r.host_port));
    for (const p of (used || [])) takenSet.add(p);

    for (const range of ranges) {
      for (let port = range.first_port; port <= range.last_port; port++) {
        if (takenSet.has(port)) continue;
        if (typeof probe === 'function' && !(await probe(port))) continue;
        try {
          const ins = await dbRun(db, `INSERT INTO ip_port_allocations (kind, node_id, host_port, status) VALUES (?, ?, ?, 'reserved')`,
            [k, nodeId || null, port]);
          return { kind: k, port, allocId: ins.lastID, rangeId: range.id, nodeId: nodeId || null };
        } catch (e) {
          if (String(e.message || '').includes('UNIQUE constraint failed')) continue; // raced - next port
          throw e;
        }
      }
    }
    return null; // ranges exist but are exhausted -> caller falls back to legacy scan
  }

  /** Bind a port reservation to the new VM row. */
  async function commitPortReservation(reservation, vmId) {
    if (!reservation || !reservation.allocId) return { committed: false };
    await dbRun(db, `UPDATE ip_port_allocations SET status = 'allocated', vm_id = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND status = 'reserved'`, [vmId, reservation.allocId]);
    return { committed: true };
  }

  /** The node adjusted the SSH port - keep the allocation record honest. */
  async function retargetPortReservation(reservation, newPort) {
    if (!reservation || !reservation.allocId) return { retargeted: false };
    await dbRun(db, `UPDATE ip_port_allocations SET host_port = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
      [parseInt(newPort, 10), reservation.allocId]).catch(() => {});
    return { retargeted: true };
  }

  /** Give a port reservation back (create failed before the row existed). */
  async function releasePortReservation(reservation) {
    if (!reservation || !reservation.allocId) return { released: false };
    await dbRun(db, `UPDATE ip_port_allocations SET status = 'released', updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND status = 'reserved' AND vm_id IS NULL`, [reservation.allocId]);
    return { released: true };
  }

  /**
   * Release EVERYTHING a VM holds (delete flow, failed-create cleanup).
   * Always safe to call - a VM with no IPAM resources is a no-op.
   */
  async function releaseByVm(vmId) {
    const a = await dbRun(db, `UPDATE ip_pool_addresses SET status = 'available', vm_id = NULL, notes = NULL, updated_at = CURRENT_TIMESTAMP
      WHERE vm_id = ? AND status != 'available'`, [vmId]);
    const p = await dbRun(db, `UPDATE ip_port_allocations SET status = 'released', vm_id = NULL, updated_at = CURRENT_TIMESTAMP
      WHERE vm_id = ? AND status != 'released'`, [vmId]);
    return { addresses: a.changes, ports: p.changes };
  }

  return {
    ensureSchema, overview,
    createPool, setPoolEnabled, deletePool,
    addAddresses, listAddresses, reserveAddress, releaseAddress,
    addPortRange, deletePortRange, listPortAllocations,
    reserveDedicatedForCreate, commitDedicatedReservation, releaseDedicatedReservation,
    pickPortFromRange, commitPortReservation, retargetPortReservation, releasePortReservation,
    releaseByVm, expandCidr,
  };
};
