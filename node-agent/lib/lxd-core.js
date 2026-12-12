// =====================================================================
// VNM — LXD container core (shared: panel Local Node + node agent)
// ---------------------------------------------------------------------
// Real LXD (daemon-based) container operations. LXD is a DIFFERENT
// engine from classic LXC (see lxc-core.js): containers/images/storage
// are managed by the lxd daemon through its `lxc` client CLI, resource
// limits are instance config keys, networking comes from the default
// lxdbr0 bridge (DHCP), and port-forwards are NAT proxy DEVICES stored
// in the instance config (no hand-rolled iptables rules to lose).
//
// Honest-IP rule (same as everywhere in VNM): the container's IPv4 is
// only ever read back from what LXD itself reports
// (`lxc list --format json` state.network). Nothing is invented; if
// the address is not there yet, callers show "not assigned yet".
//
// Required identically by:
//   - lxd.js (panel side, Local Node dispatch)
//   - node-agent/agent.js (remote nodes, lxd.* actions)
//
// Everything runs through execFile with ARGV arrays - never shell
// strings. Names are validated to /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/
// before any command is built. The `lxc` binary resolved is LXD's
// client (never the classic-lxc `lxc-create` family - presence of the
// daemon is verified with `lxc version` before anything else).
// =====================================================================

const { execFile } = require('child_process');

const NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/;
const DEV_RE = /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,29}$/;

// ---------------------------------------------------------------------
// Small helpers (mirrors lxc-core.js)
// ---------------------------------------------------------------------
function run(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: opts.timeoutMs || 15000, maxBuffer: 8 * 1024 * 1024, env: process.env }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : (err.killed ? 124 : 1)) : 0, stdout: String(stdout || ''), stderr: String(stderr || ''), err });
    });
  });
}

function binaryAvailable(name) {
  const which = process.platform === 'win32' ? 'where' : 'which';
  return new Promise((resolve) => {
    execFile(which, [name], { timeout: 3000 }, (err, out) => resolve(!err && String(out || '').trim().length > 0));
  });
}

function isRoot() {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

function httpError(status, message, code) {
  const e = new Error(message);
  e.httpStatus = status; e.code = code;
  return e;
}

function safeName(name) {
  const n = String(name || '').trim();
  if (!NAME_RE.test(n)) throw httpError(400, `Invalid container name: ${n}`, 'INVALID_NAME');
  return n;
}

// ---------------------------------------------------------------------
// Curated image catalog for `lxc init <image> <name>`.
// The images: remote is the public image server; /amd64 pinned so a
// node with a different default architecture gets a predictable image.
// The agent/panel validates the key against this list before use.
// ---------------------------------------------------------------------
const LXD_IMAGES = {
  'ubuntu-24.04':  { image: 'images:ubuntu/24.04/amd64',    label: 'Ubuntu 24.04 LTS (Noble)' },
  'ubuntu-22.04':  { image: 'images:ubuntu/22.04/amd64',    label: 'Ubuntu 22.04 LTS (Jammy)' },
  'ubuntu-20.04':  { image: 'images:ubuntu/20.04/amd64',    label: 'Ubuntu 20.04 LTS (Focal)' },
  'debian-12':     { image: 'images:debian/12/amd64',       label: 'Debian 12 (Bookworm)' },
  'debian-11':     { image: 'images:debian/11/amd64',       label: 'Debian 11 (Bullseye)' },
  'alpine-3.20':   { image: 'images:alpine/3.20/amd64',     label: 'Alpine Linux 3.20' },
  'alpine-3.19':   { image: 'images:alpine/3.19/amd64',     label: 'Alpine Linux 3.19' },
  'centos-9':      { image: 'images:centos/9-Stream/amd64', label: 'CentOS 9 Stream' },
  'rockylinux-9':  { image: 'images:rockylinux/9/amd64',    label: 'Rocky Linux 9' },
  'archlinux':     { image: 'images:archlinux/amd64',       label: 'Arch Linux (current)' },
};

// ---------------------------------------------------------------------
// Capability detection — LXD answers only when the daemon is up.
// ---------------------------------------------------------------------
let _capCache = null;
let _capCacheAt = 0;

async function capabilities({ refresh = false } = {}) {
  if (!refresh && _capCache && Date.now() - _capCacheAt < 30000) return _capCache;

  const hasLxcClient = await binaryAvailable('lxc');
  let lxdAvailable = false, lxdVersion = null, storagePools = [];
  if (hasLxcClient) {
    const v = await run('lxc', ['version'], { timeoutMs: 8000 });
    if (v.code === 0) {
      lxdAvailable = true;
      const m = /client version:\s*(\S+)/i.exec(v.stdout) || /(\d+\.\d+[^\s]*)/i.exec(v.stdout);
      lxdVersion = m ? m[1] : v.stdout.trim().split('\n')[0];
      // Storage pools (real, from the daemon)
      const sp = await run('lxc', ['storage', 'list', '--format', 'json'], { timeoutMs: 8000 });
      if (sp.code === 0) {
        try {
          storagePools = (JSON.parse(sp.stdout) || []).map((p) => ({ name: p.name, driver: p.driver, used: p.used_by ? p.used_by.length : 0 }));
        } catch (e) { storagePools = []; }
      }
    }
  }

  const caps = {
    lxdAvailable, lxdVersion, storagePools,
    hasLxcClient,
    root: isRoot(),
    // LXD needs no bridge preparation from us: the lxdbr0 bridge (with
    // its own DHCP + NAT) is created by the daemon itself.
    lxdReady: lxdAvailable,
    // kept for parity with the lxc-core caps shape so UI code can use
    // either without branching on missing fields
    lxcAvailable: false, qemuAvailable: await binaryAvailable('qemu-system-x86_64'),
    kvmDevicePresent: false,
  };
  _capCache = caps; _capCacheAt = Date.now();
  return caps;
}

// ---------------------------------------------------------------------
// `lxc list --format json` parsing → the same info shape lxc-core
// produces: { name, state, ips[], ipv4, pid }
// ---------------------------------------------------------------------
function stateFromStatus(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'running') return 'running';
  if (s.includes('frozen')) return 'frozen';
  if (s === 'stopped') return 'stopped';
  return s || 'unknown';
}

function parseListEntry(entry) {
  const info = { name: entry.name, state: stateFromStatus(entry.status), ips: [], pid: entry.state && entry.state.pid ? entry.state.pid : null, ipv4: null };
  const net = entry.state && entry.state.network ? entry.state.network : {};
  for (const nic of Object.values(net)) {
    for (const addr of (nic.addresses || [])) {
      if (addr.family === 'inet' && addr.address && !info.ips.includes(addr.address)) info.ips.push(addr.address);
    }
  }
  // Prefer the eth0 / first non-loopback address as THE ipv4
  info.ipv4 = info.ips.find((a) => a !== '127.0.0.1') || info.ips[0] || null;
  return info;
}

async function listRaw(name = null) {
  const args = ['list', '--format', 'json'];
  if (name) args.unshift(safeName(name));
  const r = await run('lxc', args, { timeoutMs: 20000 });
  if (r.code !== 0) {
    throw httpError(500, `lxc list failed: ${(r.stderr || r.stdout).trim().slice(0, 200)}`, 'LXD_FAILED');
  }
  try { return JSON.parse(r.stdout) || []; }
  catch (e) { throw httpError(500, `lxc list returned unparsable output: ${e.message}`, 'LXD_BAD_OUTPUT'); }
}

async function inspectContainer(name) {
  const n = safeName(name);
  const rows = await listRaw(n).catch((e) => { throw e; });
  const entry = rows.find((r) => r.name === n);
  if (!entry) return { name: n, state: 'missing', ips: [], pid: null, ipv4: null };
  return parseListEntry(entry);
}

async function listContainers() {
  const rows = await listRaw();
  return rows.map(parseListEntry);
}

// Wait until LXD reports an IPv4 for the instance (DHCP on lxdbr0), so
// the panel can set up the SSH proxy device right away. Honest: gives
// up after the timeout and reports no address (never invents one).
async function waitForIpv4(name, timeoutMs = 45000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const info = await inspectContainer(name).catch(() => null);
    if (info && info.ipv4) return info.ipv4;
    await new Promise((r) => setTimeout(r, 2000));
  }
  return null;
}

// ---------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------
const _inFlight = new Set();

async function createContainer(spec) {
  const caps = await capabilities();
  if (!caps.lxdAvailable) {
    throw httpError(503, 'LXD is not available on this node (no `lxc` client or the lxd daemon is not running). Install: apt install lxd (or snap install lxd), then `lxd init`', 'LXD_UNAVAILABLE');
  }

  const name = safeName(spec.containerName);
  if (_inFlight.has(name)) throw httpError(409, `Container "${name}" is already being provisioned on this node`, 'IN_FLIGHT');
  _inFlight.add(name);
  try {
    // Start clean — never silently adopt an existing instance
    const existing = await inspectContainer(name).catch(() => ({ state: 'missing' }));
    if (existing.state !== 'missing') {
      throw httpError(409, `Container "${name}" already exists on this node (${existing.state})`, 'EXISTS');
    }

    // Image from the curated catalog (validated on both sides)
    const imageSpec = LXD_IMAGES[String(spec.image || spec.template || '')];
    if (!imageSpec) throw httpError(400, `Unknown LXD image key: ${spec.image || spec.template}`, 'BAD_IMAGE');
    // The image string is rebuilt from catalog data only - spec.image
    // never reaches the command line unvalidated.
    const image = imageSpec.image;

    // 1. init (downloads the image on first use - can take a while)
    const initRes = await run('lxc', ['init', image, name], { timeoutMs: 600000 });
    if (initRes.code !== 0) {
      throw httpError(500, `lxc init failed: ${(initRes.stderr || initRes.stdout).trim().slice(0, 400)}`, 'CREATE_FAILED');
    }

    // 2. resource limits (instance config keys - real cgroup limits)
    const cores = Math.max(1, parseInt(spec.cpuCores || 1, 10) || 1);
    const ramMb = Math.max(64, parseInt(spec.ramMb || 256, 10) || 256);
    await run('lxc', ['config', 'set', name, 'limits.cpu', String(cores)], { timeoutMs: 15000 });
    await run('lxc', ['config', 'set', name, 'limits.memory', `${ramMb}MiB`], { timeoutMs: 15000 });
    if (spec.hostname) {
      const cleanHost = String(spec.hostname).replace(/[^a-zA-Z0-9.-]/g, '').slice(0, 63);
      if (cleanHost) await run('lxc', ['config', 'set', name, 'cloud-init.user-data', `#cloud-config\nhostname: ${cleanHost}\n`], { timeoutMs: 15000 }).catch(() => undefined);
    }
    // boot.autostart mirrors the LXC engine's behavior
    await run('lxc', ['config', 'set', name, 'boot.autostart', spec.autostart === false ? 'false' : 'true'], { timeoutMs: 15000 }).catch(() => undefined);

    // 3. start
    let startupWarning = null;
    const startRes = await run('lxc', ['start', name], { timeoutMs: 120000 });
    if (startRes.code !== 0) {
      startupWarning = `Container created (status: stopped), but automatic startup failed: ${(startRes.stderr || startRes.stdout).trim().slice(0, 300)}`;
    }

    // 4. wait for the DHCP address (honest: may stay null)
    let info = await inspectContainer(name);
    if (info.state === 'running' && !info.ipv4) {
      info.ipv4 = await waitForIpv4(name);
      if (info.ipv4) info.ips = [info.ipv4];
    }

    // 5. root password + SSH key via exec (container must be running)
    if (spec.rootPassword && info.state === 'running') {
      await setRootPassword(name, spec.rootPassword).catch((e) => {
        if (!startupWarning) startupWarning = `Root password could not be set: ${e.message}`;
      });
    }
    if (spec.sshPublicKey && info.state === 'running') {
      await injectSshPublicKey(name, spec.sshPublicKey).catch((e) => {
        if (!startupWarning) startupWarning = `SSH key could not be injected: ${e.message}`;
      });
    }

    info.startupWarning = startupWarning;
    info.managedNetwork = { engine: 'lxd', bridge: 'lxdbr0 (managed by the lxd daemon)', ipv4: info.ipv4 };
    return info;
  } finally {
    _inFlight.delete(name);
  }
}

async function startContainer(name) {
  const n = safeName(name);
  const r = await run('lxc', ['start', n], { timeoutMs: 60000 });
  if (r.code !== 0 && !/already running/i.test(r.stderr || '')) {
    throw httpError(500, `lxc start failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'START_FAILED');
  }
  return inspectContainer(n);
}

async function stopContainer(name, force = false) {
  const n = safeName(name);
  const args = ['stop', n];
  if (force) args.push('--force');
  const r = await run('lxc', args, { timeoutMs: 60000 });
  if (r.code !== 0 && !/not running/i.test(r.stderr || '')) {
    throw httpError(500, `lxc stop failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'STOP_FAILED');
  }
  return inspectContainer(n);
}

async function restartContainer(name) {
  const n = safeName(name);
  const r = await run('lxc', ['restart', n], { timeoutMs: 90000 });
  if (r.code !== 0 && !/not running/i.test(r.stderr || '')) {
    throw httpError(500, `lxc restart failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'RESTART_FAILED');
  }
  return inspectContainer(n);
}

async function destroyContainer(name) {
  const n = safeName(name);
  await run('lxc', ['stop', n, '--force'], { timeoutMs: 60000 }).catch(() => undefined);
  const r = await run('lxc', ['delete', n, '--force'], { timeoutMs: 120000 });
  if (r.code !== 0) {
    throw httpError(500, `lxc delete failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'DESTROY_FAILED');
  }
  return { destroyed: n };
}

// ---------------------------------------------------------------------
// Guest actions via `lxc exec`
// ---------------------------------------------------------------------
const { spawn } = require('child_process');

async function setRootPassword(name, password) {
  const n = safeName(name);
  const info = await inspectContainer(n);
  if (info.state !== 'running') throw httpError(409, `Container "${n}" is not running (state: ${info.state}) - start it first`, 'NOT_RUNNING');
  return new Promise((resolve, reject) => {
    const p = spawn('lxc', ['exec', n, '--', 'chpasswd'], { stdio: ['pipe', 'ignore', 'pipe'] });
    let err = '';
    p.stderr.on('data', (d) => { err += d.toString(); });
    p.stdin.write(`root:${String(password || '')}\n`);
    p.stdin.end();
    p.on('error', (e) => reject(httpError(500, `lxc exec failed: ${e.message}`, 'EXEC_FAILED')));
    p.on('close', (code) => code === 0 ? resolve({ success: true }) : reject(httpError(500, `chpasswd failed: ${err.trim().slice(0, 200)}`, 'CHPASSWD_FAILED')));
  });
}

async function execInContainer(name, argv, timeoutMs = 30000) {
  const n = safeName(name);
  if (!Array.isArray(argv) || !argv.every((a) => typeof a === 'string')) {
    throw httpError(400, 'Command must be an argv array of strings', 'INVALID_ARGV');
  }
  const r = await run('lxc', ['exec', n, '--', ...argv], { timeoutMs });
  return { code: r.code, stdout: r.stdout, stderr: r.stderr };
}

async function injectSshPublicKey(name, publicKey) {
  const key = String(publicKey || '').trim();
  if (!/^(ssh-(rsa|ed25519)|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]+(\s+\S+)?$/.test(key)) {
    throw httpError(400, 'Not a valid SSH public key', 'INVALID_KEY');
  }
  await execInContainer(name, ['mkdir', '-p', '/root/.ssh']);
  await execInContainer(name, ['chmod', '700', '/root/.ssh']);
  await execInContainer(name, ['sh', '-c', `echo '${key.replace(/'/g, '')}' >> /root/.ssh/authorized_keys`]);
  await execInContainer(name, ['chmod', '600', '/root/.ssh/authorized_keys']);
  return { success: true };
}

// ---------------------------------------------------------------------
// Port forwards — REAL LXD proxy devices (stored in the instance
// config, applied by the daemon, survive reboots and node restarts;
// no iptables rules to lose). Device name derives from the host port
// so the exact device can be removed later.
//
//   listen=tcp:0.0.0.0:<hostPort>  → daemon binds on all host addresses
//   connect=tcp:127.0.0.1:<guestPort> → resolved inside the container
//                                    network namespace by forkproxy
// ---------------------------------------------------------------------
function deviceNameFor(hostPort, protocol) {
  const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
  const dev = `vnm-${proto}-${parseInt(hostPort, 10)}`;
  if (!DEV_RE.test(dev)) throw httpError(400, `Invalid proxy device name: ${dev}`, 'BAD_DEVICE');
  return dev;
}

async function addPortForward(name, { hostPort, guestPort, protocol = 'tcp', guestIp = null }) {
  const n = safeName(name);
  const hp = parseInt(hostPort, 10), gp = parseInt(guestPort, 10);
  const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
  if (!(hp >= 1024 && hp <= 65535)) throw httpError(400, `Host port must be 1024-65535 (got ${hp})`, 'BAD_PORT');
  if (!(gp >= 1 && gp <= 65535)) throw httpError(400, `Guest port must be 1-65535 (got ${gp})`, 'BAD_PORT');
  if (guestIp) {
    // With nat=false the connect address is container-namespace
    // loopback; an explicit guest IP is only meaningful for nat mode.
    // We accept it and use nat=true (daemon-managed DNAT) when given.
    const r = await run('lxc', ['config', 'device', 'add', n, deviceNameFor(hp, proto), 'proxy',
      `listen=${proto}:0.0.0.0:${hp}`, `connect=${proto}:${guestIp}:${gp}`, 'nat=true'], { timeoutMs: 20000 });
    if (r.code !== 0) throw httpError(500, `lxc proxy device add failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'PROXY_FAILED');
    return { success: true, hostPort: hp, guestPort: gp, protocol: proto, guestIp, nat: true };
  }
  const r = await run('lxc', ['config', 'device', 'add', n, deviceNameFor(hp, proto), 'proxy',
    `listen=${proto}:0.0.0.0:${hp}`, `connect=${proto}:127.0.0.1:${gp}`], { timeoutMs: 20000 });
  if (r.code !== 0) throw httpError(500, `lxc proxy device add failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'PROXY_FAILED');
  return { success: true, hostPort: hp, guestPort: gp, protocol: proto, nat: false };
}

async function removePortForward(name, { hostPort, guestPort, protocol = 'tcp' }) {
  const n = safeName(name);
  const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
  const live = await listPortForwards(n);
  const match = live.find((f) => f.hostPort === parseInt(hostPort, 10) && f.protocol === proto && (guestPort ? f.guestPort === parseInt(guestPort, 10) : true));
  if (!match) return { success: true, removed: 0 };
  const r = await run('lxc', ['config', 'device', 'remove', n, match.device], { timeoutMs: 20000 });
  if (r.code !== 0) throw httpError(500, `lxc proxy device remove failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'PROXY_FAILED');
  return { success: true, removed: 1 };
}

async function removeAllPortForwards(name) {
  const n = safeName(name);
  const live = await listPortForwards(n);
  for (const f of live) {
    await run('lxc', ['config', 'device', 'remove', n, f.device], { timeoutMs: 20000 }).catch(() => undefined);
  }
  return { removed: live.length };
}

// Live forwards read straight from the instance config: every vnm-*
// proxy device with its parsed listen/connect values.
async function listPortForwards(name) {
  const n = safeName(name);
  const r = await run('lxc', ['config', 'device', 'list', n, '--format', 'json'], { timeoutMs: 15000 });
  if (r.code !== 0) return [];
  let devices = [];
  try { devices = JSON.parse(r.stdout) || []; } catch (e) { return []; }
  const out = [];
  for (const d of devices) {
    if (!String(d.name || '').startsWith('vnm-')) continue;
    const listen = await run('lxc', ['config', 'device', 'get', n, d.name, 'listen'], { timeoutMs: 10000 });
    const connect = await run('lxc', ['config', 'device', 'get', n, d.name, 'connect'], { timeoutMs: 10000 });
    if (listen.code !== 0 || connect.code !== 0) continue;
    const lm = /^(\w+):(\S+):(\d+)$/.exec(String(listen.stdout).trim());
    const cm = /^(\w+):(\S+):(\d+)$/.exec(String(connect.stdout).trim());
    if (!lm || !cm) continue;
    out.push({ device: d.name, protocol: lm[1], hostPort: parseInt(lm[3], 10), guestIp: cm[2], guestPort: parseInt(cm[3], 10) });
  }
  return out;
}

module.exports = {
  capabilities, listContainers, inspectContainer, createContainer,
  startContainer, stopContainer, restartContainer, destroyContainer,
  setRootPassword, injectSshPublicKey, execInContainer,
  addPortForward, removePortForward, removeAllPortForwards, listPortForwards,
  waitForIpv4, safeName, LXD_IMAGES,
};
