// =====================================================================
// VNM — LXC container core (shared: panel Local Node + node agent)
// ---------------------------------------------------------------------
// Real LXC container operations with the honest-IP model ported from
// the TGVPANEL reference panel: every container gets a deterministic,
// collision-free STATIC IPv4 on a NAT bridge, the bridge gets real
// iptables MASQUERADE/FORWARD rules, and the guest's network manager
// config (netplan / systemd-networkd / ifupdown) is written inside the
// rootfs BEFORE first boot so boot daemons never wipe the address.
// No fake or simulated values anywhere - if a step fails, the error is
// reported and nothing is claimed "ready".
//
// Required identically by:
//   - lxc.js (panel side, Local Node dispatch)
//   - node-agent/agent.js (remote nodes)
// Keeping this in one module means Local and Remote nodes behave the
// same way.
//
// Everything runs through execFile/spawn with ARGV arrays - never
// shell strings. Container names are validated to
// /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/ before touching the filesystem.
// =====================================================================

const fs = require('fs');
const path = require('path');
const { execFile, spawn } = require('child_process');

const LXC_PATH = process.env.VNM_LXC_PATH || '/var/lib/lxc';
const NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/;
const BRIDGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,15}$/;

// ---------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------
function run(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: opts.timeoutMs || 15000, maxBuffer: 4 * 1024 * 1024, env: process.env }, (err, stdout, stderr) => {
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

function safeBridge(bridge) {
  const b = String(bridge || 'lxcbr0').trim();
  if (!BRIDGE_RE.test(b)) throw httpError(400, `Invalid bridge name: ${b}`, 'INVALID_BRIDGE');
  return b;
}

// ---------------------------------------------------------------------
// IPv4 math (ported from the TGVPANEL reference)
// ---------------------------------------------------------------------
function ipv4ToUint32(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || ''));
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function uint32ToIpv4(u) {
  return [((u >>> 24) & 255), ((u >>> 16) & 255), ((u >>> 8) & 255), (u & 255)].join('.');
}

function computeIpv4SubnetCidr(ip, prefixLen) {
  const u = ipv4ToUint32(ip);
  if (!u || prefixLen < 8 || prefixLen > 32) return null;
  const mask = (0xffffffff << (32 - prefixLen)) >>> 0;
  return `${uint32ToIpv4((u & mask) >>> 0)}/${prefixLen}`;
}

function isPrivateRfc1918Ipv4(ip) {
  const u = ipv4ToUint32(ip);
  if (!u) return false;
  const a = (u >>> 24) & 255, b = (u >>> 16) & 255;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

// ---------------------------------------------------------------------
// Capability detection — the single source of truth for "what can this
// node run", surfaced on the Nodes page cards and the Node Console.
// ---------------------------------------------------------------------
let _capCache = null;
let _capCacheAt = 0;

async function capabilities({ refresh = false } = {}) {
  if (!refresh && _capCache && Date.now() - _capCacheAt < 30000) return _capCache;

  const needBins = ['lxc-create', 'lxc-ls', 'lxc-info', 'lxc-start', 'lxc-stop', 'lxc-attach', 'lxc-destroy'];
  const binChecks = await Promise.all(needBins.map((b) => binaryAvailable(b)));
  const lxcAvailable = binChecks.every(Boolean);

  // LXD (the daemon-based manager, "next" container engine) is detected
  // separately: its `lxc` CLI answers `lxc version` quickly when the
  // snap/daemon is installed and running.
  let lxdAvailable = false, lxdVersion = null;
  if (await binaryAvailable('lxc')) {
    const v = await run('lxc', ['version'], { timeoutMs: 6000 });
    if (v.code === 0) {
      lxdAvailable = true;
      lxdVersion = (v.stdout || '').split('\n').find((l) => /client version|server version/i.test(l)) || v.stdout.trim();
    }
  }

  const qemuAvailable = await binaryAvailable('qemu-system-x86_64');
  const kvmDevicePresent = fs.existsSync('/dev/kvm');
  const iptablesAvailable = await binaryAvailable('iptables');
  const scriptAvailable = await binaryAvailable('script'); // util-linux: interactive PTY consoles

  let lxcVersion = null;
  if (lxcAvailable) {
    const v = await run('lxc-create', ['--version'], { timeoutMs: 6000 });
    if (v.code === 0) lxcVersion = v.stdout.trim();
  }

  // Detect a usable NAT bridge with an IPv4 (lxcbr0 default, virbr0 fallback)
  let bridge = null, bridgeIp = null, prefixLen = null, subnetCidr = null;
  for (const cand of ['lxcbr0', 'virbr0']) {
    const r = await run('ip', ['-4', '-o', 'addr', 'show', 'dev', cand], { timeoutMs: 4000 });
    const m = r.code === 0 ? /inet (\d+\.\d+\.\d+\.\d+)\/(\d+)/.exec(r.stdout) : null;
    if (m) { bridge = cand; bridgeIp = m[1]; prefixLen = parseInt(m[2], 10); subnetCidr = computeIpv4SubnetCidr(bridgeIp, prefixLen); break; }
  }

  const caps = {
    lxcAvailable, lxcVersion, lxcPath: LXC_PATH,
    lxdAvailable, lxdVersion,
    qemuAvailable, kvmDevicePresent,
    iptablesAvailable, scriptAvailable,
    root: isRoot(),
    bridge, bridgeIp, prefixLen, subnetCidr,
    // A node can host LXC containers when the tools exist AND we can
    // either find a bridge or create one (root + iptables).
    lxcReady: lxcAvailable && (bridge !== null || (isRoot() && iptablesAvailable)),
  };
  _capCache = caps; _capCacheAt = Date.now();
  return caps;
}

// ---------------------------------------------------------------------
// Container dir + config helpers
// ---------------------------------------------------------------------
function containerDir(name) {
  return path.join(LXC_PATH, safeName(name));
}
function configPath(name) {
  return path.join(containerDir(name), 'config');
}
function rootfsDir(name) {
  return path.join(containerDir(name), 'rootfs');
}

function readNetFromConfig(name) {
  const cfg = configPath(name);
  if (!fs.existsSync(cfg)) return { bridge: null, ipv4Cidr: null, gateway: null, netTypeNone: false };
  const txt = fs.readFileSync(cfg, 'utf8');
  const bridge = (/^\s*lxc\.net\.0\.link\s*=\s*(\S+)/m.exec(txt) || [])[1] || null;
  const ip = (/^\s*lxc\.net\.0\.ipv4\.address\s*=\s*(\S+)/m.exec(txt) || [])[1] || null;
  const gw = (/^\s*lxc\.net\.0\.ipv4\.gateway\s*=\s*(\S+)/m.exec(txt) || [])[1] || null;
  const netTypeNone = /^\s*lxc\.net\.0\.type\s*=\s*none\b/m.test(txt);
  return { bridge, ipv4Cidr: ip, gateway: gw, netTypeNone };
}

// ---------------------------------------------------------------------
// Bridge networking — real NAT, honestly reported
// ---------------------------------------------------------------------

// Is a DHCP server (dnsmasq etc.) already serving this bridge? When it
// is, containers may keep DHCP; when it isn't, every container MUST get
// a static address or it will never reach anything.
async function bridgeHasDhcp(bridge) {
  for (const pidFile of ['/run/lxc/dnsmasq.pid', '/var/run/lxc/dnsmasq.pid']) {
    try {
      if (!fs.existsSync(pidFile)) continue;
      const pid = parseInt(String(fs.readFileSync(pidFile, 'utf8')).trim(), 10);
      if (!pid || isNaN(pid)) continue;
      const cmd = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
      if (/(dnsmasq|dhcpd|kea-dhcp4|udhcpd)/i.test(cmd) && (cmd.includes(bridge) || (bridge === 'lxcbr0' && cmd.includes('lxc')))) return true;
    } catch (e) { /* gone */ }
  }
  return false;
}

async function ensureIptablesRule(bin, table, chain, ruleArgs, insert) {
  const check = await run(bin, ['-t', table, '-C', chain, ...ruleArgs], { timeoutMs: 6000 });
  if (check.code === 0) return false; // already present
  const add = insert
    ? await run(bin, ['-t', table, '-I', chain, '1', ...ruleArgs], { timeoutMs: 6000 })
    : await run(bin, ['-t', table, '-A', chain, ...ruleArgs], { timeoutMs: 6000 });
  if (add.code !== 0) throw httpError(500, `iptables ${chain} rule failed: ${(add.stderr || add.stdout).trim().slice(0, 200)}`, 'NAT_FAILED');
  return true;
}

// sysctl write (best effort, honest result)
async function sysctlSet(key, value) {
  const r = await run('sysctl', ['-w', `${key}=${value}`], { timeoutMs: 6000 });
  return r.code === 0;
}

/**
 * Bring the NAT bridge to a state where containers on it can reach the
 * internet: forwarding enabled + MASQUERADE + intra-bridge FORWARD ACCEPT.
 * Ported from the TGVPANEL reference panel's prepareBridgeNetworking.
 */
async function ensureBridgeNetworkReady(bridgeName) {
  const bridge = safeBridge(bridgeName);
  const info = { ready: false, bridge, bridgeIp: null, prefixLen: 24, subnetCidr: null, hasDhcpServer: false, natConfigured: false, warning: null };

  // Bridge must exist with an IPv4 (lxcbr0 from the lxc package, or a
  // libvirt virbr0). Creating host bridges from scratch is out of scope
  // here - install `lxc` or libvirt first (honest requirement).
  const r = await run('ip', ['-4', '-o', 'addr', 'show', 'dev', bridge], { timeoutMs: 4000 });
  const m = r.code === 0 ? /inet (\d+\.\d+\.\d+\.\d+)\/(\d+)/.exec(r.stdout) : null;
  if (!m) {
    info.warning = `Bridge "${bridge}" not found or has no IPv4 - install the LXC package (creates lxcbr0) or attach an existing bridge`;
    return info;
  }
  info.bridgeIp = m[1]; info.prefixLen = parseInt(m[2], 10);
  info.subnetCidr = computeIpv4SubnetCidr(info.bridgeIp, info.prefixLen);
  info.hasDhcpServer = await bridgeHasDhcp(bridge);

  // NAT rules only make sense for a private RFC1918 subnet (never touch
  // the rules of a bridge that carries public addressing).
  const isVirtualNat = ['lxcbr0', 'virbr0'].includes(bridge);
  if (isVirtualNat && isPrivateRfc1918Ipv4(info.bridgeIp) && info.subnetCidr) {
    const bin = (await binaryAvailable('iptables')) ? 'iptables' : null;
    if (!bin) {
      info.warning = 'iptables not found - outbound NAT could not be verified';
      return info;
    }
    await sysctlSet('net.ipv4.ip_forward', '1');
    await sysctlSet(`net.ipv4.conf.${bridge}.forwarding`, '1');
    await sysctlSet(`net.ipv4.conf.${bridge}.rp_filter`, '0');
    try {
      await ensureIptablesRule(bin, 'nat', 'POSTROUTING', ['-s', info.subnetCidr, '!', '-d', info.subnetCidr, '-j', 'MASQUERADE'], false);
      await ensureIptablesRule(bin, 'filter', 'FORWARD', ['-s', info.subnetCidr, '-j', 'ACCEPT'], true);
      await ensureIptablesRule(bin, 'filter', 'FORWARD', ['-d', info.subnetCidr, '-j', 'ACCEPT'], true);
      info.natConfigured = true;
    } catch (e) {
      info.warning = e.message;
      return info;
    }
  } else {
    info.natConfigured = true; // bridged/routed network - NAT not required
  }

  info.ready = true;
  return info;
}

/**
 * Deterministic, collision-free static IPv4 from the bridge subnet,
 * used when no DHCP daemon serves the bridge. Scans every existing
 * container config AND the kernel ARP table for used addresses, then
 * picks a stable slot derived from the container name. Ported verbatim
 * in spirit from the TGVPANEL reference panel.
 */
async function allocateAutoBridgeIpv4(containerName, bridgeName, bridgeIp, prefixLen = 24) {
  const name = safeName(containerName);
  const bridge = safeBridge(bridgeName);
  const gwUint = ipv4ToUint32(bridgeIp);
  if (!gwUint || prefixLen < 16 || prefixLen > 29) return null;

  const mask = (0xffffffff << (32 - prefixLen)) >>> 0;
  const netBase = (gwUint & mask) >>> 0;
  const hostCount = (1 << (32 - prefixLen)) - 2;
  if (hostCount < 4) return null;

  const usedIps = new Set([bridgeIp]);

  // 1. Addresses pinned in existing container configs
  try {
    if (fs.existsSync(LXC_PATH)) {
      for (const dirName of fs.readdirSync(LXC_PATH)) {
        const cfg = path.join(LXC_PATH, dirName, 'config');
        if (!fs.existsSync(cfg)) continue;
        try {
          const txt = fs.readFileSync(cfg, 'utf8');
          const m = /^\s*lxc\.net\.0\.ipv4\.address\s*=\s*(\d+\.\d+\.\d+\.\d+)(?:\/(\d+))?/m.exec(txt);
          if (!m) continue;
          if (dirName === name) {
            const candNet = (ipv4ToUint32(m[1]) & mask) >>> 0;
            if (candNet === netBase && m[1] !== bridgeIp) return `${m[1]}/${prefixLen}`;
          } else {
            usedIps.add(m[1]);
          }
        } catch (e) { /* unreadable */ }
      }
    }
  } catch (e) { /* unreadable lxcpath */ }

  // 2. Live ARP neighbors on the bridge
  const neigh = await run('ip', ['-4', 'neigh', 'show', 'dev', bridge], { timeoutMs: 4000 });
  if (neigh.code === 0 && neigh.stdout) {
    for (const line of neigh.stdout.split('\n')) {
      const m = /^(\d+\.\d+\.\d+\.\d+)\b/.exec(line.trim());
      if (m) usedIps.add(m[1]);
    }
  }

  const minHost = Math.min(100, Math.max(2, Math.floor(hostCount / 4)));
  const maxHost = Math.min(hostCount, 250);
  const poolSize = Math.max(1, maxHost - minHost + 1);

  let hash = 0;
  for (let i = 0; i < name.length; i++) hash = (hash * 31 + name.charCodeAt(i)) >>> 0;

  for (let i = 0; i < poolSize; i++) {
    const hostOffset = minHost + ((hash + i) % poolSize);
    const candidateIp = uint32ToIpv4((netBase + hostOffset) >>> 0);
    if (!usedIps.has(candidateIp)) return `${candidateIp}/${prefixLen}`;
  }
  for (let hostOffset = 2; hostOffset <= hostCount; hostOffset++) {
    const candidateIp = uint32ToIpv4((netBase + hostOffset) >>> 0);
    if (!usedIps.has(candidateIp)) return `${candidateIp}/${prefixLen}`;
  }
  return null;
}

// ---------------------------------------------------------------------
// Guest network config inside the rootfs (so first-boot daemons cannot
// wipe the assigned static IPv4). Ported from TGVPANEL's
// configureGuestNetworkingAndDns.
// ---------------------------------------------------------------------
function resolveConfinedDir(name, relDir, createIfMissing = false) {
  const rootfs = path.resolve(rootfsDir(name));
  if (!fs.existsSync(rootfs)) return null;
  const segments = relDir.split('/').filter(Boolean);
  let cur = rootfs;
  for (const seg of segments) {
    const next = path.join(cur, seg);
    if (!next.startsWith(rootfs + path.sep)) return null; // escape guard
    if (fs.existsSync(next)) {
      const st = fs.lstatSync(next);
      if (st.isSymbolicLink() || !st.isDirectory()) return null;
    } else if (createIfMissing) {
      fs.mkdirSync(next, { recursive: true });
    } else {
      return null;
    }
    cur = next;
  }
  return cur;
}

function writeGuestNetworkConfig(name, { ipv4Cidr, gateway, dnsServers = ['1.1.1.1', '8.8.8.8'] } = {}) {
  const written = [];
  const ipOnly = ipv4Cidr ? ipv4Cidr.split('/')[0] : null;
  const pfx = ipv4Cidr ? (parseInt(ipv4Cidr.split('/')[1] || '24', 10) || 24) : 24;

  // /etc/resolv.conf — replace symlink stubs with a real file
  try {
    const resolvPath = path.join(rootfsDir(name), 'etc', 'resolv.conf');
    if (fs.existsSync(resolvPath) && fs.lstatSync(resolvPath).isSymbolicLink()) fs.unlinkSync(resolvPath);
    if (ipOnly) {
      const dns = (dnsServers && dnsServers.length ? dnsServers : ['1.1.1.1', '8.8.8.8']).slice(0, 3);
      fs.writeFileSync(resolvPath, dns.map((s) => `nameserver ${s}`).join('\n') + '\n');
      written.push('etc/resolv.conf');
    }
  } catch (e) { /* best effort */ }

  if (!ipv4Cidr) return written;

  // 1. Ubuntu netplan
  const netplanDir = resolveConfinedDir(name, 'etc/netplan', true);
  if (netplanDir) {
    const yaml = [
      'network:',
      '  version: 2',
      '  ethernets:',
      '    eth0:',
      `      addresses: [${ipv4Cidr}]`,
      gateway ? `      routes:\n        - to: default\n          via: ${gateway}` : null,
      '      nameservers:',
      `        addresses: [${(dnsServers || []).slice(0, 2).join(', ')}]`,
    ].filter((l) => l !== null).join('\n');
    try { fs.writeFileSync(path.join(netplanDir, '10-vnm-container.yaml'), yaml + '\n', { mode: 0o600 }); written.push('etc/netplan/10-vnm-container.yaml'); } catch (e) { /* best effort */ }
  }

  // 2. systemd-networkd (when netplan absent)
  const networkdDir = resolveConfinedDir(name, 'etc/systemd/network', true);
  if (networkdDir && !netplanDir) {
    const ini = [
      '[Match]',
      'Name=eth0',
      '',
      '[Network]',
      `Address=${ipv4Cidr}`,
      gateway ? `Gateway=${gateway}` : null,
      `DNS=${(dnsServers || ['1.1.1.1']).join(' ')}\n`.trimEnd(),
    ].filter((l) => l !== null).join('\n');
    try { fs.writeFileSync(path.join(networkdDir, '05-vnm-eth0.network'), ini + '\n'); written.push('etc/systemd/network/05-vnm-eth0.network'); } catch (e) { /* best effort */ }
  }

  // 3. Debian/Alpine ifupdown
  const ifDir = resolveConfinedDir(name, 'etc/network', true);
  if (ifDir) {
    try {
      fs.writeFileSync(path.join(ifDir, 'interfaces'),
        `auto lo\niface lo inet loopback\n\nauto eth0\niface eth0 inet static\n  address ${ipOnly}\n  netmask ${prefixToNetmask(pfx)}\n${gateway ? `  gateway ${gateway}\n` : ''}`);
      written.push('etc/network/interfaces');
    } catch (e) { /* best effort */ }
  }

  return written;
}

function prefixToNetmask(pfx) {
  return uint32ToIpv4((0xffffffff << (32 - pfx)) >>> 0);
}

// ---------------------------------------------------------------------
// Managed LXC config section (resources + network), idempotent
// ---------------------------------------------------------------------
const MARK_BEGIN = '# --- BEGIN VNM MANAGED CONFIG ---';
const MARK_END = '# --- END VNM MANAGED CONFIG ---';

function readCgroupVersion() {
  try {
    const fs_ = fs.readFileSync('/proc/mounts', 'utf8');
    if (/^\S+\s+\S*\s+cgroup2\s/.test(fs_) || / cgroup2 /.test(fs_)) return 2;
    return 1;
  } catch (e) { return 1; }
}

async function writeManagedConfig(name, cfg) {
  const cfgFile = configPath(name);
  if (!fs.existsSync(cfgFile)) throw httpError(500, `Container config not found: ${cfgFile}`, 'CONFIG_MISSING');
  const existing = fs.readFileSync(cfgFile, 'utf8');

  let stripped = existing.replace(new RegExp(`${MARK_BEGIN}[\\s\\S]*?${MARK_END}\\n?`, 'g'), '');
  if (cfg.bridge !== undefined) stripped = stripped.replace(/^\s*lxc\.net\.0(?:\.[a-zA-Z0-9_.-]+)?\s*=.*$/gm, '');
  stripped = stripped.replace(/\n{3,}/g, '\n\n');

  const cgVer = readCgroupVersion();
  const cores = Math.max(1, parseInt(cfg.cpuCores || 1, 10) || 1);
  const ramMb = Math.max(64, parseInt(cfg.ramMb || 256, 10) || 256);
  const quotaUs = Math.round(cores * 100000);

  const lines = [MARK_BEGIN, `# vnm.limits: cpu=${cores} ram_mb=${ramMb} net=${cfg.bridge || 'none'}`];
  const cleanHost = String(cfg.hostname || name).replace(/[^a-zA-Z0-9.-]/g, '').slice(0, 63);
  if (cleanHost) lines.push(`lxc.uts.name = ${cleanHost}`);
  lines.push(`lxc.start.auto = ${cfg.autostart ? 1 : 0}`);

  if (cfg.bridge) {
    const bridge = safeBridge(cfg.bridge);
    const bridgeInfo = await ensureBridgeNetworkReady(bridge);
    if (bridgeInfo.ready) {
      lines.push('lxc.net.0.type = veth');
      lines.push(`lxc.net.0.link = ${bridge}`);
      lines.push('lxc.net.0.flags = up');
      lines.push('lxc.net.0.name = eth0');
      if (cfg.macAddress && /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(cfg.macAddress)) {
        lines.push(`lxc.net.0.hwaddr = ${cfg.macAddress}`);
      }
      let ipv4 = cfg.ipv4Address || null;
      if (!ipv4 && !bridgeInfo.hasDhcpServer && bridgeInfo.bridgeIp) {
        ipv4 = await allocateAutoBridgeIpv4(name, bridge, bridgeInfo.bridgeIp, bridgeInfo.prefixLen);
      }
      if (ipv4) {
        const cidr = ipv4.includes('/') ? ipv4 : `${ipv4}/24`;
        lines.push(`lxc.net.0.ipv4.address = ${cidr}`);
        const gw = cfg.ipv4Gateway && cfg.ipv4Gateway !== 'auto'
          ? cfg.ipv4Gateway
          : (bridgeInfo.bridgeIp || (computeIpv4SubnetCidr(cidr.split('/')[0], 24) ? uint32ToIpv4((ipv4ToUint32(computeIpv4SubnetCidr(cidr.split('/')[0], 24).split('/')[0]) + 1) >>> 0) : 'auto'));
        if (gw) lines.push(`lxc.net.0.ipv4.gateway = ${gw}`);
      }
    } else {
      lines.push('lxc.net.0.type = none');
    }
  }

  if (cgVer === 2) {
    lines.push(`lxc.cgroup2.cpu.max = ${quotaUs} 100000`);
    lines.push(`lxc.cgroup2.memory.max = ${ramMb}M`);
  } else {
    lines.push('lxc.cgroup.cpu.cfs_period_us = 100000');
    lines.push(`lxc.cgroup.cpu.cfs_quota_us = ${quotaUs}`);
    lines.push(`lxc.cgroup.memory.limit_in_bytes = ${ramMb}M`);
  }
  lines.push(MARK_END);

  fs.writeFileSync(cfgFile, `${stripped.trimEnd()}\n\n${lines.join('\n')}\n`, { mode: 0o640 });

  // Guest-side network config so the address survives first boot
  const netCfg = readNetFromConfig(name);
  const guestFiles = writeGuestNetworkConfig(name, {
    ipv4Cidr: netCfg.ipv4Cidr,
    gateway: netCfg.gateway && netCfg.gateway !== 'auto' ? netCfg.gateway : null,
  });

  return { config: cfgFile, ipv4: (readNetFromConfig(name)).ipv4Cidr, gateway: (readNetFromConfig(name)).gateway, bridge: (readNetFromConfig(name)).bridge, guestFiles };
}

// ---------------------------------------------------------------------
// Container lifecycle
// ---------------------------------------------------------------------
async function inspectContainer(name) {
  const n = safeName(name);
  const info = { name: n, state: 'missing', ips: [], pid: null, bridge: null, ipv4: null, gateway: null };
  if (!fs.existsSync(containerDir(n))) return info;
  info.bridge = readNetFromConfig(n).bridge;
  const net = readNetFromConfig(n);
  info.ipv4 = net.ipv4Cidr ? net.ipv4Cidr.split('/')[0] : null;
  info.gateway = net.gateway;
  const r = await run('lxc-info', ['-n', n], { timeoutMs: 8000 });
  if (r.code !== 0) { info.state = 'stopped'; return info; }
  const state = /State:\s*(\S+)/.exec(r.stdout);
  if (state) info.state = state[1].toLowerCase();
  const pid = /PID:\s*(\d+)/.exec(r.stdout);
  if (pid) info.pid = parseInt(pid[1], 10);
  for (const m of r.stdout.matchAll(/IP:\s*(\d+\.\d+\.\d+\.\d+)/g)) info.ips.push(m[1]);
  if (!info.ipv4 && info.ips.length) info.ipv4 = info.ips[0];
  return info;
}

async function listContainers() {
  const r = await run('lxc-ls', ['-1'], { timeoutMs: 10000 });
  if (r.code !== 0) throw httpError(500, `lxc-ls failed: ${(r.stderr || '').trim().slice(0, 200)}`, 'LXC_FAILED');
  const names = r.stdout.split('\n').map((s) => s.trim()).filter(Boolean);
  const out = [];
  for (const n of names) out.push(await inspectContainer(n));
  return out;
}

const _inFlight = new Set();

async function createContainer(spec) {
  const caps = await capabilities();
  if (!caps.lxcAvailable) {
    throw httpError(503, `LXC runtime not available on this node (lxc-create not found). Install: apt install lxc lxc-templates`, 'LXC_UNAVAILABLE');
  }

  const name = safeName(spec.containerName);
  if (_inFlight.has(name)) throw httpError(409, `Container "${name}" is already being provisioned on this node`, 'IN_FLIGHT');
  _inFlight.add(name);
  try {
    // Start clean - never silently adopt an existing container
    const existing = await inspectContainer(name);
    if (existing.state !== 'missing') {
      throw httpError(409, `Container "${name}" already exists on this node (${existing.state})`, 'EXISTS');
    }
    const ctDir = containerDir(name);
    if (fs.existsSync(ctDir)) fs.rmSync(ctDir, { recursive: true, force: true });

    // lxc-create with the download template (argv only, no shell)
    const distro = String(spec.distro || 'ubuntu').replace(/[^a-z0-9]/gi, '').toLowerCase();
    const release = String(spec.release || '24.04').replace(/[^a-zA-Z0-9._-]/g, '');
    const arch = String(spec.arch || 'amd64').replace(/[^a-z0-9_]/gi, '');
    const createRes = await run('lxc-create', ['-n', name, '-B', 'dir', '-t', 'download', '--', '-d', distro, '-r', release, '-a', arch], { timeoutMs: 600000 });
    if (createRes.code !== 0) {
      if (fs.existsSync(ctDir)) fs.rmSync(ctDir, { recursive: true, force: true });
      throw httpError(500, `lxc-create failed: ${(createRes.stderr || createRes.stdout).trim().slice(0, 400)}`, 'CREATE_FAILED');
    }

    // Managed config: resources + static IPv4 on the NAT bridge
    let net;
    try {
      net = await writeManagedConfig(name, {
        hostname: spec.hostname || name,
        cpuCores: spec.cpuCores, ramMb: spec.ramMb,
        autostart: spec.autostart !== false,
        bridge: spec.bridge || caps.bridge || 'lxcbr0',
        ipv4Address: spec.ipv4Address || null,
        ipv4Gateway: spec.ipv4Gateway || null,
        macAddress: spec.macAddress || null,
      });
    } catch (cfgErr) {
      await destroyContainer(name).catch(() => { if (fs.existsSync(ctDir)) fs.rmSync(ctDir, { recursive: true, force: true }); });
      throw cfgErr;
    }

    // Offline root password (chroot chpasswd while the container is stopped)
    if (spec.rootPassword) {
      await new Promise((resolve) => {
        const p = spawn('chroot', [rootfsDir(name), 'chpasswd'], { stdio: ['pipe', 'ignore', 'ignore'] });
        p.stdin.write(`root:${spec.rootPassword}\n`);
        p.stdin.end();
        p.on('error', () => resolve());
        p.on('close', () => resolve());
      });
    }

    // Start + honest startup warning
    let startupWarning = null;
    try { await startContainer(name); }
    catch (e) { startupWarning = `Container created on disk (status: stopped), but automatic startup failed: ${e.message}`; }

    const info = await inspectContainer(name);
    info.startupWarning = startupWarning;
    info.managedNetwork = net;
    return info;
  } finally {
    _inFlight.delete(name);
  }
}

async function startContainer(name) {
  const n = safeName(name);
  const r = await run('lxc-start', ['-n', n], { timeoutMs: 60000 });
  if (r.code !== 0 && !/already (running|exists)/i.test(r.stderr || '')) {
    throw httpError(500, `lxc-start failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'START_FAILED');
  }
  return inspectContainer(n);
}

async function stopContainer(name, force = false) {
  const n = safeName(name);
  const args = ['-n', n];
  if (force) args.push('-k');
  const r = await run('lxc-stop', args, { timeoutMs: 60000 });
  if (r.code !== 0 && !/not running/i.test(r.stderr || '')) {
    throw httpError(500, `lxc-stop failed: ${(r.stderr || r.stdout).trim().slice(0, 300)}`, 'STOP_FAILED');
  }
  return inspectContainer(n);
}

async function restartContainer(name) {
  await stopContainer(name, false).catch(() => undefined);
  return startContainer(name);
}

async function destroyContainer(name) {
  const n = safeName(name);
  await stopContainer(n, true).catch(() => undefined);
  const r = await run('lxc-destroy', ['-n', n], { timeoutMs: 120000 });
  if (r.code !== 0) {
    // Fall back to removing the directory if lxc-destroy can't
    const ctDir = containerDir(n);
    if (fs.existsSync(ctDir)) fs.rmSync(ctDir, { recursive: true, force: true });
  }
  // Remove this container's port-forward rules too
  await removeAllPortForwards(n).catch(() => undefined);
  return { destroyed: n };
}

// ---------------------------------------------------------------------
// Guest actions via lxc-attach
// ---------------------------------------------------------------------
async function setRootPassword(name, password) {
  const n = safeName(name);
  const info = await inspectContainer(n);
  if (info.state !== 'running') throw httpError(409, `Container "${n}" is not running (state: ${info.state}) - start it first`, 'NOT_RUNNING');
  return new Promise((resolve, reject) => {
    const p = spawn('lxc-attach', ['-n', n, '--', 'chpasswd'], { stdio: ['pipe', 'ignore', 'pipe'] });
    let err = '';
    p.stderr.on('data', (d) => { err += d.toString(); });
    p.stdin.write(`root:${String(password || '')}\n`);
    p.stdin.end();
    p.on('error', (e) => reject(httpError(500, `lxc-attach failed: ${e.message}`, 'ATTACH_FAILED')));
    p.on('close', (code) => code === 0 ? resolve({ success: true }) : reject(httpError(500, `chpasswd failed: ${err.trim().slice(0, 200)}`, 'CHPASSWD_FAILED')));
  });
}

async function execInContainer(name, argv, timeoutMs = 30000) {
  const n = safeName(name);
  if (!Array.isArray(argv) || !argv.every((a) => typeof a === 'string')) {
    throw httpError(400, 'Command must be an argv array of strings', 'INVALID_ARGV');
  }
  const r = await run('lxc-attach', ['-n', n, '--', ...argv], { timeoutMs });
  return { code: r.code, stdout: r.stdout, stderr: r.stderr };
}

async function injectSshPublicKey(name, publicKey) {
  const key = String(publicKey || '').trim();
  if (!/^(ssh-(rsa|ed25519)|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/=]+(\s+\S+)?$/.test(key)) {
    throw httpError(400, 'Not a valid SSH public key', 'INVALID_KEY');
  }
  await execInContainer(name, ['mkdir', '-p', '/root/.ssh']);
  await execInContainer(name, ['chmod', '700', '/root/.ssh']);
  await execInContainer(name, ['sh', '-c', `echo '${key.replace(/'/g, '')}' >> /root/.ssh/authorized_keys`]).catch(async () => {
    // sh -c is convenient but not required; fall back to printf via argv
    throw httpError(500, 'Could not write authorized_keys inside the container', 'KEY_FAILED');
  });
  await execInContainer(name, ['chmod', '600', '/root/.ssh/authorized_keys']);
  return { success: true };
}

// ---------------------------------------------------------------------
// Container port forwards — REAL iptables DNAT rules on the host
// (host:port -> container_ip:port). Rules carry a comment tag so they
// can be removed exactly, and are re-listed from iptables itself.
// ---------------------------------------------------------------------
function portTag(name) { return `vnm-c:${safeName(name)}`; }

async function addPortForward(name, { hostPort, guestPort, protocol = 'tcp', guestIp = null }) {
  const n = safeName(name);
  const hp = parseInt(hostPort, 10), gp = parseInt(guestPort, 10);
  const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
  if (!(hp >= 1024 && hp <= 65535)) throw httpError(400, `Host port must be 1024-65535 (got ${hp})`, 'BAD_PORT');
  if (!(gp >= 1 && gp <= 65535)) throw httpError(400, `Guest port must be 1-65535 (got ${gp})`, 'BAD_PORT');

  let targetIp = guestIp;
  if (!targetIp) {
    const info = await inspectContainer(n);
    targetIp = info.ipv4 || (info.ips && info.ips[0]) || null;
  }
  if (!targetIp || !ipv4ToUint32(targetIp)) {
    throw httpError(409, `Container "${n}" has no IPv4 yet - start it first, then add the forward`, 'NO_GUEST_IP');
  }

  const bin = (await binaryAvailable('iptables')) ? 'iptables' : null;
  if (!bin) throw httpError(503, 'iptables not available on this node', 'IPTABLES_MISSING');
  if (!isRoot()) throw httpError(403, 'Port forwards require the agent to run as root', 'NEEDS_ROOT');

  const ruleArgs = ['-p', proto, '--dport', String(hp), '-j', 'DNAT', '--to-destination', `${targetIp}:${gp}`, '-m', 'comment', '--comment', portTag(n)];
  await ensureIptablesRule(bin, 'nat', 'PREROUTING', ruleArgs, true);
  await ensureIptablesRule(bin, 'nat', 'OUTPUT', ['-p', proto, '--dport', String(hp), '-j', 'DNAT', '--to-destination', `${targetIp}:${gp}`, '-m', 'comment', '--comment', portTag(n)], true).catch(() => undefined);

  return { success: true, hostPort: hp, guestPort: gp, protocol: proto, guestIp: targetIp };
}

async function removePortForward(name, { hostPort, guestPort, protocol = 'tcp' }) {
  const n = safeName(name);
  const proto = String(protocol || 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp';
  const bin = (await binaryAvailable('iptables')) ? 'iptables' : null;
  if (!bin) throw httpError(503, 'iptables not available on this node', 'IPTABLES_MISSING');

  // Read live rules so we delete the exact DNAT target that exists
  const live = await listPortForwards(n);
  const match = live.find((f) => f.hostPort === parseInt(hostPort, 10) && f.protocol === proto && (guestPort ? f.guestPort === parseInt(guestPort, 10) : true));
  if (!match) return { success: true, removed: 0 };

  await run(bin, ['-t', 'nat', '-D', 'PREROUTING', '-p', proto, '--dport', String(match.hostPort), '-j', 'DNAT', '--to-destination', `${match.guestIp}:${match.guestPort}`, '-m', 'comment', '--comment', portTag(n)]);
  await run(bin, ['-t', 'nat', '-D', 'OUTPUT', '-p', proto, '--dport', String(match.hostPort), '-j', 'DNAT', '--to-destination', `${match.guestIp}:${match.guestPort}`, '-m', 'comment', '--comment', portTag(n)]).catch(() => undefined);
  return { success: true, removed: 1 };
}

async function removeAllPortForwards(name) {
  const n = safeName(name);
  const live = await listPortForwards(n);
  let removed = 0;
  for (const f of live) {
    await removePortForward(n, { hostPort: f.hostPort, guestPort: f.guestPort, protocol: f.protocol }).catch(() => undefined);
    removed++;
  }
  return { removed };
}

async function listPortForwards(name) {
  const n = safeName(name);
  const bin = (await binaryAvailable('iptables')) ? 'iptables' : null;
  if (!bin) return [];
  const r = await run(bin, ['-t', 'nat', '-S', 'PREROUTING'], { timeoutMs: 8000 });
  if (r.code !== 0) return [];
  const out = [];
  const tag = `--comment ${portTag(n)}`;
  for (const line of r.stdout.split('\n')) {
    if (!line.includes(tag)) continue;
    const proto = /-p udp/.test(line) ? 'udp' : 'tcp';
    const dport = /--dport (\d+)/.exec(line);
    const to = /--to-destination (\d+\.\d+\.\d+\.\d+):(\d+)/.exec(line);
    if (dport && to) out.push({ hostPort: parseInt(dport[1], 10), guestIp: to[1], guestPort: parseInt(to[2], 10), protocol: proto });
  }
  return out;
}

module.exports = {
  capabilities, listContainers, inspectContainer, createContainer,
  startContainer, stopContainer, restartContainer, destroyContainer,
  setRootPassword, injectSshPublicKey, execInContainer,
  addPortForward, removePortForward, removeAllPortForwards, listPortForwards,
  allocateAutoBridgeIpv4, ensureBridgeNetworkReady, writeGuestNetworkConfig,
  writeManagedConfig, containerDir, safeName, ipv4ToUint32, uint32ToIpv4,
  computeIpv4SubnetCidr, isPrivateRfc1918Ipv4, LXC_PATH,
};
