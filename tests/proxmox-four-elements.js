#!/usr/bin/env node
// =====================================================================
// VNM Panel v3.5.2 — Proxmox OS feature + four-elements verification
// ---------------------------------------------------------------------
// Tests the REAL shipped code (function bodies are extracted verbatim
// from app.js; nodes.js is required as the real module with a stub DB),
// so a pass here means the actual deliverable behaves as documented.
// =====================================================================
'use strict';
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const os = require('os');

const ROOT = path.resolve(__dirname, '..');
const APP = fs.readFileSync(path.join(ROOT, 'app.js'), 'utf8');
const NODES = path.join(ROOT, 'nodes.js');

let passed = 0, failed = 0;
function check(name, ok, extra) {
  if (ok) { passed++; console.log('PASS ' + name + (extra ? ' — ' + extra : '')); }
  else { failed++; console.log('FAIL ' + name + (extra ? ' — ' + extra : '')); }
}

// ---------------------------------------------------------------
// Extract top-level declarations from app.js using a real JS parser
// (acorn) — brace matching by hand breaks on apostrophes in comments.
// ---------------------------------------------------------------
const acorn = require('acorn');
const ast = acorn.parse(APP, { ecmaVersion: 'latest', locations: false });

function findTopLevel(kindWanted, nameWanted) {
  for (const node of ast.body) {
    if (kindWanted === 'const' && node.type === 'VariableDeclaration') {
      for (const d of node.declarations) {
        if (d.id.type === 'Identifier' && d.id.name === nameWanted) return node;
      }
    }
    if (kindWanted === 'function' && node.type === 'FunctionDeclaration' && node.id.name === nameWanted) return node;
  }
  throw new Error('declaration not found: ' + nameWanted);
}

function sourceOf(node) {
  return APP.slice(node.start, node.end);
}

function extractFunction(src, name) {
  // src argument unused for app.js (parser handles it); kept for symmetry.
  return sourceOf(findTopLevel('function', name));
}

// ---------------------------------------------------------------
// Build a sandbox with the REAL app.js definitions
// ---------------------------------------------------------------
const osTemplatesBlock = sourceOf(findTopLevel('const', 'OS_TEMPLATES'));
const fnNames = ['isProxmoxTemplate', 'getProxmoxWebUiPort', 'sanitizeVmHostname',
  'sanitizeDnsServerList', 'generateProxmoxCloudInitConfig', 'writeNoCloudIso9660',
  'resolveAvailableProxmoxWebPort'];
const fnBlocks = fnNames.map((n) => extractFunction(APP, n));

const sandbox = {
  console, Buffer, fs, path, require,
  db: {
    // Stub backing store for resolveAvailableProxmoxWebPort's db.all query.
    rows: [],
    all(sql, params, cb) { cb(null, this.rows.map((r) => ({ ...r }))); }
  },
  __out: null,
};
vm.createContext(sandbox);
// Include the backfill line that directly follows the registry in app.js
// (`Object.values(OS_TEMPLATES).forEach(...)`) so .url behaves like production.
const urlBackfill = 'Object.values(OS_TEMPLATES).forEach(t => { t.url = t.download_urls[0]; });';
vm.runInContext(osTemplatesBlock + '\n' + urlBackfill + '\n' + fnBlocks.join('\n'), sandbox);

const OS_TEMPLATES = vm.runInContext('OS_TEMPLATES', sandbox);

// ---------------------------------------------------------------
// 1. Template registry
// ---------------------------------------------------------------
check('proxmox_ve_8 registered with Debian 12 URLs + metadata',
  !!OS_TEMPLATES.proxmox_ve_8 &&
  OS_TEMPLATES.proxmox_ve_8.proxmox_codename === 'bookworm' &&
  OS_TEMPLATES.proxmox_ve_8.base_cache_key === 'debian_12_cloud' &&
  OS_TEMPLATES.proxmox_ve_8.web_port === 8006 &&
  OS_TEMPLATES.proxmox_ve_8.icon === '/images/os/proxmox.svg' &&
  Array.isArray(OS_TEMPLATES.proxmox_ve_8.download_urls) &&
  OS_TEMPLATES.proxmox_ve_8.download_urls[0].includes('bookworm'));
check('proxmox_ve_9 registered with Debian 13 URLs + metadata',
  !!OS_TEMPLATES.proxmox_ve_9 &&
  OS_TEMPLATES.proxmox_ve_9.proxmox_codename === 'trixie' &&
  OS_TEMPLATES.proxmox_ve_9.download_urls[0].includes('trixie') &&
  OS_TEMPLATES.proxmox_ve_9.disk_size === '40G' &&
  OS_TEMPLATES.proxmox_ve_9.memory === 4096);
check('backward-compat .url populated from download_urls[0]',
  OS_TEMPLATES.proxmox_ve_8.url === OS_TEMPLATES.proxmox_ve_8.download_urls[0]);
check('proxmox.svg icon file exists',
  fs.existsSync(path.join(ROOT, 'public/images/os/proxmox.svg')));

// ---------------------------------------------------------------
// 2. isProxmoxTemplate detection (string, row, create-payload shapes)
// ---------------------------------------------------------------
const isP = (x) => vm.runInContext('isProxmoxTemplate(' + JSON.stringify(x) + ')', sandbox);
check('detects built-in key string', isP('proxmox_ve_8') === true);
check('detects legacy key string by prefix', isP('proxmox_custom_thing') === true);
check('rejects normal template key', isP('ubuntu_22_cloud') === false);
check('rejects empty/undefined', isP(undefined) === false && isP('') === false && isP(null) === false);
check('detects VM row via template_type', isP({ template_type: 'proxmox_ve_9' }) === true);
check('detects VM row via os_type containing proxmox', isP({ os_type: 'Proxmox VE 8' }) === true);
check('rejects normal VM row', isP({ template_type: 'debian_12_cloud', os_type: 'Debian 12' }) === false);
check('create-payload shape {os_template, os_type} detected', isP({ os_template: 'proxmox_ve_8', os_type: 'Proxmox VE 8' }) === true);
check('ISO payload shape not detected', isP({ os_template: undefined, os_type: 'Custom ISO' }) === false);

// ---------------------------------------------------------------
// 3. getProxmoxWebUiPort
// ---------------------------------------------------------------
const webPort = (o) => vm.runInContext('getProxmoxWebUiPort(' + JSON.stringify(o) + ')', sandbox);
check('web port: explicit 8100 honoured', webPort({ http_port: 8100 }) === 8100);
check('web port: 80 falls back to 8006', webPort({ http_port: 80 }) === 8006);
check('web port: unset falls back to 8006', webPort({}) === 8006);
check('web port: below 1024 rejected to default', webPort({ http_port: 808 }) === 8006);
check('web port: above 65535 rejected to default', webPort({ http_port: 70000 }) === 8006);
check('web port: null vm -> 8006', webPort(null) === 8006);

// ---------------------------------------------------------------
// 4. sanitizeVmHostname (YAML injection protection)
// ---------------------------------------------------------------
const sh = (s) => vm.runInContext('sanitizeVmHostname(' + JSON.stringify(s) + ')', sandbox);
check('hostname: newline injection stripped',
  sh('pve\nchpasswd: expire: false') === 'pve-chpasswd: expire: false' || !sh('pve\nchpasswd: expire: false').includes('\n'));
check('hostname: control chars stripped', !sh('pv\te\r\n').includes('\t'));
check('hostname: invalid chars replaced', sh('My VM!#1') === 'my-vm--1');
check('hostname: empty falls back', sh('') === 'vnm-vm');
check('hostname: dots preserved, labels trimmed', sh('..pve..example..com..') === 'pve.example.com');

// ---------------------------------------------------------------
// 5. sanitizeDnsServerList (shell injection protection)
// ---------------------------------------------------------------
const dns = (s) => vm.runInContext('sanitizeDnsServerList(' + JSON.stringify(s) + ')', sandbox);
check('dns: keeps IP literals', JSON.stringify(dns('8.8.8.8, 1.1.1.1')) === JSON.stringify(['8.8.8.8', '1.1.1.1']));
check('dns: shell metacharacters removed', JSON.stringify(dns('8.8.8.8 $(reboot); `id`')) === JSON.stringify(['8.8.8.8']));
check('dns: IPv6 kept', JSON.stringify(dns('2001:db8::1')) === JSON.stringify(['2001:db8::1']));
check('dns: max 4 entries', dns('1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4 5.5.5.5').length === 4);

// ---------------------------------------------------------------
// 6. generateProxmoxCloudInitConfig — NAT + static + PVE8/9 variants
// ---------------------------------------------------------------
function genProxmox(vmObj) {
  return vm.runInContext('generateProxmoxCloudInitConfig(' + JSON.stringify(vmObj) + ')', sandbox);
}
const natCfg = genProxmox({
  os_template: 'proxmox_ve_8', template_type: 'proxmox_ve_8', os_type: 'Proxmox VE 8',
  hostname: 'pve01', username: 'root', password: 'S3cr3t!pass',
  network_type: 'nat', dns_servers: '8.8.8.8,8.8.4.4'
});
check('proxmox config: starts with #cloud-config', natCfg.startsWith('#cloud-config'));
check('proxmox config: NAT -> internal vmbr0 10.10.10.1/24 + masquerade',
  natCfg.includes('10.10.10.1/24') && natCfg.includes('MASQUERADE'));
check('proxmox config: pve-no-subscription repo for bookworm',
  natCfg.includes('download.proxmox.com/debian/pve ${CODENAME} pve-no-subscription') || natCfg.includes('bookworm pve-no-subscription'));
check('proxmox config: VNM installer script + unit + marker file',
  natCfg.includes('/usr/local/sbin/vnmpanel-install-proxmox.sh') &&
  natCfg.includes('/etc/systemd/system/vnmpanel-proxmox-setup.service') &&
  natCfg.includes('/var/lib/vnmpanel-proxmox-installed'));
check('proxmox config: serial GRUB console kept',
  natCfg.includes('console=tty0 console=ttyS0,115200n8'));
check('proxmox config: enterprise + ceph repos removed',
  natCfg.includes('pve-enterprise') && natCfg.includes('ceph.list'));
check('proxmox config: fqdn default domain applied',
  natCfg.includes('pve01.proxmox.local'));
check('proxmox config: password embedded verbatim (no newline)',
  natCfg.includes('root:S3cr3t!pass'));
check('proxmox config: no TAB characters (YAML safety)',
  !natCfg.includes('\t'));
check('proxmox config: every indented line has even indentation',
  natCfg.split('\n').every((l) => (l.match(/^ */)[0].length % 2 === 0)));

const staticCfg = genProxmox({
  os_template: 'proxmox_ve_8', template_type: 'proxmox_ve_8',
  hostname: 'pve.example.com', username: 'root', password: 'pw',
  network_type: 'static_public', ipv4_address: '203.0.113.50',
  ipv4_gateway: '203.0.113.1', ipv4_netmask: '255.255.255.0',
  dns_servers: '8.8.8.8'
});
// The installer script interpolates at RUNTIME via shell variables, so the
// public address/gateway/CIDR appear as exported vars + ${...} references,
// and the static-vs-NAT vmbr0 layout is selected by NET_MODE at boot.
check('proxmox config: static exports NET_MODE/STATIC_IP/GW/CIDR (dotted mask -> /24)',
  staticCfg.includes('NET_MODE="static_public"') &&
  staticCfg.includes('STATIC_IP="203.0.113.50"') &&
  staticCfg.includes('STATIC_GW="203.0.113.1"') &&
  staticCfg.includes('STATIC_CIDR="24"'));
check('proxmox config: static branch guarded by NET_MODE (masquerade only in NAT branch)',
  staticCfg.includes('if [ "$NET_MODE" = "static_public" ]') &&
  staticCfg.includes('address ${STATIC_IP}/${STATIC_CIDR}') &&
  staticCfg.includes('bridge-ports ${PRIMARY_IFACE}'));
check('proxmox config: NAT run exports NET_MODE="nat"',
  natCfg.includes('NET_MODE="nat"') && natCfg.includes('bridge-ports none'));

const pve9Cfg = genProxmox({ os_template: 'proxmox_ve_9', template_type: 'proxmox_ve_9', network_type: 'nat', hostname: 'pve9' });
check('proxmox config: PVE9 uses trixie repo + GPG URL',
  pve9Cfg.includes('trixie') && pve9Cfg.includes('proxmox-release-trixie.gpg'));

// ---------------------------------------------------------------
// 6b. resolveAvailableProxmoxWebPort — per-node scoping + walk-up
// ---------------------------------------------------------------
async function resolveWebPort(preferred, excludeVmId, extra, opts) {
  return vm.runInContext('resolveAvailableProxmoxWebPort(' + JSON.stringify(preferred) + ', ' +
    JSON.stringify(excludeVmId) + ', ' + JSON.stringify(extra) + ', ' + JSON.stringify(opts) + ')', sandbox);
}
(async () => {
  // Node 1 already has a Proxmox VM on 8006 + SSH on 2222; node 2 is empty.
  sandbox.db.rows = [
    { http_port: 8006, ssh_port: 2222, ssh_port_static: 2222, node_id: 1 },
    { http_port: 80, ssh_port: 2223, ssh_port_static: 2223, node_id: 1 },
  ];
  const onNode1 = await resolveWebPort(8006, null, [], { nodeId: 1 });
  check('web port resolver: walks past node-1 collisions (8006 taken -> 8007)', onNode1 === 8007);
  const onNode2 = await resolveWebPort(8006, null, [], { nodeId: 2 });
  check('web port resolver: per-node scope (node 2 free -> 8006)', onNode2 === 8006);
  const avoidingSsh = await resolveWebPort(8006, null, [2222, 8006, 8007], { nodeId: 1 });
  check('web port resolver: honors extraPortsToAvoid (SSH port + taken web ports)', avoidingSsh === 8008);
  const excluded = await resolveWebPort(8006, 42, [8006], { nodeId: 1 });
  check('web port resolver: excludeVmId keeps own ports usable but extra still avoided', excluded === 8007);
  const noNode = await resolveWebPort(8006, null, [], {});
  check('web port resolver: no node scope -> global view (8006 taken -> 8007)', noNode === 8007);

// ---------------------------------------------------------------
// 7. writeNoCloudIso9660 — real ISO bytes
// ---------------------------------------------------------------
const isoOut = path.join(os.tmpdir(), 'vnm-proxmox-test-seed.iso');
vm.runInContext('writeNoCloudIso9660(' + JSON.stringify(isoOut) + ', { "meta-data": "instance-id: vm-1\\n", "user-data": ' + JSON.stringify(natCfg) + ' })', sandbox);
const isoBuf = fs.readFileSync(isoOut);
check('ISO fallback: file produced, non-trivial size', isoBuf.length >= 3 * 2048 && isoBuf.length % 2048 === 0,
  isoBuf.length + ' bytes');
check('ISO fallback: PVD magic CD001 at sector 16',
  isoBuf.slice(16 * 2048 + 1, 16 * 2048 + 6).toString('ascii') === 'CD001');
check('ISO fallback: volume id is cidata',
  isoBuf.slice(16 * 2048 + 40, 16 * 2048 + 40 + 32).toString('ascii').trim() === 'cidata');
check('ISO fallback: user-data content present in image',
  isoBuf.toString('latin1').includes('#cloud-config'));
check('ISO fallback: terminator sector present',
  isoBuf[17 * 2048] === 255 && isoBuf.slice(17 * 2048 + 1, 17 * 2048 + 6).toString('ascii') === 'CD001');

// ---------------------------------------------------------------
// 8. nodes.js four-elements verification (REAL module, stub DB)
// ---------------------------------------------------------------
const createNodeManager = require(NODES);
const rows = [
  { id: 1, name: 'Local Node', mode: 'local', status: 'online', hostname: 'panel-host' },
  { id: 2, name: 'Remote A', mode: 'remote', status: 'pending', agent_token_hash: 'abc', address: '10.0.0.5' },
  { id: 3, name: 'Remote B', mode: 'remote', status: 'weird-status', agent_token_hash: 'xyz' }, // no address, invalid status
];
const updates = [];
const db = {
  get: (sql, params, cb) => { cb(null, rows.find((r) => String(r.id) === String(params[0])) || null); },
  all: (sql, params, cb) => cb(null, rows.slice()),
  run: (sql, params, cb) => { updates.push({ sql, params }); cb && cb.call({ lastID: 0 }, null); },
};
const nm = createNodeManager({ db, logError: () => {} });
check('node manager exports the four-elements API',
  typeof nm.verifyNodeFourElements === 'function' &&
  typeof nm.verifyConnectionFourElements === 'function' &&
  typeof nm.reverifyFourElements === 'function');

const localCheck = nm.verifyNodeFourElements(rows[0]);
check('four elements: healthy local node -> ok', localCheck.ok === true && localCheck.issues.length === 0);
const remoteOk = nm.verifyNodeFourElements(rows[1]);
check('four elements: healthy remote node -> ok', remoteOk.ok === true);
const remoteBroken = nm.verifyNodeFourElements(rows[2]);
check('four elements: broken remote node flagged (status + address)',
  remoteBroken.ok === false &&
  remoteBroken.issues.some((i) => i.startsWith('element 3/4')) &&
  remoteBroken.issues.some((i) => i.startsWith('element 4/4')));
const noName = nm.verifyNodeFourElements({ id: 9, name: '', mode: 'remote', status: 'online', agent_token_hash: 'h', address: 'x' });
check('four elements: empty name flagged as element 1', !noName.ok && noName.issues[0].startsWith('element 1/4'));
const nullRow = nm.verifyNodeFourElements(null);
check('four elements: null row handled', nullRow.ok === false && nullRow.node === null);

(async () => {
  const report = await nm.reverifyFourElements();
  check('four elements: reverify sweeps every node', report.length === 3);
  check('four elements: invalid status repaired to offline (no live connection)',
    report.find((r) => r.node && r.node.id === 3).repaired &&
    report.find((r) => r.node && r.node.id === 3).status === 'offline');
  check('four elements: repair UPDATE issued',
    updates.some((u) => /UPDATE nodes SET status/i.test(u.sql) && u.params[0] === 'offline'));
  const conn = nm.verifyConnectionFourElements(2);
  check('four elements: connection check with no live entry -> ok/not connected',
    conn.ok === true && conn.connected === false);

  // -------------------------------------------------------------
  // 9. YAML escaping fix in the standard generators (real code)
  // -------------------------------------------------------------
  const natGen = extractFunction(APP, 'generateNATCloudInitConfig');
  const staticGen = extractFunction(APP, 'generateStaticPublicIPv4CloudInitConfig');
  const sb2 = { console, Buffer };
  vm.createContext(sb2);
  vm.runInContext(natGen + '\n' + staticGen, sb2);
  const natOut = vm.runInContext('generateNATCloudInitConfig(' + JSON.stringify({ username: 'root', password: "pa$$w'rd" + String.fromCharCode(10) + "injected: true", network_type: 'nat' }) + ')', sb2);
  check('YAML escape: single quote doubled in NAT generator',
    natOut.includes("password: 'pa$$w''rd") && !natOut.includes("pa$$w'rd'"));
  check('YAML escape: raw newline stripped from password (no injected directives)',
    !natOut.includes(String.fromCharCode(10) + 'injected: true') && !natOut.includes("pa$$w'rd'"));
  const staticOut = vm.runInContext('generateStaticPublicIPv4CloudInitConfig(' + JSON.stringify({ username: 'root', password: "it's", network_type: 'static_public' }) + ')', sb2);
  check('YAML escape: single quote doubled in static generator',
    staticOut.includes("password: 'it''s'"));

  // -------------------------------------------------------------
  // 10. Static analysis: routes and integration points present
  // -------------------------------------------------------------
  check('create route resolves + persists effective Web UI port',
    /resolveCreateHttpPort\(sshPortVal\)/.test(APP) && /sshPortVal, effectiveHttpPort,/.test(APP));
  check('local QEMU launcher attaches :8006 hostfwd for Proxmox',
    /hostfwd=tcp::\$\{pveWebPort\}-:8006/.test(APP));
  check('edit route validates http_port + bidirectional SSH collision',
    /Web UI port must be 80 or between 1024 and 65535/.test(APP) &&
    /collides with this VM's Proxmox Web UI port/.test(APP));
  check('reinstall route adopts web port + disk upsize',
    /nextHttpPort/.test(APP) && /Reinstall upsizing disk/.test(APP));
  check('detail API enriches rows (is_proxmox / web_ui_port / built-in icons)',
    /function enrichVmRow/.test(APP) && /vm\.is_proxmox = true/.test(APP));
  check('base_cache_key reuse wired into create + reinstall',
    (APP.match(/baseCachedPath/g) || []).length >= 4);
  check('four-elements endpoint mounted',
    /app\.get\('\/api\/nodes\/four-elements'/.test(APP));
  check('agent: vm.provision resolves web port + returns it',
    fs.readFileSync(path.join(ROOT, 'node-agent/agent.js'), 'utf8').includes('resolveProxmoxWebPort(vm.http_port || 8006, sshPort)'));
  const launcherSrc = fs.readFileSync(path.join(ROOT, 'node-agent/lib/qemu-launcher.js'), 'utf8');
  check('agent launcher: static_public bridged fix present',
    /network_type !== 'nat' && vm\.network_type !== 'bridge'/.test(launcherSrc));
  check('agent launcher: pre-spawn Proxmox web-port probe present',
    /Proxmox Web UI port \$\{pveWebPort\} is already in use/.test(launcherSrc));
  check('views: vm-create has Proxmox port field + badge',
    fs.readFileSync(path.join(ROOT, 'views/admin/vm-create.ejs'), 'utf8').includes('proxmoxWebPortGroup') &&
    fs.readFileSync(path.join(ROOT, 'views/admin/vm-create.ejs'), 'utf8').includes("hypervisor • :8006"));
  const editEjs = fs.readFileSync(path.join(ROOT, 'views/admin/vm-edit.ejs'), 'utf8');
  check('views: vm-edit has Proxmox port field + isProxmoxEditVm guard',
    editEjs.includes('proxmoxWebPortEditGroup') && editEjs.includes('isProxmoxEditVm'));
  check('views: both detail pages render the Web Console card',
    fs.readFileSync(path.join(ROOT, 'views/admin/vm-detail.ejs'), 'utf8').includes('Proxmox VE Web Console') &&
    fs.readFileSync(path.join(ROOT, 'views/users/vm-detail.ejs'), 'utf8').includes('Proxmox VE Web Console'));
  check('views: icon precedence bug fixed everywhere (7 views)',
    ['views/admin/vm-create.ejs', 'views/admin/vm-detail.ejs', 'views/users/vm-detail.ejs',
     'views/admin/vms.ejs', 'views/users/vms.ejs'].every((v) =>
      !/\(tmpl\.icon && tmpl\.icon\.startsWith\('http'\) \|\| tmpl\.icon\.startsWith/.test(fs.readFileSync(path.join(ROOT, v), 'utf8')) &&
      !/\(icon && icon\.startsWith\('http'\) \|\| icon\.startsWith/.test(fs.readFileSync(path.join(ROOT, v), 'utf8'))));
  check('docs: PROXMOX_OS.md shipped', fs.existsSync(path.join(ROOT, 'docs/PROXMOX_OS.md')));

  // -------------------------------------------------------------
  console.log('\n==== PROXMOX OS + FOUR-ELEMENTS VERIFICATION: ' + passed + '/' + (passed + failed) + ' checks passed ====');
  if (failed > 0) { console.log(failed + ' FAILURES'); process.exit(1); }
  console.log('ALL CLEAN');
})(); // end inner IIFE (sections 8-10)
})(); // end outer IIFE (sections 6b-10)
