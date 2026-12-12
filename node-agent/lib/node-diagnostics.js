// =====================================================================
// VNM — Node diagnostics (shared: panel Local Node + node agent)
// ---------------------------------------------------------------------
// Safe, ALLOWLISTED one-shot diagnostic commands for the Node Console
// page, ported from the TGVPANEL reference panel's diagnostic
// workbench. Every preset is executed with an ARGV array (never a
// shell string), has its own timeout, and returns honest stdout/stderr
// plus exit code. Arbitrary command execution is NOT possible through
// this module - the panel's free-form node terminal remains the only
// place admins can run arbitrary commands, and that is audit-logged.
// =====================================================================

const { execFile } = require('child_process');

const DIAGNOSTIC_PRESETS = [
  { id: 'uptime',           cat: 'sys',  label: 'Uptime & Load Average',        argv: ['uptime'] },
  { id: 'uname',            cat: 'sys',  label: 'Kernel & Architecture',        argv: ['uname', '-a'] },
  { id: 'memory',           cat: 'sys',  label: 'Memory & Swap Usage',          argv: ['free', '-h'] },
  { id: 'disk',             cat: 'sys',  label: 'Filesystems & Storage',        argv: ['df', '-hT'] },
  { id: 'processes',        cat: 'sys',  label: 'Top Host Processes',           argv: ['ps', 'aux', '--sort=-%mem'] },
  { id: 'network_links',    cat: 'net',  label: 'Network Interfaces & IPs',     argv: ['ip', '-br', 'addr'] },
  { id: 'network_routes',   cat: 'net',  label: 'IPv4 Routing Table',           argv: ['ip', 'route'] },
  { id: 'bridges',          cat: 'net',  label: 'Linux Bridges',                argv: ['ip', '-d', 'link', 'show', 'type', 'bridge'] },
  { id: 'iptables_nat',     cat: 'net',  label: 'NAT & Masquerade Rules',       argv: ['iptables', '-t', 'nat', '-S'] },
  { id: 'sysctl_net',       cat: 'net',  label: 'IPv4 Packet Forwarding',       argv: ['sysctl', 'net.ipv4.ip_forward'] },
  { id: 'lxc_list',         cat: 'virt', label: 'LXC Runtime Summary',          argv: ['lxc-ls', '-f'] },
  { id: 'lxc_checkconfig',  cat: 'virt', label: 'LXC Kernel Capabilities',      argv: ['lxc-checkconfig'] },
  { id: 'qemu_version',     cat: 'virt', label: 'QEMU Hypervisor Version',      argv: ['qemu-system-x86_64', '--version'] },
];

const PRESET_IDS = new Set(DIAGNOSTIC_PRESETS.map((p) => p.id));

function listPresets() {
  return DIAGNOSTIC_PRESETS.map(({ id, cat, label }) => ({ id, cat, label, command: label }));
}

/**
 * Run one allowlisted preset. Unknown ids are rejected - this module is
 * deliberately NOT a generic command runner.
 */
function runPreset(presetId, { timeoutMs = 15000 } = {}) {
  return new Promise((resolve) => {
    const preset = DIAGNOSTIC_PRESETS.find((p) => p.id === presetId);
    if (!preset) {
      return resolve({ id: presetId, ok: false, code: 400, stdout: '', stderr: `Unknown diagnostic preset: ${presetId}` });
    }
    const started = Date.now();
    execFile(preset.argv[0], preset.argv.slice(1), { timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024 }, (err, stdout, stderr) => {
      const timedOut = !!(err && err.killed);
      const code = err ? (typeof err.code === 'number' ? err.code : (timedOut ? 124 : 127)) : 0;
      resolve({
        id: preset.id, label: preset.label,
        ok: code === 0, code, timedOut,
        stdout: String(stdout || '').slice(0, 256 * 1024),
        stderr: String(stderr || err ? (stderr || (err && err.message) || '') : '').slice(0, 64 * 1024),
        durationMs: Date.now() - started,
      });
    });
  });
}

module.exports = { DIAGNOSTIC_PRESETS, PRESET_IDS, listPresets, runPreset };
