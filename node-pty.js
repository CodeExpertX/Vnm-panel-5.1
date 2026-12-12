// =====================================================================
// VNM — Interactive PTY session spawner (shared: panel Local Node +
// node agent)
// ---------------------------------------------------------------------
// Spawns a REAL pseudo-terminal using util-linux `script(1)` so the
// Node Console's interactive shell (and container consoles) behave
// like a proper terminal: line editing, tab completion, colors, control
// characters. No native modules (node-pty) are required, which keeps
// the agent installable everywhere with a plain `npm install`.
//
//     script -qfc "<command>" /dev/null   <- allocates a pty, runs cmd
//
// The initial window size is applied inside the session via stty.
// Consumers pipe stdin/stdout and forward resize events (best effort).
// =====================================================================

const { spawn } = require('child_process');
const { execFile } = require('child_process');

function scriptAvailable() {
  return new Promise((resolve) => {
    execFile('script', ['--version'], { timeout: 3000 }, (err, out) => resolve(!err || /script/i.test(String(out || ''))));
  });
}

/**
 * Build the argv for a PTY session.
 * kind: { type: 'host' }                      -> login shell on the node
 *       { type: 'lxc', name: 'vnm-c1' }       -> lxc-attach shell in a container
 *       { type: 'lxd', name: 'vnm-d1' }       -> lxc exec shell in an LXD instance
 *       { type: 'command', argv: [...] }      -> NOT allowed here (use the
 *                                                audit-logged exec paths) —
 *                                                kept strict on purpose.
 */
function buildPtyArgv(kind, { cols = 100, rows = 30 } = {}) {
  const c = Math.max(20, Math.min(parseInt(cols, 10) || 100, 500));
  const r = Math.max(10, Math.min(parseInt(rows, 10) || 30, 200));
  let inner;
  if (kind && kind.type === 'host') {
    inner = `stty cols ${c} rows ${r} 2>/dev/null; exec $([ -x /bin/bash ] && echo /bin/bash || echo /bin/sh) -l`;
  } else if (kind && kind.type === 'lxc') {
    const name = String(kind.name || '');
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/.test(name)) throw new Error('Invalid container name');
    inner = `stty cols ${c} rows ${r} 2>/dev/null; exec lxc-attach -n ${name} --clear-env -- $([ -x /bin/bash ] && echo /bin/bash || echo /bin/sh)`;
  } else if (kind && kind.type === 'lxd') {
    // v3.4.0: the LXD engine speaks `lxc exec` (daemon client), not
    // lxc-attach - same validated-name rule as the LXC branch above.
    const name = String(kind.name || '');
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,38}$/.test(name)) throw new Error('Invalid container name');
    inner = `stty cols ${c} rows ${r} 2>/dev/null; exec lxc exec ${name} -- $([ -x /bin/bash ] && echo /bin/bash || echo /bin/sh)`;
  } else {
    throw new Error('Unsupported PTY session type');
  }
  return ['script', '-qfc', inner, '/dev/null'];
}

/**
 * Spawn a PTY session. Returns the child process (stdin pipe, stdout
 * pipe). The caller is responsible for piping data and destroying it.
 */
async function spawnPty(kind, opts = {}) {
  const available = await scriptAvailable();
  if (!available) {
    const err = new Error('util-linux script(1) is required for interactive consoles but was not found on this node');
    err.code = 'SCRIPT_MISSING'; err.httpStatus = 503;
    throw err;
  }
  const argv = buildPtyArgv(kind, opts);
  const child = spawn(argv[0], argv.slice(1), {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, TERM: 'xterm-256color' },
    detached: false,
  });
  return child;
}

module.exports = { spawnPty, buildPtyArgv, scriptAvailable };
