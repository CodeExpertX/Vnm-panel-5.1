// =====================================================================
// VNM — Per-node circuit breaker (multi-node hardening, v3.4.0)
// ---------------------------------------------------------------------
// A remote node's agent can fail in ways that are worse than "offline":
// it stays connected but its commands hang until the timeout, or it
// errors on every request (disk full, wedged runtime, dead QEMU...).
// Hammering such a node with 20-second timeouts makes every page that
// touches it crawl.
//
// Classic breaker, per node:
//   CLOSED   — normal. Consecutive failures are counted inside a
//              rolling window; reaching the threshold OPENs the circuit.
//   OPEN     — fail fast: sendNodeCommand rejects immediately with a
//              503 CIRCUIT_OPEN error (no network wait). After the
//              cooldown the circuit becomes HALF_OPEN.
//   HALF_OPEN— exactly ONE probe command is allowed through. Success
//              closes the circuit and resets the counters; failure
//              re-opens it for another cooldown.
//
// The breaker NEVER wraps pure transport setup (heartbeat handling,
// PTY streams, binary transfers) — only request/response commands, and
// it never swallows the underlying error: tripped requests get a clear
// CIRCUIT_OPEN error carrying the last real failure for the admin.
// =====================================================================

'use strict';

const DEFAULTS = {
  failureThreshold: 5,     // consecutive failures that OPEN the circuit
  windowMs: 60 * 1000,     // failures older than this don't count as "consecutive"
  cooldownMs: 30 * 1000,   // OPEN -> HALF_OPEN wait
  probeActions: null,      // optional Set of actions allowed as probes
};

function createCircuitBreaker(options = {}) {
  const cfg = { ...DEFAULTS, ...options };
  // key -> { state, failures: [{ts, error}], openedAt, lastError, probeInFlight }
  const breakers = new Map();

  function entry(key) {
    let e = breakers.get(String(key));
    if (!e) {
      e = { state: 'closed', failures: [], openedAt: null, lastError: null, probeInFlight: false };
      breakers.set(String(key), e);
    }
    return e;
  }

  function canExecute(key, action) {
    const e = entry(key);
    if (e.state === 'closed') return { allowed: true };
    if (e.state === 'open') {
      if (Date.now() - e.openedAt >= cfg.cooldownMs) {
        e.state = 'half-open';
        e.probeInFlight = false;
      } else {
        return {
          allowed: false,
          error: Object.assign(
            new Error(`Node circuit breaker is OPEN (${e.failures.length} consecutive failures, last: ${e.lastError || 'unknown'}). Retry in ${Math.ceil((cfg.cooldownMs - (Date.now() - e.openedAt)) / 1000)}s.`),
            { httpStatus: 503, code: 'CIRCUIT_OPEN' },
          ),
        };
      }
    }
    if (e.state === 'half-open') {
      // Only one probe at a time; while a probe is in flight everything
      // else still fails fast so a slow node cannot pile up requests.
      if (e.probeInFlight) {
        return {
          allowed: false,
          error: Object.assign(new Error('Node circuit breaker is probing the node - retry shortly.'), { httpStatus: 503, code: 'CIRCUIT_PROBING' }),
        };
      }
      e.probeInFlight = true;
    }
    return { allowed: true, probe: e.state === 'half-open' };
  }

  function onSuccess(key, wasProbe) {
    const e = entry(key);
    e.failures = [];
    e.lastError = null;
    if (e.state === 'half-open' || wasProbe) {
      e.state = 'closed';
      e.openedAt = null;
    }
    e.probeInFlight = false;
  }

  function onFailure(key, err, wasProbe) {
    const e = entry(key);
    const now = Date.now();
    e.lastError = err && err.message ? String(err.message).slice(0, 200) : 'unknown error';
    e.failures.push({ ts: now, error: e.lastError });
    // Drop failures outside the rolling window
    e.failures = e.failures.filter((f) => now - f.ts <= cfg.windowMs);
    e.probeInFlight = false;
    if (e.state === 'half-open' || wasProbe) {
      // Probe failed - straight back to OPEN
      e.state = 'open';
      e.openedAt = now;
      return;
    }
    if (e.state === 'closed' && e.failures.length >= cfg.failureThreshold) {
      e.state = 'open';
      e.openedAt = now;
    }
  }

  function getState(key) {
    const e = entry(key);
    return {
      state: e.state,
      failures: e.failures.length,
      threshold: cfg.failureThreshold,
      lastError: e.lastError,
      openedAgoMs: e.state === 'open' && e.openedAt ? Date.now() - e.openedAt : null,
      cooldownRemainingMs: e.state === 'open' ? Math.max(0, cfg.cooldownMs - (Date.now() - e.openedAt)) : 0,
    };
  }

  // Manual reset (admin action "reset breaker")
  function reset(key) {
    breakers.set(String(key), { state: 'closed', failures: [], openedAt: null, lastError: null, probeInFlight: false });
  }

  function resetAll() { breakers.clear(); }

  return { canExecute, onSuccess, onFailure, getState, reset, resetAll, config: cfg };
}

module.exports = { createCircuitBreaker };
