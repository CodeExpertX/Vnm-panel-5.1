# Node System Comparison — VNM vs TGVPANEL (and what v3.2.0 adopts)

Date: 2026-10-31 · Scope: how the panel talks to worker nodes, and what a
node can actually do. This document records the comparison that drove the
v3.2.0 node-system rework (new Nodes page, Node Console page, capability
detection, LXC container support).

## The two systems

### VNM panel (through v3.0.1) — reverse tunnel

```
                ┌──────────────┐  outbound WSS   ┌──────────────┐
   worker node  │ node-agent   │ ──────────────► │    panel     │
   (behind NAT) │ (ws client) │ ◄────────────── │ (ws server)  │
                └──────────────┘  commands/result└──────────────┘
```

- The **agent dials out** to `wss://panel/agent-connect` and authenticates
  with a per-node bearer token (SHA-256 hash stored, raw shown once).
- The same socket carries heartbeats (agent→panel), JSON commands
  (panel→agent→panel) and chunked binary relays (file/disk transfer).
- Local Node = a DB row; local VMs use the panel's in-process code paths.

**Strengths**
- Zero inbound ports on the worker: works behind NAT, CGNAT, dynamic IPs,
  strict firewalls — the deployment story for the target audience.
- The panel's own HTTPS/WSS endpoint provides transport encryption; the
  token never appears in URLs.
- One persistent socket gives the panel push-style heartbeats and
  instant command round-trips with no per-request TCP/TLS handshake.

**Weaknesses (through v3.0.1)**
- One-shot `host.exec` only — no interactive shell/PTY on the node.
- No engine capability reporting (KVM/LXC/LXD presence, versions) — the
  Nodes page could not tell an admin what a node can run.
- No safe, allowlisted diagnostics — the Node Terminal ran arbitrary
  shell strings.
- No container (LXC) support at all.
- Single bearer-token auth per connection; no per-message signature.

### TGVPANEL (reference panel, v3.0.0) — direct agent server

```
   ┌──────────────┐   HTTPS + HMAC/mTLS   ┌──────────────┐
   │ node agent   │ ◄──────────────────── │    panel     │
   │ (http server)│ ────────────────────► │              │
   └──────────────┘                       └──────────────┘
   node must expose an inbound port (default 5055)
```

- The panel **dials in** to an Express app on the node. Every request is
  signed: `X-HKVM-Node-Key` (SHA-256 compared timing-safe) + HMAC-SHA256
  over method+path+timestamp+nonce+body, with a 10-minute nonce replay
  cache, 300 s clock-skew window, optional mTLS, optional controller IP
  allowlist, and live credential rotation (`POST /api/v1/credentials/rotate`).
- Rich `LocalNodeRuntime`: LXC container manager (create/start/stop/freeze/
  destroy/reinstall/repair-network, confined rootfs file browser, root
  password, SSH key injection), snapshots, tar backups with SHA-256
  verification, offline verified migration, container console (PTY over
  WS), admin host shell (PTY over WS), host stats, health report with
  engine capabilities, DNS relay.
- Panel-side `NodeManager` adds per-node circuit breakers and capability
  detection persisted into `node_capabilities`.

**Strengths**
- Best-in-class request authentication (HMAC + nonce + mTLS + rotation).
- Capability detection (KVM/LXC availability, cgroup version, kernel,
  QEMU/LXC versions) surfaced in the UI.
- Real interactive consoles for both host and containers.
- Honest IP provisioning: LXC containers get a **deterministic static
  IPv4** on a NAT bridge (`allocateAutoBridgeIpv4` — scans existing
  container configs + ARP neighbors for collisions), the bridge gets
  real iptables MASQUERADE/FORWARD rules, and guest networking
  (netplan/systemd-networkd/ifupdown) is written into the rootfs so boot
  daemons cannot wipe the assigned address. No fake `localhost` info.

**Weaknesses**
- Requires an inbound open port on every worker — fails behind NAT,
  needs firewall config, and the agent URL/IP must be known up front.
- mTLS (the mode that makes direct exposure safe) is a setup burden the
  target audience will not complete; without it the agent port is an
  internet-facing attack surface guarded only by HMAC.

## Verdict

**Connection model: keep VNM's reverse tunnel.** It is the objectively
better connectivity design for this panel's users (nodes behind NAT with
no inbound access), and it already carries command + binary traffic with
a working transfer protocol. TGVPANEL's direct-server model would trade
that away for a port every deployment has to open and secure.

**Capability surface: adopt TGVPANEL's.** Ported onto the reverse tunnel
in v3.2.0:

| TGVPANEL feature | v3.2.0 port |
| --- | --- |
| Health/capability report (KVM/LXC/QEMU, cgroup, kernel) | agent `node.capabilities` action, cached in the heartbeat; shown as engine chips on Nodes cards and the Node Console |
| Safe diagnostics workbench (allowlisted commands, categories) | agent `node.diagnose` with the same preset list, admin-only + audit-logged at the panel |
| Interactive host PTY shell (audit-logged) | agent PTY streams (`pty.open`/`pty.input`/`pty.resize`/`pty.close`) bridged to the admin browser over the panel's existing WebSocket server |
| LXC container manager | agent `lib/lxc-manager.js` + panel `lxc.js` dispatcher + Containers section (own pages, separate from KVM VMs) |
| Static IPv4 on NAT bridge + iptables MASQUERADE + netplan-in-rootfs | ported verbatim into the agent's lxc-manager (deterministic collision-free allocation) |
| Circuit breaker / consecutive-failure tracking | node `consecutive_failures` already tracked by the VNM manager; surfaced on the new Nodes cards |
| Credential rotation | already existed (rotate-token); kept |

**What we deliberately did NOT port:** the direct HTTP listener, the
per-request HMAC header scheme (the reverse tunnel authenticates once at
connect with a hashed token and stays encrypted under the panel's WSS;
adding per-message HMAC to an already-authenticated persistent socket
buys nothing against the actual threat model), and mTLS (meaningless
when the node never accepts inbound connections).

## Result (v3.2.0)

- **Nodes page**: capability chips (KVM / LXC / LXD / QEMU), agent
  version, hardware + live telemetry per card, health check, token
  rotation, honest offline state.
- **Node Console page** (separate page per card): 4 telemetry cards,
  allowlisted diagnostic presets (System / Network / Engines), output
  terminal with copy/wrap/history, and an interactive PTY shell — local
  and remote nodes alike.
- **Containers section**: LXC containers get their own pages, created
  through the node agent with a real static private IPv4 + NAT rules +
  per-container SSH port-forward. LXD containers build on this next.
