# VNM Panel — Fix Changelog

All errors from the review pass are fixed below. Every change was verified
against a live boot of the panel: 37 API/behavior smoke tests and 12 page
render checks pass, and all JS + 34 EJS views compile cleanly.

---

## v3.5.1 - Multi-node core hardening (the four elements, audited end-to-end)

A full audit of the four v3.4.0 multi-node elements (node registry /
circuit breaker / health sync / live token rotation) found five real
defects in `nodes.js`, one crash bug on the login route, and one
frame-loss race affecting every console bridge. All fixed and proven by
a new 52-check suite (#88, unit + real-agent E2E) plus the full
regression battery.

### Circuit breaker
- **Half-open guard was inverted** (the big one): the "a probe is already
  in flight - do not stack requests behind it" branch tested
  `!b.probing`, a state that never occurs. Requests arriving during the
  probe window were LET THROUGH and each hung for its own full command
  timeout, defeating the "exactly one probe" guarantee. Now they fail
  fast with 503 `CIRCUIT_HALF_OPEN`. Proven with a faked-clock unit
  probe (6/7 before the fix, 7/7 after).
- **A console session could wedge the breaker in half-open forever**:
  `openNodePty` passes the guard as the probe but nothing ever settled
  it. A genuine `pty-opened` / `pty-error` answer now proves the node is
  alive and closes the breaker (the locally-fabricated `pty-closed`
  frame deliberately does not count).
- **Phantom failures after a reconnect**: commands still pending on a
  REPLACED socket hung until their own 20s timeout and then counted as
  node-level TIMEOUT failures AFTER the new handshake had already
  proved the node alive - enough in-flight commands could spuriously
  re-open a freshly healed breaker. `disconnectAgentSocketOnly` now
  settles pendings (fail fast, real reason) and aborts transfers at
  replacement time, before the handshake resets the breaker.
- **Agent death left in-flight work hanging**: the raw socket `close`
  path (agent killed, network cut) rejected nothing - commands hung
  until timeout, transfers until their 2-5 minute idle caps. The close
  handler now settles every pending command and aborts every transfer
  immediately (same as `disconnectNode` always did).

### Consoles never lose early frames anymore
- `ws.on('message')` handlers were attached only AFTER async lookups
  (session, DB rows) inside every bridge: node console, LXC container
  console, LXD console, SSH terminal and the noVNC relay. An EventEmitter
  'message' with no listener yet is silently DROPPED - so a client frame
  that arrived during those lookups vanished and the console just hung,
  intermittently (reproduced as a flaky failure in suite #78's container
  console check; 5 of 6 runs failed before the fix, 4/4 pass after).
  All bridges now queue frames from the very first tick and replay them
  to the real handler. The agent socket (`/agent-connect`) got the same
  treatment - an early heartbeat or command-result can no longer vanish
  during the handshake's async DB work.

### Live token rotation
- If the ACK never arrives (socket died mid-rotation, breaker open,
  timeout) the agent MAY already have applied the new key while the
  panel did NOT commit the hash. That ambiguous state is now surfaced
  honestly with recovery guidance instead of a bare socket error, and
  the stored hash is provably untouched (unit-checked).

### Login crash (found by the E2E suite)
- `POST /api/login` without a `password` field reached
  `bcrypt.compareSync(undefined, hash)` inside the sqlite callback and
  killed the whole panel via uncaught exception - a trivially
  remote-triggerable DoS behind only the login rate limit. The route
  now 400s on missing/typed-wrong credentials. (The other two
  `compareSync` sites were already guarded.)

### Node registry + health sync
- Audited clean: token custody (hash-only at rest, never in list
  payloads), delete guards, address override precedence, VM-to-node
  resolution, stale-agent drop, lying-DB repair and local-stats refresh
  all verified end-to-end with the REAL agent - including a SIGSTOP
  silent-death (dropped after the stale window, auto-reconnect on
  resume) and a panel-crash simulation (row claiming online with no
  connection repaired by the 30s sweep).

Verified: #88 four-element suite 52/52 (29 unit + 23 live checks),
breaker unit probe 7/7, #78 LXC E2E now deterministic (4/4 runs),
#79 remote-agent loop ALL PASS, #83 v3.4.0 regression 47/47, #86 v3.5.0
IPAM regression 42/42, template audit 61/61, boot smoke green.
Panel 3.5.0 -> 3.5.1; node agent unchanged at 1.6.0 (all fixes are
panel-side). No DB migration.

---

## v3.5.0 - IP Manager (IPAM) wired end-to-end

The IPAM backend existed as TWO half-finished designs and the page existed
with no routes: `views/admin/ip-manager.ejs` called 12 `/api/ip-manager/*`
endpoints that were never implemented, and `lib/ip-allocator.js` was a
different, simpler design that nothing ever imported (dead code). This
release ships the complete, pool-centric IPAM as a first-class subsystem.

### IP Manager (public IPv4 pools + port ranges)
- **Backend**: new `lib/ip-manager.js` — `ip_pools` /
  `ip_pool_addresses` / `ip_port_ranges` / `ip_port_allocations` tables
  (schema idempotent; default SSH 2221-2999 / RDP 3391-3699 ranges seeded
  at first boot), pool CRUD, address add (line/comma/CIDR, private and
  reserved ranges refused), reserve/release, port-range CRUD with overlap
  refusal, and a live overview payload (stats, per-pool counts, per-range
  allocation counts, host public address from the Local node).
- **Routes**: `GET /admin/ip-manager` page + 11 admin-only JSON endpoints
  matching the shipped view 1:1. All mutating routes sit behind the CSRF
  double-submit guard like every other panel API.
- **Create flow**: a new VM that does not pin a static IPv4 itself takes a
  real public address from the first enabled DEDICATED pool matching its
  node (`reserveDedicatedForCreate`) — the address, gateway, netmask,
  bridge and DNS flow into the `vms` row, the cloud-init seed and the
  remote provisioning payload exactly like a hand-typed static config.
  NAT VMs take their SSH port from the admin's enabled SSH ranges
  (`pickPortFromRange`) instead of the blind 2222+ scan, recorded as a
  `reserved` allocation. Any failure is non-fatal: no pool configured
  means the legacy behavior is byte-for-byte untouched.
- **Race safety**: address claims run in `BEGIN IMMEDIATE` transactions;
  port handouts are guarded by a partial `UNIQUE(node_id, host_port)`
  index over live allocations with retry-on-race. Two concurrent creators
  can never receive the same resource.
- **Reversibility**: every reservation is committed to the VM only after
  the `vms` INSERT succeeds; all six failure paths and BOTH delete paths
  (local + remote node) call `releaseByVm` — a deleted VM never holds an
  address or port, and a retry never inherits a dead create's resources.
- **View fix**: the Port Ranges table's 4th column now shows real
  allocation counts (it previously showed the enabled badge under the
  "Allocated ports" header).
- **Housekeeping**: dead `lib/ip-allocator.js` removed (superseded);
  admin sidebar gains the IP Manager entry in the Management section.

Verified: 42-check suite (#86: module lifecycle incl. races + refusals,
static wiring, CSRF-guarded live API E2E, page renders, fixture-VM delete
releasing its IPAM resources) + full v3.4.0 regression (#83, 47 checks).
Panel 3.4.0 -> 3.5.0; agent unchanged at 1.6.0.

---

## v3.4.0 - LXD engine wired end-to-end + multi-node hardening

The LXD backend (`lxd.js` / `lxd-core.js`) existed but was completely
unwired: no routes, no pages, no agent actions. This release ships it as a
first-class engine and completes the multi-node checklist.

### LXD containers (full stack, separate from LXC)
- **Pages**: dedicated user-facing create page `/lxd/create` (honest per-node
  capability pre-check, image catalog, live review card), user list `/lxd`,
  user detail `/lxd/:id` with a real `lxc exec` console over
  `/lxd-console-ws`; admin mirror at `/admin/lxd`, `/admin/lxd/create`
  (owner picker), `/admin/lxd/:id` (port-forward manager + delete + console).
- **Routes**: page routes + `/api/lxd` CRUD + actions + port forwards +
  `/api/lxd/images` + user-accessible `/api/lxd/capabilities`.
- **Agent**: `lxd.*` action family added to `node-agent/agent.js` with
  `lib/lxd-core.js` shipped alongside the existing LXC core.
- **PTY**: `{ type: 'lxd' }` kind in both `node-pty.js` copies
  (`lxc exec <name> -- bash` under `script(1)`).
- **Port ranges**: LXD SSH 2830-3329 / custom 3400-4399, disjoint from LXC.

### Multi-node checklist (registry / breakers / health / rotation)
- **Node registry** — already present (nodes table + CRUD + live connection
  map + watcher broadcast); now also carries circuit state on every payload.
- **Circuit breakers** (new): per-node closed → open → half-open state
  machine in `nodes.js`. 5 consecutive node-level failures (timeouts, socket
  send errors) open the breaker and further commands fail fast with
  503 `CIRCUIT_OPEN`; after a 30s cooldown exactly one probe goes through.
  An agent that ANSWERS with an app error proves it is alive (counts as
  success — a 404 must not wedge a healthy node). State is exposed in
  `sanitizeNode().circuit` + `GET /api/nodes/:id/circuit` and badged live on
  the Nodes page.
- **Health sync** (new): `startHealthSync()` sweep every 30s — drops stale
  live connections, repairs DB rows claiming online with no connection
  (panel restart), refreshes the Local Node's real stats, and re-broadcasts
  every touched node to the admin watchers.
- **Live API key rotation** (new): `rotateTokenLive()` pushes a replacement
  `vnm_agent_<id>_<hex>` token to the CONNECTED agent over its authenticated
  socket; the agent hot-swaps it in memory AND persists it to its config
  file (mode 600), and the panel only commits the new hash after the ACK —
  zero downtime, no disconnect. Env-var-managed tokens honestly report
  `persisted:false` (in-memory only). Offline nodes fall back to the classic
  break-glass rotation. `POST /api/nodes/:id/rotate-token` now defaults to
  live and the Nodes page explains which path ran.

### Deep fixes
- **Cross-engine port collision (real)**: the LXC custom range 2400-3399
  OVERLAPS the LXD SSH range 2830-3329, and each allocator only looked at
  its own tables. DNAT-style forwards never bind their port, so the bind
  probe could not catch the clash either — two forwards would silently fight
  over the same packets. Both engines now share a node-scoped used-set
  across LXC + LXD + VM forwards before allocating.
- **LXC SSH allocation was node-GLOBAL**: `allocateSshHostPort` had no
  node_id filter — a port used on node A blocked the same port on node B
  and the panel's view of "used" was wrong. Now node-scoped (mirrors the
  LXD engine's design from the start).
- **Remote create timeouts**: both engines capped relayed `lxc.create` /
  `lxd.create` at 120s while the cores legitimately allow up to 10 minutes
  for a first-use image/template download — a slow link meant the panel row
  flipped to error WHILE the agent kept building the container. Create
  actions now get a 10-minute relay timeout.
- Half-open breaker can no longer wedge on a probe that never settles
  (NODE_OFFLINE clears the in-flight flag).

Panel 3.3.0 → 3.4.0, Node Agent 1.5.0 → 1.6.0 (`lxd.*` + `token-rotate`).

---

## v3.3.0 - Unified installer (panel + node agent, one animated script)

New `vnm-installer.sh` — a single self-contained installer for BOTH sides of
the platform, replacing the need to run `install.sh` (panel) and
`node-agent/install.sh` (agent) separately.

### What it does
- **Asks what to install**: animated arrow-key menu (TTY) — Control Panel,
  Node Agent, All-in-One (panel + local agent), or Manage/Uninstall. Falls
  back to numbered prompts or `VNM_ROLE`/flags when piped from `curl | bash`.
- **Service-manager detection** (never fakes a mode): systemd → SysV init
  (`/etc/init.d` LSB + `update-rc.d`/`chkconfig`) → OpenRC (`rc-update`) →
  standalone (pidfile + `@reboot` crontab + ctl script). `VNM_MODE` forces.
- **All-in-One**: registers the node in the fresh panel's own database
  (real `vnm_agent_<id>_<hex>` token, sha256-hashed exactly like the panel
  does), installs the agent against `127.0.0.1:<port>`, restarts any running
  agent so the new config takes effect, and verifies the node goes **online**
  end-to-end before declaring success.
- **Node Agent installs**: finds agent sources locally or downloads the
  agent package straight from the panel's own `/api/nodes/agent-package`
  route; writes `agent.env` (+ `config.json`) at 600; verifies the panel is
  reachable first; connectivity confirmed from the log written AFTER the
  start (no stale-log false positives).
- **Manage / Uninstall**: status/start/stop/restart/logs/upgrade for either
  component; uninstall stops services, wipes units/init scripts/crontabs and
  credentials, keeps data + VM disks (renamed `.removed-<ts>`); refuses
  destructive defaults without a terminal unless `--yes`.
- **Rootless mode**: without root everything lands in `~/.vnm-panel` /
  `~/.vnm-agent` (standalone) — Codespaces, Docker, LXC, shared hosts.

### Terminal FX engine (auto-scaled, zero dependencies)
- Truecolor **per-character gradient** engine (aurora/sunset/mint/fire/ice/candy
  palettes) with xterm-256 and plain-ANSI fallbacks; `VNM_FX=high|low|off`.
- **Animated shimmer banner** (16-frame gradient sweep), braille **spinners**
  with knight-rider progress strips around every real command, determinate
  **gradient progress bars** for the 12-step system scan, **typewriter**
  boot line, gradient step headers + finale boxes, animated arrow-key menu.
- Pipe-safe: byte-clean output under `VNM_FX=off` / `NO_COLOR` / non-TTY
  (explicit `VNM_FX` overrides `NO_COLOR`).

### Fixes found by verification
- Agent installs now **restart** a running agent (old code said "Already
  running" and kept the OLD panel config active) and preserve the pidfile
  across file syncs (no more orphaned agents).
- `PANEL_VERSION` is written into generated `.env` so `/api/health` reports
  the real panel version instead of `unknown`.
- `/dev/tty` probing actually opens the device (ENXIO-safe on CI sandboxes);
  failed tty probes and `printf` format arg mismatches fixed (no stderr noise).

### Verified — `scripts/81-verify-installer.sh` (42/42 green)
Static (syntax, --version/--help, unknown flags) · FX levels (truecolor ≥8
lines, ANSI fallback, 0 escape bytes at off, logo at all levels, [12/12] scan)
· service detection honesty (non-systemd → never systemd, fallback warnings,
garbage rejected) · non-TTY safety (menu + missing creds refuse with rc 2, no
hangs) · panel E2E rootless (boot, `/api/health` `status:"ok"`, version 3.3.0,
`vnmctl` ACTIVE, `.env` 600, mode file) · agent E2E (real DB registration +
token, CONNECTED, `agent.env` 600, node **online** in DB) · re-point E2E
(all-in-one green, exactly 1 agent process after re-point, previous panel's
node honestly **offline**) · manage · uninstall (renamed not deleted, process
stopped, credentials wiped, refuses without `--yes`).

Panel 3.2.0 → 3.3.0 (agent unchanged at 1.5.0).

---

## v3.2.0 - Node system rework, LXC containers section, RDP removal

Reference-driven rework based on the TGVPANEL panel (see
[`NODE_SYSTEM_COMPARISON.md`](NODE_SYSTEM_COMPARISON.md) for the full
node-system comparison and the verdict that drove these changes).

### Removed — the full RDP feature
- Deleted `rdp.js`, `rdp-serial.js`, `rdp-guest.js`, both `vm-rdp` views,
  `node-agent/lib/rdp-guest.js`, all five RDP test suites + the guest
  test-rig scripts, `check-rdp.sh` and the two RDP docs.
- Cleaned `app.js` (router mount, dedicated pages, `RDP_COLUMNS`
  migration spread, create-wizard `enable_rdp` handling + `rdp_auto`
  results, the QEMU `-monitor` unix socket + RDP hostfwd, the
  reinstall reset, boot-time `restoreForwards`), the agent
  (rdp.* actions + launcher hostfwd), every view (detail tab/buttons,
  list buttons, wizard toggle), the Shield diagnoser rule + backup file
  list, CI module list and all docs.
- Verified: no RDP reference remains in shipped code/views/docs; all
  three RDP routes now 404; 15 core pages still render (script #77).

### Node system (kept the transport, adopted the capability surface)
- **Kept** VNM's reverse-tunnel connection model (agent dials out; zero
  inbound ports; works behind NAT) — the objectively better connectivity
  design for this panel's users.
- **Ported from TGVPANEL**: honest engine capability detection
  (`node.capabilities` — KVM/QEMU/LXC/LXD/iptables/bridge/root),
  surfaced as chips on the Nodes cards and the engine matrix on the new
  Node Console; 13 allowlisted diagnostic presets (argv arrays, zero
  shell); interactive host-shell **PTY streaming** over the existing
  agent WebSocket (`pty-open/input/output/close`, idle + lifetime
  caps); LXC container management.
- New **Node Console page** (`/admin/nodes/:id/console`, its own page):
  telemetry strip (CPU/RAM/disk/engines), diagnostics workbench with
  category filters + output terminal, and a real `script(1)` PTY shell —
  admin-only, audit-logged, local AND remote nodes.
- Nodes page cards upgraded: capability chips, bridge, agent version,
  NOT-ROOT warning, Console action.

### LXC Containers — a section of their own
- Sidebar split: **KVM Virtual Machines** and **LXC Containers** are
  separate sections on both the admin and user sides (VM pages retitled
  accordingly).
- New pages: admin list/create/detail, users list/detail — each with a
  real `lxc-attach` console streamed over `/container-console-ws`.
- New APIs: `GET/POST /api/lxc`, `GET /api/lxc/:id`, `POST
  /api/lxc/:id/action`, `GET/POST/DELETE /api/lxc/:id/ports`,
  `GET /api/lxc/templates`.
- New shared modules (panel root + `node-agent/lib/`, identical):
  `lxc-core.js` (create with `lxc-create -t download`, managed config
  section with cgroup v1/v2 limits, **deterministic collision-free
  static IPv4 allocation** scanning existing configs + ARP neighbors,
  NAT bridge preparation via sysctl + iptables MASQUERADE/FORWARD,
  guest netplan/systemd-networkd/ifupdown written into the rootfs before
  first boot, lifecycle actions, root password via chroot chpasswd, SSH
  key injection, iptables DNAT port-forwards with comment-tagged rules),
  `node-diagnostics.js` (allowlisted presets), `node-pty.js`
  (`script(1)` PTY spawner — no native modules).
- Agent: new actions `lxc.*` (list/create/info/action/password/sshkey/
  exec/ports.*) + `node.capabilities`/`node.diagnose` + the PTY stream
  protocol; agent version 1.4.1 → **1.5.0**.
- Panel: `lxc.js` dispatcher (Local Node in-process, remote via the
  agent tunnel) + `containers`/`container_port_forwards` schema; SSH
  host-port range 2330+ with real bind probes; honest failure handling
  (partial node-side containers destroyed on failure, real errors kept
  in the DB).
- Verified: full mock-runtime E2E (#78) + full remote-agent loop (#79)
  including a real PTY echo round-trip through the reverse tunnel.

---


## v3.0.1 - Missing admin/404 template (500 on two admin pages)

- **Fixed**: two admin pages answered `500 Internal server error` instead
  of a clean error page. The code rendered the view `admin/404`, but only
  `views/users/404.ejs` existed in the tree, so Express threw
  `Failed to lookup view "admin/404"` and the VNM Shield error middleware
  answered with a raw 500. Affected routes:
  - `GET /admin/users/<non-numeric-id>/edit` (Invalid User ID)
  - `GET /admin/templates/builtin/<unknown-key>/edit` (Built-in Template
    Not Found)
  Added `views/admin/404.ejs` — admin-flavored, same design language as
  the user 404 page, with defensive locals (renders safely with any
  subset of `{ title, message, code }`, worst case included). Both call
  sites now also pass `code: 400` so the page shows the true HTTP status.
- **Added**: `tests/template-audit.js` — a machine-verified audit of every
  `res.render()` target in first-party code (literal targets plus the
  `platform.js` `page()` registry that feeds its one dynamic render),
  every `include()` path in all views, and a compile check of every
  template. Run it with `node tests/template-audit.js` (50 checks, exit 1
  on any failure). The audit proves `admin/404` was the only missing
  template in v3.0.0.
- **Verified**: fresh-boot A/B — with the template absent the invalid-ID
  route reproduces the 500 byte-for-byte; with it restored both routes
  return 400 + the proper page, the global 404 handler still renders
  `users/404`, and `/admin/users`, `/admin/shield`, `/admin/users/1/edit`
  all still return 200 (9/9 checks).
- Panel `3.0.0 -> 3.0.1`; node agent unchanged (`1.4.1`).

---

## 1. Infinite redirect loop for non-admins (auth)
`checkAdmin` redirected non-admins to `/admin/dashboard` — an admin-only
page — so any non-admin hitting an admin URL bounced between the two
middlewares forever. Non-admins are now sent to `/dashboard`.
Verified: non-admin `GET /admin/dashboard` → 302 `/dashboard`, and
`/dashboard` renders 200 (loop broken).

## 2. Dead dashboard widgets (missing endpoints)
The admin dashboard called `/api/admin/activity` and `/api/system/status`,
which did not exist. Both endpoints are implemented:
- `/api/admin/activity` merges `vm_logs` + the security audit log, newest
  first, respecting the `limit` query param (capped at 50).
- `/api/system/status` reports real host CPU %, memory and disk usage via
  the existing `system-info` module (no fake numbers).
Both are admin-only. Verified live: activity feed shows the login entries;
system status returns CPU % and GB figures.

## 3. 2FA login always failed (CSRF)
The login page sent no `X-CSRF-Token` header, and `/api/login/2fa` is
(rightly) not CSRF-exempt, so the 2FA step could never succeed. The login
page now reads the `csrf_token` cookie and attaches the header on both
login steps.
Verified live with a full round trip: no header → 403; header + wrong
code → 401; header + correct TOTP code → success.

## 4. Wrong "All VMs" sidebar badge
The admin sidebar's "All VMs"/running badges counted from `/api/vms`,
which returns only the logged-in admin's OWN VMs. The sidebar now counts
the whole fleet via `/api/admin/vms` (with a defensive fallback).
Bonus: the header quick-search on admin pages now also searches all VMs
instead of just the admin's own.

## 5. Owner always "Unassigned"
Neither VM list API joined the `users` table, so `owner_username` was
always undefined. Both `/api/vms` and `/api/admin/vms` now join
`users` and return `owner_username`.
Verified live: `owner_username: 'admin'` present in both list responses.

## 6. Discord login flaws
- The OAuth `state` check passed when BOTH values were missing
  (`undefined === undefined`). Both sides must now be present and match.
- Unverified Discord emails were trusted for account matching/creation.
  Discord identities with `verified: false` are now rejected with a clear
  message.
- Bonus (security): Discord-linked login ignored `is_active`, so a
  deactivated user could still sign in with Discord. Fixed.

## 7. Login page defects
- Double submit: pressing Enter dispatched a synthetic `submit` event on
  top of the browser's native implicit submission, firing the login
  handler twice and burning the 8-per-minute rate limit. The shim is
  removed (native Enter submission is enough).
- "Remember me" was never wired to anything server-side; the dead
  checkbox is removed.
- Bonus: `loadLoginBranding()` was defined twice; deduplicated.

## 8. Dead imgur hotlinks + malformed SVG
- The 7 built-in OS template icons hotlinked `i.imgur.com` URLs that 404.
  They now use self-hosted SVGs in `public/images/os/` (ubuntu, debian,
  fedora, centos, almalinux + a generic fallback).
- An idempotent boot migration re-points existing database rows that
  still carry imgur icons.
- All view fallbacks (`onerror` etc.) point at the local generic icon,
  and the "is this a URL?" checks now also accept local absolute paths
  (`/images/os/...`), which they previously rejected.
- Malformed built-in SVG: the "Static Public IPv4" network-type icon had
  SVG path commands (`M12 22.08v-9.53`) inside a `<polyline points>`
  attribute. Split into a proper `<polyline>` + `<line>`.
  Verified via `/api/network-types`: valid markup served.

## 9. Shell-string command execution + RDP validation
- `qemu-img info/resize` went through `execSync` with interpolated
  paths/sizes in a shell string (command-injection surface). Both now use
  `execFileSync` with argv arrays — no shell involved.
- RDP `POST /auto` silently treated any malformed body as "switch off".
  Invalid bodies are now rejected with `400 {"code":"BAD_REQUEST"}`;
  `{enabled: true|false}` (and the string/number variants) still work.
  Verified live: garbage body → 400, `{enabled:false}` → 200.

## 10. Missing Discord link / sign-up pages (were 404)
The OAuth callback redirected to `/link-discord-account` and
`/create-account-discord`, which never existed. Added:
- `GET /link-discord-account` — guides an already-matching account owner
  through linking after signing in.
- `GET /create-account-discord` + `POST /api/create-account-discord` —
  first-time sign-up with username/password validation, clash detection
  (409 on taken username/email), account creation, Discord linking and
  login in one step.
- The Discord handoff (`pendingDiscordAuth`) survives the new session
  rotation (see #11), and a password login mid-flow returns the user to
  the link page instead of the dashboard.

## 11. No session regeneration on login (session fixation)
All four login completion paths (password, 2FA, Discord-linked,
Discord-created) now rotate the session ID and issue a fresh CSRF token,
so a cookie planted before authentication can never become a logged-in
session. Verified live: session cookie value changes across login.

## 12. Guest password leaked to the browser
Both VM list APIs returned the raw `vms.password` column (guest OS
credentials) to any logged-in user. The list endpoints now strip it;
the owner/admin-gated VM detail endpoint still returns it for the
credentials card. Verified live: no `password` key in either list
response.

## 13. "VM stoped successfully" typo
The toast used `` `VM ${action}ed` ``, which only works for start/restart.
All 6 views now map past tenses properly (started / stopped / restarted).

---

## Files touched
- `app.js` — auth, session rotation, Discord, new endpoints + pages,
  icon migration, qemu-img argv execution, list API hardening
- `rdp.js` — `/auto` body validation
- `views/users/login.ejs` — CSRF header, single submit, no Remember me,
  dedup, redirect hint
- `views/users/link-discord.ejs` — NEW
- `views/users/create-account-discord.ejs` — NEW
- `views/partials/admin/sidebar.ejs` — fleet-wide badge counts
- `views/partials/admin/header.ejs` — fleet-wide search on admin pages
- `views/admin/{vms,dashboard,vm-detail,vm-create}.ejs` — local icons,
  past-tense toasts
- `views/users/{vms,dashboard,vm-detail}.ejs` — local icons, past-tense
  toasts
- `public/images/os/*.svg` — NEW: 6 self-hosted OS icons

---

## v2.1.1 - Download resilience fix (mirror 502 on broken-IPv6 hosts)

- **Fixed**: template downloads dying at the TCP layer with no HTTP response
  (`ETIMEDOUT`), surfaced as 502 `TEMPLATE_DOWNLOAD_FAILED`, on hosts with a
  global IPv6 address but broken IPv6 egress - while curl/git worked fine.
  Downloaders now resolve each host into an ordered address list (IPv4 first,
  `VNM_PREFER_IPV6=1` flips) and try each address in sequence, advancing only
  on connect-layer failures. Applies to both the panel and the node agent.
- **Added**: global Happy Eyeballs (`net.setDefaultAutoSelectFamily`) for all
  outbound sockets in both processes - opt out with `VNM_NO_HAPPY_EYEBALLS=1`.
- **Added**: per-address connect deadline in the agent downloader
  (`AGENT_ADDR_CONNECT_TIMEOUT_MS`, default 6s).
- **Improved**: 502 diagnostics now list, per URL, every address + family
  attempted, and call out explicitly when no URL ever returned an HTTP
  response (TCP-level reachability problem, not a mirror outage).
- Panel `2.1.0 -> 2.1.1`; node agent `1.3.0 -> 1.4.0` (agent protocol
  unchanged - purely client-side downloader behavior).

---

## v2.1.2 - VM boot + Remote Desktop fix (no-KVM hosts)

- **Fixed**: VMs failing to start on hosts without usable `/dev/kvm`.
  `startQemuVM()` fell back to TCG software emulation but still passed
  `-cpu host`; real QEMU exits with code 1
  (`qemu-system-x86_64: CPU model 'host' requires KVM or HVF`) before the
  VM ever boots. When KVM is unavailable, any CPU configuration whose base
  is `host` (the panel default, the `host` preset, the implicit base of
  custom CPU names) is now substituted with the TCG-compatible `max`
  model at launch time, preserving any `,model-id=...` suffix. Stored
  settings are untouched - a KVM-capable host keeps using them.
- **Fixed**: CPU presets reaching QEMU under their UI key instead of their
  real QEMU model name (`skylake` -> `Skylake-Client`,
  `cascadelake` -> `Cascadelake-Server`, `corei7` -> `Haswell`); real QEMU
  refuses unknown models at startup.
- **Fixed**: Remote Desktop setup dying with
  `Timed out while waiting for handshake`. QEMU's user-mode forwarder
  accepts the host-side connection long before the guest has sshd up
  (first boots take minutes under TCG), so a single 15s attempt failed
  whole setups. `waitForGuestSsh()` now retries until the guest is really
  reachable (default 10 min, `RDP_SSH_WAIT_MS`), classifying errors
  honestly (refused / handshake / auth) and never retrying bad passwords.
- **Fixed**: RDP setup trusting a stale `status` column. A QEMU that
  crashed after a healthy start left the VM `running` in the DB forever;
  the RDP preflight (and the exit handler) now check the actual QEMU
  process and correct the state instead of hanging on SSH.
- **Improved**: VM start failures now surface QEMU's own diagnostic line
  in the API error (e.g. the `CPU model 'host'` message above) instead of
  a bare exit code; the panel logs the effective CPU model and
  acceleration mode on every start.
- Panel `2.1.1 -> 2.1.2`; node agent `1.4.0 -> 1.4.1` (shared
  rdp-guest.js gained the SSH wait loop; agent protocol unchanged).
