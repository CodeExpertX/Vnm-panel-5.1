# VNM Panel v3.5.2 — Changelog

Proxmox VE OS support (ported from the TGVPANEL reference implementation and
adapted to VNM's multi-node architecture) + deep bug-fix sweep + the completed
"four elements" node audit.

---

## 1. Proxmox VE OS feature (NEW)

Proxmox VE (a Debian-based virtualization platform) is now a first-class OS
type: any VM can be provisioned as a full nested hypervisor with its own HTTPS
web UI, unattended, from the official Debian cloud images.

### Files touched / added

| File | What |
|---|---|
| `app.js` | `proxmox_ve_8` / `proxmox_ve_9` templates in `OS_TEMPLATES` (VNM conventions: `download_urls` fallback arrays, local SVG icon, `archived` flag + `category`, `web_port`, `proxmox_codename`, `proxmox_gpg_url`, `base_cache_key`); helpers `isProxmoxTemplate()`, `getProxmoxWebUiPort()`, `sanitizeVmHostname()`, `sanitizeDnsServerList()`, `resolveAvailableProxmoxWebPort()` (per-node scoped, optional bind probe); `generateProxmoxCloudInitConfig()` unattended PVE bootstrap; `writeNoCloudIso9660()` pure-JS ISO fallback wired into `createCloudInitSeed()`; create/edit/reinstall/start route integration; VM row enrichment (`enrichVmRow()`); `GET /api/nodes/four-elements` |
| `public/images/os/proxmox.svg` | Orange Proxmox VE icon (from TGVPANEL) |
| `views/admin/vm-create.ejs` | Proxmox template cards badged `hypervisor • :8006`, template details (Web UI row + description), *Proxmox Web UI Port* field (NAT), review row, client-side port/RAM validation |
| `views/admin/vm-edit.ejs` | *Proxmox Web UI Port* field (shown for Proxmox VMs, both network modes), `isProxmoxEditVm` server-rendered guard, client-side validation, stale `http_port` never sent for non-Proxmox VMs |
| `views/admin/vm-detail.ejs`, `views/users/vm-detail.ejs` | *Proxmox VE Web Console* card (`https://<host>:<port>`, Copy + Open buttons), Access Information row, correct icon |
| `node-agent/lib/qemu-launcher.js` | `isProxmoxVm()` / `getProxmoxWebPort()`; `hostfwd=tcp::<web-port>-:8006` on the NAT netdev; pre-spawn bind probe for the web port |
| `node-agent/lib/vm-provision.js` | `resolveProxmoxWebPort()` (probe + walk up, never colliding with the SSH forward); pure-JS ISO-9660 fallback for nodes without genisoimage/mkisofs/xorriso/cloud-localds |
| `node-agent/agent.js` | `vm.provision` resolves + returns the node-adjusted web port (panel persists it), same payload shape as the SSH port |
| `nodes.js` | four-elements verification (see §3) |
| `docs/PROXMOX_OS.md` | Full user/operator documentation |
| `tests/proxmox-four-elements.js` | 80-check machine verification of the real shipped code |

### Behaviour

- **Create**: pick a Proxmox card → optional Web UI port field (auto-picks a
  free 8006+ port, per node, bind-probed locally / agent-probed remotely,
  never equal to the VM's SSH port) → cloud-init seed with the unattended PVE
  installer (pve-no-subscription repo, proxmox-ve meta package, vmbr0 bridge,
  serial GRUB, idempotent marker file) → NAT VMs forward `host:web-port →
  guest:8006` on top of the SSH forward. `proxmox_ve_8` reuses the shared
  Debian 12 cloud-image cache (`base_cache_key`) so its base image is
  downloaded at most once per host — on the panel and on every node agent.
- **Reinstall to Proxmox**: adopts the 40G default disk when the current disk
  is smaller, resolves a free web port, re-seeds cloud-init; **reinstall away
  from Proxmox** resets the stale web port to 80.
- **Edit**: stopped Proxmox VMs expose the Web UI port; 1024-65535 range and
  SSH-collision validated in both directions (API + browser).
- **Detail pages** (admin + user): Web Console card with the exact URL
  (VM's public IPv4 for bridged VMs, node address for remote-node VMs),
  `root@pam` login hint, first-boot timing note.
- **Remote nodes**: identical behaviour via the agent — the panel sends the
  same generated cloud-init, the agent probes/attaches the web forward at
  provision and at every start.

---

## 2. Deep bug fixes

1. **Icon precedence/null crash (7 views)** — `tmpl.icon && tmpl.icon.startsWith('http') || tmpl.icon.startsWith('/')`
   evaluates as `(a && b) || c`; with a NULL icon (custom DB templates can
   have one) the second operand threw a TypeError, killing the whole template
   grid / VM card render, silently caught. Fixed in `admin/vm-create.ejs` (×2),
   `admin/vm-detail.ejs`, `users/vm-detail.ejs`, `admin/vms.ejs` (×2),
   `users/vms.ejs` (×2).
2. **Remote static_public VMs booted behind user-mode NAT** — the node agent's
   launcher checked `vm.network_type === 'bridge'`, a value the panel NEVER
   sends (its vocabulary is `nat` | `static_public`). Every bridged VM on a
   remote node silently got QEMU user-mode NAT + an SSH hostfwd instead of its
   public bridge port. The launcher now mirrors the panel's semantics
   (non-NAT → bridge with `bridge_device || 'vmbr0'`), and the pre-spawn port
   probes skip bridged VMs.
3. **Edit-route input validation missing** — the create route validates
   `vm_name` / `hostname` / `username`, but the edit route accepted the same
   fields unvalidated — a hostname containing a newline injected arbitrary
   cloud-init YAML into the regenerated seed. Same patterns now enforced on
   edit.
4. **`http_port` was not editable at all** — the field was missing from the
   edit route's destructure; nothing could ever change a stored web port.
5. **Built-in template VMs showed the generic icon** — the `template_icon`
   JOIN only sees the `os_templates` DB table (custom templates + edited
   built-ins), so every stock-template VM rendered `⚫`/generic.svg. The API
   now merges the built-in registry's icon/name onto the row
   (`enrichVmRow()`), and adds `is_proxmox` / `web_ui_port` for Proxmox VMs.
6. **YAML breakage/injection via guest passwords** — passwords are
   interpolated into single-quoted YAML flow scalars; a `'` produced invalid
   YAML (cloud-init then failed to parse user-data — VM booted with no
   credentials), and a newline could inject directives. Both generators now
   strip newlines and escape `'` → `''` per the YAML spec.
7. **Cloud-init seed creation hard-failed without an ISO tool** — a minimal
   host without genisoimage/mkisofs/xorriso/cloud-localds could not create
   ANY cloud-init VM ("No ISO creation tool available"). Both the panel and
   the node agent now fall back to the built-in pure-JS ECMA-119 ISO-9660 +
   Rock Ridge writer (`writeNoCloudIso9660`).
8. **Reinstall trusted a possibly-corrupt cache blindly** — the local reinstall
   path used `fs.existsSync()` alone (no qemu-img validation, no quarantine),
   unlike the create path. It now validates, quarantines invalid caches, and
   reuses the shared base cloud-image cache via `base_cache_key`.
9. **Remote reinstall didn't send the VM's custom port-forward rules** in the
   `vm.provision` payload (create did) — the agent's creation-time port
   probing silently skipped them. Now included, matching the create payload.
10. **Stale `http_port` leak on the create form** — the (NAT-gated) Proxmox
    port field stayed in the form after switching back to a normal template
    and was submitted as that VM's `http_port`. It is now stripped for
    non-Proxmox templates both in the create form and the edit form.
11. **Seed meta-data hostname unsanitized** — `buildCloudInitFiles()` embedded
    the raw hostname into `local-hostname:` (same YAML injection class as #3);
    now routed through `sanitizeVmHostname()`.

---

## 3. Four-elements node audit (completed)

The earlier session's audit definition was lost; it was **re-derived from the
node definitions in `nodes.js`**. Every node is defined by four core elements:

- **DB row**: `name` (identity) · `mode` (`local`/`remote`) · `status`
  (`online`/`offline`/`pending`) · `address`/auth (remote: agent token hash +
  dial-in address; local: hostname)
- **Live connection entry** (the `connections` map): `ws` (OPEN socket) ·
  `lastSeen` (valid heartbeat) · `pending` (Map) · `transfers` (Map) — the
  four elements documented at the top of the file.

`nodes.js` gains `verifyNodeFourElements()`, `verifyConnectionFourElements()`
and `reverifyFourElements()`. The interrupted **"Step 1: quick re-verify
multi-node four elements at startup"** pass now runs inside `ensureSchema()`
on every panel boot (never throws; per-node ✓/✗ log; safe repair of
impossible status values) and is also exposed on demand via
`GET /api/nodes/four-elements` (admin).

---

## 4. Version housekeeping

`package.json` → 3.5.2, startup banner, README badge + feature table,
`install.sh` / `vnm-installer.sh` `VNM_VERSION`, offline-bundle comment.

## 5. Verification

- `node --check` on every modified JS file — clean.
- `tests/template-audit.js` — **61/61** (every view compiles, every
  render/include target resolves).
- `tests/proxmox-four-elements.js` (NEW) — **80/80**: template registry
  metadata, Proxmox detection across row/payload shapes, web-port fallbacks
  and per-node collision walk-up, hostname/DNS sanitization (YAML + shell
  injection), generated cloud-config content (NAT + static + PVE9), ISO-9660
  fallback bytes (PVD/terminator/volume-id), four-elements verifier against a
  stub DB (healthy/broken/null rows, status repair), YAML password escaping,
  and static-analysis wiring of every integration point listed above.
