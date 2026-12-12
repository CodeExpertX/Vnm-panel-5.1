# Proxmox VE OS Templates (KVM)

VNM Panel can provision **Proxmox Virtual Environment** as a regular QEMU/KVM
virtual machine, turning any VM into a nested hypervisor with its own web UI.
Implemented in v3.5.2 (ported from the TGVPANEL reference implementation and
adapted to VNM's template conventions and multi-node architecture).

| Template key | Base image | Proxmox repo | Default spec |
|---|---|---|---|
| `proxmox_ve_8` | Debian 12 "Bookworm" generic cloud image | `pve bookworm pve-no-subscription` | 4 vCPU · 4096 MB · 40G disk |
| `proxmox_ve_9` | Debian 13 "Trixie" generic cloud image | `pve trixie pve-no-subscription` | 4 vCPU · 4096 MB · 40G disk |

`proxmox_ve_8` declares `base_cache_key: debian_12_cloud`, so it **reuses the
shared Debian cloud-image cache** — a host that already cached Debian 12 never
re-downloads its base image for a Proxmox VM (on the panel AND on remote nodes
via the agent's own template cache).

## How provisioning works

1. **Template pick** — Admin → Create VM → the Proxmox cards are badged
   `hypervisor • :8006`. Selecting one reveals the *Proxmox Web UI Port* field
   and shows the template description + default spec (4 vCPU / 4 GB / 40G).
2. **Cloud-init seed ISO** — `generateProxmoxCloudInitConfig()` (app.js) writes
   a `#cloud-config` that:
   - sets `hostname` / FQDN (sanitized, `<host>.proxmox.local` when no domain given)
   - sets the root password (`chpasswd`)
   - writes `/usr/local/sbin/vnmpanel-install-proxmox.sh` (mode 0755) and a
     oneshot systemd unit `vnmpanel-proxmox-setup.service` guarded by the
     marker file `/var/lib/vnmpanel-proxmox-installed` (idempotent re-runs)
   - the installer adds the Proxmox GPG key + `pve-no-subscription` APT repo,
     installs `proxmox-ve` (kernel, postfix, chrony, ifupdown2), removes the
     enterprise/ceph repos, keeps the serial console in GRUB
     (`console=tty0 console=ttyS0,115200n8`) and reboots into the PVE kernel
   - network mode is honoured:
     - **NAT**: primary NIC stays DHCP (QEMU user-mode), `vmbr0` is created as
       an internal `10.10.10.1/24` bridge with masquerade for nested guests
     - **Static public IPv4**: the primary NIC becomes a bridge port and
       `vmbr0` takes over the VM's public address/gateway (dotted-quad
       netmasks are converted to CIDR)
   - the seed ISO is produced by `genisoimage`/`mkisofs`/`xorriso`/
     `cloud-localds` when available, otherwise by the built-in pure-JS
     ISO-9660 + Rock Ridge writer (`writeNoCloudIso9660`) — both on the panel
     and inside the node agent
3. **Port forwarding (NAT)** — QEMU user networking forwards:
   - host `ssh_port` → guest 22
   - host `http_port` (Web UI) → guest 8006
   The web port auto-increments from 8006 when taken (second NAT Proxmox VM
   gets 8007), is scoped **per node** (multi-node aware), is bind-probed on
   the panel for local VMs / on the agent for remote VMs, and it is guaranteed
   to never collide with the VM's own SSH port. On remote nodes the agent
   resolves the actual free web port at provision time and the panel persists
   what it returns.
4. **VM detail pages** (admin + user) show a *Proxmox VE Web Console* card with
   the `https://<host>:<port>` URL (uses the VM's public IPv4 for bridged VMs,
   the node's address for remote-node VMs) and the orange Proxmox icon from
   `/images/os/proxmox.svg`.
5. **Edit page** — stopped Proxmox VMs expose the Web UI port field; validation
   rejects ranges outside 1024-65535 and any collision with the SSH port (in
   both directions). Non-Proxmox VMs never send `http_port`, so their stored
   value is untouched.
6. **Reinstall** — switching a VM to Proxmox adopts the template's 40G default
   when the current disk is smaller, resolves a free web port, and re-seeds
   cloud-init. Switching *away* from Proxmox resets the stale web port to 80.
7. **Multi-node** — remote nodes provision Proxmox VMs identically: the panel
   sends the same generated cloud-init, the agent's `vm.provision` probes the
   web port and its `qemu-launcher` attaches the `:8006` hostfwd at every
   start (with a pre-spawn bind check and a loud warning if a legacy row has
   web port === SSH port).

## Access after boot

- **Web UI**: `https://<host-or-vm-ip>:<web-port>` — login `root@pam` with the
  VM password set in the panel (plain PAM realm, no realm selection needed).
- **SSH**: `ssh root@<host> -p <ssh_port>` (NAT) or the VM's public IP (bridged).
- The installer runs asynchronously at first boot; progress is streamed to the
  VM console and `/var/log/proxmox-install.log` inside the guest. The machine
  reboots once into the Proxmox kernel before the web UI answers on :8006.

## Requirements

- Nested virtualization is only needed for running nested KVM guests *inside*
  Proxmox; the PVE web UI and LXC work without it.
- The VM needs at least the template defaults (4 vCPU / 4 GB / 40G) for a
  comfortable install; the create form enforces a 2048 MB floor and the
  reinstall path enforces the disk upsize.

## Hardening notes

- `dns_servers`, hostnames and usernames are sanitized before they are embedded
  into the generated installer script / YAML (no shell or YAML injection).
- Guest passwords are escaped for YAML single-quoted scalars in every
  cloud-init generator (a `'` in a password no longer breaks user-data).
- The edit API validates `vm_name` / `hostname` / `username` with the same
  patterns as the create API (the edit path previously accepted anything,
  including newlines — a cloud-init YAML injection vector).

## API surface

- `GET /api/os-templates` now includes `proxmox_ve_8` / `proxmox_ve_9` with
  `category: 'hypervisor'`, `web_port: 8006`, `description` and
  `base_cache_key` metadata (credentials stripped as before).
- `GET /api/vms/:id` (and the VM list endpoints) add `is_proxmox` +
  `web_ui_port` for Proxmox VMs, and fill the built-in template icon/name
  for every stock-template VM (previously they all fell back to generic.svg).
- `GET /api/nodes/four-elements` (admin) re-runs the node four-elements audit
  on demand — the same pass runs automatically at panel startup.
