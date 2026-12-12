# VNM Panel v5.1.0 — Advanced VM hardware

New per-VM options (Edit VM → "Advanced Hardware"; shown on the VM detail → Hardware tab). VM must be stopped to change them.

| Option | QEMU effect |
|---|---|
| Firmware BIOS / UEFI | OVMF pflash (per-VM NVRAM copy) or `-bios`; falls back to BIOS with a log warning if OVMF is not installed |
| Boot priority | `-boot order=nc` (PXE first) / disk; ISO-first still supported |
| Boot menu | `-boot menu=on` |
| Disk cache | `cache=none/writeback/writethrough/directsync/unsafe` |
| Disk async I/O | `aio=native` (only applied with cache none/directsync, otherwise safely ignored) |
| TRIM / discard | `discard=unmap` |
| Video adapter | `-vga std/virtio/qxl/cirrus/none` |
| Hardware clock | `-rtc base=localtime` for Windows guests |
| Memory balloon | `virtio-balloon-pci` |
| Entropy device | `virtio-rng-pci` |
| Guest agent | virtio-serial + `org.qemu.guest_agent.0` socket |
| USB tablet | `-usb -device usb-tablet` (accurate VNC mouse) |

All values are strict allowlists (nothing free-text reaches the QEMU argv). Defaults equal the previous behaviour, so existing VMs are unchanged. Columns are added automatically on startup. Raw "Extra QEMU Arguments" still override anything.

Tested: save/read round-trip, rejection of injected values (400), launch argv captured with a stub QEMU, route sweep 0×5xx, template audit 61/61, proxmox-four-elements clean.
