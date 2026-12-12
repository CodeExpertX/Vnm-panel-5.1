# VNM Panel v4.2.2 — deep QA pass (on top of the v4.2.1 "Nova" redesign)

Tested against a seeded instance (4 users, 8 VMs in mixed states, LXC/LXD containers, tasks) in dark + light
theme, desktop + 390px mobile, as admin / normal user / anonymous.

## Security
1. **Anonymous secret leak — `GET /api/settings`** returned *every* row of the `settings` table to
   unauthenticated callers. That table also holds `shield.backup.passphrase` (backup encryption key),
   `alert_discord_webhook` and internal Shield state. Now an allowlist of the 8 branding/session keys the
   UI uses (`site_*`, `panel_*`, `session_timeout`, `max_sessions`). Verified with planted canary values.
   **If this panel was ever internet-facing on an earlier version, rotate the backup passphrase and the
   Discord alert webhook.**
2. `GET /api/iso-list` listed server ISO filenames to anonymous callers → now requires login.

## Bugs fixed
3. **Stat tiles stuck on stale numbers** (e.g. 3/0/2 with 8 VMs listed): the count-up animation wrote back the
   value it captured at start, overwriting the live value. It now yields as soon as anything else updates the tile.
4. **Header misplaced when the sidebar is collapsed** (stayed at x=260 while content moved to 76).
5. VM list: row action buttons wrapped onto a second line, "32.0 GB" broke across lines, and checkboxes were
   bright white boxes in dark mode (no `color-scheme`).
6. Nova layer: dot-grid overlay had replaced the Aurora noise layer and sat above content (z-index) → moved to
   `html::before` at z -1, noise layer restored.
7. Version label defaults updated (V4.2); `/api/settings` defaults no longer say V3.0.

## Verified (no change needed)
- 733 route checks as admin / user / anonymous: no 5xx, no auth bypass on any guarded route.
- Cross-user access: another user's VM/container API routes all refused; `/vm/:id` pages are data-less shells.
- All 57 modal overlays cover sidebar and header; dropdowns/command palette stack correctly.
- Login rate limiter (HTTP 429) works and its message renders correctly.
- Bundled tests: template audit 61/61, Proxmox/four-elements 80/80 (needs `npm i --no-save acorn`).

## Notes (not changed)
- `tests/proxmox-four-elements.js` requires `acorn`, which is not in package.json.
- checkAuth/checkAdmin log a line for every authenticated request, which is noisy in production logs.
- Icons come from the Font Awesome CDN and fonts from Google Fonts; fully offline installs fall back to system
  fonts and lose icons unless these are self-hosted.
