# VNM Panel v5.0.0 — "Nova 2" full redesign

## New app shell
- Floating inset sidebar (rounded, brand card, tinted icon tiles per section, active tile in the Nova gradient, count badges).
- Floating command-bar header (breadcrumb, Ctrl+K search, status, theme switch, notifications, user menu).
- Collapsed icon rail (80px), phone drawer; header/content always aligned.

## Dashboards (admin + user)
- Mesh-gradient hero with live greeting, date, gradient username and actions.
- Larger mono KPI tiles, compact quick-action chips, bento ratios (1.65 : 1 and 1.35 : 1).

## Every inner page
- Banner page headers (grid + glow), pill wizard stepper on create flows.
- Login: split-screen hero (from v4.2.1).

## Fixes carried from v4.2.x
- /api/settings allowlist (no anonymous secret leak); /api/iso-list requires login.
- Stat-tile count-up no longer sticks on stale values.
- Light-theme alert rows, phone eyebrow wrapping.

## Verification
Template audit 61/61 · route sweep 733 checks, 0 × 5xx · interactions 15/16 (remaining item is intended Ctrl+K behaviour) · all overlays cover shell · 390px no horizontal scroll on dashboard, VMs, create, users.
