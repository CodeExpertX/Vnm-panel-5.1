# VNM Panel v4.2.1 — "Nova" design pass + UI bug fixes

## New
- `public/css/vnm-nova.css` — pure-CSS design layer loaded after admin/motion/platform CSS in all 53 views
  (cyan→blue signature, Space Grotesk / Inter / JetBrains Mono, bento cards, glass sidebar with glow
  active state, refined tables/badges/forms/modals, polished light theme, reduced-motion safe).
- Split-screen login (`views/users/login.ejs`): hero + feature tiles beside the sign-in card; stacks on mobile.

## Bugs fixed
1. **Header pushed 260px right / clipped on every admin+user page** — `.admin-main` kept a
   transform from its page-in animation (`fill-mode: both`), which made the fixed header position
   relative to it. Animation moved to `.admin-content`; source rule neutralised in `vnm-platform.css`.
2. **Stray diagonal line across the login card** — `.login-card::before` was both a 3px accent bar
   and the rotating conic ring from vnm-motion.css.
3. **Breadcrumb truncated** ("KVM Virtual Machin") — current page now gets the room.
4. **Dashboard sections touching** (no gap between rows) — consistent vertical rhythm added.
5. **Inline white "New VM" button** on the admin dashboard replaced with the primary style.
6. Version label showed "V3.0"; default is now V4.2.

Verified: template audit 61/61, `node --check app.js`, all 27 admin/user pages return 200 with the
header at x=260, no JS page errors, no horizontal overflow at 390px.
