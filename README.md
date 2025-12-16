# WebSocket Admin/User Popup Control

A simple Node.js WebSocket demo where admins review login attempts and trigger user popups (wrong password, require 2FA, wrong 2FA). Multiple admins/users can coexist, separated by a shared `id` in the page URL.

## What’s here
- `server.js`: Static file server + WebSocket server (`/ws`). Keeps admin/user sockets scoped per `id`; relays login attempts and 2FA codes to matching admins; admins respond with popups/actions.
- `public/admin.html`: Dashboard per `id` with active users, IP/User-Agent, per-user terminal logs, and actions: Wrong password, Require 2FA, Wrong 2FA.
- `public/user.html`: Roblox-themed login form wired to WebSocket. Sends username/password to admin, listens for admin popups, includes a 2FA modal that can send codes back.
- `public/login.php`: PHP version of the user page. Add `?ws=true&id=ABC` to enable the same WebSocket flow in PHP; omit `ws` (or set false) to run the original PHP-only behavior.

## How it works
1) Start the server: `npm install && npm start` (serves http://localhost:8080).
2) Pair users/admins by URL `id`:
   - User: `http://localhost:8080/user.html?id=ABC` or `http://localhost:8080/login.php?ws=true&id=ABC`
   - Admin: `http://localhost:8080/admin.html?id=ABC`
   Only matching `id` values see each other; different ids are isolated.
3) User submits login → server forwards `{username, password, ip, userAgent}` to admins for that `id`.
4) Admin card actions:
   - Wrong password → user gets failure popup.
   - Require 2FA → user 2FA modal opens; user submits code → admin sees code.
   - Wrong 2FA → user sees invalid 2FA message, Verify re-enables for retry.
5) Admin can broadcast a popup to all users in that `id`.

## Key behaviors
- WebSocket path: `/ws?role=user|admin&id=XYZ`
- Per-`id` buckets prevent cross-talk between different admin/user groups.
- User metadata (IP, User-Agent) attaches to login/2FA events and user list.
- PHP page toggle: `login.php?ws=true&id=XYZ` enables WS; without `ws`, it uses the legacy PHP flow.
- 2FA retry: “Wrong 2FA” re-enables Verify and shows inline error on the user modal.

## Quick test matrix
- Same `id`: user login appears in admin terminal; admin actions reach that user.
- Different `id`: events are ignored by other ids.
- 2FA flow: Require 2FA → user enters code → admin sees code → Wrong 2FA → user can retry; or proceed after correct handling.
# LiveLogin
