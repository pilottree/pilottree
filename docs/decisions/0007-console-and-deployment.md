# 0007 — The web console and the deployment

2026-11-17 · made while building M0 · **for the owner to confirm**

## Console

- React and TypeScript, built with Vite. Three runtime dependencies: `react`,
  `react-dom`, and `qrcode-generator` for the authenticator QR code. No
  router, state or component library: the address bar is the state, and the
  components are a page of `ui.tsx`.
- **Every string a person reads is in `web/src/locales/`.** `npm run check`
  fails when the locales differ in keys, when the code asks for a key that
  does not exist, or when a key is no longer used. Names registered at run
  time (a capability, a kind of node) fall back to their key.
- An error is shown by its code (`error.<code>`), so it is translated; the
  server's English message is the fallback for a code the console does not
  know.
- When the server answers `reauth_required`, the console asks for the
  password and a code and repeats the request — once, in one place
  (`api.ts`).
- Setting an AI policy to "full" always asks for confirmation, and says so
  when the node is in a production environment (SPEC §17).
- Sizes are in `rem`; body text is 15px at the default root size; colours are
  tokens with a dark variant; the layout becomes one column under 48rem.

## Deployment

- One image (`deploy/Dockerfile`): the `pt` binary and the built console,
  running as an unprivileged user, with `pt healthcheck` for the container's
  health check.
- One compose file: the server and PostgreSQL 18, two volumes.
- **The database password is a file** (`deploy/secrets/`, made by
  `deploy/init.sh`), passed as a Docker secret. Nothing secret is in the
  environment, in `.env` or in the compose file.

## How it is checked

`make e2e` installs from scratch the way `docs/INSTALL.md` says and walks
through the console in a real browser (Playwright, in its own container):
first start, the authenticator app, a node, an AI policy, an invitation
accepted on a phone-sized screen, a grant, the simulation for a person and
for their AI, the history, both languages, the identity confirmation, signing
out and in. It fails on any error in the browser's console, and ends with
`pt doctor`.

It is not part of `make check`: it builds the image and takes a few minutes.
