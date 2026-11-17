# 0006 — How the server is put together

2026-11-17 · made while building M0 · **for the owner to confirm**

## Enforcement

- **A write needs a `Permit`.** `server/src/authz.rs` is the only place one
  is made — from a decision of `pilottree_core::authz`, from the platform
  administrator check, or for the system itself — and every function that
  writes takes one. An event can only be appended with a permit, so nothing
  changes without a record of who changed it.
- **A route cannot be registered without a policy** (`Api::route`): public,
  a session at some stage, signed in, or platform administrator, plus whether
  identity must have been confirmed in the last ten minutes. The router, the
  OpenAPI listing and the test that walks every route against the people it
  excludes are all built from that one table.
- **Changes to grants, roles, AI policies and the tree's shape** take an
  advisory lock, load the snapshot inside the transaction, ask the core, and
  only then write. Before commit the state actually written is checked once
  more for a project owner (`ensure_owner_remains`).
- **Read paths decide against a cached snapshot**, reloaded when a counter
  bumped by triggers (`authz_epoch`) says something it depends on changed —
  one cheap query per request, and correct with more than one server.
- **SQL is static text.** sqlx 0.9 refuses a query string assembled at run
  time; shared fragments are macros that expand to literals.

## Signing in

- Password (Argon2id, the crate's defaults) then a second factor. Sessions
  are opaque random tokens, stored hashed; the token changes when the second
  factor succeeds. A one-time code is accepted once (its time step is
  remembered).
- `HttpOnly`, `SameSite=Strict` cookie; a request that changes something and
  names another origin (`Origin`, or `Sec-Fetch-Site`) is refused.
- Five failures in a row lock a username for fifteen minutes. There is **no
  limit by address yet**: anyone can lock a known username out for a while,
  and failed attempts are written to the event log without a cap.
- Passwords: at least twelve characters, a short list of the obvious ones,
  not containing the username. **No check against a list of breached
  passwords yet** (SPEC §20 asks for one).
- API tokens (`pt_…`) carry a scope — capabilities and a subtree — that
  narrows their account's permissions. They cannot do anything that needs
  identity confirmed, nor administer the platform.

## Events

One append-only table. Each row's hash covers every column and the hash of
the row before; a trigger refuses `UPDATE`, `DELETE` and `TRUNCATE`.
`GET /api/v1/admin/events/verify` and `pt doctor` walk the chain. Events
about a node are the tree's audit trail (`audit.read`); the rest (sign-ins,
accounts, settings) are the platform administrator's.

## Left for later, on purpose

(Passkeys, the list of breached passwords and the limit by address were done
after M0: decision 0008.)

| What | Why not now | When |
| --- | --- | --- |
| Passkeys | The maintained library (webauthn-rs) is MPL-2.0 and links OpenSSL; whether that fits "compatible with MIT" is the owner's call. The table exists. | on the owner's answer |
| E-mail codes, OIDC | decision 0004 | after M0 |
| The signing key | Nothing is signed until operation tickets (M3). The master key is created at first start. | M1 |
| A database role without `UPDATE`/`DELETE` on `event` | Needs a second role in every installation; the trigger already refuses. | with the backup work, M1 |
| Request and response schemas in the OpenAPI listing | The listing has every route and its policy. | before the API is declared stable |
| Rate limiting by address | above | M1 |
