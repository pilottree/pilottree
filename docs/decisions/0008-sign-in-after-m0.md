# 0008 — Sign-in: what was added after M0

2026-11-17 · decided by the owner (answers to the M0 report)

Three things decision 0006 left open.

## Passkeys

- **Library**: webauthn-rs 0.6, licensed MPL-2.0. The owner accepted it:
  MPL is copyleft per file — a change to one of its files stays MPL — and
  places no condition on the program that uses it, so PilotTree stays MIT.
  `deny.toml` allows MPL-2.0 for this reason and says so. (The version in use
  no longer links OpenSSL, which 0006 had also listed as a concern.)
- **A passkey is a second factor**, after the password — an alternative to
  the authenticator app, not a way to skip the password. An account needs at
  least one of the two; the last cannot be removed.
- **User verification is required** at registration and at every use (the
  device asks for its PIN or a fingerprint). That is why a passkey alone
  confirms identity before a sensitive action, where the app needs the
  password with it.
- **Where it works**: a browser offers passkeys only on HTTPS (or
  `localhost`) and only for a host name. Where the public URL is anything
  else the server says passkeys are unavailable and the console does not
  offer them.
- A challenge waits in the database (`passkey_ceremony`) for five minutes,
  belongs to one session and one purpose (register, sign in, confirm), and
  is deleted by the first answer, right or wrong.
- `cargo deny` reports RUSTSEC-2023-0071 (`rsa`, timing on private-key
  operations) through this library. It is ignored with the reason written in
  `deny.toml`: the server only verifies signatures and holds no RSA private
  key. To be removed when a fixed `rsa` is released.

Not done: signing in with a passkey alone (no password), and a policy such
as "administrators must use a passkey".

## Passwords found in breaches

A list is built into the server (`server/assets/`, 72,957 entries): from
SecLists (MIT), every entry of twelve characters or more of three of its
lists, lower-cased. A new password is refused when its lower-case form is on
the list. Offline, nothing is sent anywhere; `server/assets/README.md` says
how to rebuild it.

## Too many failed attempts

- **By username** (as before): five failures in a row lock it for fifteen
  minutes.
- **By address** (new): twenty failures from one address in fifteen minutes,
  whatever the usernames, and the address is refused for the rest of the
  window — before any password is checked.
- A refused attempt is not recorded, so the event log cannot be filled by
  hammering a locked account or from a locked address. The answer says how
  many seconds are left.
- Both thresholds and the window are settings.

Still true: someone who knows a username can lock it for fifteen minutes
from five different addresses or with five tries. The remedy the owner asked
for is the lock itself; exempting devices that have signed in before
(a device cookie) is the known next step if it becomes a nuisance.
