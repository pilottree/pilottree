# 0004 — What M0 contains

2026-11-16 · decided by the owner

SPEC §13 lists M0 in one line, and §4, §15 and §20 each add to it. This is
the cut.

**In M0**

- Sign-in: password (Argon2id), TOTP, passkeys, recovery codes. The second
  factor is required.
- Initialisation with a one-time setup code; `pt admin recover`.
- Accounts, invitations, sign-in sessions and forced sign-out, API tokens
  with a scope.
- The tree, edges, environments; the registries of node types, edge types,
  capabilities and event types.
- Grants with expiry and reason; the AI policy of a node; the simulation
  page; the audit trail.
- The event table, hash-chained; in-app notifications.
- The emergency stop as data the decision already obeys (its button is M3).
- Tables only, no API: `work_item`, `incident`, `secret_ref`.
- `pt server`, `pt admin recover`, `pt doctor`.
- The web console in Traditional Chinese and English, usable at phone width.

**Not in M0**

- E-mail codes and OIDC sign-in (the interfaces are left open).
- The approval queue and command-pattern rules (M3). Until then an operation
  whose decision is "approval" is refused with a message saying so, and the
  simulation shows "approval".
- The Linux user of an account: a column only; the agent creates it in M1.
- Backup before a migration: with the backup itself, in M1.
- `agent`, `session`, `turn`, `approval`, `memory_entry`, `doc`,
  `browser_instance`, `service_account`.

**Order of work**

1. Repository, tools image, checks, these records.
2. The authorization module and its tests — reviewed by the owner before
   anything is built on it.
3. Tables, registries, events.
4. Initialisation and sign-in.
5. The API for the tree, grants, simulation and audit.
6. The web console.
7. Installation guide; install from scratch; report against §13.
