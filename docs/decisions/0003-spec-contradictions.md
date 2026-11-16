# 0003 — Where the specification contradicted itself

2026-11-16 · decided by the owner

| # | The contradiction | Decision |
| --- | --- | --- |
| 1 | Shared memory is "approved automatically" (§1, §6) and "reviewed by default" (§11). | A setting. The factory default is review; a team may switch to automatic. |
| 2 | A second factor is "recommended" (§11) and "required before entering" (§20). | Required. |
| 3 | "All state is the database and the data directory" (§3), yet the master key and the signing key are files elsewhere (§20). | The keys live in the data directory, go into the backup, and **a backup is always encrypted**. |
| 4 | Four statements about secrets in the database (§11, §15, §19, §20). | PilotTree's own authentication data (TOTP seeds, hashes of tokens and codes) is in the database, encrypted or hashed. Secrets of the managed project are never there: only references (`secret_ref`). |
| 5 | Events are append-only and hash-chained (§15, §21), yet transcripts are redacted without keeping the original (§5) and retention deletes (§19). | An event holds metadata and a reference. Transcript and command output are files in the data directory; redaction and retention touch those, never the chain. |
| 6 | `service_account` is in the data model (§2) and postponed to M8 (§19, §20). | Postponed. Subject types are open to registration, so adding it needs no schema change. |
| 7 | `action_log`, "event log", "audit log", "activity log". | One append-only `event` table; the rest are views of it. State and its event are written in one database transaction — not event sourcing. |

Also settled:

- A **role is a group of people**. What a content pack calls a role preset is
  a role together with its grants.
- Roles are of two kinds. **Platform roles** (administrator) are assigned by
  the platform administrator; **project roles** by the project owner. So a
  platform administrator cannot give themselves the project's permissions by
  "assigning a role".
- At initialisation the first person becomes both platform administrator
  (accounts, sign-ins, settings, backups) and project owner (the tree and its
  grants). The two can be given to different people later.
- A built-in **member** role carries the default grants on the root
  (`transcript.read` among them). A new account joins it only if the
  invitation says so: "a new user has no permission" stays true.
- The same site in several environments is related by an edge type.
