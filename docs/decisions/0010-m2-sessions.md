# 0010 — M2: sessions, the helper that runs them, secrets, one's own page

2026-11-17 · made while building M2 · confirmed by the owner the same day

**Owner:** the session rule is right; the protocol additions are accepted.
A production machine **may** host sessions: many problems show only there,
and that is worth more than the safety given up. PilotTree therefore says
what it costs and marks such sessions, and does not refuse them; a session
is still never handed production's secrets; and from M3 a session's AI on
such a machine obeys the AI policy and the emergency stop like any other
AI there (decision 0011).

SPEC §13 gives M2 one line: sessions (start, attach, stop, delete, the web
terminal, recovery after a restart), what a session is given to run with
(ports, a development database, caches, quotas), the secrets interface and
its first backend, and one's own page. Decision 0009 added two things to
it: the Linux user of an account, and backups to S3-compatible storage.

Three parts of this need the owner's eyes more than the rest, and are
marked **Review**: the rule for who may do what with a session (it is in
`core/src/authz`), what was added to the protocol (`proto/`), and the
helper that runs as root.

## A session

- **A `tmux` server of its own**, `pt-<session id>`, running one AI runtime
  in one working directory, as the Linux user of the account it belongs to.
  One server a session rather than one a user: each can then be one systemd
  unit, with its own limits, started and stopped on its own.
- **The server's table is the one truth** (SPEC §5). A machine is sent the
  whole list of the sessions that should exist on it — never a difference —
  when anything changes and whenever its agent connects. It keeps the list
  on disk and makes the machine agree with it: at once, every ten seconds,
  and when the agent starts, **with or without the server**.
- **Being absent from the list stops a session and deletes nothing.** A
  server restored from an older backup does not know sessions made since;
  it must not be able to wipe their work by not mentioning them. One
  message removes files, and it names the session.
- **States**: `starting`, `running` (the AI is working), `idle` (it waits
  for its person — SPEC's "閒置"), `waiting_approval`, `stopped`, `failed`,
  `archived`. What a person asked for is kept apart from what the machine
  says: `running`, `stopped` or `archived`.
- **A runtime that ends by itself stays ended.** If its person types
  `exit`, the session is stopped and the server records that; it is not
  started again until someone asks (the server counts attempts, and the
  machine starts a session again only for a new one — or when the machine
  itself starts again). A start that *fails* is tried again after one
  minute, then two, up to half an hour.
- **Deleting is two steps, as SPEC §5 asks.** Archiving stops a session for
  good and leaves its files. Removing an archived session's files is asked
  for separately, warns when the working directory holds uncommitted
  changes, and keeps the branch with every commit on it in the person's
  copy of the repository. The session's row goes only when the machine has
  said the files are gone.

## Who may do what — **Review**

`Snapshot::check_session` in `core/src/authz/session.rs`, with its tests in
`core/tests/authz_session.rs`. Nothing else decides it.

- Only a session's **owner** starts it or types into it, and only while
  still allowed `session.manage` on the node the session is about **and**
  on the node of the machine it runs on. Having a shell on a machine is a
  permission about that machine, not only about the repository.
- **Nobody else ever types into it**, whatever they are allowed — not the
  project's owner, not a platform administrator. It runs as the owner's
  Linux user with the owner's login to the AI runtime; typing into it would
  be acting as them.
- Someone else may **watch** with `session.watch` on the session's node,
  unless its owner has closed it to watching (SPEC §5). A watcher's
  terminal is attached read-only and its size changes nothing.
- Its owner can always **stop, archive and remove** it — also after losing
  the capability to use it. So can whoever manages the node
  (`grant.manage` there): a session left running by someone who has gone
  must not need that person to end it.
- An AI does none of these. (What an AI session may do *through* PilotTree
  is M3.)
- **None of it with an API token.** A token narrows by capability and by
  subtree; "is this the owner" is a different question, and a session is
  used by a person. The command line for sessions waits until that has a
  proper answer.

## The Linux user, and the helper — **Review**

SPEC §4: each account is its own Linux user on a machine, so that file
permissions keep accounts apart. The user is `pt-<username>` (lower case,
what is not a letter or digit as a hyphen; kept in `account.linux_username`,
unique, never `pt-agent`), made on a machine the first time the account has
a session there — not on every machine when the account is made.

Making users and running programs as them needs root. SPEC §21: the agent
does not run as root; "what needs privileges goes to a narrow helper". So:

- **`pt-agent helper`**, a second service, is the one part that runs as
  root. It does five things: say what it is, make a session user, lock one,
  run a program as one (optionally as a systemd unit with limits), and stop
  such a unit. `agent/src/helper.rs`.
- **It answers one caller**: the agent's user, checked by the kernel
  (`SO_PEERCRED`) on every connection to its socket.
- **It acts only as users it made**: named `pt-…`, members of the group
  `pt-sessions`, with a uid of 1000 or more. It will not run anything as
  root or as any other user of the machine, whatever it is asked. A user of
  the right name that someone else made is refused.
- **So the boundary is this**: an agent that has been taken over — or a
  server, through it — can act as the people who have sessions on that
  machine, which it could already do by typing into their terminals. It
  cannot act as the machine. On a production machine that hosts
  sessions this is code running beside what is live, as those users: the
  owner accepts that, and the console says it.
- **It runs from its own copy of the program**, owned by root
  (`/opt/pilottree-agent-helper`). The agent's program can be replaceable
  by the agent's user (that is what an update is); a program that user can
  replace must never be what root runs. The helper is updated by running
  the installer again, as root.
- **Changing user is not PilotTree's code**: `setpriv` does it, and
  `systemd-run` where the machine has systemd. Programs are always a list
  of arguments, never a line for a shell.
- **A machine one person uses can do without**: `isolation = "none"` runs
  every session as the agent's own user. The machine says so, the server is
  told, and the console says it wherever a session is started there.

## What a session is given

- **Its environment is in a file in memory** (`/run/pilottree-sessions/
  <user>/<session>/launch.json`, mode 600, the user's own) read by a
  launcher that then becomes the runtime. Never on a command line, where
  every user of the machine could read it; never on a disk; gone when the
  session stops. SPEC §21 rejects plain environment files because they lie
  on disk and in backups and anyone running as the same user can read them:
  the first two do not apply to a file in memory, and the third is true of
  the environment itself.
- **Ports**: a block of ten from a range the machine's configuration names,
  given out by the machine, which is the one that knows what is free on it.
- **A development database of its own**, where the machine's configuration
  points at a PostgreSQL it may create databases in: a database and a role
  per session, the role's password derived from the agent's own key, and
  `CONNECT` revoked from everyone else — one session cannot open another's.
- **Caches are shared by one person's sessions on one repository**, not
  across accounts. A cache two accounts can write to is a way for one to
  put code in front of the other's compiler.
- **What sessions on a node get is defined on the node** (`session_setup`),
  by whoever manages it, and applies to the nodes below: where the code
  comes from, a command to run once, variables, caches, whether a database,
  which tools must be there. It is not a branch on the node's type.
- **Its working directory** is a worktree of the person's own copy of the
  repository, on a branch of its own (`pt/<user>/<id>`).

## Secrets

- **PilotTree stores a pointer, never a value** (SPEC §19): on a node, a
  name, a backend and a locator. The machine that needs the value reads it
  with a key of its own.
- **The first backend is SOPS with age** (SPEC §21), through the `sops`
  program — the format is not reimplemented. The files are in a directory
  on the machine, not in the session's working directory: a file the
  session's own user can replace is not a source of secrets.
- **Three capabilities**, on the node a secret is defined on:
  `secret.manage` to say where one is kept, `secret.use` to have it given
  to one's sessions, `secret.view` to be shown its value (with a fresh
  confirmation of identity). An existing installation's project owner is
  not given them by the upgrade — nobody is granted anything by an upgrade
  (decision 0002) — and grants them like any others.
- **A session gets** the nearest secret of each name, at or above its node,
  that its owner may use — and **never one defined on a node of a
  production environment** (SPEC §21).
- **Showing a value**: a machine that holds the key reads it, the server
  passes it on once and keeps nothing — not in a table, not in the event
  that records who asked.
- **What a terminal shows passes the agent first**, which replaces the
  secrets given to that session before anything leaves the machine. This
  catches a value printed by accident. It does not and cannot stop someone
  in the session reading it on purpose (SPEC §21 says so too).
- Infisical, the second backend SPEC names, is left for M3.

## Runtimes

- **An adapter per kind of runtime, on the agent** (SPEC §5). The server
  and the core know a runtime only by the key and name a machine reports.
- **Claude Code**: started with `--session-id`, taken up again with
  `--resume`, told by `--settings` to run `pt-agent hook <state>` on
  `SessionStart`, `UserPromptSubmit`, `PostToolUse`, `Stop` and
  `Notification` — as its documentation gave them on 2026-11-17 (CLAUDE.md
  rule 7); the four flags are also in the `--help` of the program itself
  (2.1.326). A report counts only with the session's own token.
- **A plain shell**, and **a stand-in** that needs no account and no
  network, keeps a conversation and reports its state as a real one does
  (SPEC §15: "a fake runtime adapter", without which nobody else can run
  the tests).
- **Not in M2**: turning PilotTree's grants into the runtime's own
  permission settings, and the MCP tools (both M3); sending conversations
  to the server (M4, with the timeline); Remote Control.

## The terminal

A WebSocket from the console to the server, and from there through the
agent's channel to a `tmux attach` on the machine.

- Opened only from the console's own origin — a browser does not hold a
  WebSocket to the same-origin rule — and never with an API token.
- **It checks every twenty seconds that it may still be open**: that the
  person is still signed in on that device and still allowed. A grant
  taken away, a session closed to watching or an account disabled closes
  it.
- The machine sends no more than half a megabyte ahead of what the browser
  has taken, and what is typed keeps going in while output is held back: a
  flood can still be interrupted.

## Quotas

- **How many sessions an account runs at once**, how long one may wait
  before it is stopped, and after how many days an archived one's files
  are removed: settings of the platform.
- **Processor and memory**: the machine's own configuration, enforced by
  systemd on each session's unit. They are about the machine, so the
  machine decides — and where nothing can enforce them, the machine says
  so rather than claim it.
- **Disk**: what each working directory takes is measured and shown. There
  is no hard limit: that needs file-system quotas, which is the machine
  administrator's to set up.

## Accounts

Disabling an account stops its sessions and locks its Linux user on every
machine it has one on. An account that still has sessions cannot be
deleted: they hold a person's work, and someone must decide what becomes
of it first.

## Backups to a bucket

With a bucket named, every backup is copied there as it is made, the
schedule keeps as many there as on disk, deleting a backup deletes its
copy, and `pt restore s3:NAME` fetches one first. The client is PilotTree's
own — four requests, signed with Signature Version 4 — checked against the
examples in the S3 documentation and against a storage that verifies
signatures. A backup is encrypted before it leaves the server.

## Added to the protocol — **Review**

All within protocol 1: an agent that knows none of it ignores it.

- Down: `sessions` (the whole list), `session_purge`, `user_lock`,
  `term_open`, `term_input`, `term_resize`, `term_close`, `term_ack`,
  `secret_reveal`.
- Up: `session_report`, `session_purged`, `term_output`, `term_closed`,
  `secret_revealed`.
- `hello.limits.sessions`: how the machine keeps accounts apart, the
  runtimes it offers, whether it gives databases, which secret backends it
  reads, whether it can enforce limits.

## Not done, and said so

- No hard disk quota; no container or sandbox around a session; no
  allow-list for a session's network (SPEC §21 lists these as options).
- Credentials for a private repository are the person's own, in their
  Linux user's home; PilotTree does not hand them out.
- Tool *versions* are not checked, only that a tool is there.
- A session cannot be handed to someone else (SPEC §19 says it should not
  be: a summary and a new session instead, M5).

## Not verified

- **Claude Code itself was never started by this code.** There is no AI
  account on the machine this was built on. The flags and hooks are as the
  documentation gives them; the stand-in runtime exercises everything
  around them.
- Podman and ARM machines.
