# Changes

What each release changed, newest first — and, for someone upgrading, what
it asks of them. Before 1.0 the API, the protocol between servers and
agents and the format of extension modules may change between releases;
when one does, it is said here under **Upgrading**.

## 0.3.0 — not released yet

- **The server is updated from its console**: Admin → Health says which
  release runs; a platform administrator can have the server's host look
  for a newer one and install it. The host does it (`update/update.sh`),
  not the server: it checks the release against the release key the
  installation already holds, installs nothing that is not newer, pulls
  before it replaces, and puts back a release that does not come up.
  Enabled on the host, once: `sudo sh update/update.sh enable`.
- **The same script is the way by hand**: `sh update/update.sh now`, in
  place of fetching the newest `install.sh` and running it unchecked.
- **Looking for a newer release is the one thing that asks outside**,
  and only when an administrator presses the button or someone runs the
  script. Nothing looks by itself.

### Upgrading

- From 0.2.0 or earlier, once more the way it was: `install.sh --dir .`
  and `docker compose up -d` (`docs/INSTALL.md`, Upgrading). From this
  release on: `sh update/update.sh now`, or the console.
- `compose.yml` mounts two new directories into the server, `update/ask`
  and `update/says`; `init.sh` makes them (the installer runs it). Until
  `update.sh enable` is run on the host, nothing reads what is put there.

## 0.2.0 — 2026-12-02

- **A machine keeps the AI runtimes its sessions use**: `sudo pt-agent
  runtime install claude-code` (or `codex`) puts one copy there for
  everyone's sessions, from its maker's installer or from a file; the
  machine's page says which it keeps. Nobody has to install one in a
  session of their own first.
- **Signing in from the session's page**: a runtime that is not signed in
  for its person asks before it starts, and the page shows where to sign
  in and takes the code — the same sign-in as in the session's terminal.
  Each person still signs in as themselves; nothing of it is kept.
- The library the agents' channel is made with is updated
  (RUSTSEC-2026-0626). 0.1.0 is not open to what the advisory describes,
  as far as reading its two callers shows: neither side tries a failed
  handshake again.

### Upgrading

- Nothing has to change. To use the first, update a machine's agent and
  run the command there once for each kind of runtime; people who
  installed their own copy keep using it.
- **The protocol** has two additions (`SessionStatus.sign_in`,
  `Runtime.machine`). An older server shows a session that waits for a
  sign-in as "starting"; an older agent says nothing of either.
- A session's `PATH` now has `/opt/pilottree-runtimes/bin` after
  `~/.local/bin`.

## 0.1.0 — 2026-12-01

The first release. Everything the design's ten milestones describe
(`docs/SPEC.md` §13), built and walked through end to end — with
stand-ins for the AI runtimes: the adapters for Claude Code and Codex
follow those tools' documentation and have not been run against the tools
themselves by this project's tests. Not yet used in earnest, and not yet
reviewed by anyone outside (`docs/THREAT-MODEL.md` says what that means).

- **The tree and who may do what**: sign-in with a second step, the tree,
  grants with an end, AI policies, the simulation, the audit trail; the
  console in English and Traditional Chinese.
- **Agents**: one program on each machine that only reports unless the
  machine itself says more; careful updates; backup and restore.
- **Sessions**: a person's AI runtime on a machine as a Linux user of their
  own, with a terminal in the console; the secrets a session is given.
- **Operations**: a program run, a file read, a service restarted, with a
  signed ticket the machine checks against its own limits; an AI that
  waits for a person; the emergency stop; deployments with a rollback,
  periods in which they are held back, and nodes deployed together.
- **The timeline**: every turn recorded and committed, one undone;
  deliveries checked, reviewed and merged; previews; work items.
- **The shared memory**, manual pages, handovers, reports.
- **The map**: what agents find, where it differs, what changed by itself;
  alerts and incidents; content packs.
- **People's own browsers**, and one client for several servers.
- **Extension modules**, a second kind of AI runtime, batches, tasks that
  run by themselves.
- **Kept closer**: a machine can limit what its sessions reach on the
  network; an approval points at what in a command deserves a second look;
  what an AI is about to do is recorded before it does it, refused or not.
- **Releases are signed**; agents from a release take a newer program only
  from the release key. **A demonstration** runs without machines or an AI
  account.

### Upgrading

From a checkout made before releases existed (built with `docker compose
-f deploy/compose.yml up -d --build`):

- Nothing has to change: building from source works as before, and a
  program built from source trusts its server's key for updates, as before.
- To move to releases: unpack a release beside the old checkout, copy
  `deploy/secrets/` to its `secrets/` and `deploy/.env` to its `.env`, stop
  the old one and start the new (`docker compose up -d`) — the compose
  project has the same name, so it takes over the same volumes. Then update
  the agents (Admin → Agents). **From then on an agent takes a newer
  program only when the release key signed it**: a server that hands out
  agent programs it built itself is refused, unless the machine's
  `agent.toml` says `server_key = true` under `[updates]`.
