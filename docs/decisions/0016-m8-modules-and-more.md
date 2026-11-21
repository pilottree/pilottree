# 0016 — M8: extension modules, a second AI runtime, batches, deployment windows and groups, review round trips, tasks that run by themselves

2026-11-20 · made while building M8 · confirmed by the owner 2026-11-21

SPEC §13 gives M8 one line: extension modules from outside (loading,
signing, an index, tools for whoever writes one); the Codex adapter;
automation tasks; batch operations; review round trips; deployment
groups and freeze periods. Its acceptance: a module written
independently adds a kind of node and an operation without a change to
the core; the same timeline records Codex turns.

Six parts need the owner's eyes more than the rest, and are marked
**Review**: two rules added to `core/src/authz`; what was added to the
protocol; what a machine's agent now does for a module; what the Codex
adapter answers the runtime; who may have a review typed into a session
— which is not what SPEC §19 says; and what was left out.

## Extension modules

A module is a program someone else wrote. The question of the whole
design is where it runs and who said it may.

- **A module runs on a machine, never in the server.** The server holds
  the package and what it declares; a machine's agent starts the
  program. Nothing of a module is loaded into the server's process or
  the agent's.
- **A package** is a gzipped tar of a directory with an
  `extension.toml` (format 1): what it is, how it is started, what it
  says it needs, and what it adds — kinds of node, of connection, of
  event, and *operations*. Everything it names is `ext.<id>.<name>`, so
  nothing of a module can take the name of something built in or of
  another module. An operation is a capability of its own
  (`ext.<id>.<operation>`), registered through the same registry a
  content pack uses (decision 0014).
- **Signed.** ed25519 over the package's id, version, size and SHA-256.
  `pt ext keygen|sign|verify`. The server says who signed a package; it
  does not decide whose signature counts.
- **The machine decides whose modules it runs** — `[extensions]
  signers` in its own file, empty as installed, with the module switched
  off as installed. A package is unpacked only after its bytes were
  checked against a signature of a listed key. `placed_by_hand = true`
  takes nothing over the wire at all.
- **Installing grants nothing and runs nothing.** A platform
  administrator installs (confirming who they are), having been shown
  what the package is started with, what it says it needs, every kind and
  operation it adds, its files and its signer, and what each machine
  would say to that signer. It is switched on per machine. Its
  capabilities are granted like any other — the project's owner holds
  none of them by installing it.
- **An operation of a module is an operation** (decision 0011): asked
  for on a node of a kind the module names, decided by the core with the
  node's AI policy, waiting for a person where that says so, signed as a
  ticket, checked by the machine, kept with what it printed. For an AI
  each one it may be let do is a tool of its own (`ext_<id>_<op>`).
- **Whether an operation only reads, and whether an AI may do it, is
  read by the machine from the package that was signed** — never from
  the ticket. A server that has been taken over cannot call a module's
  changing operation a reading one.
- **Started for each thing asked**: one line of JSON in, lines of JSON
  out, the last a result or an error; a time limit from the package; one
  request at a time for a module. No library is needed to write one —
  `examples/extensions/bench` is a hundred lines of Python, written
  against nothing but that.
- **Finding things**: a module that says so is asked what it finds,
  every so many minutes; what it finds waits under *Found* (decision
  0014) and becomes a node of the module's kind.
- **An index** is a JSON file at an address an administrator sets,
  listing packages and where they are. The server fetches one, checks it
  is the bytes the index describes, and shows it as it would a file. An
  index is believed for where to look and nothing else: the signature
  and the machine's list decide. The server makes these requests
  itself, to addresses a platform administrator and the index chose.
- **For whoever writes one**: `pt ext new` (a description and a program
  to fill in), `pt ext test` (starts it as a machine would, with no
  server), `pt ext pack` (checks it and packs it).
- **Removed** only when no node is of a kind it defined; grants of its
  capabilities end with it.

## What an agent does for a module — **Review**

With `modules.extensions` on, an agent:

- **takes a package from the server in pieces**, checks its size and
  SHA-256 against what was signed and the signature against the keys its
  own file lists, and only then unpacks it;
- **on a machine that hosts sessions with a user for each account, makes
  a Linux user for the module** (`pt-x-<id>`) through the helper it
  already has, unpacks the package as that user and runs the module as
  that user — so a module reaches nothing of the agent's, its keys
  included, and nothing of anyone's session. **The root helper was not
  changed**: the package goes through it as text, to `tar` running as
  the module's user;
- **elsewhere runs the module as the agent's own user**, and says so
  (`isolated = false`, shown in the console wherever the module is). A
  module there can read what the agent can;
- **stops a module** that runs past its time or is cancelled by ending
  every process of its user (where it has one) or its process group.

**The names `pt-x-…` are kept for modules.** While building this it
turned out that an account named `x_…` was given the Linux user
`pt-x-…` — the user a module would run as. The server now never derives
such a name for an account, and the agent refuses one for a session
whatever the server asks, and makes a module's user by no other name.

What a module says it needs (`[resources]`) is **shown, not enforced**.
The boundary is the module's Linux user and what the machine's owner
gave it.

## Added to the protocol — **Review**

- `proto/src/extension.rs`: the package's description and its checks;
  what is signed; what a module is told and answers.
- `Limits.extensions`: whose modules a machine runs, whether it takes
  packages over the wire, whether modules get a user of their own.
- `Down::Extensions { extensions }` (every module that should be on the
  machine), `Up::FetchExtension` / `Down::ExtensionChunk` /
  `Down::ExtensionUnavailable` (a package in pieces),
  `Up::Extensions { extensions }` (how each is, and what it found).
- `Action::Extension { extension, version, operation, target, params,
  timeout_seconds }` in a ticket.
- `Down::Tell { request, session, text }` / `Up::Told { request,
  session, error }`: one line typed into a session's runtime (below).

All of it is additive. An agent of M7 says it runs no modules, is never
named for them, and ignores the messages.

## A second AI runtime: Codex

SPEC §8: an adapter per AI tool, each recorded as the same turns.

What follows is from the tool's documentation as read on 2026-11-20
(working rule 7: looked up, not remembered).

- **Its hooks are the machine's.** Codex runs a person's or a project's
  hooks only after they were reviewed inside it. Hooks in
  `/etc/codex/hooks.json` are run without that. So PilotTree's are put
  there, once, by the machine's owner (`pt-agent runtime-hooks codex`
  prints them); **a session is not started on a machine where that file
  does not name them** — it says why and gives a shell. Outside a
  session the same hooks do nothing.
- **Started read-only and asking**: `--sandbox read-only
  --ask-for-approval on-request`. The runtime asks before what changes
  anything.
- **What the adapter answers — Review.** Before a tool is used: *no*
  where the core refuses, and otherwise nothing — Codex has no "ask"
  answer from a hook, and treats one it does not know as "go ahead".
  When the runtime asks for permission: *yes* where the core allows,
  *no* where it refuses, and **nothing where a person is to be asked**,
  so that the runtime itself asks whoever is at the terminal. On that
  runtime "ask first" is therefore answered at the terminal by the
  session's own person — not in Approvals by someone else, as it is for
  an operation. Its documentation calls hooks "a guardrail, not a
  complete enforcement boundary", and does not say that a hook which
  fails stops the tool. The sandbox it is started with is the second
  line; the session's Linux user is the wall, as for every runtime.
- **The same turns**: a prompt starts one, the tools it used and what it
  changed are in it, its end commits on the session's branch.
- **Not there**: interrupting a turn from the console (the key is not
  documented); what the tool was told by its own approval prompt.

## The same on several nodes

SPEC §19: batch operations — the first node first.

- A batch names up to 200 nodes and one thing: a command, a service's
  start or stop, or a module's operation. **Every node is decided before
  any is touched**, and one refusal refuses the batch.
- **The first alone.** Then the batch waits for whoever started it — and
  nobody else — to say go on. The rest follow a step at a time; **none
  after one that failed**.
- **Each node's turn is an operation of its own**: decided again for
  that node when its turn comes, waiting for approval where that node
  says so, kept. A batch adds no way around anything.
- For people. An AI asks for one node at a time.
- Carried by the server while it runs; one that was under way when the
  server stopped is said to have failed where it was.

## When deployments happen, and nodes deployed together

SPEC §19: freeze periods and deployment groups.

- **A period** in which nothing is deployed, or **the hours of the
  week** in which deployments are let through, set on a node and holding
  for everything below. They only narrow: a period anywhere above holds;
  where several nodes on the way up say hours, it must be within each.
  `core/src/calendar.rs` — pure, with tests.
- **They hold for everyone**, the project's owner and whoever set them
  included: taking one back is the way through, and is recorded.
- **Going back to the version before is never held back.** A period
  must not keep something broken live.
- **Who sets one — Review**: `check_deploy_window_change`, which is the
  rule for a node's AI policy under another name — a person holding the
  say over grants there. Never an AI.
- Hours are kept as so far from UTC. They do not follow daylight saving
  time.
- **A group** names nodes at or below the node it is kept on, in order.
  Deploying a version to it is a deployment of each in turn, by whoever
  started it, needing `deploy.script` on each; all are checked before
  the first starts — a period on one holds the whole group back. When
  one fails, those already live go back, last first. A group grants
  nothing and is started by people.

## A review, and back

SPEC §19: a reviewer's remarks go back to the session's AI.

- **Remarks** on a delivery, on the whole or on a line of a file, by
  whoever may read it. A delivery that answers one that was sent back
  says which.
- **`Tell`**: the server has a machine type one line into a session's
  runtime and send it. Only into a kind of runtime that takes
  instructions — never a plain shell, where a line is a command — only
  when the session is waiting for input, with nothing in the line a
  terminal would take for a key, at most 8000 bytes.
- **Who may have it typed — Review, and not what SPEC §19 says.** SPEC
  has the reviewer's remarks sent to the AI when the delivery is sent
  back. Here **the session's own person sends them**, having been shown
  the instruction word for word. Whoever may approve a delivery would
  otherwise be able to instruct a colleague's AI — which acts with that
  colleague's permissions, in their session, with their secrets — by
  writing a remark. One click by the owner is the price. The remarks
  are marked in the instruction as the reviewer's words.
- The same for a branch that no longer merges: its owner has the AI
  bring it up to date.

## Tasks that run by themselves

SPEC §19: automation — an AI started by the clock or by an event.

- **A service identity** is an account nobody is behind
  (`account.kind = 'service'`): nothing to sign in with, never made a
  platform administrator, never given credentials. Made by a platform
  administrator. It holds what it is granted and nothing else.
- **A task** on a node: what the AI is told, as which identity, on which
  machine, with which runtime; every so many minutes (five at least) or
  when a kind of event is recorded on the node or below; how long it is
  given (twelve hours at most); who is told; whether what it changed is
  submitted as a delivery.
- **Who defines one — Review**: `check_automation_change`, again the
  rule for the AI policy. Defining a task grants nothing: at every run
  the core is asked whether that identity may have a session there, and
  what its AI then does is held to the node's AI policy like anyone's.
- **A run** is a session of the identity's: started, told the task's
  words once when it waits for input, ended with its first turn or when
  its time is up, stopped. One at a time for a task. It is on the
  timeline like any session.
- **What an event carried is never part of what the AI is told.** An
  alert's text is written by whatever raised it; the AI is told that an
  event of that kind happened, and where. Events a task itself causes
  (`automation.`, `session.`, `turn.`, `delivery.`) start no task.
- **What it changed goes nowhere by itself.** At most a delivery, in the
  identity's name, which a person approves.
- **A token of a service identity** is made by a platform administrator
  for a program outside. It does nothing that takes a person.
- The limit on a run is its time. What the AI spends at its provider is
  not something PilotTree sees.

## Left out of this milestone — **Review**

- **Modules in the server** (SPEC §18: notification channels, sign-in
  methods, backup targets). A module there would run inside what holds
  every key. It wants its own process and its own decision.
- **Modules that stay running** (a live monitor, a stream), **panels of
  a module's own in the console**, **a library for writing modules**,
  **packages fetched from a git repository**, and **a machine holding a
  module to what it says it needs**.
- **Roles and presets in a package.** A module declares capabilities;
  who gets them is the project's.
- **Codex against the real program.** The adapter was written from its
  documentation and tried against a stand-in that speaks its hooks. It
  has not met the real one.
- **Batches and groups for an AI.**
- **A budget in tokens or money for a task.**

## For an existing installation

- Migrations `0011_extensions.sql` … `0015_automation.sql`; nothing
  existing is rewritten. Every account is a person's unless made
  otherwise.
- No module runs anywhere until a machine's own file lists a signer and
  switches modules on.
- No period, group or task exists until someone makes one. The built-in
  roles are not changed.
- An agent's configuration gains `[extensions]`; an older file is read
  as before.

## Found on the way

- **An agent started again took every session for busy.** What a
  runtime last said was kept in the agent's memory only, so after the
  agent's own restart — an update, a change to its configuration — a
  session waiting for input looked busy until someone typed into it.
  So since M2; it matters now because a session that looks busy is told
  nothing. Kept with the session on disk since. The walk-through found
  it: it restarts the agent to change its configuration.
- **The tests' database was given one gigabyte**, and a hundred and
  some databases in memory no longer fit: it was killed part of the way
  through, and a third of the API's tests failed together for no reason
  of their own. Two now.

## Verified, and not

- **By the tests**: the two rules and the calendar (unit tests); a
  package's description, signature and what a module is told (unit
  tests); an agent taking, refusing, running and replacing a module,
  against real packages and a real program; the server's whole part of
  modules, batches, windows, groups, reviews and tasks against a real
  agent on the test host; the Codex adapter's answers, and a session of
  it against a stand-in that speaks its hooks.
- **By breaking the rules one at a time**: fifty-four, each taken out
  alone to see that a test fails. Seven could at first be taken out
  unnoticed — none of them open, each held by something that stood in
  front of it: that a package is its bytes and not only how many; that a
  batch does not name back a node its starter may not see; that nobody
  signs in as a service identity; that a task does not run as a
  person's account; that what a module says is not for an AI is neither
  offered to one nor reached by name; and one of two checks of a
  package's bytes on the machine. Tests were added for the first six,
  and the seventh is now broken at each of its two entrances instead.
  All fifty-four are caught.
- **By the walk-through** (268 checks), on the session machine — a
  systemd container with a user for each account: the example module is
  packed and signed with the shipped program, read before installing,
  installed, fetched and checked by the machine, and **run as
  `pt-x-bench`**, which reaches neither the agent's files nor anyone's
  home; what it found became a node of its kind; a member granted its
  capability did its operation. A session of the second runtime is
  refused on a machine not set up for it, and once set up its turn is on
  the same timeline, a commit in its owner's name; where the machine
  asks first, the runtime asks its person. A batch of two nodes waits
  after the first. A period holds a deployment back for the owner who
  set it, and lets it through once taken back. A delivery is sent back
  with a remark on a line; the reviewer is offered nothing to send; its
  owner reads the instruction and has it typed into her session. A task
  runs as a service identity, a Linux user of its own, is told once and
  stopped, and its turn is on the timeline.
- **Not verified**: **the real Codex** — the adapter has met its
  documentation and a stand-in, never the program; a real AI runtime
  under a task (the stand-in was used); an index on a real network
  (one served on the test host was); a module on a machine without a
  user for each account, in the walk-through (the tests run one so);
  hours across a change of daylight saving time — they do not follow
  it, by design.
