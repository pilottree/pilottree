# 0013 — M5: shared memory, manuals, handing work over, reports, retention

2026-11-18 · made while building M5 · confirmed by the owner 2026-11-19

**Owner:** the three parts marked Review are accepted as written — the
rules in the core, the protocol additions, and a machine pushing a
session's branch for a handover. So are the four places where this
departs from the specification: the member role writes to the memory;
a manual's versions are kept in the database; whoever takes work over
gets a branch of their own; the event log has no retention.

SPEC §13 gives M5 one line: the memory tools, automatic approval and
revocation, the index a session is told as it starts, keeping memory
fresh; manual pages; the handover summary, the weekly report, release
notes; retention. Its acceptance: what A writes to the memory, B's new
session finds; the memory of a node B may not read is not found; once an
entry is revoked it is no longer used.

M5 was begun before M4 was accepted, with the owner's word (2026-11-18),
on a branch of its own.

Three parts need the owner's eyes more than the rest, and are marked
**Review**: the rules in `core/src/authz/memory.rs`, what was added to
the protocol (`proto/`), and the one more thing a machine now does to a
repository on the server's word.

## The shared memory

What sessions and people write down for the next session: a decision and
why, a convention, a pitfall, how something is done, a fact (SPEC §6).

- **An entry hangs on a node.** One line that says it, a short text, the
  files it is about, a commit. It is read by whoever may read that node's
  memory; nothing about an entry is decided anywhere but in the core.
- **One store, two doors.** A person reads and writes it in the console;
  a session's AI through four tools — `memory_search`, `memory_get`,
  `memory_propose`, `memory_update` (SPEC §6). Both go through the same
  functions, as that person or as that person's AI.
- **Reviewed first, as installed** (decision 0003 #1; SPEC §6 says
  "approved automatically", §11 says "reviewed by default"). The setting
  `memory_approval` chooses: `review` — what is written waits for someone
  allowed `memory.approve`; `auto` — it takes effect at once and can be
  taken back. Whatever the setting, an entry by someone who could have
  approved it takes effect at once, and an AI held to "ask first" on a
  node always waits.
- **Taken back, it is kept.** A revoked entry is found by no search, read
  by no AI and told to no session; it stays, with who was handed it, and
  can be brought back. Every time an entry is found by a session's search
  or read in full is kept — session and turn — so that when an entry
  turns out to be wrong, the turns that may have relied on it are there
  to look at. A person leafing through the console is not counted.
  Which turn an entry was written or handed out in is settled when that
  turn's record arrives — everything of the session since the turn
  before — and not by comparing the machine's clock with the server's.
- **What a session is told as it starts** is an index, not the memory:
  where it is, and one line for each entry in effect on its node and
  above it, and on its machine and above that — the most used first,
  forty at most, never more than a runtime takes at its start. The AI
  reads an entry when it needs it. It is told through the runtime's own
  way of being told something at its start (for Claude Code, the
  `SessionStart` hook's `additionalContext`, as its documentation of
  2026-11-18 has it). The index is made when the server lists the
  machine's sessions, so a runtime that is restarted long after is told
  the index of the last listing.
- **Kept fresh.** When a turn changes a file an entry names, the entry is
  marked "look again": sessions are still told it, with that said, until
  someone allowed `memory.approve` says it still holds, or takes it back.
  Anyone who may write there — a session's AI too — may mark an entry out
  of date; that only narrows, and bringing it back is a decision.
- **Replaced and merged.** Changing what an entry says writes a new one
  that takes the old one's place when it takes effect; the old one stays,
  pointing at it. Two that say the same are folded into one by someone
  who decides.
- **No credential.** What has the shape of a key, a token or a private
  key is refused, in an entry, a manual page and a handover's note alike
  (the shapes are those the timeline already looks for). A memory is told
  to every session that may read the node; it says where a secret is
  kept, never what it is.
- **Looked for as written.** A search finds entries that hold every word
  asked for, in the line, the text, the kind or a file's name. No
  stemming, no vectors (SPEC §6: "the main database is enough").
- **As a document.** What a node and the nodes below it remember can be
  had as one markdown text.

## Who may read, write and decide — **Review**

`core/src/authz/memory.rs`:

- `check_memory_read(actor, node)`: `memory.read`, allowed outright, for
  a person and an AI alike. "Ask first" is not reading: a search cannot
  wait for a person.
- `memory_write(actor, node, unreviewed) -> Active | Proposed`:
  `memory.write`, **and reading** — nobody writes to a memory they may
  not read. `Active` only when the project lets entries through
  unreviewed and the writer is allowed outright, or the writer is a
  person allowed `memory.approve` there. Everything else is `Proposed`.
- `check_memory_narrowing(actor, node)`: marking out of date and offering
  a replacement — whoever may write there, asked to ask first or not.
- `check_memory_decision(actor, node)`: approve, send back, take back,
  bring back, confirm, merge — `memory.approve`, and a person: an AI
  decides nothing about what other sessions are told. Not with an API
  token.
- `check_handover(actor, facts, Give | Withdraw | Read | Take)`: see
  "Handing work over".

**The built-in member role now writes to the memory** (`memory.write` on
the root, beside `view`, `transcript.read` and `memory.read`), for
installations set up from now on. With the factory setting that is a
right to propose. An installation that exists already is not changed:
its owner grants `memory.write` where they want it.

The server adds no rule of its own. Three things it does are about what
is shown rather than what is allowed, and are said here: an AI is handed
only entries in effect, and proposals of its own session; drafts of a
manual page are listed for those who may write or publish it; a request
made with an API token reaches only nodes the token covers.

## Manuals

A node's page for people: what it is, who answers for it, how to get in,
what is usually done, whom to ask (SPEC §10).

- Governed as the memory is: read with `memory.read`, written with
  `memory.write`, published with `memory.approve`.
- **A page is always published by a person** — whatever `memory_approval`
  says. An AI drafts (`manual_propose`) and reads (`manual_get`); someone
  who could publish it writes and publishes in one.
- **Every version is kept**, and an earlier one can be published again.
- **"May be out of date"** is shown when the node was changed after its
  page was published: renamed, moved, a child added or removed, a
  connection added or removed, its session setup, deployment or delivery
  definition saved.
- **The versions are in the database, not in a git repository.** SPEC §10
  says "in a git repo"; the server has none, and making it keep one for
  this alone is a second store to back up and restore. What the spec
  wanted from git — history, and an AI able to read and write — is there.
  A page is the markdown it was written as, and can be copied out.
- The console shows a page as the text it is. It does not render
  markdown.

## Handing work over — **Review** (what a machine does)

SPEC §19: a handover does not move the session.

- The session's owner hands its work over, to one person or to whoever
  takes it, with a note in their own words.
- **The machine pushes the session's branch** to where the code comes
  from, under the branch's own name, as the session's Linux user — with
  that person's access, as a delivery's merge is. Nothing is merged and
  no other branch is touched. This is new: until now a session's branch
  left the machine only merged, after checks and an approval. A branch
  named `pt/<user>/<id>` now appears in the repository for each
  handover. What is in no commit is not sent, and the summary says so.
- **A summary is put together from the records**, not by an AI: the
  turns' titles, what they changed, what was verified, the files, the
  deliveries, the work items, what the session wrote to the memory — and
  the giver's note. It holds nothing of what was said in the session, so
  it says no more than the timeline shows whoever sees the node.
- **Whoever takes it starts a session of their own** — as themselves, on
  any machine they may use — that begins at that branch and will be
  delivered where the first would have been. Its branch is its own
  (SPEC §19 says "the same branch": two people's sessions on one branch
  name would push over each other). The same work items go with it.
  Whether they may start a session there is decided as for any session.
- `check_handover`: giving is the owner's, while they may still work in
  the session; taking back is the giver's; reading and taking are for the
  person it names — or, when it names nobody, for whoever sees the node;
  nobody takes their own; never an AI.
- The giver's session stays as it is, for them to stop or archive.

## Reports

Composed on request from the records, for whoever asks and of what they
may see, by no AI; nothing is stored.

- **The last days** on a node and below: who worked on it, what kind of
  work, what was done (turns' titles), deliveries, deployments, what was
  written to the memory. One to ninety-two days.
- **Release notes** between two versions deployed to a node: the
  deliveries that went to the main branch between them (as the M4 view
  finds them), under New / Fixed / Changed inside / Configuration / Other
  by what most of each delivery's turns were.

## Retention

Two settings, in days, 0 — as installed — for "for good":

- `retention_content_days`: what was said in a turn, what its commands
  printed, the change as text, what a delivery's checks printed.
- `retention_output_days`: what an operation printed or read.

What is removed is content. That a turn happened, its title, its files,
its commit, each command; that an operation was asked, by whom, how it
ended — these stay, and **the event log is never shortened** (SPEC §19
gives events a retention too: an append-only, chained log that is cut is
no longer evidence, and it holds no content). A removal is itself an
event, with counts. The server looks once an hour.

## Added to the protocol — **Review**

- `SessionSpec.context`: what the session's runtime is told as it starts.
- `Repository.from`: the branch a session begins at, when not the one it
  is compared with.
- `Down::BranchPush { request, session }` and
  `Up::BranchPushed { request, session, head, dirty, error }`, kept and
  resent like a delivery's answer (`push:<request>`).
- On the machine itself, the command a runtime's hook runs now waits for
  the agent's answer to "started", and prints what it is told the way
  that runtime takes it.

All of it is additive: an agent of M4 ignores the two new fields and is
never sent `BranchPush` usefully (it answers nothing; the handover fails
after half an hour, saying the machine did not send the branch).

## Not done, and said so

- **Entries written by themselves at the end of a turn** (SPEC §6: "may
  also"). An AI writes when it sees fit; the tool's instructions ask it
  to.
- **Markdown is not rendered** in the console, for manuals and reports.
- **Archiving to backup storage before deletion** (SPEC §19). What is
  removed is removed; backups made before still hold it until they rotate.
- **A retention for events.** See above.
- **What a file was to hold in a `write_file` operation** stays with the
  operation; only what operations printed or read is removed.
- **Content packs seeding memory, importing `CLAUDE.md`** (SPEC §14, §16):
  later milestones.
- **Global search** across nodes, sessions, memory, manuals and timeline
  (SPEC §14): the memory has its own search.
- **A weekly report sent by itself.** It is made when asked for.

## For an existing installation

- Migration `0008_memory.sql`; nothing existing is rewritten.
- Agents must run the new version for a session to be told the index and
  for a handover to be sent.
- The member role is not changed (above).
- Nothing is removed until a retention setting is given a number.

## Not verified

- A real Claude Code being told the index at its start: the adapter's
  output follows the documentation, and was tried with the stand-in
  runtime only.
- Pushing a branch to a forge with a person's own credentials.
