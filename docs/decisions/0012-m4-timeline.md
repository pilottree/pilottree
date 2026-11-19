# 0012 — M4: turns, the timeline, undoing, deliveries, previews, work items

2026-11-18 · made while building M4 · confirmed by the owner 2026-11-19

**Owner:** the four parts marked Review are accepted as written — the
rules in the core, the protocol additions, what a machine does to a
repository on the server's word, and how a preview is kept apart from
the console.

SPEC §13 gives M4 one line: capturing events, the structured record of a
turn, the timeline and the views for finding out what happened, undoing;
the interface for work items; delivery checks, approval and the merge; the
preview address. Its acceptance: every turn produces a structured record
and a commit; one turn can be undone; a delivery is merged into the main
branch after its checks and an approval; a session's preview can be opened
from the console.

Four parts need the owner's eyes more than the rest, and are marked
**Review**: the rules in `core/src/authz/timeline.rs`, what was added to
the protocol (`proto/`), what a machine does to a repository on the
server's word, and how a preview is kept apart from the console.

## A turn

One round of a conversation: from the instruction a person sends to the AI
stopping (SPEC §7).

- **The machine records it, the server keeps it.** The runtime's adapter
  turns what the runtime tells its hooks into events of PilotTree's own
  (SPEC §5): an instruction came, a tool was used, the AI stopped. From
  there on nothing knows which runtime it was. The agent keeps the open
  turn in a journal on disk — an agent restarted in the middle of a turn
  loses nothing — and sends the whole record when the turn ends, again
  after every reconnection, until the server says it is kept.
- **Every turn that changed something is one commit** on the session's
  branch, made by the agent when the turn ends, as the session's Linux
  user. Its message carries the session, the turn and the user, so that
  the history and the timeline find each other. **A turn that changed
  nothing gets a record and no commit**: an empty commit for every
  question asked would bury the history it is meant to explain.
  - What a person changed beside the AI — in a shell of the session —
    is committed apart, before the turn begins, so that a turn's commit
    holds the turn's changes.
  - What the AI committed itself during the turn stays; the record names
    the first and the last commit, and undoing takes back all of them.
  - Everything that changed is committed; what the repository ignores is
    not. The repository's own commit hooks are not run: this is a record,
    and what must pass before the work goes further is checked at
    delivery.
  - The name commits are made under is the Linux user's own, where its
    `git` has one; otherwise the account's name and address, sent by the
    server; otherwise the Linux user.
- **A turn nobody saw end is closed as interrupted** — by the next
  instruction, by the runtime saying it waits for input, or by the runtime
  going away. The first runtime's documentation says its end-of-turn hook
  does not run when a person interrupts, and names no other; so this is
  how an interrupted turn is known at all.
- **What a turn was for is said by the AI** — a title and one of seven
  kinds — through a tool, `turn_describe`. Everything else is worked out
  from what was done (SPEC §7): the steps, the files, what was verified,
  the risks. The tool is answered by the agent itself, not passed to the
  server: the turn is on the machine until it ends, whether or not the
  server can be reached. A turn the AI did not describe says so.
- **Risks and verification are rules**, kept as two settings an
  administrator can change: which changed paths carry which risk, and
  which commands count as a test, a build or a check. `production` is
  added where the session's node or machine is production, or the turn
  did something on a production node through PilotTree. A turn that
  changed files and ran nothing that verifies is marked *not verified*.
- **Secrets given to the session are replaced** in everything that leaves
  the machine — the instruction, what the AI said, commands, their output
  and the patch — as they already are in the terminal. What has the shape
  of a credential is pointed out to whoever reads the turn.
- A record is bounded by the machine that writes it and again by the
  server that reads it: 2000 steps, 16 KB of output a step (the end of it,
  where the error is), 256 KB of patch.

**The full conversation is not kept, and this is deliberate.** SPEC §5
asks for the whole conversation on the server. What a turn's record holds
is the instruction, what the AI said last, and every step with its output
— what the runtime's documented interface gives. The messages between the
steps exist only in the runtime's own transcript file, whose format its
documentation calls internal and liable to change with any release
(CLAUDE.md rule 7). Reading it would work until it silently did not.

## Who may see, undo and redact — **Review**

`core/src/authz/timeline.rs`, tests in `core/tests/authz_timeline.rs`.

- **That a turn happened** — who, when, what it was for, which files,
  the risks, whether anything was verified — is seen by whoever sees the
  node the session is about.
- **What was said in it** — the instruction, the AI's answer, the
  commands with their output, the change itself — is read by the
  session's owner, always, and by whoever is allowed `transcript.read`
  on the node. Members are given that on the root at installation (SPEC
  §5: open within the team unless a node closes it).
- **Undoing a turn** is the session's owner's, and only while the session
  is still theirs to use: it is a commit made as their Linux user.
- **Removing something from a record** takes `transcript.manage`. Owning
  the session is not enough: what is removed is gone for everyone.
- An AI does none of these.

**Undoing** is `git revert` of the turn's commits as one new commit on the
session's branch. Where later turns changed the same lines it is refused
and nothing is left half done; it is also refused while the AI is in the
middle of a turn, and into a working directory that holds changes in no
commit.

**Removing** replaces a text, wherever it stands in the turn's record,
with `[redacted]`; what was there is kept nowhere, and the event says how
often, never what. It does **not** reach the runtime's own files on the
machine, nor what the AI's provider has already been sent (SPEC §5 says
both): the console says to change the password as well.

## The timeline

One list, newest first: turns, and around them what else was done to a
node — deployments, deliveries and undone turns for whoever sees the node;
operations, changes to the tree, to grants, to the AI policy and the like
for whoever reads its history (`audit.read`).

- It is asked by node (and below), session, person, work item, how the
  turn ended, what was verified, risk, and text.
- **Looking back from a moment** (SPEC §7, "incident lookback"): a node,
  a moment, and optionally *what the node depends on* — the nodes above it
  and whatever any of them is connected to by an edge — with what carries
  a risk first.
- **Who ran this command**: the steps of every turn the caller may read
  whose command or output holds a text.
- **Which turns changed this file**, each with what it was for.
- **What went out between two versions** deployed to a node: the
  deliveries merged between them, each with its turns. Exact where the
  versions are the commits deliveries were merged as; otherwise by when
  each version was first deployed, and the answer says which.
- **Two sessions changing the same file** — in turns not yet delivered,
  on the same repository — are each told of the other. It is noticed when
  a turn ends, not while a file is being typed into.

## A delivery — **Review**

A session's work, asked to be merged into the branch it came from.

- **The server has no copy of anyone's code.** The session's machine does
  the looking and the merging, as the session's Linux user, with that
  person's own access to the repository — PilotTree hands out no
  credentials for one (decision 0010).
- **Checked in a clean copy**: a working directory of its own, at the
  target branch as it is now, with the session's branch merged onto it.
  The node's checks — commands, by `sh -c` — run there, with the setup's
  variables and caches and **nothing of the session**: no secret, no
  development database. Then the copy is removed.
- **Approving** takes `deliver.approve` on the node, and is not for
  whoever submitted it — unless the node says a person may approve their
  own (SPEC §7), and then only with the capability. It cannot be approved
  once the session's owner may no longer use the session: the merge is
  made as them.
- **On approval the machine merges again**, on top of the target as it is
  then, runs the checks again, and pushes — only if the session's branch
  is still what was approved, and, where the node says checks must pass,
  only if they do. A target that moved meanwhile is therefore checked, not
  assumed. Conflicts, a branch that moved, a failing required check: the
  delivery fails with the reason, and is submitted again once put right.
- The merge is a merge commit (`--no-ff`) that names the delivery, the
  session and who approved; under it, one commit a turn.
- How deliveries on a node are checked — the commands, whether they must
  pass, whether one may approve one's own — is set by whoever sets the
  node's AI policy (`grant.manage`), with identity confirmed.
- What the checks printed and the change itself are read by whoever sent
  the delivery, whoever reads the node's conversations, and whoever is to
  decide.

## A preview — **Review**

What a session serves on one of its own ports, opened from the console.

- **Never at the console's origin.** A page a session serves is code
  PilotTree did not write; at the console's origin it could act as whoever
  looks at it. Previews have a listener and an address of their own
  (`PILOTTREE_PREVIEW_LISTEN`, `PILOTTREE_PREVIEW_URL`), and the server
  refuses to start with a preview address equal to the console's. Without
  them there are no previews.
- Whoever may look at the session — its owner, or `session.watch` — asks
  the console and is given an address that works once, for a minute.
  Opening it leaves the browser with a cookie of the preview's own. Every
  request with it is passed through the agent's channel to the port, on
  the machine's loopback address.
- **Only a port of the session's own block**, checked by the server and
  again by the machine.
- It lasts as long as the sign-in it was opened from, and as long as that
  person may still look; that is checked again every twenty seconds.
- The page is handed neither the console's cookie nor the preview's, and
  cannot set either. The console's API takes no request from another
  origin that changes anything (it never has), and its answers cannot be
  read from one.
- **One preview at a time in a browser**: there is one preview address,
  so opening a second replaces the first. An address per preview needs a
  wildcard name and certificate; that can come when it is wanted.

## Work items

A title, a description, someone who answers for it, a state, and links —
to nodes, sessions, deliveries and deployments (SPEC §19: "not a
project-management tool").

- A work item is **about at least one node**, and is seen by whoever sees
  something it is linked to — and by whoever made it or answers for it.
  Whoever sees it may change it.
- It gives nobody anything: what is linked is shown only to those who may
  see that thing itself; the rest is counted.
- A session says what it is for, the timeline can be asked by work item,
  and whoever approves what a session's AI asks is shown the work item —
  which decision 0011 left for here.

## Added to the protocol — **Review**

All within protocol 1: a side that knows none of it ignores it.

- `turn.rs`: `TurnRecord`, `Step`, `Changes`, `Author`, `Revert`,
  `Reverted`, `Check`, `Deliver`, `Delivered`. Every one is brought within
  its bounds by `bound()`, called on both sides.
- Up: `turn`, `turn_reverted`, `delivered` — each sent again until kept —
  `tunnel_data`, `tunnel_ack`, `tunnel_closed`.
- Down: `kept` (one message for everything a machine keeps sending),
  `turn_revert`, `deliver`, `tunnel_open`, `tunnel_data`, `tunnel_ack`,
  `tunnel_close`.
- `session.author`: whose name the session's commits carry.

**What a machine does to a repository on the server's word.** A server
that has been taken over can ask a machine to undo commits on a session's
branch, to run a node's check commands as the session's user, and to push
a merge with that person's access. It cannot name what `git` is given:
commits are full hexadecimal names and nothing else, branches are checked
names, a port is one of the session's own. This is within what decision
0010 already says of a machine that hosts sessions — whoever controls the
server can act there as the people who have sessions — and it is worth
knowing that "act as" now reaches their push access.

## Not done, and said so

- **The whole conversation**, and searching it in full: see above.
- **Review round trips**: comments on a delivery sent back to the session,
  and the session's AI bringing its branch up to date. SPEC §13 puts them
  in M8. Until then a delivery that conflicts is put right by hand in the
  session and submitted again.
- **The merged diff between two deployed versions**: the server has no
  repository to make it from; the deliveries between them each show their
  own change.
- **A runtime without hooks**: SPEC §5 would have its turns worked out
  from the difference in the working directory. No runtime PilotTree
  starts today is one.
- Removing something from a record does not reach the machine.
- "After the session has read outside content, ask a person" (SPEC §21):
  a turn's steps now say what was fetched from the web, which is what
  such a rule would need; the rule itself is not built.
- Retention (M5): turns are kept until someone deletes rows.

## For an existing installation

- Nothing is granted by the upgrade (decision 0002). The project's owner
  already holds `deliver.approve` and `transcript.manage`; members already
  hold `transcript.read` — both since the first installation.
- **Turns are recorded from the agent's next start with this version**,
  and from then on every turn that changes something makes a commit on the
  session's branch. A working directory with changes in no commit gets
  them committed once, as "Changes made outside a turn".
- Previews are off until the two variables are set.

## Not verified

- **The real runtime was still never started by this code.** What its
  hooks hand over is read as its documentation showed it on 2026-11-18;
  the stand-in runtime sends the same events through the same programs. In
  particular not verified: that a failing command arrives as the
  documented failure event with `Exit code N`, and that the AI calls
  `turn_describe` on being told to in the tools' instructions.
- A WebSocket through a preview — what a development server uses to
  reload a page — is passed on by code that no test drives.
- A repository on a forge, pushed to with a person's own credentials. The
  tests and the walk-through push to a repository on the machine itself.
- Podman and ARM machines.
