# 0019 — Three things from blackthorn: what a session reaches, what an approval points at, what is kept before a tool runs

2026-11-28 · made after M9 · asked for by the owner ("all three") · confirmed by the owner 2026-12-01

Decision 0018 held the Claude Code adapter against blackthorn, the owner's
other program, and named three things it does that PilotTree did not. Each
is built here to fit what PilotTree already is, not copied; where that came
out differently from blackthorn, this says why.

What an owner has to look at is marked **Review**. Nothing here touches
`core/src/authz`.

## What sessions reach on the network — **Review** (the root helper)

blackthorn gives every space a Linux user and has nftables refuse, by that
user, everything but a short list — with no rule that lets connections
already open go on, so that taking something off the list cuts it at once.
PilotTree's sessions are Linux users too, and the threat model said, three
times, that their network is not filtered.

- **The machine's own file says** (`[sessions.network]`): `mode` is `open`
  as installed, or `limited`; then `https` (port 443 anywhere, on unless
  turned off), `dns` (the resolvers; empty: those `/etc/resolv.conf`
  names) and `allow` (an address, a network or a name, with a port or
  without).
- **The helper keeps the rules** (`agent/src/network.rs`, called from
  `helper.rs`): one table, `inet pilottree_sessions`, replaced whole.
  Packets from the sockets of session users — the members of the group
  only the helper puts users in, the users of extension modules among
  them — go through a list: the machine itself, the resolvers, 443 if
  the file says so, the PostgreSQL the machine gives its sessions
  (`postgres_url_file`), what `allow` names. The rest is refused, a
  connection reset rather than left to time out. Nobody else's packets
  are looked at. No rule for connections already open.
- **It reads the file itself**, when it starts and whenever a session
  user is asked for. Nothing the agent says changes the list: an agent
  that has been taken over — by a server that has been — can ask for
  sessions, and cannot widen what they reach.
- **Where the rules are not in place, nothing is started.** If the file
  limits sessions and `nft` is missing, or fails, or the file cannot be
  read, the helper refuses to make a session user and to run anything as
  one the rules in place are not about. And an agent whose file says
  `limited` starts no session unless its helper says it keeps that — an
  older copy of the helper does not say so.
- **Not with `isolation = "none"`**: there every session is the agent's
  own user, and the file is refused as a whole.

What it is not, and the documents say so:

- **Not a filter by name.** A name is looked up when the rules are
  written — when the helper starts, and when a session starts — and the
  rules are by address. One that moves is not followed until then; one
  that cannot be looked up is left out.
- **With port 443 open, every web server is reachable**, and so is
  anywhere something can be sent. An AI runtime needs its provider, so
  that is how it comes; a machine can turn it off and list addresses.
  The resolvers are reachable too.
- **One list for the machine**, the same for every session on it. A list
  for each node, said by the server, would need the protocol and
  `core/src/authz`, and a machine that believes its server about what its
  sessions reach. Not done.
- **By user, so not what leaves as someone else**: a program that changes
  user as it starts sends as the user it becomes, and a container started
  through a socket the session's user can open is not that user's. The
  ids a user may take in a namespace of its own are in the rules (see
  "Found on a second look").
- **In the kernel, from when the helper starts.** Something else on the
  machine can take the rules away (`nft flush ruleset`); the helper looks
  every half minute and puts them back. After a restart of the machine
  they are there once the helper runs.
- **Outward only by what is listed, and nothing inward from elsewhere**:
  an answer to another machine is the session's packet too. What a
  session serves is reached through the agent, on the machine itself.

Why **Review**: the one part that runs as root now also reads the
machine's file, runs `nft`, and looks names up. It does these with nothing
taken from the agent; the file is root's on an installed machine; what the
file calls an entry reaches the rules only as a comment, with everything
but letters, digits and a few marks removed.

## What an approval points at

blackthorn keeps the command and what it is given to read, shows both to
whoever approves, runs exactly that, and points — in words, refusing
nothing — at what deserves a second look.

Most of that was here since M3 and is unchanged: an operation is kept
whole when it is asked, the approval is of that row, and what is sent to
the machine is read from that row. The console shows every argument on its
own, a file's content, the directory, the secrets by name. **What is
approved is what runs** — it was, and no rule about who approves what was
touched.

What was added:

- **Pointers into the text** (`second_look` in `server/src/operations.rs`):
  tags beside the ones there were, found by looking for a few well-known
  shapes in a command's arguments — something downloaded and run, text
  decoded or evaluated, a long program written into an argument, files
  removed, a disk written, SSH keys, sudo's rules, passwords, scheduled
  commands, users. For a file that is written, the ones that are about
  where it is. A request without a tag is not thereby harmless, and
  nothing is refused for one: the whole text is there to read.
- **Nothing an operation carries is left off the page.** Nothing in
  PilotTree gives a command anything to read on its standard input today
  — the API and the AI's tool both leave it empty — so nothing was hidden.
  Should one ever carry it, it is shown and tagged. The variables a
  deployment's command is given, and all of what an extension module is
  told, are now on the page too; they were in the API's answer, the second
  cut short.

## What is kept before a tool runs — **Review** (the protocol)

blackthorn has root copy the commands out of Claude Code's transcripts
once a minute, into a file the space cannot write: the transcripts are the
space's own, and an AI talked into it could change them.

PilotTree does not read transcripts (decision 0012: their format is the
runtime's own), and its record is not the session's to change — a turn is
recorded by the agent, another Linux user, and kept by the server. But it
was made from what the runtime said **after** each tool: the runtime asked
the agent before a tool, naming only the tool, and what the tool was used
on arrived when it was done. So a command that ended its own runtime, or
never came back, left nothing; and a tool the AI policy refused was not in
the record at all.

- **The question now says what the tool is about to be used on**, and the
  runtime's own name for this one use (both runtimes' documentation, read
  2026-11-28: `tool_use_id`, the same before and after).
- **The agent keeps it as a step of the turn before it answers** — so
  before the tool can run. What the machine answered is kept with it:
  allowed, left to the session's person, refused.
- When the runtime says the tool is done, that step is completed where it
  stands — found by the name of the use, or, from a runtime that gives
  none, by its being the same tool on the same thing. A step nothing more
  is heard of stays as it was asked.
- **The server** (migration 0017: two columns) shows which. A turn with a
  step that was allowed and never said to be done is marked *not reported
  done*, and the timeline can be asked for those. A step that was refused,
  or left to a person and not heard of again, is not counted as something
  that ran: a test that was refused is not a test that failed.
- **The protocol**: a step gains `asked` and `unfinished`. An older server
  ignores them; an older agent sends neither.

What it is not:

- **Handed over before the tool runs, not on disk before it runs.** The
  agent has it in its own process before it answers, and writes the
  turn's journal in order just after. An agent that dies in that instant
  loses it.
- **A session's processes can still tell the agent things that did not
  happen** — they hold the session's token: steps that never were, a turn
  ended early. They cannot take back what was told. Unchanged.
- **Only what the runtime asks about.** What a command that was allowed
  goes on to do is not seen. Unchanged, and the threat model says so.
- **With `isolation = "none"`** the journal is a file of the session's own
  user until the turn ends.
- A copy kept by root, as blackthorn has, was not made: where sessions
  have users of their own, the agent's files are already out of their
  reach.

## Found on a second look (2026-11-30)

The owner asked for what was left undone and what was wrong. Read again,
and tried:

- **A session left the list through the ids its user may take.** Most
  machines give every user they make a range of further ids
  (`/etc/subuid`), and with `newuidmap` — there wherever containers are
  run without root — a process becomes one of them in a user namespace
  of its own making. A socket made there is not the session user's by
  number, and the rules were by number. Tried in a container: the
  session's user refused at once, the same user under one of its further
  ids through. The rules now name those ranges as well, and the same
  attempt is refused. *(The root helper: it reads `/etc/subuid` too.)*
- **One name slow to look up took everything else off the list** — the
  addresses, the sessions' PostgreSQL — until the rules were next
  written, and each session's start waited for it. What is written as an
  address is now in the rules whatever becomes of the names, and so is
  every name found in time.
- **Rules taken away by something else were not noticed**: sessions
  reached everything, and the helper went on saying they were limited.
  It now looks every half minute and puts them back.
- **With Claude Code, saying no to a tool looked like a tool that
  vanished.** PilotTree answers nothing where it allows, so Claude
  Code's own settings may still have its person asked; and of a tool its
  person says no to, Claude Code says nothing afterwards (its hooks
  reference, read again: "Permission denials fire PreToolUse but not"
  the event after a failure). Such a step stood as *allowed · never said
  done*, and marked the turn. Now its `PermissionRequest` and
  `PermissionDenied` are listened to — answered with nothing, which
  decides nothing — and the step says its person was asked, or that the
  runtime's own check refused it. Two cases it gives no word of at all
  still look like a tool that vanished: one cancelled while it ran, and
  one refused by a `deny` rule of the person's own settings. The
  console's words say so.
- **A tool refused and then used after all** — asked about again, and
  allowed — was completed in the refused step's place, where the runtime
  names no use. No longer.
- **Pointers that pointed past the plainest cases**: `dd` as the program
  itself, and something downloaded and handed to a shell without a pipe
  (`sh -c "$(curl …)"`, `bash <(curl …)`).
- **The walk-through never showed the new parts of the console.** It now
  reads a pointer on a waiting approval, and a step that was allowed and
  never said done on a turn's page; and takes the rules away on its
  machine and waits for them to be back.

## Verified, and not

As it stands after the second look:

- `make check` passes (118 tests of the API, 140 of the agent's own).
- `make e2e` passes, 295 checks. Its machine limits what sessions reach,
  from the start, and everything it walked through before works under
  that. On it: the server is reachable for root and for the agent's
  user, refused at once for each of five session users, and refused for
  one of them under a further id it may take; the sessions' PostgreSQL is
  reachable for them; and the rules, taken away, are back within the
  time the helper looks. In the console: a pointer on a waiting approval,
  and a step that was allowed and never said done on a turn's page.
- By hand, in a container made for it: the rules as the helper writes
  them load into a real kernel twice over; the limited user reaches the
  listed port and port 443 and is refused another at once; another user
  and root are not touched; taking the table away opens it again. And
  the way out through a further id, before the rules named them, and
  closed after.
- 62 of the rules were broken on purpose, one at a time — the 36 of the
  first round again, against the code as it is now, and 26 of the second
  look; a test failed for each, and none by failing to compile. (In the
  first round one did not at first: a test had been lost on the way, and
  was put back.)
- Not verified: IPv6, beyond the rules loading; a machine without
  containers around it; `nftables` beside a firewall of the machine's own
  (the table is PilotTree's own and touches no other; that it is put
  back when taken away was seen, the two together were not run); that
  the helper reads `/etc/subuid` and looks for its rules, other than in
  the walk-through; the real Claude Code and Codex, as ever — that their
  `tool_use_id` is the same before and after a tool, and what Claude
  Code says when its person is asked or auto mode refuses, rest on their
  documentation.

## For an existing installation

- One migration: two columns, empty for what was recorded before.
- What sessions reach changes only where a machine's file says `limited`.
  For that: `nftables` on the machine, the installer run again (the helper
  is its own copy of the program), then the file.
- An approval may show tags it did not show before. What needs approval,
  and who gives it, is as it was.
