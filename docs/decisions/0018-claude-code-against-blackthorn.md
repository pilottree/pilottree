# 0018 — The Claude Code adapter, held against a program that runs the real one

2026-11-25 · made after M9 · the folder's trust decided by the owner, and built, 2026-11-28

Since M2 the adapter for Claude Code has been written from that tool's
documentation and tried with stand-ins. The owner has another program,
blackthorn, which has started the real Claude Code, typed into it and read
what it leaves behind for months. Its code was read for what it knows that
the documentation does not say, and the documentation was read again
(2026-11-25) for each point. Of what was changed then, nothing was tried
against the real tool: that is still to do. For the folder's trust the
tool was asked one thing, told below.

## Changed

- **A conversation is looked for by its id, in whichever directory.** The
  adapter worked out the directory Claude Code keeps a conversation in
  from the session's working directory, and resumed only if the file was
  there. The documentation gives the rule — but a name over 200 characters
  is cut and given a hash it does not describe, and it says nothing of a
  working directory reached through a link. With the name wrong, a session
  that came back after a restart would have been started as new, under an
  id that was taken. `--resume` finds a conversation by its id wherever it
  was begun; so does the agent now. (blackthorn looks the same way.)
- **A name is given to a new conversation only.** What `--name` does to
  one taken up again is not documented, and a person may have renamed
  theirs since.
- **An instruction is pasted, and sent a moment later.** It was typed key
  by key and sent at once. Now it goes in as one paste — marked as a paste
  where the runtime asked for that — and the key that sends it is pressed
  0.3 s after. Nothing documented says the old way fails; blackthorn does
  it this way, and a line of some thousand characters arriving faster than
  anyone types is the kind of thing a terminal program guesses about.

None of it touches `core/src/authz` or `proto/`.

## The question about a folder's trust — **Review**

What the documentation says (permissions, hooks; read 2026-11-25 and again
2026-11-28):

- started in a folder nobody has trusted, an interactive Claude Code asks
  whether to trust it;
- until it is answered, **no hook from any settings file runs**;
- the answer is kept by folder: outside a repository the folder it was
  started in, in a repository the repository's root, in a worktree "the
  main checkout's root";
- no setting or option answers it in advance. The one documented way is
  to set `projects["<path>"].hasTrustDialogAccepted` in `~/.claude.json`
  by hand.

What the tool says. A session's folder is a worktree of the person's own
copy of the repository, and that copy has no checkout: the page does not
cover it. So Claude Code itself was asked (2.1.311, on 2026-11-28) — with
no account, told to answer once and leave, in a home made for the purpose,
in a worktree laid out as a session's is. Where a folder's settings are
held back for want of trust, it names the entry it looks for:

- in a worktree it is **the copy** (`~/pilottree/repos/<node>.git`), not
  the worktree. With the worktree's own path set by hand it went on saying
  the folder was not trusted; with the copy's it stopped, and said nothing
  in a second worktree of the same copy either;
- with no repository it is the folder itself;
- a path that a link leads to is named as what it really is.

So what this record said on 2026-11-25 — that every session begins with
the question — was wrong for sessions on a repository. A person is asked
in **their first session on a repository**, and in every session that has
none.

What that means here:

- until the person answers at the session's terminal, PilotTree hears
  nothing — the session does not show as waiting for input — and types
  nothing into it. Nothing is run unasked meanwhile; it is a wait, not a
  hole.
- **a task does not get going.** Its session belongs to a service
  identity; nobody sits at its terminal.
- none of this was seen in any check, because no stand-in asks.

The choices were:

1. **The agent marks a session's folder as trusted before it starts
   Claude Code there** — as the session's own user, the documented edit,
   which is what blackthorn does. Then a repository's own
   `.claude/settings.json` — its hooks, its tools — takes effect in a
   session without its person having been asked. The repository is the
   one the node names, which the project chose; but it is a change in
   who has agreed to what, and the file is Claude Code's own, rewritten
   by it while it runs.
2. The same, for tasks only. People go on answering.
3. Nothing: the installation guide says so, and tasks are for other
   runtimes.

**Decided by the owner, 2026-11-28: 1**, as a setting of the machine that
is off unless its administrator turns it on — a machine does only what its
own file allows.

What was built:

- `[sessions] trust_folders` in the machine's file, `false` as installed.
  Only where it is `true` is the launcher told what to mark.
- The launcher — the session's own user, never the agent or root — marks
  before it starts Claude Code: the person's copy of the repository where
  the session has one, the session's folder where it has none, each by
  its real path. In `~/.claude.json`, or under `CLAUDE_CONFIG_DIR` where
  the session's environment sets one.
- Only that one value is set. A file that is not what is expected is left
  as it is, and the session's terminal says so; one that says it already
  is not written; the new file takes the old one's place in one step, with
  the old one's permissions; a person's sessions take turns at it.
- The file is written again whole, so its names come out in alphabetical
  order rather than Claude Code's.
- Claude Code writes that file itself while it runs, and whether it
  looks at it again first is not documented. A mark made at the very
  moment another session's Claude Code writes may be lost, or what that
  one wrote: then the question is asked, as it would have been.
- Codex is not marked. Its question about a folder decides only whether
  the folder's own `.codex/` is read; the hooks a machine sets up for it
  run either way.

What turning it on means, for whoever does:

- nobody is asked. What a repository's own `.claude/` settings say —
  commands Claude Code runs by itself among them — takes effect in every
  session on that repository, as the session's user. Whoever can get a
  commit onto a branch that sessions start from can put something there.
- it is kept by person and repository, as Claude Code keeps it, and
  nothing takes a mark back when the setting is turned off.

None of it touches `core/src/authz` or `proto/`.

## Looked at, and left

- `DISABLE_AUTOUPDATER`: blackthorn sets it because its Claude Code is
  root's. Here the tool is each person's own, and so is when it updates.
- Reading the terminal's screen to tell a question from work: blackthorn
  has to; here the tool's hooks say it.
- The other kinds of `Notification` the documentation now lists (a tool
  server asking the person something, for one) are not told apart from
  working.

## Verified, and not

- `make check` passes (117 tests of the API, 129 of the agent's own).
- `make e2e` passes, 292 checks. Its machine has the setting on, and
  its sessions are stand-ins, which ask nothing: what it shows is that
  each person's Linux user marked its own copy of the repository, in a
  file only it can read, and not a session's folder.
- The agent's own tests start sessions with the launcher as it really
  runs: nothing is marked as installed; with the setting, the folder of a
  session without a repository, and the copy for two sessions on one
  started at the same moment.
- Eight of the new rules were broken on purpose, one at a time; a test
  failed for each.
- Claude Code 2.1.311 said which entry it looks for, and took one set by
  hand, as told above. That was without an account, not at a terminal and
  not under PilotTree: **that the question itself stays away after the
  mark has not been seen.** The documentation says an entry set by hand
  counts as the question answered.
- So the real Claude Code has still not been run under PilotTree — not a
  session, and not a task on a machine with the setting on. That the paste
  and the pause are right for it rests on blackthorn.
