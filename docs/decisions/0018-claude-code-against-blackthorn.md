# 0018 — The Claude Code adapter, held against a program that runs the real one

2026-11-25 · made after M9 · not yet confirmed by the owner

Since M2 the adapter for Claude Code has been written from that tool's
documentation and tried with stand-ins. The owner has another program,
blackthorn, which has started the real Claude Code, typed into it and read
what it leaves behind for months. Its code was read for what it knows that
the documentation does not say, and the documentation was read again
(2026-11-25) for each point. Nothing here was tried against the real tool
either: that is still to do.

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

## Found, and not changed: the question about a folder's trust — **Review**

What the documentation says (security, permissions, hooks):

- started in a folder nobody has trusted, an interactive Claude Code asks
  whether to trust it; in a repository the answer is kept for the
  repository's root;
- until it is answered, **no hook from any settings file runs**;
- no setting or option answers it in advance. The one documented way is
  to set `projects["<path>"].hasTrustDialogAccepted` in `~/.claude.json`
  by hand.

What that means here, where every session has a working directory of its
own:

- every session with Claude Code begins with that question. Until the
  person answers at the session's terminal, PilotTree hears nothing — the
  session does not show as waiting for input — and types nothing into it.
  Nothing is run unasked meanwhile; it is a wait, not a hole.
- **a task does not get going.** Its session belongs to a service
  identity; nobody sits at its terminal.
- none of this was seen in any check, because no stand-in asks.

The choices:

1. **The agent marks a session's folder as trusted before it starts
   Claude Code there** — as the session's own user, the documented edit,
   which is what blackthorn does. Then a repository's own
   `.claude/settings.json` — its hooks, its tools — takes effect in a
   session without its person having been asked. The repository is the
   one the node names, which the project chose; but it is a change in
   who has agreed to what, and the file is Claude Code's own, rewritten
   by it while it runs.
2. The same, for tasks only. People go on answering once a session.
3. Nothing: the installation guide says so (it does now), and tasks are
   for other runtimes.

Proposed: 1, as a setting of the machine that is off unless its
administrator turns it on — a machine does only what its own file allows.

## Looked at, and left

- `DISABLE_AUTOUPDATER`: blackthorn sets it because its Claude Code is
  root's. Here the tool is each person's own, and so is when it updates.
- Reading the terminal's screen to tell a question from work: blackthorn
  has to; here the tool's hooks say it.
- The other kinds of `Notification` the documentation now lists (a tool
  server asking the person something, for one) are not told apart from
  working.

## Verified, and not

- `make check` passes with these changes (117 tests of the API, 126 of
  the agent's own).
- `make e2e` passes, 292 checks: instructions typed for people — a task's,
  a review handed back, the demonstration's story — arrive as before, in
  the stand-ins.
- The real Claude Code has still not been run under PilotTree. That the
  paste and the pause are right for it rests on blackthorn; that the
  question about a folder's trust comes as described rests on the
  documentation.
