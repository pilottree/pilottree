# 0020 — A machine keeps the AI runtimes its sessions use, and a person signs in to one from the session's page

2026-12-02 · made after the first release · asked for by the owner, on the first machine PilotTree was installed on in earnest · confirmed by the owner 2026-12-02

The first session started on a real machine said `claude could not be
started: No such file or directory` and gave a shell. That is what the
installation guide promised — "the AI runtime is yours to install", each
person, in a session of their own, once — and it is a poor first minute:
every person on every machine installs the same program by hand and then
signs in to it in a terminal whose link wraps over three lines.

blackthorn, the owner's other program, does both differently: one copy of
Claude Code for the machine, put there by the machine's installer; and a
sign-in started from its web page, which shows the link and takes the code
back. The owner asked for the same. Both are built here to fit what
PilotTree already is; where that came out differently, this says why.

What an owner has to look at is marked **Review**. Nothing here touches
`core/src/authz`.

## A machine keeps a copy for everyone's sessions — **Review** (a command run as root that fetches a program)

- **`sudo pt-agent runtime install claude-code`** (or `codex`) puts one
  copy on the machine: the program in `/opt/pilottree-runtimes/<kind>/`,
  a link to it in `/opt/pilottree-runtimes/bin`, both root's. Run again,
  it puts a newer one in its place. `pt-agent runtime list` says what is
  there. (`agent/src/runtimes.rs`.)
- **Sessions find it after their own.** A session's `PATH` is now
  `~/.local/bin`, then `/opt/pilottree-runtimes/bin`, then the system's:
  a person who installed their own copy keeps using it.
- **What is fetched is the maker's own installer**, from the address
  their documentation gives (`https://claude.ai/install.sh`,
  `https://chatgpt.com/codex/install.sh`), over https, by `curl`. It is
  run **as `nobody`**, with none of root's environment, in a directory
  of its own under `/var/tmp` that is removed after. Root then copies the
  one file the installer left — only if it is still inside that
  directory, and not through a link — asks the copy for its version as
  `nobody`, and only then lets it take the place of the copy before it.
  A copy that does not run does not replace one that does.
- **`--from FILE`** takes a program someone already has instead, and
  fetches nothing: for a machine that reaches nothing, or an owner who
  would rather check the program themselves.
- **Only on the machine.** The server is told which copies a machine
  keeps (`Runtime.machine`, the version; shown on the machine's page with
  the command to run where there is none) and has no message that
  fetches, installs or replaces one. This is the choice the owner made
  between the two that were put to them: a button in the console would
  have been one more thing a server that has been taken over can make
  every machine do.
- **It is not updated by itself.** Claude Code is started with
  `DISABLE_AUTOUPDATER=1` when the program a session found is the
  machine's copy — which the session could not replace anyway — and not
  otherwise. Whoever looks after the machine runs the command again.

Why **Review**: it is a command of this program, run as root, that runs
code from somewhere else. It is kept as far from root as that allows —
`nobody`, a directory of its own, one file taken out — but the file that
comes out is then run by every session on the machine, each as its own
person. PilotTree knows no checksum for a program that changes every few
days: what is checked is what its maker's installer checks (both verify
their download against a list they fetch from the same place). Whoever
controls that address, or the maker, decides what runs — exactly as when
each person runs the same installer themselves, but for everyone on the
machine at once.

Differently from blackthorn: its copy is in `/usr/local/bin`, which
every user of the machine then has on their `PATH`; this one is in a
directory only sessions are pointed at, and is removed by `pt-agent
uninstall --purge`. And blackthorn's installer runs the maker's as root.

## Signing in from the session's page — **Review** (the protocol; the agent reads a session's screen)

Each person still signs in as themselves, and what they sign in with
still stays in their own home on the machine. What changes is where they
do it.

- **A runtime is asked first whether its person is signed in.** The
  launcher — the part of the agent that runs inside the session, as the
  session's user — runs the runtime's own command for that (`claude auth
  status`, `codex login status`: both end with a failure where there is
  no login) before it starts the runtime. Signed in: nothing changes.
- **Where they are not, the runtime's own sign-in is run first**, in the
  session's own terminal (`claude auth login`; `codex login
  --device-auth`, the way its documentation prefers on a machine without
  a browser), and the runtime is started when that ends — however it
  ends: a runtime that is still not signed in says so in its own way. The
  launcher tells the agent the session waits for a sign-in, and when that
  is over.
- **The agent reads the page off the session's screen.** While a session
  waits for a sign-in — and only then — the agent reads its screen every
  two seconds (`tmux capture-pane`, as the session's user) and passes on
  what the runtime's adapter makes of it: the page to open and, for
  Codex, the one-time code to enter there. `SessionStatus` has a field
  for the two (`sign_in`), and that is the whole addition to the
  protocol: there is no new message to a machine.
- **Only a page at the runtime's own provider counts**: a link that
  begins `https://claude.ai/` or `https://claude.com/` for Claude Code,
  `https://auth.openai.com/` or `https://chatgpt.com/` for Codex. A
  session can print anything on its own screen and, holding its own
  token, say that it waits for a sign-in; a link to anywhere else is not
  passed on, and the server drops anything that is not an https link and
  a code of letters, digits and dashes.
- **The server keeps it in memory, and shows it to one person.** Not in
  the database, not in the record of events, not in a backup; what is
  kept of such a session is that it waits for its person (`idle`). The
  page is in what the API says of a session only to the person whose
  session it is, signed in at the console themselves — not through an API
  token, not to someone else who may watch the session.
- **The code goes in through the terminal.** For Claude Code the page
  gives a code that has to be typed into the runtime. The session's page
  has a field for it, and what that does is type the code and Enter into
  the session's terminal — the same connection, the same permission, as
  the person pasting it into the terminal below would use. There is no
  other way in for it, and nothing new that can type into a session.

Why **Review**: two additions to `proto/` (`SessionStatus.sign_in`,
`Runtime.machine`; an older server or agent ignores either), and the
agent now reads a session's screen for a purpose other than showing it to
the person at its terminal. It reads it only while the session's own
launcher has said it waits for a sign-in, and passes on only what is a
link to the provider.

**What passes through the server**: the code, as every key typed at a
session's terminal always has. For Claude Code the code is of use only to
the `claude auth login` that is waiting for it on the machine — that is
how its sign-in is built, as far as its behaviour shows (it holds what
the page was opened with); PilotTree neither checks nor depends on it. A
server that has been taken over could already type into a session and
read what it shows.

Differently from blackthorn: there the web page starts the sign-in, in a
terminal nobody sees, before the space is started. Here it is the
session's own terminal — what the page shows and what the terminal shows
are the same sign-in, either can be used, and a runtime that asks again
later is asked at the same place.

## What this does not do

- **The first questions a runtime asks after signing in** — Claude Code's
  choice of colours, whether the folder is trusted — are still answered
  in the terminal (the second not at all where `trust_folders` is on).
- **A sign-in that a runtime asks for in the middle of a conversation**
  (a login that ran out) is shown in the terminal only: the launcher is
  not there to say so, and the agent does not read screens unasked.
- **Codex's device codes** have to be allowed in the person's ChatGPT
  settings, its documentation says; where they are not, the runtime says
  so in the terminal.
- **No runtime is installed by installing the agent.** It stays a
  separate command, said once per kind.

## Verified, and not

- **Against the real programs, in a container thrown away after**
  (2026-12-02): Claude Code 2.1.333 and codex-cli 0.172.0. Their
  installers run as `nobody` in a home of their own and leave the program
  where this expects; the copy runs for another user; `claude auth
  status` and `codex login status` fail where there is no login; what
  `claude auth login` and `codex login --device-auth` put on a screen is,
  word for word, what the adapters' tests read. **Not done**: a sign-in
  carried through to the end — that takes an account — and so not the
  moment a real runtime takes the code and starts.
- **With the stand-in runtime**, which asks for a sign-in when a file in
  its person's home says so: the agent's tests (the launcher against a
  real socket; a session through real `tmux` from "not signed in" to
  running, the page passed on, a wrong code, the right one, the next
  session not asked), the server's (the page shown to its person and to
  nobody else, nothing of it in the database or the events, another
  machine's claim ignored, the code typed through the terminal), and the
  walk-through in a real browser — where the machine keeps a copy put
  there from a file, one runtime gives a code to enter on its page and
  the other takes one typed into the session's page.
- **The checks**: `make check` (565 tests) and the walk-through (310
  steps) pass on this. Each of 42 rules added here was broken on purpose,
  one at a time, and a test failed for every one, none by not compiling.
- **Not run at all**: `pt-agent runtime install` fetching for real, as
  root, on a machine — the installers were run by hand in a container,
  the command's own fetching only read. The first machine it is run on
  is the first time.

## For an existing installation

Nothing changes until someone runs `pt-agent runtime install` on a
machine. An agent from this version asks a runtime whether its person is
signed in before starting it; a person who is signed in sees no
difference. An older server shows a session that waits for a sign-in as
"starting"; an older agent says nothing of signing in to a newer server.
