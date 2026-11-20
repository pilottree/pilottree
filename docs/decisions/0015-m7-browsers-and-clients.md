# 0015 — M7: people's own browsers, an AI in one, several servers from one client

2026-11-20 · made while building M7 · confirmed by the owner 2026-11-20

SPEC §13 gives M7 one line: the neko integration, a browser node on a
person's own computer, an AI acting in a browser; a client that switches
between servers; desktop and mobile versions. Its acceptance: every
account has an instance of its own that stops by itself when idle; the
same client goes between two servers.

Four parts need the owner's eyes more than the rest, and are marked
**Review**: the rules in `core/src/authz/browser.rs`; what was added to
the protocol; what a machine's agent now does to the container runtime;
and what was left out of the milestone — a browser on a person's own
computer, and a desktop program — with why.

## A browser

SPEC §9: every account has a container of its own, with a browser in it,
in which that person signs in to what the project uses.

- **neko, in an image PilotTree describes** (`deploy/browser/Dockerfile`):
  neko's Chromium image 3.2.0, by digest, with four changes — Chromium
  started with its control channel; a program (`socat`) to reach that
  from inside; policies that keep cookies between runs and no longer
  forbid the control channel; one of neko's two extensions left out. Each
  change is made where neko's own files are known to say what is changed,
  so a base image that says something else fails the build. The machine's
  owner builds it; **the agent fetches no image**.
- **One for an account**, made the first time its owner opens it, on the
  machine an administrator named in the settings (`browser_host`), with a
  volume of its own for what it is signed in to.
- **Stopped when idle** (`browser_idle_minutes`, thirty as installed).
  "Used" is: the console says its owner has it in front of them (every
  thirty seconds while the page is visible), or their AI acted in it.
  Before stopping one, the server asks the browser's own software whether
  anyone is connected — for a browser open in a tab of its own, which the
  console does not see. What it is signed in to stays.
- **Removed with what it holds** by its owner, by whoever manages the
  machine, and when the account is disabled or deleted (SPEC §9). The
  row stays until the machine has said that nothing is left, and the
  machine is asked again until it has.
- **Shown at an origin of its own**, as a preview is (decision 0012):
  an address that works once, then a cookie of that origin, and every
  request passed through the agent's channel for as long as its owner
  stays signed in and may still use a browser there. A third listener
  (`PILOTTREE_BROWSER_URL`), which the server refuses to start with at the
  console's address or the previews' — a page a session serves must not
  share an origin with someone's browser. The console shows it in a
  frame; the browser's pages may be framed by the console and nothing
  else, and a connection asked for by a page elsewhere is refused.
- **The picture does not pass through the server.** It goes from the
  machine to the person's own browser (WebRTC), from one port per
  browser that the machine publishes; what tells the person's browser
  where from, and the sign-in without which a connection there is of no
  use, pass through the server. SPEC §3 allows either way. A machine that
  people cannot reach directly — or through a VPN they are on — cannot
  show them a browser: there is no relay.
- **The browser's own sign-in** takes a secret the server makes for each
  browser, keeps encrypted, and hands to the machine and — in the address
  it sends the owner's own browser to — to the owner. Nobody else is told
  it. It is the second lock: the first is the cookie.

## Who may do what — **Review**

`core/src/authz/browser.rs`:

- `check_browser(actor, browser, action)`:
  - **Open** (make, start, look, type, have a page opened): its owner, and
    only while allowed `browser.use` outright on the node of the machine
    it runs on. **Nobody else, whatever they are allowed** — there is no
    watching a browser, for a project's owner or a platform administrator.
  - **Stop, Remove**: its owner, always; and whoever is allowed
    `grant.manage` on the machine's node — a browser left running takes
    memory the machine may need. Neither shows anything of it.
  - **LetAi**: its owner, allowed `browser.use` and `browser.ai_control`
    there as a person. **KeepAiOut**, **Answer**: its owner.
  - Never an AI, never with an API token.
- `browser_ai(session, browser) -> Allow | Approval`: only a session of
  the browser's owner; only once the owner has let their sessions in; only
  while the owner may still open it; and then the strictest of what
  `browser.ai_control` comes to for that AI on the node the session is
  about and on the machine's node. `Approval` means each thing waits for
  the owner's own word.

Two things are decided outside the core and said here: **the record of
where a browser went** is read by its owner and by platform
administrators (the same test as the rest of the platform's
administration); and the list of other people's browsers shows those the
caller could stop.

**`browser.use` and `browser.ai_control` are in no built-in role.** A
browser takes about a gigabyte while someone looks at it; who gets one is
for whoever manages grants to say.

## An AI in a browser

SPEC §9: a person may let their own sessions act in their own browser.

- **Six tools**: `browser_tabs`, `browser_read`, `browser_open`,
  `browser_click`, `browser_type`, `browser_press`. Each does a fixed
  thing over the browser's control channel (the DevTools protocol), from
  the server: a script of PilotTree's that lists what is on a page and
  numbers what can be acted on; a click where an element is; text put
  where the cursor is; one of eleven keys. **The AI is handed no way to
  run a script of its own**, and what a password field holds is never
  read.
- **Let in by the owner**, for as long as the browser runs: the tick ends
  when it stops. On top of the capability, because a grant made months
  ago is not a decision about this afternoon.
- **"Ask first" asks the owner, not an approver** (SPEC §9 suggests an
  approval for payments, deletions, transferring a domain; which click is
  one of those cannot be told). The request is on the owner's Browser
  page and in their notifications; unanswered for two minutes, it lapses
  and the AI is told. Reading needs no asking.
- **Everything it did or asked is kept** (`browser_action`) and said on
  the node the session is about (`browser.ai_asked`, `.ai_answered`,
  `.ai_acted`): what kind, on what, at which address without what follows
  a `?`. Never what was typed.

**Not done:** a picture of the page handed to the AI; approving a kind of
action once for a session; an AI acting while its owner's browser is
stopped (it is told to ask its owner to open it).

## Where a browser goes

SPEC §21: for a person's browser on a server, the addresses and the times
are recorded, nothing typed and nothing shown; an administrator can
switch it off.

- Kept: scheme, host and path. **Not what follows a `?` or a `#`, nor a
  name and password before the host** — that is where tokens are. **Nor
  what the page calls itself**: a title is what a page shows, and until a
  page has one a browser gives its whole address for it (the check with
  the real image found that).
- Read by the owner, and by platform administrators — whose reading is an
  event (`browser.visits_read`).
- **On as installed** (`browser_visit_log`), and said on every Browser
  page. Removed with `retention_content_days` is **not done**: the record
  goes with the browser.
- Learned by listening to the browser's control channel while it runs.
  A browser with no such channel is simply not recorded.

## Added to the protocol — **Review**

- `Limits.browsers`: what a machine allows of browsers — how many, from
  which image, with how much memory, reached at which address.
- `Down::Browsers { browsers }`: every browser that should exist on the
  machine and whether it is to run; one not listed is stopped. The whole
  list each time, as for sessions.
- `Down::BrowserPurge { browser }`: the only message that deletes
  anything of a browser. `Up::BrowserPurged { browser, error }`.
- `Up::Browsers { browsers }`: how each is.
- `Down::BrowserTunnel { tunnel, browser, to: Screen | Control }`: a
  connection into a running browser, carried as a tunnel to a session's
  port is.

All of it is additive. An agent of M6 says it runs no browsers, is never
named for them, and ignores the messages.

## What an agent does to the container runtime — **Review**

Until now an agent asked the runtime one question — what runs — and, on
a machine that allowed it, started and stopped a container by name
(M3). With `modules.browser` on, it also:

- **makes a container** from the image `[browser] image` names, with a
  named volume, memory, processor and shared-memory limits, one port
  published, and the environment neko reads;
- **starts, stops and removes** that container, and removes its volume —
  only containers it labelled `pilottree.browser`, found by that label;
- **runs a program inside it** (`socat`, to the browser's screen or its
  control channel) and carries what passes — **so that nothing of a
  browser listens where another user of the machine could connect**. A
  machine that hosts sessions has such users; a control channel on the
  machine's loopback address would have handed any of them every
  browser.

Off as installed; switched on only in the machine's own file, which also
says the image, the limits, the ports, and optionally a network of the
runtime's to put browsers on (`network`) — the machine owner's way to
decide what a browser can reach. The server can raise none of it.

Access to the runtime's socket is as wide as root on the machine. That
was already so for listing; it is now used.

## Several servers from one client

SPEC §3: a client keeps several servers and switches between them; each
server's data is its own.

- **The console is served by its server**, so "the client" is a person's
  browser — or the console installed as an app. It keeps **a list of
  servers** (in the browser, per origin), and choosing one opens that
  server's own console. Each keeps its own sign-in.
- A page cannot read what another origin's page kept, so **the list
  travels along** when one switches — in the fragment of the address,
  which no server is sent. Arriving with entries the place has not seen,
  **one is asked before any is kept**: an address someone made up could
  carry a list too.
- Nothing in the server changed for this. No request crosses origins, no
  sign-in is held anywhere but in each server's own cookie.

## Desktop and mobile

- **The console installs as an app** (a web manifest and icons): its own
  window, on a desktop or a phone, one for each server. It fits a phone's
  screen.

## Left out of this milestone — **Review**

- **A browser on a person's own computer** (SPEC §9, "optional"). Since
  M1 an agent is a node of the tree: every machine is seen, managed and
  reported about through its node. A person's own computer is in no
  tree, is seen by one account, and reports nothing. That is a second
  kind of agent, not a setting of the first — in enrolment, in the
  connection, in every place that asks about machines. And the agent
  runs on Linux with systemd; people's own computers mostly do not. It
  wants a decision of its own rather than a corner of this one.
- **A desktop program** (SPEC §12: Tauri around the console). It would
  add a window around what the browser already shows; the installed
  console is that window. What it could add — notifications from the
  system, a place for the list of servers outside any server's pages —
  needs builds for macOS and Windows, which cannot be made or signed on
  this project's build machine. With signed releases (M9).
- **Notifications pushed to a phone.** The list in the console is what
  there is.
- **No relay for the picture** (above), and nothing set up for copying
  text or moving files between a browser and a person's computer beyond
  what neko does by itself.
- **Each entrance's own default** of where it opens (SPEC §9): there is
  one kind of browser.

## For an existing installation

- Migration `0010_browser.sql`; nothing existing is rewritten.
- Nobody has a browser until a machine runs them, the server has an
  address for them, an administrator names the machine, and someone is
  granted `browser.use`.
- Disabling an account now also removes its browser.
- The built-in roles are not changed.

## Verified, and not

- **By the tests**: the rules (unit and property tests); the server's
  whole part against a machine, a screen and a control channel that are
  played; the agent's requests against a played runtime.
- **By the walk-through**: a real container runtime (Podman) on the
  session machine, with a stand-in image — two people each make a
  browser, each has a container and a volume, nothing of either listens
  on the machine, both stop when idle, one is the same when opened
  again, one goes with its account; and one client between two servers.
- **With the real image, 2026-11-20** (`e2e/real-browser.sh`, run by
  hand on Docker; not part of `make e2e`, because it needs the image —
  two gigabytes — and Docker's own socket): the agent made the container
  through Docker with the limits and the one port its configuration
  named, on the network it named; thirteen seconds after a browser that
  did not exist was asked for, **its picture was moving in the console**,
  signed in to by the address alone; a page was opened in it from the
  console through the control channel, and where it went was recorded
  without what followed the `?`; the scripts an AI's tools run were run
  on a real page of that Chromium (155) — it was read, a field typed
  into, a password field's content in no reading, a button found and
  clicked with the form sent; stopped from the console the container
  was stopped and its volume there; removed, nothing was left. The
  control channel answered from inside the container and from nowhere
  else.
- **Not verified**: the picture across a real network — the check ran on
  one host; an AI's tools from a session to a real page in one piece
  (the tools were run against the played channel, and their scripts
  against the real browser, separately); a real Claude Code, still.
