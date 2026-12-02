# Threat model

PilotTree puts one console in front of a project's machines, and lets
people — and the AI working for them — act on those machines through it.
That is a great deal of power in one place. This says what is protected,
from whom, by what, and where the protection stops. The last part matters
as much as the rest: a boundary you believe in and that is not there is
worse than none.

It describes the code as it is. Where a defence is a setting, the setting
is named. Where something is not defended, it says so, under
[What is not defended](#what-is-not-defended).

- [The pieces](#the-pieces)
- [What is protected](#what-is-protected)
- [Who might attack, and what stops them](#who-might-attack-and-what-stops-them)
- [Three things chosen for usefulness over safety](#three-things-chosen-for-usefulness-over-safety)
- [What is not defended](#what-is-not-defended)
- [Making an installation stricter](#making-an-installation-stricter)
- [How this is checked](#how-this-is-checked)

## The pieces

    people's browsers ──HTTPS──▶ the server ◀──one outgoing connection── an agent on each machine
                                  │   │                                    ├─ sessions (an AI runtime, a terminal)
                                  │   └─ PostgreSQL                        ├─ operations (a program, a file, a service)
                                  └─ its data directory (keys)             ├─ a person's own browser (a container)
                                                                           └─ extension modules (someone's program)

- **The server** holds the tree, the accounts, who may do what, the
  records, and three keys: one that encrypts sign-in secrets in the
  database, one agents know it by, one it signs tickets and agent programs
  with.
- **An agent** is one program on each machine. It connects out; the machine
  opens no port. What it will do is written in a file on the machine
  (`/etc/pilottree/agent.toml`) that the server is told about and cannot
  change. As installed it only reports.
- **A session** is a person's AI runtime — their own, signed in with their
  own account at its vendor — running on a machine as a Linux user of that
  person's, with a terminal in the console.
- **An operation** is something done on a machine because the server asked
  with a signed ticket: a program run, a file read or written, a service
  restarted, a deployment.

## What is protected

1. **The machines**: that nothing runs on them, and nothing on them is
   read or changed, except what their own configuration allows and someone
   entitled asked for.
2. **The permission system's word**: that a person, or their AI, does only
   what the grants and the AI policy say.
3. **Secrets**: the ones sessions are given, the keys above, sign-in
   secrets, API tokens.
4. **What people are signed in to**: their console session, and whatever
   their own browser on a machine holds.
5. **The record**: who did what, including what an AI did, in a log that
   shows tampering.
6. **What was said and done in sessions**: conversations, command output,
   code.

## Who might attack, and what stops them

### Someone on the network, not signed in

*Wants*: in.

- Signing in is a password (Argon2id) and then a second step — an
  authenticator app or a passkey — which every account must set up before
  it can do anything. Failed attempts lock a username, and an address, for
  a while. Recovery codes are shown once and stored hashed.
- A session is an opaque random token, stored hashed, in an `HttpOnly`,
  `SameSite=Strict` cookie; it changes when the second step succeeds. A
  request that changes something and names another origin is refused.
  Sensitive actions (grants, AI policy, secrets, installing a module) need
  identity confirmed again within the last ten minutes.
- The console is served with a strict content security policy and cannot
  be framed. What a session serves (previews) and people's own browsers are
  shown at **other origins**, where the console's cookie means nothing; the
  server refuses to start if they are configured to be the console's own.
  Over https the console's cookie is one that only the console's own host
  can set, and a browser that sends two is believed for neither.
- The first administrator is created with a one-time code that only
  someone who can read the server's output has.
- An agent's connection is not trusted for what carries it: inside it, each
  side proves a long-lived key the other pinned (Noise XX). An enrolment
  code is good for an hour and once.
- **Alerts** arrive at a public address with a token per source; they can
  open an incident, and nothing else.

*What is left*: the server is a web application on the Internet if you put
it there. Put a reverse proxy with TLS in front; a VPN in front of that is
better. A new password is checked against a list that comes with the
server — the most used, and many found in breaches — not against a
service that knows them all.

### Someone signed in, wanting more than they were given

- **One place decides** (`core/src/authz`): every API route and every tool
  an AI is given asks it, and nothing else implements a rule. A route
  cannot be registered without saying who may call it, and a test walks
  every route as the people it excludes. Nothing is written without a
  permit that only a decision produces, and no event is recorded without
  one.
- A grant is to a person or a role, on a node and below, of named
  capabilities, with an optional end. The default is nothing. Someone who
  may hand out grants cannot hand out what they do not hold themselves.
- **Platform administration and the project are separate**: an
  administrator of accounts and settings sees nothing of the tree unless
  granted, and the project's owner cannot administer accounts.
- **Approvals**: nobody approves their own request, and an AI never
  approves anything.
- On a machine that hosts sessions, each account is a Linux user of its
  own; the kernel keeps their files and processes apart.

*What is left*: someone with a session has a shell on that machine as
their Linux user, and can read every secret their sessions were given.
That is what a session is.

And on a machine that says `trust_folders = true`: whoever can get a
commit onto a branch that sessions start from can have commands run in
those sessions, as the people they belong to. Claude Code takes a
repository's own settings — commands it runs by itself among them — only
from a folder its person has said they trust; that setting says so for
them. As installed it is off, and each person is asked.

### An AI that has read something hostile

This is the attacker that is new. A session's AI reads web pages, logs,
issues and other people's code; any of it can carry instructions, and the
AI may follow them. **PilotTree does not try to detect that.** It limits
what an AI can do whether or not it has been turned:

- **An AI is never more than its owner**, and usually less: on every node
  the AI policy says *off*, *read*, *ask first* (what changes anything
  waits for a person) or *full*. A node with no policy on the way to the
  root is *off*. As installed, the project's root is *ask first*.
- **Some things no AI may do at all**, whatever any policy says: change
  grants, decide an approval, approve a delivery, approve a memory entry,
  alter a transcript.
- **What an AI asks for through PilotTree's tools** goes to the server as
  the AI's — recorded as the AI, held to the policy — and, where the policy
  says so, waits in a queue with what led up to it shown to the person who
  decides.
- **The machine has its own word**: `[exec] ai` on a machine caps what an
  AI does there below what the server would allow, and the lists of
  programs and paths cap what anyone does.
- **The emergency stop**: one button stops every AI in the project; `pt-agent
  halt` stops every AI on a machine, from the machine, with or without the
  server.
- **What an AI wrote is not live**: its changes are commits on its
  session's branch, and reach the main branch only as a delivery someone
  else approved.
- **The shared memory** — which the next session is *told* — takes an
  AI's entry only after a person approved it, unless the project says
  otherwise; an entry can be taken back, and is never told across a
  permission.
- A person's own browser is closed to their sessions' AI until they let
  it in, and asks before it acts where they said to be asked.
- **A session cannot send its person somewhere to "sign in".** When a
  runtime waits for its person to sign in, the console shows the page to
  open — read off the session's screen by the agent. A session can print
  anything there, and say that it waits; only a link to the runtime's own
  provider (`claude.ai`, `auth.openai.com`) is passed on, and only to the
  person whose session it is.

*What is left*, and it is a lot:

- **The runtime's own tools are held by the runtime asking.** Before a
  session's AI runs a command of its own or edits a file, its runtime asks
  PilotTree, which answers from the policy. That is a real control over a
  well-behaved runtime and none over a process: anything running as the
  session's Linux user — including a command the AI was allowed to run —
  can do what that user can do. **The boundary of a session is its Linux
  user and what that user can reach on the machine**, not the policy.
  What the runtime asks about is kept by the agent before it answers: a
  tool that was refused, and one that began and was never heard of
  again, are in the turn's record. What a permitted command goes on to
  do by itself is not; and a process of the session's can tell the agent
  of steps that never happened — it cannot take back one that was told.
- With the policy at *full*, nothing stands between a turned AI and
  everything its owner may do there.
- A person who approves without reading approves what the AI was told to
  ask for.
- What the AI reads, it can send to its provider and, if the machine
  reaches the network, anywhere else. A machine's file can limit what
  its sessions reach, by address and port (`[sessions.network]`); as
  installed it does not, and with port 443 left open — which an AI
  runtime needs for its provider — a session still reaches every web
  server there is. The limit is by the session's Linux user and the ids
  that user may take (`/etc/subuid`): a program that is root's as it
  starts sends as root. And the rules are kept in the kernel by the
  helper, which puts them back within half a minute if something else on
  the machine takes them away — not before.

### Whoever controls the server

Someone who has taken over the server — or its host, or its database — is
the worst case. **They get**: everything PilotTree knows (the tree, the
records, conversations, where secrets are kept), every console session, and
the key tickets are signed with. So, on each machine:

| On a machine that… | whoever controls the server can… | and cannot… |
| --- | --- | --- |
| only reports (as installed) | read what it reports | do anything there |
| takes operations | do whatever that machine's `[exec]` lists — say a person asked, and name an approver on the ticket | run a program, touch a path or use a capability the file does not list |
| hosts sessions | act as the people with sessions there: start one as their Linux user, type into it, read the secrets it is given, push with their access to the repository | act as root, or as any other user of the machine |
| runs people's browsers | open a connection into anyone's browser there, and so see and drive it | — |
| runs extension modules | ask a module that is there for any of its operations | have a package run that is not signed by a key the machine lists |
| allows updates | replace the agent with a program **signed by a key the machine trusts** — the release key, for an agent from a release | replace it with a program of their own making, unless the machine was told to take the server's word (`server_key = true`) or the agent was built from source |

A server has no message that puts an AI runtime on a machine or
replaces one: that is a command someone runs there, as root. And what a
person types to sign in to a runtime passes through the server as every
key typed at a session's terminal does — on a machine that hosts
sessions, whoever controls the server already types into them.

**Its own host** is one more machine, and the same holds there. A server
asks its host for one of two things — look for a newer release, install
it — by leaving an empty file whose name is the request, and only where
someone on the host enabled that (`update/update.sh enable`). Whoever
controls the server can so have the host look where releases are
published, once a minute at most, and install the newest release **the
release key signed** that is newer than the one installed; and can keep
that unit busy or make it fail. They cannot say which release or from
where, go back to an older one, or have anything else run on the host.

That table is the point of the agent's design: **a machine protects itself
from its server**, by a file the server cannot change, checks that run on
the machine (`agent/src/ops.rs`), and a narrow root helper that acts only
as session users it made itself.

**What that does not include**: `[exec] ai` and the machine's own stop
(`pt-agent halt`) are about what the server *says* is an AI. They hold
against an AI, and against a server that is honest about who asked; a
server that has been taken over says a person asked. Against that, what
holds is what the file lists — and stopping the agent.

*What is left*: on a machine that hosts sessions or takes operations with
a generous `[exec]`, the server's word is most of the way to that
machine's. Keep `[exec]` short where it matters and name `programs`.
Rotating a long-lived key means enrolling again.

### Whoever controls a machine, or its agent

They have that machine — they had it already. Towards the rest:

- An agent knows the server's public keys and its own private one. It can
  report lies about its own machine, and that is all: nothing an agent says
  is believed about another machine, and the server stores a bounded amount
  of whatever it claims.
- It sees the secrets and conversations of sessions on that machine, and
  the browsers that run there (root, or the container runtime's socket,
  reads their volumes).
- Root there can replace the copies of AI runtimes the machine keeps for
  its sessions (`/opt/pilottree-runtimes`), which every session then runs
  as its own person — and reads what each person signed in to them with,
  in their homes.
- Root on the **server's** host reads the database and the keys: it is
  the server.

### Whoever wrote an extension module or a content pack

- A **content pack** is a file of definitions and templates. It runs
  nothing.
- An **extension module is a program that runs on a machine**. A machine
  runs one only if its own configuration lists the key that signed the
  package; installing a module on the server grants nothing and runs
  nothing. Its operations are asked for, approved and recorded like any
  other. It runs as a Linux user of its own where the machine has session
  users — and as the agent's user where it has not.

*What is left*: the signature says who, not that it is safe. What a module
says it needs (network, paths, devices) is shown when it is installed and
**not enforced**; its Linux user is the limit. List only keys of people
you would give a shell on that machine.

### Whoever tampers with what you download

- A release's files are listed in `SHA256SUMS`, signed with the release
  key; the installer checks the signature before it unpacks anything, and
  the files name PilotTree's own images by their digests.
- Agents from a release take a newer program only when the release key
  signed it, only a newer one, and only after it has shown it can reach
  the server; a failed one is put back.
- An installation is brought to a newer release (`update/update.sh`)
  only when that release's list of files is signed with the release key
  the installation **already holds**, and only to a newer one. The
  script and the key came in the release before and were checked with
  it; which release is the newest is read from the signed list, not
  from what the place it was fetched from says.
- Dependencies are pinned by lock files and checked for known
  vulnerabilities and licences on every change; `unsafe` is forbidden in
  this code. Each release lists what it is made of
  (`pilottree-<version>.cdx.json`).
- **An AI runtime a machine fetches** (`pt-agent runtime install`) is not
  PilotTree's and is not checked by it: the maker's installer, from the
  maker's address over https, run as `nobody`, checks its own download.
  What it leaves is run by every session on that machine. PilotTree
  cannot say that it is the program its maker meant; `--from` takes one
  you have checked yourself.

*What is left*: whoever holds the release key can sign a release, and an
agent program every machine that trusts the key will run. It is kept off
every server; there is one, and one person holds it
(`GOVERNANCE.md`). The images are not separately signed: they are covered
through their digests in the signed files, which helps nobody who pulls an
image by its tag; PostgreSQL's image is named by its tag. **The installer
checks everything but itself**: whoever can replace a release's files can
replace `install.sh` and the key in it — compare that key with the one in
the repository. That is so for a first installation; an update goes by
the key already there. A release that is old and genuinely signed still
passes a first installation: nothing says which is the newest. (An
update refuses one that is not newer than what is installed; whoever
controls where releases are published can still keep an installation
from hearing of a newer one.) Builds are not reproducible bit for bit.

### Whoever takes a backup, or the bucket it is in

A backup is encrypted (age) with a passphrase or to public keys, before it
leaves the server. Whoever holds the bucket's keys can delete backups and
cannot read them. Whoever has the passphrase and a backup has the whole
installation, keys included.

### Whoever changes the record afterwards

The event log is append-only in the database (a trigger refuses changes)
and each row carries the hash of the one before, so a changed or missing
row shows (`pt doctor`, Admin → Events). Someone who owns the database can
rewrite the whole chain; nothing in PilotTree sends it elsewhere.

## Three things chosen for usefulness over safety

The design asks for these, knowing what they cost.

1. **An AI can be set to *full* on production.** Then it deploys, restarts
   and runs commands there with nobody asked. The console says so when it
   is set, and asks for identity to be confirmed; it does not refuse. As
   installed it is *ask first*.
2. **Conversations are kept in the clear.** What was typed and printed in
   a turn is in the database and in every backup, so that it can be
   searched and looked back on. Secrets *given to the session* are replaced
   before a record leaves its machine; anything else someone pastes is not.
   How long it is kept is a setting; a part of a record can be removed for
   everyone.
3. **An AI reads what its owner can read**, personal data included, and
   what it reads goes to its provider. Nodes can be marked with what kind
   of data they hold, and the console shows it; nothing is withheld from
   the AI because of the mark.

## What is not defended

Said once more, in one place:

- **Prompt injection is not detected.** It is contained by policy,
  approvals, the machine's own limits and the Linux user — or not, where
  those are set wide.
- **A session's policy does not bind a process**, only a runtime that asks.
- **A session's network is open unless its machine's file limits it** —
  and where it does, it is a list of addresses and ports, usually with
  port 443 anywhere on it: not a filter of what is sent, nor of names.
- **Sessions on a production machine** run beside what is live, kept apart
  by Linux users and whatever limits (`memory_max`, `cpu_max`,
  `tasks_max`) you set — no container, no sandbox.
- **A module's declared needs are not enforced.**
- **The server is trusted by every console user**, and — to the extent the
  table above says — by every machine.
- **Denial of service**: there are limits on message sizes and on sign-in
  attempts, and little else. Someone signed in can make the server work
  hard; someone with a session can fill a disk.
- **A turn's record can hold a secret** someone typed.
- **Who holds the database can rewrite the log.**
- **One release key, one holder.**
- **Where secrets are kept is not tied to who may point at them.** Someone
  who may say where a secret is on *one* node, and see the machine, can
  point at any entry of any file that machine can open, and be shown it.
  Keep on one machine only the secrets of people who may see each other's.
- **Whoever may define a task that runs by itself chooses which service
  identity it runs as**, and what it is told: they act with that
  identity's grants. Grant service identities little, and the say over
  grants (`grant.manage`) to few.
- **A grant made by someone whose own grant will end does not end with
  it.**
- **"The rest of this session"**, when approving, covers every command of
  that kind on that node — including one a rule says needs a person.
- **Previews share one address.** A page one session serves can read what
  another session serves, in the same browser.
- **A token is narrowed for what it does to nodes, not for its account's
  own things**: its operations' output, its deliveries, its profile.
- **No outside review has happened yet.** One was done by reviewers
  working from the code alone, who had not written it;
  [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md) says what they found, what
  was fixed, what was left — the list above is from it — and what someone
  from outside is asked to look at.

## Making an installation stricter

| | |
| --- | --- |
| An AI never changes anything unasked | leave the root's AI policy at *ask first*; set production nodes to *read* |
| A machine stays out of reach of a taken-over server | leave it reporting only (`observe = true`); or keep `[exec]` to `read` with short `read_paths` |
| An AI does less on one machine whatever the server says | `[exec] ai = "read"` or `"off"` in that machine's file |
| Updates only from releases | install agents from a release; leave `server_key = false`; or name `trusted_keys` |
| No sessions beside production | host sessions on machines of their own |
| A repository's own settings for Claude Code take effect only where its person agreed | leave `trust_folders = false` on machines that host sessions (as installed) |
| A session reaches less | give its `pt-` user nothing beyond its home; `[sessions.network] mode = "limited"` with a short `allow`, and `https = false` where what sessions need can be listed; or put the machine on a network that reaches only what development needs |
| Conversations are not kept long | the retention settings (Admin → Settings) |
| Nobody reads a stolen backup | encrypt to public keys (`PILOTTREE_BACKUP_RECIPIENTS`) whose private halves are not on the server |
| A second control on the main branch | protect it at the forge: a delivery is pushed with the session user's own access |
| Stop everything | "Stop all AI" in the console; `pt-agent halt` on a machine |

## How this is checked

- On every proposed change: format, lint, licences and known
  vulnerabilities of the dependencies, and every test
  (`.github/workflows/check.yml`).
- The authorization decision is pure code with property tests; every route
  is walked as the people it excludes; the walk-through (`make e2e`)
  installs from scratch and tries the boundaries above on real machines —
  one account's files from another's, a secret in a log, a ticket beyond a
  machine's limits, an update that is not signed.
- Before each milestone was accepted, every rule added in it was broken on
  purpose, one at a time, and a test had to fail.
- What the server and agents say to each other is parsed by code that is
  fed garbage in its tests and must never panic.

Two things that is not. It is not a review by someone who did not write
it. And the AI runtimes in all of it are stand-ins that do what the real
tools' documentation says they do: how a real runtime asks before it uses
a tool — the one control PilotTree has over a session's own tools — has
been written from that documentation and not yet watched working.
