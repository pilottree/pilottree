# Installing PilotTree

**Before 1.0.** This installs the server (sign-in, the tree, grants, the
simulation, the audit trail), the agents that report what is on each
machine, and — on the machines you choose — people's sessions, the
operations a person or a session's AI may ask for, people's own
browsers, and extension modules. The schema may still change — a backup
is made before every change to it — and so may the API and what servers
and agents say to each other: [`CHANGELOG.md`](../CHANGELOG.md) says when.

Read [what you are trusting](#what-you-are-trusting) before PilotTree is
near anything that matters, and [`THREAT-MODEL.md`](THREAT-MODEL.md) for
the whole of it.

- [To look around first](#to-look-around-first)
- [The server](#the-server)
- [Agents](#agents)
- [Sessions](#sessions)
- [Operations](#operations)
- [The timeline](#the-timeline)
- [Shared memory](#shared-memory)
- [The map](#the-map)
- [People's own browsers](#peoples-own-browsers)
- [Extension modules](#extension-modules)
- [Tasks that run by themselves](#tasks-that-run-by-themselves)
- [Several servers, and the console as an app](#several-servers-and-the-console-as-an-app)
- [Backup and restore](#backup-and-restore)
- [Upgrading](#upgrading)
- [Configuration](#configuration)
- [What you are trusting](#what-you-are-trusting)

## To look around first

A demonstration needs Docker and nothing else: no machine of yours, no AI
account. From a release's files (below):

    docker compose -f demo/compose.yml up

and open <http://localhost:8080>. It is PilotTree itself — the same server
— with made-up people, a made-up project, a stand-in machine in a
container, and a stand-in for the AI that does what it is told (`help` in
a session's terminal says what). A page lets you choose who to be.

**Anyone who can reach a demonstration is let in as anyone in it**, and
can run commands in the stand-in machine's container. It listens on the
computer it runs on (`127.0.0.1:8080`); leave it so. A demonstration is
decided at its database's first start and for good: a server will not
become one on a database that people use, nor run as anything else on
one that is. `docker compose -f demo/compose.yml down -v` ends it and
forgets everything.

## The server

### What you need

- A Linux host with Docker and the compose plugin. (Podman with
  `podman compose` reads the same files; this has not been tested yet.)
- About 1 GB of memory to run. (Building it yourself, from a checkout,
  needs about 4 GB free while it compiles.)
- OpenSSL 3.0 or later, for the installer to check a release's signature.
- A reverse proxy with TLS in front, for anything beyond a first look. It
  must pass WebSocket connections through: agents connect that way.

### Install

A release is a handful of files, signed. `install.sh` fetches them, checks
the signature, and unpacks what an installation is made from — it starts
nothing:

    curl -fsSLO https://github.com/pilottree/pilottree/releases/latest/download/install.sh
    less install.sh                      # it is short: read it
    sh install.sh                        # into ./pilottree
    cd pilottree
    $EDITOR .env                         # set PILOTTREE_PUBLIC_URL
    docker compose up -d

The script carries the public half of the key releases are signed with.
That key is also in the repository (`deploy/release/release-key.pub`) and
in its `README.md`: compare them if you have reason to doubt where the
script came from. What it checks, and how to check a release by hand
instead, is in [`RELEASING.md`](RELEASING.md). The files name PilotTree's
own images by their digests, so what Docker pulls of them is what was
signed. (PostgreSQL is named by its tag, `postgres:18`, as its publisher
updates it; name it by a digest in `compose.yml` to fix that too.)

**What this does not check**: that `install.sh` itself is the project's.
Whoever could replace a release's files could replace the script, key and
all. The key in the repository is what to compare with — once, by eye.

Unpacking creates `secrets/` — the database password and **the passphrase
backups are encrypted with** (`secrets/backup_passphrase`). Copy that
passphrase somewhere else now: a backup cannot be opened without it.

Everything below is said from that directory: `docker compose …` there
reads `compose.yml` and `.env` beside it.

**From a checkout instead** — to run what you built yourself:

    git clone https://github.com/pilottree/pilottree && cd pilottree
    sh deploy/init.sh                    # creates deploy/secrets/
    cp deploy/.env.example deploy/.env   # then set PILOTTREE_PUBLIC_URL
    docker compose -f deploy/compose.yml up -d --build

The same files are then under `deploy/`: wherever this guide says `docker
compose`, say `docker compose -f deploy/compose.yml`; its `.env` and
`secrets/` are `deploy/.env` and `deploy/secrets/`. A server built this
way says it is version 0.0.0, and the agents it hands out trust that
server's own key for their updates, there being no release key in them.

`PILOTTREE_PUBLIC_URL` is the address people will open, exactly: sign-in
cookies and invitation links depend on it, and agents connect to it. With
`https://` the session cookie is marked `Secure` and passkeys are offered;
plain `http://localhost:8080` works for trying it out on the host itself.

The server listens on `127.0.0.1:8080` only (`PILOTTREE_BIND`). Point your
reverse proxy at it, and set `PILOTTREE_TRUST_FORWARDED_FOR=true` if the
proxy sets `X-Forwarded-For`, so that the audit trail shows real addresses
and the limit on failed sign-ins counts the right ones.

### First start

The server prints a one-time setup code, valid for 30 minutes:

    docker compose logs server

Open the public address, enter the code, and create the first administrator.
You are asked to set up a second step at once — an authenticator app, or a
passkey where the address allows it — and shown ten recovery codes, once.

That first account both administers the platform (accounts, sign-in,
settings, agents' versions, backups) and owns the project (the tree and who
may do what on it). The two can be given to different people afterwards;
neither implies the other.

If the code expired before you used it:

    docker compose exec server pt admin recover

### Day to day

| | |
| --- | --- |
| Check an installation | `docker compose exec server pt doctor` |
| Nobody can sign in any more | `… exec server pt admin recover` prints a code that creates a new platform administrator. Every administrator is told. |
| Back up now | `… exec server pt backup`, or Admin → Backups |
| Logs | `docker compose logs -f server` |
| Health, for a monitor | `GET /healthz` (process), `GET /readyz` (database), `GET /metrics` |
| The API | `GET /api/v1/openapi.json` lists every route and who may call it |

## Agents

An agent is one program, `pt-agent`, on each machine. It connects **out** to
the server — the machine opens no port — and reports the machine's load,
disks, listening ports, containers and services. Unless the machine says
otherwise, that is all it does:

- **It only observes**, and only the machine can change that. What an agent
  may do is in `/etc/pilottree/agent.toml` on the machine itself; the server
  is told what the file says and cannot change it.
- **It does not trust the network.** The server proves its key to the agent
  and the agent proves its own to the server, inside the connection, whatever
  carries it. The agent's private key never leaves the machine.

### Add one

In the console: create a node of the kind *Server* for the machine, open its
**Machine** tab, and choose **Add an agent**. You get an enrolment code
(shown once, good for an hour, usable once) and the commands to run.

**On the machine, as a service** (the usual way; lists systemd services too):

    kind=$(uname -m)-linux
    case $kind in x86_64-linux) sum=<shown in the console> ;; aarch64-linux) sum=<shown in the console> ;; *) sum="no agent program for $kind" ;; esac
    curl -fsSLo pt-agent https://pilottree.example.com/agent/v1/programs/$kind
    echo "$sum  pt-agent" | sha256sum -c -
    chmod +x pt-agent
    sudo ./pt-agent install --server https://pilottree.example.com --code pte1.…

(The machine says what kind it is — x86_64 or arm64 — and the program for
that kind is fetched and checked against the checksum for it.)

`install` creates the user `pt-agent`, puts the program in
`/opt/pilottree-agent`, writes `/etc/pilottree/agent.toml` and a systemd
service, enrols and starts. Four choices, all off unless you ask:

| | |
| --- | --- |
| `--sessions` | People's sessions run on this machine: see [Sessions](#sessions). |
| `--exec` | Operations are done on this machine when PilotTree asks with a signed ticket: see [Operations](#operations). As installed, that is reading files below `/var/log` and nothing more. |
| `--updates auto` | Let the server replace the agent with a newer version it has signed. Otherwise you update it on the machine (run the same commands with the newer program). |
| `--containers` | Let the agent list containers. This adds its user to the `docker` group, **which is as good as root on that machine** — the agent only ever asks for a list, but the permission is that wide. |

`pt-agent status` says who the agent is and what the machine allows;
`pt-agent inventory` prints what it would report; `sudo pt-agent uninstall`
removes the service and the program and lists what it leaves (its identity,
the configuration, the user) — `--purge` removes those too.

**Or as a container**, where nothing is to be installed:

    PILOTTREE_AGENT_SERVER=https://pilottree.example.com PILOTTREE_AGENT_CODE=pte1.… \
        docker compose -f agent/compose.yml up -d

(`agent/compose.yml` from a release's files, which names the agent's image
by its digest. From a checkout: `make agent-image`, then the same with
`deploy/agent/compose.yml`.)

It sees the machine through what the compose file mounts read-only: the
root file system, and the container runtime's socket (Docker's by default;
point it at Podman's if that is what the machine runs). It does not list
systemd services, and it is updated by pulling a newer image.

### What the machine decides

`/etc/pilottree/agent.toml` (a setting the agent does not know is an error,
not a silent default):

    observe = true              # report only; act on nothing

    [modules]
    inventory = true

    [inventory]
    container_socket = ""       # Docker's or Podman's API socket; empty: no containers
    systemd = true
    nginx = []                  # directories of nginx configuration to read (see The map)
    watch = []                  # directories below which a file may be watched

    [updates]
    mode = "off"                # "auto": the server may send a signed newer version
    trusted_keys = []           # public keys trusted to sign one; empty: see below
    server_key = false          # true: the server's own signature is enough

(and, on a machine that hosts sessions, the `[sessions]` and `[secrets.sops]`
sections described [below](#sessions); on one that takes operations, the
`[exec]` section described under [Operations](#operations); on one that
runs people's browsers, the `[browser]` section described under
[People's own browsers](#peoples-own-browsers); on one that runs extension
modules, the `[extensions]` section described under
[Extension modules](#extension-modules)).

**Whose signature a newer program must carry.** An agent that came from
a release carries the public half of the key that release was signed
with, and takes a newer program only when that key signed it: a server
that has been taken over cannot have the machine run a program of its own
making. `trusted_keys` names other keys instead — your own, if you build
and sign agent programs yourself. `server_key = true` lets the server's
own signature do as well: for a server that hands out agent programs it
built, at the price of that protection. An agent built from source
carries no key and, naming none, takes its server's word — there is
nobody else's to take. `pt-agent status` says which key the program came
with and whose signature it takes.

### Updating agents

Admin → Agents shows every agent, its version, and whether the
server holds a newer program. **Update agents** sends it to one agent at a
time: the next begins when the one before is back and has stayed connected
for a minute; the first failure stops the rest; an agent on a node whose
environment is production waits until you update it by name. An agent takes
only a signed program newer than its own, checks that the new one can reach
the server before it replaces itself, and goes back to the old one if the
new one then does not.

### If an agent is lost or its machine rebuilt

**Reinstall the agent** on the node's Machine tab issues a new code; the
new installation takes the old one's place. **Revoke** ends an agent's right
to connect at once.

## Sessions

A session is one person's AI runtime on a machine: a `tmux` server of its
own, in a working directory of its own, with a terminal in the console.
It keeps running when the browser is closed, and comes back by itself when
the machine restarts.

### A machine that hosts sessions

Install the agent with `--sessions` (tick the box in the console and the
commands carry it). The machine needs `tmux`, `git` and `setpriv`
(util-linux), and systemd. This:

- switches sessions on in `/etc/pilottree/agent.toml` (`observe = false`,
  `[modules] sessions = true`);
- installs a second service, **`pilottree-agent-helper`, the one part of
  PilotTree that runs as root**. The agent itself stays an unprivileged
  user. The helper makes a Linux user for each account that has a session
  on the machine (`pt-<username>`, home `/home/pt-<username>`, mode 700),
  runs sessions as those users, and nothing else: it answers only the
  agent's user, and acts only as users it made itself. It runs from its own
  copy of the program (`/opt/pilottree-agent-helper`), which only root can
  change — run the installer again to update it.

The machine's own configuration decides the rest:

    [sessions]
    isolation = "users"         # "none": every session as the agent's own user (a machine one person uses)
    runtimes = ["claude-code", "shell"]
    ports = "42000-42999"       # each session gets ten of its own: $PORT and the nine after
    ports_each = 10
    memory_max = "4G"           # per session, enforced by systemd; empty: no limit
    cpu_max = "200%"
    tasks_max = 0
    postgres_url_file = ""      # see below
    trust_folders = false       # see below, under Claude Code

    [sessions.network]
    mode = "open"               # "limited": see "What sessions reach on the network"
    https = true
    dns = []
    allow = []

    [secrets.sops]
    dir = ""                    # see below
    age_key_file = ""

**The AI runtime is yours to put there.** PilotTree ships none. Whoever
looks after the machine puts one copy on it for everyone's sessions, as
root:

    sudo pt-agent runtime install claude-code      # or: codex
    pt-agent runtime list                          # what the machine keeps

That fetches the installer the runtime's own maker publishes, over
https, runs it as `nobody` in a directory that is thrown away, and keeps
the one program it leaves in `/opt/pilottree-runtimes` — root's, which
sessions run and cannot change. A copy is tried (`--version`) before it
takes the place of the one before, so running the command again is how a
newer one is put there: **it does not update itself**. The machine's page
in the console says which copies it keeps; the agent tells the server at
its next start (`systemctl restart pilottree-agent`). Only someone on the
machine can do this: the server has no message for it.

What that trusts: the maker's address and what is served there. PilotTree
knows no checksum of a program that changes every few days; the
installer checks its download against a list from the same place. To
fetch nothing, hand over a program you already have and have looked at:

    sudo pt-agent runtime install claude-code --from /path/to/claude

A person who installs a copy of their own in a session (`~/.local/bin`)
uses that one instead: theirs comes first.

**Each person signs in as themselves, once on each machine.** When a
session's runtime is not signed in for its person, it asks before it
starts: the session's page shows *Sign in to Claude Code* with the page
to open at the runtime's provider and a field for the code that page
gives (for Codex: a code to enter on the page). The same is in the
session's terminal — the field types into it — and either can be used.
What it signs in with stays in that person's own home on the machine;
nobody shares a login, and PilotTree keeps neither the page nor the code.
Codex signs in this way only where the person's ChatGPT settings allow
device codes; otherwise it says so in the terminal.

Claude Code asks, the first time it is started in a folder, whether the
folder is trusted, and keeps the answer by repository: a person is asked
in their first session on a repository, and in every session that has
none. Until they have answered in the session's terminal, Claude Code
runs nothing, PilotTree hears nothing from the session and types nothing
into it. A task, whose session nobody sits at, does not get going.

`trust_folders = true` has that answered beforehand: before Claude Code
starts, the session's own user marks the folder as trusted in its
`~/.claude.json` — the edit Claude Code's documentation gives for doing
it by hand. Then nobody is asked and a task runs. And then what a
repository's own `.claude/` settings say — commands Claude Code runs by
itself among them — takes effect in every session on that repository, as
the person the session belongs to, without that person having been asked:
turn it on where whoever can get a commit into those repositories may as
well run commands as the people with sessions there. A mark stays when
the setting is turned off again. (Decision 0018.)

**Codex** is the second kind of runtime (`runtimes = ["claude-code",
"codex", "shell"]`), put on the machine and signed in to as the first.
One thing more is yours, once for the machine, as root:

    mkdir -p /etc/codex
    pt-agent runtime-hooks codex > /etc/codex/hooks.json

(if the file is there already, add what the command prints to it). That
runtime runs a person's or a project's hooks only after they were reviewed
inside it, and skips them until then; hooks in `/etc/codex/hooks.json` are
the machine's own and are run without that. PilotTree's are how a turn is
recorded and how the AI is held to the project's policy — so a Codex
session **is not started** on a machine where that file does not name
them: it says why and gives a shell. Run by someone's own use of Codex
outside any session, the same hooks do nothing.

A Codex session is started with `--sandbox read-only --ask-for-approval
on-request`: the runtime itself asks before anything that changes
something, and PilotTree answers — go ahead where the project lets the AI
go ahead, nothing where a person is asked first (the runtime then asks
whoever is at the terminal), refused where it is not allowed. Know its
limits: its documentation calls its hooks "a useful guardrail, not a
complete enforcement boundary", and does not say that a hook which fails
or runs out of time stops the tool. And this adapter was written from
that documentation and tried against a stand-in, not against the real
program.

**A development database for each session** (optional): put the address of
a PostgreSQL used only for development in a file only root and `pt-agent`
can read — `postgres://<a superuser>:<password>@host/postgres` — and name it
in `postgres_url_file`. A session whose node asks for a database then gets
one of its own (`DATABASE_URL`, `PGHOST` …), which no other session's role
can open.

### What sessions are given

On a node's **Sessions** tab, whoever manages the node says what sessions
about it and the nodes below get: the repository to fetch (each person gets
a copy on the machine, each session a branch `pt/<user>/…` and a worktree),
a command to run once in a new working directory, variables, caches shared
by one person's sessions, whether a database, and which tools must be on
the machine.

To start one, a person needs `session.manage` on the node **and** on the
machine's node. A session on a production machine is allowed and marked as
one (see *What you are trusting*): a new session there is a plain user who can read
little until the machine's administrator gives its `pt-` user more. Only the session's owner ever types into it; someone with
`session.watch` may look, unless the owner has closed it to watching.

### Secrets

PilotTree records **where** a secret is kept, never what it is. The first
kind of place is a file encrypted with [SOPS](https://getsops.io) to an
[age](https://age-encryption.org) key that lives on the machine:

    age-keygen -o /etc/pilottree/age.key                  # on the machine, once
    sops encrypt --age "$(age-keygen -y /etc/pilottree/age.key)" dev.yaml \
        > /etc/pilottree/secrets/dev.enc.yaml
    chown -R root:pt-agent /etc/pilottree/secrets /etc/pilottree/age.key
    chmod 750 /etc/pilottree/secrets; chmod 640 /etc/pilottree/secrets/* /etc/pilottree/age.key

with `dir = "/etc/pilottree/secrets"` and `age_key_file =
"/etc/pilottree/age.key"` in `[secrets.sops]`, and `sops` installed on the
machine. Then, on a node's **Secrets** tab, add `STRIPE_KEY` kept in `sops`
at `dev.enc.yaml#STRIPE_KEY`.

- A session gets, as environment variables, the secrets at or above its
  node that its owner is allowed to **use** (`secret.use`).
- A secret defined on a node whose environment is production is **never**
  given to a session.
- The value is kept off the terminal: the agent replaces it before anything
  leaves the machine. That catches a value printed by accident. It cannot
  stop someone in the session reading it on purpose — they have a shell —
  so give sessions development secrets only.
- `secret.view` lets someone be shown a value, after confirming who they
  are. A machine reads it; the server passes it on and keeps nothing.

After an upgrade from a version without secrets, nobody holds
`secret.use`, `secret.view` or `secret.manage` yet — not the project owner
either. The owner grants them like any other capability.

### What sessions reach on the network

As installed, a session reaches whatever its machine reaches. The
machine's file can limit that:

    [sessions.network]
    mode = "limited"
    https = true                          # port 443, anywhere
    dns = []                              # empty: the resolvers /etc/resolv.conf names
    allow = ["10.0.0.5:5432", "git.example.com:22", "10.9.0.0/16"]

Then a session reaches the machine itself, the resolvers, port 443
anywhere if `https` says so, the PostgreSQL of `postgres_url_file`, and
what `allow` lists — an address, a network or a name, with a port or
without. Everything else is refused at once: a connection is reset, not
left to time out.

- **It needs `nftables`** on the machine (`apt install nftables`), and
  `isolation = "users"`: it is by a session's Linux user that the kernel
  tells its packets from anyone else's. Root, the agent and everyone else
  on the machine are not touched; extension modules' users are limited
  like sessions'. So are the ids a session's user may take in a user
  namespace of its own (`/etc/subuid`).
- **The helper keeps the rules**, from this file, which it reads itself
  when it starts and whenever a session starts — nothing the server or the
  agent says changes them. After changing the file, `systemctl restart
  pilottree-agent-helper` puts it in force at once, for connections that
  are open too. On a machine set up before this existed, run the installer
  again first: the helper is its own copy of the program.
- **Where the rules cannot be put in place** — `nftables` is missing, the
  file cannot be read — nothing is started as a session user, and a
  session that is asked for says why.
- **The rules are the kernel's, not a file's.** They are there from when
  the helper starts. A machine's own firewall loaded again with `flush
  ruleset` takes them away with everything else: the helper looks every
  half minute and puts them back, and until it has, sessions reach
  everything — have such a file flush its own tables instead. After the
  machine restarts they are in place once the helper runs; what a
  session's user left to start by itself (a `crontab` entry) does not
  wait for that.
- **A name is looked up when the rules are written**, and the rules are by
  address: one that moves is not followed until the helper restarts or
  the next session starts. A name that cannot be looked up is left out.
- **What it does not do.** With `https = true` a session reaches every
  web server there is, and with it anywhere something can be sent; set it
  to `false` and list what the sessions need — the AI runtime's provider,
  the forge — if that matters more than convenience. It is one list for
  the machine, not one for each session or node. And what a session needs
  that is not on the list simply fails: `git` over ssh to a forge, a
  package registry on another port, plain `http` on port 80 (the port
  443 that is open is TCP's). A connection from another machine straight
  to a port a session listens on fails too — the answer would be the
  session's packet; what a session serves is reached through PilotTree,
  which asks on the machine itself. And it is by Linux user: a program
  that is root's as it starts (anything setuid) sends as root.

### Limits

Admin → Settings: how many sessions an account may run at once
(5), after how many hours a session left waiting is stopped (never), and
after how many days an archived session's files are removed from its
machine (30; its branch is kept).

## Operations

An operation is something done on a machine through PilotTree: running a
program, reading or writing a file, starting, stopping or restarting a
service, reading its log. A person asks for one on a node's **Operations**
tab; the AI of a session asks through PilotTree's tools. Both go the same
way: the server decides whether it is allowed, waits for a person where
it must, and sends the machine a signed ticket; the machine checks the
ticket **against its own configuration** and acts; what came of it is
kept.

### A machine that takes operations

Install its agent with `--exec` (or set `observe = false` and
`[modules] exec = true`). What may be done there is the `[exec]` part of
`/etc/pilottree/agent.toml`, and only someone on the machine can change it:

    [exec]
    capabilities = ["read"]     # of: read, write, exec, service.control, deploy.script
    ai = "approval"             # the most an AI may do here: off, read, approval, full
    programs = []               # the only programs that may be run; empty: any
    read_paths = ["/var/log"]   # files are read only below these …
    write_paths = []            # … and written only below those
    max_seconds = 600           # the longest a program may run
    managers = []               # what may be told to start/stop/restart: "systemd", "container"
    systemctl = ["systemctl"]   # how systemd is asked
    journalctl = ["journalctl"]

- **Whatever the server allows, the machine has the last word.** A ticket
  for a capability, a program or a path the machine does not list is
  refused there, and the refusal is recorded. So is one an AI asked for
  beyond `ai`: with `approval`, an AI's change must carry a person's
  approval on its ticket; with `read`, an AI only reads; with `off`,
  nothing an AI asks for is done here.
- **Everything is done as the agent's own user** (`pt-agent`), with
  nothing of the agent's environment. What that user can reach is the rest
  of the limit, and yours to give: ownership of a directory, membership of
  a group (`systemd-journal` to read the journal), a polkit rule for one
  unit:

      // /etc/polkit-1/rules.d/50-pilottree-nginx.rules
      polkit.addRule(function (action, subject) {
          if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "pt-agent" &&
              action.lookup("unit") == "nginx.service" && action.lookup("verb") == "restart") {
              return polkit.Result.YES;
          }
      });

  **The agent can never gain privileges** — its service says so to the
  kernel — so a `sudo` rule is of no use, and no setuid program helps a
  command that an AI composed.
- Installed with `--exec`, the agent's service no longer hides the system
  behind a read-only view (it could deploy nothing otherwise). If you
  switch operations on by editing the configuration instead, run the
  installer again with `--exec` so that the service is written to match.
- **A command is a list of arguments.** No shell reads it: there are no
  pipes, quotes or variables unless the program run is itself a shell —
  which is then what the approver sees, marked.
- A node below a machine is acted on through that machine's agent. Which
  service a node is there — a unit, a container — is said on the node's
  Operations tab by whoever manages the node.

### Who may, and who is asked first

The capabilities are `read`, `write`, `exec`, `service.control` and
`deploy.script`, granted on a node like any other. For a person the grants
decide: allowed, allowed once someone else approves, or not.

For an AI it is the strictest of what its owner may do and **the node's AI
policy** (a node's Permissions tab): *off*, *read only*, *ask first* —
whatever changes anything waits for a person — or *full*. The policy as
installed is *ask first*, on the whole project.

**Approvals** (in the menu, with the number waiting; it fits a phone)
shows each request with who asks, on which node, exactly what — every
argument, the file's content — what it is for, what to look at twice
(production, a shell, an AI — and what its text has in it: something
downloaded and run, text decoded or evaluated, files removed, a disk
written, SSH keys, sudo's rules, passwords, scheduled commands, users),
why it waits, and what the same session did just before. Those are
pointers found by a few well-known shapes: a request without one is not
thereby harmless, and nothing is refused for one. Approve once, approve the rest in this session, or deny with
a word. Approving takes `approval.decide` on the node. Nobody approves
their own request; the owner of an AI approves their AI's requests only
where they need not ask themselves. A request nobody decides lapses after
half an hour (Admin → Settings).

**The same on several nodes** (Approvals → *Do the same thing to several
nodes…*): pick the nodes and what is done to each. Every node is checked
before any is touched; then the first is done alone, you look at how it
went and say to go on, and the rest follow — one at a time, or a few at
once — and none after one that failed. Each node's turn is an operation
of its own: decided for that node, approved where that node's policy says
so, and kept. A batch that was under way when the server stopped is said
to have failed where it was.

**Rules about commands** (a node's Operations tab; `grant.manage`) are
exceptions on a node and below: `docker logs **` *no need to ask* excuses
an AI from asking for exactly that; *ask first* and *never* hold for
everyone. `*` is one argument, a final `**` all that follow. A rule about
`docker` says nothing about `sh -c "docker …"` — it is a guard rail; the
wall is `programs` in the machine's own configuration.

### The emergency stop

- **Stop all AI**, in the header of every page, stops every AI on the
  whole project; **Stop AI here** on a node's Operations tab stops that
  node and below. Anyone who can see the node may. At once: nothing an AI
  asks for there is done, what waits is withdrawn, what runs is stopped,
  and the AI in every session it covers can use none of its tools. People
  go on working. Whoever manages the node lifts it.
- **On a machine itself**: `sudo pt-agent halt --reason "…"` and
  `sudo pt-agent resume`. It is a file: it works with the agent stopped
  and with the server out of reach, and no server can undo it.

### A session's AI on its own machine

The AI in a session is held to the same policy where the session is: on a
machine whose policy is *ask first* it asks the person at its terminal
before it runs a command, on one that is *read only* it runs none, under
a stop it can do nothing at all. The same for changing files, by the
policy of the node the session is about. (PilotTree never makes the
runtime ask less than the person's own settings do.)

### Deployments

On a node's **Deploy** tab, whoever manages the node says how it is
deployed: the command that deploys, one that checks the result, one that
puts the earlier version back, and one to run before anything is changed
(a backup). Each is told the version in `PILOTTREE_VERSION` and the one
that was live before in `PILOTTREE_PREVIOUS_VERSION`.

- Deploying takes `deploy.script`. An AI can be given that and nothing
  more: it starts the node's own commands and cannot change them.
- One deployment at a time on a node. A failure after the change puts
  back what was live; **Back to …** does the same on purpose.
- Where the node says so, a version comes to it only after it went live in
  the environment before — on the node joined to it as *the same in
  another environment*.
- The commands are handed the secrets defined on the node and above —
  **production's too** — read by the node's machine and masked in what the
  commands print. Whoever starts the deployment never sees them.
- **When deployments happen** (the same tab; whoever sets the node's AI
  policy): a period in which nothing is deployed on the node and below —
  a sale, a holiday — or the hours of the week in which deployments are
  let through. They hold for everyone, whoever set them included, and
  only ever narrow: what is set above holds below. A deployment that
  would start in one is refused and says until when; **going back to the
  version before is never held back**. Hours are kept by the clock of
  whoever set them, as so far from UTC, and do not follow daylight saving
  time.
- **Nodes deployed together** (the same tab, on a node above them;
  `node.manage` there): a group names its nodes in order. Deploying a
  version to it deploys to each in turn — each a deployment of its own
  node, in your name, needing `deploy.script` there — the next only when
  the one before is live and well. Every one is checked before the first
  is started. When one fails, those already live go back, last first;
  the group says where it ended.

## The timeline

Every round of a session's conversation — an instruction, what the AI did,
the AI stopping — is a **turn**. The session's machine records it and the
server keeps it: who, when, each step with what it printed, what was
changed, whether anything was verified. **Timeline** in the console shows
them all, a node's **Activity** tab those of the node, with what else was
done to it.

- **Every turn that changed something is one commit** on the session's
  branch, made when the turn ends, with the session and the turn in its
  message. What the repository ignores is not committed — so a `.gitignore`
  for what a setup command leaves behind keeps it out of the history.
- What a turn was for — a title, and whether it was a feature, a fix and so
  on — the AI says itself, with a tool PilotTree offers it. Everything else
  is worked out from what was done.
- **What the AI is about to do is kept before it does it.** Its runtime
  asks the machine before it uses a tool; the agent keeps what the tool is
  about to be used on, and what it answered, before it answers. So a step
  the AI policy refused is in the record as refused; one left to the
  session's person and not heard of again says so; and one that was
  allowed and never said to be done — a command that ended its own
  runtime, or is still running — marks the turn *not reported done*.
  That mark is a pointer, not a finding. Claude Code says when its own
  settings have its person asked about a tool, and when auto mode
  refuses one, and those are recorded as that; it says nothing when a
  tool is cancelled while it runs or refused by a `deny` rule of the
  person's own, and such a step looks the same as one that vanished.
- **Risks and verification are rules**, two settings under Admin:
  which changed files mean "database schema", "dependencies",
  "configuration", "permissions" or "secrets", and which commands count as
  a test, a build or a check. A turn that changed files and ran none of
  them is marked *not verified*.
- That a turn happened is seen by whoever sees the node. **What was said
  in it** — the instruction, the commands and their output, the change —
  is read by the session's owner and by whoever holds `transcript.read`
  there; members hold it on the whole project unless you take it back on a
  node.
- **Undo this turn**, on a turn's page, is for the session's owner: a new
  commit on the session's branch takes back what the turn changed, and is
  refused where later turns changed the same lines.
- **Remove something**, for a password pasted by mistake, takes
  `transcript.manage`. It is gone from PilotTree for everyone — not from
  the AI provider that was sent it, nor from the runtime's own files on
  the machine. Change the password too.

The secrets a session was given are replaced in a turn's record before it
leaves the machine, as they are in the terminal.

### Deliveries

A delivery asks for a session's branch to be merged into the branch it
came from. Its owner submits it from the session's page; the session's
machine merges the branch onto the target in a clean copy and runs the
node's checks there; someone else approves; the machine merges and pushes.

- On a node's **Delivery** tab, whoever manages the node says how
  deliveries there and below are checked: the commands (`sh -c`, in the
  clean copy, without the session's secrets), whether every one must pass
  before a delivery can be approved, and whether a person may approve
  their own.
- Approving takes `deliver.approve` on the node. The project's owner has
  it from the start; grant it to whoever reviews.
- **The push is made as the session's Linux user**, with that person's own
  access to the repository: a deploy key or a credential helper in their
  home on the machine. PilotTree hands out none.
- A delivery whose branch and target changed the same lines fails and
  says in which files: bring the branch up to date in the session, and
  submit it again.
- **A review, and back.** Whoever may read a delivery can remark on it —
  on the whole, or on a line of a file. Sent back, its owner sees the
  remarks and can have their session's AI told what the review asked
  for: the instruction is shown word for word first, and it is the
  session's own person who sends it. *A reviewer's words reach someone
  else's AI no other way* — an approver cannot type into a colleague's
  session. The same button has the AI bring the branch up to date when
  it no longer merges. The work is then submitted again; the new
  delivery says which one it answers.

### Previews

What a session serves on one of its ports — a development server — can be
opened from the session's page by whoever may look at the session.

It is **shown at an address of its own, never the console's**: a page a
session serves is code PilotTree did not write. Give the server a second
name and say so in `.env`:

    PILOTTREE_PREVIEW_URL=https://preview.pilottree.example.com
    PILOTTREE_PREVIEW_LISTEN=0.0.0.0:8081
    PILOTTREE_PREVIEW_BIND=127.0.0.1:8081

and have your reverse proxy send that name to `PILOTTREE_PREVIEW_BIND`,
with WebSockets passed on. Without the two variables there are no
previews. **Give it a name of its own that is not the console's host and
not a name below it** — another domain is best. A page a session serves
can set cookies for the host it is shown at: at the console's own host on
another port, it could hand the console a session cookie of its choosing
(the console then refuses to believe either, and whoever looks is signed
out there until the cookie is cleared). Over https the console's cookie
is one a name below the console's cannot set; the same host on another
port still can. On `localhost`, for a first look, it does not matter.

- A session's ports are the ones in `PORT`, `PILOTTREE_PORT_BASE` and
  `PILOTTREE_PORT_COUNT` of its environment; only those can be opened, and
  what listens there must listen on the machine's loopback address.
- A preview lasts as long as the sign-in it was opened from (and two
  hours at most, a setting). One at a time in a browser: opening another
  replaces it.

### Work items

**Work items** in the console: one aim, about one or more nodes, with
someone who answers for it and a state; sessions, deliveries and
deployments are linked to it, and the timeline can be asked by it. It is
seen by whoever sees what it is about.

## Shared memory

What sessions and people write down for the next session — a decision and
why, a convention, a pitfall, how something is done, a fact. **Memory** in
the console lists it; a node's **Memory and manual** tab shows what its
sessions are told.

- A session is told, as it starts, one line for each entry in effect on
  its node and above (and on its machine and above): an index. Its AI
  reads an entry in full, searches, and writes with PilotTree's tools
  (`memory_search`, `memory_get`, `memory_propose`, `memory_update`).
- Three capabilities: `memory.read`, `memory.write`, `memory.approve`.
  Members read and write on the whole project as installed; take that
  back on a node with a *deny* grant, and its entries are not found by
  those people or their sessions.
- **As installed, what is written waits** for someone allowed
  `memory.approve` — on their home page — unless the writer could have
  approved it. Admin → Settings → *Shared memory* → *automatic*
  lets entries take effect at once; they can be taken back afterwards.
- **Taking an entry back** stops it being found or told, at once. It is
  kept, with every session and turn that was handed it, and can be
  brought back.
- An entry that names files is marked *look again* when a turn changes
  one of them.
- Nothing with the shape of a key, a token or a private key is accepted.
  Secrets stay where secrets are kept.

### Manuals

A node's page for people, on its **Memory and manual** tab: what it is, who answers
for it, how to get in, what is usually done, whom to ask. The root's page
is where a new colleague begins. Written by whoever may write the node's
memory — or drafted by a session's AI — and **published by a person**
allowed `memory.approve`. Every version is kept. The page says so when
its node was changed after it was published.

### Handing work over

**Hand over** on a session's page: the session stays where it is; its
branch is pushed to where the code comes from, and a summary of where the
work stands is put together from the records, with a note in your words.
Whoever it is for — or whoever takes it, when it is for nobody in
particular — starts a session of their own from that branch, with the same
work items. What is in no commit is not sent: let the AI finish its turn.
The push uses the session's Linux user's access to the repository, as a
delivery's merge does.

### Reports

On a node's **Memory and manual** tab, *The last seven days*: who worked on it, what
was done, deliveries, deployments, what was learned — of what you may
see. On its **Deploy** tab, between two versions, *Release notes*. Both
are markdown, made when asked for.

### How long things are kept

Admin → Settings: *Keep conversations and output for (days)* and
*Keep what operations printed for (days)*. 0, as installed, keeps
everything. What is removed is what was said and printed; that a turn or
an operation happened, what it touched and its commit stay, and the event
log is never shortened.

## The map

**Tree** in the console has two more looks: **Map** and **Found**.

- An agent reports what its machine holds: containers, the machine's own
  systemd services, and — where its `agent.toml` names the directories —
  what nginx passes where:

      [inventory]
      nginx = ["/etc/nginx/conf.d"]        # or where Nginx Proxy Manager writes its proxy hosts

  Only the names a `server` answers to and where it passes requests are
  read. To let the agent's user ask a container runtime what runs, give it
  the runtime's socket (Docker's group; for Podman, a socket its group may
  open) — which, as always with that socket, is trusting it with the
  machine.
- **Nothing found goes on the map by itself.** It waits under **Found**
  until someone who manages the place it would go puts it on the map — as
  a new node, or tied to a node that stands for it already — or leaves it
  off. A node whose attributes already say what it is on its machine is
  tied without asking.
- On the map a node says when what it stands for **is gone or has
  stopped**, and connections found between two things on the map are
  drawn: a site to the container its proxy passes to; a name to the
  machine it resolves to (the server looks names up itself).
- **Changes nobody made here.** A container's image, what a site's names
  resolve to, and the files you ask a machine to watch (its **Machine**
  tab; the machine names the directories that may be watched,
  `[inventory] watch`, and reports a fingerprint, never the content) are
  compared each time. A change is recorded on the node; the map marks it
  when nothing done through PilotTree on that machine in the meantime
  could explain it.

### Alerts and incidents

PilotTree watches nothing itself. Admin → **Alerts**: name where alerts
come from, and give your monitoring tool the address and the token shown
(once). It understands a plain shape —

    curl -X POST https://pilottree.example.com/api/v1/hooks/alerts/<id> \
      -H "Authorization: Bearer pth_…" -H "Content-Type: application/json" \
      -d '{"title": "Disk almost full", "status": "firing", "node": "web-1"}'

(`status`: `firing` or `resolved`; `key` to name the alert when its title
changes; `severity`, `description`, `url`, `labels`) — and Alertmanager's
webhook as it is. An alert is matched to a node by what it names: a node,
a container, unit or domain a node stands for, a machine. On a node it
opens an **incident** (or joins the open one) and tells whoever manages
the node; one that names nothing known is listed under Admin → Alerts.
A tool that cannot send a header may put `?token=…` in the address.

**Incidents** in the console: what is wrong, who looks after it, what was
said and done, the alerts. Seen by whoever sees a node it is about.

### Content packs

A content pack is a file of declarations — kinds of node and connection,
risk rules, templates — and nothing that runs. Admin → **Content packs**:
paste or choose one, read all of it (a template may carry the commands a
node is deployed with), install it. `packs/web-service.toml` in the
repository is an example. Then, on any node's overview, **From a
template** makes its nodes below that node.

### The tree as a file

A node's overview: **As a file** gives the nodes below it and their
connections as JSON, to keep under version control; **Read a file back**
makes what is not there and changes what differs — it shows first what it
would do, never deletes, and carries no permission.

## People's own browsers

Each account may have **a browser of its own**: a browser that runs on one
of your machines as a container and is shown in the console (**Browser**).
In it a person signs in to what the project uses — the chat, the
registrar, the dashboards — and stays signed in. Which passwords they can
get at is your password manager's to say; PilotTree hands out none.

Nobody but its owner is shown a browser: not the project's owner, not an
administrator of the platform. Whoever manages the machine sees that it
exists, and can stop or remove it.

### A machine that runs browsers

1. **Build the image** on the machine. PilotTree's is neko's Chromium
   (<https://github.com/m1k1o/neko>) with a control channel that listens
   inside the container only:

       docker build -t pilottree-browser:1 browser/

   (`browser/` is among a release's files; in a checkout it is
   `deploy/browser`.)

   The agent fetches no image itself: what browsers are made from is
   what you put on the machine.

2. **Switch browsers on** in the machine's `/etc/pilottree/agent.toml`, and
   restart the agent:

       observe = false

       [modules]
       browser = true

       [inventory]
       container_socket = "/var/run/docker.sock"   # or Podman's

       [browser]
       image = "pilottree-browser:1"
       max = 2                  # the most that run at once
       memory = "2g"            # each; a browser someone looks at takes about a gigabyte
       cpus = "2"
       shm = "2g"
       ports = "52000-52015"    # one each, UDP and TCP: where its picture is sent from
       address = "203.0.113.7"  # the address people's own browsers reach this machine at
       bind = ""                # the address of the machine's the ports are opened on; empty: all
       network = ""             # a network of the runtime's to put browsers on; yours to make

   The agent's user must be allowed to use the runtime's socket (the
   `docker` group, or the socket's group for Podman). **That is as wide as
   root on the machine**: an agent that runs browsers makes and removes
   containers. It touches only those it labelled as someone's browser.

3. **Open the ports** in `ports` to the people who will use browsers, on
   `address`. The picture goes from the machine straight to the person's
   own browser (WebRTC) and does not pass through PilotTree's server; a
   machine reached only over a VPN is fine if the people are on it. A
   connection there is of no use to anyone who was not handed the rest
   through the browser's own sign-in.

4. **Give the server an address to show browsers at** — as for previews,
   never the console's own, and not the previews' either — in
   `.env`:

       PILOTTREE_BROWSER_URL=https://browser.pilottree.example.com
       PILOTTREE_BROWSER_LISTEN=0.0.0.0:8082
       PILOTTREE_BROWSER_BIND=127.0.0.1:8082

   and have your reverse proxy send that name to `PILOTTREE_BROWSER_BIND`,
   with WebSockets passed on. **Use a name under the same domain as the
   console's** (`pilottree.example.com` and `browser.pilottree.example.com`):
   the console shows a browser in a frame, and a person's own browser
   keeps what opens it only for a frame of the same site. Under another
   domain, **Open in a tab of its own** still works.

5. **Name the machine** in the console: Admin → Settings → *People's
   browsers are made on*. And **allow people a browser**: the capability
   *Use the virtual browser* (`browser.use`), on the machine's node or
   above. Nobody has it as installed.

### What a browser is

- **Made the first time its owner opens it**, on the machine named then,
  with a volume of its own for what it is signed in to. One for an
  account.
- **Stopped when nobody has looked at it or acted in it** for as long as
  the setting says (thirty minutes as installed). What it is signed in to
  stays; it starts again when its owner opens it.
- **Removed with everything it holds** when its owner says so, when
  whoever manages the machine does, and when the account is disabled or
  deleted. A machine that is away at the time is told when it is back.
- **Nothing of a browser listens on the machine** but the one port its
  picture is sent from. Its screen and its control channel are reached by
  the agent running a program inside the container, so no other user of
  the machine — a session's Linux user, say — can connect to either.
- It **opens on Entrances**: where the nodes its owner sees are entered —
  a site at its name, any node at the address in its attribute `url`.
  The same nodes offer **Open in my browser** on the map and on their own
  page.
- **Where a browser goes is recorded**: the address without what follows a
  `?` or a `#`, and when — nothing typed, nothing shown. Its owner and
  platform administrators can read the record, and an administrator's
  reading is itself recorded. Admin → Settings switches it off. **Tell
  people before they use one**; what an employer may record differs from
  place to place.
- A hardware key or a passkey cannot be used through it; codes from an
  app can. Copying between it and one's own computer, and files up or
  down, are neko's own and not set up by PilotTree. Calls are out of
  scope.

### An AI in a browser

A person who is allowed *Let AI drive the browser* (`browser.ai_control`)
on the machine's node can **let their own sessions act in their own
browser** — a tick on the Browser page, which lasts until they untick it
or the browser stops. The session's AI then has six tools: list the
pages, read one, go to an address, click, type, press a key.

- It acts **as its owner, wherever they are signed in**. Only in the
  browser of the session's owner; never in anyone else's.
- How far is the strictest of three: the owner's grant, and the AI policy
  of the node the session is about and of the browser's machine. **Where
  that comes to "ask first", each thing it would do waits for its owner's
  word** on the Browser page — the owner's, not an approver's — for two
  minutes. Reading a page needs no asking once it is let in.
- **Everything it did or asked is kept**: listed for the owner, and an
  event on the node the session is about — what and where, never what was
  typed, never what follows a `?`.
- The tools do fixed things. The AI is handed no way to run a script of
  its own in a page, and is never told what a password field holds. It is
  told to type no password; it could still be asked to by a page it reads.
  Let it in for a task, on pages you would hand a colleague.

## Extension modules

A module is a program someone else wrote, run on a machine for what
PilotTree does not know by itself: a kind of device, a platform. It adds
kinds of node, finds things on a machine, and does *operations* to nodes;
each operation is a capability of its own (`ext.<module>.<operation>`),
granted like any other, asked for like any other operation, approved
where the node's policy says so, and kept.

**A module runs only where a machine's own configuration says whose
modules it runs.** Installing one on the server runs nothing anywhere and
grants nothing.

### Writing one

A module is a directory with an `extension.toml` — what it is, what it
adds, how it is started — and a program in any language. It is started
for each thing asked of it, reads one line of JSON, and writes lines of
JSON: `{"log":…}` as it goes, then `{"result":…}` or `{"error":…}`.
`examples/extensions/bench` is one, in Python.

    pt ext new my-module            # a description and a program to fill in
    pt ext test my-module hello     # start it as a machine would; no server needed
    pt ext pack my-module           # check it and make my-module-0.1.0.tar.gz
    pt ext keygen publisher.key     # once: a key to sign with; prints its public half
    pt ext sign my-module-0.1.0.tar.gz --key publisher.key
    pt ext verify my-module-0.1.0.tar.gz

(`pt` is the server's program; these need no server. From the image:
`docker run --rm -v "$PWD:/w" -w /w --entrypoint pt <the server's image> ext …`.)
Keep the key off the server: whoever holds it signs as you.

### A machine that runs modules

In `/etc/pilottree/agent.toml`, then `systemctl restart pilottree-agent`:

    observe = false

    [modules]
    extensions = true

    [extensions]
    signers = ["<a public key from pt ext keygen>"]
    placed_by_hand = false      # true: take no package from the server at all
    ai = "approval"             # the most an AI may do through a module here

- A package is unpacked only after its bytes were checked against a
  signature of a key listed here. The server cannot have a package signed
  by anyone else run on the machine.
- `placed_by_hand = true` is for machines that matter most: the agent
  takes nothing over the wire, and uses a module only when someone has put
  the very package the server names in
  `/var/lib/pilottree-agent/extensions/<id>-<version>.tar.gz`.
- Whether an operation only reads, and whether an AI may be let do it, is
  read from the package that was signed — not from the server.
- **Where the machine hosts sessions with `isolation = "users"`, a module
  runs as a Linux user of its own** (`pt-x-<id>`, home `/home/pt-x-<id>`,
  mode 700), made by the same helper: it reaches nothing of the agent's
  and nothing of anyone's session. Give that user what the module needs —
  a device's group, a directory. **Elsewhere a module runs as the agent's
  own user**, and can read what the agent can, its keys included; the
  console says which.
- The machine needs `sh`, `tar`, `base64` and `sha256sum`, and whatever
  the module itself is started with.
- What a module says it needs (`[resources]`) is shown to whoever
  installs it. A machine does not hold a module to it.

### Installing and using one

Admin → **Extension modules**: choose the package and its `.sig`, **Read
it** — what it is started with, what it says it needs, the kinds and
operations it adds, its files, who signed it, and what each machine would
say to that — then install. Switch it on for a machine; the machine
fetches it, checks it, and says *ready* or why not. Grant its
capabilities on the nodes they are for (the project's owner holds none of
them by installing it).

- What a module finds on a machine waits under **Found**, like
  everything that is found, and becomes a node of the module's own kind.
- On such a node's **Operations** tab the module's operations appear,
  each with a form made from what it declares; an AI finds each one it
  may be let do as a tool named `ext_<module>_<operation>`.
- Another version is installed the same way and takes the place of the
  one before, on the server and on every machine it is switched on for.
- A module is removed only once no node is of a kind it defined; every
  grant of its capabilities ends with it.

**An index** (Admin → Settings, *Index of extension modules*) is the
address of a JSON file that lists packages:

    { "format": 1, "name": "…", "packages": [ { "id": "bench", "version": "0.1.0",
      "name": "…", "description": "…", "url": "bench-0.1.0.tar.gz", "size": 2345,
      "sha256": "…", "signer": "…", "signature": "…", "publisher": "…",
      "listed_as": "community" } ] }

The server fetches a package from where the index says, checks that it is
the bytes the index describes, and shows it to you as it would a file. An
index is believed for nothing but where to look.

**Not there yet:** modules that run on the server (a notification
channel, a sign-in method); a module that stays running (a live monitor);
panels of a module's own in the console; a machine holding a module to
what it says it needs.

## Tasks that run by themselves

A task is an AI session started by the clock, or by a kind of event on a
node or below, with nobody at its terminal: it is told one thing, given
so long, and stopped. Whoever is named is told how it went; what it
changed goes nowhere by itself — at most it is submitted as a delivery,
which a person approves.

**A task runs as a service identity**: an account no person is behind.
It has nothing to sign in with, is never given anything to, and holds
nothing until it is granted something.

1. Admin → **Service identities**: make one (`nightly`).
2. Grant it what the task needs, like a person: on the node the task is
   about and on the machine it runs on, at least *See the node* and *Have
   sessions of one's own*. What its AI may then do there is the node's AI
   policy, as for anyone's. Give it nothing more than reading unless the
   task is to change something.
3. On the machine, its sessions run as a Linux user of its own
   (`pt-<name>`, made at the first run). **Sign that user in to the AI
   runtime once**, by hand on the machine — or hand the runtime an API key
   through the [secrets](#secrets) its sessions are given.
4. On the node's **Sessions** tab, whoever sets the node's AI policy
   defines the task: what the AI is told, as whom, on which machine,
   every so many minutes or when a kind of event is recorded there, how
   long it is given, who is told, and whether what it changed is
   submitted as a delivery. **Run now** tries it.

- A run whose identity may not have a session there is refused, and says
  so on the task. Defining a task grants nothing.
- A task started by an event is told that it happened and where —
  **never what the event carried**: an alert's words are someone else's.
- One run at a time for a task; a run ends with its first turn or when
  its time is up. How much the AI uses is not something PilotTree can
  count: the limit is the time, and the provider's own.
- Every run is a session on the timeline, turn and commit like any other,
  under the identity's name.

**A token of a service identity** (the same page) is for a program
outside PilotTree. It reaches what the identity was granted, narrowed by
what the token says, and nothing that takes a person: it approves
nothing, grants nothing, defines nothing.

## Several servers, and the console as an app

A project is a server, and nothing of one server is shown beside
another's. Someone who works on several keeps **a list of servers** in
their browser: the menu beside the language, and under the sign-in form.
Choosing one opens that server's own console; each keeps its own sign-in,
so going back and forth asks for none. The list is kept in the browser
only, per server it is opened from, and travels along when one switches —
in the part of the address no server is sent. Arriving with entries the
place has not seen, one is asked before any is kept.

**The console installs as an app** from the browser's own menu (*Install*,
*Add to Home Screen*): its own window and icon, on a phone or a desktop —
one for each server. It needs the connection it always needed: nothing
works without the server.

## Backup and restore

Everything PilotTree keeps is in two places: the database, and the data
directory (which holds the server's keys). A backup is **one encrypted
file** with both:

    docker compose exec server pt backup

or Admin → Backups, where a schedule (every so many hours, keeping
so many) is a setting. Backups are written to the `backups` volume — set
`PILOTTREE_BACKUP_PATH` in `.env` to a directory of the host that is
copied elsewhere. **A backup that stays on the machine it backs up protects
against little.**

The file is a gzipped tar encrypted with [age](https://age-encryption.org);
without PilotTree, `age -d FILE | tar -xz` opens it.

To have the server unable to read its own backups, give it age public keys
instead of a passphrase (`PILOTTREE_BACKUP_RECIPIENTS=age1…,age1…`); restore
then needs the matching private key (`--identity-file`).

### A second place: a bucket

Name a bucket in S3-compatible storage and every backup is also copied
there as it is made — encrypted, as it is on disk. In `.env`:

    PILOTTREE_BACKUP_S3_BUCKET=my-backups
    PILOTTREE_BACKUP_S3_ENDPOINT=https://s3.eu-central-1.amazonaws.com
    PILOTTREE_BACKUP_S3_REGION=eu-central-1
    PILOTTREE_BACKUP_S3_PREFIX=pilottree
    PILOTTREE_BACKUP_S3_ACCESS_KEY_ID=…

and the secret access key, alone, in `secrets/backup_s3_secret`.
The key needs to put, get, delete and list objects in that bucket and
nothing else. The schedule keeps as many backups in the bucket as on disk;
deleting a backup deletes its copy. If a copy does not arrive, the backup
is still made, and the administrators are told. `pt doctor` says whether
the bucket answers.

### Restore

Into an installation that holds nothing — a new host, or this one with its
volumes removed. With the same `secrets/` (or at least the backup
passphrase) in place:

    docker compose up -d db
    docker compose run --rm -v /path/to/backups:/restore:ro \
        server restore /restore/pilottree-manual-20260101T000000Z.tar.gz.age
    docker compose up -d

or, straight from the bucket:

    docker compose run --rm server restore s3:pilottree-manual-20260101T000000Z.tar.gz.age

Afterwards everyone signs in again (being signed in is not carried over),
with the password and second step they had. Agents reconnect by themselves:
the server's keys came back with the backup, so it is still the server they
enrolled with. People's sessions on the machines are untouched by any of
this: a session made after the backup is no longer known to the server and
is stopped — its files stay on its machine. A backup made by an older version is brought to the current
schema as part of the restore.

Restore refuses to run over an installation that holds anything.

## Upgrading

Read the section of [`CHANGELOG.md`](../CHANGELOG.md) for the version you
are going to: before 1.0 it may ask something of you. Then, on the
server's host, in the installation's directory:

    sh update/update.sh check    # which release is the newest; changes nothing
    sh update/update.sh now      # fetches it, checks it, starts it

as whoever runs `docker compose` there. Or **from the console**: once,

    sudo sh update/update.sh enable

and from then on a platform administrator has **Check for a newer
release** and **Update to …** under Admin → Health.

Either way it is the same script, and it does this:

1. It asks where releases are published (`update/release.env`) for the
   newest release's list of files and its signature, and checks the
   signature with the release key in `update/release-key.pem` — the key
   the release you are running was itself checked with. The newest
   version is read from that signed list. **This is the only time
   PilotTree asks anything of anyone outside**, and it happens only
   when you run the script or press the button: nothing looks by itself.
2. A release that is not newer than the one installed is left alone,
   whoever signed it.
3. It fetches the release's files, checks them against the list, pulls
   the images they name by their digests — and only then replaces the
   installation's files and runs `docker compose up -d`. `secrets/` and
   `.env` are yours and are left as they are; any secret a newer
   version needs is created.
4. If the new server is not up within five minutes, the files of the
   one before are put back and it is started again. (The server makes a
   backup before it changes its database. Where the new one got as far
   as changing it, the one before refuses that database: restore the
   backup — *Backup and restore*, above — into the version before.)

Then update the agents (Admin → Agents). An agent that came from a
release takes a newer program only when the release's key signed it —
which the ones your server now hands out are.

**What `enable` sets up**: a systemd unit, `pilottree-update.path`,
that watches `update/ask` and runs `sh update/update.sh asked` as the
owner of the installation's directory — who must be able to run `docker
compose`. The server leaves an empty file there named `check` or
`update`; the name is the whole request, and which release or where
from is not the server's to say. `sudo sh update/update.sh disable`
removes the unit. On a host without systemd, run `sh
/path/to/update/update.sh asked` from cron every minute instead. What
the unit did is in `journalctl -u pilottree-update`.

**Coming from 0.2.0 or earlier**, which had no `update/`: once more the
way it was —

    curl -fsSLO https://github.com/pilottree/pilottree/releases/latest/download/install.sh
    sh install.sh --dir .    # checks the newer release and unpacks it over this one
    docker compose up -d

(That script carries its key with it and nothing checks the script; the
one in `update/` was checked with the release it came in.)

(From a checkout: `git pull`, `sh deploy/init.sh`, `docker compose -f
deploy/compose.yml up -d --build`.)

The server applies schema changes when it starts, and they only go forward —
so **it makes a backup first** (`pilottree-pre-migration-…`), and refuses to
start if it cannot. (`PILOTTREE_MIGRATE_WITHOUT_BACKUP=true` overrides that.)
To go back: restore that backup into the older version.

**Coming from before operations (M3):** the AI in a session is now held
to the AI policy of its machine and of what it is about. The policy as
installed is *ask first*, so it will ask the person at the terminal before
each command and each change to a file. Set those nodes to *full* for what
it was. A machine does no operations until its agent is installed with
`--exec` — run the installer again with it, or edit its configuration.

**Coming from before the map (M6):** update the agents, and name in each
machine's `agent.toml` what it may read (`nginx`, `watch`): until then
only containers and services are found. What is found waits under Found;
nothing changes on your tree by itself.

**Coming from before the shared memory (M5):** update the agents; until
then a session is not told the memory's index and a handover is not sent.
The member role of an installation that exists already does not write to
the memory: grant `memory.write` where you want it.

**Coming from before the timeline (M4):** turns are recorded once a
machine's agent runs this version (update agents under Admin, or
run the installer again). From then on a turn that changes something makes
a commit on its session's branch; changes lying in a working directory in
no commit are committed once, as "Changes made outside a turn". Previews
stay off until their address is set.

## What to keep safe

- **The backup passphrase** (`secrets/backup_passphrase`), somewhere
  other than this host.
- **The backups**, somewhere other than this host.
- `secrets/` — the database password, and the bucket's secret
  access key if there is one.
- On a machine that reads secrets: its age key (`/etc/pilottree/age.key`).
  Without it the encrypted files are noise; with it they are not.

The data directory holds `keys/master.key` (encrypts the authenticator
secrets in the database), `keys/agent-channel.key` (what agents know the
server by) and `keys/signing.key` (signs agent programs and operation
tickets), and under `operations/` what operations printed. They are in
every backup; that is why a backup is always encrypted.

## Configuration

Read from the environment at start; the server refuses to start and lists
everything that is wrong.

| Variable | |
| --- | --- |
| `PILOTTREE_PUBLIC_URL` | required — the origin people open and agents connect to |
| `PILOTTREE_DATABASE_URL` or `…_FILE` | required — the compose file passes the URL as a file |
| `PILOTTREE_DATA_DIR` | default `/data` |
| `PILOTTREE_BACKUP_DIR` | default `backups` under the data directory; `/backups` in the image |
| `PILOTTREE_BACKUP_PASSPHRASE_FILE` | a file holding the passphrase backups are encrypted with |
| `PILOTTREE_BACKUP_RECIPIENTS` | age public keys, separated by commas; used instead of the passphrase |
| `PILOTTREE_BACKUP_S3_BUCKET` | a bucket every backup is copied to; with it `…_ENDPOINT`, `…_ACCESS_KEY_ID`, `…_SECRET_ACCESS_KEY_FILE`, and optionally `…_REGION` (`us-east-1`), `…_PREFIX`, `…_PATH_STYLE` (`true`) |
| `PILOTTREE_MIGRATE_WITHOUT_BACKUP` | default `false` |
| `PILOTTREE_TERMINAL_RECHECK_SECONDS` | default `20`: how often an open terminal, and an open preview, checks that it may still be open |
| `PILOTTREE_PREVIEW_URL` and `PILOTTREE_PREVIEW_LISTEN` | the origin previews are opened at, and where the server listens for them (`0.0.0.0:8081` in the container). Both or neither; never the console's own |
| `PILOTTREE_BROWSER_URL` and `PILOTTREE_BROWSER_LISTEN` | the origin people's own browsers are shown at, and where the server listens for them (`0.0.0.0:8082` in the container). Both or neither; never the console's own nor the previews' |
| `PILOTTREE_AGENT_DIR` | the agent programs to hand out; set in the image |
| `PILOTTREE_LISTEN` | default `0.0.0.0:8080` (inside the container) |
| `PILOTTREE_WEB_DIR` | the built console; set in the image |
| `PILOTTREE_TRUST_FORWARDED_FOR` | default `false` |

## What you are trusting

- Whoever has root on the server's host can read the database, the keys and
  therefore everything PilotTree knows.
- Whoever controls the server can read what agents report. They can replace
  the agent program **only** on machines that allow updates from the server,
  and not at all on machines that name their own trusted keys.
- An agent that lists containers through the `docker` group holds a
  permission as wide as root on its machine, though it uses it only to ask
  for a list.
- **A machine that keeps an AI runtime for its sessions** (`pt-agent
  runtime install`) runs, in every session and as each person, a program
  fetched from that runtime's maker by the maker's own installer. Whoever
  controls that address decides what that program is — as they would if
  each person had run the same installer themselves. `--from` takes a
  program you chose instead.
- **On a machine that hosts sessions, whoever controls the server can act
  as the people who have sessions there**: start a session as their Linux
  user, type into it, read the secrets given to it. That is what hosting
  sessions means. They cannot act as root or as any other user of the
  machine: the helper will not.
- **A production machine may host sessions** — some things show only
  there — and the console says so wherever one is started. Know what it
  costs: an AI that has read something hostile runs next to what is live,
  kept apart by Linux users alone; a session can fill the disk; what the AI
  reads of real data goes to its provider. So set `memory_max`, `cpu_max`
  and `tasks_max`, and give each `pt-` user no more than it needs there
  (reading logs is one thing, the `docker` group is root). A session is
  never handed production's secrets, on any machine.
- Someone with a session has a shell on that machine as their own Linux
  user, and can read every secret given to their sessions.
- **On a machine that hosts sessions, "act as the people who have
  sessions there" includes their access to the repository**: a delivery is
  pushed by the machine with whatever credentials that Linux user has. Give
  those credentials no more than the right to push to that repository, and
  protect the main branch at the forge if a second control is wanted.
- **A preview is a page someone else's code serves**, shown to a person
  signed in to the console. It is kept at another origin, where the
  console's sign-in means nothing and from where the console's API cannot
  be used. Do not make the preview address the console's own; PilotTree
  refuses to start that way.
- **A person's browser holds what they are signed in to.** It is on a
  machine of yours: whoever has root there — or the runtime's socket, as
  the agent does — can read its volume. Whoever controls the server can
  have the agent open a connection into anyone's browser, and so see and
  drive it; PilotTree's own code does that for nobody but its owner and
  their sessions. Put browsers on a machine you would trust with those
  sign-ins, and keep what matters most — the password manager itself —
  behind a second step that a browser's cookie does not replace.
- **The record of a turn holds what was typed and printed.** Secrets given
  to the session are replaced before it leaves the machine; anything else
  someone pastes is not. It is in the database and in every backup.
- **On a machine that takes operations, whoever controls the server can
  do there whatever the machine's `[exec]` configuration allows** — it
  holds the key tickets are signed with, and can name an approver on one.
  It cannot do what that file does not list. Keep the list short on
  machines that matter, and name `programs`.
- **On a machine that runs extension modules, a module is a program that
  runs there.** Whoever holds a key the machine lists can have anything
  run on it that the module's user can do — the signature says who, not
  that it is safe. List only keys of people you would give a shell on
  that machine; read a package before installing it; and where a module
  has no user of its own, it is the agent. Whoever controls the server
  can ask a module that is there for any of its operations, as on a
  machine that takes operations.
- **A task that runs by itself is an AI with nobody watching it.** It
  does what its service identity was granted under the node's AI policy
  — so grant that identity little, keep the policy at *ask first* or
  *read only* where the task has no business changing anything, and let
  what it changes come to you as a delivery.
- **Whoever controls the server can type into a session** — it could
  already, through a terminal; a review sent back and a task use the same
  way in. PilotTree's own code types only what the session's own person
  sent, or a task's words into that task's own session.
- A rule about commands, and the AI policy, are the server's. The
  machine's `ai` setting and its emergency stop are the machine's.
- What the AI of a session does with its runtime's own tools is held to
  the policy by the runtime asking first. Someone — or something — with a
  shell in that session can go around it: a session's Linux user and what
  it may reach on the machine are the boundary there.
- Whoever holds the bucket's keys can delete the backups in it. They
  cannot read them.
- The event log is append-only and hash-chained: tampering shows
  (`pt doctor`, or Admin → Events). It does not make the log
  impossible to rewrite for someone who owns the database.
- PilotTree sends nothing anywhere by itself. There is no telemetry.
  One thing asks outside, and only when someone says so: looking for a
  newer release (*Upgrading*) — the server's host fetches the newest
  release's list of files from where releases are published.
