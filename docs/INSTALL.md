# Installing PilotTree

**Pre-alpha.** This installs the server (sign-in, the tree, grants, the
simulation, the audit trail), the agents that report what is on each
machine, and — on the machines you choose — people's sessions. An AI cannot
yet act on other machines through PilotTree, and the schema may still
change — a backup is made before every change to it.

- [The server](#the-server)
- [Agents](#agents)
- [Sessions](#sessions)
- [Backup and restore](#backup-and-restore)
- [Upgrading](#upgrading)
- [Configuration](#configuration)

## The server

### What you need

- A Linux host with Docker and the compose plugin. (Podman with
  `podman compose` reads the same files; this has not been tested yet.)
- About 4 GB of memory free while the image builds (Rust), 1 GB to run.
- A reverse proxy with TLS in front, for anything beyond a first look. It
  must pass WebSocket connections through: agents connect that way.

### Install

    git clone <this repository> pilottree && cd pilottree
    sh deploy/init.sh                    # creates deploy/secrets/
    cp deploy/.env.example deploy/.env   # then edit PILOTTREE_PUBLIC_URL
    docker compose -f deploy/compose.yml up -d --build

`deploy/init.sh` creates the database password and **the passphrase backups
are encrypted with** (`deploy/secrets/backup_passphrase`). Copy that
passphrase somewhere else now: a backup cannot be opened without it.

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

    docker compose -f deploy/compose.yml logs server

Open the public address, enter the code, and create the first administrator.
You are asked to set up a second step at once — an authenticator app, or a
passkey where the address allows it — and shown ten recovery codes, once.

That first account both administers the platform (accounts, sign-in,
settings, agents' versions, backups) and owns the project (the tree and who
may do what on it). The two can be given to different people afterwards;
neither implies the other.

If the code expired before you used it:

    docker compose -f deploy/compose.yml exec server pt admin recover

### Day to day

| | |
| --- | --- |
| Check an installation | `docker compose -f deploy/compose.yml exec server pt doctor` |
| Nobody can sign in any more | `… exec server pt admin recover` prints a code that creates a new platform administrator. Every administrator is told. |
| Back up now | `… exec server pt backup`, or Administration → Backups |
| Logs | `docker compose -f deploy/compose.yml logs -f server` |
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

    curl -fsSLo pt-agent https://pilottree.example.com/agent/v1/programs/x86_64-linux
    echo "<sha256 shown in the console>  pt-agent" | sha256sum -c -
    chmod +x pt-agent
    sudo ./pt-agent install --server https://pilottree.example.com --code pte1.…

`install` creates the user `pt-agent`, puts the program in
`/opt/pilottree-agent`, writes `/etc/pilottree/agent.toml` and a systemd
service, enrols and starts. Three choices, all off unless you ask:

| | |
| --- | --- |
| `--sessions` | People's sessions run on this machine: see [Sessions](#sessions). |
| `--updates auto` | Let the server replace the agent with a newer version it has signed. Otherwise you update it on the machine (run the same commands with the newer program). |
| `--containers` | Let the agent list containers. This adds its user to the `docker` group, **which is as good as root on that machine** — the agent only ever asks for a list, but the permission is that wide. |

`pt-agent status` says who the agent is and what the machine allows;
`pt-agent inventory` prints what it would report; `sudo pt-agent uninstall`
removes the service and the program and lists what it leaves (its identity,
the configuration, the user) — `--purge` removes those too.

**Or as a container**, where nothing is to be installed:

    docker build -f deploy/Dockerfile --target agent -t pilottree-agent:local .
    PILOTTREE_AGENT_SERVER=https://pilottree.example.com PILOTTREE_AGENT_CODE=pte1.… \
        docker compose -f deploy/agent/compose.yml up -d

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

    [updates]
    mode = "off"                # "auto": the server may send a signed newer version
    trusted_keys = []           # public keys trusted to sign one; empty: this server's

(and, on a machine that hosts sessions, the `[sessions]` and `[secrets.sops]`
sections described [below](#sessions)).

With `trusted_keys` set, a program signed by the server alone is refused:
that is how a machine stays out of reach of a server that has been taken
over.

### Updating agents

Administration → Agents shows every agent, its version, and whether the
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

    [secrets.sops]
    dir = ""                    # see below
    age_key_file = ""

**The AI runtime is yours to install.** PilotTree ships none. For Claude
Code, each person installs it and signs in once, in their own session —
start a session with the runtime *Shell*, install it (it lands in
`~/.local/bin`), run it and sign in; from then on their *Claude Code*
sessions start it. Nobody shares a login.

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

### Limits

Administration → Settings: how many sessions an account may run at once
(5), after how many hours a session left waiting is stopped (never), and
after how many days an archived session's files are removed from its
machine (30; its branch is kept).

## Backup and restore

Everything PilotTree keeps is in two places: the database, and the data
directory (which holds the server's keys). A backup is **one encrypted
file** with both:

    docker compose -f deploy/compose.yml exec server pt backup

or Administration → Backups, where a schedule (every so many hours, keeping
so many) is a setting. Backups are written to the `backups` volume — set
`PILOTTREE_BACKUP_PATH` in `deploy/.env` to a directory of the host that is
copied elsewhere. **A backup that stays on the machine it backs up protects
against little.**

The file is a gzipped tar encrypted with [age](https://age-encryption.org);
without PilotTree, `age -d FILE | tar -xz` opens it.

To have the server unable to read its own backups, give it age public keys
instead of a passphrase (`PILOTTREE_BACKUP_RECIPIENTS=age1…,age1…`); restore
then needs the matching private key (`--identity-file`).

### A second place: a bucket

Name a bucket in S3-compatible storage and every backup is also copied
there as it is made — encrypted, as it is on disk. In `deploy/.env`:

    PILOTTREE_BACKUP_S3_BUCKET=my-backups
    PILOTTREE_BACKUP_S3_ENDPOINT=https://s3.eu-central-1.amazonaws.com
    PILOTTREE_BACKUP_S3_REGION=eu-central-1
    PILOTTREE_BACKUP_S3_PREFIX=pilottree
    PILOTTREE_BACKUP_S3_ACCESS_KEY_ID=…

and the secret access key, alone, in `deploy/secrets/backup_s3_secret`.
The key needs to put, get, delete and list objects in that bucket and
nothing else. The schedule keeps as many backups in the bucket as on disk;
deleting a backup deletes its copy. If a copy does not arrive, the backup
is still made, and the administrators are told. `pt doctor` says whether
the bucket answers.

### Restore

Into an installation that holds nothing — a new host, or this one with its
volumes removed. With the same `deploy/secrets/` (or at least the backup
passphrase) in place:

    docker compose -f deploy/compose.yml up -d db
    docker compose -f deploy/compose.yml run --rm -v /path/to/backups:/restore:ro \
        server restore /restore/pilottree-manual-20260101T000000Z.tar.gz.age
    docker compose -f deploy/compose.yml up -d

or, straight from the bucket:

    docker compose -f deploy/compose.yml run --rm server restore s3:pilottree-manual-20260101T000000Z.tar.gz.age

Afterwards everyone signs in again (being signed in is not carried over),
with the password and second step they had. Agents reconnect by themselves:
the server's keys came back with the backup, so it is still the server they
enrolled with. People's sessions on the machines are untouched by any of
this: a session made after the backup is no longer known to the server and
is stopped — its files stay on its machine. A backup made by an older version is brought to the current
schema as part of the restore.

Restore refuses to run over an installation that holds anything.

## Upgrading

    git pull
    sh deploy/init.sh        # creates any secret a newer version needs
    docker compose -f deploy/compose.yml up -d --build

(`init.sh` matters: a newer compose file may name a secret file an older
installation does not have, and will not start without it.)

The server applies schema changes when it starts, and they only go forward —
so **it makes a backup first** (`pilottree-pre-migration-…`), and refuses to
start if it cannot. (`PILOTTREE_MIGRATE_WITHOUT_BACKUP=true` overrides that.)
To go back: restore that backup into the older version.

## What to keep safe

- **The backup passphrase** (`deploy/secrets/backup_passphrase`), somewhere
  other than this host.
- **The backups**, somewhere other than this host.
- `deploy/secrets/` — the database password, and the bucket's secret
  access key if there is one.
- On a machine that reads secrets: its age key (`/etc/pilottree/age.key`).
  Without it the encrypted files are noise; with it they are not.

The data directory holds `keys/master.key` (encrypts the authenticator
secrets in the database), `keys/agent-channel.key` (what agents know the
server by) and `keys/signing.key` (signs agent programs). They are in every
backup; that is why a backup is always encrypted.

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
| `PILOTTREE_TERMINAL_RECHECK_SECONDS` | default `20`: how often an open terminal checks that it may still be open |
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
- Whoever holds the bucket's keys can delete the backups in it. They
  cannot read them.
- The event log is append-only and hash-chained: tampering shows
  (`pt doctor`, or Administration → Events). It does not make the log
  impossible to rewrite for someone who owns the database.
- PilotTree sends nothing anywhere. There is no telemetry.
