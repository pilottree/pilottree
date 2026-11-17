# Installing PilotTree

**Pre-alpha.** This installs the server (sign-in, the tree, grants, the
simulation, the audit trail) and the agents that report what is on each
machine. There are no AI sessions or remote operations yet, and the schema
may still change — a backup is made before every change to it.

- [The server](#the-server)
- [Agents](#agents)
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
disks, listening ports, containers and services. That is all it does:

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
service, enrols and starts. Two choices, both off unless you ask:

| | |
| --- | --- |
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

### Restore

Into an installation that holds nothing — a new host, or this one with its
volumes removed. With the same `deploy/secrets/` (or at least the backup
passphrase) in place:

    docker compose -f deploy/compose.yml up -d db
    docker compose -f deploy/compose.yml run --rm -v /path/to/backups:/restore:ro \
        server restore /restore/pilottree-manual-20260101T000000Z.tar.gz.age
    docker compose -f deploy/compose.yml up -d

Afterwards everyone signs in again (sessions are not carried over), with the
password and second step they had. Agents reconnect by themselves: the
server's keys came back with the backup, so it is still the server they
enrolled with. A backup made by an older version is brought to the current
schema as part of the restore.

Restore refuses to run over an installation that holds anything.

## Upgrading

    git pull
    sh deploy/init.sh        # creates any secret a newer version needs
    docker compose -f deploy/compose.yml up -d --build

The server applies schema changes when it starts, and they only go forward —
so **it makes a backup first** (`pilottree-pre-migration-…`), and refuses to
start if it cannot. (`PILOTTREE_MIGRATE_WITHOUT_BACKUP=true` overrides that.)
To go back: restore that backup into the older version.

## What to keep safe

- **The backup passphrase** (`deploy/secrets/backup_passphrase`), somewhere
  other than this host.
- **The backups**, somewhere other than this host.
- `deploy/secrets/` — the database password.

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
| `PILOTTREE_MIGRATE_WITHOUT_BACKUP` | default `false` |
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
- The event log is append-only and hash-chained: tampering shows
  (`pt doctor`, or Administration → Events). It does not make the log
  impossible to rewrite for someone who owns the database.
- PilotTree sends nothing anywhere. There is no telemetry.
