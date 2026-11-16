# Installing PilotTree

**Pre-alpha.** This installs the M0 server: sign-in, the tree, grants, the
simulation and the audit trail. There are no agents, sessions or remote
operations yet, and the schema may still change without an upgrade path.

## What you need

- A Linux host with Docker and the compose plugin.
- About 4 GB of memory free while the image builds (Rust), 1 GB to run.
- A reverse proxy with TLS in front, for anything beyond a first look.

## Install

    git clone <this repository> pilottree && cd pilottree
    sh deploy/init.sh                    # creates deploy/secrets/ (the database password)
    cp deploy/.env.example deploy/.env   # then edit PILOTTREE_PUBLIC_URL
    docker compose -f deploy/compose.yml up -d --build

`PILOTTREE_PUBLIC_URL` is the address people will open, exactly: sign-in
cookies and invitation links depend on it. With `https://` the session cookie
is marked `Secure`; plain `http://localhost:8080` works for trying it out on
the host itself.

The server listens on `127.0.0.1:8080` only (`PILOTTREE_BIND`). Point your
reverse proxy at it, and set `PILOTTREE_TRUST_FORWARDED_FOR=true` if the
proxy sets `X-Forwarded-For`, so that the audit trail shows real addresses.

## First start

The server prints a one-time setup code, valid for 30 minutes:

    docker compose -f deploy/compose.yml logs server

Open the public address, enter the code, and create the first administrator.
You are asked to set up an authenticator app at once — there is no way in
without a second step — and shown ten recovery codes, once.

That first account both administers the platform (accounts, sign-in,
settings) and owns the project (the tree and who may do what on it). The two
can be given to different people afterwards; neither implies the other.

If the code expired before you used it:

    docker compose -f deploy/compose.yml exec server pt admin recover

## Day to day

| | |
| --- | --- |
| Check an installation | `docker compose -f deploy/compose.yml exec server pt doctor` |
| Nobody can sign in any more | `… exec server pt admin recover` prints a code that creates a new platform administrator. Every administrator is told. |
| Logs | `docker compose -f deploy/compose.yml logs -f server` |
| Health, for a monitor | `GET /healthz` (process), `GET /readyz` (database), `GET /metrics` |
| The API | `GET /api/v1/openapi.json` lists every route and who may call it |

## What to keep safe

Everything PilotTree keeps is in two Docker volumes and one directory:

- `pilottree_db` — the database.
- `pilottree_data` — the data directory. It holds `keys/master.key`, which
  encrypts the authenticator secrets in the database. **Without it, nobody's
  second step works after a restore.**
- `deploy/secrets/` — the database password.

`pt backup` and `pt restore` arrive with M1. Until then, stop the stack and
copy the two volumes and the directory together.

## Upgrading

    git pull
    docker compose -f deploy/compose.yml up -d --build

The server applies schema migrations when it starts. Migrations only go
forward; before 1.0, take a copy first.

## Configuration

Read from the environment at start; the server refuses to start and lists
everything that is wrong.

| Variable | |
| --- | --- |
| `PILOTTREE_PUBLIC_URL` | required — the origin people open |
| `PILOTTREE_DATABASE_URL` or `…_FILE` | required — the compose file passes the URL as a file |
| `PILOTTREE_DATA_DIR` | default `/data` |
| `PILOTTREE_LISTEN` | default `0.0.0.0:8080` (inside the container) |
| `PILOTTREE_WEB_DIR` | the built console; set in the image |
| `PILOTTREE_TRUST_FORWARDED_FOR` | default `false` |

## What you are trusting

- Whoever has root on this host can read the database, the master key and
  therefore everything PilotTree knows.
- The event log is append-only and hash-chained: tampering shows
  (`pt doctor`, or Administration → Events). It does not make the log
  impossible to rewrite for someone who owns the database.
- PilotTree sends nothing anywhere. There is no telemetry.
