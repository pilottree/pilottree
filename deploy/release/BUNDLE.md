# PilotTree @VERSION@

The files an installation is made from. They came out of a signed release:
`install.sh` checked them, or you did (docs/RELEASING.md in the repository
says how). PilotTree's images are named here by their digests.

| | |
| --- | --- |
| `compose.yml`, `init.sh`, `.env.example` | the server and its database |
| `demo/compose.yml` | a demonstration: made-up people, a stand-in machine, nothing of yours |
| `agent/compose.yml` | the agent as a container, for a machine where nothing is to be installed |
| `update/` | what brings this installation to the next release: `update.sh`, where it asks, and the release key it checks the answer with |
| `browser/` | what the image of people's own browsers is built from, on the machine that runs them |
| `THIRD-PARTY-NOTICES.txt`, `LICENSE` | what PilotTree is made of, and under which licences |

## To look around first

    docker compose -f demo/compose.yml up

and open <http://localhost:8080>. Anyone who can reach a demonstration is
let in as anyone: it listens on this computer only. `docker compose -f
demo/compose.yml down -v` ends it.

## To install

    sh init.sh                 # once: creates secrets/ — and the passphrase backups are encrypted with
    cp .env.example .env       # then set PILOTTREE_PUBLIC_URL to the address people will open
    docker compose up -d
    docker compose logs server # the one-time code for the first administrator

Copy `secrets/backup_passphrase` somewhere else now: a backup cannot be
opened without it. The rest — a reverse proxy, agents, sessions, what you
are trusting — is in the installation guide, `docs/INSTALL.md` in the
repository at this version's tag.

## To upgrade

    sh update/update.sh now

fetches the newest release, checks it against the release key in
`update/` — the one this release was checked with — and starts it;
`sh update/update.sh check` only says which release is the newest.
`sudo sh update/update.sh enable` lets the console ask for either (Admin
→ Health). `secrets/` and `.env` are yours and are left alone. The server
backs itself up before it changes its database. `CHANGELOG.md` in the
repository says what else a version asks of you.
