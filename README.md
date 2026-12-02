# PilotTree

One console for a whole project: the AI sessions people work in, the
machines those run on, the services on them and the team's day-to-day
work, all hanging on one tree — with everything a person or an AI does
going through one permission system and onto one record.

![The home page of the demonstration: what waits for a decision](docs/images/home.png)

**Status: before 1.0, and it says so loudly.** Everything below is built,
and was walked through end to end — installed from scratch, in a real
browser, against real agents — before it was called done. It has not been used in
earnest by anyone but its authors; it has not been reviewed by anyone
outside; and the adapters for real AI tools (Claude Code, Codex) are
written from those tools' documentation and checked with stand-ins, not
yet against the tools themselves. PilotTree lets an AI run commands on
machines you care about: read [what it defends against, and what it does
not](docs/THREAT-MODEL.md) before you let it near one.

## Look around in five minutes

You need Docker. Nothing else — no machine of yours, no AI account.

    curl -fsSLO https://github.com/pilottree/pilottree/releases/latest/download/install.sh
    sh install.sh                      # checks the release's signature, unpacks ./pilottree
    cd pilottree
    docker compose -f demo/compose.yml up

Open <http://localhost:8080> and choose who to be. It is a made-up shop
with three made-up people, a stand-in machine and a stand-in for the AI:
a session has done some work, a delivery waits to be reviewed, and an AI
is waiting for someone's yes before it touches staging. Be the owner and
decide; be the developer, open a session's terminal and type `help`.

Anyone who can reach a demonstration can be anyone in it: it listens on
your computer only. `docker compose -f demo/compose.yml down -v` ends it.

(From a checkout instead: `make demo` — it builds the images first, which
takes a while.)

## What it does

- **A tree, and who may do what on it.** Projects, environments, machines,
  services, repositories — and grants on them, to people and roles, with
  an end. *What may this person, or their AI, do here, and why?* is a
  page.
- **Sessions.** A person's own AI tool running on a machine, as a Linux
  user of their own, with a terminal in the console. It comes back when
  the machine restarts.
- **An AI held to a policy.** On every node: off, read, ask first, or
  full. Where it says *ask first*, what the AI wants waits in a queue
  with what led up to it, for a person who is not the one who asked. One
  button stops every AI.
- **Machines that protect themselves.** One small agent on each. It
  connects out, opens no port, and does only what a file on that machine
  allows — whatever the server asks. As installed it only reports.
- **A timeline.** Every turn of every session: what was asked, what the
  AI did, what changed — each a commit on the session's branch, and each
  can be undone.
- **Deliveries.** A session's work, checked on its machine, reviewed by
  someone else, merged. Then deployed, with a check, a rollback, and
  periods in which nothing is.
- **A shared memory.** What one session learned, the next is told —
  after a person approved it, and never across a permission.
- **A map.** What the agents find on their machines, where that differs
  from what you said is there, and what changed that nobody here changed.
- **Yours to extend.** Kinds of node and whole ways of organising things
  as files (content packs); support for a device or a platform as a
  signed program in any language (extension modules). The core knows no
  product by name.

English and Traditional Chinese. No telemetry: PilotTree sends nothing
anywhere by itself. (It looks for a newer release when an administrator
asks it to, and at no other time.)

## Install it

[`docs/INSTALL.md`](docs/INSTALL.md): the server with Docker, then an
agent on each machine — which starts by only reporting, and does more
only where that machine's own configuration says so.

Releases are signed. The key's public half is

    yJfK2IdWMGHZHAya4TRDXe51ZWMutjXAJHjjtV4PjKc

(the same as in [`deploy/release/release-key.pub`](deploy/release/), and
what `pt-agent status` prints); `install.sh` checks every release against
it, and [`docs/RELEASING.md`](docs/RELEASING.md)
says how to check one by hand. The script carries the key it checks
with: if you doubt where your copy came from, compare that key with the
one in this repository.

## Read more

| | |
| --- | --- |
| [`docs/INSTALL.md`](docs/INSTALL.md) | installing, configuring, upgrading, backing up |
| [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | what is protected, from whom, and what is not |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | how it is put together |
| [`docs/EXTENDING.md`](docs/EXTENDING.md) | content packs, extension modules, adapters for other AI tools |
| [`docs/API.md`](docs/API.md) | using the API |
| [`docs/SPEC.md`](docs/SPEC.md), [`docs/decisions/`](docs/decisions/) | the design (Traditional Chinese) and what was decided since (English); where they disagree, the decisions win |
| [`CHANGELOG.md`](CHANGELOG.md), [`ROADMAP.md`](ROADMAP.md) | what changed, and where this is going |
| [`CONTRIBUTING.md`](CONTRIBUTING.md), [`GOVERNANCE.md`](GOVERNANCE.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | taking part |
| [`SECURITY.md`](SECURITY.md) | reporting a vulnerability — in private |

## Development

The host needs Docker and `make`, nothing else.

    make tools    # build the tools image (once)
    make check    # format, lint, licences and advisories, tests, console
    make demo     # a demonstration, built from this checkout
    make e2e      # install from a release made on the spot and walk through everything in a browser
    make help     # the other targets

| | |
| --- | --- |
| `core/` | the authorization decision and the registry — pure, no I/O |
| `proto/` | what the server and its agents say to each other, and the encrypted channel — no I/O |
| `agent/` | `pt-agent`, the program on each managed machine |
| `server/` | the API and the `pt` command |
| `release/` | `pt-release`: what making a release needs |
| `web/` | the console |
| `deploy/` | the images, the compose files, the demonstration, the release scripts |
| `e2e/` | the browser walk-through |
| `examples/`, `packs/` | an extension module and a content pack to copy from |

## Licence and what this is not

MIT ([`LICENSE`](LICENSE)). Each release lists what it is made of and
under which licences (`THIRD-PARTY-NOTICES.txt`, and a CycloneDX bill of
materials).

PilotTree is not affiliated with Anthropic, OpenAI, Radicle or any other
company or project it works with or is named like. It ships no AI tool
and signs in to none: a machine fetches one from its maker only when
whoever looks after it says so, and each person signs in to it as
themselves.

It lets an AI act on real machines. The licence says there is no
warranty; this says it again in plain words: **what an AI does through
PilotTree with the permissions you gave it is yours to answer for.** Start
with *ask first*.
