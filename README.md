# PilotTree

One console for a whole project: AI development sessions, the servers they
run on, third-party services and the team's day-to-day work, all hanging on
one tree, with every action — a person's or an AI's — going through one
permission system.

**Status: pre-alpha.** Three milestones are built. M0: sign-in with a second
step (authenticator app or passkey), the tree, grants with expiry, AI
policies, the simulation ("what may this person or their AI do here, and
why"), the audit trail, and a web console in English and Traditional Chinese.
M1: agents — one program on each machine that reports what is on it and does
nothing else unless the machine itself allows it — their careful update, and
backup and restore. M2: sessions — a person's AI runtime on a machine, as a
Linux user of their own, with a terminal in the console, that comes back
when the machine restarts — the secrets a session is given, and one's own
page of what is waiting. An AI cannot yet act on other machines through
PilotTree, and nothing waits for an approval: that is M3.

- [`docs/INSTALL.md`](docs/INSTALL.md) — install it with Docker.
- [`docs/SPEC.md`](docs/SPEC.md) — the design (Traditional Chinese).
- [`docs/decisions/`](docs/decisions/) — what was decided since, in English.
  Where they disagree with the design, the decisions win.

## Development

The host needs Docker and `make`, nothing else.

    make tools    # build the tools image (once)
    make check    # format, lint, licences and advisories, tests, console
    make e2e      # install from scratch and walk through it in a browser
    make help     # the other targets

| | |
| --- | --- |
| `core/` | the authorization decision and the registry — pure, no I/O |
| `proto/` | what the server and its agents say to each other, and the encrypted channel — no I/O |
| `agent/` | `pt-agent`, the program on each managed machine |
| `server/` | the API and the `pt` command |
| `web/` | the console |
| `deploy/` | the images, the compose files |
| `e2e/` | the browser walk-through |

## Licence

MIT. PilotTree is not affiliated with Anthropic, OpenAI or any other AI
vendor, and ships no AI tool: you install and sign in to your own.
