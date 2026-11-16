# PilotTree

One console for a whole project: AI development sessions, the servers they
run on, third-party services and the team's day-to-day work, all hanging on
one tree, with every action — a person's or an AI's — going through one
permission system.

**Status: pre-alpha.** The first milestone (M0) is built: sign-in with a
second step, the tree, grants with expiry, AI policies, the simulation
("what may this person or their AI do here, and why"), the audit trail, and a
web console in English and Traditional Chinese. There are no agents, AI
sessions or remote operations yet.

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
| `server/` | the API and the `pt` command |
| `web/` | the console |
| `deploy/` | the image, the compose file |
| `e2e/` | the browser walk-through |

## Licence

MIT. PilotTree is not affiliated with Anthropic, OpenAI or any other AI
vendor, and ships no AI tool: you install and sign in to your own.
