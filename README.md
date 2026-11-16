# PilotTree

One console for a whole project: AI development sessions, the servers they
run on, third-party services and the team's day-to-day work, all hanging on
one tree, with every action — a person's or an AI's — going through one
permission system.

**Status: pre-alpha.** Nothing here is usable yet. The design is in
[`docs/SPEC.md`](docs/SPEC.md) (Traditional Chinese); the decisions made since
are in [`docs/decisions/`](docs/decisions/).

## Development

The host needs Docker and `make`, nothing else.

    make tools    # build the tools image (once)
    make check    # format, lint, licences and advisories, tests
    make help     # the other targets

## Licence

MIT. PilotTree is not affiliated with Anthropic, OpenAI or any other AI
vendor, and ships no AI tool: you install and sign in to your own.
