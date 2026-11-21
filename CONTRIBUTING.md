# Contributing

Thank you for looking. This says how to build PilotTree, what a change has
to pass, and which parts of the code are changed more carefully than the
rest.

## Building and checking

The host needs Docker and `make`, nothing else: every tool runs in a
container.

    make tools    # once: builds the tools image
    make check    # format, lint, licences and advisories, tests, console
    make demo     # the whole thing running, with made-up people and a stand-in machine

`make check` is what every change must pass, and what runs on every pull
request. `make e2e` installs from scratch and walks through everything in a
real browser; it takes most of an hour, and a pull request is not expected
to have run it — say so if you did.

A change to what the console shows comes with its text in **both** locale
files (`web/src/locales/`): `make check` fails otherwise.

## What a change looks like

- **One thing per pull request**, with a description of why. The commit
  messages in the history show the style: what changed and what for, in
  plain sentences.
- **Signed off.** Every commit carries `Signed-off-by:` (`git commit -s`):
  the [Developer Certificate of Origin](https://developercertificate.org/),
  by which you say the change is yours to give under the project's licence
  (MIT). There is no other agreement to sign.
- **A test that fails without it.** For a fix, the test that would have
  caught it; for a rule, a test of the case it refuses.
- **English** in code, comments, commit messages and documents.
- **No environment in source**: no domain, address, account or service
  name; no secret, even a made-up one that looks real, in code, tests or
  logs.
- **No product's name in the core.** Support for a kind of service is a
  registration — a content pack or an extension module — never a branch in
  the server (`docs/EXTENDING.md`).
- `unsafe` is forbidden, and a new dependency's licence must be compatible
  with MIT (`make deny` checks both).

## The parts that are changed carefully

A mistake in these is a hole in the permission system, or something that
cannot be changed once people have installed agents. A pull request that
touches them is reviewed by a maintainer who owns that part
(`.github/CODEOWNERS`), needs a test that fails without the change, and
says in its description what a wrong version of it would have allowed.

| | |
| --- | --- |
| `core/src/authz/` | the one place where "may this person, or their AI, do this here" is decided |
| `agent/src/ops.rs`, `agent/src/extensions.rs`, `agent/src/update.rs`, `agent/src/helper.rs` | what a machine checks before it does what a server asks |
| `agent/src/sessions/workspace.rs` | what a machine does to a repository when asked |
| `proto/` | what servers and agents say to each other: a field may be added, a meaning may not change |
| `server/src/demo.rs` | the one way in without a password — which must exist nowhere but in a demonstration |

`core` and `proto` do no I/O: no database, no network, no clock. What a
decision depends on is passed in.

## Decisions

What shapes the code is written down: `docs/SPEC.md` is the design
(Traditional Chinese), `docs/decisions/` what was decided since (English),
and where they disagree the decision wins. A change of direction is a new
decision record in the same pull request, not a surprise in the code.

## Where to start

- **A kind of service PilotTree does not know**: a content pack (a file) or
  an extension module (a program in any language) — neither changes the
  core. `docs/EXTENDING.md`, and `examples/extensions/bench`.
- **A translation**: a locale file in `web/src/locales/`.
- Issues labelled `good first issue`.

Security problems: not in an issue — see [`SECURITY.md`](SECURITY.md).
How people here treat each other: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
