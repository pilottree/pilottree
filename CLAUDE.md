# PilotTree — working rules

- **Read `docs/SPEC.md` first**, then `docs/decisions/`. Where they disagree,
  the decision record wins. Where the code would have to disagree with both,
  stop and ask; do not change direction on your own.
- **One milestone at a time** (SPEC §13). When its acceptance conditions are
  met, stop and report.
- **Every decision that shapes the code gets a short record** in
  `docs/decisions/`, numbered, in English.

## The environment

Nothing is installed on the host and nothing will be: `make check`,
`make test`, `make shell` run in the tools container
(`deploy/dev/compose.yml`), capped at 4 CPUs and 6 GB because the machine also
builds other projects. Deployment is Docker too. `make e2e` makes a release
of what is here — built, signed with a key made for the run, pushed to a
registry of its own — installs from it as a stranger would, and walks
through everything in a real browser, with machines running agents — one
of them a container with a real init, where five
people's sessions run as five Linux users, an AI's command waits for a
person, the emergency stop is pulled, a deployment is rolled back, a turn
is recorded and undone, a delivery is merged, an extension module is
installed and used, a task runs by itself, an agent refuses a program its
release did not sign, and a demonstration is looked around in. It takes
about an hour — most of it building the images — and starts a privileged
container for that machine. `E2E_KEEP=1` leaves it all running;
`E2E_FROM=<step>` and `E2E_ONLY=<step>` go back to a step of what was left
(`sh e2e/run.sh steps` names them); `sh e2e/run.sh down` takes it down.

## Rules

1. **Authorization is decided in one place**, `core/src/authz`. Every API
   route and every tool given to an AI goes through it; nothing re-implements
   a rule. A change there needs a person's review, and a test that fails
   without it.
   The other half of that boundary is `agent/src/ops.rs`: what a machine
   checks before it acts on a ticket. A change there needs the same. So
   does what a machine does to a repository when the server asks
   (`agent/src/sessions/workspace.rs`: undoing a turn, a delivery), and
   what a machine checks before it takes or runs an extension module
   (`agent/src/extensions.rs`), whose signature it takes over a newer
   agent program (`agent/src/update.rs`), and the one part that runs as
   root (`agent/src/helper.rs`, and how `agent/src/exec.rs` becomes
   another user: never by a name found along a `PATH`, never with an
   environment anyone chose).
   And the one way in without a password, `server/src/demo.rs`: it must
   exist nowhere but in a demonstration.
2. **`core` stays pure**: no database, no network, no clock. What a decision
   depends on is passed in.
   So does `proto`, what the server and its agents say to each other. It is
   hard to change once someone has installed an agent: a message or a field
   may be added (both sides ignore what they do not know); a changed meaning
   takes a new protocol number. A change there needs a person's review too.
3. **No environment in source**: no domain, address, account or service name.
   No secret in code, test data or logs.
4. **No product's name in the core**: node types, edge types, capabilities and
   event types are rows in registry tables, and support for "a kind of
   service" is a registration, never a branch (SPEC §18). Tables, APIs and
   interface text say "AI runtime", not a vendor's name.
5. **Interface text lives in the locale files** (Traditional Chinese and
   English).
6. **English** in code, comments, commit messages and these documents.
7. **Look it up, do not remember it**: before using an AI tool's hooks, flags,
   permission settings or MCP configuration, read its current documentation.
8. **The history is public from the first commit**: no secret, internal
   domain or customer name ever enters it. Commits are signed off (`git
   commit -s`, DCO).
9. `unsafe` is forbidden. A dependency's licence must be compatible with MIT
   (`make deny`).
10. At the end of a milestone, update the installation guide and install from
    scratch on a clean environment.
11. **A document says what the code does**, no more: "every", "never" and
    "cannot" in `docs/THREAT-MODEL.md`, `docs/INSTALL.md` and `README.md`
    are claims someone will rely on. What is not defended is written down
    as plainly as what is (`docs/THREAT-MODEL.md`), and what a review
    found and left is in `docs/SECURITY-REVIEW.md`.
12. **The release key never enters the repository, a build's layers or a
    log**, and nothing is signed with it that was not reviewed
    (`docs/RELEASING.md`). `PILOTTREE_RELEASE_SIGNER` is its public half;
    the key itself is never in the environment of anything that compiles.
