# PilotTree

One console for a whole project: AI development sessions, the servers they
run on, third-party services and the team's day-to-day work, all hanging on
one tree, with every action — a person's or an AI's — going through one
permission system.

**Status: pre-alpha.** Nine milestones are built. M0: sign-in with a second
step (authenticator app or passkey), the tree, grants with expiry, AI
policies, the simulation ("what may this person or their AI do here, and
why"), the audit trail, and a web console in English and Traditional Chinese.
M1: agents — one program on each machine that reports what is on it and does
nothing else unless the machine itself allows it — their careful update, and
backup and restore. M2: sessions — a person's AI runtime on a machine, as a
Linux user of their own, with a terminal in the console, that comes back
when the machine restarts — the secrets a session is given, and one's own
page of what is waiting. M3: operations — a person or a session's AI has
a program run, a file read or a service restarted on a machine, with a
signed ticket the machine checks against its own limits; an AI waits for a
person where a node says so; an emergency stop; and deployments with a
node's own commands, a check and a rollback. M4: the timeline — every
turn of a session's conversation recorded with what it did and committed
on the session's branch, one turn undone, what happened to a node looked
back on — deliveries of a session's work, checked on its machine, approved
by someone else and merged; a preview of what a session serves; and work
items. M5: the shared memory — what one session writes down the next is
told and finds, reviewed first unless the project says otherwise, taken
back when it is wrong, never across a permission — a manual page for
every node, a session's work handed to someone else, a week's report and
release notes from the records, and how long conversations are kept.
M6: the map — what agents find on their machines waits until someone
puts it on the map, the map says where it differs from what is there and
what changed that nobody here changed — alerts from the monitoring you
have, opening incidents; content packs; and the tree as a file. M7:
people's own browsers — one for an account, run on a machine as a
container, shown in the console to its owner and nobody else, stopped
when nobody looks, in which the owner's own sessions may act once let in
— and a client that keeps a list of servers and goes from one to another,
installable as an app. M8: extension modules — programs someone else
wrote, signed, run on a machine only when the machine's own configuration
names their signer, adding kinds of node and operations that are asked
for, approved and kept like any other — a second kind of AI runtime
(Codex) recorded on the same timeline; the same thing done to several
nodes, the first one first; periods and hours in which deployments are
held back, and nodes deployed together; a review sent back to a session's
AI by its owner's word; and tasks that run by themselves as an identity
nobody is behind.

- [`docs/INSTALL.md`](docs/INSTALL.md) — install it with Docker.
- [`docs/SPEC.md`](docs/SPEC.md) — the design (Traditional Chinese).
- [`docs/decisions/`](docs/decisions/) — what was decided since, in English.
  Where they disagree with the design, the decisions win.

## Development

The host needs Docker and `make`, nothing else.

    make tools    # build the tools image (once)
    make check    # format, lint, licences and advisories, tests, console
    make e2e      # install from scratch and walk through it in a browser
    sh e2e/real-browser.sh   # by hand: a person's browser from the real image, end to end
    make help     # the other targets

| | |
| --- | --- |
| `core/` | the authorization decision and the registry — pure, no I/O |
| `proto/` | what the server and its agents say to each other, and the encrypted channel — no I/O |
| `agent/` | `pt-agent`, the program on each managed machine |
| `server/` | the API and the `pt` command |
| `web/` | the console |
| `deploy/` | the images, the compose files; `deploy/browser`, the image a person's browser is made from |
| `e2e/` | the browser walk-through |
| `examples/` | an extension module, written against nothing but what a module is told and answers |

## Licence

MIT. PilotTree is not affiliated with Anthropic, OpenAI or any other AI
vendor, and ships no AI tool: you install and sign in to your own.
