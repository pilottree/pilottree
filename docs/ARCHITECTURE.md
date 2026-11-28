# How PilotTree is put together

For someone about to read or change the code. The design and its reasons
are in [`SPEC.md`](SPEC.md) (Traditional Chinese) and
[`decisions/`](decisions/); what it defends against is in
[`THREAT-MODEL.md`](THREAT-MODEL.md). This is the map between them and the
source.

## The pieces

    people's browsers ──HTTPS──▶ the server ◀──one outgoing connection── an agent on each machine
          (the console)           │   │
                                  │   └─ PostgreSQL: everything PilotTree knows
                                  └─ a data directory: three keys, and what operations printed

| | | |
| --- | --- | --- |
| `core/` | `pilottree-core` | The authorization decision, the registry's types, the calendar of deployments. **Pure**: no database, no network, no clock — what a decision depends on is passed in. |
| `proto/` | `pilottree-proto` | What a server and an agent say to each other, the encrypted channel they say it over, and everything that is signed: tickets, agent programs, module packages. **Pure** too. |
| `agent/` | `pilottree-agent` → `pt-agent` | The one program on each machine: reports, and — where the machine's own file allows — sessions, operations, browsers, modules. Also the root helper, the commands an AI runtime's hooks run, and the tools a runtime is offered. |
| `server/` | `pilottree-server` → `pt` | The API, everything the console shows, the background work, and the command line (`pt server`, `pt backup`, `pt doctor`, `pt ext …`). |
| `release/` | `pilottree-release` → `pt-release` | What making a release needs and nothing a running installation does. |
| `web/` | | The console: React and TypeScript, built to static files the server serves. |
| `deploy/` | | The images (`Dockerfile`), the compose files, the demonstration, the release scripts. |
| `e2e/` | | The walk-through: installs from a release made on the spot and drives a real browser against real agents. |
| `packs/`, `examples/` | | A content pack; an extension module written against nothing but the documentation. |

Two rules shape the dependency graph. `core` and `proto` depend on nothing
of PilotTree's and do no I/O, so that the same code is driven by the
server, the agent, the tests and a fuzzer. And **no product's name is in
`core` or `server`**: a kind of node, edge, capability or event is a row in
a registry table, put there by the built-in registration, a content pack
or an extension module; the one place that knows a particular AI tool is
`agent/src/sessions/runtime.rs`.

## The tree, and who may do what

Everything hangs on a tree of nodes (`node`, `edge`); a node has a type
from the registry, optionally an environment, optionally an agent.

A **grant** gives a person or a role named capabilities on a node and
below, until an optional end. An **AI policy** on a node says what the AI
working for a person may do there: off, read, ask first, full.

`core/src/authz` turns a *snapshot* — the tree, the grants, the roles, the
policies, the stops — and a question (*who, as a person or as their AI,
which capability, which node*) into allow, deny or needs-approval, with the
reason. It is the only place that does. The server's side of it
(`server/src/authz.rs`) loads snapshots, caches them against a counter
that triggers bump, and makes the one thing every write needs: a `Permit`.
A function that changes anything takes a permit; an event can only be
appended with one; a permit is only made from a decision. So there is no
way to write "just this once" without the question having been asked.

A route is registered with its policy (`server/src/api/mod.rs`): public,
signed in, platform administrator, and whether identity must have been
confirmed lately. The router, `GET /api/v1/openapi.json` and the test that
walks every route as the people it excludes are built from that one table.

## An agent and its server

An agent opens a WebSocket to `/agent/v1` at the address people use, and
inside it a Noise session in which each side proves a key the other
pinned (`proto/src/channel.rs`). Messages are JSON, named by `t`
(`proto/src/message.rs`): a kind or a field a side does not know is
ignored, so both can be added; a changed meaning takes a new protocol
number.

What an agent will do is in `/etc/pilottree/agent.toml` on its machine
(`agent/src/config.rs`). The server is told what the file says (`Limits`)
and plans within it; the agent checks again whatever arrives.

| On the agent | |
| --- | --- |
| `agent.rs`, `link.rs`, `spool.rs` | the connection, reconnecting, and what waits on disk for a server that was away |
| `inventory/` | what is on the machine: load, disks, ports, containers, services, what a reverse proxy passes where, fingerprints of watched files |
| `ops.rs`, `exec.rs` | operations: every check a ticket must pass, then doing it |
| `sessions/` | sessions: starting a runtime in tmux as its person's Linux user (`launch.rs`), the adapters (`runtime.rs`), turns and their commits (`turns.rs`, `workspace.rs`), deliveries, tunnels to what a session serves |
| `helper.rs`, `network.rs` | the one part that runs as root: makes session users and runs programs as them, for the agent's user and nobody else; and, where the machine's file limits what sessions reach on the network, keeps the rules, from the file and never from the agent |
| `browser/` | people's own browsers, as containers |
| `extensions.rs` | extension modules: checking a package's signature against the machine's own list, unpacking it as its own user, running it per request |
| `update.rs` | taking a newer program: whose signature, only forward, on probation |
| `halt.rs` | the machine's own emergency stop |

## The path of an operation

1. A person in the console, or a session's AI through a tool, asks:
   `POST /api/v1/nodes/{id}/operations`, or the tool `server_exec` and its
   kin (`server/src/tools/`).
2. `operations::ask` asks the core. Deny ends it. *Needs approval* puts it
   in the queue with what led up to it; someone else with `approval.decide`
   says yes or no — never the asker, never an AI.
3. The server signs a **ticket** (`proto/src/operation.rs`): what exactly,
   for which agent, good for two minutes, whether an AI asked and who
   approved.
4. The agent checks it (`agent/src/ops.rs`): the signature, the time, that
   it was not acted on before, that every part is well formed, that the
   machine's own `[exec]` allows it, that no stop covers it — then does it
   as its own user and reports how it ended.
5. Every step is an event.

A deployment, a batch, a module's operation and a task that runs by itself
are all this path, entered from different doors.

## A session

A row in `session` says what should exist; the server sends every agent
the whole list for its machine (`Down::Sessions`); the agent makes what is
missing and stops what is no longer wanted. Starting one: the helper makes
the person's Linux user if need be, the agent prepares a working copy on a
branch of the session's own, and starts the runtime the adapter planned,
in tmux, as that user.

The runtime is told to run `pt-agent hook …` when something happens. That
is how PilotTree learns of an instruction, of each tool used and of the
end of a turn (a **turn record**, and a commit on the session's branch),
and how it answers "may I?" before a tool is used — from what the server
last said the session's AI may do. The runtime is offered PilotTree's own
tools by the same program speaking MCP (`pt-agent mcp`); each call goes to
the server as the AI's.

A terminal in the console is a WebSocket to the server, passed through the
agent's channel to tmux.

## The record

`event` is one append-only table: a trigger refuses changes, and each row
carries the hash of the one before. Events about a node are the tree's
audit trail; the rest is the platform's. What was *said* in a turn is not
in an event: it is in the turn's record, which has its own retention.

## What the server does by itself

`server/src/lib.rs::background` runs every few seconds: rolling out agent
updates one machine at a time, noticing agents that are away, backups that
are due, sessions and operations that have waited too long, tasks whose
time has come, batches and group deployments moving on, what is no longer
kept being removed.

## The console

A single-page application (`web/src`): `app.tsx` decides what is shown
from how far signing in has got and from the address; `api.ts` is the one
way it talks to the server; each page is in `pages/`. Every string is in
`locales/en.json` and `locales/zh-TW.json`, and the check fails if one is
missing from either. The server sends a content security policy that lets
the console talk to its own origin and nothing else.

## Adding to it without changing it

[`EXTENDING.md`](EXTENDING.md): a content pack, an extension module, an
adapter for another AI runtime.
