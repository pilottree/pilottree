# 0011 — M3: operations, tickets, approvals, the emergency stop, deployments

2026-11-17 · made while building M3 · confirmed by the owner 2026-11-18

**Owner:** the three parts marked Review are accepted as written — the
rules in the core, what a machine checks, the protocol additions. So is
handing a deployment's commands the secrets at and above its node on
`deploy.script` alone, and that after the upgrade a session's AI asks
first where the policy says so.

SPEC §13 gives M3 one line: operation tickets, MCP tools, the approval
queue (with context), the four AI policies, the emergency stop, operation
locks, deployment scripts with rollback, and promotion through the
environments. Its acceptance: an AI's command on a node that says "ask
first" stops and waits for a person; on a node that says "full" it runs at
once; all of it is recorded; an operation beyond a machine's own limits is
refused by the machine's agent; the emergency stop takes effect at once.

Three parts need the owner's eyes more than the rest, and are marked
**Review**: the rules in `core/src/authz` (commands, approving, the stop,
a session's AI), what was added to the protocol (`proto/`), and what a
machine checks before it acts on a ticket.

## One path

A person and an AI reach a machine the same way (SPEC §8): ask the server;
the core decides — allow, ask a person first, or no; where a person must
be asked, wait; then the server sends the machine a signed ticket; the
machine checks it against its own configuration and acts; what came of it
is kept. A row is kept for every request whatever became of it — refused,
waiting, denied, lapsed, done — and events say who, where and what.

What a program printed and what a file held are kept beside the database
(`operations/` in the data directory), never in the event log (decision
0003). They are shown to whoever asked and to whoever may read the node's
history (`audit.read`).

## Who may do what — **Review**

`core/src/authz/command.rs` and `operation.rs`, tests in
`core/tests/authz_operation.rs`.

- **An operation is a capability on a node**: `read` (a file, a log),
  `write` (a file), `exec` (a program), `service.control`, `deploy.script`.
  For a person the grants decide; for an AI the strictest of its owner's
  grants, the node's AI policy and any limit on the AI itself — as decision
  0002 already said. Nothing new decides a permission.
- **Rules about commands** are exceptions on a node and below. *Deny* and
  *ask first* narrow, for everyone. *Allow* does one thing: it excuses an
  AI from the node's policy of asking first, for that command exactly —
  never a person, never more than the AI's owner may do, never a denial.
  The nearest node with a matching rule decides; there, the strictest.
  - A command is a list of arguments and a pattern is matched against the
    list. A rule about `docker` says nothing about `sh -c "docker …"`: an
    excuse cannot be reached that way, and a denial cannot be relied on
    against someone who may run a shell. **It is a guard rail, not a
    wall**; the wall is the machine's own configuration.
  - An excuse is for the program exactly as the rule names it: `./docker`
    is not `docker`. A rule that narrows also matches the program by name
    wherever it lies.
  - Set by whoever sets the node's AI policy (`grant.manage`).
- **Approving** takes `approval.decide` on the node, and:
  - nobody approves their own request;
  - the owner of an AI approves what their AI asks **only where they could
    have done it themselves outright** — where the asking is the node's AI
    policy and not a limit on the owner. Otherwise the AI's request needs
    someone else, exactly as its owner's would;
  - what is no longer allowed at all cannot be approved;
  - an AI approves nothing, and nothing is approved with an API token.
- **"Approve the rest in this session"** covers what that session's AI
  asks next under the same capability on the same node. It holds only
  while whoever gave it may still approve, ends with the session or after
  a time (eight hours unless changed), and can be taken back.
- **The emergency stop**: any person who can see a node may stop every AI
  on it and below — stopping only narrows. Lifting it is for whoever
  manages the node (`grant.manage`), with identity confirmed. A script may
  set one with an API token that covers the node; none lifts one.
- **Inside a session**, the AI's shell on the session's machine is
  `session.manage` decided *for the AI* on the machine's node, and its
  changes to files the same on the node the session is about. So the AI
  policy of a production machine governs the AI in a session on it, and
  an emergency stop there stops it — what the owner asked for when
  allowing sessions on production machines (decision 0010).

## What a machine checks — **Review**

`agent/src/ops.rs`. A machine protects itself from its server. Before
anything is done, in this order:

1. The ticket is signed by the key the machine was told at its first
   welcome. A server that later names another key is not believed; the
   agent must be enrolled again.
2. It is for this agent and good now. A ticket is good for two minutes by
   the server's clock, measured from what the server said its time was at
   the welcome — so a machine whose clock is off still works.
3. It has not been acted on before. Ids are remembered across restarts
   until an hour after their ticket ran out. Asked again for what is done,
   the machine says again how it ended and does nothing twice.
4. Every part of what it asks is well formed: an absolute path with no
   `..`, a service's name that cannot be an option, and so on.
5. The machine's own `[exec]` configuration allows it: the capability;
   that the capability covers this kind of action (a ticket that says
   "read" and carries a program is not run); the program, if the machine
   lists programs; the path, with links followed; how long; and **how
   much an AI may do here at all** — off, read, only with a person's
   approval named on the ticket, or whatever the ticket allows.
6. No stop set on the machine covers it.
7. Nothing else holding the same lock is running there.

As installed (`pt-agent install --exec`) a machine reads files below
`/var/log` and nothing else. Everything is done as the agent's own user,
with nothing of the agent's environment; what that user can reach — a
directory it owns, a group, a polkit rule for one unit — is the machine
administrator's to give, and is the rest of the limit. **The agent's
service keeps `NoNewPrivileges`**: nothing it runs can become anyone else,
so `sudo` is of no use and no setuid program helps a command an AI
composed. What `--exec` gives up is the service's read-only view of the
system, without which nothing could be written or deployed. A program is run in a process group of its own and the
whole group is killed on a timeout or a cancel.

**What the checks are worth.** Whoever controls the server holds the key
tickets are signed with, so a stolen server can issue tickets — and name
an approver on them. What it cannot do is get past a machine's own
configuration: a capability, a program or a path the machine does not
list. That is the boundary SPEC §4 asks for ("the server cannot hand out
more than the machine's cap"), and it is why the configuration is a file
on the machine that the server cannot change.

## Added to the protocol — **Review**

All within protocol 1: a side that knows none of it ignores it.

- `operation.rs`: `Ticket`, `Action` (`exec`, `read_file`, `write_file`,
  `service`, `logs`), `OpResult`, `ExecLimits`, `SessionPolicy`. The
  server signs the very text of a ticket, under a label no other signed
  thing uses.
- Down: `operation`, `op_cancel`, `op_ack`, `tool_result`.
- Up: `op_started`, `op_result` (sent again after every reconnection until
  acknowledged), `local_halt`, `tool_call`, `tool_cancel`.
- `welcome.ticket_key`, `welcome.server_time`; `hello.limits.exec`;
  `session.policy` — what a session's AI may do on its machine; what a
  machine does not understand of it is not allowed.

## The emergency stop

- **From the console**: "Stop all AI" in the header of every page stops
  the whole project; a node's Operations tab stops that node and below.
  At once: nothing an AI asks for there is allowed; what waits for
  approval is withdrawn; what an AI has running is stopped on its machine
  (the whole process group); the machine of every session it covers is
  told, so the session's AI can use no tool — and what it is doing that
  moment is interrupted where its kind of runtime can be.
- **On a machine**: `pt-agent halt` and `pt-agent resume` — a file. While
  it is there no AI acts on that machine, whatever the server says and
  whether or not the server can be reached (SPEC §21: the last line of
  defence must not depend on the server). The console shows it.
- People are not stopped by either.

## A session's own tools

- Before the runtime uses a tool of its own it runs `pt-agent hook tool`,
  which asks the agent. The agent answers from what the server last said
  the session's AI may do, and from the machine's stop: allow (say
  nothing — PilotTree never widens what the person's own runtime settings
  ask about), ask the person at the terminal, or deny with the reason.
- **A question that cannot be asked blocks the tool.**
- The runtime is offered PilotTree's tools by this same program speaking
  the Model Context Protocol on its standard input and output
  (`pt-agent mcp`). It decides nothing: every call goes to the server
  through the agent, which vouches for which session it is. A call that
  needs approval waits up to twenty minutes and then says "still waiting"
  with the operation's id, rather than fail.
- The tools: `node_list`, `server_exec`, `server_read_file`,
  `server_write_file`, `service_restart`/`start`/`stop`, `service_logs`,
  `deploy_run`, `deploy_rollback`, `deploy_status`, `operation_wait`.

## Deployments

- A node's deployment is **its own commands** — before, deploy, check,
  roll back — written by whoever manages the node, with identity
  confirmed. Each step is an operation like any other.
- Started with `deploy.script`. Where it needs approval, the first step
  waits and the rest follow in the approver's name: a deployment is
  approved once.
- **One at a time** on a node; and nothing else that holds the node (a
  restart) while one runs.
- **In order through the environments**: where the node says so, a version
  goes to it only after it went live on the same thing in the environment
  before — the nodes joined by a "same in another environment" edge.
- **A failure after the change puts back what was live**, with the
  rollback command and the earlier version. A failure of the step before
  changes nothing. "Go back" does the same on purpose.
- **Secrets**: a deployment's commands are handed the secrets defined at
  or above its node — production's included — read by the node's machine.
  Whoever started it never sees them, and they are masked in what the
  commands print (SPEC §21). This needs `deploy.script` and not
  `secret.use`: the commands are the node manager's, not the starter's.

## Not done, and said so

- **Infisical** as a second secrets backend (SPEC §21 says M2 or M3). Not
  built: it needs a running Infisical to be verified against, and nothing
  else in M3 depends on it. SOPS with age remains the one backend.
- Batch operations, deployment groups, freeze windows: SPEC §13 puts them
  in M8 (its table wins over §19).
- Approving from a chat tool, and e-mail. The queue fits a phone.
- "After the session has read outside content, ask a person even where
  the policy is full" (SPEC §21): there is no record yet of what a session
  has read (M4).
- A second person's approval for chosen changes (SPEC §21, "can be set").
- The work item in an approval's context: work items have no interface
  yet (M4).
- Operations run as the agent's own user. A separate user for operations,
  or one per person, would need the helper to take on more; the machine's
  administrator gives the agent's user what it needs instead.

## For an existing installation

- **A session's AI is now held to the AI policy.** The root's policy as
  installed is "ask first", so after this upgrade the AI in a session asks
  the person at its terminal before it runs a command or changes a file.
  Set the policy of the machine and of the repository to "full" for what
  it was before.
- A machine does no operations until its agent is installed with `--exec`
  (or its configuration says so) — and then only what its `[exec]` part
  lists.
- The project's owner already holds `read`, `write`, `exec`,
  `service.control`, `deploy.script` and `approval.decide`: they have been
  registered since M0.

## Not verified

- **The real runtime was never started by this code** — there is no AI
  account on the machine this was built on. The hook before a tool is
  used, its answers, the tools' configuration file and the key that
  interrupts are as the runtime's documentation gave them on 2026-11-17;
  everything around them is exercised with the stand-in runtime, which
  asks the same questions through the same programs. In particular not
  verified: whether "ask" from the hook is honoured in every permission
  mode of the runtime, and whether it asks about a tools server given on
  its command line.
- Podman and ARM machines. Starting and stopping a container is exercised
  against a stand-in for the runtime's socket only; restarting a unit and
  reading its journal are done for real, on the walk-through's machine.
