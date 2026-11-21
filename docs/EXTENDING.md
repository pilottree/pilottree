# Adding to PilotTree

PilotTree knows no product by name. What kinds of thing hang on the tree,
what can be done to them, and which AI tools sessions run are all added
from outside the core — most of them without changing PilotTree at all.

| You want | It is | Changes PilotTree? |
| --- | --- | --- |
| kinds of node and connection, templates for a way of organising things, rules about which changes are risky | [a content pack](#a-content-pack): one file | no |
| a kind of device or platform PilotTree knows nothing of: finding its things on a machine, doing things to them | [an extension module](#an-extension-module): a program in any language | no |
| another AI tool to run in sessions | [a runtime adapter](#an-adapter-for-another-ai-runtime): a hundred lines of Rust in the agent | yes — a small, well-fenced pull request |
| the agent to notice something else on a machine | [a collector](#something-else-for-the-agent-to-find) in the agent — or a module's discovery, which needs no change | maybe |
| the console in another language | a file in `web/src/locales/` | a pull request |

The first two are where to start. They are installed by an administrator,
carry no permission by being installed, and can be shared as files.

## A content pack

Declarations, and nothing that runs: `packs/web-service.toml` is a
complete one to copy from.

    [pack]
    id = "web-service"          # everything it names begins with this
    name = "A small web service"
    version = "1.0.0"
    format = 1

    [[node_types]]
    key = "web-service.database"
    icon = "database"
    parents = ["server", "folder"]     # what it may hang under

    [[edge_types]]
    key = "web-service.reads"

    [[risk_rules]]                     # a change to these paths is marked "schema"
    name = "schema"
    patterns = ["**/prisma/**", "*.prisma"]

    [[templates]]                      # nodes someone can make in one go, under a node
    key = "service-with-database"
    …

A template may carry a node's manual page, things for the memory, and the
commands it is deployed with — which is why whoever installs a pack is
shown all of it first, and why applying a template asks for the same
permission as making those nodes by hand. Admin → **Content packs**
reads a pack and says what is wrong with it before it installs anything.

## An extension module

A program that a machine runs for PilotTree. It can add kinds of node,
**find** things of those kinds on the machine, and offer **operations** on
them. `examples/extensions/bench` is a complete one in a hundred lines of
Python, written against nothing but this page.

**What it is.** A directory with `extension.toml` and whatever the
program needs:

    [extension]
    id = "bench"                # its operations are the capabilities ext.bench.<key>
    name = "Bench devices"
    version = "0.1.0"
    format = 1
    api = 1

    [run]
    command = ["python3", "./main.py"]      # ./ is a file of the package

    [resources]                 # shown to whoever installs it; not enforced
    programs = ["python3"]

    [discovery]
    every_minutes = 5

    [[node_types]]
    key = "ext.bench.device"
    parents = ["server"]

    [[operations]]
    key = "flash"
    name = "Write firmware to the device"
    class = "change"            # or "read": an AI held to reading may do those
    ai = true                   # whether an AI may be let do it at all
    risk = ["firmware"]
    reversible = false
    node_types = ["ext.bench.device"]
    timeout_seconds = 120
    [[operations.params]]
    key = "version"
    label = "The firmware version to write"
    kind = "text"               # text, number, boolean, choice
    required = true

**How it is spoken to.** It is started once for each thing asked, as a
Linux user of its own where the machine has such users. It reads **one
line of JSON** from its standard input and writes **lines of JSON** to its
standard output:

    {"log": "…"}        something to show while it works (any number)
    {"result": {…}}     the end: what it came to
    {"error": "…"}      the end: what went wrong

What it is asked is in `method`: to look around (`discover`: it answers
`{"items": […]}`, each with a `key`, a `type`, a `name` and the `attrs` to
keep on its node), or to do one of its operations to one node (`operate`:
it is given the `operation`, the `node` — its name, type and attributes —
and the `params`, and answers a `summary` and an `output`). `pt ext test`
shows the exact line for each. **It decides no permission**: what reaches it was
asked for by someone entitled, approved where the node's policy says so,
and is on record. It should check its own input all the same — the node's
attributes are what someone typed.

**Making and signing it.** No server is needed:

    pt ext new my-module            # a description and a program to fill in
    pt ext test my-module --discover          # start it as a machine would, and show what it says
    pt ext test my-module flash --params '{"version":"1.5.0"}' --attrs '{"device":"sensor-1"}'
    pt ext pack my-module           # check it; make my-module-0.1.0.tar.gz
    pt ext keygen publisher.key     # once: your key; prints its public half
    pt ext sign my-module-0.1.0.tar.gz --key publisher.key

(`pt` is in the server's image: `docker run --rm -v "$PWD:/w" -w /w
--entrypoint pt <the image> ext …`.)

**Who will run it.** A machine runs your module only if whoever looks
after that machine put your public key in its `agent.toml`. That is a
person deciding to trust you with a program on their machine — say what
the module needs and does, plainly, in its description. `docs/INSTALL.md`
(Extension modules) is what they will read.

**Sharing it.** As the two files (the package and its `.sig`), or through
an index: a JSON file at an address that lists packages and where each is
fetched from (`docs/INSTALL.md` has the format). An index is believed for
nothing but where to look; the signature is what counts.

**What a module cannot do yet**: run on the server; stay running; show
panels of its own in the console.

## An adapter for another AI runtime

Everything PilotTree knows about one AI tool is in one place,
`agent/src/sessions/runtime.rs`: an implementation of the `Adapter` trait.
The server never learns the tool's name — it knows a runtime by the key
and the name a machine reports.

The stand-in runtime (`Fake`, at the end of that file) is the smallest
complete adapter, and the one to read first. What an adapter says:

| | |
| --- | --- |
| `key`, `name` | what a machine lists under `runtimes`, and what people are shown |
| `plan` | the command that starts a new conversation, the one that takes it up again, and the files to put in place first — where the tool is told to run `pt-agent hook …` when something happens, and to offer PilotTree's tools (`pt-agent mcp`) |
| `heard` | what the tool hands those commands — an instruction arrived, a tool was used, the turn ended — as PilotTree's own events |
| `tool_class`, `tool_asked`, `tool_answer` | which of the tool's own tools run commands or change files; how it asks before using one; and how it wants to be answered *allow*, *ask the person*, *deny* |
| `reports_state`, `interrupt`, `takes_instructions`, `told_at_start` | whether it says when it works and when it waits, which keys stop it, whether a line can be typed into it for its person, how it is told what the project remembers |

Three rules, because this is where an AI is held to a policy:

1. **Read the tool's current documentation, and say in a comment which
   page and when.** Hooks and flags change between versions; an adapter
   written from memory holds nothing.
2. **Know what the tool does when a hook says nothing or fails.** If it
   goes on, the adapter must never leave "ask" unanswered. (Codex's hooks
   cannot ask at all: its adapter lets the tool itself ask its person and
   only ever answers *deny* — `docs/decisions/0016`.)
3. **A test for every answer** (`agent/src/sessions/runtime.rs` has them
   for each adapter), and a stand-in that behaves as the documentation
   says, for the walk-through (`e2e/codex-standin.py`).

An adapter is a change to the agent, reviewed as one
(`CONTRIBUTING.md`).

## Something else for the agent to find

What an agent reports about its machine is collected in
`agent/src/inventory/`: one file for each thing looked at — containers
(through the runtime's socket), services (`systemctl`), what a reverse
proxy passes where (its configuration files), listening ports, watched
files. Each returns plain data; the server decides what becomes a
suggestion under **Found**.

Before adding one: can it be a module's `discover` instead? That needs no
change to PilotTree, and is the right place for anything specific to one
product. A collector in the agent is for what nearly every machine has.
If it is: read only, as the agent's own user, behind a setting in
`agent.toml` that is off until the machine's owner turns it on, with
every text bounded in length — the server keeps a bounded amount of
whatever an agent says.
