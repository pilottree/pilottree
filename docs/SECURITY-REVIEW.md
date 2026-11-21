# Security review

Two things: what a review before the first release found, and what a
reviewer from outside is asked to look at next.

## The review of November 2026

Three reviewers read the code without having written it, each with one
part and one question — *how is what this claims broken?* — and nothing
else to go by but the threat model and the decision records. They were
instances of an AI model, not people: this is **not** the outside review
`THREAT-MODEL.md` says has not happened. It is recorded because what it
found was real.

| Part | Read |
| --- | --- |
| The permission decision and how the server enforces it | `core/src/authz`, `server/src/authz.rs`, `http.rs`, the route table and the handlers beside it, the tools an AI is given |
| The agent and the protocol | `agent/src` (operations, the root helper, extension modules, updates, sessions), `proto/src` |
| What is new for a release, and the edges that face the network | the demonstration, the release tooling, the server's headers, cookies, previews, webhooks |

### Found and fixed

| | What was wrong | Now |
| --- | --- | --- |
| **critical** | The root helper started the program that changes user by name, with the *target user's* `PATH` — which begins in that user's home — and with whatever variables the caller added. Anyone with a session, an AI in one, or a module's user could have a program of theirs run as root; so could whoever controls a server, through a session's setup. | Found by its whole path in the system's directories; run with a fixed environment; the user's environment handed over after the change of user. |
| high | A node's session setup — a command that runs in other people's sessions, as them — could be set by a token and without identity confirmed. | Confirmed identity, never a token, as for a node's deployment commands. |
| high | An invitation can carry any role, and needed no confirmed identity: a stolen console session could invite itself as owner. | Confirmed identity. |
| medium | A machine's list of programs held only the name: a deployment command's environment (`PATH`, `LD_PRELOAD`, what a shell runs first) made a listed program another. | Refused where a machine lists its programs; an entry is a name or a whole path. |
| medium | What a session must not show was only in the agent's memory: after the agent restarted, a running session's secrets were shown and recorded unmasked. | Read again before anything is shown or recorded. |
| medium | A secret defined below a production node that named no environment of its own was not treated as production's, and was given to sessions. | Production is inherited, as everywhere else. |
| medium | Deleting a node and making it again shed its denials, its AI policy, its stop and its rules, with `node.manage` alone. | Deleting a node that carries any of those takes the say over grants there. |
| medium | The release key was mounted in the build stage that had compiled, and run the build scripts of, every dependency. | Signing is a stage of its own: the tool, the programs, no network. Base images are named by digest. |
| medium | A page shown at a related address could hand the console a session cookie of its choosing. | Over https the cookie is one only the console's own host can set; two cookies are believed for neither; the guide no longer says the same host on another port will do. |
| low | The first `X-Forwarded-For` entry was believed — the one a client writes. | The last, and only if it is an address. |
| low | Any agent could stop every other agent's update by reporting a failure. | Only one that was being updated. |
| low | An account with only a passkey, disabled and enabled again, could be taken with its password alone. | A passkey counts as the second factor it is. |
| low | Resetting an account's credentials left its API tokens. Changing a password did not count wrong guesses. A node could be moved without identity confirmed. An explanation of permissions named every node. | Each as it should be. |
| low | A request carrying a token skipped "this did not come from the console". | Checked first, for every request. |
| low | An agent given a release key it could not read fell back to its server's word. A ticket dated at the end of time stopped the agent's operations. `pt-release` would sign a file that reads as an agent program's description. A trial release could be signed with the project's key. | Each closed. |
| low | The demonstration's mark was made in two steps. | In one; and the way in checks for itself that it is in a demonstration. |

### Found and left, for the reasons given

These are in `THREAT-MODEL.md` under *What is not defended*. Each changes
a rule that was decided on purpose, or needs a design rather than a fix.

- **A secret's location is not tied to who may point at it** (and an agent
  reveals any entry of any file under its secrets directory when asked).
  A fix needs the machine to say which part of its secrets a node may
  name.
- **Whoever may define a task chooses its service identity** and so acts
  with grants they do not hold, and may approve what that identity's AI
  asks. A fix: defining a task takes holding what the identity holds
  there, or the say over grants at the root.
- **A grant does not end when the grant that allowed making it ends.**
- **A standing approval is as wide as its capability.**
- **A token's scope is not applied to its account's own things.**
- **All previews share one origin.** A fix is an origin for each.
- **With `updates = "auto"` the agent's program directory is the agent's
  user's**, so that it can replace itself — and so `sudo pt-agent halt`,
  as the guide prescribes, runs a file that user can rewrite. A fix
  separates the program an administrator runs from the one that updates.
- **Paths are checked and then used**: someone who owns a directory below
  a listed path can swap a link in between.
- **Extension modules**: an older signed version can be put back; a signer
  is not tied to a module's name; the description a machine reads back is
  in a directory the module's own user owns.
- **Masking misses** values under six characters, values of several
  lines on a terminal, and one cut by the limit on output.
- **The extension index is fetched wherever it points**, redirects
  included — by a server an administrator configured.
- **Someone not signed in can make the server hold memory**: each download
  of an agent program copies it; a first message may be sixteen megabytes.

## What a reviewer from outside is asked to look at

In this order — it is the order of what a mistake would cost.

1. **The root helper** (`agent/src/helper.rs`, `agent/src/exec.rs`): the
   one part that runs as root. It must act only for the agent's user, only
   as session users it made, and never run anything as root on anyone's
   say. The critical finding above was here.
2. **What a machine checks before it acts** (`agent/src/ops.rs`,
   `extensions.rs`, `update.rs`): with the server assumed hostile, what
   can it get a machine to do beyond its `agent.toml`?
3. **The permission decision** (`core/src/authz`, 2,300 lines, pure) and
   **every place that writes** (`Permit` in `server/src/authz.rs`): is
   there a write without the question having been asked, for the right
   node, as the right actor — above all, as the AI where an AI asked?
4. **Signing in and sessions** (`server/src/api/auth.rs`, `accounts.rs`,
   `http.rs`).
5. **What a session's AI can do with PilotTree's tools**
   (`server/src/tools.rs`, `server/src/tools/`): each call is to be
   decided as the AI's.
6. **The adapters for real AI tools** (`agent/src/sessions/runtime.rs`):
   written from the tools' documentation, never run against the tools.
   Does each tool really ask before using one of its own, and what does it
   do when the answer does not come?
7. **The demonstration** (`server/src/demo.rs`): the one way in without a
   password. Can it exist in an installation that is not one?
8. **The release** (`deploy/Dockerfile`, `deploy/release/`): where is the
   key while a release is built, and what could put something into a
   release that nobody reviewed?

What would help most that the authors cannot do themselves: running it
with a real AI tool that has been turned against it, on a machine with
something worth taking.
