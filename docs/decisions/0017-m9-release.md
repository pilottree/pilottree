# 0017 — M9: a release someone else can install, a demonstration, and what a review found

2026-11-21 · made while building M9 · confirmed by the owner 2026-11-25

SPEC §13, M9: a demonstration, complete documents, a signed release, a
threat model, an outside security review. Accepted when a stranger can
install it on a clean host from the documents, and the demonstration
needs no machines and no AI account.

What an owner has to look at is marked **Review**. What only the owner
can do is at the end.

## A demonstration — **Review**

`docker compose -f demo/compose.yml up`: the server, its database, and a
container that stands in for a machine, with the agent on it. A page lets
whoever opens it choose to be one of three made-up people; the project
they find is already at work.

- **It is PilotTree, not a mock.** SPEC §17 asks for "built-in fake data
  and a fake AI runtime". The data is made by asking the server's own API
  as the made-up people, through its own router — the same rules, the
  same records — and the machine is a real agent with the stand-in
  runtime that has been in the agent since M2. Nothing in the console is
  special-cased but a banner, the page that chooses who to be, and the
  dialog that would ask for a password.
- **The one way in without a password** (`server/src/demo.rs`) is fenced
  three ways. A server is a demonstration only when started as one
  (`PILOTTREE_DEMO`) *and* its database is marked as one; the mark is made
  by the first start of a demonstration on a database that has never held
  an account, in one statement, and by nothing else; a server not started
  as one refuses a marked database. The four routes are registered only
  in such a server. Only the three people it made can be chosen.
- **Its people have passwords and second steps nobody is told**: they are
  made the way everyone is, and the ordinary sign-in is shut to a visitor.
- **Anyone who can reach it is anyone in it**, and can run commands in the
  stand-in machine's container. The compose file binds to the loopback
  address; the console and every document say so.
- Left out: `pt ext dev` (SPEC §18: a module under development loaded into
  a demonstration and reloaded as it changes).

## Releases

- **The version is the tag.** `Cargo.toml` stays 0.0.0; a build stamps
  the tag's version into `pt` and `pt-agent`. A program built from source
  without being told is older than any release.
- **One key, Ed25519, of the kind every other signature here is made
  with.** It signs each agent program (what agents check) and the list of
  a release's files (what people check, with `openssl` alone). It is the
  owner's to make and keep (`make release-key`); nothing in the
  repository is signed with a real one yet.
- **What a release is**: three images for x86_64 and arm64; the files an
  installation is made from, with PilotTree's images named by digest; the
  agent programs; a bill of materials (CycloneDX) and the notices of
  every crate and package in it; `SHA256SUMS` and its signature;
  `install.sh`, which checks before it unpacks and starts nothing.
- **Compiled for the other kind of machine, never emulated**, and the
  server's image is put together without running anything in it. The
  demonstration's machine image installs packages as it is built and so
  is made only for what the builder can run.
- **Signing is a stage of its own**: the signing tool, the programs, no
  network. The stage that compiles every dependency never sees the key.
  Base images are named by digest.
- **Not done**: images are not signed in their own right (they are covered
  through their digests in the signed files); builds are not reproducible
  bit for bit; PostgreSQL's image is named by its tag; nothing tells an
  installation that a newer release exists (SPEC §15) — PilotTree sends
  nothing anywhere, and that includes asking.

## Agents take a newer program only from the release's key — **Review**

Decision 0009 left this for the day releases would be signed.

- `agent/src/update.rs`: whose signature a machine takes is the keys its
  configuration names; or, naming none, the key its own release was
  signed with (built in: `PILOTTREE_RELEASE_SIGNER`). The server's key
  only where the machine says `server_key = true`, or for a program built
  from source on a machine that names none — which is what every agent
  was until now, and stays as it was. A release key that cannot be read
  trusts nobody.
- `proto/`: an offer may carry the release's signature beside the
  server's (`update_offer.release_signature`; an older side ignores it).
- So a server that has been taken over can no longer replace the agent on
  machines that allow updates, where those agents came from a release.

## A review before the first release, and what it changed — **Review**

SPEC asks for an outside review. That needs someone outside, and has not
happened. What was done instead: three reviewers — instances of an AI
model that had not written the code — each read one part with one
question, how is what this claims broken. `docs/SECURITY-REVIEW.md` has
all of it. What it changed in the parts an owner reviews:

- **The root helper** (`agent/src/exec.rs`). It started the program that
  changes user by name, with the target user's `PATH` and the caller's
  variables: anyone with a session, an AI in one, or a module's user
  could run a program as root, and so could a server through a session's
  setup. Now: found by its whole path, run with a fixed environment, the
  user's environment handed over after the change of user. This was in
  the code since M2 and passed every earlier check.
- **What a machine checks** (`agent/src/ops.rs`, `config.rs`): where a
  machine lists its programs, a deployment command may not bring `PATH`,
  `LD_*` or what a shell runs first; an entry of the list is a name or a
  whole path.
- **What a session must not show** is read again after the agent
  restarts, before anything of the session is shown or recorded.
- **Rules about who may**, on the server — none of them in `core`, all of
  them tightenings:
  - a node's session setup (a command that runs in other people's
    sessions) takes confirmed identity and is never set by a token;
  - an invitation, and moving a node, take confirmed identity;
  - deleting a node that carries grants, an AI policy, a stop or rules
    about commands takes `grant.manage` there as well as `node.manage`;
  - a secret below a production node is production's;
  - the session cookie over https is `__Host-pt_session`, and two session
    cookies are believed for neither.

## What the review found that was left — for the owner to decide

Each is a rule that was decided on purpose, or needs a design. They are
in `docs/THREAT-MODEL.md` as not defended.

1. **A secret's location is not tied to who may point at it.** Someone
   with `secret.manage` on one node can name any entry the machine can
   open. Proposed: the machine's configuration says which part of its
   secrets a node, or a part of the tree, may name.
2. **Whoever may define a task chooses its service identity** (decision
   0016 gave this to whoever may set an AI policy). They then act with
   that identity's grants, and may approve what its AI asks. Proposed:
   defining a task takes holding, oneself, what the identity holds there.
3. **A grant does not end when the grant that allowed making it ends.**
4. **"The rest of this session"** covers commands a rule says need a
   person.
5. **A token's scope is not applied to its account's own things.**
6. **All previews share one origin.**
7. **With `updates = "auto"`, `sudo pt-agent halt` runs a file the
   agent's user can rewrite.**

## Documents

README (what it is, a demonstration in five minutes, what it does not
claim), `INSTALL.md` rewritten around a release, `THREAT-MODEL.md`,
`ARCHITECTURE.md`, `EXTENDING.md` (packs, modules, an adapter for another
AI runtime, a collector), `API.md`, `RELEASING.md`, `SECURITY-REVIEW.md`,
`SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`,
`CHANGELOG.md`, `ROADMAP.md`, templates for issues and pull requests,
`CODEOWNERS` for the parts that are changed carefully.

A rule added to `CLAUDE.md`: a document says what the code does, no more.
The review found the threat model claiming two things the code did not
do (that a machine's own stop holds against a server; that every image is
named by digest); both were the document's fault and were corrected.

Not written: SDKs for module authors (SPEC §18: Rust, TypeScript,
Python); an upgrade guide separate from the installation guide's section.

## Checks on every change

`.github/workflows/`: `check.yml` (`make check`, and that every commit is
signed off), `e2e.yml` (the walk-through, when asked and weekly),
`release.yml` (from a tag, in an environment that holds the key and needs
approval; leaves a draft). They use the repository's own scripts and
`actions/checkout`; nothing else runs with the key in reach.

## The walk-through

`make e2e` now makes a release — built, signed with a key made for the
run, pushed to a registry of its own — refuses it when a file or the list
was changed, installs from it as the guide says, and runs everything it
ran before against that. New: an agent from the release refuses a program
only its server signed; the demonstration is looked around in.

Its steps have names; `E2E_KEEP=1` leaves it running and `E2E_FROM` /
`E2E_ONLY` go back to a step.

**Checks in it that could not fail.** A shell told to stop at the first
failure does not stop at `A && B` when A fails, nor at `! command`. Eight
checks of the first kind and five of the second had never been able to
stop the walk-through — among them, from M8, that an extension module's
user reaches neither the agent's files nor anyone's home. Each is now a
statement of its own, and they all hold: nothing that was reported as
verified turned out not to be. But for those checks it had been luck.

## Found on the way

- Only an installation from a release found these: the console's install
  commands fetched whichever agent program the server listed first, once
  it held two (they now ask the machine its kind); the demonstration's
  machine could not start a session (it keeps under `/run` what its one
  user cannot write there); the compiler for the other kind of machine
  came without that machine's C headers.
- **An event appended outside a transaction.** The record is a chain, and
  an event's place in it is kept by a lock that lasts as long as its
  transaction. Three places — all of them "a session was told something",
  two from M8 — appended on a connection that was in none: the lock was
  gone as soon as it was taken, and when something else was being recorded
  at that very moment, that something else failed. The demonstration made
  it happen one run in three, to the request of the session's AI — which
  is how it was found. An event appended outside a transaction is now
  refused every time, and the three are in one.
- The tests' database was at its memory limit, and a different test
  failed each run (decision 0016 had raised it once already).
- `pt` and the agent could disagree about the version of one release: the
  server was whatever the manifest said.

## For an existing installation

- Over https everyone signs in once more (the cookie's name changed).
- Building from source works as before, and agents built from source
  trust their server as before.
- Behind a proxy, the address recorded is the last entry of
  `X-Forwarded-For`.
- A node's session setup can no longer be set with an API token; an
  entry of `[exec] programs` that is neither a name nor a whole path is
  now an error.
- One new table, empty unless the installation is a demonstration.

## Verified, and not

- `make check` passes: format, lint, licences and advisories, every test
  (117 of the API against a real database and real agents), the console
  and its two locale files.
- `make e2e` passes, 292 checks, from nothing: a release made and signed
  on the spot, refused when tampered with, installed from its files alone,
  and everything walked through against it — with the new checks named
  above.
- 47 of this milestone's rules were broken on purpose, one at a time. 44
  were caught at once; three were not (the way a session is started on a
  machine with systemd had no test that reached it; a planted cookie was
  only tried in one order), and are now.
- By hand, once: the server's image built for arm64 by compiling on
  x86_64, and its `pt`, run under an emulator of that processor inside
  that image's own files, says which release it is.

Not verified, and it matters:

- **The real AI tools.** As since M2: the adapters for Claude Code and
  Codex follow those tools' documentation, and everything is checked with
  stand-ins. This is the largest thing between this code and a release.
- **arm64**: the programs are compiled for it and, under an emulator, say
  their version. No arm64 machine ran anything; the demonstration's
  machine image was not built for it at all.
- **The workflows** have never run: there was no way to run them here.
- **Publishing**: nothing was pushed to a public registry or made into a
  release, and the release key that would sign one does not exist yet.
- **A review by someone outside.**
- **The seven findings left** are open.
- **One failure of the walk-through is not explained.** Of its last four
  whole runs, one stopped where a member should have read a node's page:
  nothing was shown to her, and the server had logged nothing. The runs
  before and after passed, and thirty saves and eighty openings of that
  page by hand did not bring it back. The walk-through now keeps what
  every page showed, and what the server refused, when a step fails.

## Only the owner can

1. Make the release key (`make release-key`), decide where it lives, and
   commit its public half.
2. Decide the seven findings above.
3. Run a session with a real Claude Code, and one with a real Codex.
4. Find a reviewer from outside.
5. Make the repository public; set up the `release` environment with the
   key and required approval; turn on private vulnerability reporting.
6. Choose the first version number and tag it.
7. The trademark search and the names SPEC §11 and §14 list (crates.io,
   Docker Hub, npm, a domain).
