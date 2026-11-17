# 0009 — M1: the agent, its protocol, updates, backup

2026-11-17 · made while building M1 · confirmed by the owner the same day
(answers to the M1 report; what each answer settled is marked **Owner:**)

SPEC §13 gives M1 one line: enrolment, connection, heartbeat, inventory,
observe mode, local limits, agent updates, backup and restore. SPEC §22 names
the server–agent protocol as one of the three things a person must look at,
because it is hard to change once someone has installed an agent. This is
what was decided, and why. **Owner:** the protocol stands as written here.

## The pieces

- `proto/` — the messages and the encrypted channel, with no I/O, used by
  both sides, the tests and (later) a fuzzer.
- `agent/` — the program on each machine: `pt-agent`, one static binary.
  (SPEC §16 writes `pt agent uninstall`; it is `pt-agent uninstall`. The
  server's program would otherwise have to be installed on every machine.)
- The server gains the agents' connection point, their API, the update
  roll-out and the backup.

## The protocol

- **One connection, from the agent, to the address people already use.**
  A WebSocket at `/agent/v1` on the server's public URL. A managed machine
  opens no port, and nothing new has to be exposed or proxied.
- **The channel does not trust what carries it.** Inside the WebSocket is a
  Noise session (`Noise_XX_25519_ChaChaPoly_BLAKE2s`). Each side has a
  long-lived key; each checks the other's against the one it pinned — the
  agent the server's (it came with the enrolment code), the server the
  agent's (in its database). TLS in front, a private network underneath, or
  neither: the channel is the same.
- **Enrolment code**: `pte1.<server's public key>.<one-time secret>`, valid
  an hour, used once. The agent makes its own key pair; the private half
  never leaves the machine. The secret binds that key to the place prepared
  for it in the tree. Creating a new code for a machine that already has an
  agent replaces its key (a reinstall).
- **Messages are JSON objects** named by `t`. A kind or a field a side does
  not know is ignored, so both can be added without a new protocol number;
  a changed meaning takes a new number. The agent says its number first; the
  server refuses one outside the range it speaks and says which side to
  update (SPEC §15).
- **Limits**: a frame is at most 65,535 bytes, a message 16 MiB, an
  inventory 5,000 items of a kind with texts cut at 512 bytes — whatever an
  agent claims, the server stores a bounded amount.
- **Reports are whole pictures**, not differences: a lost one costs nothing.
  A heartbeat every 15 s (the server answers each; either side hangs up
  after 45 s of silence), the inventory every 60 s and when asked.
- **Events wait for the server.** What happens on the machine (started,
  connection lost and for how long, update applied or failed) is numbered
  and kept on disk until the server acknowledges it, so a server that was
  away is told afterwards (SPEC §3).

Not in M1, though the design leaves room: rotating either long-lived key
without re-enrolling.

## What the machine itself decides

`/etc/pilottree/agent.toml` belongs to whoever looks after the machine. The
server is told what it says and cannot change it (SPEC §4, §16):

- `observe` (default **true**): report only.
- which modules are on (M1 has one: `inventory`),
- where the container runtime's socket is (Docker's or Podman's),
- whether the server may replace the agent's program (`updates.mode`,
  default **off**), and the keys trusted to sign one.

A setting the agent does not know is an error, not a silent default: a typo
in the file that limits what a server may do should not pass.

## Inventory

Host, load, disks, listening ports (from `/proc`), containers (the Docker
API on its socket, which Podman also serves), systemd services (`systemctl`).
Each source reports its items or why it has none. Environment variables and
arbitrary labels of containers are never reported: they hold secrets.

**What a person sees in M1** is the agent's node with its live state. Turning
containers and services into nodes of their own — the "discovered" list, the
map, the differences — is M6.

## Updating agents

SPEC §15: sent by the server, one first, the rest one at a time once it is
healthy; the signature is checked before anything is replaced; a failure
goes back to the old version; production may need a person's approval.

- **Off unless the machine says otherwise.** Replacing the program is the
  most the server could ever ask of a machine, and observe mode means it can
  ask nothing. The installer takes `--updates auto`; the console's "add an
  agent" dialog offers it as a choice and writes the command accordingly.
  **Owner:** yes, off by default.
- **Who signs.** By default the server's own signing key
  (`keys/signing.key`, created at first start), which the agent learns when
  it enrols. Then a server that is taken over can also update the agents
  that allow updates. A machine that should survive that names the keys it
  trusts in `updates.trusted_keys` — an offline release key — and the
  server's key is then not enough. **Owner:** once releases are signed (M9)
  the project's release key becomes the default, and the server's own key
  the thing a machine has to choose.
- **Only forward.** An agent refuses a version that is not newer than its
  own, signed or not: a correctly signed old program is how a fixed flaw
  would be brought back.
- **How**: the new program is fetched over the agent's own channel, checked
  against the signed size and hash, and run once with `self-test` — it must
  reach the server with the agent's identity. Only then does it take the old
  one's place (the old one is kept beside it). If the new one has not
  reached the server after three starts or three minutes, it puts the old
  one back and says so. A program so broken that it cannot even run that
  check is not caught by this — the self-test before the swap is what makes
  that unlikely.
- **Roll-out**: started by a platform administrator. One agent at a time;
  the next begins when the one before has been back and healthy for a
  minute; the first failure stops the rest. An agent on a node whose
  environment is production waits for an explicit approval.
- Agents in a container are updated by pulling a new image; they report
  updates as off.

## Backup and restore

- **One file**: a gzipped tar — the data directory and one text file per
  table — encrypted with [age](https://age-encryption.org). Always
  encrypted (decision 0003): the file holds the master key. A passphrase, or
  age recipients (public keys) so that a server making scheduled backups
  cannot read them itself. `age -d` and `tar` open it without PilotTree.
- **The database is dumped with `COPY`, not `pg_dump`**: no client programs
  to keep in step with the database server, and the format is ours to keep
  readable by later versions. The backup records the schema version;
  restoring brings the schema to exactly that version, loads the rows, then
  migrates forward — so an older backup restores into a newer server
  (SPEC §3). A test backs up, restores into an empty database and compares
  every table.
- **Restore is into nothing**: an empty database and an empty data
  directory. Sign-in sessions are not carried over; agents are, with the
  server's own keys, so they reconnect without enrolling again.
- **Before a migration**: when the schema is behind and there is data, the
  server makes a backup first and refuses to migrate if it cannot (no key
  configured), unless told to go ahead without one.
- **Scheduled**: an interval and how many to keep, to a directory. Sending
  to S3-compatible storage is **not in M1** (it needs an HTTP client and
  request signing the server does not otherwise have); the directory can be
  a mounted bucket in the meantime. **Owner:** it is part of M2.

## Advisories accepted with a reason

`cargo deny` reports two advisories through the `age` crate (0.12, which its
authors still call beta): an unmaintained crate used only while compiling,
and timing leaks in P-256 code that backups never call. Both are ignored in
`deny.toml` with the reason beside them, as RUSTSEC-2023-0071 is for the
WebAuthn library (decision 0008). The alternative is to write the two kinds
of age recipient PilotTree uses (passphrase, X25519) directly — about three
hundred lines, checked against the `age` program — and drop the crate. Not
done here because format code for encryption is not something to write in
passing. **Owner:** the three stay accepted, the crate stays.

## Moved

- **The Linux user of an account** (decision 0004 said "the agent creates it
  in M1") moves to M2 with sessions: it needs the privileged helper that M1's
  observe-only agent deliberately does not have. **Owner:** agreed.
- **Backups to S3-compatible storage** are added to M2 (above).
