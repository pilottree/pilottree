# Making a release

For maintainers. What a release is, how one is made, and how anyone checks
one by hand.

## What a release is

| | |
| --- | --- |
| three images, for x86_64 and arm64 | `pilottree` (the server, with the agent programs for both kinds of machine inside), `pilottree-agent` (the agent as a container), `pilottree-demo` (the demonstration's stand-in machine) |
| `pilottree-<version>.tar.gz` | the files an installation is made from: the compose files with **each of PilotTree's images named by its digest**, `init.sh`, the demonstration, the browser image's source, the notices — and `update/`: the script that brings the installation to the release after this one, where it will look, and this release's key to check that one with |
| `pt-agent-<version>-x86_64-linux`, `…-aarch64-linux` | the agent programs, one file each, for installing by hand |
| `pilottree-<version>.cdx.json` | what it is all made of (CycloneDX) |
| `THIRD-PARTY-NOTICES.txt` | the same, for people, with the licence texts |
| `install.sh` | fetches, checks and unpacks; carries the release key's public half |
| `images.txt` | the images and their digests |
| `SHA256SUMS`, `SHA256SUMS.sig` | the list of all of the above, and the release key's signature over it |

One signature covers everything: the list names the files, the files name
PilotTree's images by digest. (PostgreSQL's image is named by its tag, as
its publisher updates it.)

The version is the tag. `Cargo.toml` stays at 0.0.0 — a program built from
source without being told its version is older than any release — and the
build stamps the tag's version into `pt` and `pt-agent`.

## The release key

One Ed25519 key signs two things: the list of a release's files, which
people check; and each agent program, which agents check. **An agent from
a release takes a newer program only when this key signed it** — so
whoever holds the key can have a program run on every machine that allows
updates. It is the most dangerous thing the project has.

Made once:

    make release-key KEY=/somewhere/off/this/machine/pilottree-release.key

That writes the key to the file (never into the repository), and its public
half to `deploy/release/release-key.pub` and — the same key as openssl
reads it — `deploy/release/release-key.pem`. Commit those two, and put the
public half in `README.md` where people will look for it.

Keep the key where a server being taken over does not reach it: on a
hardware-backed store or an offline machine if releases are made by hand;
as a secret of a protected environment — one that needs a maintainer's
approval for each run — if they are made by the workflow
(`.github/workflows/release.yml`, which reads it from the secret
`PILOTTREE_RELEASE_SIGNING_KEY`). Which of the two is the project's
choice; the second is more convenient and trusts the forge.

Two names, on purpose. `PILOTTREE_RELEASE_SIGNING_KEY` is the key. What a
build is given — and what ends up inside every agent, printed by
`pt-agent status` — is `PILOTTREE_RELEASE_SIGNER`, its **public** half.
Never set the first where a program is compiled.

**Where a release is built matters as much.** Building compiles every
dependency and runs what each of them runs as it is built. The key is
kept out of that: it is mounted only in a step that holds the signing
tool and the programs to be signed, with no network. But a machine whose
build cache someone else's code has written to can be made to build a
different signing tool. Make releases on a machine that builds nothing
else, or in the workflow, which starts from nothing each time — not on
the machine where contributors' branches are tried.

**If the key is lost**: make another, publish its public half, and release
again. Agents from earlier releases will refuse programs signed with the
new key until each machine names it (`updates.trusted_keys`) or its agent
is reinstalled. **If it is stolen**: the same, at once, and tell everyone
(`SECURITY.md`) — a machine that allows updates and trusts the old key
can be given a program by whoever holds it *and* controls that machine's
server.

## Making one

1. `CHANGELOG.md` has a section `## <version>` saying what changed, and —
   before 1.0 especially — what someone upgrading must do.
2. `make check` and `make e2e` pass on the commit.
3. Tag it: `git tag -s v<version>` and push the tag.
4. Either the workflow does the rest (it starts on the tag and waits for
   approval), or by hand, signed in to the registry:

       make release VERSION=<version> KEY=/path/to/pilottree-release.key

   which builds and pushes the images and writes the files to `dist/`.
   It refuses a commit without the tag, files that are in no commit, a
   version the changelog does not mention, and a key that is not the one
   whose public half the repository names. (`--untagged` tries the whole
   thing on any commit — and for that very reason refuses the project's
   key and wants a registry of its own: what a trial signs, agents that
   trust the key would take.)
5. Look at `dist/`: `sh dist/install.sh --from dist --dir /tmp/try` unpacks
   it as a stranger would, and `docker compose -f
   /tmp/try/demo/compose.yml up` runs it.
6. Publish: a release on the forge for the tag, with every file of `dist/`
   attached and the changelog's section as its text. **Publishing is
   what tells installations**: from then on the forge answers "the
   newest release" with this one, and every installation whose
   administrator asks is offered it (`update/update.sh`; a draft and a
   pre-release are not offered). Look at it first — step 5.

`deploy/release/project.env` says where images and files are published,
and where the newest release's files are found. A fork that makes its
own releases changes that file and has its own key.

**The key in a release is the key the next one is checked with.** An
installation updates only to a release signed with the key in its own
`update/release-key.pem`. To change the release key, make one release
signed with the old key that carries the new one, and only then sign
with the new.

**Building for both kinds of machine** needs no emulation for the server
and the agent: they are compiled for the other kind on the machine doing
the building. The demonstration's image installs packages as it is built,
which does need it; without it that one image is made for the builder's
own kind only, and the build says so. The workflow does without: an
emulator is one more program, from somewhere else, running with every
privilege in the job that holds the key. (A demonstration on an arm64
Mac runs the x86_64 image through Docker's own emulation.)

**The images a release is built on** are named by digest in
`deploy/Dockerfile`. Before a release, see whether they have moved
(`docker buildx imagetools inspect debian:trixie-slim`), move them on
purpose, and run the checks again.

## Checking one by hand

What `install.sh` does, for someone who would rather not run a script.
The key is in the repository twice: `deploy/release/release-key.pub`, as
agents and builds take it, and `deploy/release/release-key.pem`, the same
key as openssl reads it.

Then, in the directory with the release's files (OpenSSL 3.0 or later):

    openssl base64 -d -A -in SHA256SUMS.sig -out SHA256SUMS.sig.bin
    openssl pkeyutl -verify -pubin -inkey /path/to/deploy/release/release-key.pem -rawin \
        -in SHA256SUMS -sigfile SHA256SUMS.sig.bin      # Signature Verified Successfully
    sha256sum -c SHA256SUMS                              # every file: OK

An agent says which key its own release was signed with, and whose
signature it takes: `pt-agent status`.
