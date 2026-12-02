# 0021 — The server is brought to a newer release from its console, by its host

2026-12-02 · made after 0.2.0 · asked for by the owner ("like blackthorn: straight from the web page"), who chose that a check is made only when asked · confirmed by the owner 2026-12-02

Until now a newer release reached an installation by three commands in
its directory, the first of which fetched the newest `install.sh` and
ran it — a script nothing had checked. The owner's other program,
blackthorn, says on its settings page which version runs and whether it
is the newest, and has a button. The owner asked for the same.

blackthorn can do it simply: it is one program, running as root on its
host, so it fetches its installer and runs it. PilotTree's server is a
container that does not reach Docker, and that is on purpose — whoever
takes the server over is not thereby root on its host. So the server
does not update itself. It asks its host, and the host does it.

What an owner has to look at is marked **Review**. Nothing here touches
`core/src/authz` or `proto/`.

## A script on the host does the updating, and checks what it fetches

Every installation now holds `update/`: a script, where releases are
published (`release.env`), and the release key its own release was
signed with (`release-key.pem`). All three came in the signed release
and were checked with it.

    sh update/update.sh check     which release is the newest; changes nothing
    sh update/update.sh now       fetch it, check it, start it

- **What is the newest is read from something signed.** The script
  fetches the newest release's list of files and the signature beside
  it, checks the signature with the key the installation already holds,
  and takes the version from the name of the bundle in that list. A
  place that only *says* "the newest is X" is not gone by.
- **Nothing that is not newer is installed**, whoever signed it. An old
  release, genuinely signed, offered as the newest is left where it is.
  (Numbers are compared as numbers: 0.10.0 is after 0.9.0. A version
  with a suffix comes before the same without; two that differ only in
  the suffix are in no order.)
- **Nothing is touched until everything is there.** The bundle is
  checked against the signed list and unpacked aside; the images it
  names by their digests are pulled; only then are the installation's
  files replaced and `docker compose up -d --wait` run. `secrets/` and
  `.env` are no release's and are left as they are. PostgreSQL's image
  is not pulled again: it is named by its tag, as before.
- **A release that does not come up is put back.** The files it
  replaced are kept until the new server is healthy; if it is not
  within five minutes, they are put back and the one before is started
  again. Where the new one had already changed the database, the one
  before refuses it — the server makes a backup before any such change,
  and the installation guide says how it is restored. That part is not
  automatic.
- **This is also the way by hand now.** `sh update/update.sh now`
  replaces "fetch the newest `install.sh` and run it": the script that
  does the fetching is one that was itself checked.

## The console asks; it cannot say what — **Review** (the first thing a server can make its own host do)

Admin → Health says which version runs. Once on the host,

    sudo sh update/update.sh enable

writes a systemd unit that watches one directory and runs the script —
as the owner of the installation's directory, not as root. From then on
a platform administrator has two buttons: **Check for a newer release**,
and, when there is one, **Update to …** (which asks them to confirm who
they are, as changing a setting does). Both are recorded.

- **A request is a file's name.** The server leaves an empty file in
  `update/ask` called `check` or `update`. What is in the file is never
  read; anything else found there is removed. The server reads the
  answer from `update/says/status`, which it cannot write, and passes on
  only what is a version, a known state, or a short line of plain
  characters.
- **Which release, and from where, the server cannot say.** Both are in
  files on the host. Whoever takes the server over can make its host
  look for a newer release — once a minute at most — and install the
  newest one the release key signed. They can also keep the unit busy,
  or make it fail until someone resets it. They cannot have an older
  release installed, a release from somewhere else, or anything else run.
- **Until someone enables it, nothing does what is asked**, and the
  console offers to ask nothing: it shows the command above instead.
  `disable` takes it away again. Without systemd, `update.sh asked` from
  cron every minute does the same.

Why **Review**: until now nothing a server said could change anything
on its own host. This is narrow — two words, a signed release, never
backwards — but it is the first such thing, and it runs with the rights
of whoever runs `docker compose` there, which on most hosts is as good
as root.

The owner was shown what is narrower — a console that can only have the
host look, the update itself run by hand; or one that asks nothing — and
kept both buttons: what someone who took the server over gains is the
newest signed release installed sooner than its owner would have. Each
host still chooses for itself: nothing is asked of one where `enable`
was not run.

## Looking for a newer release is the one thing that asks outside — **Review** (what the README promised)

The README said "PilotTree sends nothing anywhere". That stays true of
everything that happens by itself: there is no schedule, no check at
start, nothing in the background. The owner's choice, of the two put to
them: **a check happens when an administrator presses the button, or
someone runs the script, and at no other time.** Then the host — not
the server — fetches two small files from where releases are published,
and that place sees the host's address and that it asked. An update
fetches the bundle from there and the images from the registry. The
README, the installation guide and the threat model now say so.

## Differently from blackthorn

- There the hub fetches the newest installer and runs it as root. Here
  the server asks, the host does it as the installation's owner, and
  what is fetched is checked against a key that was there before.
- There the page looks by itself every few hours. Here only when asked.
- There one press updates everything. Here the server; its agents are
  updated as before (Admin → Agents), one at a time, each checking the
  new program against the release key itself.

## What this does not do

- **It does not look by itself**, so nobody is told that a release is
  out unless they ask.
- **It does not put a database back.** See above.
- **It does not update agents**, and it does not update an installation
  built from source: that one has no release to go to, and says so.
- **It does not change the release key.** A new key reaches an
  installation in a release signed with the old one; where the old one
  is lost, an installation is brought over by hand, as the first time.
- **Where releases are published must answer anyone.** While the
  project's repository is private, the address in `release.env` answers
  nobody, and both buttons say that the files could not be fetched.

## Verified, and not

- **The script, as it is run on a host** (`release/tests/update.rs`, 11
  tests): against releases made and signed on the spot, with a stand-in
  for `docker` that writes down what it was asked — a check that changes
  nothing; an update that pulls before it replaces and leaves what is
  the owner's; a list signed with another key; a bundle that is not the
  one listed; a list that names two releases, or none; an older release
  offered as the newest, and the order of versions; images that cannot
  be pulled; a release that does not come up, put back; requests by
  name only, whatever is in the file; a second check within the minute.
- **The server's side** (`server/src/update.rs`, `server/tests/api/update.rs`):
  nothing is asked where nothing answers; only a platform administrator,
  not through an API token; an update only after confirming who they
  are; what is sent along with a request is not passed on; what the host
  says is read a word at a time and anything else dropped; both requests
  recorded.
- **In a real browser, with a real second release** (the walk-through's
  step `server-update`): the installation made from release 0.9.0 is
  asked from the console to look, finds nothing newer; a release 0.10.0
  signed with another key is refused and named nowhere; the same signed
  with the release's key is found, and installed from the console — a
  server image built for it and pulled by its digest — while the page
  waits through the server being replaced and comes back as the new
  one's, still signed in. And on a machine with a real init, `enable`
  writes a unit that runs as the directory's owner, takes up a file put
  in `update/ask` within seconds, and `disable` removes it.
- **The checks**: `make check` (586 tests) and the walk-through (331
  steps) pass on this. Each of 50 rules added here was broken on
  purpose, one at a time, and a test failed for every one, none by not
  compiling.
- **Not done**: an update against the project's real releases on GitHub
  — there is no release after this one yet, and the repository was
  private when this was written. The first installation to press the
  button after the next release is the first time. Nor a release that
  fails to come up *after* changing the database.

## For an existing installation

0.2.0 and earlier have no `update/`: they are brought to this release
the old way, once (`install.sh --dir .`, `docker compose up -d`). After
that, `sudo sh update/update.sh enable` — or nothing, and
`sh update/update.sh now` by hand.
