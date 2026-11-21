# Security

PilotTree lets people, and the AI working for them, run commands on real
machines. A flaw here can cost someone a production system. Reports are
taken seriously and answered quickly.

## Reporting a vulnerability

**Not in a public issue.** Use the repository's private channel: the
*Security* tab → *Report a vulnerability*. Only the maintainers see it.

Say what you found, how to reproduce it, and which version or commit. A
proof of concept helps; a fix is welcome and not expected.

What happens then:

| | |
| --- | --- |
| within 3 days | someone answers that the report arrived |
| within 10 days | an assessment: whether it is a vulnerability, how severe, what is planned |
| when a fix is ready | a release, and an advisory that credits you unless you would rather not be named |

If a report has had no answer in 10 days, say so in a public issue —
without the details — so that it is not lost.

While PilotTree is before 1.0, fixes are made in the newest release only.
From 1.0 on this page will say which versions receive them.

## What counts

Anything that lets someone do what the permission system says they may
not; anything that lets a server do on a machine what that machine's own
configuration does not allow; anything that reveals a secret, a
conversation or a browser to someone it was not meant for; anything that
lets what an AI reads make it act outside its policy *through PilotTree's
own tools*.

[`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) says what PilotTree defends
against and — as plainly — what it does not. Something listed there as not
defended against is not a vulnerability, though a better idea for it is
welcome as an ordinary issue.

## The release key

Releases are signed. The public half of the key is in
`deploy/release/release-key.pub` in this repository (and, as openssl reads
it, in `release-key.pem` beside it); the installer of each
release carries it, and agents from a release take a newer program only
when it is signed with it. [`docs/RELEASING.md`](docs/RELEASING.md) says
how a release is made and how to check one by hand.

A release whose signature does not match is not PilotTree's, wherever it
was downloaded from. Tell us through the channel above.
