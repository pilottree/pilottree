# Where this is going

Not promises: what the maintainers think comes next, in the order they
think it. An issue is the place to argue with any of it.

## Before 1.0

- **A review by someone outside** of the permission decision, the agent
  and its root helper (`docs/SECURITY-REVIEW.md`), and what it finds fixed.
- **Used in earnest**: PilotTree used to build PilotTree, and by at least
  one team that is not its authors. The design will change where using it
  shows it wrong.
- **Real AI runtimes, end to end**: the adapters for Claude Code and Codex
  are written from those tools' documentation, and everything that is
  checked is checked with stand-ins that behave as the documentation says.
  Neither real tool has been run under PilotTree by its authors' tests.
  That has to happen, be written down, and become part of every release's
  checks.
- **Keys that can be rotated** without enrolling every agent again.
- **A second maintainer**, and the release key no longer in one person's
  hands alone.
- **Images signed in their own right**, and a record of how each release
  was built.

## Wanted, not planned in detail

- Extension modules **on the server** — notification channels, sign-in
  methods, backup targets — and modules that stay running to watch
  something. Today a module runs on a machine, once per request.
- **What a module says it needs, enforced**, not only shown.
- **A sandbox for sessions** beyond a Linux user: a container each, a
  network that reaches only what was named.
- **`pt ext dev`**: a module under development loaded into a
  demonstration and reloaded as it changes.
- A **desktop program** around the console, and notifications pushed to a
  phone.
- A browser on a **person's own computer** as a node.
- More languages. A locale is one file.

## Not going to happen

- PilotTree shipping, or signing in to, an AI tool. People bring their own.
- Telemetry.
- A hosted version run by this project.
