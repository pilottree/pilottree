# How the project is run

PilotTree is young and small, and this says so honestly rather than
describing a structure that does not exist yet.

## Maintainers

| | |
| --- | --- |
| [@frakw](https://github.com/frakw) | owner: everything, and in particular the parts that are changed carefully (`CONTRIBUTING.md`) and the release key |

A maintainer reviews and merges pull requests, answers security reports,
and makes releases.

## How things are decided

- **By the code's own rules where they exist**: what a change must pass is
  in `CONTRIBUTING.md`, and a change that passes it and is wanted is merged.
- **What shapes the design is a decision record** (`docs/decisions/`),
  proposed in a pull request like any other change and merged when the
  maintainers agree. Until there are more maintainers, the owner decides.
- **Security matters are decided in private** until a fix is released
  (`SECURITY.md`).

## Becoming a maintainer

Someone who has made good changes over some months, reviews other people's
with care, and is trusted with the careful parts may be asked. The existing
maintainers decide. A second maintainer is wanted: one person holding the
release key and every review is a risk this project knows it has.

## Releases

Made by a maintainer with the release key, as `docs/RELEASING.md` says.
Before 1.0 the API, the protocol between servers and agents, and the
format of extension modules may change between releases; `CHANGELOG.md`
says when they do and what to do about it.
