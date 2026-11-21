# The API

Everything the console does, it does through the API, and so can anything
else. This is how to use it; **what** it offers is listed by every server
itself, so that the list is never out of date:

    GET /api/v1/openapi.json

names every route, what it is for, and who may call it. The server's
version is at `GET /api/v1/version`.

Before 1.0 routes may change between releases. `CHANGELOG.md` says when.

## Signing in: an API token

A program signs in with a token, not a password. A person makes one under
**Account → API tokens** (it is shown once); a platform administrator
makes one for a service identity — an account no person is behind — under
**Admin → Service identities**.

    curl -H "Authorization: Bearer pt_…" https://pilottree.example.com/api/v1/tree

A token is its account, narrowed: it carries a scope — which capabilities,
on which part of the tree — and can never do more than its account may.
And some things no token does, whoever it belongs to: anything that needs
identity confirmed (changing grants or AI policies, installing a module,
reading a secret's value), administering the platform, approving anything.
Those are for a person at the console.

## What comes back

JSON. A refusal is

    { "error": { "code": "forbidden", "message": "…", "details": … } }

with an HTTP status that means what it says: 400 the request is wrong,
401 not signed in, 403 not allowed (`reauth_required`: a person must
confirm it is them; `approval_required`: it would need someone's
approval), 404 not there — **or not visible to the caller**, which is
answered the same on purpose — and 409 not in a state for that.

Asking for something to be **done on a machine** is not refused by a
status: `POST /api/v1/nodes/{id}/operations` answers with the operation,
whose `state` says how far it got — `waiting` for an approval, `refused`
with the reason, `accepted` and on its way — and
`GET /api/v1/operations/{id}` says how it ended.

## A few things, end to end

The tree the caller may see:

    curl -H "Authorization: Bearer $TOKEN" $PILOTTREE/api/v1/tree

What a person, or their AI, may do on a node, and why:

    curl -H "Authorization: Bearer $TOKEN" \
      "$PILOTTREE/api/v1/authz/simulate?account=$ACCOUNT&node=$NODE&ai=true"

Read a log file on the machine behind a node, and see what it printed:

    curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d '{"kind":"read_file","path":"/var/log/app.log","purpose":"looking into a report"}' \
      $PILOTTREE/api/v1/nodes/$NODE/operations
    curl -H "Authorization: Bearer $TOKEN" $PILOTTREE/api/v1/operations/$OPERATION

Deploy a version, which runs the commands the node was given:

    curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      -d '{"version":"1.4.0","purpose":"the Sunday hours"}' \
      $PILOTTREE/api/v1/nodes/$NODE/deployments

What happened on a node and below (needs `audit.read`):

    curl -H "Authorization: Bearer $TOKEN" "$PILOTTREE/api/v1/events?node=$NODE"

`server/src/demo.rs` is a longer example: it builds a whole project —
people, roles, grants, a tree, sessions, a delivery — through nothing but
this API.

## From a browser

The console's own way in is a cookie, set by signing in. A request that
changes something must come from the console's own origin (`Origin`, or
`Sec-Fetch-Site`); from anywhere else it is refused. A page at another
origin cannot use the API with someone's cookie; give it a token.

## Alerts, in

A monitoring tool sends alerts to an address of its own with a token of
its own (Admin → **Alerts**): `POST /api/v1/hooks/alerts/{id}`. It
can open an incident and nothing else.

## Agents

`/agent/v1` is where agents connect: a WebSocket, and inside it an
encrypted channel in which each side proves a key. It is not for anything
else; `docs/ARCHITECTURE.md` describes it.
