# 0002 — How a permission is decided

2026-11-16 · decided by the owner (the rules) · implemented in `core/src/authz`

SPEC §4 says both "a child node's setting takes precedence" and "deny takes
precedence over allow", and leaves several other things open. These are the
rules. They are the specification of `core/src/authz`; its tests are written
against this document.

## A grant

Subject (an account, a project role, or "this account's AI"), node,
capability, effect (allow, approval, deny), optional expiry and reason.
A grant counts while `now < expires_at`. Grants are never edited: a change is
a revocation and a new grant.

Capabilities are rows in a registry. Each has a class — **read** or
**change** — and says whether an AI may hold it at all.

## A person

1. The subjects are the account and the project roles it belongs to. A
   personal grant and a role's grant rank the same.
2. Walk from the node towards the root. **The nearest node that has an active
   grant of the capability to any of the subjects decides.** Where several
   meet on that node, the strictest wins: deny > approval > allow.
3. No grant on the way: deny.
4. Any capability other than `view` also needs `view` to be allowed on the
   node. Otherwise **no capability implies another** (`write` does not give
   `read`). `view` itself is allowed or denied; it cannot wait for approval.

A consequence to keep visible: a denial on the root is overridden by an
allowance further down, including one made to a role the person belongs to.
The simulation page names the grant that decided.

## A person's AI

The strictest of:

- what the owner gets (above);
- the AI policy of the nearest node that has one, applied to the capability's
  class — none on the way to the root counts as off:

  | policy   | read  | change   |
  | -------- | ----- | -------- |
  | off      | deny  | deny     |
  | read     | allow | deny     |
  | approval | allow | approval |
  | full     | allow | allow    |

- the nearest grant made to "this account's AI", if there is one. Such a
  grant can only narrow.

Before that: an emergency stop on the node or above it denies everything to
every AI, and a capability an AI may not hold is denied. The dependency on
`view` applies to the AI's own `view`.

Never usable by an AI: `grant.manage`, `approval.decide`, `deliver.approve`,
`memory.approve`, `transcript.manage`.

## Changing what decisions are computed from

Only a person does; an AI never.

- **Grants.** Someone allowed `grant.manage` on the root — the project owner —
  may make any grant change. Otherwise the actor needs `grant.manage` on the
  grant's node, and for a change that can widen access (creating an allowance
  or an approval; revoking a denial or an approval) must be allowed that
  capability on that node themselves. Creating a denial and revoking an
  allowance can only narrow, and need `grant.manage` alone.

  *Why the owner is exempt:* with "nobody hands out what they do not have"
  applied to everyone, nobody could ever hand out a capability that an
  extension has just added, and an owner locked out of a subtree by a
  delegate's denial could not undo it.
- **Project roles** (membership): the project owner only — joining a role is
  receiving everything it holds. Platform roles are the platform
  administrator's and are not part of this module's tree.
- **AI policy** of a node: `grant.manage` on the node, or the project owner.
- **Moving a node**: `node.manage` and `grant.manage` on the node and on the
  new parent, since the move changes what the node inherits.
- **No change may leave the project without an owner**, now or at any later
  moment: grants that expire are taken into account. Disabling or deleting
  an account is such a change.

## Capabilities added to SPEC §4

- `approval.decide` — approve an operation waiting on this node. SPEC has
  "needs approval" but nothing that says who may approve.
- `node.manage` — create, edit, move, delete nodes and edges.
- `audit.read` — read the audit trail of the node.

`deploy` is dropped; `deploy.script` and `deploy.freeform` remain.

## Elsewhere (not in `core` yet)

- A session mounted on several nodes: its transcript needs `transcript.read`
  on all of them.
- A node visible under an invisible parent: the ancestors are shown as
  nameless placeholders.
- `session.manage` covers one's own sessions only.
- An API token's permission is its account's, intersected with the token's
  scope.
