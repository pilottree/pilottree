-- Agents (M1): the program on each managed machine, what it last reported,
-- and the roll-out of a newer version of it.

-- Which kinds of node stand for a machine an agent can be installed on.
ALTER TABLE node_type ADD COLUMN hosts_agent boolean NOT NULL DEFAULT false;

CREATE TABLE agent (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    -- The node the agent reports for: one agent a node.
    node_id              uuid NOT NULL UNIQUE REFERENCES node ON DELETE CASCADE,
    name                 text NOT NULL CHECK (name <> ''),
    -- pending: a place is prepared and an enrolment code issued.
    -- active: an agent holds the key below. revoked: it no longer may.
    status               text NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
    -- The agent's long-lived public key. The private half never leaves its machine.
    public_key           bytea UNIQUE,
    created_by           uuid REFERENCES account ON DELETE SET NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    enrolled_at          timestamptz,
    revoked_at           timestamptz,
    -- As the agent last said when it connected.
    version              text,
    protocol             integer,
    target               text,
    host                 jsonb NOT NULL DEFAULT '{}',
    -- What the machine's own configuration allows (observe, modules, updates).
    limits               jsonb NOT NULL DEFAULT '{}',
    last_connected_at    timestamptz,
    last_seen_at         timestamptz,
    last_disconnected_at timestamptz,
    last_address         text,
    -- Set when people were told the agent is away; cleared when it is back.
    offline_notified_at  timestamptz,
    -- The last of the agent's own events kept here.
    acked_event_seq      bigint NOT NULL DEFAULT 0,
    -- The roll-out of a newer program.
    update_state         text NOT NULL DEFAULT 'idle'
                         CHECK (update_state IN ('idle', 'queued', 'waiting_approval', 'offered', 'confirming', 'failed')),
    update_version       text,
    update_detail        text,
    update_changed_at    timestamptz
);

CREATE TABLE agent_enrollment (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id    uuid NOT NULL REFERENCES agent ON DELETE CASCADE,
    secret_hash bytea NOT NULL UNIQUE,
    created_by  uuid REFERENCES account ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);

-- The latest whole picture of a machine. History is the event log's and,
-- later, the map's; this table is what the console shows now.
CREATE TABLE agent_inventory (
    agent_id    uuid PRIMARY KEY REFERENCES agent ON DELETE CASCADE,
    reported_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    -- Whether the report was longer than the server keeps.
    truncated   boolean NOT NULL DEFAULT false,
    data        jsonb NOT NULL
);

-- The column has been there since the first schema; now it has something to point at.
ALTER TABLE node
    ADD CONSTRAINT node_managed_by_agent_fkey
    FOREIGN KEY (managed_by_agent) REFERENCES agent ON DELETE SET NULL;

-- An event may now come from an agent.
ALTER TABLE event
    DROP CONSTRAINT event_actor_type_check,
    ADD CONSTRAINT event_actor_type_check CHECK (actor_type IN ('account', 'system', 'agent')),
    DROP CONSTRAINT event_via_check,
    ADD CONSTRAINT event_via_check CHECK (via IN ('web', 'api', 'cli', 'system', 'agent'));
