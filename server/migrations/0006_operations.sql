-- Operations (M3): what is done on a machine through PilotTree, the
-- approvals some of them wait for, rules about commands, the emergency
-- stop as machines report it, and deployments.

-- An AI is now an actor of its own kind — the account is its owner's —
-- and a tool call a way in.
ALTER TABLE event
    DROP CONSTRAINT event_actor_type_check,
    ADD CONSTRAINT event_actor_type_check CHECK (actor_type IN ('account', 'system', 'agent', 'ai')),
    DROP CONSTRAINT event_via_check,
    ADD CONSTRAINT event_via_check CHECK (via IN ('web', 'api', 'cli', 'system', 'agent', 'mcp'));

-- "On this node and below, a command like this gets this outcome."
CREATE TABLE command_rule (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id    uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    -- Words separated by spaces: `*` one argument, a final `**` the rest.
    pattern    text NOT NULL,
    effect     text NOT NULL CHECK (effect IN ('allow', 'approval', 'deny')),
    note       text NOT NULL DEFAULT '',
    created_by uuid REFERENCES account ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (node_id, pattern)
);
CREATE TRIGGER authz_epoch_bump AFTER INSERT OR UPDATE OR DELETE ON command_rule
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();

-- One thing asked of one machine. A row is kept whatever became of it:
-- refused, denied, lapsed, done. The node, the account and the session are
-- remembered by name as well, for when they are gone.
CREATE TABLE operation (
    id            uuid PRIMARY KEY,
    -- The order they were asked in, whatever the clock says.
    seq           bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    node_id       uuid NOT NULL,
    node_name     text NOT NULL,
    agent_id      uuid,
    capability    text NOT NULL,
    -- exec, read_file, write_file, service, logs.
    kind          text NOT NULL,
    -- What was asked, as the machine is told it — what a file is to hold
    -- included, so that whoever approves sees it. Never in the event log.
    action        jsonb NOT NULL,
    -- In one line, for a list: the command, the path.
    summary       text NOT NULL,
    actor_type    text NOT NULL CHECK (actor_type IN ('account', 'ai')),
    -- The person; for an AI, the person whose session it is.
    account_id    uuid NOT NULL,
    account_name  text NOT NULL,
    session_id    uuid,
    session_name  text,
    via           text NOT NULL,
    -- Why, in the words of whoever asked.
    purpose       text NOT NULL DEFAULT '',
    risk          text[] NOT NULL DEFAULT '{}',
    -- The asker's own name for the request: asking twice with the same
    -- name is asking once.
    request_key   text,
    deployment_id uuid,
    -- What step of a deployment it is: before, deploy, health, rollback.
    step          text,
    -- What the grants, the AI policy and the rules said when it was asked.
    decision      text NOT NULL CHECK (decision IN ('allow', 'approval', 'deny')),
    rule_id       uuid,
    state         text NOT NULL CHECK (state IN
                  ('waiting', 'accepted', 'sent', 'running', 'done', 'failed', 'refused', 'denied', 'expired', 'cancelled', 'lost')),
    -- When one that waits for an approval lapses.
    expires_at    timestamptz,
    decided_by    uuid,
    decided_by_name text,
    decided_at    timestamptz,
    decision_note text NOT NULL DEFAULT '',
    -- Approved by "the rest in this session": which one.
    standing_id   uuid,
    created_at    timestamptz NOT NULL,
    sent_at       timestamptz,
    started_at    timestamptz,
    finished_at   timestamptz,
    -- How it ended on the machine: done, refused, failed, timed_out, cancelled.
    outcome       text,
    -- Why it was refused or failed, as a name and in words.
    code          text NOT NULL DEFAULT '',
    reason        text NOT NULL DEFAULT '',
    exit_code     integer,
    truncated     boolean NOT NULL DEFAULT false,
    -- Where what it printed, or the file it read, is kept in the data
    -- directory. Never in the event log.
    output_ref    text,
    -- How long the program was given.
    timeout_seconds integer NOT NULL DEFAULT 0,
    -- While it is with the machine, nothing else with the same lock is sent.
    lock_key      text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX operation_request_key ON operation (account_id, request_key) WHERE request_key IS NOT NULL;
CREATE INDEX operation_node_idx ON operation (node_id, seq DESC);
CREATE INDEX operation_session_idx ON operation (session_id, seq DESC) WHERE session_id IS NOT NULL;
CREATE INDEX operation_open_idx ON operation (state) WHERE state IN ('waiting', 'accepted', 'sent', 'running');
CREATE INDEX operation_deployment_idx ON operation (deployment_id) WHERE deployment_id IS NOT NULL;

-- "Approve the rest in this session": what a session's AI asks under one
-- capability on one node is approved in that person's name, until it ends.
CREATE TABLE approval_standing (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id  uuid NOT NULL REFERENCES session ON DELETE CASCADE,
    node_id     uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    capability  text NOT NULL,
    granted_by  uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    granted_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    ended_at    timestamptz
);
CREATE UNIQUE INDEX approval_standing_active ON approval_standing (session_id, node_id, capability)
    WHERE ended_at IS NULL;

-- A machine's own emergency stop, as its agent last reported it.
ALTER TABLE agent
    ADD COLUMN local_halt        boolean NOT NULL DEFAULT false,
    ADD COLUMN local_halt_reason text NOT NULL DEFAULT '',
    ADD COLUMN local_halt_at     timestamptz;

-- How a node is deployed: the commands, written by whoever manages it.
CREATE TABLE deploy_definition (
    node_id    uuid PRIMARY KEY REFERENCES node ON DELETE CASCADE,
    definition jsonb NOT NULL,
    updated_by uuid REFERENCES account ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- One deployment of one version to one node, or one going back.
CREATE TABLE deployment (
    id               uuid PRIMARY KEY,
    -- The order they were started in, whatever the clock says.
    seq              bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    node_id          uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    kind             text NOT NULL CHECK (kind IN ('deploy', 'rollback')),
    version          text NOT NULL,
    -- What was live before, and is gone back to when this one fails.
    previous_version text,
    state            text NOT NULL CHECK (state IN
                     ('waiting', 'running', 'succeeded', 'failed', 'rolled_back', 'rollback_failed', 'cancelled')),
    step             text NOT NULL DEFAULT '',
    detail           text NOT NULL DEFAULT '',
    actor_type       text NOT NULL CHECK (actor_type IN ('account', 'ai')),
    account_id       uuid NOT NULL,
    account_name     text NOT NULL,
    session_id       uuid,
    purpose          text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL,
    finished_at      timestamptz
);
CREATE INDEX deployment_node_idx ON deployment (node_id, seq DESC);
-- One at a time on a node.
CREATE UNIQUE INDEX deployment_one_at_a_time ON deployment (node_id) WHERE state IN ('waiting', 'running');

-- The environment a node is in: its own, or the nearest one above it.
CREATE FUNCTION node_environment(target uuid) RETURNS text LANGUAGE sql STABLE AS $$
    WITH RECURSIVE up AS (
        SELECT id, parent_id, environment, 0 AS depth FROM node WHERE id = target
        UNION ALL
        SELECT n.id, n.parent_id, n.environment, up.depth + 1 FROM node n JOIN up ON n.id = up.parent_id
    )
    SELECT environment FROM up WHERE environment IS NOT NULL ORDER BY depth LIMIT 1
$$;
