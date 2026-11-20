-- When deployments happen, and several nodes deployed together (M8).

-- Set on a node, holding for it and everything below: a period in which
-- nothing is deployed, or the hours of the week in which deployments are
-- let through. Never edited: one is ended, and another set.
CREATE TABLE deploy_window (
    id              uuid PRIMARY KEY,
    node_id         uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    kind            text NOT NULL CHECK (kind IN ('freeze', 'hours')),
    -- freeze: nothing is deployed from starts_at until ends_at.
    starts_at       timestamptz,
    ends_at         timestamptz,
    -- hours: deployments are let through on these days of the week
    -- (1 Monday to 7 Sunday) between these minutes of the day, by a clock
    -- that is so many minutes ahead of UTC.
    days            smallint[] NOT NULL DEFAULT '{}',
    from_minute     integer,
    to_minute       integer,
    offset_minutes  integer NOT NULL DEFAULT 0,
    reason          text NOT NULL DEFAULT '',
    set_by          uuid,
    set_by_name     text NOT NULL,
    set_at          timestamptz NOT NULL,
    -- Taken back before its time, or — for hours — at all.
    lifted_at       timestamptz,
    lifted_by_name  text,
    CHECK ((kind = 'freeze') = (starts_at IS NOT NULL AND ends_at IS NOT NULL)),
    CHECK ((kind = 'hours') = (from_minute IS NOT NULL AND to_minute IS NOT NULL))
);
CREATE INDEX deploy_window_node_idx ON deploy_window (node_id) WHERE lifted_at IS NULL;

-- Nodes that are deployed together: in this order, the next only when
-- the one before is live and well; and when one fails, those already
-- done go back, last first. Kept on a node, and made of nodes at or
-- below it.
CREATE TABLE deploy_group (
    id          uuid PRIMARY KEY,
    node_id     uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    name        text NOT NULL CHECK (name <> ''),
    updated_by  uuid,
    updated_by_name text NOT NULL,
    updated_at  timestamptz NOT NULL,
    UNIQUE (node_id, name)
);
CREATE TABLE deploy_group_member (
    group_id  uuid NOT NULL REFERENCES deploy_group ON DELETE CASCADE,
    position  integer NOT NULL,
    node_id   uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    PRIMARY KEY (group_id, position),
    UNIQUE (group_id, node_id)
);

-- One deployment of one version to a group.
CREATE TABLE group_deployment (
    id           uuid PRIMARY KEY,
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    group_id     uuid,
    group_name   text NOT NULL,
    -- The node the group is kept on, for the record of it.
    node_id      uuid NOT NULL,
    version      text NOT NULL,
    state        text NOT NULL CHECK (state IN ('running', 'succeeded', 'rolled_back', 'rollback_failed', 'failed')),
    detail       text NOT NULL DEFAULT '',
    account_id   uuid NOT NULL,
    account_name text NOT NULL,
    purpose      text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL,
    finished_at  timestamptz
);
CREATE INDEX group_deployment_group_idx ON group_deployment (group_id, seq DESC);
-- One at a time for a group.
CREATE UNIQUE INDEX group_deployment_one_at_a_time ON group_deployment (group_id) WHERE state = 'running';

-- The deployments a group's deployment came to, node by node.
ALTER TABLE deployment ADD COLUMN group_deployment_id uuid;
CREATE INDEX deployment_group_idx ON deployment (group_deployment_id) WHERE group_deployment_id IS NOT NULL;
