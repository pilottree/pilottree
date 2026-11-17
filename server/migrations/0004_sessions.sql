-- Sessions (M2): a person's AI runtime on a machine, in a working directory
-- of its own; what a session on a node is given to work with; and where a
-- node's secrets are kept.

-- The Linux user an account's sessions run as, on every machine: `pt-…`.
-- Given the first time the account has a session, and never changed. The
-- column has been there since the first schema; no two accounts share one.
CREATE UNIQUE INDEX account_linux_username_key ON account (linux_username);

CREATE TABLE session (
    id                 uuid PRIMARY KEY,
    owner_id           uuid NOT NULL REFERENCES account ON DELETE RESTRICT,
    -- What the session is about.
    node_id            uuid NOT NULL REFERENCES node ON DELETE RESTRICT,
    -- The machine it runs on.
    agent_id           uuid NOT NULL REFERENCES agent ON DELETE RESTRICT,
    name               text NOT NULL CHECK (name <> ''),
    -- The kind of AI runtime, as the machine named it.
    runtime            text NOT NULL,
    -- The runtime's own name for the conversation, so that it can be resumed.
    conversation       text NOT NULL,
    linux_user         text NOT NULL,
    branch             text NOT NULL,
    -- The branch it started from; empty: the repository's default.
    base               text NOT NULL DEFAULT '',
    -- What a person asked for.
    desired            text NOT NULL CHECK (desired IN ('running', 'stopped', 'archived')),
    -- Counts the times it was asked to run.
    attempt            integer NOT NULL DEFAULT 1,
    -- What the machine last said. `idle` is waiting for the person.
    state              text NOT NULL
                       CHECK (state IN ('starting', 'running', 'idle', 'waiting_approval', 'stopped', 'failed', 'archived')),
    detail             text NOT NULL DEFAULT '',
    -- Whether others with session.watch may look.
    watchable          boolean NOT NULL DEFAULT true,
    port_base          integer,
    port_count         integer,
    disk_bytes         bigint,
    ahead              integer,
    dirty              boolean,
    limited            boolean NOT NULL DEFAULT false,
    activity_at        timestamptz,
    reported_at        timestamptz,
    created_at         timestamptz NOT NULL,
    updated_at         timestamptz NOT NULL,
    stopped_at         timestamptz,
    archived_at        timestamptz,
    -- Its files are to be removed from the machine; the row goes when they are.
    purge_requested_at timestamptz,
    purge_sent_at      timestamptz,
    purge_error        text
);
CREATE INDEX session_owner_idx ON session (owner_id);
CREATE INDEX session_agent_idx ON session (agent_id);
CREATE INDEX session_node_idx ON session (node_id);

-- What sessions on a node and below are given to work with: where the code
-- comes from, what to run first, which variables, which caches, whether a
-- database. The nearest one at or above a session's node applies.
CREATE TABLE session_setup (
    node_id    uuid PRIMARY KEY REFERENCES node ON DELETE CASCADE,
    definition jsonb NOT NULL,
    updated_at timestamptz NOT NULL,
    updated_by uuid REFERENCES account ON DELETE SET NULL
);

-- The table has been there since the first schema; now it is used.
ALTER TABLE secret_ref
    ADD COLUMN description text NOT NULL DEFAULT '',
    ADD COLUMN created_by uuid REFERENCES account ON DELETE SET NULL;
