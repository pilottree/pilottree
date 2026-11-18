-- Shared memory and manuals (M5): what sessions tell each other and what
-- people are told about a node; a session's work handed to someone else;
-- and how long what was said and printed is kept.

-- Something a session or a person wants the next session to know. It
-- hangs on a node, and is read by whoever may read that node's memory.
CREATE TABLE memory_entry (
    id              uuid PRIMARY KEY,
    -- The order they were written in, whatever the clock says.
    seq             bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    node_id         uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    -- The repository the files it names are in, if the node has one.
    repository_node uuid,
    kind            text NOT NULL CHECK (kind IN ('decision', 'convention', 'pitfall', 'procedure', 'fact')),
    -- One line, for an index.
    summary         text NOT NULL CHECK (summary <> ''),
    body            text NOT NULL DEFAULT '',
    -- Files it is about, as the repository knows them, and a commit.
    paths           text[] NOT NULL DEFAULT '{}',
    commit_ref      text NOT NULL DEFAULT '',
    -- proposed: waits for someone to look. active: sessions are told it.
    -- stale: marked out of date. revoked: taken back; kept, never told.
    status          text NOT NULL CHECK (status IN ('proposed', 'active', 'stale', 'revoked')),
    actor_type      text NOT NULL CHECK (actor_type IN ('account', 'ai')),
    -- The person; for an AI, the person whose session it is.
    author_id       uuid NOT NULL,
    author_name     text NOT NULL,
    session_id      uuid,
    session_name    text,
    -- The turn it was written in, once that turn's record has arrived.
    turn_id         uuid,
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    decided_by      uuid,
    decided_by_name text,
    decided_at      timestamptz,
    decision_note   text NOT NULL DEFAULT '',
    -- The entry this one is to take the place of once it is approved, and
    -- the entry that took this one's place.
    supersedes      uuid,
    replaced_by     uuid,
    -- A file it names was changed since: someone should look at it again.
    needs_check     boolean NOT NULL DEFAULT false,
    check_reason    text NOT NULL DEFAULT '',
    check_turn      uuid
);
CREATE INDEX memory_entry_node_idx ON memory_entry (node_id, seq DESC);
CREATE INDEX memory_entry_status_idx ON memory_entry (status);
CREATE INDEX memory_entry_session_idx ON memory_entry (session_id) WHERE session_id IS NOT NULL;

-- Each time an entry was handed to someone: found by a search, read in
-- full, or listed to a session as it started.
CREATE TABLE memory_use (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    entry_id   uuid NOT NULL REFERENCES memory_entry ON DELETE CASCADE,
    how        text NOT NULL CHECK (how IN ('search', 'read')),
    actor_type text NOT NULL CHECK (actor_type IN ('account', 'ai')),
    account_id uuid NOT NULL,
    session_id uuid,
    -- The turn it was handed out in, once that turn's record has arrived.
    turn_id    uuid,
    at         timestamptz NOT NULL
);
CREATE INDEX memory_use_entry_idx ON memory_use (entry_id, at DESC);
CREATE INDEX memory_use_session_idx ON memory_use (session_id, at) WHERE session_id IS NOT NULL;

-- A node's page for people: what it is, who answers for it, how to get
-- in, what is usually done, whom to ask. What is published is here; every
-- version, published or not, is in `manual_version`.
CREATE TABLE manual (
    node_id           uuid PRIMARY KEY REFERENCES node ON DELETE CASCADE,
    version_id        uuid NOT NULL,
    title             text NOT NULL,
    body              text NOT NULL,
    published_at      timestamptz NOT NULL,
    published_by      uuid,
    published_by_name text NOT NULL
);

CREATE TABLE manual_version (
    id              uuid PRIMARY KEY,
    seq             bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    node_id         uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    title           text NOT NULL CHECK (title <> ''),
    body            text NOT NULL,
    -- draft: waits for someone to publish it. published: it was, at some
    -- time. rejected: sent back.
    status          text NOT NULL CHECK (status IN ('draft', 'published', 'rejected')),
    actor_type      text NOT NULL CHECK (actor_type IN ('account', 'ai')),
    author_id       uuid NOT NULL,
    author_name     text NOT NULL,
    session_id      uuid,
    created_at      timestamptz NOT NULL,
    decided_by      uuid,
    decided_by_name text,
    decided_at      timestamptz,
    decision_note   text NOT NULL DEFAULT ''
);
CREATE INDEX manual_version_node_idx ON manual_version (node_id, seq DESC);

-- A session's work handed to someone else. The session does not move: its
-- branch is sent to where the code comes from, a summary says where the
-- work stands, and whoever takes it starts a session of their own from
-- that branch.
CREATE TABLE handover (
    id            uuid PRIMARY KEY,
    seq           bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    session_id    uuid NOT NULL,
    session_name  text NOT NULL,
    node_id       uuid NOT NULL,
    node_name     text NOT NULL,
    agent_id      uuid,
    from_id       uuid NOT NULL,
    from_name     text NOT NULL,
    -- Whom it is for; nobody in particular when empty.
    to_id         uuid,
    to_name       text,
    -- In the words of whoever hands it over.
    note          text NOT NULL DEFAULT '',
    -- Where the work stands, put together from the records. Markdown.
    summary       text NOT NULL DEFAULT '',
    branch        text NOT NULL,
    -- The branch the session was started from, which the work goes back to.
    base          text NOT NULL DEFAULT '',
    head_commit   text NOT NULL DEFAULT '',
    -- sending: the machine is sending the branch. ready: it can be taken.
    state         text NOT NULL CHECK (state IN ('sending', 'ready', 'failed', 'taken', 'withdrawn')),
    error         text NOT NULL DEFAULT '',
    sent_at       timestamptz,
    taken_by      uuid,
    taken_by_name text,
    taken_session uuid,
    created_at    timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL
);
CREATE INDEX handover_node_idx ON handover (node_id, seq DESC);
CREATE INDEX handover_to_idx ON handover (to_id) WHERE state = 'ready';

-- A session that carries on someone else's work begins at their branch.
ALTER TABLE session
    ADD COLUMN start_from  text NOT NULL DEFAULT '',
    ADD COLUMN handover_id uuid;

-- What was said and printed is kept for as long as the settings say; that
-- something happened is kept for good.
ALTER TABLE turn ADD COLUMN content_expired_at timestamptz;
ALTER TABLE delivery ADD COLUMN content_expired_at timestamptz;
ALTER TABLE operation ADD COLUMN output_expired_at timestamptz;
