-- Doing the same thing to several nodes (M8): first to one; then, when
-- the person who asked has looked at how that went and says so, to the
-- rest — one at a time or a few at once — and to none after one that
-- failed.

CREATE TABLE batch (
    id           uuid PRIMARY KEY,
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    -- What is done to each: the request as it was made, to be turned into
    -- an operation for each node when its turn comes.
    request      jsonb NOT NULL,
    capability   text NOT NULL,
    kind         text NOT NULL,
    summary      text NOT NULL,
    purpose      text NOT NULL DEFAULT '',
    -- How many at once, after the first.
    step_size    integer NOT NULL DEFAULT 1 CHECK (step_size BETWEEN 1 AND 50),
    -- first: the first node is being done. confirm: it went well; whoever
    -- asked has not yet said to go on. running: the rest are being done.
    state        text NOT NULL CHECK (state IN ('first', 'confirm', 'running', 'done', 'failed', 'cancelled')),
    detail       text NOT NULL DEFAULT '',
    account_id   uuid NOT NULL,
    account_name text NOT NULL,
    created_at   timestamptz NOT NULL,
    confirmed_at timestamptz,
    finished_at  timestamptz
);
CREATE INDEX batch_account_idx ON batch (account_id, seq DESC);
CREATE INDEX batch_open_idx ON batch (state) WHERE state IN ('first', 'confirm', 'running');

-- The nodes of a batch, in the order they are done, and the operation
-- each came to. Every one is an operation like any other: asked for by
-- whoever started the batch, decided by the core for that node, kept.
CREATE TABLE batch_member (
    batch_id     uuid NOT NULL REFERENCES batch ON DELETE CASCADE,
    position     integer NOT NULL,
    node_id      uuid NOT NULL,
    node_name    text NOT NULL,
    operation_id uuid,
    state        text NOT NULL DEFAULT 'pending'
                 CHECK (state IN ('pending', 'asked', 'done', 'failed', 'skipped')),
    PRIMARY KEY (batch_id, position)
);
CREATE INDEX batch_member_operation_idx ON batch_member (operation_id) WHERE operation_id IS NOT NULL;
