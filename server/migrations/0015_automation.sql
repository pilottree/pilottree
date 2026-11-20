-- Tasks that run by themselves (M8): an AI session started by the clock
-- or by something that happened, as an identity that is nobody's.

-- A service identity is an account no person is behind: it never signs
-- in, has no password and no second factor, and is granted what it may
-- do like any account. Tasks run as one; a program outside PilotTree may
-- be given a token of one.
ALTER TABLE account ADD COLUMN kind text NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'service'));

-- A task: what an AI is told, where, as whom, when, for how long at
-- most, and who is told how it went.
CREATE TABLE automation (
    id            uuid PRIMARY KEY,
    seq           bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    name          text NOT NULL CHECK (name <> ''),
    -- What its session is about, and the machine it runs on.
    node_id       uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    agent_id      uuid NOT NULL REFERENCES agent ON DELETE CASCADE,
    -- Whom it runs as: a service identity.
    service_id    uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    runtime       text NOT NULL,
    prompt        text NOT NULL CHECK (prompt <> ''),
    -- By the clock: every so many minutes. Or by what happens: when an
    -- event of this kind is recorded on the node or below it.
    every_minutes integer CHECK (every_minutes IS NULL OR every_minutes BETWEEN 5 AND 527040),
    on_event      text,
    -- The longest a run is given once the AI has been told.
    max_minutes   integer NOT NULL DEFAULT 30 CHECK (max_minutes BETWEEN 1 AND 720),
    -- Who is told how each run went.
    recipient_id  uuid REFERENCES account ON DELETE SET NULL,
    -- Whether what a run changed is submitted as a delivery, for a person
    -- to approve.
    deliver       boolean NOT NULL DEFAULT false,
    enabled       boolean NOT NULL DEFAULT true,
    next_at       timestamptz,
    -- The last event looked at, for a task started by one.
    seen_event    bigint NOT NULL DEFAULT 0,
    updated_by    uuid,
    updated_by_name text NOT NULL,
    created_at    timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL,
    CHECK (every_minutes IS NOT NULL OR on_event IS NOT NULL)
);
CREATE INDEX automation_node_idx ON automation (node_id);

-- One run of a task.
CREATE TABLE automation_run (
    id            uuid PRIMARY KEY,
    seq           bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    automation_id uuid NOT NULL REFERENCES automation ON DELETE CASCADE,
    session_id    uuid,
    -- clock, event, or by hand.
    cause         text NOT NULL CHECK (cause IN ('clock', 'event', 'hand')),
    cause_event   bigint,
    -- starting: its session is being started. running: the AI was told.
    state         text NOT NULL CHECK (state IN ('starting', 'running', 'done', 'failed', 'timed_out', 'refused')),
    detail        text NOT NULL DEFAULT '',
    -- The turn it came to, and the delivery of what it changed.
    turn_id       uuid,
    delivery_id   uuid,
    started_at    timestamptz NOT NULL,
    told_at       timestamptz,
    finished_at   timestamptz
);
CREATE INDEX automation_run_automation_idx ON automation_run (automation_id, seq DESC);
CREATE UNIQUE INDEX automation_run_one_at_a_time ON automation_run (automation_id) WHERE state IN ('starting', 'running');
