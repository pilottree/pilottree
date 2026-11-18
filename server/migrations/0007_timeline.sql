-- The timeline (M4): what each turn of a session's conversation did,
-- deliveries of a session's work to the main branch, what a session
-- serves looked at from the console, and work items put to use.

-- One round of a conversation, as the machine it happened on recorded it.
-- The session, the node and the person are remembered by name as well,
-- for when they are gone: a session's row goes when its files do, its
-- history stays.
CREATE TABLE turn (
    id              uuid PRIMARY KEY,
    -- The order they were kept in, whatever the clocks say.
    seq             bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    session_id      uuid NOT NULL,
    session_name    text NOT NULL,
    -- What the session is about, and the repository its code comes from.
    node_id         uuid NOT NULL,
    node_name       text NOT NULL,
    repository_node uuid,
    machine_node_id uuid,
    agent_id        uuid,
    owner_id        uuid NOT NULL,
    owner_name      text NOT NULL,
    runtime         text NOT NULL,
    model           text NOT NULL DEFAULT '',
    -- Counts the session's turns, on the machine.
    number          integer NOT NULL,
    started_at      timestamptz NOT NULL,
    ended_at        timestamptz NOT NULL,
    received_at     timestamptz NOT NULL,
    outcome         text NOT NULL CHECK (outcome IN ('done', 'failed', 'interrupted')),
    detail          text NOT NULL DEFAULT '',
    -- By the AI: one line, and what kind of work it was. Empty: it did not say.
    title           text NOT NULL DEFAULT '',
    category        text NOT NULL DEFAULT '',
    -- What was said: for the owner and for transcript.read.
    prompt          text NOT NULL DEFAULT '',
    said            text NOT NULL DEFAULT '',
    -- The commits the working directory was at before and after.
    base_commit     text NOT NULL DEFAULT '',
    head_commit     text NOT NULL DEFAULT '',
    commit_error    text NOT NULL DEFAULT '',
    files           integer NOT NULL DEFAULT 0,
    added           integer NOT NULL DEFAULT 0,
    removed         integer NOT NULL DEFAULT 0,
    files_dropped   integer NOT NULL DEFAULT 0,
    patch           text NOT NULL DEFAULT '',
    patch_truncated boolean NOT NULL DEFAULT false,
    steps           integer NOT NULL DEFAULT 0,
    steps_dropped   integer NOT NULL DEFAULT 0,
    -- Decided by rules from what was done, never by what the AI says.
    risk            text[] NOT NULL DEFAULT '{}',
    -- passed, failed, or none: nothing that verifies anything was run.
    verified        text NOT NULL CHECK (verified IN ('passed', 'failed', 'none')),
    -- What in it has the shape of a credential, for someone to look at.
    suspected       text[] NOT NULL DEFAULT '{}',
    redacted_at     timestamptz,
    -- Undone on the session's branch: by whom, and the commit that did it.
    reverted_at      timestamptz,
    reverted_by      uuid,
    reverted_by_name text,
    revert_commit    text,
    -- The delivery that took it to the main branch.
    delivery_id     uuid
);
CREATE INDEX turn_node_idx ON turn (node_id, seq DESC);
CREATE INDEX turn_session_idx ON turn (session_id, seq DESC);
CREATE INDEX turn_owner_idx ON turn (owner_id, seq DESC);
CREATE INDEX turn_ended_idx ON turn (ended_at DESC);

-- What the AI did in a turn, in order.
CREATE TABLE turn_step (
    turn_id   uuid NOT NULL REFERENCES turn ON DELETE CASCADE,
    n         integer NOT NULL,
    -- read, search, edit, command, remote, web, other.
    kind      text NOT NULL,
    tool      text NOT NULL DEFAULT '',
    -- A command, a path, what was searched for.
    target    text NOT NULL DEFAULT '',
    ok        boolean,
    exit_code integer,
    at        timestamptz,
    millis    bigint,
    output    text NOT NULL DEFAULT '',
    truncated boolean NOT NULL DEFAULT false,
    -- test, build or check, when the command is one by the rules.
    verifies  text,
    PRIMARY KEY (turn_id, n)
);

-- The files a turn changed.
CREATE TABLE turn_file (
    turn_id uuid NOT NULL REFERENCES turn ON DELETE CASCADE,
    path    text NOT NULL,
    status  text NOT NULL,
    added   integer NOT NULL DEFAULT 0,
    removed integer NOT NULL DEFAULT 0,
    binary_file boolean NOT NULL DEFAULT false,
    PRIMARY KEY (turn_id, path)
);
CREATE INDEX turn_file_path_idx ON turn_file (path);

-- A turn someone asked to have undone, until the machine has answered.
CREATE TABLE turn_revert (
    id           uuid PRIMARY KEY,
    turn_id      uuid NOT NULL REFERENCES turn ON DELETE CASCADE,
    asked_by     uuid NOT NULL,
    asked_by_name text NOT NULL,
    asked_at     timestamptz NOT NULL,
    sent_at      timestamptz,
    answered_at  timestamptz,
    error        text NOT NULL DEFAULT ''
);
CREATE INDEX turn_revert_turn_idx ON turn_revert (turn_id);
CREATE UNIQUE INDEX turn_revert_one_at_a_time ON turn_revert (turn_id) WHERE answered_at IS NULL;

-- How deliveries on a node and below are checked, and who may approve:
-- the commands, written by whoever manages the node.
CREATE TABLE delivery_definition (
    node_id    uuid PRIMARY KEY REFERENCES node ON DELETE CASCADE,
    definition jsonb NOT NULL,
    updated_by uuid REFERENCES account ON DELETE SET NULL,
    updated_at timestamptz NOT NULL
);

-- A session's work, asked to be merged into the branch it came from.
CREATE TABLE delivery (
    id              uuid PRIMARY KEY,
    seq             bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    session_id      uuid NOT NULL,
    session_name    text NOT NULL,
    node_id         uuid NOT NULL,
    node_name       text NOT NULL,
    repository_node uuid,
    agent_id        uuid,
    submitter_id    uuid NOT NULL,
    submitter_name  text NOT NULL,
    title           text NOT NULL CHECK (title <> ''),
    description     text NOT NULL DEFAULT '',
    -- checking: the machine is looking at it. waiting: for a person.
    -- merging: approved, the machine is merging it.
    state           text NOT NULL CHECK (state IN
                    ('checking', 'waiting', 'failed', 'merging', 'merged', 'rejected', 'withdrawn')),
    -- Counts the times it was sent to the machine.
    run             integer NOT NULL DEFAULT 1,
    sent_at         timestamptz,
    -- How it was to be checked when it was submitted.
    checks          jsonb NOT NULL DEFAULT '[]',
    required        boolean NOT NULL DEFAULT false,
    own_approval    boolean NOT NULL DEFAULT false,
    target          text NOT NULL DEFAULT '',
    -- What the machine found when it last looked.
    head_commit     text NOT NULL DEFAULT '',
    target_branch   text NOT NULL DEFAULT '',
    target_commit   text NOT NULL DEFAULT '',
    dirty           boolean NOT NULL DEFAULT false,
    conflicts       text[] NOT NULL DEFAULT '{}',
    results         jsonb NOT NULL DEFAULT '[]',
    file_list       jsonb NOT NULL DEFAULT '[]',
    files           integer NOT NULL DEFAULT 0,
    added           integer NOT NULL DEFAULT 0,
    removed         integer NOT NULL DEFAULT 0,
    patch           text NOT NULL DEFAULT '',
    patch_truncated boolean NOT NULL DEFAULT false,
    error           text NOT NULL DEFAULT '',
    merged_commit   text NOT NULL DEFAULT '',
    decided_by      uuid,
    decided_by_name text,
    decided_at      timestamptz,
    decision_note   text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL,
    updated_at      timestamptz NOT NULL,
    merged_at       timestamptz
);
CREATE INDEX delivery_node_idx ON delivery (node_id, seq DESC);
CREATE INDEX delivery_session_idx ON delivery (session_id, seq DESC);
-- One at a time for a session.
CREATE UNIQUE INDEX delivery_one_open ON delivery (session_id) WHERE state IN ('checking', 'waiting', 'merging');

-- What a session serves on one of its own ports, opened from the console
-- by someone who may look at the session. The page is reached at another
-- origin than the console's; what proves who is looking there is kept
-- only as a hash.
CREATE TABLE preview (
    id               uuid PRIMARY KEY,
    session_id       uuid NOT NULL,
    port             integer NOT NULL,
    account_id       uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    -- The sign-in it was opened from: it ends when that does.
    login_session_id uuid NOT NULL REFERENCES login_session ON DELETE CASCADE,
    -- Used once, to open it.
    ticket_hash      bytea NOT NULL UNIQUE,
    ticket_expires_at timestamptz NOT NULL,
    -- What the browser holds afterwards.
    token_hash       bytea UNIQUE,
    created_at       timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    closed_at        timestamptz
);
CREATE INDEX preview_session_idx ON preview (session_id);

-- Work items have been there since the first schema; now they are used.
ALTER TABLE work_item
    ADD COLUMN description text NOT NULL DEFAULT '',
    ADD COLUMN created_by uuid REFERENCES account ON DELETE SET NULL,
    ADD CONSTRAINT work_item_status_check CHECK (status IN ('open', 'in_progress', 'done', 'dropped')),
    ADD CONSTRAINT work_item_title_check CHECK (title <> '');
ALTER TABLE work_item_link
    ADD COLUMN added_by uuid REFERENCES account ON DELETE SET NULL,
    ADD COLUMN added_at timestamptz NOT NULL DEFAULT now(),
    ADD CONSTRAINT work_item_link_kind_check CHECK (kind IN ('node', 'session', 'delivery', 'deployment'));
CREATE INDEX work_item_link_ref_idx ON work_item_link (kind, ref_id);
