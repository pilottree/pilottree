-- A person's own browser (M7): a container on a machine that runs them,
-- kept between runs with everything it is signed in to.

-- One for an account. It is made the first time its owner opens it and
-- removed — with what it holds — when its owner says so or the account
-- is disabled or deleted. A row whose account is gone stays until the
-- machine has said that nothing of the browser is left there.
CREATE TABLE browser_instance (
    id            uuid PRIMARY KEY,
    account_id    uuid REFERENCES account ON DELETE SET NULL,
    -- Whose it was, for the record of its removal.
    account_name  text NOT NULL,
    agent_id      uuid NOT NULL REFERENCES agent ON DELETE CASCADE,
    -- What its own sign-in takes, encrypted with the server's key.
    secret        bytea NOT NULL,
    desired       text NOT NULL CHECK (desired IN ('running', 'stopped', 'removed')),
    -- As its machine last said.
    state         text NOT NULL DEFAULT 'stopped' CHECK (state IN ('running', 'stopped', 'failed')),
    detail        text NOT NULL DEFAULT '',
    -- The port its picture is sent from, on the machine.
    port          integer NOT NULL DEFAULT 0,
    -- Whether its owner has let their own sessions act in it. Ends when
    -- the browser stops.
    lets_ai       boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL,
    -- When it was last asked to run, and when it was last looked at or
    -- acted in.
    asked_at      timestamptz,
    last_used_at  timestamptz,
    stopped_at    timestamptz,
    -- Why it last stopped: `idle`, `owner`, `manager`, `removed`.
    stop_reason   text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX browser_instance_account_idx ON browser_instance (account_id) WHERE desired <> 'removed';
CREATE INDEX browser_instance_agent_idx ON browser_instance (agent_id);

-- A browser opened from the console: as a preview is, an address that
-- works once, and then what the person's own browser holds, at an origin
-- that is not the console's.
CREATE TABLE browser_open (
    id               uuid PRIMARY KEY,
    instance_id      uuid NOT NULL REFERENCES browser_instance ON DELETE CASCADE,
    account_id       uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    -- The sign-in it was opened from: it ends when that does.
    login_session_id uuid NOT NULL REFERENCES login_session ON DELETE CASCADE,
    -- Whether only the picture is wanted, without the browser's own controls.
    embed            boolean NOT NULL DEFAULT false,
    ticket_hash      bytea NOT NULL UNIQUE,
    ticket_expires_at timestamptz NOT NULL,
    token_hash       bytea UNIQUE,
    created_at       timestamptz NOT NULL,
    expires_at       timestamptz NOT NULL,
    closed_at        timestamptz
);
CREATE INDEX browser_open_instance_idx ON browser_open (instance_id);

-- Where a browser went: the address without what follows a `?` or a `#`,
-- and when. Not what was typed, not what was shown.
CREATE TABLE browser_visit (
    seq          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    instance_id  uuid NOT NULL REFERENCES browser_instance ON DELETE CASCADE,
    url          text NOT NULL,
    title        text NOT NULL DEFAULT '',
    at           timestamptz NOT NULL
);
CREATE INDEX browser_visit_instance_idx ON browser_visit (instance_id, seq DESC);
CREATE INDEX browser_visit_at_idx ON browser_visit (at);

-- What a session's AI did in its owner's browser, or asked to do.
CREATE TABLE browser_action (
    id           uuid PRIMARY KEY,
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    instance_id  uuid NOT NULL REFERENCES browser_instance ON DELETE CASCADE,
    session_id   uuid NOT NULL,
    session_name text NOT NULL DEFAULT '',
    node_id      uuid,
    -- `open`, `click`, `type`, `press`.
    kind         text NOT NULL,
    -- What it is about, in words: an address, what is written on a button.
    -- Never what was typed.
    summary      text NOT NULL,
    url          text NOT NULL DEFAULT '',
    -- waiting: for its owner's word. allowed: said yes, not done yet.
    state        text NOT NULL CHECK (state IN ('waiting', 'allowed', 'refused', 'lapsed', 'done', 'failed')),
    error        text NOT NULL DEFAULT '',
    asked_at     timestamptz NOT NULL,
    decided_at   timestamptz,
    done_at      timestamptz
);
CREATE INDEX browser_action_instance_idx ON browser_action (instance_id, seq DESC);
CREATE INDEX browser_action_waiting_idx ON browser_action (instance_id) WHERE state = 'waiting';
