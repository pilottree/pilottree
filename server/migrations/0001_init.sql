-- PilotTree's first schema (M0). Forward only.

-- ───────────────────────── registries (extension points) ─────────────────────────
-- Kinds of node, kinds of edge, capabilities and kinds of event are rows, so
-- an extension adds its own without a schema change. `source` is `core` or a
-- package identifier.

CREATE TABLE node_type (
    key             text PRIMARY KEY,
    source          text NOT NULL,
    icon            text,
    root            boolean NOT NULL DEFAULT false,
    allowed_parents text[]                       -- NULL: under anything
);

CREATE TABLE edge_type (
    key    text PRIMARY KEY,
    source text NOT NULL,
    color  text
);

CREATE TABLE capability (
    key       text PRIMARY KEY,
    source    text NOT NULL,
    class     text NOT NULL CHECK (class IN ('read', 'change')),
    ai_usable boolean NOT NULL
);

CREATE TABLE event_type (
    key      text PRIMARY KEY,
    source   text NOT NULL,
    category text NOT NULL
);

-- ───────────────────────── accounts and roles ─────────────────────────

CREATE TABLE account (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    username       text NOT NULL,
    display_name   text NOT NULL,
    email          text,
    password_hash  text,
    -- enrolling: the password is set, the second factor is not yet.
    status         text NOT NULL CHECK (status IN ('enrolling', 'active', 'disabled')),
    locale         text NOT NULL DEFAULT 'en',
    timezone       text NOT NULL DEFAULT 'UTC',
    linux_username text,
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_login_at  timestamptz,
    disabled_at    timestamptz
);
CREATE UNIQUE INDEX account_username_key ON account (lower(username));

-- A role is a group of people. Platform roles are the platform
-- administrator's to assign, project roles the project owner's.
CREATE TABLE role (
    id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    key      text NOT NULL UNIQUE,
    name     text NOT NULL,
    scope    text NOT NULL CHECK (scope IN ('platform', 'project')),
    built_in boolean NOT NULL DEFAULT false
);

CREATE TABLE role_member (
    role_id    uuid NOT NULL REFERENCES role ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    added_by   uuid REFERENCES account ON DELETE SET NULL,
    added_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id, account_id)
);

INSERT INTO role (key, name, scope, built_in) VALUES
    ('platform_admin', 'Platform administrator', 'platform', true),
    ('project_owner',  'Project owner',          'project',  true),
    ('member',         'Member',                 'project',  true);

-- ───────────────────────── the tree ─────────────────────────

CREATE TABLE environment (
    key           text PRIMARY KEY,
    name          text NOT NULL,
    sort_order    integer NOT NULL DEFAULT 0,
    is_production boolean NOT NULL DEFAULT false
);

INSERT INTO environment (key, name, sort_order, is_production) VALUES
    ('development', 'Development', 10, false),
    ('staging',     'Staging',     20, false),
    ('production',  'Production',  30, true);

CREATE TABLE node (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_id           uuid REFERENCES node ON DELETE RESTRICT,
    type                text NOT NULL REFERENCES node_type,
    name                text NOT NULL CHECK (name <> ''),
    status              text NOT NULL DEFAULT 'live'
                        CHECK (status IN ('live', 'planned', 'discovered', 'archived')),
    source              text NOT NULL DEFAULT 'manual'
                        CHECK (source IN ('manual', 'discovered', 'imported')),
    environment         text REFERENCES environment ON DELETE SET NULL,
    data_classification text[] NOT NULL DEFAULT '{}',
    -- The agent that acts for a node that has none of its own (M1).
    managed_by_agent    uuid,
    -- NULL: as the parent. The root always has one.
    ai_policy           text CHECK (ai_policy IN ('off', 'read', 'approval', 'full')),
    attrs               jsonb NOT NULL DEFAULT '{}',
    sort_order          integer NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT node_root_has_ai_policy CHECK (parent_id IS NOT NULL OR ai_policy IS NOT NULL),
    CONSTRAINT node_sibling_name_key UNIQUE (parent_id, name)
);
CREATE UNIQUE INDEX node_single_root ON node ((true)) WHERE parent_id IS NULL;
CREATE INDEX node_parent_idx ON node (parent_id);

CREATE FUNCTION node_refuse_cycle() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    ancestor uuid := NEW.parent_id;
BEGIN
    WHILE ancestor IS NOT NULL LOOP
        IF ancestor = NEW.id THEN
            RAISE EXCEPTION 'node % cannot be placed under itself', NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT parent_id INTO ancestor FROM node WHERE id = ancestor;
    END LOOP;
    RETURN NEW;
END $$;

CREATE TRIGGER node_refuse_cycle BEFORE INSERT OR UPDATE OF parent_id ON node
    FOR EACH ROW EXECUTE FUNCTION node_refuse_cycle();

CREATE TABLE edge (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    from_node  uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    to_node    uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    type       text NOT NULL REFERENCES edge_type,
    status     text NOT NULL DEFAULT 'live' CHECK (status IN ('live', 'planned')),
    attrs      jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT edge_not_to_itself CHECK (from_node <> to_node),
    CONSTRAINT edge_key UNIQUE (from_node, to_node, type)
);

-- ───────────────────────── grants ─────────────────────────
-- Never edited: a change is a revocation and a new row
-- (docs/decisions/0002-authorization-rules.md).

CREATE TABLE node_grant (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_type text NOT NULL CHECK (subject_type IN ('account', 'role', 'ai_of')),
    subject_id   uuid NOT NULL,
    node_id      uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    capability   text NOT NULL REFERENCES capability,
    effect       text NOT NULL CHECK (effect IN ('allow', 'approval', 'deny')),
    expires_at   timestamptz,
    reason       text,
    created_by   uuid REFERENCES account ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at   timestamptz,
    revoked_by   uuid REFERENCES account ON DELETE SET NULL,
    CONSTRAINT node_grant_view_is_not_approval CHECK (capability <> 'view' OR effect <> 'approval')
);
CREATE UNIQUE INDEX node_grant_active_key
    ON node_grant (subject_type, subject_id, node_id, capability) WHERE revoked_at IS NULL;
CREATE INDEX node_grant_node_idx ON node_grant (node_id) WHERE revoked_at IS NULL;

-- The emergency stop: no AI acts on the node or below it while a row is not lifted.
CREATE TABLE ai_halt (
    id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id   uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    reason    text,
    set_by    uuid REFERENCES account ON DELETE SET NULL,
    set_at    timestamptz NOT NULL DEFAULT now(),
    lifted_by uuid REFERENCES account ON DELETE SET NULL,
    lifted_at timestamptz
);

-- Bumped by any statement that changes what a decision is computed from, so
-- that a server knows its snapshot is stale with one cheap query.
CREATE TABLE authz_epoch (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    epoch     bigint NOT NULL
);
INSERT INTO authz_epoch (epoch) VALUES (1);

CREATE FUNCTION authz_epoch_bump() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE authz_epoch SET epoch = epoch + 1;
    RETURN NULL;
END $$;

CREATE TRIGGER authz_epoch_bump AFTER INSERT OR UPDATE OR DELETE ON node
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();
CREATE TRIGGER authz_epoch_bump AFTER INSERT OR UPDATE OR DELETE ON node_grant
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();
CREATE TRIGGER authz_epoch_bump AFTER INSERT OR UPDATE OR DELETE ON role_member
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();
CREATE TRIGGER authz_epoch_bump AFTER INSERT OR UPDATE OR DELETE ON role
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();
CREATE TRIGGER authz_epoch_bump AFTER INSERT OR DELETE OR UPDATE OF status ON account
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();
CREATE TRIGGER authz_epoch_bump AFTER INSERT OR UPDATE OR DELETE ON ai_halt
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();
CREATE TRIGGER authz_epoch_bump AFTER INSERT OR UPDATE OR DELETE ON capability
    FOR EACH STATEMENT EXECUTE FUNCTION authz_epoch_bump();

-- ───────────────────────── signing in ─────────────────────────

CREATE TABLE credential_totp (
    account_id         uuid PRIMARY KEY REFERENCES account ON DELETE CASCADE,
    -- Both encrypted with the master key. The pending secret becomes the
    -- secret once a code from it has been confirmed.
    secret_enc         bytea,
    pending_secret_enc bytea,
    created_at         timestamptz NOT NULL DEFAULT now(),
    last_step          bigint          -- the last time step accepted: a code is used once
);

CREATE TABLE credential_passkey (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id    uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    name          text NOT NULL,
    credential_id bytea NOT NULL UNIQUE,
    public_key    bytea NOT NULL,
    sign_count    bigint NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz
);

CREATE TABLE recovery_code (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    code_hash  bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz
);
CREATE INDEX recovery_code_account_idx ON recovery_code (account_id);

CREATE TABLE login_session (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    token_hash   bytea NOT NULL UNIQUE,
    -- second_factor: the password was right, the second factor is awaited.
    -- enroll: a new account setting up its second factor. full: signed in.
    stage        text NOT NULL CHECK (stage IN ('second_factor', 'enroll', 'full')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    reauth_at    timestamptz,
    ip           text,
    user_agent   text,
    revoked_at   timestamptz
);
CREATE INDEX login_session_account_idx ON login_session (account_id);

CREATE TABLE api_token (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id   uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    name         text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    -- The scope narrows what the account may do; it never adds.
    capabilities text[],                                    -- NULL: any capability
    node_id      uuid REFERENCES node ON DELETE CASCADE,    -- NULL: the whole tree
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz
);

-- An invitation to create an account, or (account_id set) to set the
-- credentials of an existing one again.
CREATE TABLE invite (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash   bytea NOT NULL UNIQUE,
    account_id   uuid REFERENCES account ON DELETE CASCADE,
    display_name text,
    email        text,
    roles        uuid[] NOT NULL DEFAULT '{}',
    created_by   uuid REFERENCES account ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz,
    revoked_at   timestamptz
);

CREATE TABLE setup_code (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    code_hash  bytea NOT NULL,
    purpose    text NOT NULL CHECK (purpose IN ('init', 'recover')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);

CREATE TABLE login_attempt (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username text NOT NULL,
    ip       text,
    at       timestamptz NOT NULL DEFAULT now(),
    success  boolean NOT NULL
);
CREATE INDEX login_attempt_username_idx ON login_attempt (lower(username), at);
CREATE INDEX login_attempt_ip_idx ON login_attempt (ip, at);

CREATE TABLE setting (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES account ON DELETE SET NULL
);

-- ───────────────────────── events ─────────────────────────
-- Append-only, each row chained to the one before by a hash. The audit
-- trail, the timeline and notifications are all read from here. A row holds
-- metadata and, for bulky or sensitive content, a reference into the data
-- directory — so redaction and retention never touch the chain.

CREATE TABLE event (
    seq        bigint PRIMARY KEY,
    id         uuid NOT NULL UNIQUE,
    at         timestamptz NOT NULL,
    type       text NOT NULL REFERENCES event_type,
    actor_type text NOT NULL CHECK (actor_type IN ('account', 'system')),
    actor_id   uuid,
    via        text NOT NULL CHECK (via IN ('web', 'api', 'cli', 'system')),
    node_id    uuid,                -- no foreign key: a node may be deleted, its history stays
    payload    jsonb NOT NULL DEFAULT '{}',
    blob_ref   text,
    request_id uuid,
    ip         text,
    prev_hash  bytea,
    hash       bytea NOT NULL
);
CREATE INDEX event_node_idx ON event (node_id, seq);
CREATE INDEX event_actor_idx ON event (actor_id, seq);
CREATE INDEX event_type_idx ON event (type, seq);

CREATE FUNCTION event_is_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the event log is append-only' USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE TRIGGER event_is_append_only BEFORE UPDATE OR DELETE ON event
    FOR EACH ROW EXECUTE FUNCTION event_is_append_only();
CREATE TRIGGER event_is_not_truncated BEFORE TRUNCATE ON event
    FOR EACH STATEMENT EXECUTE FUNCTION event_is_append_only();

CREATE TABLE notification (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    account_id uuid NOT NULL REFERENCES account ON DELETE CASCADE,
    event_seq  bigint NOT NULL REFERENCES event,
    created_at timestamptz NOT NULL DEFAULT now(),
    read_at    timestamptz
);
CREATE INDEX notification_account_idx ON notification (account_id, created_at DESC);

-- ───────────────────────── reserved for later milestones ─────────────────────────
-- In the model from the start so that the tables hanging on them need no
-- reshaping (SPEC §19). No API in M0.

CREATE TABLE work_item (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    title      text NOT NULL,
    owner_id   uuid REFERENCES account ON DELETE SET NULL,
    status     text NOT NULL DEFAULT 'open',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    closed_at  timestamptz
);

CREATE TABLE work_item_link (
    work_item_id uuid NOT NULL REFERENCES work_item ON DELETE CASCADE,
    kind         text NOT NULL,           -- node, session, delivery, deployment
    ref_id       uuid NOT NULL,
    PRIMARY KEY (work_item_id, kind, ref_id)
);

CREATE TABLE incident (
    id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    title     text NOT NULL,
    status    text NOT NULL DEFAULT 'open',
    owner_id  uuid REFERENCES account ON DELETE SET NULL,
    summary   text,
    opened_at timestamptz NOT NULL DEFAULT now(),
    closed_at timestamptz
);

CREATE TABLE incident_node (
    incident_id uuid NOT NULL REFERENCES incident ON DELETE CASCADE,
    node_id     uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    PRIMARY KEY (incident_id, node_id)
);

-- A pointer to a secret kept in an external secret manager; never its value.
CREATE TABLE secret_ref (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id    uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    name       text NOT NULL,
    backend    text NOT NULL,
    locator    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (node_id, name)
);
