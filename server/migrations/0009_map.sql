-- The service map (M6): what machines were found to hold, what of it was
-- put on the map, what changed without anyone here doing it; alerts from
-- monitoring and the incidents they open; content packs.

-- Something found: a container (or the several of one compose service), a
-- systemd service of the machine's own, a name a reverse proxy answers to.
-- It is on no map and can be acted on by nobody until someone confirms it
-- — which makes a node of it, or ties it to one that is there already.
CREATE TABLE discovery_item (
    id            uuid PRIMARY KEY,
    seq           bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    agent_id      uuid NOT NULL REFERENCES agent ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('container', 'unit', 'site')),
    -- What it is called where it was found, in a way that survives its
    -- being made again: a compose project and service, a container's
    -- name, a unit's name, a domain.
    key           text NOT NULL,
    -- A name for the node it would be.
    name          text NOT NULL,
    -- What was seen of it last: image, state, ports, domains, where a
    -- proxy sends requests. Nothing a container says about itself.
    facts         jsonb NOT NULL DEFAULT '{}',
    state         text NOT NULL CHECK (state IN ('pending', 'bound', 'ignored')),
    node_id       uuid REFERENCES node ON DELETE SET NULL,
    -- Whether it was in the machine's last report, and running.
    present       boolean NOT NULL DEFAULT true,
    running       boolean NOT NULL DEFAULT true,
    first_seen    timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    missing_since timestamptz,
    stopped_since timestamptz,
    decided_by      uuid,
    decided_by_name text,
    decided_at      timestamptz,
    UNIQUE (agent_id, kind, key)
);
CREATE INDEX discovery_item_state_idx ON discovery_item (state, agent_id);
CREATE INDEX discovery_item_node_idx ON discovery_item (node_id) WHERE node_id IS NOT NULL;

-- Where a proxy sends what a name is asked: the item it leads to, when
-- that could be told, and the destination as the configuration has it.
CREATE TABLE discovery_link (
    from_item uuid NOT NULL REFERENCES discovery_item ON DELETE CASCADE,
    target    text NOT NULL,
    to_item   uuid REFERENCES discovery_item ON DELETE CASCADE,
    type      text NOT NULL,
    PRIMARY KEY (from_item, target)
);

-- Files a machine is asked to keep an eye on, by whoever manages its node.
CREATE TABLE watch_file (
    node_id       uuid NOT NULL REFERENCES node ON DELETE CASCADE,
    path          text NOT NULL,
    added_by      uuid,
    added_by_name text NOT NULL,
    added_at      timestamptz NOT NULL,
    PRIMARY KEY (node_id, path)
);

-- The last fingerprint seen of something that should not change by
-- itself: a container's image, a watched file, what a name resolves to.
CREATE TABLE observed (
    agent_id    uuid NOT NULL REFERENCES agent ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('image', 'file', 'dns')),
    key         text NOT NULL,
    fingerprint text NOT NULL,
    seen_at     timestamptz NOT NULL,
    changed_at  timestamptz,
    PRIMARY KEY (agent_id, kind, key)
);

-- Where alerts come in from: a monitoring tool that is told an address
-- and a token. The token is kept as a hash.
CREATE TABLE alert_source (
    id            uuid PRIMARY KEY,
    name          text NOT NULL UNIQUE CHECK (name <> ''),
    token_hash    bytea NOT NULL,
    -- The node an alert is about when it names none that is known.
    node_id       uuid REFERENCES node ON DELETE SET NULL,
    -- Whether an alert that fires opens an incident.
    open_incident boolean NOT NULL DEFAULT true,
    created_by      uuid,
    created_by_name text NOT NULL,
    created_at    timestamptz NOT NULL,
    last_at       timestamptz
);

CREATE TABLE alert (
    id          uuid PRIMARY KEY,
    seq         bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    source_id   uuid NOT NULL REFERENCES alert_source ON DELETE CASCADE,
    -- The sender's own name for it: the same again is the same alert.
    key         text NOT NULL,
    title       text NOT NULL,
    severity    text NOT NULL DEFAULT '',
    state       text NOT NULL CHECK (state IN ('firing', 'resolved')),
    node_id     uuid REFERENCES node ON DELETE SET NULL,
    description text NOT NULL DEFAULT '',
    url         text NOT NULL DEFAULT '',
    labels      jsonb NOT NULL DEFAULT '{}',
    first_at    timestamptz NOT NULL,
    last_at     timestamptz NOT NULL,
    resolved_at timestamptz,
    -- How many times it was told while it fired.
    count       integer NOT NULL DEFAULT 1,
    incident_id uuid REFERENCES incident ON DELETE SET NULL
);
CREATE UNIQUE INDEX alert_firing_key ON alert (source_id, key) WHERE state = 'firing';
CREATE INDEX alert_node_idx ON alert (node_id, seq DESC);
CREATE INDEX alert_incident_idx ON alert (incident_id) WHERE incident_id IS NOT NULL;

-- An incident (the table is M0's): who opened it, how bad, what was said
-- while it was open.
ALTER TABLE incident
    ADD COLUMN seq            bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    ADD COLUMN severity       text NOT NULL DEFAULT '',
    ADD COLUMN opened_by      uuid,
    ADD COLUMN opened_by_name text NOT NULL DEFAULT '',
    ADD COLUMN updated_at     timestamptz NOT NULL DEFAULT now(),
    ADD CONSTRAINT incident_status_known CHECK (status IN ('open', 'mitigated', 'closed'));

CREATE TABLE incident_update (
    id          uuid PRIMARY KEY,
    seq         bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    incident_id uuid NOT NULL REFERENCES incident ON DELETE CASCADE,
    at          timestamptz NOT NULL,
    by_id       uuid,
    by_name     text NOT NULL,
    -- What was said; and the state it was moved to, if it was.
    text        text NOT NULL DEFAULT '',
    status      text
);
CREATE INDEX incident_update_idx ON incident_update (incident_id, seq);

-- A content pack: declarations and nothing that runs. The whole of what
-- was installed is kept as it was read, with its checksum.
CREATE TABLE pack (
    id           text PRIMARY KEY,
    name         text NOT NULL,
    version      text NOT NULL,
    description  text NOT NULL DEFAULT '',
    author       text NOT NULL DEFAULT '',
    license      text NOT NULL DEFAULT '',
    content      jsonb NOT NULL,
    sha256       text NOT NULL,
    installed_by      uuid,
    installed_by_name text NOT NULL,
    installed_at timestamptz NOT NULL
);
