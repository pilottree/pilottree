-- Extension modules (M8): programs someone else wrote, run on machines
-- for what PilotTree does not know by itself.

-- A module that is installed: its package exactly as its publisher signed
-- it, and what it says of itself. Installing one registers the kinds and
-- capabilities it names and nothing else: it runs nowhere until it is
-- switched on for a machine, and nobody may use it until they are granted
-- one of its capabilities.
CREATE TABLE extension (
    id                text PRIMARY KEY,
    version           text NOT NULL,
    manifest          jsonb NOT NULL,
    -- The names and sizes of the files in the package, for whoever looks.
    files             jsonb NOT NULL DEFAULT '[]',
    package           bytea NOT NULL,
    size              bigint NOT NULL,
    sha256            text NOT NULL,
    -- The public key that signed the package, and its signature. Empty:
    -- nobody signed it, and only a machine that takes packages placed by
    -- hand will run it.
    signer            text NOT NULL DEFAULT '',
    signature         text NOT NULL DEFAULT '',
    installed_by      uuid REFERENCES account ON DELETE SET NULL,
    installed_by_name text NOT NULL,
    installed_at      timestamptz NOT NULL
);

-- Where a module is switched on, one machine at a time, and what the
-- machine last said of it. Whether the machine takes it at all is the
-- machine's own to say.
CREATE TABLE extension_machine (
    extension_id    text NOT NULL REFERENCES extension ON DELETE CASCADE,
    agent_id        uuid NOT NULL REFERENCES agent ON DELETE CASCADE,
    enabled_by      uuid REFERENCES account ON DELETE SET NULL,
    enabled_by_name text NOT NULL,
    enabled_at      timestamptz NOT NULL,
    version         text NOT NULL DEFAULT '',
    state           text NOT NULL DEFAULT 'waiting'
                    CHECK (state IN ('waiting', 'fetching', 'ready', 'refused', 'failed')),
    code            text NOT NULL DEFAULT '',
    error           text NOT NULL DEFAULT '',
    -- It runs there as a user of its own.
    isolated        boolean NOT NULL DEFAULT false,
    reported_at     timestamptz,
    PRIMARY KEY (extension_id, agent_id)
);
CREATE INDEX extension_machine_agent_idx ON extension_machine (agent_id);

-- What a module finds on a machine waits with everything else that is
-- found, as an item of its own kind: `key` is the module's id, a colon,
-- and what the module calls the thing.
ALTER TABLE discovery_item DROP CONSTRAINT discovery_item_kind_check;
ALTER TABLE discovery_item ADD CONSTRAINT discovery_item_kind_check
    CHECK (kind IN ('container', 'unit', 'site', 'module'));
