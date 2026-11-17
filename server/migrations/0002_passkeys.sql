-- Passkeys (WebAuthn) as a second factor.

-- The table came with the first schema but nothing wrote to it. What the
-- WebAuthn library keeps about a credential (its public key, counter, backup
-- state) is one document it reads back whole.
ALTER TABLE credential_passkey
    DROP COLUMN public_key,
    DROP COLUMN sign_count,
    ADD COLUMN credential jsonb NOT NULL;
CREATE INDEX credential_passkey_account_idx ON credential_passkey (account_id);

-- A challenge handed to a browser and not answered yet. One per session and
-- purpose; starting again replaces it.
CREATE TABLE passkey_ceremony (
    session_id uuid NOT NULL REFERENCES login_session ON DELETE CASCADE,
    purpose    text NOT NULL CHECK (purpose IN ('register', 'sign_in', 'confirm')),
    state      jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (session_id, purpose)
);
