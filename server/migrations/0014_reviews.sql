-- Review round trips (M8): what a reviewer says about a delivery, kept
-- with it, and the delivery that answers one that was sent back.

-- A remark on a delivery: about the whole of it, or about a line of a
-- file in its change. Written by whoever may read the delivery; never
-- edited.
CREATE TABLE delivery_comment (
    id          uuid PRIMARY KEY,
    seq         bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    delivery_id uuid NOT NULL REFERENCES delivery ON DELETE CASCADE,
    author_id   uuid,
    author_name text NOT NULL,
    -- The file the remark is about, as the change names it, and the line
    -- of its new content; both empty for a remark about the whole.
    path        text NOT NULL DEFAULT '',
    line        integer,
    body        text NOT NULL CHECK (body <> ''),
    created_at  timestamptz NOT NULL,
    -- Taken back by whoever wrote it.
    removed_at  timestamptz
);
CREATE INDEX delivery_comment_delivery_idx ON delivery_comment (delivery_id, seq);

-- The delivery this one answers: the same session's, sent back before.
ALTER TABLE delivery ADD COLUMN follows uuid;
