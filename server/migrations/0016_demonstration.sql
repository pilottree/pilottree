-- A demonstration: an installation of made-up people, whom anyone who
-- reaches its console may be, and a stand-in machine. The row is put here
-- when a server started as a demonstration finds a database that has never
-- held anything, and by nothing else: an installation that people use
-- cannot be turned into one, and a demonstration is never taken for an
-- installation — a server not started as one refuses this database.
CREATE TABLE demonstration (
    single boolean PRIMARY KEY DEFAULT true CHECK (single),
    began_at timestamptz NOT NULL,
    -- How far the story it shows has been told (server/src/demo.rs).
    told integer NOT NULL DEFAULT 0
);
