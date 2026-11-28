-- A step the machine heard of before it happened. A runtime asks the
-- machine whether it may use a tool, and the machine keeps what the tool
-- was about to be used on before it answers: `asked` is that answer, and
-- `unfinished` that nothing was heard of the tool afterwards — it was
-- refused, or its person said no, or it never said it was done. A record
-- kept before this says neither.
ALTER TABLE turn_step
    ADD COLUMN asked text NOT NULL DEFAULT '' CHECK (asked IN ('', 'allow', 'ask', 'deny')),
    ADD COLUMN unfinished boolean NOT NULL DEFAULT false;
