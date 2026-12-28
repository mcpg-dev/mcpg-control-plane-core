-- When an operator put the instance in quarantine, who and why; NULL while it
-- is not in quarantine. It is a fact of its own, apart from `state`, which
-- follows what the gateway does: only the quarantine endpoint sets it and
-- only the revive endpoint clears it.
ALTER TABLE instances ADD COLUMN quarantined_at TIMESTAMPTZ NULL;
ALTER TABLE instances ADD COLUMN quarantined_by TEXT NULL;
ALTER TABLE instances ADD COLUMN quarantine_reason TEXT NULL;

-- FORCEd RLS hides every row from the owner role outside an org scope, so the
-- backfill lifts FORCE for its one statement and restores it.
ALTER TABLE instances NO FORCE ROW LEVEL SECURITY;

UPDATE instances SET quarantined_at = now() WHERE state = 'quarantined';

ALTER TABLE instances FORCE ROW LEVEL SECURITY;
