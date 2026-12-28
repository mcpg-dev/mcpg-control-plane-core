-- When an operator put the instance in quarantine, who and why; NULL while it
-- is not in quarantine. It is a fact of its own, apart from `state`, which
-- follows what the gateway does: only the quarantine endpoint sets it and
-- only the revive endpoint clears it.
ALTER TABLE instances ADD COLUMN quarantined_at TEXT NULL;
ALTER TABLE instances ADD COLUMN quarantined_by TEXT NULL;
ALTER TABLE instances ADD COLUMN quarantine_reason TEXT NULL;

UPDATE instances SET quarantined_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE state = 'quarantined';
