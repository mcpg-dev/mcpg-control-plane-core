-- The persons whom an owner removed from an org. A sign-in makes no membership
-- for them; an owner who adds the person again deletes the row.
CREATE TABLE org_member_removals (
    org_id      TEXT NOT NULL,
    user_id     TEXT NOT NULL,
    removed_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    removed_by  TEXT NULL,
    PRIMARY KEY (org_id, user_id)
);
