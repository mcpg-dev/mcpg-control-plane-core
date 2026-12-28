-- The persons whom an owner removed from an org. A sign-in makes no membership
-- for them; an owner who adds the person again deletes the row.
CREATE TABLE org_member_removals (
    org_id      UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    removed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_by  UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (org_id, user_id)
);

ALTER TABLE org_member_removals ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_iso_org_member_removals ON org_member_removals
    USING (org_id = current_setting('mcpg.org_id', true)::UUID)
    WITH CHECK (org_id = current_setting('mcpg.org_id', true)::UUID);
ALTER TABLE org_member_removals FORCE ROW LEVEL SECURITY;
