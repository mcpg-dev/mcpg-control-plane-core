-- Whether the role names of the token were compared with the known ones when it
-- was made. A token without the check can carry any text as a role, also the
-- name of a role that grants something, so only `member` counts for it.
ALTER TABLE service_tokens ADD COLUMN roles_checked BOOLEAN NOT NULL DEFAULT FALSE;
