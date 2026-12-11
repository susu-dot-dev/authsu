-- A recovery invitation attaches to an existing account instead of creating one
-- (docs/invitations_design.md). It is single use, and its use is recorded on the
-- invitation itself, since no account points at it.
--
-- No ON DELETE action: accounts are never deleted, so a delete that would leave
-- a recovery invitation behind is refused, as it is for the invitations an
-- account was created from.
--
-- The type and the target stand or fall together, so an invitation that grants
-- a role can never be mistaken for one that names an account, and the reverse.
ALTER TABLE invitations ADD COLUMN target_user_id TEXT REFERENCES users (id)
    CHECK ((type = 'recovery') = (target_user_id IS NOT NULL));

-- When the recovery was redeemed, in Unix seconds. NULL until then.
ALTER TABLE invitations ADD COLUMN redeemed_at INTEGER
    CHECK (redeemed_at IS NULL OR (typeof(redeemed_at) = 'integer' AND target_user_id IS NOT NULL));

-- Finds the open recovery of an account when a new one replaces it.
CREATE INDEX invitations_target_user_id ON invitations (target_user_id)
    WHERE target_user_id IS NOT NULL;
