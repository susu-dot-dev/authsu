-- Include sandbox organizations in profile_pending so queue consumers observe sandbox creation, updates and deletion.
DROP TRIGGER orgs_pending_insert;
DROP TRIGGER orgs_pending_update;
DROP TRIGGER orgs_pending_delete;

CREATE TRIGGER orgs_pending_insert AFTER INSERT ON orgs
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('org', NEW.id);
END;

CREATE TRIGGER orgs_pending_update AFTER UPDATE OF name, expires_at ON orgs
WHEN OLD.name IS NOT NEW.name OR OLD.expires_at IS NOT NEW.expires_at
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('org', NEW.id);
END;

CREATE TRIGGER orgs_pending_delete AFTER DELETE ON orgs
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('org', OLD.id);
END;

-- Supports bounded scheduled cleanup of expired sandboxes without scanning standard organizations.
CREATE INDEX orgs_sandbox_expires_at ON orgs (expires_at, id) WHERE expires_at IS NOT NULL;
