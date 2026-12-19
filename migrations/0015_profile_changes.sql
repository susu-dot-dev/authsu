-- A mark per user, agent or organization that changed since a consumer was last told, and nothing about what changed.
--
-- Every change replaces the subject's mark with a new one, so a sender that observed an earlier mark cannot remove the
-- one a later change left, and a subject changed many times is one mark. AUTOINCREMENT, so a number is never reused,
-- even after its row is gone. A deleted subject keeps a mark: that is how its deletion is announced.
-- The triggers write only this table, which has none, so they stay flat for D1.
CREATE TABLE profile_pending (
    marker       INTEGER PRIMARY KEY AUTOINCREMENT,

    subject_kind TEXT    NOT NULL
                         CHECK (subject_kind IN ('user', 'agent', 'org')),
    subject_id   TEXT    NOT NULL
                         CHECK (length(subject_id) = 36 AND subject_id NOT GLOB '*[^0-9a-f-]*'),

    UNIQUE (subject_kind, subject_id)
);

-- An update that changes nothing a consumer shows marks nothing.

CREATE TRIGGER users_pending_insert AFTER INSERT ON users
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('user', NEW.id);
END;

CREATE TRIGGER users_pending_update AFTER UPDATE OF name, revoked_at, picture, picture_id ON users
WHEN OLD.name IS NOT NEW.name OR OLD.revoked_at IS NOT NEW.revoked_at
  OR OLD.picture IS NOT NEW.picture OR OLD.picture_id IS NOT NEW.picture_id
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('user', NEW.id);
END;

CREATE TRIGGER users_pending_delete AFTER DELETE ON users
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('user', OLD.id);
END;

CREATE TRIGGER agents_pending_insert AFTER INSERT ON agents
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('agent', NEW.id);
END;

CREATE TRIGGER agents_pending_update AFTER UPDATE OF name, revoked_at, picture, picture_id, sandbox_id, user_id ON agents
WHEN OLD.name IS NOT NEW.name OR OLD.revoked_at IS NOT NEW.revoked_at OR OLD.picture IS NOT NEW.picture
  OR OLD.picture_id IS NOT NEW.picture_id OR OLD.sandbox_id IS NOT NEW.sandbox_id OR OLD.user_id IS NOT NEW.user_id
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('agent', NEW.id);
END;

CREATE TRIGGER agents_pending_delete AFTER DELETE ON agents
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('agent', OLD.id);
END;

CREATE TRIGGER orgs_pending_insert AFTER INSERT ON orgs
WHEN NEW.kind = 'standard'
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('org', NEW.id);
END;

CREATE TRIGGER orgs_pending_update AFTER UPDATE OF name ON orgs
WHEN NEW.kind = 'standard' AND OLD.name IS NOT NEW.name
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('org', NEW.id);
END;

CREATE TRIGGER orgs_pending_delete AFTER DELETE ON orgs
WHEN OLD.kind = 'standard'
BEGIN
    INSERT OR REPLACE INTO profile_pending (subject_kind, subject_id) VALUES ('org', OLD.id);
END;
