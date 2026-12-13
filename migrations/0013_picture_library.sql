-- A user's picture library: uploaded images are rows of their own, so an upload
-- stands apart from whatever later uses it. docs/pictures_design.md.
--
-- id is what a client names a picture by. token is what the public URL carries
-- and what the stored objects are keyed by; it is a separate random value so
-- that seeing a picture on someone else's profile gives no handle to attach it.
CREATE TABLE pictures (
    id         TEXT    PRIMARY KEY
                       CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    -- Accounts are revoked, never deleted, so this never cascades in practice.
    user_id    TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,

    -- 16 random bytes as 32 lowercase hexadecimal characters.
    token      TEXT    NOT NULL UNIQUE
                       CHECK (length(token) = 32 AND token NOT GLOB '*[^0-9a-f]*'),

    created_at INTEGER NOT NULL
);

-- A user's pictures, newest first, and the per-user limit on how many exist.
CREATE INDEX pictures_user_id ON pictures (user_id, id);

-- An account and an agent show one picture: a built-in one in picture, or one of
-- the owner's library in picture_id, never both. picture_id has no ON DELETE
-- action, so a picture something still shows cannot be deleted. A foreign key
-- proves only that the picture exists; that it is the owner's is decided by the
-- write that sets it (see the store).
ALTER TABLE users ADD COLUMN picture_id TEXT REFERENCES pictures (id)
    CHECK (picture_id IS NULL OR picture = '');

-- A revoked agent shows no library picture, so that one it once showed can be
-- deleted: the revoking writes clear picture_id, and this holds them to it.
ALTER TABLE agents ADD COLUMN picture_id TEXT REFERENCES pictures (id)
    CHECK (picture_id IS NULL OR (picture = '' AND revoked_at IS NULL));

-- Finds what shows a picture, to count it and to refuse deleting it.
CREATE INDEX users_picture_id ON users (picture_id) WHERE picture_id IS NOT NULL;
CREATE INDEX agents_picture_id ON agents (picture_id) WHERE picture_id IS NOT NULL;
