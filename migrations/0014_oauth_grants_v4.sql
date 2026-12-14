-- OAuth grants v4: the size CHECKs of the grant and the access token are loosened from limits to guards.
--
-- 0005 sized scope to 256 bytes and resource to 128 to match Go's parsers. A resource that defines more
-- scopes than that (authsu's own API advertises twenty, 258 bytes) could not be consented to at all, and the
-- failure showed as "the scope is not valid for the resource" at the authorization endpoint, long after the
-- number was chosen. The cause is a CHECK doing a parser's job: a bound that is a decision (how many names a
-- request may carry) lives in Go, where changing it is a deploy, and the database keeps only a bound that
-- limits what one bad write can cost. That bound is chosen with room to spare, so it is never the one a
-- feature meets first.
--
-- So every text column here is held to a few times what Go accepts today, in the spirit of agents.scopes and
-- api_keys.scope (0001), whose CHECKs are, in their own words, only a size backstop. Go's constants remain
-- the real limits and are not raised here, except the scope's, which is the one that was wrong. What stays
-- exact is what is structural and cannot grow: the challenge and the consent hash are digests of a fixed
-- size, and the holder agrees with the agent.
--
-- Like 0004 and 0005 this builds the next version of both tables and drops the old, rather than renaming:
-- renaming a table makes SQLite rewrite every key and trigger that names it to follow the old table, which here
-- would leave the access token's key and the grant's delete trigger attached to the table about to be dropped.
-- The steps are 0005's and so is the reasoning for them (the deferred keys, why no secret is removed by the
-- drops, why the access token's key to its grant has no ON DELETE action, why only four triggers delete a
-- secret). The new rows keep the ids and kinds of the old, so they keep their secrets.
--
-- THIS IS MEANT TO BE THE LAST REBUILD OF THESE TABLES FOR A SIZE. A column that must grow again is a plain
-- column on a table that exists: ADD COLUMN, not a rebuild (see 0005).
PRAGMA defer_foreign_keys = on;

-- ---------------------------------------------------------------------------
-- Grants
-- ---------------------------------------------------------------------------

-- oauth_grants_v3 as 0005 declares it (read its comments for what each column is), with the size CHECKs below
-- as guards.
CREATE TABLE oauth_grants_v4 (
    id             TEXT    PRIMARY KEY
                           CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    kind           TEXT    NOT NULL DEFAULT 'oauth_grant'
                           CHECK (kind = 'oauth_grant'),

    user_id        TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,

    held_by        TEXT    NOT NULL
                           CHECK (held_by IN ('user', 'agent')),

    agent_id       TEXT    REFERENCES agents (id) ON DELETE CASCADE,

    client_id      TEXT    NOT NULL
                           CHECK (typeof(client_id) = 'text'
                                  AND instr(client_id, char(0)) = 0
                                  AND length(cast(client_id AS BLOB)) BETWEEN 1 AND 4096),

    client_name    TEXT    NOT NULL
                           CHECK (typeof(client_name) = 'text'
                                  AND instr(client_name, char(0)) = 0
                                  AND length(cast(client_name AS BLOB)) BETWEEN 1 AND 1024),

    redirect_uri   TEXT    NOT NULL
                           CHECK (typeof(redirect_uri) = 'text'
                                  AND instr(redirect_uri, char(0)) = 0
                                  AND length(cast(redirect_uri AS BLOB)) BETWEEN 1 AND 4096),

    resource       TEXT    NOT NULL
                           CHECK (typeof(resource) = 'text'
                                  AND instr(resource, char(0)) = 0
                                  AND length(cast(resource AS BLOB)) BETWEEN 1 AND 1024),

    -- The scope a client may ask for is bounded in Go by what a sealed request can carry. This is only the
    -- guard against a write that was never parsed.
    scope          TEXT    NOT NULL
                           CHECK (typeof(scope) = 'text'
                                  AND instr(scope, char(0)) = 0
                                  AND length(cast(scope AS BLOB)) BETWEEN 1 AND 8192),

    -- A SHA-256 challenge, base64url: structural, so it stays exact.
    code_challenge TEXT    NOT NULL
                           CHECK (typeof(code_challenge) = 'text'
                                  AND instr(code_challenge, char(0)) = 0
                                  AND length(cast(code_challenge AS BLOB)) = 43),

    nonce          TEXT    CHECK (nonce IS NULL
                                  OR (typeof(nonce) = 'text'
                                      AND instr(nonce, char(0)) = 0
                                      AND length(cast(nonce AS BLOB)) BETWEEN 1 AND 1024)),

    auth_time      INTEGER NOT NULL,

    -- The replay guard of the consent: UNIQUE, as in 0001_schema.sql. Do not remove the UNIQUE.
    granted_from   BLOB    NOT NULL UNIQUE
                           CHECK (typeof(granted_from) = 'blob' AND length(granted_from) = 32),

    FOREIGN KEY (id, kind) REFERENCES secrets (id, kind) ON DELETE CASCADE,

    -- Named, because it is the name the store reads in the database's error to tell that an agent's grant had
    -- no usable agent (0005).
    CONSTRAINT grant_held_by CHECK ((held_by = 'agent' AND agent_id IS NOT NULL)
                                    OR (held_by = 'user' AND agent_id IS NULL))
);

INSERT INTO oauth_grants_v4 (id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
                             scope, code_challenge, nonce, auth_time, granted_from)
SELECT id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
       scope, code_challenge, nonce, auth_time, granted_from
FROM oauth_grants_v3;

CREATE INDEX oauth_grants_v4_user_id ON oauth_grants_v4 (user_id, id);

CREATE INDEX oauth_grants_v4_agent_id ON oauth_grants_v4 (agent_id);

-- ---------------------------------------------------------------------------
-- Access tokens
-- ---------------------------------------------------------------------------

-- oauth_access_tokens_v3 as 0005 declares it, with its key on the new grant table, and with the same guards
-- as the grant's scope and resource.
CREATE TABLE oauth_access_tokens_v4 (
    id       TEXT    PRIMARY KEY
                     CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    kind     TEXT    NOT NULL DEFAULT 'oauth_access'
                     CHECK (kind = 'oauth_access'),

    scope    TEXT    NOT NULL
                     CHECK (typeof(scope) = 'text'
                            AND instr(scope, char(0)) = 0
                            AND length(cast(scope AS BLOB)) BETWEEN 1 AND 8192),

    grant_id TEXT    NOT NULL REFERENCES oauth_grants_v4 (id),

    resource TEXT    NOT NULL
                     CHECK (typeof(resource) = 'text'
                            AND instr(resource, char(0)) = 0
                            AND length(cast(resource AS BLOB)) BETWEEN 1 AND 1024),

    exchanged INTEGER NOT NULL DEFAULT 0
                      CHECK (exchanged IN (0, 1)),

    FOREIGN KEY (id, kind) REFERENCES secrets (id, kind) ON DELETE CASCADE
);

INSERT INTO oauth_access_tokens_v4 (id, kind, scope, grant_id, resource, exchanged)
SELECT id, kind, scope, grant_id, resource, exchanged
FROM oauth_access_tokens_v3;

-- ---------------------------------------------------------------------------
-- Replace the old tables
-- ---------------------------------------------------------------------------

-- The access table goes first: it refers to the grants. Dropping a table removes its triggers and indexes with
-- it and runs no trigger, so no secret is deleted here. The indexes of the old tables go with them, including
-- oauth_access_primary, which is created again below under the same name.
DROP TABLE oauth_access_tokens_v3;
DROP TABLE oauth_grants_v3;

-- One primary token per grant (0005), created after the old table is dropped because it has the name of the old
-- table's index.
CREATE UNIQUE INDEX oauth_access_primary ON oauth_access_tokens_v4 (grant_id) WHERE exchanged = 0;

-- Every token of a grant, whatever it is: the lookups that do not say exchanged = 0 would otherwise scan the
-- table (0005).
CREATE INDEX oauth_access_tokens_v4_grant_id ON oauth_access_tokens_v4 (grant_id);

-- The grant's delete trigger, as 0005 declares it, on the new tables. It is the only trigger that mentions
-- either of them, so the schema still has four triggers that delete a secret.
CREATE TRIGGER oauth_grants_v4_delete_secret AFTER DELETE ON oauth_grants_v4
BEGIN
    DELETE FROM secrets WHERE id = OLD.id AND kind = 'oauth_grant';
    DELETE FROM secrets WHERE kind = 'oauth_access'
        AND id IN (SELECT id FROM oauth_access_tokens_v4 WHERE grant_id = OLD.id);
END;
