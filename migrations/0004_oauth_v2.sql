-- OAuth v2: the grant's agent may be absent for a trusted client, and an access
-- token records its own resource and whether it was issued by a token exchange.
--
-- Two tables change shape, and SQLite cannot alter what changes: a NOT NULL
-- column cannot be made nullable, a table-level UNIQUE cannot be dropped, and a
-- CHECK cannot be added. So each is replaced by a table of the next version,
-- oauth_grants_v2 and oauth_access_tokens_v2, whose rows are copied from the
-- old ones, and the old tables are dropped. The new tables keep their names:
-- the version stays in the name so the next change of this kind can follow the
-- same steps, and nothing is renamed back.
--
-- No other table refers to either of them, apart from the access token's key to
-- its grant, which moves to the new tables together. Nothing but the grant's
-- delete trigger (below) is attached to them; it is recreated on the new grant
-- table, so the set of triggers is the same four as before ("Why only four
-- triggers" in 0001_schema.sql).
--
-- Foreign keys are enforced on D1 and cannot be turned off. Deferring them until
-- the end of the migration's transaction lets the tables be created, filled and
-- dropped in the order that reads best (the Cloudflare D1 documentation says to
-- do exactly this for a schema change). Deferring does not turn off the actions:
-- dropping a table that others refer to removes their rows if their key says ON
-- DELETE CASCADE. The old grant table is referred to only by the old access
-- table, whose key has no action, and that is dropped first; the old tables are
-- not referred to by any secret (a secret is the parent), so no secret is
-- removed by the drops. The secrets are kept: the new rows have the same ids and
-- kinds as the old ones and refer to the same secrets.
PRAGMA defer_foreign_keys = on;

-- ---------------------------------------------------------------------------
-- Grants
-- ---------------------------------------------------------------------------

-- oauth_grants as 0001_schema.sql declares it (read its comments for what each
-- column is), except for agent_id.
--
-- agent_id is NULL for a grant that has no agent of its own, which only a
-- trusted client has (the same clients as internal/resource's ProductionClientID
-- and DevelopmentClientID: https://app.susu.dev/oauth/client.json, and
-- http://localhost:9894/oauth/client.json in development). Every other client's
-- grant is held by an agent, as before, so the CHECK restates that fact and a
-- write that would leave an untrusted client's grant without one fails as a
-- constraint failure. The list of trusted clients is code and the CHECK holds a
-- copy of it: a trusted client added there needs a migration here, which is the
-- price of the database refusing what Go would never write.
--
-- Nothing writes a NULL agent_id yet: the store's consent write still fails when
-- it finds no agent, and it does so on client_id, which it writes NULL exactly
-- then (see insertGrantQuery), because this column no longer says it by being
-- NOT NULL.
CREATE TABLE oauth_grants_v2 (
    id             TEXT    PRIMARY KEY
                           CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    kind           TEXT    NOT NULL DEFAULT 'oauth_grant'
                           CHECK (kind = 'oauth_grant'),

    -- The subject: whose authority the grant carries. Grants die with the
    -- account, as keys do.
    user_id        TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,

    -- The agent that holds the grant: the actor. NULL only for a trusted client
    -- (see the CHECK below). A consent write that finds no agent for a client
    -- that needs one fails as a constraint failure and creates nothing (see the
    -- store's CreateGrant).
    agent_id       TEXT    REFERENCES agents (id) ON DELETE CASCADE,

    client_id      TEXT    NOT NULL
                           CHECK (typeof(client_id) = 'text'
                                  AND instr(client_id, char(0)) = 0
                                  AND length(cast(client_id AS BLOB)) BETWEEN 1 AND 512),

    client_name    TEXT    NOT NULL
                           CHECK (typeof(client_name) = 'text'
                                  AND instr(client_name, char(0)) = 0
                                  AND length(cast(client_name AS BLOB)) BETWEEN 1 AND 128),

    redirect_uri   TEXT    NOT NULL
                           CHECK (typeof(redirect_uri) = 'text'
                                  AND instr(redirect_uri, char(0)) = 0
                                  AND length(cast(redirect_uri AS BLOB)) BETWEEN 1 AND 512),

    resource       TEXT    NOT NULL
                           CHECK (typeof(resource) = 'text'
                                  AND instr(resource, char(0)) = 0
                                  AND length(cast(resource AS BLOB)) BETWEEN 1 AND 128),

    scope          TEXT    NOT NULL
                           CHECK (typeof(scope) = 'text'
                                  AND instr(scope, char(0)) = 0
                                  AND length(cast(scope AS BLOB)) BETWEEN 1 AND 256),

    code_challenge TEXT    NOT NULL
                           CHECK (typeof(code_challenge) = 'text'
                                  AND instr(code_challenge, char(0)) = 0
                                  AND length(cast(code_challenge AS BLOB)) = 43),

    nonce          TEXT    CHECK (nonce IS NULL
                                  OR (typeof(nonce) = 'text'
                                      AND instr(nonce, char(0)) = 0
                                      AND length(cast(nonce AS BLOB)) BETWEEN 1 AND 128)),

    auth_time      INTEGER NOT NULL,

    -- The replay guard of the consent: UNIQUE, as in 0001_schema.sql. Do not
    -- remove the UNIQUE.
    granted_from   BLOB    NOT NULL UNIQUE
                           CHECK (typeof(granted_from) = 'blob' AND length(granted_from) = 32),

    -- Deleting the secret deletes this row. The reverse is the trigger below.
    FOREIGN KEY (id, kind) REFERENCES secrets (id, kind) ON DELETE CASCADE,

    CHECK (agent_id IS NOT NULL
           OR client_id IN ('https://app.susu.dev/oauth/client.json',
                            'http://localhost:9894/oauth/client.json'))
);

INSERT INTO oauth_grants_v2 (id, kind, user_id, agent_id, client_id, client_name, redirect_uri, resource, scope,
                             code_challenge, nonce, auth_time, granted_from)
SELECT id, kind, user_id, agent_id, client_id, client_name, redirect_uri, resource, scope,
       code_challenge, nonce, auth_time, granted_from
FROM oauth_grants;

-- A user's grants (listed newest first by id, a UUIDv7, which is the sort key
-- and the pagination cursor), and to revoke them with the account.
CREATE INDEX oauth_grants_v2_user_id ON oauth_grants_v2 (user_id, id);

-- An agent's grants, to revoke them with it.
CREATE INDEX oauth_grants_v2_agent_id ON oauth_grants_v2 (agent_id);

-- ---------------------------------------------------------------------------
-- Access tokens
-- ---------------------------------------------------------------------------

-- oauth_access_tokens as 0001_schema.sql declares it, with two more columns and
-- no longer one row per grant.
--
-- resource is the token's own audience, bounded as oauth_grants.resource is. It
-- is the grant's resource for a token a grant's own exchange or refresh issued,
-- and a token issued by an exchange may be for another.
--
-- exchanged is 0 for the grant's own access token, the one its code exchange and
-- its refresh tokens replace in place, and 1 for a token that was issued from it
-- by a token exchange and is not replaced. A grant has at most one of the first
-- kind, which is what the unique index below says; it may have any number of the
-- second.
--
-- The grant's key has no ON DELETE action, as before, and for the same reason:
-- the grant's delete trigger deletes the token's secret, whose own key then
-- deletes this row, before the statement that deleted the grant ends and its key
-- is checked. A cascade here and a delete trigger on this table would each be
-- correct and together are one trigger too many ("Why only four triggers").
CREATE TABLE oauth_access_tokens_v2 (
    id       TEXT    PRIMARY KEY
                     CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    kind     TEXT    NOT NULL DEFAULT 'oauth_access'
                     CHECK (kind = 'oauth_access'),

    scope    TEXT    NOT NULL
                     CHECK (typeof(scope) = 'text'
                            AND instr(scope, char(0)) = 0
                            AND length(cast(scope AS BLOB)) BETWEEN 1 AND 256),

    grant_id TEXT    NOT NULL REFERENCES oauth_grants_v2 (id),

    resource TEXT    NOT NULL
                     CHECK (typeof(resource) = 'text'
                            AND instr(resource, char(0)) = 0
                            AND length(cast(resource AS BLOB)) BETWEEN 1 AND 128),

    exchanged INTEGER NOT NULL DEFAULT 0
                      CHECK (exchanged IN (0, 1)),

    -- Deleting the secret deletes this row. Deleting this row alone leaves the
    -- secret, which is inert: it has no row to be an access token with.
    FOREIGN KEY (id, kind) REFERENCES secrets (id, kind) ON DELETE CASCADE
);

-- One primary token per grant: the one the grant's own exchange and refresh
-- replace in place. Partial, so exchanged tokens are not limited.
CREATE UNIQUE INDEX oauth_access_primary ON oauth_access_tokens_v2 (grant_id) WHERE exchanged = 0;

-- Every token of a grant, whatever it is. oauth_access_primary is partial, and
-- SQLite uses a partial index only for a query whose WHERE implies its predicate,
-- so without this index each lookup of a grant's tokens that does not say
-- exchanged = 0 scans the whole table: the grant's delete trigger, the check of
-- this table's key to its grant (which has no ON DELETE action, so SQLite looks for
-- children at every grant delete), the revocations that join grants to their tokens
-- (an account's, an agent's, a grant's, a refresh token's) and the supersede at
-- every code exchange. The table is no longer one row per grant, so the scan would
-- grow with the exchanged tokens.
CREATE INDEX oauth_access_tokens_v2_grant_id ON oauth_access_tokens_v2 (grant_id);

INSERT INTO oauth_access_tokens_v2 (id, kind, scope, grant_id, resource, exchanged)
SELECT t.id, t.kind, t.scope, t.grant_id, g.resource, 0
FROM oauth_access_tokens t
JOIN oauth_grants g ON g.id = t.grant_id;

-- ---------------------------------------------------------------------------
-- Replace the old tables
-- ---------------------------------------------------------------------------

-- The access table goes first: it refers to the grants. Dropping a table removes
-- its triggers and indexes with it, and runs no trigger, so no secret is deleted
-- here: the rows were copied under the same ids, and their secrets stay.
DROP TABLE oauth_access_tokens;
DROP TABLE oauth_grants;

-- The grant's delete trigger, as 0001_schema.sql declares it, on the new tables.
-- It is the only trigger that mentions either of them, so the schema still has
-- four triggers that delete a secret.
CREATE TRIGGER oauth_grants_v2_delete_secret AFTER DELETE ON oauth_grants_v2
BEGIN
    DELETE FROM secrets WHERE id = OLD.id AND kind = 'oauth_grant';
    DELETE FROM secrets WHERE kind = 'oauth_access'
        AND id IN (SELECT id FROM oauth_access_tokens_v2 WHERE grant_id = OLD.id);
END;
