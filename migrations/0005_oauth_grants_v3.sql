-- OAuth grants v3: the grant says who holds it in a column of its own, instead
-- of by whether its agent is NULL, and the database refuses a grant whose holder
-- and agent disagree.
--
-- 0004 made agent_id nullable (a trusted client's grant has no agent), and with it
-- the grant row could no longer say "there is no agent" by failing a NOT NULL: a
-- consent write that found no agent had to fail somewhere else, which the store
-- did with a statement that wrote a row only to be refused. held_by replaces that.
-- The write that creates an agent's grant says held_by = 'agent' and takes agent_id
-- from a subselect that is NULL when the agent is not usable; the CHECK below then
-- refuses the row, by a name the store reads (grant_held_by).
--
-- Two tables are replaced, for the same reason as in 0004: SQLite cannot add a
-- NOT NULL column that has no default, nor a table-level CHECK, to a table that
-- exists, so the grant table is built again, and the access token table with it,
-- because its key refers to the grant table. The replacements are
-- oauth_grants_v3 and oauth_access_tokens_v3. Nothing is renamed back: the version
-- stays in the name, as 0004 said it would.
--
-- THIS IS MEANT TO BE THE LAST REBUILD OF THESE TABLES. Two decisions follow from
-- that.
--
-- First, the CHECK states only what is structural: a grant held by an agent has
-- one, and a grant held by the user has none. It does NOT list the trusted
-- clients, as 0004's CHECK did. Whether a client may hold a grant without an agent
-- is authorization, not structure: it changes whenever a trusted client is added,
-- and a list in the CHECK would need this rebuild again each time, because a CHECK
-- cannot be altered or dropped in place. The list belongs where it can change
-- without a migration, in the write: the store's CreateUserGrant binds the
-- trusted ids from code and writes the row only if the client is one of them
-- (internal/audience.TrustedClients). A trusted client added later is a change of
-- code.
--
-- Second, a plain column is not a reason to rebuild. SQLite adds a column with
-- ALTER TABLE ... ADD COLUMN (nullable, or NOT NULL with a DEFAULT, and with
-- per-column CHECKs and a REFERENCES that default to NULL), so the next attribute
-- of a grant or a token is one of those. What forces a rebuild is only what
-- ADD COLUMN cannot do: a table-level CHECK, a UNIQUE or a NOT NULL without a
-- default on existing rows, or changing a column. Keep new rules of that kind out
-- of these tables, or accept the rebuild.
--
-- The steps are 0004's. No other table refers to either table, apart from the
-- access token's key to its grant, which moves to the new tables together. The
-- grant's delete trigger is recreated on the new grant table, so the schema keeps
-- the four triggers that delete a secret ("Why only four triggers" in
-- 0001_schema.sql).
--
-- Foreign keys are enforced on D1 and cannot be turned off, so they are deferred
-- to the end of the migration's transaction (as the Cloudflare D1 documentation
-- says for a schema change), which lets the tables be created, filled and dropped
-- in the order that reads best. Deferring does not turn off the actions: dropping
-- a table that others refer to removes their rows if their key says ON DELETE
-- CASCADE. The old grant table is referred to only by the old access token table,
-- whose key has no action, and that is dropped first. No secret refers to either
-- (a secret is the parent), so no secret is removed by the drops, and the new
-- rows keep the ids and kinds of the old ones, so they keep their secrets.
PRAGMA defer_foreign_keys = on;

-- ---------------------------------------------------------------------------
-- Grants
-- ---------------------------------------------------------------------------

-- oauth_grants_v2 as 0004 declares it (read its comments, and 0001_schema.sql's,
-- for what each column is), with held_by, and with its CHECK on agent_id and
-- client_id replaced by the structural one.
CREATE TABLE oauth_grants_v3 (
    id             TEXT    PRIMARY KEY
                           CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    kind           TEXT    NOT NULL DEFAULT 'oauth_grant'
                           CHECK (kind = 'oauth_grant'),

    -- The subject: whose authority the grant carries. Grants die with the
    -- account, as keys do.
    user_id        TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,

    -- Who holds the grant. 'agent': an agent, which agent_id names. 'user': the
    -- user themselves, with no agent, which only a trusted client's grant is (the
    -- write decides that: see above). Written by the store with the grant, never
    -- inferred from agent_id.
    held_by        TEXT    NOT NULL
                           CHECK (held_by IN ('user', 'agent')),

    -- The agent that holds the grant: the actor. NULL exactly when held_by is
    -- 'user' (grant_held_by below). A consent write for an agent's grant takes it
    -- from the agents table in the write, and it is NULL when that agent is not
    -- the user's, or is revoked or in a sandbox, so grant_held_by refuses the row
    -- and the batch creates nothing (see the store's CreateAgentGrant).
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

    -- The holder and the agent agree: an agent's grant has its agent, and a
    -- user's has none. Named, because it is the name the store reads in the
    -- database's error to tell that an agent's grant had no usable agent. Only a
    -- write for an agent's grant can fail it: the user's grant writes 'user' and
    -- NULL. See above for why the trusted clients are not listed.
    CONSTRAINT grant_held_by CHECK ((held_by = 'agent' AND agent_id IS NOT NULL)
                                    OR (held_by = 'user' AND agent_id IS NULL))
);

INSERT INTO oauth_grants_v3 (id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
                             scope, code_challenge, nonce, auth_time, granted_from)
SELECT id, kind, user_id, CASE WHEN agent_id IS NULL THEN 'user' ELSE 'agent' END, agent_id, client_id, client_name,
       redirect_uri, resource, scope, code_challenge, nonce, auth_time, granted_from
FROM oauth_grants_v2;

-- A user's grants (listed newest first by id, a UUIDv7, which is the sort key
-- and the pagination cursor), and to revoke them with the account.
CREATE INDEX oauth_grants_v3_user_id ON oauth_grants_v3 (user_id, id);

-- An agent's grants, to revoke them with it.
CREATE INDEX oauth_grants_v3_agent_id ON oauth_grants_v3 (agent_id);

-- ---------------------------------------------------------------------------
-- Access tokens
-- ---------------------------------------------------------------------------

-- oauth_access_tokens_v2 as 0004 declares it (read its comments for what each
-- column is), with its key on the new grant table. The grant's key has no ON
-- DELETE action, for the reason 0004 gives: the grant's delete trigger deletes the
-- token's secret, whose own key then deletes this row, before the statement that
-- deleted the grant ends and this key is checked. A cascade here and a delete
-- trigger on this table would each be correct and together are one trigger too
-- many ("Why only four triggers").
CREATE TABLE oauth_access_tokens_v3 (
    id       TEXT    PRIMARY KEY
                     CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    kind     TEXT    NOT NULL DEFAULT 'oauth_access'
                     CHECK (kind = 'oauth_access'),

    scope    TEXT    NOT NULL
                     CHECK (typeof(scope) = 'text'
                            AND instr(scope, char(0)) = 0
                            AND length(cast(scope AS BLOB)) BETWEEN 1 AND 256),

    grant_id TEXT    NOT NULL REFERENCES oauth_grants_v3 (id),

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

INSERT INTO oauth_access_tokens_v3 (id, kind, scope, grant_id, resource, exchanged)
SELECT id, kind, scope, grant_id, resource, exchanged
FROM oauth_access_tokens_v2;

-- ---------------------------------------------------------------------------
-- Replace the old tables
-- ---------------------------------------------------------------------------

-- The access table goes first: it refers to the grants. Dropping a table removes
-- its triggers and indexes with it, and runs no trigger, so no secret is deleted
-- here: the rows were copied under the same ids, and their secrets stay. The
-- indexes of the old tables go with them, including oauth_access_primary, which
-- is created again below under the same name.
DROP TABLE oauth_access_tokens_v2;
DROP TABLE oauth_grants_v2;

-- One primary token per grant: the one the grant's own exchange and refresh
-- replace in place. Partial, so exchanged tokens are not limited. It has to be
-- created after the old table is dropped, because it has the name of the old
-- table's index.
CREATE UNIQUE INDEX oauth_access_primary ON oauth_access_tokens_v3 (grant_id) WHERE exchanged = 0;

-- Every token of a grant, whatever it is. oauth_access_primary is partial, and
-- SQLite uses a partial index only for a query whose WHERE implies its predicate,
-- so without this index each lookup of a grant's tokens that does not say
-- exchanged = 0 scans the whole table: the grant's delete trigger, the check of
-- this table's key to its grant (which has no ON DELETE action, so SQLite looks for
-- children at every grant delete), the revocations that join grants to their tokens
-- (an account's, an agent's, a grant's, a refresh token's) and the supersede at
-- every code exchange.
CREATE INDEX oauth_access_tokens_v3_grant_id ON oauth_access_tokens_v3 (grant_id);

-- The grant's delete trigger, as 0004 declares it, on the new tables. It is the
-- only trigger that mentions either of them, so the schema still has four
-- triggers that delete a secret.
CREATE TRIGGER oauth_grants_v3_delete_secret AFTER DELETE ON oauth_grants_v3
BEGIN
    DELETE FROM secrets WHERE id = OLD.id AND kind = 'oauth_grant';
    DELETE FROM secrets WHERE kind = 'oauth_access'
        AND id IN (SELECT id FROM oauth_access_tokens_v3 WHERE grant_id = OLD.id);
END;
