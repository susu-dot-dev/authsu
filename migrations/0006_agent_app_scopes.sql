-- Agent app scopes: what an agent may do at the Pages application, kept apart
-- from the authsu scopes in agents.scopes (docs/agents_design.md).
--
-- app_scopes is the text of a JSON array of the names of the app's own scopes
-- (pages:read, pages:write, pages:share, mcp:read, mcp:write: the names
-- internal/audience's App resource owns), as agents.scopes is the text of a list
-- of authsu scopes. It is NOT NULL and written out in full; '[]' grants nothing,
-- and is what an agent has unless it was given some. It mirrors agents.scopes in
-- its CHECK: text, no NUL (length() would stop at it), a bounded number of
-- bytes. Which names are valid is Go's to decide and grow, so the database never
-- looks inside the list, and the bound is only a backstop. The upper bound,
-- 512 bytes, is eight times the longest list there is today (every app scope
-- once, 65 bytes) and is input.MaxAppScopeListJSONBytes in Go: a test holds the
-- two together, and holds the longest list Go can write below it.
--
-- Every agent that exists when this migration runs is given ALL of the app
-- scopes, so that adding the column changes nothing an agent could do before it:
-- until now nothing bounded an agent's access to the app. The backfill is this
-- literal list, in the order of audience.OwnOf(audience.KindApp), and a test
-- holds it equal to that list so the two cannot drift:
--
--   ["pages:read","pages:write","pages:share","mcp:read","mcp:write"]
--
-- Only existing rows get it: the column's DEFAULT stays '[]', so an agent that
-- is created later and does not say otherwise has no app scopes.
--
-- A plain column is added with ALTER TABLE ... ADD COLUMN (NOT NULL with a
-- DEFAULT, and a per-column CHECK, as 0002_agent_profile.sql does), so the table
-- is not rebuilt: many tables refer to agents, and rebuilding it would need
-- every one of those keys handled.
ALTER TABLE agents ADD COLUMN app_scopes TEXT NOT NULL DEFAULT '[]'
    CHECK (typeof(app_scopes) = 'text'
           AND instr(app_scopes, char(0)) = 0
           AND length(cast(app_scopes AS BLOB)) BETWEEN 2 AND 512);

UPDATE agents SET app_scopes = '["pages:read","pages:write","pages:share","mcp:read","mcp:write"]';

-- The first-party remnants of agents are removed. 0001_schema.sql declared a
-- first_party flag and a first_party_client for an agent that authsu created for
-- a trusted app's sign-in (the design that docs/oauth_design.md replaced: the
-- trusted client's grant is held by the user). Nothing has written either since
-- 0004, so first_party is 0 and first_party_client is NULL in every row, and
-- nothing reads them for a decision. Dropping them loses no data.
--
-- They are dropped in an order SQLite accepts, and it is this one: ALTER TABLE ...
-- DROP COLUMN fails if the column is indexed or is named by a CHECK of another
-- column. first_party_client's CHECK names first_party, so first_party_client
-- goes first (its own CHECK goes with it), and only then is first_party free to
-- be dropped. The unique index agents_first_party is on first_party_client and
-- goes before either. Dropping a column rewrites the rows, runs no trigger and no
-- foreign key action, and leaves the keys that refer to agents as they were.
DROP INDEX agents_first_party;
ALTER TABLE agents DROP COLUMN first_party_client;
ALTER TABLE agents DROP COLUMN first_party;
