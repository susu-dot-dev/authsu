-- Audit events (docs/audit_design.md). Append-only: nothing updates or deletes a row.
--
-- Account, agent, credential and target columns hold plain ids with NO foreign
-- key, on purpose: the log must outlive what it describes.
--
-- Text is bounded in bytes with length(cast(col AS BLOB)), refuses NUL (length()
-- would stop at it) and checks typeof, as every other text column does; the Go
-- bounds are in internal/input and a test holds the two together. There is no
-- CHECK on the set of event types: Go owns it. id is a UUIDv7, so the primary
-- key doubles as the time index.
CREATE TABLE audit_events (
    id            TEXT    PRIMARY KEY
                          CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    at            INTEGER NOT NULL,

    type          TEXT    NOT NULL
                          CHECK (typeof(type) = 'text' AND instr(type, char(0)) = 0
                                 AND length(cast(type AS BLOB)) BETWEEN 1 AND 64),

    -- Whose history the event appears in: for an admin acting on someone else,
    -- the account acted on.
    user_id       TEXT    NOT NULL
                          CHECK (length(user_id) = 36 AND user_id NOT GLOB '*[^0-9a-f-]*'),

    -- Who did it, when that is not user_id itself.
    actor_user_id TEXT    CHECK (actor_user_id IS NULL
                                 OR (length(actor_user_id) = 36 AND actor_user_id NOT GLOB '*[^0-9a-f-]*')),
    actor_agent_id TEXT   CHECK (actor_agent_id IS NULL
                                 OR (length(actor_agent_id) = 36 AND actor_agent_id NOT GLOB '*[^0-9a-f-]*')),

    -- The credential the request presented; NULL for one that presented none.
    credential_kind TEXT  CHECK (credential_kind IS NULL
                                 OR (typeof(credential_kind) = 'text' AND length(credential_kind) BETWEEN 1 AND 64)),
    secret_id     TEXT    CHECK (secret_id IS NULL
                                 OR (length(secret_id) = 36 AND secret_id NOT GLOB '*[^0-9a-f-]*')),

    -- The thing acted on, when it is not the account itself.
    target_id     TEXT    CHECK (target_id IS NULL
                                 OR (length(target_id) = 36 AND target_id NOT GLOB '*[^0-9a-f-]*')),

    -- What the connection showed of the caller; NULL when unknown.
    ip            TEXT    CHECK (ip IS NULL
                                 OR (typeof(ip) = 'text' AND instr(ip, char(0)) = 0
                                     AND length(cast(ip AS BLOB)) BETWEEN 1 AND 64)),
    user_agent    TEXT    CHECK (user_agent IS NULL
                                 OR (typeof(user_agent) = 'text' AND instr(user_agent, char(0)) = 0
                                     AND length(cast(user_agent AS BLOB)) BETWEEN 1 AND 512)),
    ray_id        TEXT    CHECK (ray_id IS NULL
                                 OR (typeof(ray_id) = 'text' AND instr(ray_id, char(0)) = 0
                                     AND length(cast(ray_id AS BLOB)) BETWEEN 1 AND 64)),
    country       TEXT    CHECK (country IS NULL
                                 OR (typeof(country) = 'text' AND instr(country, char(0)) = 0
                                     AND length(cast(country AS BLOB)) BETWEEN 1 AND 8)),

    -- The rest of what Cloudflare reports, for investigation by SQL.
    client        TEXT    CHECK (client IS NULL
                                 OR (typeof(client) = 'text' AND json_valid(client) AND length(client) <= 1024))
);

-- A person's own history, newest first.
CREATE INDEX audit_events_user_id ON audit_events (user_id, id);
