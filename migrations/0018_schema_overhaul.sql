-- Full schema overhaul: STRICT tables, NOT NULL primary keys, runaway-guard size
-- CHECKs, standardized UUID checks, composite ownership foreign keys, canonical
-- OAuth table names, dedicated recovery_tokens table, decoupled invitations with
-- explicit uses, non-recursive BEFORE DELETE owner triggers, and missing/partial
-- indexes.
--
-- D1 enforces PRAGMA foreign_keys = on permanently, and defer_foreign_keys does
-- NOT disable ON DELETE CASCADE on DROP TABLE. Every rebuilt table is therefore
-- created under a shadow name, populated, and only then are all old tables
-- dropped in strict leaf-to-root order before renaming shadows into place.

PRAGMA defer_foreign_keys = on;

-- ---------------------------------------------------------------------------
-- 1. Drop triggers on existing tables before copying data
-- ---------------------------------------------------------------------------

DROP TRIGGER IF EXISTS invitations_delete_secret;
DROP TRIGGER IF EXISTS sessions_delete_secret;
DROP TRIGGER IF EXISTS api_keys_delete_secret;
DROP TRIGGER IF EXISTS oauth_grants_v4_delete_secret;
DROP TRIGGER IF EXISTS users_pending_insert;
DROP TRIGGER IF EXISTS users_pending_update;
DROP TRIGGER IF EXISTS users_pending_delete;
DROP TRIGGER IF EXISTS agents_pending_insert;
DROP TRIGGER IF EXISTS agents_pending_update;
DROP TRIGGER IF EXISTS agents_pending_delete;
DROP TRIGGER IF EXISTS orgs_pending_insert;
DROP TRIGGER IF EXISTS orgs_pending_update;
DROP TRIGGER IF EXISTS orgs_pending_delete;

-- ---------------------------------------------------------------------------
-- 2. Create rebuilt tables (shadow names for in-place tables; canonical names
--    for oauth_grants, oauth_access_tokens and recovery_tokens)
-- ---------------------------------------------------------------------------

CREATE TABLE secrets_new (
    id         TEXT    PRIMARY KEY NOT NULL
                       CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                              AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                              AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                              AND length(replace(id, '-', '')) = 32),

    kind       TEXT    NOT NULL
                       CHECK (instr(kind, char(0)) = 0
                              AND length(cast(kind AS BLOB)) BETWEEN 1 AND 128),

    hash       BLOB    NOT NULL UNIQUE
                       CHECK (length(hash) = 32),

    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL,

    UNIQUE (id, kind)
) STRICT;

-- Pure root table: created_by is a validated provenance UUID with no FK so
-- orgs <-> users has no circular reference and users.(org_id, org_kind) needs
-- no DEFERRABLE clause.
CREATE TABLE orgs_new (
    id         TEXT    PRIMARY KEY NOT NULL
                       CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                              AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                              AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                              AND length(replace(id, '-', '')) = 32),

    kind       TEXT    NOT NULL
                       CHECK (instr(kind, char(0)) = 0
                              AND length(cast(kind AS BLOB)) BETWEEN 1 AND 128),

    name       TEXT    NOT NULL
                       CHECK (instr(name, char(0)) = 0
                              AND length(cast(name AS BLOB)) BETWEEN 1 AND 4096),

    created_by TEXT    NOT NULL
                       CHECK (length(created_by) = 36 AND created_by NOT GLOB '*[^0-9a-f-]*'
                              AND substr(created_by, 9, 1) = '-' AND substr(created_by, 14, 1) = '-'
                              AND substr(created_by, 19, 1) = '-' AND substr(created_by, 24, 1) = '-'
                              AND length(replace(created_by, '-', '')) = 32),

    expires_at INTEGER,
    created_at INTEGER NOT NULL,

    UNIQUE (id, kind),
    CHECK ((kind = 'sandbox') = (expires_at IS NOT NULL))
) STRICT;

-- No invitation_id column (provenance lives in audit_events), immediate FK on
-- (org_id, org_kind), and composite ownership FK on (id, picture_id).
CREATE TABLE users_new (
    id          TEXT    PRIMARY KEY NOT NULL
                        CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                               AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                               AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                               AND length(replace(id, '-', '')) = 32),

    user_handle BLOB    NOT NULL UNIQUE
                        CHECK (length(user_handle) BETWEEN 1 AND 64),

    role        TEXT    NOT NULL
                        CHECK (instr(role, char(0)) = 0
                               AND length(cast(role AS BLOB)) BETWEEN 1 AND 128),

    org_id      TEXT    NOT NULL,

    org_kind    TEXT    NOT NULL DEFAULT 'standard'
                        CHECK (org_kind = 'standard'),

    name        TEXT    NOT NULL DEFAULT ''
                        CHECK (instr(name, char(0)) = 0
                               AND length(cast(name AS BLOB)) <= 2048),

    email       TEXT    NOT NULL DEFAULT ''
                        CHECK (instr(email, char(0)) = 0
                               AND length(cast(email AS BLOB)) <= 1024),

    picture     TEXT    NOT NULL DEFAULT ''
                        CHECK (instr(picture, char(0)) = 0
                               AND length(cast(picture AS BLOB)) <= 2048),

    picture_id  TEXT    CHECK (picture_id IS NULL
                               OR (picture = ''
                                   AND length(picture_id) = 36 AND picture_id NOT GLOB '*[^0-9a-f-]*'
                                   AND substr(picture_id, 9, 1) = '-' AND substr(picture_id, 14, 1) = '-'
                                   AND substr(picture_id, 19, 1) = '-' AND substr(picture_id, 24, 1) = '-'
                                   AND length(replace(picture_id, '-', '')) = 32)),

    revoked_at  INTEGER,
    created_at  INTEGER NOT NULL,

    FOREIGN KEY (org_id, org_kind) REFERENCES orgs_new (id, kind),
    FOREIGN KEY (id, picture_id)   REFERENCES pictures_new (user_id, id)
) STRICT;

CREATE TABLE pictures_new (
    id         TEXT    PRIMARY KEY NOT NULL
                       CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                              AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                              AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                              AND length(replace(id, '-', '')) = 32),

    user_id    TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,

    token      TEXT    NOT NULL UNIQUE
                       CHECK (length(token) = 32 AND token NOT GLOB '*[^0-9a-f]*'),

    created_at INTEGER NOT NULL,

    UNIQUE (user_id, id)
) STRICT;

CREATE TABLE org_admins_new (
    org_id     TEXT    NOT NULL REFERENCES orgs_new (id) ON DELETE CASCADE,
    user_id    TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,

    PRIMARY KEY (org_id, user_id)
) WITHOUT ROWID, STRICT;

-- Registration invitations only (recovery links live in recovery_tokens).
-- Decoupled from users with an explicit uses counter so expired invitations can
-- be swept from secrets without breaking any foreign key.
CREATE TABLE invitations_new (
    id          TEXT    PRIMARY KEY NOT NULL
                        CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                               AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                               AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                               AND length(replace(id, '-', '')) = 32),

    kind        TEXT    NOT NULL DEFAULT 'invitation'
                        CHECK (kind = 'invitation'),

    type        TEXT    NOT NULL
                        CHECK (instr(type, char(0)) = 0
                               AND length(cast(type AS BLOB)) BETWEEN 1 AND 128),

    label       TEXT    NOT NULL DEFAULT ''
                        CHECK (instr(label, char(0)) = 0
                               AND length(cast(label AS BLOB)) <= 4096),

    num_invites INTEGER NOT NULL DEFAULT 1
                        CHECK (num_invites >= 1),

    uses        INTEGER NOT NULL DEFAULT 0
                        CHECK (uses >= 0 AND uses <= num_invites),

    created_by  TEXT    CHECK (created_by IS NULL
                               OR (length(created_by) = 36 AND created_by NOT GLOB '*[^0-9a-f-]*'
                                   AND substr(created_by, 9, 1) = '-' AND substr(created_by, 14, 1) = '-'
                                   AND substr(created_by, 19, 1) = '-' AND substr(created_by, 24, 1) = '-'
                                   AND length(replace(created_by, '-', '')) = 32)),

    FOREIGN KEY (id, kind) REFERENCES secrets_new (id, kind) ON DELETE CASCADE
) STRICT;

CREATE TABLE invitation_orgs_new (
    invitation_id TEXT    PRIMARY KEY NOT NULL REFERENCES invitations_new (id) ON DELETE CASCADE,
    org_id        TEXT    NOT NULL,

    kind          TEXT    NOT NULL DEFAULT 'standard'
                          CHECK (kind = 'standard'),

    role          TEXT    NOT NULL
                          CHECK (instr(role, char(0)) = 0
                                 AND length(cast(role AS BLOB)) BETWEEN 1 AND 128),

    created_at    INTEGER NOT NULL,

    FOREIGN KEY (org_id, kind) REFERENCES orgs_new (id, kind)
) STRICT;

-- Single-use passkey recovery tokens, isolated from registration invitations.
CREATE TABLE recovery_tokens (
    id             TEXT    PRIMARY KEY NOT NULL
                           CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                                  AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                                  AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                                  AND length(replace(id, '-', '')) = 32),

    kind           TEXT    NOT NULL DEFAULT 'recovery'
                           CHECK (kind = 'recovery'),

    target_user_id TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,

    created_by     TEXT    CHECK (created_by IS NULL
                                  OR (length(created_by) = 36 AND created_by NOT GLOB '*[^0-9a-f-]*'
                                      AND substr(created_by, 9, 1) = '-' AND substr(created_by, 14, 1) = '-'
                                      AND substr(created_by, 19, 1) = '-' AND substr(created_by, 24, 1) = '-'
                                      AND length(replace(created_by, '-', '')) = 32)),

    redeemed_at    INTEGER,

    FOREIGN KEY (id, kind) REFERENCES secrets_new (id, kind) ON DELETE CASCADE
) STRICT;

CREATE TABLE credentials_new (
    id                   TEXT    PRIMARY KEY NOT NULL
                                 CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                                        AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                                        AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                                        AND length(replace(id, '-', '')) = 32),

    credential_id        BLOB    NOT NULL UNIQUE
                                 CHECK (length(credential_id) BETWEEN 1 AND 1023),

    user_id              TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,

    public_key           BLOB    NOT NULL
                                 CHECK (length(public_key) BETWEEN 1 AND 16384),

    flags                INTEGER NOT NULL DEFAULT 0
                                 CHECK (flags BETWEEN 0 AND 255),

    metadata             TEXT    NOT NULL DEFAULT '{}'
                                 CHECK (instr(metadata, char(0)) = 0
                                        AND json_valid(metadata)
                                        AND json_type(metadata) = 'object'
                                        AND length(cast(metadata AS BLOB)) BETWEEN 2 AND 65536),

    created_at           INTEGER NOT NULL,

    enrollment_challenge BLOB    CHECK (enrollment_challenge IS NULL
                                        OR length(enrollment_challenge) = 32),

    UNIQUE (user_id, id)
) STRICT;

CREATE TABLE sessions_new (
    id            TEXT    PRIMARY KEY NOT NULL
                          CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                                 AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                                 AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                                 AND length(replace(id, '-', '')) = 32),

    kind          TEXT    NOT NULL DEFAULT 'session'
                          CHECK (kind = 'session'),

    user_id       TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,
    credential_id TEXT    NOT NULL,

    granted_from  BLOB    NOT NULL UNIQUE
                          CHECK (length(granted_from) = 32),

    FOREIGN KEY (id, kind)               REFERENCES secrets_new (id, kind) ON DELETE CASCADE,
    FOREIGN KEY (user_id, credential_id) REFERENCES credentials_new (user_id, id) ON DELETE CASCADE
) STRICT;

CREATE TABLE agents_new (
    id           TEXT    PRIMARY KEY NOT NULL
                         CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                                AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                                AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                                AND length(replace(id, '-', '')) = 32),

    user_id      TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,

    name         TEXT    NOT NULL
                         CHECK (instr(name, char(0)) = 0
                                AND length(cast(name AS BLOB)) BETWEEN 1 AND 4096),

    scopes       TEXT    NOT NULL
                         CHECK (instr(scopes, char(0)) = 0
                                AND json_valid(scopes)
                                AND json_type(scopes) = 'array'
                                AND length(cast(scopes AS BLOB)) BETWEEN 2 AND 16384),

    revoked_at   INTEGER,
    created_at   INTEGER NOT NULL,

    sandbox_id   TEXT,

    sandbox_kind TEXT    NOT NULL DEFAULT 'sandbox'
                         CHECK (sandbox_kind = 'sandbox'),

    app_scopes   TEXT    NOT NULL DEFAULT '[]'
                         CHECK (instr(app_scopes, char(0)) = 0
                                AND json_valid(app_scopes)
                                AND json_type(app_scopes) = 'array'
                                AND length(cast(app_scopes AS BLOB)) BETWEEN 2 AND 16384),

    picture      TEXT    NOT NULL DEFAULT ''
                         CHECK (instr(picture, char(0)) = 0
                                AND length(cast(picture AS BLOB)) <= 2048),

    picture_id   TEXT    CHECK (picture_id IS NULL
                                OR (picture = '' AND revoked_at IS NULL
                                    AND length(picture_id) = 36 AND picture_id NOT GLOB '*[^0-9a-f-]*'
                                    AND substr(picture_id, 9, 1) = '-' AND substr(picture_id, 14, 1) = '-'
                                    AND substr(picture_id, 19, 1) = '-' AND substr(picture_id, 24, 1) = '-'
                                    AND length(replace(picture_id, '-', '')) = 32)),

    UNIQUE (user_id, id),
    FOREIGN KEY (sandbox_id, sandbox_kind) REFERENCES orgs_new (id, kind) ON DELETE CASCADE,
    FOREIGN KEY (user_id, picture_id)      REFERENCES pictures_new (user_id, id)
) STRICT;

CREATE TABLE agent_labels_new (
    agent_id TEXT NOT NULL REFERENCES agents_new (id) ON DELETE CASCADE,

    label    TEXT NOT NULL
                  CHECK (instr(label, char(0)) = 0
                         AND length(cast(label AS BLOB)) BETWEEN 1 AND 512),

    PRIMARY KEY (agent_id, label)
) WITHOUT ROWID, STRICT;

CREATE TABLE api_keys_new (
    id       TEXT PRIMARY KEY NOT NULL
                  CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                         AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                         AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                         AND length(replace(id, '-', '')) = 32),

    kind     TEXT NOT NULL DEFAULT 'api_key'
                  CHECK (kind = 'api_key'),

    user_id  TEXT NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,
    agent_id TEXT,

    name     TEXT NOT NULL
                  CHECK (instr(name, char(0)) = 0
                         AND length(cast(name AS BLOB)) BETWEEN 1 AND 4096),

    scope    TEXT NOT NULL
                  CHECK (instr(scope, char(0)) = 0
                         AND json_valid(scope)
                         AND json_type(scope) = 'array'
                         AND length(cast(scope AS BLOB)) BETWEEN 2 AND 16384),

    FOREIGN KEY (id, kind)          REFERENCES secrets_new (id, kind) ON DELETE CASCADE,
    FOREIGN KEY (user_id, agent_id) REFERENCES agents_new (user_id, id) ON DELETE CASCADE
) STRICT;

CREATE TABLE oauth_grants (
    id             TEXT    PRIMARY KEY NOT NULL
                           CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                                  AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                                  AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                                  AND length(replace(id, '-', '')) = 32),

    kind           TEXT    NOT NULL DEFAULT 'oauth_grant'
                           CHECK (kind = 'oauth_grant'),

    user_id        TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,

    held_by        TEXT    NOT NULL
                           CHECK (held_by IN ('user', 'agent')),

    agent_id       TEXT,

    client_id      TEXT    NOT NULL
                           CHECK (instr(client_id, char(0)) = 0
                                  AND length(cast(client_id AS BLOB)) BETWEEN 1 AND 4096),

    client_name    TEXT    NOT NULL
                           CHECK (instr(client_name, char(0)) = 0
                                  AND length(cast(client_name AS BLOB)) BETWEEN 1 AND 1024),

    redirect_uri   TEXT    NOT NULL
                           CHECK (instr(redirect_uri, char(0)) = 0
                                  AND length(cast(redirect_uri AS BLOB)) BETWEEN 1 AND 4096),

    resource       TEXT    NOT NULL
                           CHECK (instr(resource, char(0)) = 0
                                  AND length(cast(resource AS BLOB)) BETWEEN 1 AND 1024),

    scope          TEXT    NOT NULL
                           CHECK (instr(scope, char(0)) = 0
                                  AND length(cast(scope AS BLOB)) BETWEEN 1 AND 8192),

    code_challenge TEXT    NOT NULL
                           CHECK (instr(code_challenge, char(0)) = 0
                                  AND length(cast(code_challenge AS BLOB)) = 43),

    nonce          TEXT    CHECK (nonce IS NULL
                                  OR (instr(nonce, char(0)) = 0
                                      AND length(cast(nonce AS BLOB)) BETWEEN 1 AND 1024)),

    auth_time      INTEGER NOT NULL,

    granted_from   BLOB    NOT NULL UNIQUE
                           CHECK (length(granted_from) = 32),

    FOREIGN KEY (id, kind)          REFERENCES secrets_new (id, kind) ON DELETE CASCADE,
    FOREIGN KEY (user_id, agent_id) REFERENCES agents_new (user_id, id) ON DELETE CASCADE,

    CONSTRAINT grant_held_by CHECK ((held_by = 'agent' AND agent_id IS NOT NULL)
                                    OR (held_by = 'user' AND agent_id IS NULL))
) STRICT;

-- No ON DELETE CASCADE on grant_id so oauth_grants_delete_access_secrets sees
-- the access-token rows before removing their secrets (which cascade here).
CREATE TABLE oauth_access_tokens (
    id        TEXT    PRIMARY KEY NOT NULL
                      CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                             AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                             AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                             AND length(replace(id, '-', '')) = 32),

    kind      TEXT    NOT NULL DEFAULT 'oauth_access'
                      CHECK (kind = 'oauth_access'),

    scope     TEXT    NOT NULL
                      CHECK (instr(scope, char(0)) = 0
                             AND length(cast(scope AS BLOB)) BETWEEN 1 AND 8192),

    grant_id  TEXT    NOT NULL REFERENCES oauth_grants (id),

    resource  TEXT    NOT NULL
                      CHECK (instr(resource, char(0)) = 0
                             AND length(cast(resource AS BLOB)) BETWEEN 1 AND 1024),

    exchanged INTEGER NOT NULL DEFAULT 0
                      CHECK (exchanged IN (0, 1)),

    FOREIGN KEY (id, kind) REFERENCES secrets_new (id, kind) ON DELETE CASCADE
) STRICT;

CREATE TABLE approvals_new (
    id                   TEXT    PRIMARY KEY NOT NULL
                                 CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                                        AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                                        AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                                        AND length(replace(id, '-', '')) = 32),

    user_id              TEXT    NOT NULL REFERENCES users_new (id) ON DELETE CASCADE,

    request_hash         BLOB    NOT NULL
                                 CHECK (length(request_hash) = 32),

    route                TEXT    NOT NULL
                                 CHECK (instr(route, char(0)) = 0
                                        AND length(cast(route AS BLOB)) BETWEEN 1 AND 1024),

    details              TEXT    NOT NULL
                                 CHECK (instr(details, char(0)) = 0
                                        AND json_valid(details)
                                        AND json_type(details) = 'object'
                                        AND length(cast(details AS BLOB)) BETWEEN 2 AND 65536),

    level                TEXT    NOT NULL
                                 CHECK (instr(level, char(0)) = 0
                                        AND length(cast(level AS BLOB)) BETWEEN 1 AND 128),

    target_kind          TEXT    NOT NULL
                                 CHECK (instr(target_kind, char(0)) = 0
                                        AND length(cast(target_kind AS BLOB)) BETWEEN 1 AND 128),

    target_id            TEXT    CHECK (target_id IS NULL
                                        OR (length(target_id) = 36 AND target_id NOT GLOB '*[^0-9a-f-]*'
                                            AND substr(target_id, 9, 1) = '-' AND substr(target_id, 14, 1) = '-'
                                            AND substr(target_id, 19, 1) = '-' AND substr(target_id, 24, 1) = '-'
                                            AND length(replace(target_id, '-', '')) = 32)),

    sealing_key          BLOB    CHECK (sealing_key IS NULL OR length(sealing_key) = 33),

    requester_kind       TEXT    NOT NULL
                                 CHECK (instr(requester_kind, char(0)) = 0
                                        AND length(cast(requester_kind AS BLOB)) BETWEEN 1 AND 128),

    requester_secret_id  TEXT    NOT NULL
                                 CHECK (length(requester_secret_id) = 36 AND requester_secret_id NOT GLOB '*[^0-9a-f-]*'
                                        AND substr(requester_secret_id, 9, 1) = '-' AND substr(requester_secret_id, 14, 1) = '-'
                                        AND substr(requester_secret_id, 19, 1) = '-' AND substr(requester_secret_id, 24, 1) = '-'
                                        AND length(replace(requester_secret_id, '-', '')) = 32),

    requester_agent_id   TEXT    CHECK (requester_agent_id IS NULL
                                        OR (length(requester_agent_id) = 36 AND requester_agent_id NOT GLOB '*[^0-9a-f-]*'
                                            AND substr(requester_agent_id, 9, 1) = '-' AND substr(requester_agent_id, 14, 1) = '-'
                                            AND substr(requester_agent_id, 19, 1) = '-' AND substr(requester_agent_id, 24, 1) = '-'
                                            AND length(replace(requester_agent_id, '-', '')) = 32)),

    requester_ip         TEXT    CHECK (requester_ip IS NULL
                                        OR (instr(requester_ip, char(0)) = 0
                                            AND length(cast(requester_ip AS BLOB)) BETWEEN 1 AND 256)),

    requester_user_agent TEXT    CHECK (requester_user_agent IS NULL
                                        OR (instr(requester_user_agent, char(0)) = 0
                                            AND length(cast(requester_user_agent AS BLOB)) BETWEEN 1 AND 4096)),

    requester_country    TEXT    CHECK (requester_country IS NULL
                                        OR (instr(requester_country, char(0)) = 0
                                            AND length(cast(requester_country AS BLOB)) BETWEEN 1 AND 64)),

    created_at           INTEGER NOT NULL,
    expires_at           INTEGER NOT NULL CHECK (expires_at > created_at),

    approved_at          INTEGER CHECK (approved_at IS NULL
                                        OR (approved_at >= created_at AND expires_at > approved_at)),

    proof_credential_id  TEXT,

    proof_challenge      BLOB    CHECK (proof_challenge IS NULL OR length(proof_challenge) = 32),

    approver_ip          TEXT    CHECK (approver_ip IS NULL
                                        OR (instr(approver_ip, char(0)) = 0
                                            AND length(cast(approver_ip AS BLOB)) BETWEEN 1 AND 256)),

    approver_user_agent  TEXT    CHECK (approver_user_agent IS NULL
                                        OR (instr(approver_user_agent, char(0)) = 0
                                            AND length(cast(approver_user_agent AS BLOB)) BETWEEN 1 AND 4096)),

    approver_country     TEXT    CHECK (approver_country IS NULL
                                        OR (instr(approver_country, char(0)) = 0
                                            AND length(cast(approver_country AS BLOB)) BETWEEN 1 AND 64)),

    FOREIGN KEY (user_id, proof_credential_id) REFERENCES credentials_new (user_id, id) ON DELETE CASCADE,

    CHECK (expires_at > created_at),
    CHECK ((approved_at IS NULL) = (proof_challenge IS NULL)
           AND (approved_at IS NULL) = (proof_credential_id IS NULL)),
    CHECK (approved_at IS NOT NULL
           OR (approver_ip IS NULL AND approver_user_agent IS NULL AND approver_country IS NULL)),
    CHECK ((target_id IS NULL) = (target_kind IN ('none', 'platform'))),
    CHECK (level <> 'org_admin' OR target_kind IN ('account', 'org'))
) STRICT;

CREATE TABLE audit_events_new (
    id              TEXT    PRIMARY KEY NOT NULL
                            CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'
                                   AND substr(id, 9, 1) = '-' AND substr(id, 14, 1) = '-'
                                   AND substr(id, 19, 1) = '-' AND substr(id, 24, 1) = '-'
                                   AND length(replace(id, '-', '')) = 32),

    at              INTEGER NOT NULL,

    type            TEXT    NOT NULL
                            CHECK (instr(type, char(0)) = 0
                                   AND length(cast(type AS BLOB)) BETWEEN 1 AND 256),

    user_id         TEXT    NOT NULL
                            CHECK (length(user_id) = 36 AND user_id NOT GLOB '*[^0-9a-f-]*'
                                   AND substr(user_id, 9, 1) = '-' AND substr(user_id, 14, 1) = '-'
                                   AND substr(user_id, 19, 1) = '-' AND substr(user_id, 24, 1) = '-'
                                   AND length(replace(user_id, '-', '')) = 32),

    actor_user_id   TEXT    CHECK (actor_user_id IS NULL
                                   OR (length(actor_user_id) = 36 AND actor_user_id NOT GLOB '*[^0-9a-f-]*'
                                       AND substr(actor_user_id, 9, 1) = '-' AND substr(actor_user_id, 14, 1) = '-'
                                       AND substr(actor_user_id, 19, 1) = '-' AND substr(actor_user_id, 24, 1) = '-'
                                       AND length(replace(actor_user_id, '-', '')) = 32)),

    actor_agent_id  TEXT    CHECK (actor_agent_id IS NULL
                                   OR (length(actor_agent_id) = 36 AND actor_agent_id NOT GLOB '*[^0-9a-f-]*'
                                       AND substr(actor_agent_id, 9, 1) = '-' AND substr(actor_agent_id, 14, 1) = '-'
                                       AND substr(actor_agent_id, 19, 1) = '-' AND substr(actor_agent_id, 24, 1) = '-'
                                       AND length(replace(actor_agent_id, '-', '')) = 32)),

    credential_kind TEXT    CHECK (credential_kind IS NULL
                                   OR (instr(credential_kind, char(0)) = 0
                                       AND length(cast(credential_kind AS BLOB)) BETWEEN 1 AND 128)),

    secret_id       TEXT    CHECK (secret_id IS NULL
                                   OR (length(secret_id) = 36 AND secret_id NOT GLOB '*[^0-9a-f-]*'
                                       AND substr(secret_id, 9, 1) = '-' AND substr(secret_id, 14, 1) = '-'
                                       AND substr(secret_id, 19, 1) = '-' AND substr(secret_id, 24, 1) = '-'
                                       AND length(replace(secret_id, '-', '')) = 32)),

    target_id       TEXT    CHECK (target_id IS NULL
                                   OR (length(target_id) = 36 AND target_id NOT GLOB '*[^0-9a-f-]*'
                                       AND substr(target_id, 9, 1) = '-' AND substr(target_id, 14, 1) = '-'
                                       AND substr(target_id, 19, 1) = '-' AND substr(target_id, 24, 1) = '-'
                                       AND length(replace(target_id, '-', '')) = 32)),

    ip              TEXT    CHECK (ip IS NULL
                                   OR (instr(ip, char(0)) = 0
                                       AND length(cast(ip AS BLOB)) BETWEEN 1 AND 256)),

    user_agent      TEXT    CHECK (user_agent IS NULL
                                   OR (instr(user_agent, char(0)) = 0
                                       AND length(cast(user_agent AS BLOB)) BETWEEN 1 AND 4096)),

    ray_id          TEXT    CHECK (ray_id IS NULL
                                   OR (instr(ray_id, char(0)) = 0
                                       AND length(cast(ray_id AS BLOB)) BETWEEN 1 AND 256)),

    country         TEXT    CHECK (country IS NULL
                                   OR (instr(country, char(0)) = 0
                                       AND length(cast(country AS BLOB)) BETWEEN 1 AND 64)),

    client          TEXT    CHECK (client IS NULL
                                   OR (instr(client, char(0)) = 0
                                       AND json_valid(client)
                                       AND json_type(client) = 'object'
                                       AND length(cast(client AS BLOB)) BETWEEN 2 AND 16384)),

    approval_id     TEXT    CHECK (approval_id IS NULL
                                   OR (length(approval_id) = 36 AND approval_id NOT GLOB '*[^0-9a-f-]*'
                                       AND substr(approval_id, 9, 1) = '-' AND substr(approval_id, 14, 1) = '-'
                                       AND substr(approval_id, 19, 1) = '-' AND substr(approval_id, 24, 1) = '-'
                                       AND length(replace(approval_id, '-', '')) = 32))
) STRICT;

CREATE TABLE profile_pending_new (
    marker       INTEGER PRIMARY KEY AUTOINCREMENT,

    subject_kind TEXT    NOT NULL
                         CHECK (subject_kind IN ('user', 'agent', 'org')),

    subject_id   TEXT    NOT NULL
                         CHECK (length(subject_id) = 36 AND subject_id NOT GLOB '*[^0-9a-f-]*'
                                AND substr(subject_id, 9, 1) = '-' AND substr(subject_id, 14, 1) = '-'
                                AND substr(subject_id, 19, 1) = '-' AND substr(subject_id, 24, 1) = '-'
                                AND length(replace(subject_id, '-', '')) = 32),

    UNIQUE (subject_kind, subject_id)
) STRICT;

-- ---------------------------------------------------------------------------
-- 3. Copy all data in topological parent-to-child order
-- ---------------------------------------------------------------------------

-- Recovery rows migrate from secrets.kind = 'invitation' to 'recovery'.
INSERT INTO secrets_new (id, kind, hash, expires_at, revoked_at, created_at)
SELECT s.id,
       CASE WHEN EXISTS (SELECT 1 FROM invitations i WHERE i.id = s.id AND i.type = 'recovery')
            THEN 'recovery' ELSE s.kind END,
       s.hash, s.expires_at, s.revoked_at, s.created_at
FROM secrets s;

INSERT INTO orgs_new (id, kind, name, created_by, expires_at, created_at)
SELECT id, kind, name, created_by, expires_at, created_at
FROM orgs;

-- Insert users with picture_id = NULL first so pictures_new can be populated
-- without relying on deferred FKs across statements, then reattach picture_id.
INSERT INTO users_new (id, user_handle, role, org_id, org_kind, name, email, picture, picture_id, revoked_at, created_at)
SELECT id, user_handle, role, org_id, org_kind, name, email, picture, NULL, revoked_at, created_at
FROM users;

INSERT INTO pictures_new (id, user_id, token, created_at)
SELECT id, user_id, token, created_at
FROM pictures;

UPDATE users_new
SET picture_id = (SELECT u.picture_id FROM users u WHERE u.id = users_new.id)
WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = users_new.id AND u.picture_id IS NOT NULL);

INSERT INTO org_admins_new (org_id, user_id, created_at)
SELECT org_id, user_id, created_at
FROM org_admins;

INSERT INTO invitations_new (id, kind, type, label, num_invites, uses, created_by)
SELECT i.id, i.kind, i.type, i.label, i.num_invites,
       (SELECT count(*) FROM users u WHERE u.invitation_id = i.id),
       i.created_by
FROM invitations i
WHERE i.type <> 'recovery';

INSERT INTO invitation_orgs_new (invitation_id, org_id, kind, role, created_at)
SELECT o.invitation_id, o.org_id, o.kind, o.role, o.created_at
FROM invitation_orgs o
WHERE EXISTS (SELECT 1 FROM invitations_new i WHERE i.id = o.invitation_id);

INSERT INTO recovery_tokens (id, kind, target_user_id, created_by, redeemed_at)
SELECT i.id, 'recovery', i.target_user_id, i.created_by, i.redeemed_at
FROM invitations i
WHERE i.type = 'recovery';

INSERT INTO credentials_new (id, credential_id, user_id, public_key, flags, metadata, created_at,
                             enrollment_challenge)
SELECT id, credential_id, user_id, public_key, flags, metadata, created_at, enrollment_challenge
FROM credentials;

INSERT INTO sessions_new (id, kind, user_id, credential_id, granted_from)
SELECT id, kind, user_id, credential_id, granted_from
FROM sessions;

INSERT INTO agents_new (id, user_id, name, scopes, app_scopes, picture, picture_id, sandbox_id, sandbox_kind,
                        revoked_at, created_at)
SELECT id, user_id, name, scopes, app_scopes, picture, picture_id, sandbox_id, sandbox_kind, revoked_at, created_at
FROM agents;

INSERT INTO agent_labels_new (agent_id, label)
SELECT agent_id, label
FROM agent_labels;

INSERT INTO api_keys_new (id, kind, user_id, agent_id, name, scope)
SELECT id, kind, user_id, agent_id, name, scope
FROM api_keys;

INSERT INTO oauth_grants (id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
                          scope, code_challenge, nonce, auth_time, granted_from)
SELECT id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
       scope, code_challenge, nonce, auth_time, granted_from
FROM oauth_grants_v4;

INSERT INTO oauth_access_tokens (id, kind, scope, grant_id, resource, exchanged)
SELECT id, kind, scope, grant_id, resource, exchanged
FROM oauth_access_tokens_v4;

INSERT INTO approvals_new (id, user_id, request_hash, route, details, level, target_kind, target_id,
                           sealing_key, requester_kind, requester_secret_id, requester_agent_id, requester_ip,
                           requester_user_agent, requester_country, created_at, expires_at, approved_at,
                           proof_credential_id, proof_challenge, approver_ip, approver_user_agent, approver_country)
SELECT id, user_id, request_hash, route, details, level, target_kind, target_id,
       sealing_key, requester_kind, requester_secret_id, requester_agent_id, requester_ip,
       requester_user_agent, requester_country, created_at, expires_at, approved_at,
       proof_credential_id, proof_challenge, approver_ip, approver_user_agent, approver_country
FROM approvals;

INSERT INTO audit_events_new (id, at, type, user_id, actor_user_id, actor_agent_id, credential_kind, secret_id,
                              target_id, ip, user_agent, ray_id, country, client, approval_id)
SELECT id, at, type, user_id, actor_user_id, actor_agent_id,
       CASE WHEN type = 'account.recover' AND credential_kind = 'invitation'
            THEN 'recovery' ELSE credential_kind END,
       secret_id, target_id, ip, user_agent, ray_id, country, client, approval_id
FROM audit_events;

INSERT INTO profile_pending_new (marker, subject_kind, subject_id)
SELECT marker, subject_kind, subject_id
FROM profile_pending;

-- Preserve AUTOINCREMENT high-water mark even when profile_pending is empty.
DELETE FROM sqlite_sequence WHERE name = 'profile_pending_new';
INSERT INTO sqlite_sequence (name, seq)
SELECT 'profile_pending_new', seq FROM sqlite_sequence WHERE name = 'profile_pending';

-- ---------------------------------------------------------------------------
-- 4. Drop old tables in strict leaf-to-root order (no surviving old table
--    holds an ON DELETE CASCADE on any table being dropped)
-- ---------------------------------------------------------------------------

DROP TABLE agent_labels;
DROP TABLE org_admins;
DROP TABLE invitation_orgs;
DROP TABLE approvals;
DROP TABLE oauth_access_tokens_v4;
DROP TABLE sessions;
DROP TABLE api_keys;
DROP TABLE oauth_grants_v4;
DROP TABLE audit_events;
DROP TABLE profile_pending;

DROP TABLE agents;
DROP TABLE credentials;
DROP TABLE pictures;
DROP TABLE invitations;

DROP TABLE users;
DROP TABLE orgs;
DROP TABLE secrets;

-- ---------------------------------------------------------------------------
-- 5. Rename shadow tables into place (SQLite rewrites internal REFERENCES)
-- ---------------------------------------------------------------------------

ALTER TABLE secrets_new         RENAME TO secrets;
ALTER TABLE orgs_new            RENAME TO orgs;
ALTER TABLE users_new           RENAME TO users;
ALTER TABLE pictures_new        RENAME TO pictures;
ALTER TABLE org_admins_new      RENAME TO org_admins;
ALTER TABLE invitations_new     RENAME TO invitations;
ALTER TABLE invitation_orgs_new RENAME TO invitation_orgs;
ALTER TABLE credentials_new     RENAME TO credentials;
ALTER TABLE sessions_new        RENAME TO sessions;
ALTER TABLE agents_new          RENAME TO agents;
ALTER TABLE agent_labels_new    RENAME TO agent_labels;
ALTER TABLE api_keys_new        RENAME TO api_keys;
ALTER TABLE approvals_new       RENAME TO approvals;
ALTER TABLE audit_events_new    RENAME TO audit_events;
ALTER TABLE profile_pending_new RENAME TO profile_pending;

-- ---------------------------------------------------------------------------
-- 6. Recreate indexes (after data copy)
-- ---------------------------------------------------------------------------

CREATE INDEX secrets_expires_at ON secrets (expires_at, id);

CREATE INDEX orgs_created_by ON orgs (created_by, kind, expires_at);
CREATE INDEX orgs_sandbox_expires_at ON orgs (expires_at, id)
    WHERE kind = 'sandbox' AND expires_at IS NOT NULL;

CREATE INDEX users_org_id ON users (org_id, id);
CREATE INDEX users_active_admins ON users (id) WHERE role = 'admin' AND revoked_at IS NULL;

CREATE INDEX org_admins_user_id ON org_admins (user_id);

CREATE INDEX invitation_orgs_org_id ON invitation_orgs (org_id);

CREATE INDEX recovery_tokens_target_user_id ON recovery_tokens (target_user_id, id);

CREATE UNIQUE INDEX credentials_public_key ON credentials (public_key);
CREATE UNIQUE INDEX credentials_enrollment_challenge ON credentials (enrollment_challenge)
    WHERE enrollment_challenge IS NOT NULL;

CREATE INDEX sessions_user_id ON sessions (user_id, id);
CREATE INDEX sessions_credential_id ON sessions (credential_id, user_id);

CREATE INDEX agents_sandbox_id ON agents (sandbox_id, id) WHERE sandbox_id IS NOT NULL;
CREATE INDEX agents_picture_id ON agents (user_id, picture_id) WHERE picture_id IS NOT NULL;

CREATE INDEX api_keys_user_id ON api_keys (user_id, id);
CREATE INDEX api_keys_agent_id ON api_keys (agent_id, user_id) WHERE agent_id IS NOT NULL;

CREATE INDEX oauth_grants_user_id ON oauth_grants (user_id, id);
CREATE INDEX oauth_grants_agent_id ON oauth_grants (agent_id, user_id) WHERE agent_id IS NOT NULL;

CREATE UNIQUE INDEX oauth_access_primary ON oauth_access_tokens (grant_id) WHERE exchanged = 0;
CREATE INDEX oauth_access_tokens_grant_id ON oauth_access_tokens (grant_id);

CREATE INDEX approvals_user_hash ON approvals (user_id, request_hash, expires_at);
CREATE INDEX approvals_user_expires ON approvals (user_id, expires_at);
CREATE INDEX approvals_expires_at ON approvals (expires_at);
CREATE UNIQUE INDEX approvals_proof_challenge ON approvals (proof_challenge)
    WHERE proof_challenge IS NOT NULL;
CREATE INDEX approvals_proof_credential_id ON approvals (proof_credential_id, user_id)
    WHERE proof_credential_id IS NOT NULL;

CREATE INDEX audit_events_user_id ON audit_events (user_id, id);
CREATE INDEX audit_events_approval_id ON audit_events (approval_id) WHERE approval_id IS NOT NULL;
CREATE INDEX audit_events_actor_user_id ON audit_events (actor_user_id, id) WHERE actor_user_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 7. Recreate triggers (non-recursive owner BEFORE DELETE + 1-hop grant
--    access cleanup + profile_pending outbox)
-- ---------------------------------------------------------------------------

CREATE TRIGGER credentials_before_delete_secrets BEFORE DELETE ON credentials
BEGIN
    DELETE FROM secrets WHERE kind = 'session'
        AND id IN (SELECT id FROM sessions WHERE credential_id = OLD.id);
END;

CREATE TRIGGER agents_before_delete_secrets BEFORE DELETE ON agents
BEGIN
    DELETE FROM secrets WHERE kind = 'api_key'
        AND id IN (SELECT id FROM api_keys WHERE agent_id = OLD.id);
    DELETE FROM secrets WHERE kind = 'oauth_access'
        AND id IN (SELECT t.id FROM oauth_access_tokens t
                   JOIN oauth_grants g ON g.id = t.grant_id
                   WHERE g.agent_id = OLD.id);
    DELETE FROM secrets WHERE kind = 'oauth_grant'
        AND id IN (SELECT id FROM oauth_grants WHERE agent_id = OLD.id);
END;

CREATE TRIGGER users_before_delete_secrets BEFORE DELETE ON users
BEGIN
    DELETE FROM secrets WHERE kind = 'session'
        AND id IN (SELECT id FROM sessions WHERE user_id = OLD.id);
    DELETE FROM secrets WHERE kind = 'api_key'
        AND id IN (SELECT id FROM api_keys WHERE user_id = OLD.id);
    DELETE FROM secrets WHERE kind = 'oauth_access'
        AND id IN (SELECT t.id FROM oauth_access_tokens t
                   JOIN oauth_grants g ON g.id = t.grant_id
                   WHERE g.user_id = OLD.id);
    DELETE FROM secrets WHERE kind = 'oauth_grant'
        AND id IN (SELECT id FROM oauth_grants WHERE user_id = OLD.id);
    DELETE FROM secrets WHERE kind = 'recovery'
        AND id IN (SELECT id FROM recovery_tokens WHERE target_user_id = OLD.id);
END;

CREATE TRIGGER oauth_grants_delete_access_secrets AFTER DELETE ON oauth_grants
BEGIN
    DELETE FROM secrets WHERE kind = 'oauth_access'
        AND id IN (SELECT id FROM oauth_access_tokens WHERE grant_id = OLD.id);
END;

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
