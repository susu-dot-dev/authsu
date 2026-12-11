-- Approval levels and targets (docs/approval_design.md): an approval now says what standing its owner must hold
-- and what the request acts on, both bound into request_hash by the server and re-checked whenever the approval
-- is created, decided or used. details also grows, for the descriptions that carry more than it was sized for.
--
-- SQLite cannot add a table-level CHECK to an existing table, so the table is built again under its own name: the
-- old one is renamed aside, the new one created, and the old one dropped. An approval is minutes long, so the rows that exist
-- now are dropped rather than copied or given a level they were never asked for: whoever was about to approve one
-- asks again.
--
-- level is one of 'user', 'org_admin', 'platform_admin' and target_kind one of 'none', 'platform', 'account',
-- 'org', 'key', 'agent'; both sets are Go's (internal/input), and only their size is constrained here, in
-- bytes and refusing NUL as every other text column is, so adding one never means rebuilding the table. target_id
-- is the one thing the target names: NULL exactly when the kind names nothing (none, platform) and a canonical id,
-- with dashes where the parser puts them, otherwise. It is a plain id with no foreign key, because what it names
-- may be deleted before the approval expires and an approval of something gone is simply never used. An
-- organization administrator's level is over an account or an organization and no other kind: the pairing cannot
-- be satisfied by any other, so a row that says otherwise could never be decided or used.
--
-- details is bounded at 16384 bytes, up from 4096: the largest legitimate description, an agent change with a
-- long name, a sprite, every application scope and twenty labels, measured over 4 KiB.
--
-- Nothing else refers to approvals, and its indexes are created again under their own names once the old table,
-- which holds them, is dropped.
DELETE FROM approvals;

ALTER TABLE approvals RENAME TO approvals_v1;

CREATE TABLE approvals (
    id            TEXT    PRIMARY KEY
                          CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    -- The account that must approve it, and the only one who may read or decide it. Deleting the account deletes
    -- the approval.
    user_id       TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,

    -- What the approval covers. route names the endpoint, request_hash is the server's digest of the parsed
    -- request, and details is the server's own description of it for the consent screen.
    route         TEXT    NOT NULL
                          CHECK (typeof(route) = 'text' AND instr(route, char(0)) = 0
                                 AND length(cast(route AS BLOB)) BETWEEN 1 AND 128),
    request_hash  BLOB    NOT NULL
                          CHECK (typeof(request_hash) = 'blob' AND length(request_hash) = 32),
    details       TEXT    NOT NULL
                          CHECK (typeof(details) = 'text' AND json_valid(details)
                                 AND json_type(details) = 'object'
                                 AND length(cast(details AS BLOB)) BETWEEN 2 AND 16384),

    -- The standing the owner must hold and what the request acts on, bound into request_hash by the server.
    level         TEXT    NOT NULL
                          CHECK (typeof(level) = 'text' AND instr(level, char(0)) = 0
                                 AND length(cast(level AS BLOB)) BETWEEN 1 AND 32),
    target_kind   TEXT    NOT NULL
                          CHECK (typeof(target_kind) = 'text' AND instr(target_kind, char(0)) = 0
                                 AND length(cast(target_kind AS BLOB)) BETWEEN 1 AND 32),

    -- A plain id with no foreign key, because what it names may be deleted before the approval expires and an
    -- approval of something gone is simply never used.
    target_id     TEXT    CHECK (target_id IS NULL
                                 OR (typeof(target_id) = 'text' AND length(target_id) = 36
                                     AND target_id NOT GLOB '*[^0-9a-f-]*'
                                     AND substr(target_id, 9, 1) = '-' AND substr(target_id, 14, 1) = '-'
                                     AND substr(target_id, 19, 1) = '-' AND substr(target_id, 24, 1) = '-'
                                     AND length(replace(target_id, '-', '')) = 32)),

    -- The recipient the requester asked a later secret to be sealed to, with its suite byte: 33 bytes.
    sealing_key   BLOB    CHECK (sealing_key IS NULL
                                 OR (typeof(sealing_key) = 'blob' AND length(sealing_key) = 33)),

    -- The credential the request that asked for this presented, and what the connection showed of it. The
    -- credential is a plain id with no foreign key, as in the audit log.
    requester_kind        TEXT NOT NULL
                          CHECK (typeof(requester_kind) = 'text' AND length(requester_kind) BETWEEN 1 AND 64),
    requester_secret_id   TEXT NOT NULL
                          CHECK (length(requester_secret_id) = 36 AND requester_secret_id NOT GLOB '*[^0-9a-f-]*'),
    requester_agent_id    TEXT
                          CHECK (requester_agent_id IS NULL
                                 OR (length(requester_agent_id) = 36 AND requester_agent_id NOT GLOB '*[^0-9a-f-]*')),
    requester_ip          TEXT
                          CHECK (requester_ip IS NULL
                                 OR (typeof(requester_ip) = 'text' AND instr(requester_ip, char(0)) = 0
                                     AND length(cast(requester_ip AS BLOB)) BETWEEN 1 AND 64)),
    requester_user_agent  TEXT
                          CHECK (requester_user_agent IS NULL
                                 OR (typeof(requester_user_agent) = 'text' AND instr(requester_user_agent, char(0)) = 0
                                     AND length(cast(requester_user_agent AS BLOB)) BETWEEN 1 AND 512)),
    requester_country     TEXT
                          CHECK (requester_country IS NULL
                                 OR (typeof(requester_country) = 'text' AND instr(requester_country, char(0)) = 0
                                     AND length(cast(requester_country AS BLOB)) BETWEEN 1 AND 8)),

    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL CHECK (expires_at > created_at),

    -- Set by the one write that approves, together with the proof and the approver's connection, and never
    -- changed. Deleting the passkey deletes the approval it gave.
    approved_at          INTEGER
                         CHECK (approved_at IS NULL OR (approved_at >= created_at AND expires_at > approved_at)),
    proof_challenge      BLOB
                         CHECK (proof_challenge IS NULL
                                OR (typeof(proof_challenge) = 'blob' AND length(proof_challenge) = 32)),
    proof_credential_id  TEXT REFERENCES credentials (id) ON DELETE CASCADE,
    approver_ip          TEXT
                         CHECK (approver_ip IS NULL
                                OR (typeof(approver_ip) = 'text' AND instr(approver_ip, char(0)) = 0
                                    AND length(cast(approver_ip AS BLOB)) BETWEEN 1 AND 64)),
    approver_user_agent  TEXT
                         CHECK (approver_user_agent IS NULL
                                OR (typeof(approver_user_agent) = 'text' AND instr(approver_user_agent, char(0)) = 0
                                    AND length(cast(approver_user_agent AS BLOB)) BETWEEN 1 AND 512)),
    approver_country     TEXT
                         CHECK (approver_country IS NULL
                                OR (typeof(approver_country) = 'text' AND instr(approver_country, char(0)) = 0
                                    AND length(cast(approver_country AS BLOB)) BETWEEN 1 AND 8)),

    -- An approval is approved or it is not: the approval time, the proof and the credential come together, and a
    -- pending one has no approver.
    CHECK ((approved_at IS NULL) = (proof_challenge IS NULL)
           AND (approved_at IS NULL) = (proof_credential_id IS NULL)),
    CHECK (approved_at IS NOT NULL
           OR (approver_ip IS NULL AND approver_user_agent IS NULL AND approver_country IS NULL)),

    -- A target names an id exactly when its kind names one.
    CHECK ((target_id IS NULL) = (target_kind IN ('none', 'platform'))),

    -- An organization administrator's level is over an account of an organization or the organization itself.
    CHECK (level <> 'org_admin' OR target_kind IN ('account', 'org'))
);

DROP TABLE approvals_v1;

-- One challenge approves at most one approval, even if the id binding were ever removed from the challenge.
CREATE UNIQUE INDEX approvals_proof_challenge ON approvals (proof_challenge)
    WHERE proof_challenge IS NOT NULL;

-- An account's open approvals, counted to bound how many may be pending.
CREATE INDEX approvals_user_id ON approvals (user_id);

-- The expired rows a write deletes.
CREATE INDEX approvals_expires_at ON approvals (expires_at);
