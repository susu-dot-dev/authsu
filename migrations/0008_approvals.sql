-- Approvals (docs/approval_design.md): a pending or approved permission for one
-- administrator request, decided by the administrator's own passkey.
--
-- Nothing here is a secret: the row is read back to show the administrator what
-- they are approving, and an approval is found only by an id the owner's session
-- names. Text columns are bounded in bytes with length(cast(col AS BLOB)), refuse
-- NUL and check typeof, as the audit table does; the Go bounds are in
-- internal/input and a test holds the two together.
--
-- expires_at is the end of the row's current state: a pending approval's expiry
-- until it is approved, then the end of the approved window. Every read treats a
-- row at or past it as absent, and the writes delete expired rows a few at a time,
-- so there is no cleanup job and no delete route.
CREATE TABLE approvals (
    id            TEXT    PRIMARY KEY
                          CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    -- The administrator who must approve it, and the only one who may read or
    -- decide it. Deleting the account deletes the approval.
    user_id       TEXT    NOT NULL REFERENCES users (id) ON DELETE CASCADE,

    -- What the approval covers. route names the endpoint, request_hash is the
    -- server's digest of the parsed request, and details is the server's own
    -- description of it for the consent screen: what the screen shows is only
    -- what was stored here.
    route         TEXT    NOT NULL
                          CHECK (typeof(route) = 'text' AND instr(route, char(0)) = 0
                                 AND length(cast(route AS BLOB)) BETWEEN 1 AND 128),
    request_hash  BLOB    NOT NULL
                          CHECK (typeof(request_hash) = 'blob' AND length(request_hash) = 32),
    details       TEXT    NOT NULL
                          CHECK (typeof(details) = 'text' AND json_valid(details)
                                 AND json_type(details) = 'object'
                                 AND length(cast(details AS BLOB)) BETWEEN 2 AND 4096),

    -- The recipient the requester asked a later secret to be sealed to, with its
    -- suite byte: 33 bytes.
    sealing_key   BLOB    CHECK (sealing_key IS NULL
                                 OR (typeof(sealing_key) = 'blob' AND length(sealing_key) = 33)),

    -- The credential the request that asked for this presented, and what the
    -- connection showed of it. The credential is a plain id with no foreign key,
    -- as in the audit log: it may be a session, a key or a token, and the record
    -- should say what it was even after that credential is gone.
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

    -- Set by the one write that approves, together with the proof and the
    -- approver's connection, and never changed. The proof is the SHA-256 of the
    -- challenge the passkey signed, and the passkey that signed it; deleting the
    -- passkey deletes the approval it gave.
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

    -- An approval is approved or it is not: the approval time, the proof and the
    -- credential come together, and a pending one has no approver.
    CHECK ((approved_at IS NULL) = (proof_challenge IS NULL)
           AND (approved_at IS NULL) = (proof_credential_id IS NULL)),
    CHECK (approved_at IS NOT NULL
           OR (approver_ip IS NULL AND approver_user_agent IS NULL AND approver_country IS NULL))
);

-- One challenge approves at most one approval, even if the id binding were ever
-- removed from the challenge.
CREATE UNIQUE INDEX approvals_proof_challenge ON approvals (proof_challenge)
    WHERE proof_challenge IS NOT NULL;

-- An administrator's open approvals, counted to bound how many may be pending.
CREATE INDEX approvals_user_id ON approvals (user_id);

-- The expired rows a write deletes.
CREATE INDEX approvals_expires_at ON approvals (expires_at);
