-- Outbound SCIM provisioning (docs/scim_design.md): the receivers authsu pushes to, and the outbox of what each
-- still needs to be told.
--
-- A receiver holds nothing secret: authsu authenticates to it with a short-lived token signed by the key its
-- key set publishes. base_url is parsed in Go (internal/input) and bounded here at least as wide as that parser,
-- which a test holds together. scope_org_id restricts a receiver to one organization, and NULL means everything.
CREATE TABLE scim_receivers (
    id           TEXT    PRIMARY KEY
                         CHECK (length(id) = 36 AND id NOT GLOB '*[^0-9a-f-]*'),

    description  TEXT    NOT NULL
                         CHECK (typeof(description) = 'text' AND instr(description, char(0)) = 0
                                AND length(cast(description AS BLOB)) BETWEEN 1 AND 128),

    base_url     TEXT    NOT NULL
                         CHECK (typeof(base_url) = 'text' AND instr(base_url, char(0)) = 0
                                AND length(cast(base_url AS BLOB)) BETWEEN 1 AND 512),

    scope_org_id TEXT    REFERENCES orgs (id),

    created_at   INTEGER NOT NULL
);

-- One row per (receiver, thing the receiver should know of): level-triggered, so a row says "this thing may differ
-- from what the receiver holds" and not "this event happened". A change marks the row dirty in the same batch as
-- the change (no trigger: see the comment on D1's trigger limits in 0001), and the drain sends the thing as it is
-- when sent, then marks the row synced only if it was not marked again meanwhile (compare-and-set on dirty_at).
--
-- entity_id has NO foreign key, on purpose: a deleted sandbox is told to the receiver after the sandbox is gone,
-- so the row must outlive what it names. kind is a resource type, Go's to define, so it is only size-checked.
--
-- remote_id is the receiver's own id of the thing, NULL until the receiver has created it. state 'deleted' means
-- the receiver is to be told to delete it. next_attempt_at is when the drain may next claim the row, and is also
-- the lease of a row that is being sent.
CREATE TABLE scim_sync (
    receiver_id     TEXT    NOT NULL REFERENCES scim_receivers (id) ON DELETE CASCADE,

    kind            TEXT    NOT NULL
                            CHECK (typeof(kind) = 'text' AND instr(kind, char(0)) = 0
                                   AND length(cast(kind AS BLOB)) BETWEEN 1 AND 16),

    entity_id       TEXT    NOT NULL
                            CHECK (length(entity_id) = 36 AND entity_id NOT GLOB '*[^0-9a-f-]*'),

    remote_id       TEXT    CHECK (remote_id IS NULL
                                   OR (typeof(remote_id) = 'text' AND instr(remote_id, char(0)) = 0
                                       AND length(cast(remote_id AS BLOB)) BETWEEN 1 AND 256)),

    state           TEXT    NOT NULL
                            CHECK (state IN ('dirty', 'synced', 'deleted')),

    dirty_at        INTEGER NOT NULL,
    synced_at       INTEGER,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,

    last_status     INTEGER,
    last_error      TEXT    CHECK (last_error IS NULL
                                   OR (typeof(last_error) = 'text' AND instr(last_error, char(0)) = 0
                                       AND length(cast(last_error AS BLOB)) <= 512)),

    PRIMARY KEY (receiver_id, kind, entity_id)
) WITHOUT ROWID;

-- What the drain claims: the rows waiting to be sent, soonest first. Partial, because most rows are synced.
CREATE INDEX scim_sync_due ON scim_sync (next_attempt_at) WHERE state <> 'synced';
