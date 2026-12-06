-- The approval that authorised an audit event's change (docs/audit_design.md), a plain id with no foreign key, as
-- every id in the log: an approval is spent and deleted, and the record of what it authorised must remain. NULL for a
-- change that needed none.
ALTER TABLE audit_events ADD COLUMN approval_id TEXT
    CHECK (approval_id IS NULL OR (length(approval_id) = 36 AND approval_id NOT GLOB '*[^0-9a-f-]*'));

-- Every event an approval authorised.
CREATE INDEX audit_events_approval_id ON audit_events (approval_id) WHERE approval_id IS NOT NULL;
