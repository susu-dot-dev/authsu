-- Backfill invitation and recovery provenance in audit_events so account
-- origin and invitation creation history survive invitation deletion.
--
-- Synthetic ids are UUIDv7-shaped in pure SQLite: 48-bit millisecond timestamp
-- clamped at zero, version 7 nibble, variant bits from 89ab via bitwise mask
-- (avoids abs(INT64_MIN) overflow), and random trailing bits.

UPDATE audit_events
SET credential_kind = 'invitation',
    secret_id = (SELECT u.invitation_id FROM users u WHERE u.id = audit_events.user_id)
WHERE type = 'account.register'
  AND secret_id IS NULL
  AND EXISTS (SELECT 1 FROM users u WHERE u.id = audit_events.user_id);

INSERT INTO audit_events (id, at, type, user_id, credential_kind, secret_id, target_id)
SELECT
    substr(printf('%012x', max(u.created_at, 0) * 1000), 1, 8) || '-' ||
    substr(printf('%012x', max(u.created_at, 0) * 1000), 9, 4) || '-7' ||
    substr(lower(hex(randomblob(2))), 1, 3) || '-' ||
    printf('%x', 8 + (random() & 3)) || substr(lower(hex(randomblob(2))), 1, 3) || '-' ||
    lower(hex(randomblob(6))),
    u.created_at,
    'account.register',
    u.id,
    'invitation',
    u.invitation_id,
    u.id
FROM users u
WHERE NOT EXISTS (
    SELECT 1 FROM audit_events a
    WHERE a.type = 'account.register' AND a.user_id = u.id
);

UPDATE audit_events
SET credential_kind = 'invitation',
    secret_id = (
        SELECT i.id
        FROM invitations i
        WHERE i.target_user_id = audit_events.user_id
          AND i.redeemed_at = audit_events.at
        ORDER BY i.id
        LIMIT 1
    )
WHERE type = 'account.recover'
  AND secret_id IS NULL
  AND EXISTS (
      SELECT 1
      FROM invitations i
      WHERE i.target_user_id = audit_events.user_id
        AND i.redeemed_at = audit_events.at
  );

INSERT INTO audit_events (id, at, type, user_id, target_id)
SELECT
    substr(printf('%012x', max(s.created_at, 0) * 1000), 1, 8) || '-' ||
    substr(printf('%012x', max(s.created_at, 0) * 1000), 9, 4) || '-7' ||
    substr(lower(hex(randomblob(2))), 1, 3) || '-' ||
    printf('%x', 8 + (random() & 3)) || substr(lower(hex(randomblob(2))), 1, 3) || '-' ||
    lower(hex(randomblob(6))),
    s.created_at,
    'invitation.create',
    i.created_by,
    i.id
FROM invitations i
JOIN secrets s ON s.id = i.id AND s.kind = i.kind
WHERE i.type <> 'recovery'
  AND i.created_by IS NOT NULL
  AND i.id NOT IN (
      SELECT a.target_id FROM audit_events a
      WHERE a.type = 'invitation.create' AND a.target_id IS NOT NULL
  );

INSERT INTO audit_events (id, at, type, user_id, actor_user_id, target_id)
SELECT
    substr(printf('%012x', max(s.created_at, 0) * 1000), 1, 8) || '-' ||
    substr(printf('%012x', max(s.created_at, 0) * 1000), 9, 4) || '-7' ||
    substr(lower(hex(randomblob(2))), 1, 3) || '-' ||
    printf('%x', 8 + (random() & 3)) || substr(lower(hex(randomblob(2))), 1, 3) || '-' ||
    lower(hex(randomblob(6))),
    s.created_at,
    'recovery.create',
    i.target_user_id,
    CASE WHEN i.created_by <> i.target_user_id THEN i.created_by END,
    i.id
FROM invitations i
JOIN secrets s ON s.id = i.id AND s.kind = i.kind
WHERE i.type = 'recovery'
  AND i.created_by IS NOT NULL
  AND i.id NOT IN (
      SELECT a.target_id FROM audit_events a
      WHERE a.type = 'recovery.create' AND a.target_id IS NOT NULL
  );
