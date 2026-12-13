-- Replace the users.profile and agents.profile JSON blobs with typed columns,
-- and add a picture column on both tables for namespaced profile pictures.
--
-- Existing values in users.profile (name, email) and agents.profile (sprite)
-- are preserved by backfilling before dropping the legacy JSON columns.
-- Neither legacy column is indexed or referenced by another column's CHECK or
-- foreign key, so SQLite drops them in place without rebuilding the tables.

ALTER TABLE users ADD COLUMN name TEXT NOT NULL DEFAULT ''
    CHECK (typeof(name) = 'text' AND instr(name, char(0)) = 0 AND length(cast(name AS BLOB)) <= 128);

ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''
    CHECK (typeof(email) = 'text' AND instr(email, char(0)) = 0 AND length(cast(email AS BLOB)) <= 256);

ALTER TABLE users ADD COLUMN picture TEXT NOT NULL DEFAULT ''
    CHECK (typeof(picture) = 'text' AND instr(picture, char(0)) = 0 AND length(cast(picture AS BLOB)) <= 256);

UPDATE users
SET name = CASE
    WHEN json_valid(profile)
     AND json_type(profile, '$.name') = 'text'
     AND instr(json_extract(profile, '$.name'), char(0)) = 0
     AND length(cast(json_extract(profile, '$.name') AS BLOB)) <= 128
    THEN json_extract(profile, '$.name')
    ELSE ''
END,
    email = CASE
    WHEN json_valid(profile)
     AND json_type(profile, '$.email') = 'text'
     AND instr(json_extract(profile, '$.email'), char(0)) = 0
     AND length(cast(json_extract(profile, '$.email') AS BLOB)) <= 256
    THEN json_extract(profile, '$.email')
    ELSE ''
END;

ALTER TABLE users DROP COLUMN profile;

ALTER TABLE agents ADD COLUMN picture TEXT NOT NULL DEFAULT ''
    CHECK (typeof(picture) = 'text' AND instr(picture, char(0)) = 0 AND length(cast(picture AS BLOB)) <= 256);

UPDATE agents
SET picture = 'sprite:' || json_extract(profile, '$.sprite')
WHERE json_valid(profile)
  AND json_type(profile, '$.sprite') = 'text'
  AND length(json_extract(profile, '$.sprite')) > 0
  AND instr(json_extract(profile, '$.sprite'), char(0)) = 0
  AND length(cast(json_extract(profile, '$.sprite') AS BLOB)) <= 63;

ALTER TABLE agents DROP COLUMN profile;
