-- Account creation uses the user's unique handle as its replay guard. Adding
-- another credential keeps that handle and records its own ceremony instead.
ALTER TABLE credentials ADD COLUMN enrollment_challenge BLOB
    CHECK (enrollment_challenge IS NULL OR
           (typeof(enrollment_challenge) = 'blob' AND length(enrollment_challenge) = 32));
CREATE UNIQUE INDEX credentials_enrollment_challenge ON credentials (enrollment_challenge)
    WHERE enrollment_challenge IS NOT NULL;
