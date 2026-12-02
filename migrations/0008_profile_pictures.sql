CREATE TABLE profile_pictures (
    user_id    TEXT PRIMARY KEY NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    picture_id TEXT NOT NULL UNIQUE,
    url        TEXT NOT NULL,
    png        BLOB NOT NULL CHECK (typeof(png) = 'blob' AND length(png) BETWEEN 1 AND 98304)
);
