package store

import (
	"context"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
)

func pictureOp() op {
	return op{failed: "picture_failed", rejected: "picture_rejected",
		description: "profile pictures are temporarily unavailable"}
}

const livePictureSession = `EXISTS (
 SELECT 1 FROM sessions actor
 JOIN secrets proof ON proof.id = actor.id AND proof.kind = actor.kind
 JOIN users owner ON owner.id = actor.user_id
 WHERE actor.user_id = ?1 AND actor.id = ?2 AND owner.revoked_at IS NULL
   AND proof.expires_at > ?3 AND (proof.revoked_at IS NULL OR proof.revoked_at > ?3)
)`

const savePictureQuery = `INSERT INTO profile_pictures(user_id, picture_id, url, png)
SELECT ?1, ?4, ?5, ?6 WHERE ` + livePictureSession + `
ON CONFLICT(user_id) DO UPDATE SET picture_id = excluded.picture_id, url = excluded.url, png = excluded.png`

// SavePicture replaces the caller's picture only while their browser session is live.
func (s *Store) SavePicture(
	ctx context.Context, userID, sessionID string, now time.Time, pictureID, url string, picture input.Picture,
) (bool, error) {
	o := pictureOp()
	results, err := s.run(ctx, o, Statement{Query: savePictureQuery,
		Args: []any{userID, sessionID, now.Unix(), pictureID, url, picture.Bytes()}})
	if err != nil {
		return false, err
	}
	return changedOnce(o, results[0])
}

const clearPictureQuery = `DELETE FROM profile_pictures WHERE user_id = ?1 AND ` + livePictureSession

const pictureSessionQuery = `SELECT ` + livePictureSession + ` AS live`

// ClearPicture removes the picture if present. Checking the session in the
// same atomic batch distinguishes an already-empty profile from a revoked
// session without depending on the DELETE's row count.
func (s *Store) ClearPicture(ctx context.Context, userID, sessionID string, now time.Time) (bool, error) {
	o := pictureOp()
	args := []any{userID, sessionID, now.Unix()}
	results, err := s.run(ctx, o, Statement{Query: clearPictureQuery, Args: args},
		Statement{Query: pictureSessionQuery, Args: args})
	if err != nil {
		return false, err
	}
	return one(results[1].Rows, o, (*row).boolean)
}

const readPictureQuery = `SELECT p.png FROM profile_pictures p JOIN users u ON u.id = p.user_id
WHERE p.picture_id = ? AND u.revoked_at IS NULL`

// ReadPicture serves only pictures belonging to active accounts.
func (s *Store) ReadPicture(ctx context.Context, id input.ID) ([]byte, error) {
	return queryOne(ctx, s, pictureOp(), Statement{Query: readPictureQuery, Args: []any{id.String()}}, (*row).blob)
}
