package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the picture operations.
const (
	CodePictureListFailed     = "picture_list_failed"
	CodePictureListRejected   = "picture_list_rejected"
	CodePictureCreateFailed   = "picture_create_failed"
	CodePictureCreateRejected = "picture_create_rejected"
	CodePictureDeleteFailed   = "picture_delete_failed"
	CodePictureDeleteRejected = "picture_delete_rejected"
)

const picturesDescription = "pictures are temporarily unavailable"

// CodePictureNotFound is the answer code of every route that refuses a picture that is not the caller's, whether the
// route names it or sets it on a profile or an agent. One value, so the routes cannot drift apart.
const CodePictureNotFound = "picture_not_found"

// A picture is held in one of two columns: a built-in descriptor (a sprite or a monogram) in picture, or the id of
// one of the owner's library pictures in picture_id, and never both. The writes that set it take the built-in
// descriptor and the library id as two arguments, the one empty when the other is used.
//
// A library id is accepted only when the picture is the owner's, judged in the write itself. The picture column of a
// write that is refused is NULL, which fails NOT NULL on it, and pictureShape reads that failure as
// ErrPictureNotFound. The owner is the row's own user in the same statement, never a value read earlier. Each write
// names its placeholders and its owner column, so there is one constant for each shape.
const (
	// agentCreatePicture: the descriptor is ?7, the library id ?12, the owner the users row u of the insert. The
	// sandbox of that insert takes ?10 and ?11.
	agentCreatePicture = `CASE WHEN ?12 = '' THEN ?7
       WHEN EXISTS (SELECT 1 FROM pictures wp WHERE wp.id = ?12 AND wp.user_id = u.id) THEN '' END`
	agentCreatePictureID = `NULLIF(?12, '')`

	// agentCreatePictureByAgent: the same for an agent creating the agent, whose insert has no sandbox values, so the
	// library id is ?10.
	agentCreatePictureByAgent = `CASE WHEN ?10 = '' THEN ?7
       WHEN EXISTS (SELECT 1 FROM pictures wp WHERE wp.id = ?10 AND wp.user_id = u.id) THEN '' END`
	agentCreatePictureIDByAgent = `NULLIF(?10, '')`

	// agentPatchPicture: the descriptor is ?1, the library id ?4, the owner the agent's own user.
	agentPatchPicture = `CASE WHEN ?4 = '' THEN ?1
       WHEN EXISTS (SELECT 1 FROM pictures wp WHERE wp.id = ?4 AND wp.user_id = agents.user_id) THEN '' END`
	agentPatchPictureID = `NULLIF(?4, '')`

	// userPatchPicture: the descriptor is ?4, the library id ?5, the owner the user's own row.
	userPatchPicture = `CASE WHEN ?5 = '' THEN ?4
       WHEN EXISTS (SELECT 1 FROM pictures wp WHERE wp.id = ?5 AND wp.user_id = users.id) THEN '' END`
	userPatchPictureID = `NULLIF(?5, '')`
)

// The picture columns whose NOT NULL failure names a write that tried to show a picture that is not the owner's.
const (
	userPictureColumn  = "users.picture"
	agentPictureColumn = "agents.picture"
)

// pictureShape turns the NOT NULL failure of a picture column, which the guard in a write causes, into
// ErrPictureNotFound. Anything else passes through.
func pictureShape(err error, column string) error {
	if errors.Is(err, ErrConflict) && failedOn(err, column) {
		return fmt.Errorf("%w: %w", ErrPictureNotFound, err)
	}

	return err
}

// The picture of a row as every reader shows it: a library picture is the stored-object descriptor of the picture the
// row holds ("upload:<token>"), and any other value (a sprite, a monogram, none) is left as it is. Resolving here
// keeps the token, which is only the public URL's, out of the columns a client sets, and lets every reader keep one
// descriptor to format. The prefix literal restates media.UploadPrefix, and a test holds the two together. There is
// one constant for each alias a query reads the columns through.
const (
	shownUserPicture = `COALESCE((SELECT 'upload:' || sp.token FROM pictures sp WHERE sp.id = users.picture_id),
         users.picture)`
	shownAgentPicture = `COALESCE((SELECT 'upload:' || sp.token FROM pictures sp WHERE sp.id = agents.picture_id),
         agents.picture)`
	shownColleaguePicture = `COALESCE((SELECT 'upload:' || sp.token FROM pictures sp WHERE sp.id = u.picture_id),
         u.picture)`
)

// pictureArgs are the two values a write that sets a picture takes, from the picture as the columns hold it.
func pictureArgs(picture input.Stored) (string, string) {
	return picture.Descriptor, picture.LibraryID
}

var (
	// ErrPictureLimit means the owner already holds the most pictures a library may.
	ErrPictureLimit = errors.New("the account has reached the limit of pictures")

	// ErrPictureNotFound means no picture of the owner has that id. A picture that exists
	// and is another's is answered the same.
	ErrPictureNotFound = errors.New("no such picture")

	// ErrPictureInUse means a profile or an agent still shows the picture.
	ErrPictureInUse = errors.New("the picture is in use")
)

// Picture is one picture of a user's library as stored.
type Picture struct {
	ID    string
	Token string

	CreatedAt int64

	// InUse is how many profiles and agents show the picture: the user's own profile counts one, and
	// every agent that is not revoked counts one.
	InUse int64
}

func readPicture(r *row) Picture {
	return Picture{ID: r.text(), Token: r.text(), CreatedAt: r.integer(), InUse: r.integer()}
}

// pictureUses counts what shows a picture, over p (the picture's row). A revoked agent shows none, since revoking
// clears its picture_id.
const pictureUses = `((SELECT count(*) FROM users pu WHERE pu.id = p.user_id AND pu.picture_id = p.id)
         + (SELECT count(*) FROM agents pa WHERE pa.user_id = p.user_id AND pa.picture_id = p.id))`

const pictureColumns = `p.id AS id, p.token AS token, p.created_at AS created_at, ` + pictureUses + ` AS in_use`

// listPicturesQuery pages by UUIDv7 id, newest first. The owner stays in the match.
const listPicturesQuery = `
SELECT ` + pictureColumns + `
FROM pictures p
WHERE p.user_id = ?1 AND p.id < ?2
ORDER BY p.id DESC
LIMIT ?3`

// PicturePage is one page of a user's pictures, newest first.
type PicturePage struct {
	Pictures []Picture

	// Next is empty on the last page.
	Next string
}

// ListPictures returns a page of the owner's pictures, newest first.
func (s *Store) ListPictures(
	ctx context.Context, owner string, cursor input.Cursor, limit input.PageLimit,
) (PicturePage, error) {
	o := op{failed: CodePictureListFailed, rejected: CodePictureListRejected, description: picturesDescription}

	before, size := pageWindow(cursor, limit)

	return pageOf(o,
		result.Of(queryAll(ctx, s, o,
			Statement{Query: listPicturesQuery, Args: []any{owner, before, int64(size + 1)}},
			readPicture)),
		size, func(p Picture) string { return p.ID },
		func(pictures []Picture, next string) PicturePage { return PicturePage{Pictures: pictures, Next: next} })
}

// getPictureQuery keeps the owner in the match, so another user's picture is indistinguishable from an unknown id.
const getPictureQuery = `
SELECT ` + pictureColumns + `
FROM pictures p
WHERE p.id = ?1 AND p.user_id = ?2`

// GetPicture returns one of the owner's pictures, or ErrPictureNotFound.
func (s *Store) GetPicture(ctx context.Context, owner string, id input.ID) (Picture, error) {
	o := op{failed: CodePictureListFailed, rejected: CodePictureListRejected, description: picturesDescription}

	picture, err := queryOne(ctx, s, o,
		Statement{Query: getPictureQuery, Args: []any{id.String(), owner}}, readPicture)
	if errors.Is(err, ErrNotFound) {
		return Picture{}, ErrPictureNotFound
	}

	return picture, err
}

// insertPictureQuery inserts the picture only for an unrevoked owner under the limit, counted in the write so two
// uploads at the limit cannot both pass. A refused insert matches no row, which the batch's following read turns
// into a refusal.
const insertPictureQuery = `
INSERT INTO pictures (id, user_id, token, created_at)
SELECT ?1, u.id, ?2, ?3
FROM users u
WHERE u.id = ?4 AND u.revoked_at IS NULL
  AND (SELECT count(*) FROM pictures c WHERE c.user_id = u.id) < ?5
RETURNING id, token, created_at, 0 AS in_use`

// pictureStandingQuery says why an insert matched nothing: whether the owner is active and how many pictures
// they hold.
const pictureStandingQuery = `
SELECT u.revoked_at IS NULL AS active, (SELECT count(*) FROM pictures c WHERE c.user_id = u.id) AS held
FROM users u
WHERE u.id = ?1`

// NewPicture is an upload recorded in the library: the objects are already stored under Token.
type NewPicture struct {
	ID    string
	Owner string
	Token string

	// MaxHeld is the most pictures a library may hold.
	MaxHeld int

	CreatedAt time.Time

	Audit Audit
}

// CreatePicture records an uploaded picture for the owner and returns it. It returns ErrAccountRevoked for a
// revoked or unknown owner and ErrPictureLimit when the library is full; nothing is written then.
func (s *Store) CreatePicture(ctx context.Context, picture NewPicture) (Picture, error) {
	o := op{failed: CodePictureCreateFailed, rejected: CodePictureCreateRejected, description: picturesDescription}

	return outcome(s.runChecked(ctx, o,
		Write(insertPictureQuery, picture.ID, picture.Token, picture.CreatedAt.Unix(), picture.Owner,
			int64(picture.MaxHeld)).Audited(picture.Audit, picture.CreatedAt),
		Read(pictureStandingQuery, picture.Owner),
	).Then(func(results []Result) (Picture, error) {
		return wroteOr(o, results[0].Rows, readPicture, func() (Picture, error) {
			return refusedPicture(o, results[1].Rows)
		})
	}))
}

func refusedPicture(o op, rows [][]any) (Picture, error) {
	return refusedBy[pictureStanding, Picture](o, rows, readPictureStanding, func(standing found[pictureStanding]) error {
		switch {
		case !standing.ok || !standing.value.active:
			return ErrAccountRevoked
		default:
			return ErrPictureLimit
		}
	})
}

type pictureStanding struct {
	active bool
	held   int64
}

func readPictureStanding(r *row) pictureStanding {
	return pictureStanding{active: r.boolean(), held: r.integer()}
}

// deletePictureQuery removes the picture only when nothing shows it, judged in the delete itself so a picture
// attached a moment ago is never removed. The foreign keys of picture_id refuse the same delete, so a reference that
// got past this condition would fail the batch instead of dangling. RETURNING gives the picture as it was, whose
// token the stored objects are keyed by.
const deletePictureQuery = `
DELETE FROM pictures
WHERE id = ?1 AND user_id = ?2
  AND NOT EXISTS (SELECT 1 FROM users pu WHERE pu.id = pictures.user_id AND pu.picture_id = pictures.id)
  AND NOT EXISTS (SELECT 1 FROM agents pa WHERE pa.user_id = pictures.user_id AND pa.picture_id = pictures.id)
RETURNING id, token, created_at, 0 AS in_use`

// DeletePicture removes one of the owner's pictures that nothing shows and returns it as it was, for the caller to
// delete the stored objects. It returns ErrPictureNotFound or ErrPictureInUse.
func (s *Store) DeletePicture(
	ctx context.Context, owner string, id input.ID, now time.Time, audit Audit,
) (Picture, error) {
	o := op{failed: CodePictureDeleteFailed, rejected: CodePictureDeleteRejected, description: picturesDescription}

	return outcome(s.runChecked(ctx, o,
		Write(deletePictureQuery, id.String(), owner).Audited(audit, now),
		Read(getPictureQuery, id.String(), owner),
	).Then(func(results []Result) (Picture, error) {
		return wroteOr(o, results[0].Rows, readPicture, func() (Picture, error) {
			return refusedBy[Picture, Picture](o, results[1].Rows, readPicture, func(standing found[Picture]) error {
				if !standing.ok {
					return ErrPictureNotFound
				}

				return ErrPictureInUse
			})
		})
	}))
}
