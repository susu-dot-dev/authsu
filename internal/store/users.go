package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the user operations.
const (
	CodeUserListFailed     = "user_list_failed"
	CodeUserListRejected   = "user_list_rejected"
	CodeUserLookupFailed   = "user_lookup_failed"
	CodeUserLookupRejected = "user_lookup_rejected"
	CodeUserUpdateFailed   = "user_update_failed"
	CodeUserUpdateRejected = "user_update_rejected"
	CodeUserRevokeFailed   = "user_revoke_failed"
	CodeUserRevokeRejected = "user_revoke_rejected"
)

const usersDescription = "users are temporarily unavailable"

// ErrLastAdmin is reported when a revocation would remove the last active platform
// administrator. See docs/users_design.md.
var ErrLastAdmin = errors.New("the last active administrator cannot be revoked")

// User is an account as stored. It never carries the WebAuthn user handle.
type User struct {
	ID   string
	Role string

	InvitationID string

	Name    string
	Email   string
	Picture string

	// RevokedAt (Unix seconds) is nil unless revoked. Any value revokes, matching
	// the session and login queries, which test only that it is set.
	RevokedAt *int64

	CreatedAt int64
}

func readUser(r *row) User {
	// Fields are evaluated in order, which is the column order.
	return User{
		ID: r.text(), Role: r.text(), InvitationID: r.text(),
		Name: r.text(), Email: r.text(), Picture: r.text(),
		RevokedAt: r.optInteger(), CreatedAt: r.integer(),
	}
}

// listUsersQuery never selects the user handle.
const listUsersQuery = `
SELECT id, role, invitation_id, name, email, picture, revoked_at, created_at
FROM users
WHERE id < ?1
ORDER BY id DESC
LIMIT ?2`

// UserPage is one page of accounts, newest first.
type UserPage struct {
	Users []User

	// Next is empty on the last page.
	Next string
}

// ListUsers returns a page of accounts, revoked included, newest first.
func (s *Store) ListUsers(ctx context.Context, cursor input.Cursor, limit input.PageLimit) (UserPage, error) {
	o := op{failed: CodeUserListFailed, rejected: CodeUserListRejected, description: usersDescription}

	before, size := pageWindow(cursor, limit)

	return pageOf(o,
		result.Of(queryAll(ctx, s, o,
			Statement{Query: listUsersQuery, Args: []any{before, int64(size + 1)}}, readUser)),
		size, func(user User) string { return user.ID },
		func(users []User, next string) UserPage { return UserPage{Users: users, Next: next} })
}

const getUserQuery = `
SELECT id, role, invitation_id, name, email, picture, revoked_at, created_at
FROM users
WHERE id = ?`

// GetUser returns the account id, or ErrNotFound when there is none.
func (s *Store) GetUser(ctx context.Context, id input.ID) (User, error) {
	o := op{failed: CodeUserLookupFailed, rejected: CodeUserLookupRejected, description: usersDescription}

	return queryOne(ctx, s, o, Statement{Query: getUserQuery, Args: []any{id.String()}}, readUser)
}

// Identity is the user's OIDC identity columns for ID tokens and UserInfo.
type Identity struct {
	Name    string
	Email   string
	Picture string
}

// userIdentityQuery keeps the revocation condition in the read, so an account
// revoked after its credential was resolved is not described.
const userIdentityQuery = `
SELECT name, email, picture
FROM users
WHERE id = ? AND revoked_at IS NULL`

// UserIdentity returns the identity columns of the account, and false when the
// account is unknown or revoked.
func (s *Store) UserIdentity(ctx context.Context, id string) (Identity, bool, error) {
	o := op{failed: CodeUserLookupFailed, rejected: CodeUserLookupRejected, description: usersDescription}

	return find(ctx, s, o,
		Statement{Query: userIdentityQuery, Args: []any{id}},
		func(r *row) Identity { return Identity{Name: r.text(), Email: r.text(), Picture: r.text()} })
}

// Profile is an active user's self-service profile.
type Profile struct {
	ID      string
	OrgID   string
	Role    string
	Name    string
	Email   string
	Picture string
}

func readProfile(r *row) Profile {
	return Profile{
		ID: r.text(), OrgID: r.text(), Role: r.text(),
		Name: r.text(), Email: r.text(), Picture: r.text(),
	}
}

const getProfileQuery = `
SELECT id, org_id, role, name, email, picture
FROM users
WHERE id = ? AND revoked_at IS NULL`

// GetProfile returns the active user's profile, or false when unknown or revoked.
func (s *Store) GetProfile(ctx context.Context, userID string) (Profile, bool, error) {
	o := op{failed: CodeUserLookupFailed, rejected: CodeUserLookupRejected, description: usersDescription}

	return find(ctx, s, o, Statement{Query: getProfileQuery, Args: []any{userID}}, readProfile)
}

// ProfilePatch describes an update to a user's name and/or picture.
type ProfilePatch struct {
	Name    *input.AccountName
	Picture input.PicturePatch
}

// ProfileUpdate is the updated profile and the picture value replaced by the write.
type ProfileUpdate struct {
	Profile         Profile
	PreviousPicture string
}

const previousUserPictureQuery = `SELECT picture FROM users WHERE id = ?1`

const updateProfileQuery = `
UPDATE users
SET name = COALESCE(?2, name),
    picture = CASE WHEN ?3 = 1 THEN ?4 ELSE picture END
WHERE id = ?1 AND revoked_at IS NULL
RETURNING id, org_id, role, name, email, picture`

// UpdateProfile atomically updates the active user's name and/or picture and
// returns the updated profile along with the prior picture descriptor.
func (s *Store) UpdateProfile(
	ctx context.Context, userID string, patch ProfilePatch, now time.Time, audit Audit,
) (ProfileUpdate, error) {
	return s.updateUserProfile(ctx, userID, patch.Name, patch.Picture.State(), patch.Picture.Value(), now, audit)
}

// SetUserPicture atomically sets or clears the active user's picture descriptor
// (including server-issued upload:<token> descriptors).
func (s *Store) SetUserPicture(
	ctx context.Context, userID, picture string, now time.Time, audit Audit,
) (ProfileUpdate, error) {
	state := input.PatchNull
	if picture != "" {
		state = input.PatchSet
	}

	return s.updateUserProfile(ctx, userID, nil, state, picture, now, audit)
}

func (s *Store) updateUserProfile(
	ctx context.Context, userID string, name *input.AccountName, picState input.PatchState, picVal string,
	now time.Time, audit Audit,
) (ProfileUpdate, error) {
	o := op{failed: CodeUserUpdateFailed, rejected: CodeUserUpdateRejected, description: usersDescription}

	var nameArg any
	if name != nil {
		nameArg = name.String()
	}

	changePic := int64(0)
	if picState != input.PatchAbsent {
		changePic = 1
	}

	return outcome(s.runChecked(ctx, o,
		Read(previousUserPictureQuery, userID),
		Write(updateProfileQuery, userID, nameArg, changePic, picVal).Audited(audit, now),
	).Then(func(results []Result) (ProfileUpdate, error) {
		prev, err := outcome(lookup(results[0].Rows, o, func(r *row) string { return r.text() }))
		if err != nil {
			return ProfileUpdate{}, err
		}

		updated, err := wroteOr(o, results[1].Rows, readProfile, func() (Profile, error) {
			return Profile{}, ErrAccountRevoked
		})
		if err != nil {
			return ProfileUpdate{}, err
		}

		return ProfileUpdate{Profile: updated, PreviousPicture: prev.value}, nil
	}))
}

// The conditions of revoking an account, over tu (the account's row) with ?1 its id, ?2 the
// caller's id, ?3 whether the caller's reach is any organization and ?4 the protected role
// (Caller.callerArgs), and ?5 the time of the write. Who is protected is the role in ?4 whoever
// calls; what the reach adds is only ?3. They stay in the write: D1 has no interactive
// transaction, so a prior read could be stale.
const (
	callerIsPlatformAdmin = `EXISTS (SELECT 1 FROM users pa
    WHERE pa.id = ?2 AND pa.revoked_at IS NULL AND ?3 = 1 AND pa.role = ?4)`

	// callerMayRevokeTarget is also the guard that an organization keeps an
	// administrator: a non-platform caller revokes only as another unrevoked
	// administrator. See docs/orgs_design.md.
	callerMayRevokeTarget = callerAdministersTargetOrg + ` AND ((tu.role <> ?4 AND tu.id <> ?2) OR ` +
		callerIsPlatformAdmin + `)`

	// platformAdminRemains must stay in the write: two administrators revoking
	// each other would otherwise each see the other still active and leave none.
	platformAdminRemains = `(tu.revoked_at IS NOT NULL OR tu.role <> ?4
    OR EXISTS (SELECT 1 FROM users other
               WHERE other.id <> tu.id AND other.role = ?4 AND other.revoked_at IS NULL))`

	// revokeAllowed is carried by every statement of the revocation, so a refused
	// one changes nothing.
	revokeAllowed = callerMayRevokeTarget + ` AND ` + platformAdminRemains
)

// revokeStandingQuery runs first in the batch so a matchless revocation can say why
// from the state the write saw. No row is an unknown account or one the caller may not see.
const revokeStandingQuery = `
SELECT tu.id AS id, tu.org_id AS org_id,
       EXISTS (SELECT 1 FROM org_admins ta WHERE ta.org_id = tu.org_id AND ta.user_id = tu.id) AS is_admin,
       tu.revoked_at AS revoked_at, tu.created_at AS created_at,
       tu.role = ?4 AS platform_admin,
       ` + callerAdministersTargetOrg + ` AS administers,
       ` + callerMayRevokeTarget + ` AS may_revoke
FROM users tu
WHERE tu.id = ?1 AND ` + callerSeesTargetOrg

// revokeUserQuery keeps an earlier revocation time (the COALESCE). No row means
// nothing matched; revokeStandingQuery says why.
const revokeUserQuery = `
UPDATE users AS tu
SET revoked_at = COALESCE(tu.revoked_at, ?5)
WHERE tu.id = ?1 AND ` + revokeAllowed + `
RETURNING id, role, invitation_id, name, email, picture, revoked_at, created_at`

// revokeUserSecretsQuery revokes the account's sessions, keys (its agents' included),
// grants and their access tokens. It must run before revokeUserQuery: afterwards a
// self-revoking administrator would no longer pass revokeAllowed.
const revokeUserSecretsQuery = `
UPDATE secrets
SET revoked_at = ?5
WHERE id IN (SELECT id FROM sessions WHERE user_id = ?1
             UNION ALL
             SELECT id FROM api_keys WHERE user_id = ?1
             UNION ALL
             SELECT id FROM oauth_grants_v3 WHERE user_id = ?1
             UNION ALL
             SELECT t.id FROM oauth_access_tokens_v3 t JOIN oauth_grants_v3 g ON g.id = t.grant_id WHERE g.user_id = ?1)
  AND (revoked_at IS NULL OR revoked_at > ?5)
  AND EXISTS (SELECT 1 FROM users tu WHERE tu.id = ?1 AND ` + revokeAllowed + `)`

// revokeUserAgentsQuery revokes the account's agents, whose authority is borrowed
// from it, and must run before revokeUserQuery for the same reason. See docs/agents_design.md.
const revokeUserAgentsQuery = `
UPDATE agents
SET revoked_at = ?5
WHERE user_id = ?1
  AND revoked_at IS NULL
  AND EXISTS (SELECT 1 FROM users tu WHERE tu.id = ?1 AND ` + revokeAllowed + `)`

type revokeStanding struct {
	member        Member
	platformAdmin bool
	administers   bool
	mayRevoke     bool
}

func readRevokeStanding(r *row) revokeStanding {
	member := readMember(r)

	return revokeStanding{member: member, platformAdmin: r.boolean(), administers: r.boolean(), mayRevoke: r.boolean()}
}

type revocation struct {
	user   User
	member Member
}

// revoke revokes the account, its secrets and its agents as one batch. A conflict
// is a defect here (runChecked), since no write can collide with data.
func (s *Store) revoke(
	ctx context.Context, o op, id input.ID, by Caller, now time.Time, audit Audit,
) (revocation, error) {
	args := append(by.callerArgs(id.String()), now.Unix())

	return outcome(s.runChecked(ctx, o,
		Read(revokeStandingQuery, args[:4]...),
		Write(revokeUserSecretsQuery, args...),
		Write(revokeUserAgentsQuery, args...),
		// A refused revocation matches no row here and records nothing. A repeat of an applied one matches, since
		// it keeps the earlier time, and records again.
		Write(revokeUserQuery, args...).Audited(audit, now),
		Read(callerStandingQuery, by.id),
	).
		Then(func(results []Result) (revocation, error) {
			return lookup(results[0].Rows, o, readRevokeStanding).
				Then(func(standing found[revokeStanding]) (revokeStanding, error) {
					if !standing.ok {
						return revokeStanding{}, unseen(o, results[4].Rows)
					}

					return standing.value, nil
				}).
				Then(func(standing revokeStanding) (revocation, error) {
					user, err := wroteOr(o, results[3].Rows, readUser, func() (User, error) {
						return User{}, refusedRevoke(o, standing, id.String() == by.id)
					})

					return revocation{user: user, member: standing.member}, err
				}).
				Get()
		}),
	)
}

// refusedRevoke is why a matchless revocation was refused, read off the standing statement.
func refusedRevoke(o op, standing revokeStanding, self bool) error {
	switch {
	case !standing.administers:
		return ErrNotAdmin
	case standing.mayRevoke && standing.platformAdmin:
		return ErrLastAdmin
	case !standing.mayRevoke && standing.platformAdmin:
		return ErrPlatformAdminTarget
	case !standing.mayRevoke && self:
		return ErrSelfRevoke
	default:
		return o.defect(fmt.Errorf("%w: nothing matched for a caller who may revoke", errChanges))
	}
}

// RevokeUser revokes the account on behalf of the caller, with its secrets and agents, as one
// batch and returns it as left. Platform administrators are protected whoever acts, and a
// caller whose reach is any organization may revoke any account but the last of them. It is idempotent, and a
// refused call changes nothing; it returns ErrNotFound, ErrAccountRevoked, ErrNotAdmin,
// ErrPlatformAdminTarget, ErrSelfRevoke or ErrLastAdmin.
func (s *Store) RevokeUser(ctx context.Context, id input.ID, by Caller, now time.Time, audit Audit) (User, error) {
	o := op{failed: CodeUserRevokeFailed, rejected: CodeUserRevokeRejected, description: usersDescription}

	return outcome(result.Of(s.revoke(ctx, o, id, by, now, audit)).
		Map(func(done revocation) User { return done.user }))
}
