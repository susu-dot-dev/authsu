package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// Error codes of the first-run operations.
const (
	CodeFirstRunCheckFailed   = "first_run_check_failed"
	CodeFirstRunCheckRejected = "first_run_check_rejected"
)

const firstRunDescription = "first-run status is temporarily unavailable"

// One statement so the three facts describe a single instant.
const firstRunStateQuery = `
SELECT EXISTS (SELECT 1 FROM users) AS has_users,
       EXISTS (SELECT 1 FROM invitations) AS has_invitations,
       EXISTS (SELECT 1 FROM invitations WHERE type = ?) AS has_first_run_invitation`

// insertFirstRunSecretQuery creates the first-run invitation's secret only on an
// empty database. The conditions stay in the insert so concurrent bootstrap calls
// cannot both pass. See docs/first_run_design.md.
//
//nolint:gosec // SQL naming the secrets table, not a credential
const insertFirstRunSecretQuery = `
INSERT INTO secrets (id, kind, hash, expires_at, created_at)
SELECT ?, ?, ?, ?, ?
WHERE NOT EXISTS (SELECT 1 FROM users)
  AND NOT EXISTS (SELECT 1 FROM invitations)`

// insertFirstRunInvitationQuery writes the invitation row only if the previous
// statement wrote this call's secret and the database is still empty.
const insertFirstRunInvitationQuery = `
INSERT INTO invitations (id, kind, type, label, num_invites, uses)
SELECT ?, ?, ?, ?, 1, 0
WHERE EXISTS (SELECT 1 FROM secrets WHERE id = ? AND kind = ?)
  AND NOT EXISTS (SELECT 1 FROM users)
  AND NOT EXISTS (SELECT 1 FROM invitations)`

// FirstRunState is where first-run setup stands in the database.
type FirstRunState struct {
	HasUsers bool

	HasInvitations bool

	HasFirstRunInvitation bool
}

// NewFirstRunInvitation is the first-run invitation written by POST /api/first-run.
type NewFirstRunInvitation struct {
	ID        string
	Token     input.InvitationToken
	Label     string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// FirstRunState reads whether any account, invitation or first-run invitation exists, as one snapshot.
func (s *Store) FirstRunState(ctx context.Context) (FirstRunState, error) {
	o := op{failed: CodeFirstRunCheckFailed, rejected: CodeFirstRunCheckRejected, description: firstRunDescription}

	// The query always returns one row, so not-found is a malformed result.
	state, err := queryOne(ctx, s, o, Statement{Query: firstRunStateQuery, Args: []any{InvitationFirstRun}},
		func(r *row) FirstRunState {
			// Fields are evaluated in order, which is the column order.
			return FirstRunState{HasUsers: r.boolean(), HasInvitations: r.boolean(), HasFirstRunInvitation: r.boolean()}
		})
	if errors.Is(err, ErrNotFound) {
		return FirstRunState{}, o.defect(err)
	}

	return state, err
}

// CreateFirstRunInvitation atomically inserts token as a single-use first-run
// invitation iff no accounts and no invitations exist. It returns true when
// created, false when skipped because the database is no longer empty, and
// ErrConflict when a secret already holds the token hash.
func (s *Store) CreateFirstRunInvitation(ctx context.Context, inv NewFirstRunInvitation) (bool, error) {
	o := op{failed: CodeFirstRunCheckFailed, rejected: CodeFirstRunCheckRejected, description: firstRunDescription}

	results, err := s.run(ctx, o,
		Statement{Query: insertFirstRunSecretQuery, Args: []any{
			inv.ID, KindInvitation, inv.Token.Hash(), inv.ExpiresAt.Unix(), inv.CreatedAt.Unix(),
		}},
		Statement{Query: insertFirstRunInvitationQuery, Args: []any{
			inv.ID, KindInvitation, InvitationFirstRun, inv.Label,
			inv.ID, KindInvitation,
		}},
	)
	if err != nil {
		return false, err
	}

	secretChanges, invChanges := results[0].Changes, results[1].Changes
	switch {
	case secretChanges == 1 && invChanges == 1:
		return true, nil
	case secretChanges == 0 && invChanges == 0:
		return false, nil
	default:
		return false, o.defect(fmt.Errorf("%w: secrets=%d, invitations=%d", errChanges, secretChanges, invChanges))
	}
}
