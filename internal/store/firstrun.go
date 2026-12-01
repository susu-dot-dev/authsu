package store

import (
	"context"
	"errors"
)

// Error codes of the first-run operation.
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

// FirstRunState is where first-run setup stands in the database.
type FirstRunState struct {
	HasUsers bool

	HasInvitations bool

	HasFirstRunInvitation bool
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
