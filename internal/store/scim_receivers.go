package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the receiver operations.
const (
	CodeSCIMReceiverListFailed     = "scim_receiver_list_failed"
	CodeSCIMReceiverListRejected   = "scim_receiver_list_rejected"
	CodeSCIMReceiverReadFailed     = "scim_receiver_read_failed"
	CodeSCIMReceiverReadRejected   = "scim_receiver_read_rejected"
	CodeSCIMReceiverCreateFailed   = "scim_receiver_create_failed"
	CodeSCIMReceiverCreateRejected = "scim_receiver_create_rejected"
	CodeSCIMReceiverRemoveFailed   = "scim_receiver_remove_failed"
	CodeSCIMReceiverRemoveRejected = "scim_receiver_remove_rejected"
)

const scimReceiversDescription = "outbound receivers are temporarily unavailable"

// The audit events of managing receivers. They are in the history of the administrator who made the change, and name
// the receiver as the thing acted on.
const (
	EventSCIMReceiverAdd    = "scim.receiver.create"
	EventSCIMReceiverRemove = "scim.receiver.delete"
)

// SCIMReceiverRow is a receiver as an administrator sees it. The address is as stored; it was parsed when the
// receiver was registered, and is parsed again by whoever sends to it.
type SCIMReceiverRow struct {
	ID          string
	Description string
	BaseURL     string
	// ScopeOrgID is the organization the receiver is limited to, and nil when it hears of everything.
	ScopeOrgID *string
	// CreatedAt is in Unix seconds.
	CreatedAt int64
}

func readSCIMReceiver(r *row) SCIMReceiverRow {
	return SCIMReceiverRow{
		ID: r.text(), Description: r.text(), BaseURL: r.text(), ScopeOrgID: r.optText(), CreatedAt: r.integer(),
	}
}

const scimReceiverColumns = `id, description, base_url, scope_org_id, created_at`

const listSCIMReceiversQuery = `
SELECT ` + scimReceiverColumns + ` FROM scim_receivers ORDER BY created_at DESC, id DESC`

// ListSCIMReceivers returns every receiver, newest first. It is not paged: a deployment has
// a handful.
func (s *Store) ListSCIMReceivers(ctx context.Context) ([]SCIMReceiverRow, error) {
	o := op{failed: CodeSCIMReceiverListFailed, rejected: CodeSCIMReceiverListRejected,
		description: scimReceiversDescription}

	return queryAll(ctx, s, o, Read(listSCIMReceiversQuery), readSCIMReceiver)
}

const getSCIMReceiverQuery = `SELECT ` + scimReceiverColumns + ` FROM scim_receivers WHERE id = ?1`

// GetSCIMReceiver returns the receiver with the id, or ErrNotFound.
func (s *Store) GetSCIMReceiver(ctx context.Context, id input.ID) (SCIMReceiverRow, error) {
	o := op{failed: CodeSCIMReceiverReadFailed, rejected: CodeSCIMReceiverReadRejected,
		description: scimReceiversDescription}

	return queryOne(ctx, s, o, Read(getSCIMReceiverQuery, id.String()), readSCIMReceiver)
}

// ErrSCIMScopeUnavailable means a receiver was to be limited to an organization that does not exist or is a
// sandbox as of the write, and nothing was created. A sandbox has no members, so a receiver limited to one would
// hear of nothing but the sandbox itself. It deliberately does not wrap ErrConflict.
var ErrSCIMScopeUnavailable = errors.New("the organization named is not a standard organization")

// NewSCIMReceiver is a receiver to register.
type NewSCIMReceiver struct {
	// ID is a UUIDv7.
	ID          string
	Description input.SCIMDescription
	BaseURL     input.SCIMBaseURL
	Scope       input.SCIMScope
	CreatedAt   time.Time

	// Audit is the create's event, written in the same batch.
	Audit Audit
}

// insertSCIMReceiverQuery inserts nothing when an organization was named and is not a standard organization as of
// this write, which the change count tells. A NULL scope is everything. ?4 is the organization or NULL, ?5 the
// standard kind.
const insertSCIMReceiverQuery = `
INSERT INTO scim_receivers (id, description, base_url, scope_org_id, created_at)
SELECT ?1, ?2, ?3, ?4, ?6
WHERE ?4 IS NULL OR EXISTS (SELECT 1 FROM orgs g WHERE g.id = ?4 AND g.kind = ?5)`

// CreateSCIMReceiver registers the receiver and returns it as stored. It returns ErrSCIMScopeUnavailable, writing
// and recording nothing, when the organization the receiver is limited to is not a standard organization as of
// the write. A collision on the generated id is a defect, not a conflict.
//
// The receiver's reconcile is the next hourly one: a receiver is told of what changes from now, and of everything
// else when the job that fills gaps next runs.
func (s *Store) CreateSCIMReceiver(ctx context.Context, receiver NewSCIMReceiver) (SCIMReceiverRow, error) {
	o := op{failed: CodeSCIMReceiverCreateFailed, rejected: CodeSCIMReceiverCreateRejected,
		description: scimReceiversDescription}

	var scopeOrg any

	if org, limited := receiver.Scope.Org(); limited {
		scopeOrg = org.String()
	}

	results, err := s.run(ctx, o,
		Write(insertSCIMReceiverQuery, receiver.ID, receiver.Description.String(), receiver.BaseURL.String(), scopeOrg,
			OrgKindStandard, receiver.CreatedAt.Unix()).Audited(receiver.Audit, receiver.CreatedAt),
		Read(getSCIMReceiverQuery, receiver.ID),
	)
	err = defectOnConflict(o, err)
	if err != nil {
		return SCIMReceiverRow{}, err
	}

	written, err := changedOnce(o, results[0])
	if err != nil {
		return SCIMReceiverRow{}, err
	}

	if !written {
		return SCIMReceiverRow{}, ErrSCIMScopeUnavailable
	}

	return outcome(result.Of(one(results[1].Rows, o, readSCIMReceiver)).
		MapErr(func(err error) error {
			// The row was just written, so none read back is a defect, never a receiver that is not there.
			if errors.Is(err, ErrNotFound) {
				return o.defect(fmt.Errorf("%w: the receiver just written was not found", errRowCount))
			}

			return err
		}))
}

// removeSCIMReceiverQuery deletes the receiver; its outbox rows go with it (ON DELETE CASCADE).
const removeSCIMReceiverQuery = `
DELETE FROM scim_receivers WHERE id = ?1
RETURNING ` + scimReceiverColumns

// RemoveSCIMReceiver deletes the receiver and its outbox, and returns what it held, or ErrNotFound. Removing is not
// repeatable: a second call finds nothing and records nothing.
func (s *Store) RemoveSCIMReceiver(
	ctx context.Context, id input.ID, now time.Time, audit Audit,
) (SCIMReceiverRow, error) {
	o := op{failed: CodeSCIMReceiverRemoveFailed, rejected: CodeSCIMReceiverRemoveRejected,
		description: scimReceiversDescription}

	return outcome(s.runChecked(ctx, o,
		Write(removeSCIMReceiverQuery, id.String()).Audited(audit, now)).
		Then(func(results []Result) (SCIMReceiverRow, error) { return one(results[0].Rows, o, readSCIMReceiver) }))
}
