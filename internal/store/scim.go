package store

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/result"
)

// Error codes of the outbound SCIM operations.
const (
	CodeSCIMReadFailed     = "scim_read_failed"
	CodeSCIMReadRejected   = "scim_read_rejected"
	CodeSCIMWriteFailed    = "scim_write_failed"
	CodeSCIMWriteRejected  = "scim_write_rejected"
	scimUnavailableMessage = "outbound provisioning is temporarily unavailable"
)

func scimReadOp() op {
	return op{failed: CodeSCIMReadFailed, rejected: CodeSCIMReadRejected, description: scimUnavailableMessage}
}

func scimWriteOp() op {
	return op{failed: CodeSCIMWriteFailed, rejected: CodeSCIMWriteRejected, description: scimUnavailableMessage}
}

// MaxSCIMErrorBytes bounds the error text kept on an outbox row; the column's CHECK must be at least as wide.
const MaxSCIMErrorBytes = 480

// SCIMReceiver is a configured receiver as stored, unparsed: the base URL is parsed by whoever uses it, so a bad
// row fails only that receiver.
type SCIMReceiver struct {
	ID          string
	Description string
	BaseURL     string
}

const scimReceiversQuery = `
SELECT id, description, base_url FROM scim_receivers ORDER BY id`

// SCIMReceivers returns every receiver.
func (s *Store) SCIMReceivers(ctx context.Context) ([]SCIMReceiver, error) {
	return queryAll(ctx, s, scimReadOp(), Read(scimReceiversQuery),
		func(r *row) SCIMReceiver {
			return SCIMReceiver{ID: r.text(), Description: r.text(), BaseURL: r.text()}
		})
}

// SCIMClaim is one outbox row the drain holds a lease on.
type SCIMClaim struct {
	Kind     string
	EntityID string
	// RemoteID is the receiver's id of the entity, or "" when the receiver has not created it.
	RemoteID string
	// Deleted is whether the receiver is to be told to delete the entity.
	Deleted bool
	// DirtyAt is when the row was last marked: Complete only succeeds if it still is.
	DirtyAt  int64
	Attempts int64
}

// scimKindOrder sorts users before groups before agents, which is the order they can be created in: a group names
// its members and an agent its owner.
const scimKindOrder = `CASE kind WHEN '` + SCIMUser + `' THEN 0 WHEN '` + SCIMGroup + `' THEN 1 ELSE 2 END`

// claimSCIMQuery leases the due rows of one receiver by moving their next attempt into the future, so a second
// drain skips them and a crashed one is retried when the lease ends. The statement is atomic, so two drains cannot
// claim the same row. ?1 is the receiver, ?2 now, ?3 the lease's end and ?4 the most rows.
//
// The due rows are found through scim_sync_due, which holds only rows not yet synced, and joined back on the whole
// primary key. That keeps what a drain reads to the rows it claims: D1 has no statistics, so without INDEXED BY and
// the full key SQLite walks every row of the receiver, and an idle drain every minute would read them all.
const claimSCIMQuery = `
UPDATE scim_sync
SET next_attempt_at = ?3
FROM (SELECT receiver_id AS r, kind AS k, entity_id AS e FROM scim_sync INDEXED BY scim_sync_due
      WHERE receiver_id = ?1 AND state <> '` + scimSynced + `' AND next_attempt_at <= ?2
      ORDER BY ` + scimKindOrder + `, dirty_at, entity_id
      LIMIT ?4) AS due
WHERE scim_sync.receiver_id = due.r AND scim_sync.kind = due.k AND scim_sync.entity_id = due.e
RETURNING scim_sync.kind, scim_sync.entity_id, scim_sync.remote_id,
          scim_sync.state = '` + scimDeleted + `' AS deleted, scim_sync.dirty_at, scim_sync.attempts`

// ClaimSCIM leases up to limit of the receiver's rows that are due at now until now+lease and returns them in the
// order they can be sent: users, then groups, then agents.
func (s *Store) ClaimSCIM(
	ctx context.Context, receiver string, now time.Time, lease time.Duration, limit int,
) ([]SCIMClaim, error) {
	claims, err := queryAll(ctx, s, scimWriteOp(),
		Write(claimSCIMQuery, receiver, now.Unix(), now.Add(lease).Unix(), int64(limit)),
		func(r *row) SCIMClaim {
			return SCIMClaim{
				Kind: r.text(), EntityID: r.text(), RemoteID: r.optString(), Deleted: r.boolean(),
				DirtyAt: r.integer(), Attempts: r.integer(),
			}
		})
	if err != nil {
		return nil, err
	}

	return sortedClaims(claims), nil
}

// kindsAfterGroup is the rank of an agent, which is sent after users and groups.
const kindsAfterGroup = 2

// sortedClaims orders claims users, groups, agents, then oldest first: RETURNING does not promise the order of the
// subquery.
func sortedClaims(claims []SCIMClaim) []SCIMClaim {
	rank := map[string]int{SCIMUser: 0, SCIMGroup: 1, SCIMAgent: kindsAfterGroup}

	slices.SortStableFunc(claims, func(a, b SCIMClaim) int {
		return cmp.Or(
			cmp.Compare(rank[a.Kind], rank[b.Kind]), cmp.Compare(a.DirtyAt, b.DirtyAt), cmp.Compare(a.EntityID, b.EntityID))
	})

	return claims
}

// SCIMUserRow is a user as sent to a receiver.
type SCIMUserRow struct {
	ID      string
	Name    string
	Email   string
	Revoked bool
}

const scimUserQuery = `
SELECT id, name, email, revoked_at IS NOT NULL AS revoked FROM users WHERE id = ?1`

// SCIMUser reads a user as it is now. It returns false when there is none.
func (s *Store) SCIMUser(ctx context.Context, id string) (SCIMUserRow, bool, error) {
	return find(ctx, s, scimReadOp(), Read(scimUserQuery, id),
		func(r *row) SCIMUserRow {
			return SCIMUserRow{ID: r.text(), Name: r.text(), Email: r.text(), Revoked: r.boolean()}
		})
}

// SCIMMember is a member of a group: the user and the receiver's id of it, "" when it has none yet.
type SCIMMember struct {
	UserID   string
	RemoteID string
	Name     string
	Admin    bool
}

// SCIMGroupRow is an organization or sandbox as sent to a receiver.
type SCIMGroupRow struct {
	ID      string
	Kind    string
	Name    string
	Expires *int64
	Members []SCIMMember
}

const scimGroupQuery = `
SELECT o.id AS id, o.kind AS kind, o.name AS name, o.expires_at AS expires_at FROM orgs o WHERE o.id = ?1`

// scimMembersQuery lists an organization's unrevoked members with the receiver's id of each (NULL when the receiver
// has none) and whether they administer it. A sandbox has no members, so its administrator is listed from
// org_admins alone, as an admin that is not a member.
const scimMembersQuery = `
SELECT u.id AS id, COALESCE(s.remote_id, '') AS remote_id, u.name AS name,
       EXISTS (SELECT 1 FROM org_admins a WHERE a.org_id = ?1 AND a.user_id = u.id) AS admin
FROM users u
LEFT JOIN scim_sync s ON s.receiver_id = ?2 AND s.kind = '` + SCIMUser + `' AND s.entity_id = u.id
WHERE u.revoked_at IS NULL
  AND (u.org_id = ?1 OR EXISTS (SELECT 1 FROM org_admins a WHERE a.org_id = ?1 AND a.user_id = u.id))
ORDER BY u.id`

// SCIMGroup reads an organization as it is now, with its unrevoked members and the receiver's id of each. It
// returns false when there is none.
func (s *Store) SCIMGroup(ctx context.Context, id, receiver string) (SCIMGroupRow, bool, error) {
	o := scimReadOp()

	results, err := s.run(ctx, o, Read(scimGroupQuery, id), Read(scimMembersQuery, id, receiver))
	if err != nil {
		return SCIMGroupRow{}, false, err
	}

	group, ok, err := findRow(results[0].Rows, o, func(r *row) SCIMGroupRow {
		return SCIMGroupRow{ID: r.text(), Kind: r.text(), Name: r.text(), Expires: r.optInteger(), Members: nil}
	})
	if err != nil || !ok {
		return SCIMGroupRow{}, false, err
	}

	group.Members, err = all(results[1].Rows, o, func(r *row) SCIMMember {
		return SCIMMember{UserID: r.text(), RemoteID: r.text(), Name: r.text(), Admin: r.boolean()}
	})

	return group, true, err
}

// SCIMAgentRow is an agent as sent to a receiver.
type SCIMAgentRow struct {
	ID      string
	Name    string
	Revoked bool
	Labels  []string
	// Owner is the owner's account id and OwnerRemoteID the receiver's id of it, "" when it has none yet.
	Owner         string
	OwnerRemoteID string
}

const scimAgentQuery = `
SELECT a.id AS id, a.name AS name, a.revoked_at IS NOT NULL AS revoked,
       (SELECT json_group_array(label)
        FROM (SELECT label FROM agent_labels WHERE agent_id = a.id ORDER BY label)) AS labels,
       a.user_id AS owner, COALESCE(s.remote_id, '') AS owner_remote_id
FROM agents a
LEFT JOIN scim_sync s ON s.receiver_id = ?2 AND s.kind = '` + SCIMUser + `' AND s.entity_id = a.user_id
WHERE a.id = ?1`

// SCIMAgent reads an agent as it is now, with its owner and the receiver's id of the owner. It returns false when
// there is none.
func (s *Store) SCIMAgent(ctx context.Context, id, receiver string) (SCIMAgentRow, bool, error) {
	return find(ctx, s, scimReadOp(), Read(scimAgentQuery, id, receiver),
		func(r *row) SCIMAgentRow {
			return SCIMAgentRow{
				ID: r.text(), Name: r.text(), Revoked: r.boolean(), Labels: r.labels(), Owner: r.text(),
				OwnerRemoteID: r.text(),
			}
		})
}

// completeSCIMQuery marks the row sent, and keeps the receiver's id. It applies only to the row as claimed
// (dirty_at is what the claim read), so a change made while the send was in flight leaves the row dirty for the
// next drain. ?1 is the time, ?2 the remote id ("" keeps the one held), ?3 the status and ?4 to ?7 the row.
const completeSCIMQuery = `
UPDATE scim_sync
SET state = '` + scimSynced + `', synced_at = ?1, attempts = 0, next_attempt_at = 0, last_status = ?3,
    last_error = NULL, remote_id = COALESCE(NULLIF(?2, ''), remote_id)
WHERE receiver_id = ?4 AND kind = ?5 AND entity_id = ?6 AND dirty_at = ?7 AND state = '` + scimDirty + `'`

// CompleteSCIM marks a sent row synced, recording the receiver's id when it gave one. It returns false when the
// row was marked again since it was claimed, in which case the row stays dirty.
func (s *Store) CompleteSCIM(
	ctx context.Context, receiver string, claim SCIMClaim, remoteID string, status int, now time.Time,
) (bool, error) {
	o := scimWriteOp()

	return outcome(result.Of(s.run(ctx, o,
		Write(completeSCIMQuery, now.Unix(), remoteID, int64(status), receiver, claim.Kind, claim.EntityID,
			claim.DirtyAt))).
		Then(func(results []Result) (bool, error) { return changedOnce(o, results[0]) }))
}

// forgetRemoteSCIMQuery drops the receiver's id of a row whose resource it no longer has. It applies only to the row
// as claimed, so a drain that is behind cannot erase an id a newer one has stored.
const forgetRemoteSCIMQuery = `
UPDATE scim_sync SET remote_id = NULL
WHERE receiver_id = ?1 AND kind = ?2 AND entity_id = ?3 AND dirty_at = ?4`

// ForgetRemoteSCIM clears the receiver's id of a row, so the next send creates the resource again.
func (s *Store) ForgetRemoteSCIM(ctx context.Context, receiver string, claim SCIMClaim) error {
	_, err := s.run(ctx, scimWriteOp(), Write(forgetRemoteSCIMQuery, receiver, claim.Kind, claim.EntityID, claim.DirtyAt))

	return err
}

// failSCIMQuery records a failed attempt and when to try again. A permanent failure is parked at a time so far
// ahead that it is not tried again, until a mark resets the row. It applies to the row as claimed. ?1 is the next
// attempt, ?2 the status (0 for none), ?3 the error text and ?4 to ?7 the row and its dirty_at.
const failSCIMQuery = `
UPDATE scim_sync
SET attempts = attempts + 1, next_attempt_at = ?1, last_status = NULLIF(?2, 0), last_error = ?3
WHERE receiver_id = ?4 AND kind = ?5 AND entity_id = ?6 AND dirty_at = ?7 AND state <> '` + scimSynced + `'`

// FailSCIM records that sending a row failed and that it is next tried at next.
func (s *Store) FailSCIM(
	ctx context.Context, receiver string, claim SCIMClaim, next time.Time, status int, message string,
) error {
	_, err := s.run(ctx, scimWriteOp(),
		Write(failSCIMQuery, next.Unix(), int64(status), message, receiver, claim.Kind, claim.EntityID, claim.DirtyAt))

	return err
}

// deferSCIMQuery releases a row until a later time without counting an attempt: it is waiting for another row, not
// failing. It applies to the row as claimed.
const deferSCIMQuery = `
UPDATE scim_sync
SET next_attempt_at = ?1, last_error = ?2
WHERE receiver_id = ?3 AND kind = ?4 AND entity_id = ?5 AND dirty_at = ?6 AND state <> '` + scimSynced + `'`

// DeferSCIM records that a row waits for something and is next tried at next.
func (s *Store) DeferSCIM(ctx context.Context, receiver string, claim SCIMClaim, next time.Time, why string) error {
	_, err := s.run(ctx, scimWriteOp(),
		Write(deferSCIMQuery, next.Unix(), why, receiver, claim.Kind, claim.EntityID, claim.DirtyAt))

	return err
}

// dropSCIMQuery removes a row that is to be deleted and was never created on the receiver, which has nothing to
// delete. It applies only to the row as claimed.
const dropSCIMQuery = `
DELETE FROM scim_sync
WHERE receiver_id = ?1 AND kind = ?2 AND entity_id = ?3 AND dirty_at = ?4 AND state = ?5
  AND remote_id IS NULL`

// DropSCIM removes a deleted row that the receiver never had. It returns false when the row was marked again since.
func (s *Store) DropSCIM(ctx context.Context, receiver string, claim SCIMClaim) (bool, error) {
	o := scimWriteOp()

	return outcome(result.Of(s.run(ctx, o,
		Write(dropSCIMQuery, receiver, claim.Kind, claim.EntityID, claim.DirtyAt, scimDeleted))).
		Then(func(results []Result) (bool, error) { return changedOnce(o, results[0]) }))
}

// finishDeletedSCIMQuery removes a deleted row once the receiver has deleted the resource. It applies only to the
// row as claimed: a row marked again keeps its place.
const finishDeletedSCIMQuery = `
DELETE FROM scim_sync
WHERE receiver_id = ?1 AND kind = ?2 AND entity_id = ?3 AND dirty_at = ?4 AND state = ?5`

// FinishDeletedSCIM removes a deleted row whose resource the receiver has deleted. It returns false when the row
// was marked again since it was claimed.
func (s *Store) FinishDeletedSCIM(ctx context.Context, receiver string, claim SCIMClaim) (bool, error) {
	o := scimWriteOp()

	return outcome(result.Of(s.run(ctx, o,
		Write(finishDeletedSCIMQuery, receiver, claim.Kind, claim.EntityID, claim.DirtyAt, scimDeleted))).
		Then(func(results []Result) (bool, error) { return changedOnce(o, results[0]) }))
}

// reconcileSCIMQuery adds the rows every receiver is missing, one per user, organization and agent in its
// scope, and never touches a row that exists: it only fills gaps, so it cannot disturb a send in progress or revive
// a deletion. ?1 is the time.
const reconcileSCIMQuery = `
INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at)
SELECT r.id, e.kind, e.id, '` + scimDirty + `', ?1
FROM scim_receivers r, (` + allEntities + `) e
WHERE ` + scimScope + `
ON CONFLICT (receiver_id, kind, entity_id) DO NOTHING`

// ReconcileSCIM adds an outbox row for everything a receiver is missing and returns how many it added.
func (s *Store) ReconcileSCIM(ctx context.Context, now time.Time) (int64, error) {
	results, err := s.run(ctx, scimWriteOp(), Write(reconcileSCIMQuery, now.Unix()))
	if err != nil {
		return 0, err
	}

	return results[0].Changes, nil
}
