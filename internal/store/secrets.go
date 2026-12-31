package store

import (
	"context"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// Secret kinds (secrets.kind), each fixed by its table's CHECK constraint.
const (
	KindInvitation = "invitation"
	KindRecovery   = "recovery"
	KindSession    = "session"
	KindAPIKey     = "api_key"

	KindOAuthGrant  = "oauth_grant"
	KindOAuthAccess = "oauth_access"
)

// Error codes, stable for clients.
const (
	CodeSessionVerifyFailed   = "session_verify_failed"
	CodeSessionVerifyRejected = "session_verify_rejected"
	CodeLoginAcceptFailed     = "login_accept_failed"
	CodeLoginAcceptRejected   = "login_accept_rejected"
	CodeSessionLogoutFailed   = "session_logout_failed"
	CodeSessionLogoutRejected = "session_logout_rejected"
	CodeSecretCleanupFailed   = "secret_cleanup_failed"
	CodeSecretCleanupRejected = "secret_cleanup_rejected"
)

const sessionsDescription = "sessions are temporarily unavailable"

// activeSecretPredicate is the one definition of an active secret; every query
// that decides whether a presented secret may be used includes it. The secrets
// table is always aliased s.
//
//nolint:gosec // SQL naming the secrets table, not a credential
const activeSecretPredicate = `(s.revoked_at IS NULL OR s.revoked_at > ?) AND s.expires_at > ?`

// insertSecretQuery writes the base row of a secret; its kind's row follows in the same batch.
//
//nolint:gosec // SQL naming the secrets table, not a credential
const insertSecretQuery = `
INSERT INTO secrets (id, kind, hash, expires_at, created_at)
VALUES (?, ?, ?, ?, ?)`

func insertSecret(id, kind string, hash []byte, expiresAt, createdAt int64) Statement {
	return Statement{Query: insertSecretQuery, Args: []any{id, kind, hash, expiresAt, createdAt}}
}

// userOrgAdminExpr reports whether the joined user u administers their standard
// organization.
const userOrgAdminExpr = `EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = u.org_id AND oa.user_id = u.id)`

// See docs/secrets_design.md.
const resolveSessionQuery = `
SELECT s.id AS id, x.user_id AS user_id, u.role AS role, s.expires_at AS expires_at,
       u.org_id AS org_id, ` + userOrgAdminExpr + ` AS org_admin
FROM secrets s
JOIN sessions x ON x.id = s.id AND x.kind = s.kind
JOIN users u ON u.id = x.user_id
WHERE s.hash = ?
  AND s.kind = ?
  AND ` + activeSecretPredicate + `
  AND u.revoked_at IS NULL`

// ActiveSession is a session that may be used, with the account it belongs to.
type ActiveSession struct {
	ID string

	UserID string

	// Role is the account's current role, not the one at creation.
	Role string

	ExpiresAt time.Time

	OrgID string

	// OrgAdmin reports whether the account administers OrgID.
	OrgAdmin bool
}

// ResolveSession reads the session the token names if it is active at now. It
// reports false for any unusable token without saying why.
func (s *Store) ResolveSession(
	ctx context.Context, token input.SessionToken, now time.Time,
) (ActiveSession, bool, error) {
	o := op{failed: CodeSessionVerifyFailed, rejected: CodeSessionVerifyRejected,
		description: sessionsDescription}

	unix := now.Unix()

	return find(ctx, s, o,
		Statement{Query: resolveSessionQuery, Args: []any{token.Hash(), KindSession, unix, unix}},
		func(r *row) ActiveSession {
			return ActiveSession{
				ID: r.text(), UserID: r.text(), Role: r.text(), ExpiresAt: r.timestamp(), OrgID: r.text(),
				OrgAdmin: r.boolean(),
			}
		})
}

// An agent's key is active only while the agent is not revoked and its sandbox,
// if any, exists and has not expired; that is read here because nothing deletes
// an expired sandbox on time. See docs/orgs_design.md and docs/permissions_design.md.
const resolveAPIKeyQuery = `
SELECT s.id AS id, k.user_id AS user_id, u.role AS role, s.expires_at AS expires_at,
       COALESCE(k.agent_id, '') AS agent_id, COALESCE(a.scopes, '') AS agent_scopes, k.scope AS scope,
       u.org_id AS org_id, COALESCE(a.sandbox_id, '') AS sandbox_id, ` + userOrgAdminExpr + ` AS org_admin
FROM secrets s
JOIN api_keys k ON k.id = s.id AND k.kind = s.kind
JOIN users u ON u.id = k.user_id
LEFT JOIN agents a ON a.id = k.agent_id
WHERE s.hash = ?
  AND s.kind = ?
  AND ` + activeSecretPredicate + `
  AND u.revoked_at IS NULL
  AND (k.agent_id IS NULL OR (a.id IS NOT NULL AND a.revoked_at IS NULL))
  AND (a.sandbox_id IS NULL
       OR EXISTS (SELECT 1 FROM orgs g
                  WHERE g.id = a.sandbox_id AND g.kind = a.sandbox_kind AND g.expires_at > ?))`

// ActiveAPIKey is an API key that may be used, with the account it acts for.
type ActiveAPIKey struct {
	ID string

	UserID string

	Role string

	ExpiresAt time.Time

	// AgentID is "" for a user's own key.
	AgentID string

	// AgentScopes is the agent's scope list as stored, or "" without an agent.
	AgentScopes string

	Scope string

	OrgID string

	// SandboxID is "" for a user's own key and for an ordinary agent.
	SandboxID string

	// OrgAdmin reports whether the account administers OrgID.
	OrgAdmin bool
}

// ResolveAPIKey reads the API key the token names if it is active at now. It
// reports false for any unusable key without saying why.
func (s *Store) ResolveAPIKey(
	ctx context.Context, token input.APIKeyToken, now time.Time,
) (ActiveAPIKey, bool, error) {
	o := op{failed: CodeSessionVerifyFailed, rejected: CodeSessionVerifyRejected,
		description: sessionsDescription}

	unix := now.Unix()

	return find(ctx, s, o,
		Statement{Query: resolveAPIKeyQuery, Args: []any{token.Hash(), KindAPIKey, unix, unix, unix}},
		func(r *row) ActiveAPIKey {
			return ActiveAPIKey{
				ID: r.text(), UserID: r.text(), Role: r.text(), ExpiresAt: r.timestamp(),
				AgentID: r.text(), AgentScopes: r.text(), Scope: r.text(), OrgID: r.text(), SandboxID: r.text(),
				OrgAdmin: r.boolean(),
			}
		})
}

// revokeSecretQuery ends a session or API key of one user. Ownership is checked
// in the write itself, so another user's secret is answered as unknown.
const revokeSecretQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE id = ?2
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT id FROM sessions WHERE user_id = ?3
             UNION ALL
             SELECT id FROM api_keys WHERE user_id = ?3)`

// RevokeSecret ends the user's session or API key id as of now. It reports false
// when there was nothing to end.
func (s *Store) RevokeSecret(ctx context.Context, userID, id string, now time.Time, audit Audit) (bool, error) {
	o := op{failed: CodeSessionLogoutFailed, rejected: CodeSessionLogoutRejected,
		description: sessionsDescription}

	results, err := s.run(ctx, o,
		Write(revokeSecretQuery, now.Unix(), id, userID).Audited(audit, now),
	)
	if err != nil {
		return false, err
	}

	return changedOnce(o, results[0])
}

// deleteExpiredSecretsQuery removes up to limit secrets expired at now; foreign keys cascade to their subtype rows
// and oauth_grants_delete_access_secrets clears access-token secrets for deleted grants.
//
//nolint:gosec // SQL naming the secrets table, not a credential
const deleteExpiredSecretsQuery = `
DELETE FROM secrets
WHERE id IN (
    SELECT id FROM secrets
    WHERE expires_at <= ?1
    ORDER BY expires_at, id
    LIMIT ?2
)
RETURNING id`

// DeleteExpiredSecrets deletes up to limit secrets expired at now and returns how many were removed.
func (s *Store) DeleteExpiredSecrets(ctx context.Context, now time.Time, limit int) (int, error) {
	o := op{failed: CodeSecretCleanupFailed, rejected: CodeSecretCleanupRejected, description: sessionsDescription}
	bounded := min(int64(max(limit, 0)), input.MaxSafeInteger)

	return outcome(s.runChecked(ctx, o,
		Write(deleteExpiredSecretsQuery, now.Unix(), bounded),
	).
		Then(func(results []Result) (int, error) {
			// Count RETURNING rows rather than Changes: D1's meta.changes includes cascade and trigger writes.
			ids, err := all(results[0].Rows, o, func(r *row) string { return r.text() })
			if err != nil {
				return 0, err
			}
			if int64(len(ids)) > bounded {
				return 0, o.defect(fmt.Errorf("%w: deleted %d rows, limit %d", errChanges, len(ids), bounded))
			}

			return len(ids), nil
		}))
}
