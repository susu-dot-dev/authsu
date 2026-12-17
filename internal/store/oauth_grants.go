package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Error codes, stable for clients.
const (
	CodeGrantCreateFailed   = "oauth_grant_create_failed"
	CodeGrantCreateRejected = "oauth_grant_create_rejected"
	CodeGrantListFailed     = "oauth_grant_list_failed"
	CodeGrantListRejected   = "oauth_grant_list_rejected"
	CodeGrantLookupFailed   = "oauth_grant_lookup_failed"
	CodeGrantLookupRejected = "oauth_grant_lookup_rejected"
	CodeGrantRevokeFailed   = "oauth_grant_revoke_failed"
	CodeGrantRevokeRejected = "oauth_grant_revoke_rejected"
)

const grantsDescription = "grants are temporarily unavailable"

const grantsFirstPage = "g"

const maxGrantStatements = 3

// The refusals of CreateUserGrant and CreateAgentGrant: each means nothing was
// created. Any other constraint failure is the bare ErrConflict.
var (
	// ErrGrantReplayed means this consent was already used.
	ErrGrantReplayed = errors.New("the consent was already used")

	// ErrAgentLimit means the user already has the most active agents allowed.
	ErrAgentLimit = errors.New("the user has the most active agents they may have")

	// ErrAgentUnavailable means the agent is not an active, unsandboxed agent of the
	// user. The causes are answered alike so a request cannot probe other users' agents.
	ErrAgentUnavailable = errors.New("the agent is not an active agent of the user")

	// ErrUserInactive means the account was revoked after the request was
	// authenticated.
	ErrUserInactive = errors.New("the account is revoked")

	// ErrSessionInactive means the approving session is no longer active or is not
	// the user's.
	ErrSessionInactive = errors.New("the approving session is no longer active")

	// ErrClientNotTrusted means a UserGrant was written for an untrusted client. The
	// authorization is in the write, not the schema, so a newly trusted client needs
	// no migration.
	ErrClientNotTrusted = errors.New("the client is not a trusted one, so its grant must be held by an agent")
)

// GrantAgent is an agent that consent creates, in the same batch as the grant.
type GrantAgent struct {
	Name input.AgentName

	// Scopes is written as chosen and never widened to a default; the agent's
	// authority is bounded live by the user's role.
	Scopes scope.Issued

	Picture input.Picture

	// AppScopes is written as chosen and is not bounded by anything.
	AppScopes audience.AppScopes

	// MaxActive is how many active agents a user may have.
	MaxActive int
}

// GrantRequest is what a grant records however it is held. The caller has
// already issued the code; the store records only its hash.
type GrantRequest struct {
	// ID is also the grant's secret id and stays so when the code is rotated into a
	// refresh token. Owner is the approving user.
	ID    string
	Owner string

	ClientID      input.ClientID
	ClientName    string
	RedirectURI   input.RedirectURI
	Resource      input.ResourceID
	Scope         input.OAuthScopes
	CodeChallenge input.CodeChallenge
	Nonce         *input.Nonce

	// SessionID is the secret id of the approving session; the write requires it to
	// be the owner's and active.
	SessionID string

	// GrantedFrom is the SHA-256 of the sealed pending request: the single-use guard.
	GrantedFrom []byte

	CodeHash []byte

	// RetainUntil is the expiry of the code-stage secret and so the end of the replay
	// guard, not when the code stops working. It must be no earlier than the sealed
	// request's own expiry.
	RetainUntil time.Time

	// CreatedAt is the instant "active" is judged at.
	CreatedAt time.Time

	// Audit is the consent's event, written in the same batch as the grant.
	Audit Audit
}

// UserGrant is a grant held by the user and no agent: a trusted client's. The
// write creates nothing unless ClientID is in Trusted, which the caller binds
// from code and never from the request.
type UserGrant struct {
	GrantRequest

	Trusted []string
}

// AgentGrant is a grant held by an agent, existing or created by the write.
type AgentGrant struct {
	GrantRequest

	// AgentID is an existing agent of the owner when NewAgent is nil, else the id of
	// the agent to create. An existing agent is never written.
	AgentID  string
	NewAgent *GrantAgent
}

// insertUserGrantQuery writes the grant row after its secret. Every consent
// condition is a subselect that is NULL when it fails, so the batch fails on that
// column and rolls the secret back; the column named says why. SQLite checks NOT
// NULL in column order, so a revoked account is reported before an untrusted
// client. granted_from is UNIQUE, the replay guard.
const insertUserGrantQuery = `
INSERT INTO oauth_grants_v4 (id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
                          scope, code_challenge, nonce, auth_time, granted_from)
SELECT ?1, ?2,
       (SELECT u.id FROM users u WHERE u.id = ?3 AND u.revoked_at IS NULL),
       'user', NULL,
       (SELECT t.value FROM json_each(?15) t WHERE t.value = ?4),
       ?5, ?6, ?7, ?8, ?9, ?10,
       (SELECT s.created_at FROM secrets s JOIN sessions x ON x.id = s.id AND x.kind = s.kind
        WHERE s.id = ?11 AND s.kind = ?12 AND x.user_id = ?3
          AND (s.revoked_at IS NULL OR s.revoked_at > ?13) AND s.expires_at > ?13),
       ?14`

// insertAgentGrantQuery is insertUserGrantQuery with an agent. agent_id is read
// from agents in the write and is NULL unless the agent is the owner's, active
// and in no sandbox, which breaks grant_held_by (see grantHeldByConstraint).
// SQLite checks NOT NULL before CHECK, so a revoked account is reported as the
// account and not the missing agent.
const insertAgentGrantQuery = `
INSERT INTO oauth_grants_v4 (id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
                          scope, code_challenge, nonce, auth_time, granted_from)
SELECT ?1, ?2,
       (SELECT u.id FROM users u WHERE u.id = ?3 AND u.revoked_at IS NULL),
       'agent',
       (SELECT a.id FROM agents a WHERE a.id = ?4 AND a.user_id = ?3 AND a.revoked_at IS NULL
                                        AND a.sandbox_id IS NULL),
       ?5, ?6, ?7, ?8, ?9, ?10, ?11,
       (SELECT s.created_at FROM secrets s JOIN sessions x ON x.id = s.id AND x.kind = s.kind
        WHERE s.id = ?12 AND s.kind = ?13 AND x.user_id = ?3
          AND (s.revoked_at IS NULL OR s.revoked_at > ?14) AND s.expires_at > ?14),
       ?15`

// grantHeldByConstraint is the CHECK an AgentGrant fails when its agent is not
// usable, as SQLite words it in "CHECK constraint failed: grant_held_by".
const grantHeldByConstraint = "grant_held_by"

// CreateUserGrant writes the code's secret and the grant row, held by the user, as
// one batch. It returns ErrUserInactive, ErrClientNotTrusted, ErrSessionInactive
// or ErrGrantReplayed (first match in that order), else the bare ErrConflict.
func (s *Store) CreateUserGrant(ctx context.Context, grant UserGrant) error {
	o := op{failed: CodeGrantCreateFailed, rejected: CodeGrantCreateRejected, description: grantsDescription}

	created := grant.CreatedAt.Unix()

	trusted := scope.List(grant.Trusted).JSON()

	_, err := s.run(ctx, o,
		insertSecret(grant.ID, KindOAuthGrant, grant.CodeHash, grant.RetainUntil.Unix(), created),
		// The grant insert fails the batch when a condition is not met, so its event is written only for a grant.
		Write(insertUserGrantQuery, grant.ID, KindOAuthGrant, grant.Owner, grant.ClientID.String(), grant.ClientName,
			grant.RedirectURI.String(), grant.Resource.String(), grant.Scope.String(), grant.CodeChallenge.String(),
			grant.nonce(), grant.SessionID, KindSession, created, grant.GrantedFrom, trusted).
			AlwaysAudited(grant.Audit, grant.CreatedAt),
	)

	return refuseGrant(err, userGrantRefusals())
}

// CreateAgentGrant writes the agent if requested, the code's secret and the grant
// row as one batch. It returns ErrPictureNotFound, ErrUserInactive, ErrSessionInactive, ErrAgentLimit
// or ErrAgentUnavailable, or ErrGrantReplayed (first match in that order), else
// the bare ErrConflict. A replay after the user reached the agent limit reports
// the limit.
func (s *Store) CreateAgentGrant(ctx context.Context, grant AgentGrant) error {
	o := op{failed: CodeGrantCreateFailed, rejected: CodeGrantCreateRejected, description: grantsDescription}

	created := grant.CreatedAt.Unix()

	statements := make([]Statement, 0, maxGrantStatements)

	if grant.NewAgent != nil {
		statements = append(statements,
			agentInsert(grant.AgentID, grant.NewAgent.Name.String(), grant.NewAgent.Scopes.JSON(), created, grant.Owner,
				grant.NewAgent.MaxActive, grant.NewAgent.Picture.Stored(), grant.NewAgent.AppScopes.JSON()))
	}

	grantInsert := Write(insertAgentGrantQuery, grant.ID, KindOAuthGrant, grant.Owner, grant.AgentID,
		grant.ClientID.String(), grant.ClientName, grant.RedirectURI.String(), grant.Resource.String(),
		grant.Scope.String(), grant.CodeChallenge.String(), grant.nonce(), grant.SessionID, KindSession, created,
		grant.GrantedFrom).
		// The grant insert fails the batch when a condition is not met, so its event is written only for a grant.
		AlwaysAudited(grant.Audit, grant.CreatedAt)

	if grant.NewAgent != nil {
		grantInsert = grantInsert.Marked(grant.CreatedAt, MarkAgent(grant.AgentID))
	}

	statements = append(statements,
		insertSecret(grant.ID, KindOAuthGrant, grant.CodeHash, grant.RetainUntil.Unix(), created), grantInsert,
	)

	_, err := s.run(ctx, o, statements...)

	return refuseGrant(err, agentGrantRefusals(grant.NewAgent != nil))
}

func (g GrantRequest) nonce() any {
	if g.Nonce == nil {
		return nil
	}

	return g.Nonce.String()
}

type refusal struct {
	column string
	is     error
}

func userGrantRefusals() []refusal {
	return []refusal{
		{"oauth_grants_v4.user_id", ErrUserInactive},
		{"oauth_grants_v4.client_id", ErrClientNotTrusted},
		{"oauth_grants_v4.auth_time", ErrSessionInactive},
		{"oauth_grants_v4.granted_from", ErrGrantReplayed},
	}
}

func agentGrantRefusals(newAgent bool) []refusal {
	missingAgent := ErrAgentUnavailable
	if newAgent {
		missingAgent = ErrAgentLimit
	}

	return []refusal{
		{agentPictureColumn, ErrPictureNotFound},
		{"oauth_grants_v4.user_id", ErrUserInactive},
		{"oauth_grants_v4.auth_time", ErrSessionInactive},
		{grantHeldByConstraint, missingAgent},
		{"oauth_grants_v4.granted_from", ErrGrantReplayed},
	}
}

// refuseGrant names the refusal a failed grant batch is, by the first column of
// refusals the database's error names. Other errors pass through.
func refuseGrant(err error, refusals []refusal) error {
	if err == nil || !errors.Is(err, ErrConflict) {
		return err
	}

	for _, candidate := range refusals {
		if failedOn(err, candidate.column) {
			return fmt.Errorf("%w: %w", candidate.is, err)
		}
	}

	return err
}

// failedOn reports whether the database's error text names the column. D1 gives
// nothing but this text to tell constraints apart by.
func failedOn(err error, column string) bool {
	return strings.Contains(err.Error(), column)
}

// Grant is one of a user's OAuth grants as stored, with its secret's times. It
// never carries a token or hash. Every grant row is listed, whether or not its
// code was exchanged. AgentID and AgentName are empty for a user-held grant.
type Grant struct {
	ID string

	AgentID   string
	AgentName string

	ClientID   string
	ClientName string

	Resource string
	Scope    string

	// ExpiresAt, CreatedAt and RevokedAt are Unix seconds from the grant's secret;
	// RevokedAt is nil when not revoked.
	ExpiresAt int64
	RevokedAt *int64
	CreatedAt int64
}

func readGrant(r *row) Grant {
	return Grant{
		ID: r.text(), AgentID: r.optString(), AgentName: r.optString(), ClientID: r.text(), ClientName: r.text(),
		Resource: r.text(), Scope: r.text(),
		ExpiresAt: r.integer(), RevokedAt: r.optInteger(), CreatedAt: r.integer(),
	}
}

// grantListQuery reads one page of a user's grants, newest first, with
// keyListQuery's paging. There is deliberately no condition on the access token,
// which would hide a live grant its user could then neither see nor revoke.
const grantListQuery = `
SELECT g.id AS id, g.agent_id AS agent_id, a.name AS agent_name, g.client_id AS client_id,
       g.client_name AS client_name, g.resource AS resource, g.scope AS scope,
       s.expires_at AS expires_at, s.revoked_at AS revoked_at, s.created_at AS created_at
FROM oauth_grants_v4 g
JOIN secrets s ON s.id = g.id AND s.kind = g.kind
LEFT JOIN agents a ON a.id = g.agent_id
WHERE g.user_id = ?1 AND g.id < ?2
ORDER BY g.id DESC
LIMIT ?3`

// GrantPage is one page of a user's grants.
type GrantPage struct {
	// GrantPage is one page of a user's grants, newest first.
	Grants []Grant

	// Next is empty on the last page.
	Next string
}

// ListGrants returns up to limit of the owner's grants below the cursor, revoked
// and expired included, newest first.
func (s *Store) ListGrants(
	ctx context.Context, owner string, cursor input.Cursor, limit input.PageLimit,
) (GrantPage, error) {
	o := op{failed: CodeGrantListFailed, rejected: CodeGrantListRejected, description: grantsDescription}

	before := grantsFirstPage
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	size := max(limit.Int(), 1)
	wanted := size + 1

	grants, err := queryAll(ctx, s, o,
		Statement{Query: grantListQuery, Args: []any{owner, before, int64(wanted)}}, readGrant)
	if err != nil {
		return GrantPage{}, err
	}

	page, next, err := paged(o, grants, size, func(grant Grant) string { return grant.ID })

	return GrantPage{Grants: page, Next: next}, err
}

// grantGetQuery is grantListQuery's read of one grant; the owner is part of the
// match.
const grantGetQuery = `
SELECT g.id AS id, g.agent_id AS agent_id, a.name AS agent_name, g.client_id AS client_id,
       g.client_name AS client_name, g.resource AS resource, g.scope AS scope,
       s.expires_at AS expires_at, s.revoked_at AS revoked_at, s.created_at AS created_at
FROM oauth_grants_v4 g
JOIN secrets s ON s.id = g.id AND s.kind = g.kind
LEFT JOIN agents a ON a.id = g.agent_id
WHERE g.id = ?1 AND g.user_id = ?2`

// GetGrant returns one of the user's grants, or ErrNotFound, which includes
// another user's.
func (s *Store) GetGrant(ctx context.Context, owner string, id input.ID) (Grant, error) {
	o := op{failed: CodeGrantLookupFailed, rejected: CodeGrantLookupRejected, description: grantsDescription}

	return queryOne(ctx, s, o, Statement{Query: grantGetQuery, Args: []any{id.String(), owner}}, readGrant)
}

// grantRevokeQuery revokes the secret of one of a user's grants. Ownership is
// checked in the write itself. An already-revoked secret keeps its earlier time.
const grantRevokeQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE id = ?2
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT g.id FROM oauth_grants_v4 g
             WHERE g.id = ?2 AND g.user_id = ?3)`

// grantRevokeAccessQuery revokes the grant's access token secret in the same
// batch, under the same conditions.
const grantRevokeAccessQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t
             JOIN oauth_grants_v4 g ON g.id = t.grant_id
             WHERE g.id = ?2 AND g.user_id = ?3)`

// RevokeGrant revokes one of the user's grants and its access token as of now and
// returns it as left. It is idempotent and returns ErrNotFound for a grant the
// user does not have, touching nothing.
func (s *Store) RevokeGrant(
	ctx context.Context, owner string, id input.ID, now time.Time, audit Audit,
) (Grant, error) {
	o := op{failed: CodeGrantRevokeFailed, rejected: CodeGrantRevokeRejected, description: grantsDescription}

	results, err := s.run(ctx, o,
		Write(grantRevokeQuery, now.Unix(), id.String(), owner).Audited(audit, now),
		Write(grantRevokeAccessQuery, now.Unix(), id.String(), owner),
		Read(grantGetQuery, id.String(), owner),
	)
	if err != nil {
		return Grant{}, rejectGrantConflict(o, err)
	}

	return one(results[2].Rows, o, readGrant)
}

// rejectGrantConflict turns a conflict into a defect for an operation that writes
// nothing a constraint could refuse.
func rejectGrantConflict(o op, err error) error {
	if errors.Is(err, ErrConflict) {
		return o.defect(err)
	}

	return err
}
