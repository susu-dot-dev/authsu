package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Error codes of the OAuth grant operations. They are stable: clients and
// dashboards may match on them.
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

// grantsDescription is the client-safe text of every grant operation's
// Unavailable error.
const grantsDescription = "grants are temporarily unavailable"

// grantsFirstPage is the cursor bound of the first page, as for agents
// (agentsFirstPage): every id is below it.
const grantsFirstPage = "g"

// maxGrantStatements is the most statements an AgentGrant runs: the agent (made,
// or extended), the code's secret and the grant.
const maxGrantStatements = 3

// The refusals of CreateUserGrant and CreateAgentGrant. Each is the consent
// write's own reason for creating nothing, so the feature can answer the person
// approving, and none is a failure of the service. A write that fails for any
// other constraint, such as a collision of a generated id, comes back as the
// bare ErrConflict.
var (
	// ErrGrantReplayed means this consent was already used: its sealed request's
	// hash is on a grant (granted_from is UNIQUE). A double-click or a replay
	// creates neither a second grant nor a second agent.
	ErrGrantReplayed = errors.New("the consent was already used")

	// ErrAgentLimit means the user already has the most active agents they may
	// have, so the new agent was not created.
	ErrAgentLimit = errors.New("the user has the most active agents they may have")

	// ErrAgentUnavailable means the agent the grant was to attach to is not
	// there, is not the user's, is revoked, or is in a sandbox. The write cannot
	// tell which, and they are answered alike so that a request cannot probe
	// another user's agents.
	ErrAgentUnavailable = errors.New("the agent is not an active agent of the user")

	// ErrAgentListTooLong means the scope names the consent adds to an existing
	// agent's list do not fit the column with the list it already has
	// (agents.scopes holds input.MaxScopeListJSONBytes). The names an approval adds
	// are at most the App resource's five, and a list the parsers accept is at
	// most authsu's own names, so this needs a list no parser wrote; it is
	// refused, with nothing written, instead of failing the column's CHECK as a
	// defect.
	ErrAgentListTooLong = errors.New("the agent's scope list would be too long")

	// ErrUserInactive means the account was revoked after the request was
	// authenticated.
	ErrUserInactive = errors.New("the account is revoked")

	// ErrSessionInactive means the session that approved is no longer active, or
	// is not the user's: it was ended (logout, revocation) or expired after the
	// request was authenticated.
	ErrSessionInactive = errors.New("the approving session is no longer active")

	// ErrClientNotTrusted means a UserGrant was written for a client that is not
	// a trusted one. Only a trusted client's grant is held by the user; every
	// other client's is held by an agent (AgentGrant). Nothing was created. The
	// feature never asks for it (it chooses the kind of grant from the trusted
	// list itself), so it is a defect of the caller that the write refuses
	// anyway: the authorization is in the write, and it is not in the schema (a
	// trusted client added later must not need a migration).
	ErrClientNotTrusted = errors.New("the client is not a trusted one, so its grant must be held by an agent")
)

// GrantAgent is an agent that consent creates for a grant: what the user chose
// for it, written in the same batch as the grant and its code.
type GrantAgent struct {
	// Name is the label the user gave it.
	Name input.AgentName

	// Scopes is the agent's scope list as the user chose it, empty when they
	// chose none (never widened to a default). It is written as it is: like an
	// agent a user creates, its authority is bounded live by the user's role, so
	// naming an admin scope grants a member nothing.
	Scopes scope.List

	// Profile is the agent's profile, the empty one when the user chose none.
	Profile input.AgentProfile

	// MaxActive is how many active agents a user may have: the create is
	// refused when the owner already has that many.
	MaxActive int
}

// GrantRequest is what a grant records however it is held: its authorization
// code, the grant row and what the user approved. The caller has already issued
// the code: the store only records its hash. It is embedded in UserGrant and
// AgentGrant, which differ only in who holds the grant, so the two cannot be
// confused: a UserGrant has no agent field at all, and an AgentGrant must name
// one.
type GrantRequest struct {
	// ID is the grant's id, which is also its secret's id, and stays its id
	// when the code is rotated into a refresh token. Owner is the user who
	// approved, and the grant's subject.
	ID    string
	Owner string

	// What the user approved, stored on the grant as it is: the client, the name
	// its metadata document gave it, the redirect URI, the resource, the scopes
	// at it, the PKCE challenge and the nonce (nil when the client sent none).
	// ClientName is bounded in bytes by input.MaxClientNameBytes where the
	// document is parsed.
	ClientID      input.ClientID
	ClientName    string
	RedirectURI   input.RedirectURI
	Resource      input.ResourceID
	Scope         input.OAuthScopes
	CodeChallenge input.CodeChallenge
	Nonce         *input.Nonce

	// SessionID is the secret id of the session that approved. The grant's
	// auth_time is that secret's created_at, read in the write, and the write
	// requires the session to be the owner's and active.
	SessionID string

	// GrantedFrom is the SHA-256 of the sealed pending request (32 bytes): the
	// single-use guard.
	GrantedFrom []byte

	// CodeHash is the SHA-256 of the authorization code (32 bytes): the code
	// itself is never stored.
	CodeHash []byte

	// RetainUntil is the expiry of the code-stage secret: the earliest the row
	// may be removed, and so the end of the replay guard (GrantedFrom lives on
	// the row). It is NOT when the code stops working: the code's own, much
	// shorter, life is enforced by the exchange write from the secret's creation
	// time (CodeExchange.CodeLifetime). It must be no earlier than the sealed
	// pending request's own expiry, or a removed row would let that request be
	// replayed into a second grant and agent: the caller passes consent time plus
	// the request's whole lifetime, which is later than the request's expiry
	// because the request was sealed before it was approved. The exchange
	// replaces it with the refresh token's expiry.
	RetainUntil time.Time

	// CreatedAt is when consent was given, and the instant "active" is judged at.
	CreatedAt time.Time
}

// UserGrant is a grant that is held by the user and by no agent: the grant of a
// trusted client, which needs no consent screen and so names no agent
// (agent_id is NULL). The write carries its own authorization: it creates
// nothing unless ClientID is one of Trusted, which the caller binds from code
// (audience.TrustedClients) and never from the request. A client that is not
// trusted gets ErrClientNotTrusted and no row, whatever the caller meant.
type UserGrant struct {
	GrantRequest

	// Trusted are the client ids whose grants may be held by the user. They are
	// arguments of the write, not read from anywhere in the database, so a grant
	// for another client creates nothing.
	Trusted []string
}

// AgentGrant is a grant held by an agent: the grant of every client that is not
// trusted, which goes through consent and names an agent, an existing one or one
// the write creates.
type AgentGrant struct {
	GrantRequest

	// AgentID is the agent that holds the grant. With NewAgent nil it is an
	// existing agent of the owner, which must be active and in no sandbox; with
	// NewAgent set it is the id of the agent to create, a fresh UUIDv7, which is
	// inserted with the scopes and profile the user chose (GrantAgent).
	AgentID  string
	NewAgent *GrantAgent

	// Approved are the names of the App resource's own scopes the user approved
	// in this request (pages:read, mcp:write, ...), which the user is explicitly
	// granting to this agent at consent. For an existing agent the batch adds
	// them to the agent's stored list, each once, after the names it already
	// holds, in the same batch as the grant (agentAddScopesQuery); nothing else of
	// the agent is written, and nothing is ever removed. A new agent's list is
	// GrantAgent.Scopes, which the caller has already made to include them, so
	// Approved is not read when NewAgent is set. It must hold only names that are
	// not authsu's own, which the caller guarantees: an authsu scope is never
	// added to an agent by a consent, so an authsu-resource grant to an agent is
	// bounded by the list the user chose for it.
	Approved scope.List
}

// insertUserGrantQuery writes the grant row of a UserGrant, after its secret
// (insertSecretQuery), in the same batch. Every condition on consent is part of
// this write, because D1 has no interactive transaction and a read before it
// would race: an account revoked, or a session logged out, between the request's
// authentication and here must create nothing.
//
// A conditional INSERT ... SELECT that matches nothing is not an error, and the
// secret before this statement in the batch does not depend on it. So each
// condition is a subselect that is NULL when it fails, for a column that must not
// be: the batch then fails as a constraint failure, which rolls back the secret
// with it, and which constraint failed says why (see CreateUserGrant):
//
//   - user_id is read from users and must be an active account;
//   - client_id is the presented client only if it is one of the trusted clients
//     (?15, a JSON array bound from code), and NULL otherwise. This is the
//     authorization of the write: a grant with no agent is only for a trusted
//     client, and it is the write that says so, not a read before it, not the
//     caller's say-so and not a CHECK (the schema states only that a grant's
//     holder and agent agree, so a trusted client added later needs no
//     migration);
//   - auth_time is the created_at of the approving session's secret, which must
//     be that user's session and active at ?13. It is never taken from the
//     request.
//
// held_by is written 'user' and agent_id NULL: nothing holds the grant but the
// user, which is the one combination of the two that grant_held_by accepts
// without an agent, so this write can never fail that constraint.
//
// SQLite checks NOT NULL constraints in column order, user_id first, so an
// account that is revoked is reported as that and not as the client that is also
// untrusted. granted_from is UNIQUE, which is the replay guard: a second
// submission of the same consent finds the first one's row and fails here, and
// takes its own secret back with it.
//
// The kind of the session secret is bound, not written, as for every query.
//
// Arguments, by number: ?1 grant id, ?2 kind, ?3 user id, ?4 client_id, ?5
// client_name, ?6 redirect_uri, ?7 resource, ?8 scope, ?9 code_challenge, ?10
// nonce (NULL for none), ?11 the session's secret id, ?12 the session kind, ?13
// now (unix seconds), ?14 granted_from, ?15 the trusted client ids (a JSON array
// of strings).
const insertUserGrantQuery = `
INSERT INTO oauth_grants_v3 (id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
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

// insertAgentGrantQuery writes the grant row of an AgentGrant, after the agent
// (when the user chose to create one) and the code's secret, in the same batch.
// It is insertUserGrantQuery with the agent: the conditions on the account and
// the session are the same subselects.
//
// held_by is written 'agent', and agent_id is the agent's own id, read from
// agents in the write: it is NULL unless the agent is the owner's, active and in
// no sandbox. A grant is a credential an outside service holds, and an agent of
// a sandbox is confined to it and reaches nothing else, so consent cannot attach
// one (it reads as unavailable, as a revoked one does). For an agent created in
// this batch the subselect finds it; when the agent insert matched nothing (the
// account was revoked, or the user was at the limit) it does not. It is the
// condition the exchange will enforce, evaluated in the same batch and the same
// instant, so the two cannot disagree.
//
// A NULL agent_id with held_by = 'agent' breaks the table's grant_held_by CHECK,
// the batch fails as a constraint failure, and everything before it rolls back
// (the new agent, the secret). The failure's name says why: see
// grantHeldByConstraint. A revoked account is not reported as the missing agent
// it also caused: SQLite checks NOT NULL constraints before CHECK constraints,
// and user_id is NULL for a revoked account, so the grant's own user_id is what
// the database names, as it is for a UserGrant.
//
// Its client is any client: the user's consent chose an agent for it, which is
// what the person approved. A client that is trusted is not refused here: a
// trusted client's request goes through UserGrant, and one that was sent through
// the agent path anyway holds an agent like any other, which breaks nothing.
//
// Arguments, by number: ?1 grant id, ?2 kind, ?3 user id, ?4 agent id, ?5
// client_id, ?6 client_name, ?7 redirect_uri, ?8 resource, ?9 scope, ?10
// code_challenge, ?11 nonce (NULL for none), ?12 the session's secret id, ?13 the
// session kind, ?14 now (unix seconds), ?15 granted_from.
const insertAgentGrantQuery = `
INSERT INTO oauth_grants_v3 (id, kind, user_id, held_by, agent_id, client_id, client_name, redirect_uri, resource,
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

// agentAddScopesQuery adds the scope names a consent approved to the list of the
// existing agent that is to hold the grant, as the first statement of that batch.
// The union is computed here, from the row's own list as it is when the write
// runs, and not from a list read before it, so an edit of the agent's list between
// the request and the write is never overwritten with a stale one: the names the
// row holds stay, in their order, and the approved names that it does not hold
// follow, in theirs, each once (a name found in both keeps its first place).
//
// The agent must be the one the grant will name, under the conditions of
// insertAgentGrantQuery's agent subselect and the account's, so the two cannot
// disagree: the owner's, not revoked, in no sandbox, and its owner an active
// account. When any fails the UPDATE matches nothing, which is not an error, and
// the grant row that follows finds no agent and fails the batch (grant_held_by),
// which says why, as it always did.
//
// The stored list must be a JSON array to be extended. One that is not (text no
// parser of this service wrote, which scope.Read reads as an empty list that
// grants nothing) is left exactly as it is: the UPDATE matches nothing, which is
// not an error, and the grant is still written for the agent, which is still the
// user's and active. The grant is then bounded by a list that allows nothing, so
// the approval grants nothing until the list is repaired, and nothing was made
// worse: an agent with a damaged list was already one that allows nothing.
// Rewriting it would have the consent decide what the damaged text meant. An array
// is extended whatever its elements are.
//
// The new list must fit the column: a result longer than ?4 bytes (the bound of
// agents.scopes, input.MaxScopeListJSONBytes) sets scopes to NULL, which its
// NOT NULL refuses, and the batch fails naming agents.scopes, which the caller
// reads as ErrAgentListTooLong. Without that the column's CHECK would refuse the
// row as a defect (ErrRejected, 500) for what is the user's list and not a
// fault of the service.
//
// Arguments, by number: ?1 agent id, ?2 user id, ?3 the approved names (a JSON
// array of strings), ?4 the longest list the column holds.
const agentAddScopesQuery = `
UPDATE agents
SET scopes = (SELECT CASE WHEN length(cast(l.list AS BLOB)) <= ?4 THEN l.list END
              FROM (SELECT json_group_array(m.name) AS list
                    FROM (SELECT e.value AS name
                          FROM (SELECT j.value AS value, j.key AS ord FROM json_each(agents.scopes) j
                                UNION ALL
                                SELECT n.value, 1000 + n.key FROM json_each(?3) n) e
                          GROUP BY e.value ORDER BY min(e.ord)) m) l)
WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL AND sandbox_id IS NULL
  AND json_valid(scopes) AND json_type(scopes) = 'array'
  AND EXISTS (SELECT 1 FROM users u WHERE u.id = ?2 AND u.revoked_at IS NULL)`

// grantHeldByConstraint is the name of the CHECK an AgentGrant fails when its
// agent is not usable, as SQLite words it in "CHECK constraint failed:
// grant_held_by". Only an agent's grant can fail it (a UserGrant writes 'user'
// and NULL), so the name is unambiguous.
const grantHeldByConstraint = "grant_held_by"

// CreateUserGrant writes the grant of a trusted client as one batch: the secret
// of the authorization code, and the grant's own row, held by the user. Either
// both exist or neither does.
//
// It returns one of the refusals above, wrapping the database's error for the
// log, when the consent cannot stand:
//
//   - ErrUserInactive: the account was revoked;
//   - ErrClientNotTrusted: the client is not one of grant.Trusted, so the write
//     created nothing (the authorization is in the write);
//   - ErrSessionInactive: the approving session ended or is not the user's;
//   - ErrGrantReplayed: this consent was already used.
//
// Which condition failed is read from the constraint the database names (see
// insertUserGrantQuery). Several can hold at once and the first in that order is
// reported. Any failure it cannot attribute (the generated ids and hash are
// fresh, so a collision on them is as unlikely as one of 256 random bits) is the
// bare ErrConflict.
func (s *Store) CreateUserGrant(ctx context.Context, grant UserGrant) error {
	o := op{failed: CodeGrantCreateFailed, rejected: CodeGrantCreateRejected, description: grantsDescription}

	created := grant.CreatedAt.Unix()

	// A list of strings always encodes, and is never "null".
	trusted := scope.List(grant.Trusted).JSON()

	_, err := s.run(ctx, o,
		insertSecret(grant.ID, KindOAuthGrant, grant.CodeHash, grant.RetainUntil.Unix(), created),
		Statement{Query: insertUserGrantQuery, Args: []any{
			grant.ID, KindOAuthGrant, grant.Owner, grant.ClientID.String(), grant.ClientName,
			grant.RedirectURI.String(), grant.Resource.String(), grant.Scope.String(), grant.CodeChallenge.String(),
			grant.nonce(), grant.SessionID, KindSession, created, grant.GrantedFrom, trusted,
		}},
	)

	return refuseGrant(err, userGrantRefusals())
}

// CreateAgentGrant writes a grant held by an agent as one batch: the agent when
// the user chose to create one, the secret of the authorization code, and the
// grant's own row. Either all of them exist or none does.
//
// It returns one of the refusals above, wrapping the database's error for the
// log, when the consent cannot stand:
//
//   - ErrUserInactive: the account was revoked;
//   - ErrAgentLimit: a new agent was asked for and the user is at the limit;
//   - ErrAgentUnavailable: an existing agent was asked for and it is not the
//     user's, is revoked or is in a sandbox;
//   - ErrAgentListTooLong: the names approved do not fit the existing agent's
//     list (see agentAddScopesQuery);
//   - ErrSessionInactive: the approving session ended or is not the user's;
//   - ErrGrantReplayed: this consent was already used.
//
// For an existing agent, the names the user approved (AgentGrant.Approved) are
// added to its list in the same batch, before the grant row, so the grant and the
// list change together or not at all.
//
// Which condition failed is read from the constraint the database names (see
// insertAgentGrantQuery): an agent that is not usable fails the grant's
// grant_held_by CHECK. Several can hold at once and the first in that order is
// reported (a revoked account before the agent it also lost); in particular a
// consent replayed after it took the user to the agent limit is reported as the
// limit, not as a replay: either way it creates nothing, and the first request's
// response is the one that mattered. Any failure it cannot attribute is the bare
// ErrConflict.
func (s *Store) CreateAgentGrant(ctx context.Context, grant AgentGrant) error {
	o := op{failed: CodeGrantCreateFailed, rejected: CodeGrantCreateRejected, description: grantsDescription}

	created := grant.CreatedAt.Unix()

	statements := make([]Statement, 0, maxGrantStatements)

	// A new agent is created with the list and profile the user chose: an INSERT
	// cannot touch any row but the one it creates, which is the proof that no
	// agent the user attached is written. The grant row then finds the agent, new
	// or existing, and fails the batch when it is not usable.
	if grant.NewAgent != nil {
		statements = append(statements,
			agentInsert(grant.AgentID, grant.NewAgent.Name.String(), grant.NewAgent.Scopes.JSON(), created, grant.Owner,
				grant.NewAgent.MaxActive, "", grant.NewAgent.Profile.JSON()))
	}

	// An agent the user attached gets the names they approved added to its list, by
	// the one UPDATE that can touch it: the row's own list is extended where it is,
	// so no concurrent change of it is lost. With nothing approved at the App
	// resource (an Auth grant, or one that names no scope of the App's) there is
	// nothing to add and no write: the agent is not touched.
	if grant.NewAgent == nil && len(grant.Approved) > 0 {
		statements = append(statements, Statement{Query: agentAddScopesQuery, Args: []any{
			grant.AgentID, grant.Owner, grant.Approved.JSON(), int64(input.MaxScopeListJSONBytes),
		}})
	}

	statements = append(statements,
		insertSecret(grant.ID, KindOAuthGrant, grant.CodeHash, grant.RetainUntil.Unix(), created),
		Statement{Query: insertAgentGrantQuery, Args: []any{
			grant.ID, KindOAuthGrant, grant.Owner, grant.AgentID, grant.ClientID.String(), grant.ClientName,
			grant.RedirectURI.String(), grant.Resource.String(), grant.Scope.String(), grant.CodeChallenge.String(),
			grant.nonce(), grant.SessionID, KindSession, created, grant.GrantedFrom,
		}},
	)

	_, err := s.run(ctx, o, statements...)

	return refuseGrant(err, agentGrantRefusals(grant.NewAgent != nil))
}

// agentScopesColumn is the column agentAddScopesQuery fails on when the list it
// would write is too long, as SQLite names it in "NOT NULL constraint failed:
// agents.scopes". No other statement of an AgentGrant's batch writes that column
// to NULL (the new agent's insert gives it a list), so the name is unambiguous.
const agentScopesColumn = "agents.scopes"

// nonce is the nonce argument: its text, or NULL for none.
func (g GrantRequest) nonce() any {
	if g.Nonce == nil {
		return nil
	}

	return g.Nonce.String()
}

// refusal pairs a constraint failure's column with the refusal it means.
type refusal struct {
	column string
	is     error
}

// userGrantRefusals are the constraint failures of CreateUserGrant, in the order
// the database checks them: user_id, then client_id (the trusted list), then
// auth_time (the session), then the consent's own uniqueness.
func userGrantRefusals() []refusal {
	return []refusal{
		{"oauth_grants_v3.user_id", ErrUserInactive},
		{"oauth_grants_v3.client_id", ErrClientNotTrusted},
		{"oauth_grants_v3.auth_time", ErrSessionInactive},
		{"oauth_grants_v3.granted_from", ErrGrantReplayed},
	}
}

// agentGrantRefusals are the constraint failures of CreateAgentGrant, in the
// order the database checks them: the NOT NULL columns user_id and auth_time
// (SQLite checks those before any CHECK, so a revoked account is the account's
// refusal and not the agent's), then the grant_held_by CHECK, then the consent's
// own uniqueness. A missing agent is the limit when the batch could create one
// (newAgent) and an unavailable agent otherwise.
func agentGrantRefusals(newAgent bool) []refusal {
	missingAgent := ErrAgentUnavailable
	if newAgent {
		missingAgent = ErrAgentLimit
	}

	return []refusal{
		// The list too long is the first statement's, which runs before the grant row,
		// so it is what the database names when it is the one that fails.
		{agentScopesColumn, ErrAgentListTooLong},
		{"oauth_grants_v3.user_id", ErrUserInactive},
		{"oauth_grants_v3.auth_time", ErrSessionInactive},
		{grantHeldByConstraint, missingAgent},
		{"oauth_grants_v3.granted_from", ErrGrantReplayed},
	}
}

// refuseGrant names the refusal a failed grant batch is, by the first column of
// refusals the database's error names: see CreateUserGrant and CreateAgentGrant.
// Anything that is not a conflict is returned as it is, and a conflict that names
// no column of refusals is the bare ErrConflict.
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

// failedOn reports whether the database's error text names the column
// ("oauth_grants_v3.user_id"), which is how SQLite says which constraint a write
// broke: "NOT NULL constraint failed: oauth_grants_v3.user_id". D1 gives nothing
// but this text to tell constraints apart by, as Classify does.
func failedOn(err error, column string) bool {
	return strings.Contains(err.Error(), column)
}

// Grant is one of a user's OAuth grants as stored, with its secret's times and
// the agent that holds it, if one does (a trusted client's grant is held by the
// user: AgentID and AgentName are empty). It never carries a token or its hash: no query here
// selects them. Every grant row is one, whether or not its code was exchanged:
// whether an access token row exists says nothing about it (it is removed once
// its secret expires and is swept, while the grant lives on for its refresh
// token's 30 days), so it is never a filter. A grant whose code has not been
// exchanged is visible, and revocable, until its row is removed.
type Grant struct {
	ID string

	// AgentID is the agent that holds the grant, and AgentName its name now.
	// Both are empty for a grant the user holds.
	AgentID   string
	AgentName string

	// ClientID is the client's metadata URL and ClientName the name its document
	// gave when the user approved.
	ClientID   string
	ClientName string

	// Resource is the resource server the grant is for, and Scope the scopes
	// approved at it, space-delimited, as input.OAuthScopes stores them.
	Resource string
	Scope    string

	// ExpiresAt, CreatedAt are Unix seconds, and RevokedAt is nil for a grant
	// that is not revoked. They are the grant's secret's: ExpiresAt is when the
	// refresh token lapses (30 days from its last exchange; for a grant whose
	// code was not exchanged, when its row may be removed, which is later than
	// the code's own minute: NewGrant.RetainUntil) and CreatedAt when the user
	// approved. A grant is expired once ExpiresAt has passed, whether or not it
	// was revoked.
	ExpiresAt int64
	RevokedAt *int64
	CreatedAt int64
}

// readGrant reads one grant row, in the column order every grant statement
// selects: id, agent_id, agent_name, client_id, client_name, resource, scope,
// expires_at, revoked_at, created_at.
func readGrant(r *row) Grant {
	// Struct fields are evaluated in order, which is the column order.
	return Grant{
		ID: r.text(), AgentID: r.optString(), AgentName: r.optString(), ClientID: r.text(), ClientName: r.text(),
		Resource: r.text(), Scope: r.text(),
		ExpiresAt: r.integer(), RevokedAt: r.optInteger(), CreatedAt: r.integer(),
	}
}

// grantListQuery reads one page of a user's grants, revoked and expired ones
// included, newest first, with keyListQuery's paging: the id is a UUIDv7, so it
// is the sort key and the cursor, and a page asks for one row more than it
// returns.
//
// A grant's expiry, revocation and creation time are on its secret, joined on
// the id and the kind together, as the schema's foreign key is. The owner is
// part of the match, so a user's page holds only their grants. There is no
// condition on the grant's access token: its row goes when its secret expires
// and is swept, 15 minutes after an exchange, while the grant it belongs to is
// good for 30 days, so "has an access token" would hide a live grant that its
// user could then neither see nor revoke. A grant whose code was never
// exchanged is listed for as long as its row is kept. The agent is joined for
// its name, and joined on the left: a grant a trusted client holds has none, and
// is listed all the same, with no agent. The token's hash is not selected.
//
// Arguments, by number: ?1 user id, ?2 cursor (the id to start below;
// grantsFirstPage for the first page), ?3 rows wanted.
const grantListQuery = `
SELECT g.id AS id, g.agent_id AS agent_id, a.name AS agent_name, g.client_id AS client_id,
       g.client_name AS client_name, g.resource AS resource, g.scope AS scope,
       s.expires_at AS expires_at, s.revoked_at AS revoked_at, s.created_at AS created_at
FROM oauth_grants_v3 g
JOIN secrets s ON s.id = g.id AND s.kind = g.kind
LEFT JOIN agents a ON a.id = g.agent_id
WHERE g.user_id = ?1 AND g.id < ?2
ORDER BY g.id DESC
LIMIT ?3`

// GrantPage is one page of a user's grants, newest first.
type GrantPage struct {
	Grants []Grant

	// Next is the cursor of the following page: the id of the last grant of this
	// one. It is empty on the last page.
	Next string
}

// ListGrants returns up to limit of the user's grants with an id below the
// cursor, revoked and expired ones included, newest first. An empty cursor
// starts at the newest grant. owner is the authenticated user's id.
func (s *Store) ListGrants(
	ctx context.Context, owner string, cursor input.Cursor, limit input.PageLimit,
) (GrantPage, error) {
	o := op{failed: CodeGrantListFailed, rejected: CodeGrantListRejected, description: grantsDescription}

	before := grantsFirstPage
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	// A PageLimit made by its parser is at least 1; the zero value is read as 1.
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

// grantGetQuery reads one of a user's grants, with the columns of grantListQuery
// and the same conditions: the owner is part of the match, so another user's
// grant is not found, which is what the caller is told for an id that does not
// exist at all.
//
// Arguments, by number: ?1 id, ?2 user id.
const grantGetQuery = `
SELECT g.id AS id, g.agent_id AS agent_id, a.name AS agent_name, g.client_id AS client_id,
       g.client_name AS client_name, g.resource AS resource, g.scope AS scope,
       s.expires_at AS expires_at, s.revoked_at AS revoked_at, s.created_at AS created_at
FROM oauth_grants_v3 g
JOIN secrets s ON s.id = g.id AND s.kind = g.kind
LEFT JOIN agents a ON a.id = g.agent_id
WHERE g.id = ?1 AND g.user_id = ?2`

// GetGrant returns one of the user's grants. It returns ErrNotFound when the
// user has no such grant, which includes an id that belongs to someone else.
func (s *Store) GetGrant(ctx context.Context, owner string, id input.ID) (Grant, error) {
	o := op{failed: CodeGrantLookupFailed, rejected: CodeGrantLookupRejected, description: grantsDescription}

	return queryOne(ctx, s, o, Statement{Query: grantGetQuery, Args: []any{id.String(), owner}}, readGrant)
}

// grantRevokeQuery revokes the secret of one of a user's grants, now. The grant
// must be the user's, in the write itself: an id that is not the user's, or
// names a session or a key, matches nothing, whatever else it names. A grant
// whose code was not exchanged is revoked like any other, and its code can no
// longer be exchanged: the exchange requires the secret to be active.
//
// Only a secret that is not yet revoked as of now is changed, as for keys: one
// scheduled to be revoked later is brought forward to now, and one already
// revoked keeps its earlier time, so revoking twice cannot move a revocation
// later. An expired grant is revoked like any other: the time recorded is when
// the user ended it.
//
// Arguments, by number: ?1 revoked_at (unix seconds), ?2 grant id, ?3 user id.
const grantRevokeQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE id = ?2
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT g.id FROM oauth_grants_v3 g
             WHERE g.id = ?2 AND g.user_id = ?3)`

// grantRevokeAccessQuery revokes the secret of the access token of the same
// grant, in the same batch as grantRevokeQuery and after it, under the same
// conditions on the grant and the same rule for a revocation already due. A
// grant's access token must stop with it: introspection joins the grant's own
// secret as well, but the secrets table is kept honest, as for an account's.
//
// Arguments, by number: ?1 revoked_at (unix seconds), ?2 grant id, ?3 user id.
const grantRevokeAccessQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t
             JOIN oauth_grants_v3 g ON g.id = t.grant_id
             WHERE g.id = ?2 AND g.user_id = ?3)`

// RevokeGrant revokes one of the user's grants as of now and returns it as the
// writes left it: the grant's secret, which ends its refresh token, and its
// access token's. Revoking a grant that is already revoked succeeds and keeps
// the earlier time, so the call is idempotent. Other grants, and the agent that
// holds it, are not touched. It returns ErrNotFound when the user has no such
// grant, which includes one that belongs to someone else, and in that case no
// secret is touched. A grant whose code was not yet exchanged is revoked like
// any other, and that code is then refused at the exchange.
//
// As for the other revokes, a constraint failure of any kind is a defect: the
// writes set nothing the data could collide with.
func (s *Store) RevokeGrant(ctx context.Context, owner string, id input.ID, now time.Time) (Grant, error) {
	o := op{failed: CodeGrantRevokeFailed, rejected: CodeGrantRevokeRejected, description: grantsDescription}

	results, err := s.run(ctx, o,
		Statement{Query: grantRevokeQuery, Args: []any{now.Unix(), id.String(), owner}},
		Statement{Query: grantRevokeAccessQuery, Args: []any{now.Unix(), id.String(), owner}},
		Statement{Query: grantGetQuery, Args: []any{id.String(), owner}},
	)
	if err != nil {
		return Grant{}, rejectGrantConflict(o, err)
	}

	return one(results[2].Rows, o, readGrant)
}

// rejectGrantConflict turns a conflict into a defect for an operation that
// writes nothing a constraint of the data could refuse: run passes a conflict
// through for the operation to hand to its feature, and there is none here. Any
// other error is returned as is.
func rejectGrantConflict(o op, err error) error {
	if errors.Is(err, ErrConflict) {
		return o.defect(err)
	}

	return err
}
