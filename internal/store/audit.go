package store

import (
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// The event types. The schema does not constrain the set, so a new one is a constant here.
//
//nolint:gosec // names of events, not credentials
const (
	EventSessionCreate   = "session.create"
	EventSessionRevoke   = "session.revoke"
	EventAccountRegister = "account.register"
	EventPasskeyAdd      = "passkey.add"
	EventGrantCreate     = "oauth.grant.create"
	EventCodeExchange    = "oauth.code.exchange"
	EventGrantRevoke     = "oauth.grant.revoke"
	EventTokenRevoke     = "oauth.token.revoke"
	EventKeyCreate       = "apikey.create"
	EventKeyRevoke       = "apikey.revoke"
	EventAgentCreate     = "agent.create"
	EventAgentRevoke     = "agent.revoke"
	EventInvitationAdd   = "invitation.create"
	EventInvitationEdit  = "invitation.update"
	EventInvitationEnd   = "invitation.revoke"
	EventUserRevoke      = "user.revoke"
)

// Audit is the event a write records of itself, in the same batch as the change.
// Its values are the server's: the authenticated caller, the ids the write names
// and the observed Client, never request data. The zero Audit is refused by the
// schema and fails the whole write, so a call site cannot forget its event.
type Audit struct {
	// ID is the event's UUIDv7.
	ID string
	// Type is one of the Event constants.
	Type string
	// At is when the change took effect.
	At time.Time
	// UserID is the account whose history the event belongs to. For an account
	// acted on by an administrator, it is that account.
	UserID string
	// ActorUserID is the account that did it, when that is not UserID, else "".
	ActorUserID string
	// ActorAgentID is the agent that did it, or "".
	ActorAgentID string
	// CredentialKind and SecretID are the credential presented, or "".
	CredentialKind string
	SecretID       string
	// TargetID is the thing acted on when it is not the account, or "".
	TargetID string
	// Client is what was observed of the caller.
	Client input.Client
}

// auditColumns lists the columns auditInsert fills, in the order of its values.
const auditColumns = `id, at, type, user_id, actor_user_id, actor_agent_id, credential_kind, secret_id, target_id,
                          ip, user_agent, ray_id, country, client`

// auditValues are the placeholders for auditColumns, starting at ?1.
const auditValues = `?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14`

// auditInsertQuery writes one event unconditionally.
const auditInsertQuery = `INSERT INTO audit_events (` + auditColumns + `) VALUES (` + auditValues + `)`

// auditWhenChangedQuery writes the event only if the statement just before it in
// the batch changed a row. changes() is the row count of the last INSERT, UPDATE
// or DELETE that ran in the connection, so it must directly follow the write it
// is about: a write that matches no row then records nothing.
const auditWhenChangedQuery = `INSERT INTO audit_events (` + auditColumns + `)
SELECT ` + auditValues + ` WHERE changes() > 0`

// nullable is v, or nil when v is empty, so an unknown value is stored as NULL.
func nullable(v string) any {
	if v == "" {
		return nil
	}

	return v
}

// args are the event's values in the order of auditColumns.
func (a Audit) args() []any {
	return []any{
		a.ID, a.At.Unix(), a.Type, a.UserID, nullable(a.ActorUserID), nullable(a.ActorAgentID),
		nullable(a.CredentialKind), nullable(a.SecretID), nullable(a.TargetID),
		nullable(a.Client.IP()), nullable(a.Client.UserAgent()), nullable(a.Client.Ray()), nullable(a.Client.Country()),
		nullable(a.Client.Detail()),
	}
}

// event is the statement that records the event, unconditionally. Use it after
// writes that either all succeed or fail the whole batch (an INSERT whose
// conditions are NOT NULL subselects).
func (a Audit) event() Statement { return Statement{Query: auditInsertQuery, Args: a.args()} }

// eventIfChanged is the statement that records the event only when the
// statement immediately before it changed a row. Use it after a conditional
// UPDATE that may match nothing.
func (a Audit) eventIfChanged() Statement {
	return Statement{Query: auditWhenChangedQuery, Args: a.args()}
}

// auditWhenNumInvitesAppliedQuery records a cap change only if the update just before it applied.
// The update matches a refused change too (it is how it reports why), so changes() cannot tell
// them apart; this repeats the update's own condition against the row as it now stands: not
// revoked, and the cap equal to the one asked for, which an applied update leaves behind. An
// update to the cap already held is applied too, so it records an event as well.
const auditWhenNumInvitesAppliedQuery = `INSERT INTO audit_events (` + auditColumns + `)
SELECT ` + auditValues + `
WHERE changes() > 0
  AND EXISTS (SELECT 1 FROM invitations i JOIN secrets s ON s.id = i.id AND s.kind = i.kind
              WHERE i.id = ?15 AND i.num_invites = ?16
                AND (s.revoked_at IS NULL OR s.revoked_at > ?17))`

// eventIfNumInvitesApplied records the event only when the preceding cap update applied.
func (a Audit) eventIfNumInvitesApplied(id string, numInvites, now int64) Statement {
	return Statement{Query: auditWhenNumInvitesAppliedQuery, Args: append(a.args(), id, numInvites, now)}
}

// Events whose account and grant are read from the grant row in the write, not taken from the caller. A
// route with no authenticated caller (a code exchange, a token revoke) knows only a token, and the account
// it belongs to is whatever the grant says, so an event cannot name an account the write did not touch.
// These take the caller's id, time, type and client facts, and the token's hash, and no account or actor.

// grantEventColumns are the columns the grant-derived events fill, with the account, agent and target from the
// grant and the credential left to the route that has none.
const grantEventColumns = `id, at, type, user_id, actor_agent_id, target_id, ip, user_agent, ray_id, country, client`

// auditForRotatedGrantQuery records a code exchange. The grant is found by the refresh hash that only this
// exchange's rotation can have written (a refresh token is 32 random bytes, never reused), so it matches
// nothing, and writes no event, unless the code was spent.
const auditForRotatedGrantQuery = `INSERT INTO audit_events (` + grantEventColumns + `)
SELECT ?1, ?2, ?3, g.user_id, g.agent_id, g.id, ?4, ?5, ?6, ?7, ?8
FROM oauth_grants_v3 g
JOIN secrets gs ON gs.id = g.id AND gs.kind = ?9 AND gs.hash = ?10`

// eventForRotatedGrant records the event for the grant whose secret now holds refreshHash.
func (a Audit) eventForRotatedGrant(refreshHash []byte, grantKind string) Statement {
	return Statement{Query: auditForRotatedGrantQuery, Args: a.grantArgs(grantKind, refreshHash)}
}

// auditForRevokedGrantQuery records an OAuth refresh-token revocation. It writes only if the statement just
// before it changed a row, for the grant that token's hash names.
const auditForRevokedGrantQuery = `INSERT INTO audit_events (` + grantEventColumns + `)
SELECT ?1, ?2, ?3, g.user_id, g.agent_id, g.id, ?4, ?5, ?6, ?7, ?8
FROM oauth_grants_v3 g
JOIN secrets gs ON gs.id = g.id AND gs.kind = ?9 AND gs.hash = ?10
WHERE changes() > 0`

// eventForRevokedGrant records the event for the grant whose refresh token has hash.
func (a Audit) eventForRevokedGrant(hash []byte, grantKind string) Statement {
	return Statement{Query: auditForRevokedGrantQuery, Args: a.grantArgs(grantKind, hash)}
}

// auditForRevokedAccessQuery is the same for an access token, which names its grant through its own row.
const auditForRevokedAccessQuery = `INSERT INTO audit_events (` + grantEventColumns + `)
SELECT ?1, ?2, ?3, g.user_id, g.agent_id, t.id, ?4, ?5, ?6, ?7, ?8
FROM oauth_access_tokens_v3 t
JOIN oauth_grants_v3 g ON g.id = t.grant_id
JOIN secrets ts ON ts.id = t.id AND ts.kind = ?9 AND ts.hash = ?10
WHERE changes() > 0`

// eventForRevokedAccessToken records the event for the access token with hash.
func (a Audit) eventForRevokedAccessToken(hash []byte, accessKind string) Statement {
	return Statement{Query: auditForRevokedAccessQuery, Args: a.grantArgs(accessKind, hash)}
}

// grantArgs are the values of a grant-derived event: its id, time and type, the client facts, then the kind and
// hash of the secret that names the grant. The account, agent and target are the grant's, read in the write.
func (a Audit) grantArgs(kind string, hash []byte) []any {
	return []any{
		a.ID, a.At.Unix(), a.Type,
		nullable(a.Client.IP()), nullable(a.Client.UserAgent()), nullable(a.Client.Ray()), nullable(a.Client.Country()),
		nullable(a.Client.Detail()),
		kind, hash,
	}
}
