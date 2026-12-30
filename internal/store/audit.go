package store

import (
	"regexp"
	"strconv"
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
	EventRecoveryCreate  = "recovery.create"
	EventAccountRecover  = "account.recover"
	EventGrantCreate     = "oauth.grant.create"
	EventCodeExchange    = "oauth.code.exchange"
	EventGrantRevoke     = "oauth.grant.revoke"
	EventTokenRevoke     = "oauth.token.revoke"
	EventKeyCreate       = "apikey.create"
	EventKeyRevoke       = "apikey.revoke"
	EventAgentCreate     = "agent.create"
	EventAgentRevoke     = "agent.revoke"
	EventPictureCreate   = "picture.create"
	EventPictureDelete   = "picture.delete"
	EventProfileUpdate   = "profile.update"
	EventInvitationAdd   = "invitation.create"
	EventInvitationEdit  = "invitation.update"
	EventInvitationEnd   = "invitation.revoke"
	EventUserRevoke      = "user.revoke"
	EventMemberUpdate    = "member.update"
	EventKeyUpdate       = "apikey.update"
	EventAgentUpdate     = "agent.update"
	EventOrgDelete       = "org.delete"
	EventApprovalCreate  = "approval.create"
	EventApprovalApprove = "approval.approve"
	EventApprovalReject  = "approval.reject"
	EventApprovalUse     = "approval.use"
)

// Audit is what a change says about itself for the audit log: what happened, to what, and for whom. A route
// builds it from the authenticated caller (internal/auth); a write attaches it to the statement that makes the
// change with Statement.Audited, and the store stamps its id and time, so a handler supplies neither.
//
// The zero Audit is refused by the schema and fails the whole write, so a call site cannot forget its event.
type Audit struct {
	// Type is one of the Event constants.
	Type string
	// UserID is the account whose history the event belongs to. For an account acted on by an
	// administrator, it is that account. Empty when the write reads it from a row (see Statement.AuditedFrom).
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
	// ApprovalID is the approval that authorised the change, or "".
	ApprovalID string
	// Client is what was observed of the caller.
	Client input.Client
}

// auditOf is an Audit and the rule for when and about whom it is recorded.
type auditOf struct {
	event Audit
	// at is when the change took effect.
	at time.Time
	// when is an extra condition on top of the statement having changed a row, or "" for none.
	when string
	// whenArgs are bound after the event's own values, for when.
	whenArgs []any
	// from reads the account, agent and target from a row the write touched instead of from event, or "".
	from     string
	fromArgs []any
	// secretKind and secretHash resolve credential_kind and secret_id from secrets in the batch.
	secretKind string
	secretHash []byte
}

// Target names the thing the change acted on when it is not the account itself: the new key, the revoked agent.
func (a Audit) Target(id string) Audit {
	a.TargetID = id

	return a
}

// For puts the event in another account's history, with the caller as the actor, for a change an administrator
// makes to someone else's account. Without it the event is in the caller's own history.
func (a Audit) For(user string) Audit {
	if user != a.UserID {
		a.ActorUserID = a.UserID
	}

	a.UserID = user

	return a
}

// ForUser names the account of an event with no authenticated caller, the one the route itself verified: the
// owner of the passkey that logged in, the account just registered.
func (a Audit) ForUser(user string) Audit {
	a.UserID = user

	return a
}

// Approved names the approval that authorised the change.
func (a Audit) Approved(id string) Audit {
	a.ApprovalID = id

	return a
}

// Write is a statement that changes data.
func Write(query string, args ...any) Statement {
	return Statement{Query: query, Args: args, audit: nil}
}

// Read is a statement that only reads.
func Read(query string, args ...any) Statement {
	return Statement{Query: query, Args: args, audit: nil}
}

// Audited records the event in the same batch as this statement, directly after it, dated at, the instant the
// change takes effect. The event is written only if this statement changed a row, so a change that matches
// nothing, such as revoking what is already revoked, leaves no trace. Use AlwaysAudited for a statement that
// cannot match nothing.
func (s Statement) Audited(event Audit, at time.Time) Statement {
	s.audit = &auditOf{event: event, at: at, when: "", whenArgs: nil, from: "", fromArgs: nil}

	return s
}

// AlwaysAudited records the event whether or not this statement changed a row. It is for a statement that
// either applies or fails the whole batch, an insert whose conditions are NOT NULL subselects.
func (s Statement) AlwaysAudited(event Audit, at time.Time) Statement {
	s.audit = &auditOf{event: event, at: at, when: unconditional, whenArgs: nil, from: "", fromArgs: nil}

	return s
}

// AuditedIf is Audited with a further condition on the state the change leaves behind, for a write that
// matches a row even when it refuses the change and so cannot be told apart by its change count alone.
func (s Statement) AuditedIf(event Audit, at time.Time, when string, args ...any) Statement {
	s.audit = &auditOf{event: event, at: at, when: when, whenArgs: args, from: "", fromArgs: nil}

	return s
}

// AuditedFrom is Audited for a route that knows only a token: the account, agent and target of the event are
// read by the query, a SELECT of user_id, agent_id and target_id from the row the change touched, and never
// taken from the caller, so an event cannot name an account the write did not touch.
func (s Statement) AuditedFrom(event Audit, at time.Time, rows string, args ...any) Statement {
	s.audit = &auditOf{event: event, at: at, when: "", whenArgs: nil, from: rows, fromArgs: args}

	return s
}

// withSecretHash sets credential_kind and resolves secret_id from secrets by hash and kind in the same batch.
func (s Statement) withSecretHash(kind string, hash []byte) Statement {
	audit := *s.audit
	audit.secretKind = kind
	audit.secretHash = hash
	s.audit = &audit

	return s
}

// unconditional is the condition of an event that is recorded whatever the statement before it did.
const unconditional = "1"

// auditColumns are the columns of an event, in the order of the values of args.
const auditColumns = `id, at, type, user_id, actor_user_id, actor_agent_id, credential_kind, secret_id, target_id,
                          ip, user_agent, ray_id, country, client, approval_id`

// auditValuesPrefix and auditValuesSuffix surround the secret_id expression (?8 or secretByHash).
//
//nolint:gosec // SQL subselect naming the secrets table, not a credential
const (
	auditValuesPrefix = `?1, ?2, ?3, ?4, ?5, ?6, ?7, `
	auditValuesSuffix = `, ?9, ?10, ?11, ?12, ?13, ?14, ?15`
	secretByHash      = `(SELECT id FROM secrets WHERE hash = ?8 AND kind = ?7)`
)

// auditWhenChanged is the condition of an event recorded only if the statement just before it changed a row.
// changes() is the row count of the last INSERT, UPDATE or DELETE that ran in the connection, so the event must
// directly follow the write it is about.
const auditWhenChanged = "changes() > 0"

// nullable is v, or nil when v is empty, so an unknown value is stored as NULL.
func nullable(v string) any {
	if v == "" {
		return nil
	}

	return v
}

// stamped is the batch statement that records the event, given the id the store stamps on it.
//
// The event's own values come first, and any the caller's condition or row query needs are numbered after them
// from the placeholder named {n}, which stamped replaces, so a caller never counts how many values precede its own.
func (a *auditOf) stamped(id string) Statement {
	e := a.event

	if a.from != "" {
		return a.fromRow(id)
	}

	credentialKind := nullable(e.CredentialKind)
	secret := nullable(e.SecretID)
	secretExpr := "?8"

	if a.secretKind != "" {
		credentialKind = a.secretKind
		secret = a.secretHash
		secretExpr = secretByHash
	}

	args := []any{
		id, a.at.Unix(), e.Type, e.UserID, nullable(e.ActorUserID), nullable(e.ActorAgentID),
		credentialKind, secret, nullable(e.TargetID),
		nullable(e.Client.IP()), nullable(e.Client.UserAgent()), nullable(e.Client.Ray()), nullable(e.Client.Country()),
		nullable(e.Client.Detail()), nullable(e.ApprovalID),
	}

	where := auditWhenChanged

	switch a.when {
	case "":
	case unconditional:
		where = unconditional
	default:
		where += " AND " + numbered(a.when, len(args))
		args = append(args, a.whenArgs...)
	}

	return Statement{Query: `INSERT INTO audit_events (` + auditColumns + `)
SELECT ` + auditValuesPrefix + secretExpr + auditValuesSuffix + ` WHERE ` + where, Args: args, audit: nil}
}

// fromRowValues is how many values an event read from a row binds itself, before the row query's own.
const fromRowValues = 8

// fromRow is the event whose account, agent and target come from the row the query selects.
func (a *auditOf) fromRow(id string) Statement {
	e := a.event
	args := make([]any, 0, fromRowValues+len(a.fromArgs))
	args = append(args,
		id, a.at.Unix(), e.Type,
		nullable(e.Client.IP()), nullable(e.Client.UserAgent()), nullable(e.Client.Ray()), nullable(e.Client.Country()),
		nullable(e.Client.Detail()),
	)

	rows := numbered(a.from, len(args))
	args = append(args, a.fromArgs...)

	return Statement{
		Query: `INSERT INTO audit_events
  (id, at, type, user_id, actor_agent_id, target_id, ip, user_agent, ray_id, country, client)
SELECT ?1, ?2, ?3, src.user_id, src.agent_id, src.target_id, ?4, ?5, ?6, ?7, ?8 FROM (` + rows + `) src
WHERE ` + auditWhenChanged,
		Args:  args,
		audit: nil,
	}
}

// numbered renumbers the placeholders ?1, ?2, ... of a caller's SQL to follow the first taken ones, so that ?1 is
// the caller's first value whatever the store bound before it.
func numbered(query string, taken int) string {
	return placeholder.ReplaceAllStringFunc(query, func(mark string) string {
		n, _ := strconv.Atoi(mark[1:])

		return "?" + strconv.Itoa(taken+n)
	})
}

// placeholder matches a numbered parameter, ?1 and up.
var placeholder = regexp.MustCompile(`\?[1-9][0-9]*`)
