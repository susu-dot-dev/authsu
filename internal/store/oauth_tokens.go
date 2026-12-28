package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
)

// Error codes, stable for clients.
const (
	CodeOAuthExchangeFailed     = "oauth_exchange_failed"
	CodeOAuthExchangeRejected   = "oauth_exchange_rejected"
	CodeOAuthRefreshFailed      = "oauth_refresh_failed"
	CodeOAuthRefreshRejected    = "oauth_refresh_rejected"
	CodeOAuthIntrospectFailed   = "oauth_introspect_failed"
	CodeOAuthIntrospectRejected = "oauth_introspect_rejected"
	CodeOAuthRevokeFailed       = "oauth_revoke_failed"
	CodeOAuthRevokeRejected     = "oauth_revoke_rejected"
)

const tokensDescription = "tokens are temporarily unavailable"

var (
	// ErrInvalidGrant means nothing matched the presented token; the cause is
	// deliberately not distinguished. Nothing was written.
	ErrInvalidGrant = errors.New("no live grant matches the presented token")

	// ErrInvalidScope means the requested scope is not within the grant's. Nothing
	// was written and the refresh token was not spent.
	ErrInvalidScope = errors.New("the requested scope is not within the grant's scope")

	// ErrInvalidTarget means the requested resource is not the grant's. Nothing
	// was written and the token was not spent.
	ErrInvalidTarget = errors.New("the requested resource is not the grant's resource")
)

// TargetMismatchError is the ErrInvalidTarget of a rotation, saying which resource was
// asked for and which the grant holds, for the log. Neither is a secret: both are
// identifiers of the deployment's table, or a client's value for one.
type TargetMismatchError struct {
	Requested string
	Granted   string
}

func (m TargetMismatchError) Error() string {
	return fmt.Sprintf("%v: requested %q, grant is for %q", ErrInvalidTarget, m.Requested, m.Granted)
}

// Unwrap makes a TargetMismatchError an ErrInvalidTarget.
func (TargetMismatchError) Unwrap() error { return ErrInvalidTarget }

// NewTokens is what a grant is rotated to; the store records only the hashes.
type NewTokens struct {
	RefreshHash      []byte
	RefreshExpiresAt time.Time

	// AccessID is used only when the grant gets its first access token; later the
	// existing secret is replaced in place.
	AccessID        string
	AccessHash      []byte
	AccessExpiresAt time.Time
}

// Exchanged is what a rotation learned of its grant, as the rotation left it.
type Exchanged struct {
	// AgentID is empty for a grant the user holds.
	UserID  string
	AgentID string

	ClientID string
	Resource string

	// Scope is the scope of the access token the rotation issued.
	Scope string

	Nonce *string

	// AuthTime is the creation of the session that approved the grant.
	AuthTime time.Time

	// Name, Email, Picture are the subject's identity columns on users.
	Name    string
	Email   string
	Picture string

	OrgID string

	// Role is the account's current platform role, and OrgAdmin whether it
	// administers OrgID.
	Role     string
	OrgAdmin bool
}

func readExchanged(r *row) Exchanged {
	return Exchanged{
		UserID: r.text(), AgentID: r.optString(), ClientID: r.text(), Resource: r.text(),
		Scope: r.text(), Nonce: r.optText(), AuthTime: r.timestamp(),
		Name: r.text(), Email: r.text(), Picture: r.text(), OrgID: r.text(),
		Role: r.text(), OrgAdmin: r.boolean(),
	}
}

// exchangedReturning is the RETURNING clause of both rotations, up to the scope.
// RETURNING may name only the updated table, hence the scalar subselects.
const exchangedReturning = `RETURNING
  (SELECT g.user_id FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS user_id,
  (SELECT g.agent_id FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS agent_id,
  (SELECT g.client_id FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS client_id,
  (SELECT g.resource FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS resource,
  `

const exchangedReturningRest = `,
  (SELECT g.nonce FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS nonce,
  (SELECT g.auth_time FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS auth_time,
  (SELECT u.name FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS name,
  (SELECT u.email FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS email,
  (SELECT ` + shownColleaguePicture + ` FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id
   WHERE g.id = secrets.id) AS picture,
  (SELECT u.org_id FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS org_id,
  (SELECT u.role FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS role,
  (SELECT ` + userOrgAdminExpr + ` FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id
   WHERE g.id = secrets.id) AS org_admin`

const grantScopeReturning = `(SELECT g.scope FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS scope`

// scopeWithinGrant requires every name of the JSON array ?5 to be in the grant's
// space-delimited scope as a whole name (mcp:read is not within mcp:readwrite).
// The placeholder number is fixed.
const scopeWithinGrant = `NOT EXISTS (SELECT 1 FROM json_each(?5) j
                    WHERE instr(' ' || g.scope || ' ', ' ' || j.value || ' ') = 0)`

const agentLiveOrAbsent = `(g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL))`

// codeSecretConditions select the grant's secret by the code's hash while it is
// active and younger than its life (judged from created_at; expires_at is only
// retention). See docs/secrets_design.md.
//
//nolint:gosec // SQL naming the hash column of the secrets table, not a credential
const codeSecretConditions = `hash = ?1 AND kind = ?2
  AND (revoked_at IS NULL OR revoked_at > ?3) AND expires_at > ?3
  AND created_at + ?7 > ?3`

// codeGrantConditions require the presented client, redirect URI and PKCE
// challenge, an unrevoked account and a live agent (as introspectQuery).
const codeGrantConditions = `FROM oauth_grants_v4 g
             JOIN users u ON u.id = g.user_id AND u.revoked_at IS NULL
             LEFT JOIN agents a ON a.id = g.agent_id
             WHERE g.client_id = ?4 AND g.redirect_uri = ?5 AND g.code_challenge = ?6
               AND ` + agentLiveOrAbsent

// rotateCodeQuery rotates the grant's secret in place from the code's hash to the
// first refresh token's. All conditions are in the one UPDATE's WHERE because D1
// has no interactive transaction; this is what makes a code single use.
// diagnoseCodeQuery shares its first eight arguments. A replayed code does not
// revoke what its first exchange issued: docs/secrets_design.md.
const rotateCodeQuery = `
UPDATE secrets
SET hash = ?9, expires_at = ?10
WHERE ` + codeSecretConditions + `
  AND id IN (SELECT g.id ` + codeGrantConditions + `
               AND (?8 IS NULL OR g.resource = ?8))
` + exchangedReturning + grantScopeReturning + exchangedReturningRest

// diagnoseCodeQuery runs after rotateCodeQuery in the same batch. A row means the
// code is live and right and only the resource differs.
const diagnoseCodeQuery = `
SELECT (?8 IS NULL OR g.resource = ?8) AS resource_ok, 1 AS scope_ok, g.resource AS resource
` + codeGrantConditions + `
  AND g.id IN (SELECT id FROM secrets WHERE ` + codeSecretConditions + `)`

//nolint:gosec // SQL naming the hash column of the secrets table, not a credential
const refreshSecretConditions = `hash = ?1 AND kind = ?2
  AND (revoked_at IS NULL OR revoked_at > ?3) AND expires_at > ?3`

// refreshGrantConditions require the presented client and an unrevoked account
// and agent, but not the redirect URI or PKCE challenge.
const refreshGrantConditions = `FROM oauth_grants_v4 g
             JOIN users u ON u.id = g.user_id AND u.revoked_at IS NULL
             LEFT JOIN agents a ON a.id = g.agent_id
             WHERE g.client_id = ?4
               AND ` + agentLiveOrAbsent

// rotateRefreshQuery is rotateCodeQuery's rotation keyed on the refresh token's
// hash. It also requires the asked scope to be within the grant's and the
// resource to be the grant's, so a correctable request does not spend the token
// (diagnoseRefreshQuery tells which). Its first six arguments are shared with
// diagnoseRefreshQuery.
const rotateRefreshQuery = `
UPDATE secrets
SET hash = ?8, expires_at = ?9
WHERE ` + refreshSecretConditions + `
  AND id IN (SELECT g.id ` + refreshGrantConditions + `
               AND ` + scopeWithinGrant + `
               AND (?6 IS NULL OR g.resource = ?6))
` + exchangedReturning + `COALESCE(?7, (SELECT g.scope FROM oauth_grants_v4 g WHERE g.id = secrets.id)) AS scope` +
	exchangedReturningRest

// diagnoseRefreshQuery is diagnoseCodeQuery for a refresh.
const diagnoseRefreshQuery = `
SELECT (?6 IS NULL OR g.resource = ?6) AS resource_ok, ` + scopeWithinGrant + ` AS scope_ok, g.resource AS resource
` + refreshGrantConditions + `
  AND g.id IN (SELECT id FROM secrets WHERE ` + refreshSecretConditions + `)`

// replaceAccessQuery replaces the access token of the grant just rotated, found by
// the new refresh hash that only the rotation can have written, clearing any
// revocation.
const replaceAccessQuery = `
UPDATE secrets
SET hash = ?1, expires_at = ?2, revoked_at = NULL, created_at = ?3
WHERE kind = ?4
  AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t
             JOIN secrets g ON g.id = t.grant_id AND g.kind = ?5 AND g.hash = ?6
             WHERE t.exchanged = 0)`

// replaceAccessScopeQuery sets the scope of the access token just replaced.
const replaceAccessScopeQuery = `
UPDATE oauth_access_tokens_v4
SET scope = COALESCE(?1, (SELECT g.scope FROM oauth_grants_v4 g WHERE g.id = oauth_access_tokens_v4.grant_id))
WHERE exchanged = 0
  AND grant_id IN (SELECT s.id FROM secrets s WHERE s.kind = ?2 AND s.hash = ?3)`

// insertAccessSecretQuery writes the secret of a grant's first access token, only
// if the rotation matched and the grant has none yet.
//
//nolint:gosec // SQL naming the secrets table, not a credential
const insertAccessSecretQuery = `
INSERT INTO secrets (id, kind, hash, expires_at, created_at)
SELECT ?1, ?2, ?3, ?4, ?5
WHERE EXISTS (SELECT 1 FROM secrets g WHERE g.hash = ?6 AND g.kind = ?7)
  AND NOT EXISTS (SELECT 1 FROM oauth_access_tokens_v4 t
                  JOIN secrets g ON g.id = t.grant_id AND g.kind = ?7 AND g.hash = ?6
                  WHERE t.exchanged = 0)`

// insertAccessRowQuery writes the access token's row after its secret, as the
// grant's primary token (exchanged = 0; oauth_access_primary allows one).
const insertAccessRowQuery = `
INSERT INTO oauth_access_tokens_v4 (id, kind, grant_id, scope, resource, exchanged)
SELECT ?1, ?2, g.id, COALESCE(?5, og.scope), og.resource, 0
FROM secrets g
JOIN oauth_grants_v4 og ON og.id = g.id
WHERE g.hash = ?3 AND g.kind = ?4
  AND EXISTS (SELECT 1 FROM secrets x WHERE x.id = ?1 AND x.kind = ?2)`

// accessStatements follow a rotation in its batch and match nothing when it
// matched nothing. scope is nil for the grant's own.
func accessStatements(tokens NewTokens, scope any, now time.Time) []Statement {
	unix := now.Unix()

	return []Statement{
		{Query: replaceAccessQuery, Args: []any{
			tokens.AccessHash, tokens.AccessExpiresAt.Unix(), unix, KindOAuthAccess, KindOAuthGrant, tokens.RefreshHash,
		}},
		{Query: replaceAccessScopeQuery, Args: []any{scope, KindOAuthGrant, tokens.RefreshHash}},
		{Query: insertAccessSecretQuery, Args: []any{
			tokens.AccessID, KindOAuthAccess, tokens.AccessHash, tokens.AccessExpiresAt.Unix(), unix,
			tokens.RefreshHash, KindOAuthGrant,
		}},
		{Query: insertAccessRowQuery, Args: []any{
			tokens.AccessID, KindOAuthAccess, tokens.RefreshHash, KindOAuthGrant, scope,
		}},
	}
}

// supersededGrants selects the same user's grants for the same client and
// resource consented before the exchanged one. ?4 is the JSON array of the
// resources' identifier classes, each an array of the identifiers of one resource:
// two grants are for the same resource when both of their identifiers are in one
// class. Order is by id (a UUIDv7 made at consent), best effort across isolates.
// See docs/oauth_design.md.
const supersededGrants = `SELECT g.id FROM oauth_grants_v4 g
             JOIN oauth_grants_v4 ng ON ng.user_id = g.user_id AND ng.client_id = g.client_id
                                 AND g.id < ng.id
             JOIN secrets ns ON ns.id = ng.id AND ns.kind = ?2 AND ns.hash = ?1
             WHERE EXISTS (SELECT 1 FROM json_each(?4) c
                           WHERE g.resource IN (SELECT m.value FROM json_each(c.value) m)
                             AND ng.resource IN (SELECT m.value FROM json_each(c.value) m))`

// supersedeGrantQuery revokes the secrets of the superseded grants; it matches
// only when the rotation did.
const supersedeGrantQuery = `
UPDATE secrets
SET revoked_at = ?3
WHERE (revoked_at IS NULL OR revoked_at > ?3)
  AND id IN (` + supersededGrants + `)`

// supersedeAccessQuery revokes the access tokens of the same grants.
const supersedeAccessQuery = `
UPDATE secrets
SET revoked_at = ?3
WHERE (revoked_at IS NULL OR revoked_at > ?3)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t
             WHERE t.grant_id IN (` + supersededGrants + `))`

// supersedeStatements end the grants a code exchange supersedes. A refresh
// supersedes nothing.
func supersedeStatements(tokens NewTokens, now time.Time, classes [][]input.ResourceID) []Statement {
	args := []any{tokens.RefreshHash, KindOAuthGrant, now.Unix(), classesJSON(classes)}

	return []Statement{
		{Query: supersedeGrantQuery, Args: args},
		{Query: supersedeAccessQuery, Args: slices.Clone(args)},
	}
}

// CodeExchange is an authorization code presented at the token endpoint.
type CodeExchange struct {
	Code input.AuthorizationCode

	// Grants must have been approved for exactly this client, redirect URI and PKCE
	// verifier.
	ClientID    input.ClientID
	RedirectURI input.RedirectURI
	Verifier    input.CodeVerifier

	// Resource, when set, must be the grant's or the exchange is ErrInvalidTarget.
	Resource *input.ResourceID

	// CodeLifetime is how long after consent the code can be exchanged; zero refuses
	// every code.
	CodeLifetime time.Duration

	// Resources groups every identifier of the deployment by the resource it names,
	// so that grants for two identifiers of one resource supersede each other.
	Resources [][]input.ResourceID

	Tokens NewTokens

	// Audit is the sign-in's event. Its UserID and TargetID are read from the
	// grant in the write, so the caller leaves them empty.
	Audit Audit
}

// ExchangeCode exchanges an authorization code for the grant's first refresh and
// access tokens, superseding the user's older grants for the client and resource,
// in one batch (docs/oauth_design.md). It returns ErrInvalidGrant or
// ErrInvalidTarget with nothing written; a code is single use.
func (s *Store) ExchangeCode(ctx context.Context, exchange CodeExchange, now time.Time) (Exchanged, error) {
	o := op{failed: CodeOAuthExchangeFailed, rejected: CodeOAuthExchangeRejected, description: tokensDescription}

	tokens := exchange.Tokens

	conditions := []any{
		exchange.Code.Hash(), KindOAuthGrant, now.Unix(), exchange.ClientID.String(), exchange.RedirectURI.String(),
		exchange.Verifier.Challenge().String(), int64(exchange.CodeLifetime / time.Second), resourceArg(exchange.Resource),
	}

	// The event names the account and grant from the grant whose secret now holds the new refresh hash, a value
	// only this exchange's rotation can have written, so it is recorded only if the code was spent.
	rotating := append(slices.Clone(conditions), tokens.RefreshHash, tokens.RefreshExpiresAt.Unix())
	rotate := Write(rotateCodeQuery, rotating...).
		AuditedFrom(exchange.Audit, now, grantOfRefresh, tokens.RefreshHash, KindOAuthGrant)
	diagnose := Read(diagnoseCodeQuery, conditions...)

	return s.rotate(ctx, o, rotationOf{
		rotate: rotate, diagnose: diagnose, scope: nil, after: supersedeStatements(tokens, now, exchange.Resources),
	}, tokens, now, requestedResource(exchange.Resource))
}

// requestedResource is the resource a request named, for the log; "" when it named none.
func requestedResource(target *input.ResourceID) string {
	if target == nil {
		return ""
	}

	return target.String()
}

func resourceArg(target *input.ResourceID) any {
	if target == nil {
		return nil
	}

	return target.String()
}

// RefreshExchange is a refresh token presented at the token endpoint.
type RefreshExchange struct {
	Token    input.RefreshToken
	ClientID input.ClientID

	// Scope, when set, must be within the grant's or the refresh is ErrInvalidScope;
	// when nil the access token carries the grant's scope.
	Scope *input.OAuthScopes

	// Resource, when set, must be the grant's or the refresh is ErrInvalidTarget.
	Resource *input.ResourceID

	Tokens NewTokens
}

// Refresh exchanges a refresh token for the grant's next refresh and access
// tokens, replacing the access token in place. It returns ErrInvalidGrant,
// ErrInvalidScope or ErrInvalidTarget with nothing written and the token still
// good.
func (s *Store) Refresh(ctx context.Context, exchange RefreshExchange, now time.Time) (Exchanged, error) {
	o := op{failed: CodeOAuthRefreshFailed, rejected: CodeOAuthRefreshRejected, description: tokensDescription}

	tokens := exchange.Tokens

	names, scope := scopeArgs(exchange.Scope)
	conditions := []any{
		exchange.Token.Hash(), KindOAuthGrant, now.Unix(), exchange.ClientID.String(), names, resourceArg(exchange.Resource),
	}

	rotate := Statement{Query: rotateRefreshQuery, Args: append(slices.Clone(conditions),
		scope, tokens.RefreshHash, tokens.RefreshExpiresAt.Unix())}
	diagnose := Statement{Query: diagnoseRefreshQuery, Args: conditions}

	return s.rotate(ctx, o, rotationOf{rotate: rotate, diagnose: diagnose, scope: scope, after: nil}, tokens, now,
		requestedResource(exchange.Resource))
}

// scopeArgs are a requested scope's names as a JSON array and its text; with no
// scope they are "[]" and NULL.
func scopeArgs(scope *input.OAuthScopes) (string, any) {
	if scope == nil {
		return "[]", nil
	}

	names, err := json.Marshal(scope.Names())
	// coverage:ignore: marshalling a slice of strings cannot fail
	if err != nil {
		panic("store: scope names: " + err.Error())
	}

	return string(names), scope.String()
}

type rotationOf struct {
	rotate   Statement
	diagnose Statement
	scope    any

	// after run only if the rotation matched.
	after []Statement
}

// rotate runs a rotation, its diagnosis and the access token statements as one
// batch, and reads the grant off the rotation's row.
func (s *Store) rotate(
	ctx context.Context, o op, r rotationOf, tokens NewTokens, now time.Time, requested string,
) (Exchanged, error) {
	statements := append([]Statement{r.rotate, r.diagnose}, accessStatements(tokens, r.scope, now)...)
	statements = append(statements, r.after...)

	results, err := s.run(ctx, o, statements...)
	if err != nil {
		return Exchanged{}, rejectGrantConflict(o, err)
	}

	exchanged, err := one(results[0].Rows, o, readExchanged)
	if !errors.Is(err, ErrNotFound) {
		return exchanged, err
	}

	why, found, err := findRow(results[1].Rows, o, readDiagnosis)
	if err != nil {
		return Exchanged{}, err
	}

	return Exchanged{}, why.refusal(found, requested)
}

type diagnosis struct {
	resourceOK bool
	scopeOK    bool

	// resource is the grant's, for the log of a refusal.
	resource string
}

func readDiagnosis(r *row) diagnosis {
	return diagnosis{resourceOK: r.boolean(), scopeOK: r.boolean(), resource: r.text()}
}

// refusal is the error of a rotation that matched nothing; found is whether the
// diagnosis found the live grant, and requested the resource the request named.
func (d diagnosis) refusal(found bool, requested string) error {
	switch {
	case found && !d.resourceOK:
		return TargetMismatchError{Requested: requested, Granted: d.resource}
	case found && !d.scopeOK:
		return ErrInvalidScope
	default:
		return ErrInvalidGrant
	}
}

// liveAccessTokenConditions decide whether an access token is live apart from its
// audience, shared by the reads and insertExchangedTokenQuery so none can
// disagree on "live". The audience is always the token's own t.resource, never
// the grant's. See docs/oauth_design.md.
const liveAccessTokenConditions = `FROM secrets s
JOIN oauth_access_tokens_v4 t ON t.id = s.id AND t.kind = s.kind
JOIN oauth_grants_v4 g ON g.id = t.grant_id
JOIN secrets gs ON gs.id = g.id AND gs.kind = g.kind
JOIN users u ON u.id = g.user_id
LEFT JOIN agents a ON a.id = g.agent_id
WHERE s.hash = ?1
  AND s.kind = ?2
  AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3
  AND gs.kind = ?5
  AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3
  AND u.revoked_at IS NULL
  AND ` + agentLiveOrAbsent

// tokenForAnyOf requires the token's own resource to be one of the identifiers of
// one resource: ?4 is a JSON array of them.
//
//nolint:gosec // SQL naming the token's resource column, not a credential
const tokenForAnyOf = `
  AND t.resource IN (SELECT j.value FROM json_each(?4) j)`

// introspectQuery reads an access token live for one of the identifiers of the
// resource the CALLER is, as derived by the feature and never taken from the
// request.
const introspectQuery = `
SELECT g.user_id AS user_id, g.agent_id AS agent_id, g.client_id AS client_id,
       t.resource AS resource, t.scope AS scope, a.scopes AS agent_scopes,
       a.app_scopes AS agent_app_scopes,
       s.created_at AS issued_at, s.expires_at AS expires_at, u.org_id AS org_id,
       u.role AS role, ` + userOrgAdminExpr + ` AS org_admin
` + liveAccessTokenConditions + tokenForAnyOf

// ActiveAccessToken is an access token that may be used, with what it was granted.
type ActiveAccessToken struct {
	// AgentID is empty for a grant the user holds.
	UserID  string
	AgentID string

	ClientID string
	Resource string
	Scope    string

	// AgentScopes is the agent's scope list as stored now; "" means no agent narrows
	// it, so AgentID says which.
	AgentScopes string

	// AgentAppScopes is the agent's app scope list as stored now, read by
	// audience.ReadAppScopes.
	AgentAppScopes audience.AppScopes

	IssuedAt  time.Time
	ExpiresAt time.Time

	OrgID string

	// Role is the account's current platform role, and OrgAdmin whether it
	// administers OrgID.
	Role     string
	OrgAdmin bool
}

// IntrospectAccessToken reads the access token if it is live at now for exactly
// one of these identifiers of one resource. It reports false for any unusable
// token without saying why.
func (s *Store) IntrospectAccessToken(
	ctx context.Context, token input.AccessToken, identifiers []input.ResourceID, now time.Time,
) (ActiveAccessToken, bool, error) {
	o := op{failed: CodeOAuthIntrospectFailed, rejected: CodeOAuthIntrospectRejected, description: tokensDescription}

	return find(ctx, s, o,
		Statement{Query: introspectQuery, Args: []any{
			token.Hash(), KindOAuthAccess, now.Unix(), identifiersJSON(identifiers), KindOAuthGrant,
		}},
		func(r *row) ActiveAccessToken {
			return ActiveAccessToken{
				UserID: r.text(), AgentID: r.optString(), ClientID: r.text(), Resource: r.text(),
				Scope: r.text(), AgentScopes: r.optString(), AgentAppScopes: audience.ReadAppScopes(r.optString()),
				IssuedAt: r.timestamp(), ExpiresAt: r.timestamp(), OrgID: r.text(),
				Role: r.text(), OrgAdmin: r.boolean(),
			}
		})
}

// classesJSON is classes as a JSON array of arrays of text, for json_each.
func classesJSON(classes [][]input.ResourceID) string {
	groups := make([][]string, len(classes))
	for i, class := range classes {
		groups[i] = make([]string, len(class))
		for j, id := range class {
			groups[i][j] = id.String()
		}
	}

	encoded, err := json.Marshal(groups)
	// coverage:ignore: marshalling a slice of slices of strings cannot fail
	if err != nil {
		panic("store: resource classes: " + err.Error())
	}

	return string(encoded)
}

// identifiersJSON is identifiers as a JSON array of their text, for json_each.
func identifiersJSON(identifiers []input.ResourceID) string {
	names := make([]string, len(identifiers))
	for i, id := range identifiers {
		names[i] = id.String()
	}

	encoded, err := json.Marshal(names)
	// coverage:ignore: marshalling a slice of strings cannot fail
	if err != nil {
		panic("store: resource identifiers: " + err.Error())
	}

	return string(encoded)
}

// resolveAPIAccessTokenQuery reads an access token as a credential of authsu's own
// API: every condition of introspectQuery, with the token's own resource one of
// the Auth resource's identifiers (?4). A token for another audience has no row,
// as if unknown.
const resolveAPIAccessTokenQuery = `
SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id,
       g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope,
       a.sandbox_id AS sandbox_id, (g.held_by = 'user') AS held_by_user,
       ` + userOrgAdminExpr + ` AS org_admin
` + liveAccessTokenConditions + tokenForAnyOf

// ActiveOAuthAccess is an OAuth access token that may be used at authsu's own API,
// every field read now.
type ActiveOAuthAccess struct {
	ID string

	UserID string
	Role   string

	ExpiresAt time.Time

	OrgID string

	// AgentID and AgentScopes are empty for a grant the user holds.
	AgentID     string
	AgentScopes string

	// Scope is the access token's own scope, space-delimited.
	Scope string

	// SandboxID is read, not assumed, so a sandboxed agent's grant would stay
	// confined were the condition ever relaxed.
	SandboxID string

	// HeldByUser is whether the user holds the grant and no agent does.
	HeldByUser bool

	// OrgAdmin reports whether the account administers OrgID.
	OrgAdmin bool
}

// ResolveAPIAccessToken reads the access token as a credential of authsu's own API
// if it is live at now and for one of the identifiers of the Auth resource. It
// reports false for any unusable token without saying why.
func (s *Store) ResolveAPIAccessToken(
	ctx context.Context, token input.AccessToken, auth []input.ResourceID, now time.Time,
) (ActiveOAuthAccess, bool, error) {
	o := op{failed: CodeSessionVerifyFailed, rejected: CodeSessionVerifyRejected, description: sessionsDescription}

	return find(ctx, s, o,
		Statement{Query: resolveAPIAccessTokenQuery, Args: []any{
			token.Hash(), KindOAuthAccess, now.Unix(), identifiersJSON(auth), KindOAuthGrant,
		}},
		readActiveOAuthAccess)
}

func readActiveOAuthAccess(r *row) ActiveOAuthAccess {
	grant := ActiveOAuthAccess{
		ID: r.text(), UserID: r.text(), Role: r.text(), ExpiresAt: r.timestamp(), OrgID: r.text(),
		AgentID: r.optString(), AgentScopes: r.optString(), Scope: r.text(), SandboxID: "", HeldByUser: false,
		OrgAdmin: false,
	}

	if sandbox := r.optText(); sandbox != nil {
		grant.SandboxID = *sandbox
	}

	grant.HeldByUser = r.boolean()
	grant.OrgAdmin = r.boolean()

	return grant
}

// resolveAccessTokenQuery is resolveAPIAccessTokenQuery without the audience
// condition, for UserInfo. ?4 is bound NULL to keep the shared numbering.
const resolveAccessTokenQuery = `
SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id,
       g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope,
       a.sandbox_id AS sandbox_id, (g.held_by = 'user') AS held_by_user,
       ` + userOrgAdminExpr + ` AS org_admin
` + liveAccessTokenConditions + tokenForAnyResource

//nolint:gosec // SQL naming the token's resource column, not a credential
const tokenForAnyResource = `
  AND (?4 IS NULL OR t.resource = ?4)`

// ResolveAccessToken reads the access token if it is live at now for whichever
// resource it was issued. Only UserInfo may rely on it: it has no audience check.
func (s *Store) ResolveAccessToken(
	ctx context.Context, token input.AccessToken, now time.Time,
) (ActiveOAuthAccess, bool, error) {
	o := op{failed: CodeSessionVerifyFailed, rejected: CodeSessionVerifyRejected, description: sessionsDescription}

	return find(ctx, s, o,
		Statement{Query: resolveAccessTokenQuery, Args: []any{
			token.Hash(), KindOAuthAccess, now.Unix(), nil, KindOAuthGrant,
		}},
		readActiveOAuthAccess)
}

// revokeRefreshTokenQuery revokes the grant a refresh token names, for the client
// it was issued to. An unknown or foreign token matches nothing, which is not an
// error.
const revokeRefreshTokenQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE hash = ?2 AND kind = ?3
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT g.id FROM oauth_grants_v4 g WHERE g.client_id = ?4)`

// revokeRefreshAccessQuery revokes the grant's access token under the same
// conditions.
const revokeRefreshAccessQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t
             JOIN oauth_grants_v4 g ON g.id = t.grant_id
             JOIN secrets gs ON gs.id = g.id AND gs.kind = ?4
             WHERE gs.hash = ?2 AND g.client_id = ?3)`

// grantOfRefresh selects the account, agent and grant whose secret holds the refresh token with the hash, as the
// user_id, agent_id and target_id of an event. Its parameters are the hash then the grant's kind.
const grantOfRefresh = `SELECT g.user_id AS user_id, g.agent_id AS agent_id, g.id AS target_id
FROM oauth_grants_v4 g JOIN secrets gs ON gs.id = g.id AND gs.kind = ?2 AND gs.hash = ?1`

// grantOfAccessToken is grantOfRefresh for an access token, which names its grant through its own row; the
// event's target is the token. Its parameters are the hash then the access token's kind.
//
//nolint:gosec // SQL naming the hash column of the secrets table, not a credential
const grantOfAccessToken = `SELECT g.user_id AS user_id, g.agent_id AS agent_id, t.id AS target_id
FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id
JOIN secrets ts ON ts.id = t.id AND ts.kind = ?2 AND ts.hash = ?1`

// RevokeRefreshToken revokes the grant the refresh token belongs to, and its
// access token, if it is the client's. An unusable token is not an error.
func (s *Store) RevokeRefreshToken(
	ctx context.Context, token input.RefreshToken, client input.ClientID, now time.Time, audit Audit,
) error {
	o := op{failed: CodeOAuthRevokeFailed, rejected: CodeOAuthRevokeRejected, description: tokensDescription}

	_, err := s.run(ctx, o,
		Write(revokeRefreshTokenQuery, now.Unix(), token.Hash(), KindOAuthGrant, client.String()).
			AuditedFrom(audit, now, grantOfRefresh, token.Hash(), KindOAuthGrant),
		Write(revokeRefreshAccessQuery, now.Unix(), token.Hash(), client.String(), KindOAuthGrant),
	)

	return rejectGrantConflict(o, err)
}

// revokeAccessTokenQuery revokes the access token's own secret for the client it
// was issued to; the grant and its refresh token stay.
const revokeAccessTokenQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE hash = ?2 AND kind = ?3
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t
             JOIN oauth_grants_v4 g ON g.id = t.grant_id
             WHERE g.client_id = ?4)`

// RevokeAccessToken revokes only the access token, if it was issued to the client.
// An unusable token is not an error.
func (s *Store) RevokeAccessToken(
	ctx context.Context, token input.AccessToken, client input.ClientID, now time.Time, audit Audit,
) error {
	o := op{failed: CodeOAuthRevokeFailed, rejected: CodeOAuthRevokeRejected, description: tokensDescription}

	_, err := s.run(ctx, o,
		Write(revokeAccessTokenQuery, now.Unix(), token.Hash(), KindOAuthAccess, client.String()).
			AuditedFrom(audit, now, grantOfAccessToken, token.Hash(), KindOAuthAccess),
	)

	return rejectGrantConflict(o, err)
}

// Error codes, stable for clients.
//
//nolint:gosec // names of the operation's errors, not credentials
const (
	CodeOAuthExchangeTokenFailed   = "oauth_exchange_token_failed"
	CodeOAuthExchangeTokenRejected = "oauth_exchange_token_rejected"
)

// ErrSubjectInactive means the subject token is not a live access token to
// exchange. Nothing was written.
var ErrSubjectInactive = errors.New("the subject token is not a live access token to exchange")

// exchangedSubjectConditions make a live access token a subject of a token
// exchange: the grant's primary token (so exchanged tokens cannot be chained) and
// for one of the identifiers of the subject resource, the JSON array ?4.
const exchangedSubjectConditions = tokenForAnyOf + `
  AND t.exchanged = 0`

// insertExchangedTokenQuery writes the issued token's row. grant_id is a subselect
// that is NULL when the subject is not acceptable, so the NOT NULL failure rolls
// the preceding secret back instead of committing a secret with no token.
// See docs/oauth_design.md.
const insertExchangedTokenQuery = `
INSERT INTO oauth_access_tokens_v4 (id, kind, scope, grant_id, resource, exchanged)
VALUES (?6, ?7, ?9,
        (SELECT g.id ` + liveAccessTokenConditions + exchangedSubjectConditions + `),
        ?8, 1)`

// ExchangedToken is the access token a token exchange issues, of the subject's
// grant and for another resource. It is not replaced and has no refresh token.
type ExchangedToken struct {
	// Subject must be the grant's primary token and for SubjectResource.
	Subject input.AccessToken

	// SubjectResource is the identifiers of the resource the subject must be for (any
	// one of them), Resource the one the issued token is for. They are never the
	// same resource.
	SubjectResource []input.ResourceID
	Resource        input.ResourceID

	ID    string
	Scope input.ExchangeScopes

	// ExpiresAt is when the token stops working; CreatedAt is the instant "live" is
	// judged at.
	Hash      []byte
	ExpiresAt time.Time
	CreatedAt time.Time
}

// CreateExchangedToken writes the issued token's secret then its row, as one
// batch. It returns ErrSubjectInactive when the subject is not acceptable.
func (s *Store) CreateExchangedToken(ctx context.Context, token ExchangedToken) error {
	o := op{
		failed: CodeOAuthExchangeTokenFailed, rejected: CodeOAuthExchangeTokenRejected, description: tokensDescription,
	}

	created := token.CreatedAt.Unix()

	_, err := s.run(ctx, o,
		insertSecret(token.ID, KindOAuthAccess, token.Hash, token.ExpiresAt.Unix(), created),
		Statement{Query: insertExchangedTokenQuery, Args: []any{
			token.Subject.Hash(), KindOAuthAccess, created, identifiersJSON(token.SubjectResource), KindOAuthGrant,
			token.ID, KindOAuthAccess, token.Resource.String(), token.Scope.String(),
		}},
	)

	if errors.Is(err, ErrConflict) && failedOn(err, exchangedTokenGrantColumn) {
		return fmt.Errorf("%w: %w", ErrSubjectInactive, err)
	}

	return rejectGrantConflict(o, err)
}

//nolint:gosec // the name of a column, not a credential
const exchangedTokenGrantColumn = "oauth_access_tokens_v4.grant_id"
