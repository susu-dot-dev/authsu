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

// Error codes of the OAuth token operations. They are stable: clients and
// dashboards may match on them.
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

// tokensDescription is the client-safe text of every OAuth token operation's
// Unavailable error.
const tokensDescription = "tokens are temporarily unavailable"

// The refusals of ExchangeCode and Refresh. Each is the rotation's own reason
// for writing nothing, and none is a failure of the service. The feature maps
// each to its OAuth error code.
var (
	// ErrInvalidGrant is what ExchangeCode and Refresh report when nothing
	// matched: the token is unknown, is of another kind, was already exchanged,
	// has expired or was revoked, belongs to another client or (for a code) was
	// bound to another redirect URI or PKCE challenge or is older than its life,
	// or its account or agent is revoked. The write cannot tell which and the
	// answer must not, so the feature maps it to invalid_grant (RFC 6749 section
	// 5.2). Nothing was written.
	ErrInvalidGrant = errors.New("no live grant matches the presented token")

	// ErrInvalidScope means the token was live and was the client's, and the
	// scope asked for names something the grant does not hold (RFC 6749 section
	// 6: a refresh must not widen it). Nothing was written, and in particular the
	// refresh token was not spent, so the client can ask again.
	ErrInvalidScope = errors.New("the requested scope is not within the grant's scope")

	// ErrInvalidTarget means the token was live and was the client's, and the
	// resource asked for is not the grant's (RFC 8707 section 2.2). Nothing was
	// written: the token was not spent.
	ErrInvalidTarget = errors.New("the requested resource is not the grant's resource")
)

// NewTokens is what a grant is rotated to at an exchange or a refresh. The
// caller has already issued the tokens (auth.IssueRefreshToken and
// auth.IssueAccessToken): the store only records their hashes.
type NewTokens struct {
	// RefreshHash is the SHA-256 of the new refresh token (32 bytes), which
	// replaces the hash of the code or the previous refresh token under the
	// grant's id. RefreshExpiresAt is when it stops working.
	RefreshHash      []byte
	RefreshExpiresAt time.Time

	// AccessID is the id of the access token's secret, used only the first time
	// the grant gets one: later the secret it already has is replaced in place
	// and this id is ignored. AccessHash is the SHA-256 of the new access token
	// (32 bytes) and AccessExpiresAt is when it stops working.
	AccessID        string
	AccessHash      []byte
	AccessExpiresAt time.Time
}

// Exchanged is what an exchange or a refresh learned of the grant it rotated,
// as the rotation left it: what the token response and the ID token need.
type Exchanged struct {
	// UserID is the grant's subject and AgentID the agent that holds it, which
	// is empty for a grant the user holds (a trusted client's).
	UserID  string
	AgentID string

	// ClientID is the grant's client and Resource the resource server it is for.
	ClientID string
	Resource string

	// Scope is the scope of the access token the rotation issued,
	// space-delimited, as input.OAuthScopes stores them: the grant's own at an
	// exchange, and at a refresh the subset that was asked for or, when none was,
	// the grant's. Whether openid is among them is for the caller to read off
	// Scope.
	Scope string

	// Nonce is the OpenID Connect nonce the client sent at authorization, or nil.
	Nonce *string

	// AuthTime is when the user signed in: the approving session's creation,
	// recorded on the grant at consent.
	AuthTime time.Time

	// Profile is the subject's users.profile as stored, the JSON text of an
	// object, read in the same statement as the rotation. It is for the ID token
	// of a grant that asked for openid, and the caller decides whether any of it
	// goes there.
	Profile string

	// OrgID is the standard organization the subject belongs to (users.org_id),
	// read in the same statement as the rotation. It is for the ID token's oid
	// claim.
	OrgID string
}

// readExchanged reads the row an exchange returns, in the order its statement
// names the columns: user_id, agent_id, client_id, resource, scope, nonce,
// auth_time, profile, org_id.
func readExchanged(r *row) Exchanged {
	// Struct fields are evaluated in order, which is the column order.
	return Exchanged{
		UserID: r.text(), AgentID: r.optString(), ClientID: r.text(), Resource: r.text(),
		Scope: r.text(), Nonce: r.optText(), AuthTime: r.timestamp(), Profile: r.text(), OrgID: r.text(),
	}
}

// exchangedReturning is the RETURNING clause of both rotations, up to the scope:
// the columns readExchanged reads. RETURNING may name only the table the UPDATE
// changes, so the grant's columns are scalar subselects on the secret's id, which
// is the grant's: the row comes back as the statement left it, in the same
// instant. The scope, which is the access token's and not always the grant's, is
// each rotation's own (codeReturning, refreshReturning), between the resource and
// the nonce.
const exchangedReturning = `RETURNING
  (SELECT g.user_id FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS user_id,
  (SELECT g.agent_id FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS agent_id,
  (SELECT g.client_id FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS client_id,
  (SELECT g.resource FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS resource,
  `

// exchangedReturningRest is the rest of the RETURNING clause, after the scope.
const exchangedReturningRest = `,
  (SELECT g.nonce FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS nonce,
  (SELECT g.auth_time FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS auth_time,
  (SELECT u.profile FROM oauth_grants_v3 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS profile,
  (SELECT u.org_id FROM oauth_grants_v3 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS org_id`

// grantScopeReturning is the scope an exchange returns when it is not narrowed:
// the grant's.
const grantScopeReturning = `(SELECT g.scope FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS scope`

// scopeWithinGrant is the condition that every name of the JSON array bound to
// the placeholder is one of the grant's scope names. The grant's scope is a
// space-delimited list of names that contain no space, so a name is within it
// when it is found between two delimiters, and a name that is only part of
// another (mcp:read in mcp:readwrite) is not. An empty array is within every
// grant. It is a condition of the rotation and not a read before it: see
// rotateRefreshQuery. Its alias g is the grant. json_each is part of the JSON
// functions D1 supports.
//
// The placeholder is the number written in the text below, and no other query
// may reuse the fragment with another numbering.
const scopeWithinGrant = `NOT EXISTS (SELECT 1 FROM json_each(?5) j
                    WHERE instr(' ' || g.scope || ' ', ' ' || j.value || ' ') = 0)`

// agentLiveOrAbsent is the condition on the agent of a grant, over the aliases g
// (the grant) and a (the agent, joined on the left): the grant has no agent, which
// is a grant the user holds and has no agent to have been revoked, or its agent
// is not revoked and is in no sandbox. A grant's agent_id is a foreign key, so
// when it is not NULL the agent exists and the left join found it: a is never
// NULL then, and the condition cannot be satisfied by an agent that is missing.
const agentLiveOrAbsent = `(g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL))`

// codeSecretConditions are the conditions on the grant's secret for the exchange
// of a code: the hash is the code's and it is a grant's secret (a hash is of the
// whole token, prefix included, so a refresh token's, an access token's or a
// key's is never equal to a code's, and the tag is part of the match); it is
// active; and the code is younger than its life. The secret's creation time is
// the consent's, and is not changed by the rotation, so "younger than its life" is
// judged on the one instant the code was issued. The expiry is not the code's
// (it is the row's retention: see NewGrant.RetainUntil).
//
// Arguments: ?1 the code's hash, ?2 the grant kind, ?3 now, ?7 the code's life in
// seconds. The text has no table alias: it is used inside a subselect of secrets
// and in the UPDATE of it.
//
//nolint:gosec // SQL naming the hash column of the secrets table, not a credential
const codeSecretConditions = `hash = ?1 AND kind = ?2
  AND (revoked_at IS NULL OR revoked_at > ?3) AND expires_at > ?3
  AND created_at + ?7 > ?3`

// codeGrantConditions are the conditions on the grant of the exchange of a code,
// over the alias g: the account is not revoked and, when an agent holds the
// grant, the agent is not revoked and is in no sandbox (as introspectQuery:
// consent never attaches an agent of a sandbox to a grant, and one that somehow
// did is refused here and not trusted). A grant the user holds has no agent
// (agent_id IS NULL, a trusted client's) and so has none to be revoked: it is
// live while the account is, and the agent is joined on the left. It is the
// presented client's, approved for the presented redirect URI and for the PKCE
// challenge of the presented verifier. Arguments: ?4 client_id, ?5
// redirect_uri, ?6 code_challenge.
const codeGrantConditions = `FROM oauth_grants_v3 g
             JOIN users u ON u.id = g.user_id AND u.revoked_at IS NULL
             LEFT JOIN agents a ON a.id = g.agent_id
             WHERE g.client_id = ?4 AND g.redirect_uri = ?5 AND g.code_challenge = ?6
               AND ` + agentLiveOrAbsent

// rotateCodeQuery is the exchange of an authorization code: it rotates the
// grant's secret in place, from the code's hash to the first refresh token's,
// and gives the new token's expiry, in one UPDATE whose conditions are all in
// its WHERE. D1 has no interactive transaction, so nothing is read before it:
// two exchanges of one code are two batches that run one after the other, and
// the second finds the hash already replaced and matches nothing, so exactly one
// of them succeeds.
//
// The secret is rotated only if every one of these holds, at the same instant
// (codeSecretConditions, codeGrantConditions):
//
//   - its hash is the presented code's, and it is a grant's secret;
//   - it is active, and the code is younger than its life (60 seconds from
//     consent: judged from the secret's creation time, because the secret's expiry
//     is the retention of the consent guard, ten minutes);
//   - the grant is the presented client's, and was approved for the presented
//     redirect URI and for the PKCE challenge of the presented verifier. The
//     challenge is computed in Go and compared here, so a wrong verifier
//     rotates nothing, and the code stays good for the client that holds the
//     right one (RFC 7636);
//   - when the request named a resource (RFC 8707), it is the grant's, by exact
//     comparison;
//   - the account is not revoked and the agent that holds the grant is not
//     revoked.
//
// RETURNING gives the grant as the statement left it, so the outcome and the
// row are the same instant: no row means nothing matched, and nothing else of
// the batch (the access token's and supersession statements) took effect. The
// statements after it find their grant by the new refresh hash, which only this
// UPDATE can have written. Nothing is read again afterwards. The access token of a code exchange
// carries the grant's whole scope.
//
// The previous hash is not kept, and a code presented again does not revoke
// what its first exchange issued, though RFC 6749 section 4.1.2 says it
// SHOULD: the secret no longer holds anything to recognise it by, so the second
// attempt is indistinguishable from an unknown code. docs/secrets_design.md
// ("Rotation is once only") chose that over keeping history.
//
// Arguments, by number: ?1 the code's hash, ?2 the grant kind, ?3 now (unix
// seconds), ?4 client_id, ?5 redirect_uri, ?6 code_challenge, ?7 the code's life
// (seconds), ?8 the resource the request named (NULL for none), ?9 the new
// refresh hash, ?10 its expiry (unix seconds). The conditions are the first
// eight, in that order, so diagnoseCodeQuery shares them.
const rotateCodeQuery = `
UPDATE secrets
SET hash = ?9, expires_at = ?10
WHERE ` + codeSecretConditions + `
  AND id IN (SELECT g.id ` + codeGrantConditions + `
               AND (?8 IS NULL OR g.resource = ?8))
` + exchangedReturning + grantScopeReturning + exchangedReturningRest

// diagnoseCodeQuery runs after rotateCodeQuery in the same batch, to say why a
// rotation that matched nothing did, when the only thing wrong is the resource
// the request named. It selects the grant under every condition of the rotation
// but that one: the same text, so the two cannot drift. A row therefore means
// the token is live and is the client's (and the redirect URI and the verifier
// are right), and only the resource differs. When the rotation matched, it
// replaced the hash, so this finds nothing; in a batch the statements run one
// after the other, so no other request can come between them. A request that
// presented a wrong verifier, or a code that is spent, is told nothing here.
//
// scope_ok is constant: a code exchange asks for no scope.
//
// Arguments are the first eight of rotateCodeQuery, by the same numbers.
const diagnoseCodeQuery = `
SELECT (?8 IS NULL OR g.resource = ?8) AS resource_ok, 1 AS scope_ok
` + codeGrantConditions + `
  AND g.id IN (SELECT id FROM secrets WHERE ` + codeSecretConditions + `)`

// refreshSecretConditions are the conditions on the grant's secret for a refresh:
// the hash is the refresh token's and it is a grant's secret, and it is active.
// Arguments: ?1 the token's hash, ?2 the grant kind, ?3 now (unix seconds).
//
//nolint:gosec // SQL naming the hash column of the secrets table, not a credential
const refreshSecretConditions = `hash = ?1 AND kind = ?2
  AND (revoked_at IS NULL OR revoked_at > ?3) AND expires_at > ?3`

// refreshGrantConditions are the conditions on the grant of a refresh, over the
// alias g: the account is not revoked and the agent, if one holds the grant, is
// not revoked and is in no sandbox (as for codeGrantConditions), and the grant is
// the presented client's (?4). The redirect URI and the PKCE challenge are not
// part of it: a refresh is made by whoever holds the token, and the client is the
// one condition a public client can be held to.
const refreshGrantConditions = `FROM oauth_grants_v3 g
             JOIN users u ON u.id = g.user_id AND u.revoked_at IS NULL
             LEFT JOIN agents a ON a.id = g.agent_id
             WHERE g.client_id = ?4
               AND ` + agentLiveOrAbsent

// rotateRefreshQuery is the refresh of a refresh token: rotateCodeQuery's rotation
// keyed on the refresh token's hash and the client. The new expiry is 30 days
// from now, not from the first exchange, so a grant that is used does not lapse.
// Two refreshes of one token are two batches, and exactly one succeeds.
//
// Beyond the conditions on the secret, the account and the agent
// (refreshSecretConditions, refreshGrantConditions), the rotation requires, in
// the write itself:
//
//   - the scope asked for is within the grant's (scopeWithinGrant), as RFC 6749
//     section 6 requires: a refresh may narrow the scope and must not widen it,
//     and an omitted scope is the grant's own. It is the grant's scope, and not
//     the previous access token's, that bounds it, because that is what "the
//     scope originally granted" is;
//   - the resource asked for, if any, is the grant's (RFC 8707 section 2.2).
//
// When one of those two fails nothing is rotated, so the client's refresh token
// is not spent on a request it can correct: diagnoseRefreshQuery tells which.
// RETURNING gives the scope of the access token that is being issued: the one
// asked for, or the grant's.
//
// Arguments, by number: ?1 the token's hash, ?2 the grant kind, ?3 now (unix
// seconds), ?4 client_id, ?5 the scope names asked for, as a JSON array of strings
// ("[]" for none), ?6 the resource asked for (NULL for none), ?7 the scope text
// asked for (NULL for none), ?8 the new refresh hash, ?9 its expiry (unix
// seconds). The conditions are the first six, in that order, so
// diagnoseRefreshQuery shares them.
const rotateRefreshQuery = `
UPDATE secrets
SET hash = ?8, expires_at = ?9
WHERE ` + refreshSecretConditions + `
  AND id IN (SELECT g.id ` + refreshGrantConditions + `
               AND ` + scopeWithinGrant + `
               AND (?6 IS NULL OR g.resource = ?6))
` + exchangedReturning + `COALESCE(?7, (SELECT g.scope FROM oauth_grants_v3 g WHERE g.id = secrets.id)) AS scope` +
	exchangedReturningRest

// diagnoseRefreshQuery is diagnoseCodeQuery for a refresh: it runs after
// rotateRefreshQuery in the same batch and, when that matched nothing, says
// whether the live token's client asked for a scope or a resource the grant does
// not allow. Arguments are the first six of rotateRefreshQuery, by the same
// numbers.
const diagnoseRefreshQuery = `
SELECT (?6 IS NULL OR g.resource = ?6) AS resource_ok, ` + scopeWithinGrant + ` AS scope_ok
` + refreshGrantConditions + `
  AND g.id IN (SELECT id FROM secrets WHERE ` + refreshSecretConditions + `)`

// replaceAccessQuery gives a grant that already has a primary access token (one
// that is not exchanged: exchanged = 0) its new one, in place: the access token's
// secret takes the new hash and expiry and a new creation time (the token's iat),
// and its revocation is cleared, because the secret is reused for a token that
// was never revoked. The old token stops matching anything at once.
//
// It applies only to the grant the rotation just rotated, which it finds by the
// new refresh hash: that hash is 256 random bits that only the rotation's UPDATE
// can have written, so no other grant can satisfy it, and when the rotation
// matched nothing neither does this. A grant that has no access token yet
// matches nothing here (insertAccessSecretQuery gives it one).
//
// A revoked grant never gets here: its secret is not active, so it is never
// rotated. A grant whose access token alone was revoked (RFC 7009) is refreshed
// into a live one.
//
// Arguments, by number: ?1 the new access hash, ?2 its expiry (unix seconds),
// ?3 now (unix seconds), ?4 the access kind, ?5 the grant kind, ?6 the new
// refresh hash.
const replaceAccessQuery = `
UPDATE secrets
SET hash = ?1, expires_at = ?2, revoked_at = NULL, created_at = ?3
WHERE kind = ?4
  AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t
             JOIN secrets g ON g.id = t.grant_id AND g.kind = ?5 AND g.hash = ?6
             WHERE t.exchanged = 0)`

// replaceAccessScopeQuery sets the scope of the access token replaceAccessQuery
// just replaced, in the same batch and under the same condition: it is the one of
// the grant the rotation rotated, found by the new refresh hash. The scope is the
// one the refresh asked for or, when it asked for none, the grant's. When the
// grant has no access token yet nothing matches (insertAccessRowQuery writes the
// first with its scope).
//
// Arguments, by number: ?1 the scope text asked for (NULL for none), ?2 the grant
// kind, ?3 the new refresh hash.
const replaceAccessScopeQuery = `
UPDATE oauth_access_tokens_v3
SET scope = COALESCE(?1, (SELECT g.scope FROM oauth_grants_v3 g WHERE g.id = oauth_access_tokens_v3.grant_id))
WHERE exchanged = 0
  AND grant_id IN (SELECT s.id FROM secrets s WHERE s.kind = ?2 AND s.hash = ?3)`

// insertAccessSecretQuery writes the secret of a grant's first access token, only
// if the rotation matched (a secret with the new refresh hash exists, which only
// the rotation can have made so) and the grant has no access token yet. A
// conditional INSERT ... SELECT that matches nothing is not an error and the
// batch goes on: the rest of it matches nothing too.
//
// Arguments, by number: ?1 access secret id, ?2 the access kind, ?3 its hash, ?4
// its expiry (unix seconds), ?5 now (unix seconds), ?6 the new refresh hash, ?7
// the grant kind.
//
//nolint:gosec // SQL naming the secrets table, not a credential
const insertAccessSecretQuery = `
INSERT INTO secrets (id, kind, hash, expires_at, created_at)
SELECT ?1, ?2, ?3, ?4, ?5
WHERE EXISTS (SELECT 1 FROM secrets g WHERE g.hash = ?6 AND g.kind = ?7)
  AND NOT EXISTS (SELECT 1 FROM oauth_access_tokens_v3 t
                  JOIN secrets g ON g.id = t.grant_id AND g.kind = ?7 AND g.hash = ?6
                  WHERE t.exchanged = 0)`

// insertAccessRowQuery writes the access token's own row, after its secret in
// the same batch: only if that secret was written (the previous statement
// matched, so a secret with this id and kind exists), and for the grant the
// rotation just rotated. The id is fresh for every call, so only that statement
// can have made it. The row is the grant's primary token (exchanged = 0), of which
// the oauth_access_primary index allows one per grant, so a second would fail the
// batch; the condition of insertAccessSecretQuery keeps a grant that already has
// one from reaching it. Its scope is the one the rotation asked for or, when it
// asked for none, the grant's, and its resource is the grant's.
//
// Arguments, by number: ?1 access secret id, ?2 the access kind, ?3 the new
// refresh hash, ?4 the grant kind, ?5 the scope text asked for (NULL for none).
const insertAccessRowQuery = `
INSERT INTO oauth_access_tokens_v3 (id, kind, grant_id, scope, resource, exchanged)
SELECT ?1, ?2, g.id, COALESCE(?5, og.scope), og.resource, 0
FROM secrets g
JOIN oauth_grants_v3 og ON og.id = g.id
WHERE g.hash = ?3 AND g.kind = ?4
  AND EXISTS (SELECT 1 FROM secrets x WHERE x.id = ?1 AND x.kind = ?2)`

// accessStatements are the four statements that follow a rotation in the same
// batch and give the rotated grant its access token: replace the one it has, with
// its scope, or write the first. They find the grant by the new refresh hash
// alone, so they need no result from the rotation and run unconditionally; when
// the rotation matched nothing they match nothing. scope is the scope text the
// access token carries, or nil for the grant's own.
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

// supersededGrants selects the grants a code exchange supersedes, over the alias
// g: the same user's, for the same client and the same resource, whose consent
// came before that of the exchanged grant. The exchanged grant is the one whose
// secret holds the new refresh hash, which only the rotation's UPDATE can have
// written (256 random bits), so when the rotation matched nothing there is no such
// grant and nothing is selected. Its user, client, resource and id are read from
// its own row here, in the write, and not from anything the caller read before.
//
// The order is the order of consent, not of exchange. A grant's id is a UUIDv7
// made at consent (and is the order grants are listed in), so the smaller id is the
// earlier consent; the secret's created_at is the same instant but in whole
// seconds, which cannot order two consents of one second. Two sign-ins that race
// therefore end the same way whichever code is exchanged last: the newer consent
// survives, as far as the ids are in the order of the consents. Exchanging the
// newer first revokes the older, whose code or refresh token then fails; exchanging
// the older first lets it work until the newer is exchanged; and an older code
// exchanged after the newer one finds itself revoked and is refused, and in any
// case selects only still older grants, never the newer one. The comparison is
// strict, so a grant never supersedes itself. Grants already revoked are selected
// too and keep their earlier time (the revocation writes only where it would bring
// one forward). The agent is not part of it: it is shared by the user's grants for
// the client and is never revoked here.
//
// "As far as the ids are in order" is the one assumption, and it is best effort
// across Worker isolates: the id generator keeps ids strictly increasing within
// one isolate (a lock and a counter), but two isolates that make ids in the same
// millisecond, or a clock stepping backwards, can give the later consent the
// smaller id, and the earlier one then wins. It cannot leave two live grants once
// both are exchanged (the smaller id is always the one ended) or end a grant by
// exchanging an older one, so the cost is which of two near-simultaneous sign-ins
// of one user, client and resource survives. A grant's id that is not a UUIDv7
// (the column's CHECK allows any 36 characters) would order arbitrarily; none is
// ever written.
//
// Arguments: ?1 the new refresh hash, ?2 the grant kind.
const supersededGrants = `SELECT g.id FROM oauth_grants_v3 g
             JOIN oauth_grants_v3 ng ON ng.user_id = g.user_id AND ng.client_id = g.client_id
                                 AND ng.resource = g.resource AND g.id < ng.id
             JOIN secrets ns ON ns.id = ng.id AND ns.kind = ?2 AND ns.hash = ?1`

// supersedeGrantQuery revokes the secrets of the grants an exchange supersedes
// (supersededGrants), now: their refresh tokens and unexchanged codes stop at once.
// It runs in the exchange's batch after the rotation and matches only when the
// rotation did, so a refused exchange (a wrong verifier, an expired, replayed or
// revoked code) revokes nothing. A grant already revoked keeps its earlier time and
// one scheduled for later is brought forward, as for every revoke.
//
// Arguments: ?1 the new refresh hash, ?2 the grant kind, ?3 revoked_at (unix
// seconds).
const supersedeGrantQuery = `
UPDATE secrets
SET revoked_at = ?3
WHERE (revoked_at IS NULL OR revoked_at > ?3)
  AND id IN (` + supersededGrants + `)`

// supersedeAccessQuery revokes the access tokens of the same grants, under the same
// conditions, so a superseded grant's access token does not outlive it by its
// lifetime: introspection and the API read the grant's secret as well, but the
// secrets table is kept honest, as for grantRevokeAccessQuery.
//
// Arguments: ?1 the new refresh hash, ?2 the grant kind, ?3 revoked_at (unix
// seconds).
const supersedeAccessQuery = `
UPDATE secrets
SET revoked_at = ?3
WHERE (revoked_at IS NULL OR revoked_at > ?3)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t
             WHERE t.grant_id IN (` + supersededGrants + `))`

// supersedeStatements are the two statements that follow a code exchange's access
// token statements in the same batch: they end the grants it supersedes and their
// access tokens. A refresh issues no new grant and supersedes nothing.
func supersedeStatements(tokens NewTokens, now time.Time) []Statement {
	args := []any{tokens.RefreshHash, KindOAuthGrant, now.Unix()}

	return []Statement{
		{Query: supersedeGrantQuery, Args: args},
		{Query: supersedeAccessQuery, Args: slices.Clone(args)},
	}
}

// CodeExchange is an authorization code presented at the token endpoint, with
// what it is checked against and what it is exchanged for.
type CodeExchange struct {
	// Code is the presented authorization code.
	Code input.AuthorizationCode

	// ClientID and RedirectURI are the values the request presented, and the
	// grant must have been approved for exactly these. Verifier is the PKCE
	// code verifier, whose S256 challenge the grant must hold.
	ClientID    input.ClientID
	RedirectURI input.RedirectURI
	Verifier    input.CodeVerifier

	// Resource is the resource the request named (RFC 8707), or nil. When it is
	// set it must be the grant's, or the exchange is ErrInvalidTarget.
	Resource *input.ResourceID

	// CodeLifetime is how long after consent the code can be exchanged: the
	// write requires the code to be younger than this, judged at now. A zero
	// lifetime refuses every code. It is whole seconds, as expiries are.
	CodeLifetime time.Duration

	// Tokens are the tokens the grant is rotated to.
	Tokens NewTokens
}

// ExchangeCode exchanges an authorization code for the grant's first refresh
// token and access token, as one batch: the rotation, which carries every
// condition and reports the grant (see rotateCodeQuery), the diagnosis of a
// rotation that matched nothing, and the access token's statements and the
// supersession of older grants, which write only if the rotation matched.
//
// # Supersession
//
// A grant is one live (user, client, resource): when a new grant's code is
// exchanged, the same user's grants for the same client and the same resource that
// were consented before it are revoked with their access tokens, in the same batch
// and so atomically with the exchange (supersedeGrantQuery, supersedeAccessQuery).
// It happens at the exchange and not at consent, so a sign-in that is abandoned
// (its code never exchanged) cannot end the grant that works; it applies to every
// client alike. Which grant is older is the order of consent (the id, a UUIDv7),
// not of exchange, so the newest consent survives whichever of two concurrent
// sign-ins is exchanged last. A refused exchange supersedes nothing, and no agent
// is revoked.
//
// It returns ErrInvalidGrant when nothing matched, and ErrInvalidTarget when the
// code is live and right in every way and only the resource it named is not the
// grant's; in both nothing was written. A code is single use: of two concurrent
// exchanges exactly one succeeds. A conflict of any kind is a defect: the new
// hashes are random and the access id fresh, so nothing the batch writes can
// collide.
func (s *Store) ExchangeCode(ctx context.Context, exchange CodeExchange, now time.Time) (Exchanged, error) {
	o := op{failed: CodeOAuthExchangeFailed, rejected: CodeOAuthExchangeRejected, description: tokensDescription}

	tokens := exchange.Tokens

	// The conditions are the first eight arguments, which the diagnosis shares.
	conditions := []any{
		exchange.Code.Hash(), KindOAuthGrant, now.Unix(), exchange.ClientID.String(), exchange.RedirectURI.String(),
		exchange.Verifier.Challenge().String(), int64(exchange.CodeLifetime / time.Second), resourceArg(exchange.Resource),
	}

	rotate := Statement{Query: rotateCodeQuery, Args: append(slices.Clone(conditions),
		tokens.RefreshHash, tokens.RefreshExpiresAt.Unix())}
	diagnose := Statement{Query: diagnoseCodeQuery, Args: conditions}

	return s.rotate(ctx, o, rotationOf{
		rotate: rotate, diagnose: diagnose, scope: nil, after: supersedeStatements(tokens, now),
	}, tokens, now)
}

// resourceArg is the argument of an optional resource: its URL, or NULL.
func resourceArg(target *input.ResourceID) any {
	if target == nil {
		return nil
	}

	return target.String()
}

// RefreshExchange is a refresh token presented at the token endpoint, with what
// it is checked against and what it is exchanged for.
type RefreshExchange struct {
	// Token is the presented refresh token, and ClientID the client the
	// request presented: the grant must be that client's.
	Token    input.RefreshToken
	ClientID input.ClientID

	// Scope is the scope the request asked for, or nil for none. When it is set
	// every name of it must be one of the grant's, or the refresh is
	// ErrInvalidScope; the access token carries exactly these. When it is nil
	// the access token carries the grant's scope. The caller has already refused
	// a scope that names nothing of the resource.
	Scope *input.OAuthScopes

	// Resource is the resource the request named (RFC 8707), or nil. When it is
	// set it must be the grant's, or the refresh is ErrInvalidTarget.
	Resource *input.ResourceID

	// Tokens are the tokens the grant is rotated to.
	Tokens NewTokens
}

// Refresh exchanges a refresh token for the grant's next refresh token and access
// token, as ExchangeCode does with a code (see rotateRefreshQuery for what must
// hold). The new refresh token's expiry is the one Tokens carries, 30 days from
// now, and the access token the grant has is replaced in place: the previous one
// stops working at once.
//
// It returns ErrInvalidGrant when nothing matched, and ErrInvalidScope or
// ErrInvalidTarget (the resource is reported first) when the token is live and
// the client's and only the scope or the resource asked for is not within the
// grant's. In each nothing was written and the refresh token stays good. Of two
// concurrent refreshes of one token exactly one succeeds.
func (s *Store) Refresh(ctx context.Context, exchange RefreshExchange, now time.Time) (Exchanged, error) {
	o := op{failed: CodeOAuthRefreshFailed, rejected: CodeOAuthRefreshRejected, description: tokensDescription}

	tokens := exchange.Tokens

	// The conditions are the first six arguments, which the diagnosis shares.
	names, scope := scopeArgs(exchange.Scope)
	conditions := []any{
		exchange.Token.Hash(), KindOAuthGrant, now.Unix(), exchange.ClientID.String(), names, resourceArg(exchange.Resource),
	}

	rotate := Statement{Query: rotateRefreshQuery, Args: append(slices.Clone(conditions),
		scope, tokens.RefreshHash, tokens.RefreshExpiresAt.Unix())}
	diagnose := Statement{Query: diagnoseRefreshQuery, Args: conditions}

	return s.rotate(ctx, o, rotationOf{rotate: rotate, diagnose: diagnose, scope: scope, after: nil}, tokens, now)
}

// scopeArgs are the two arguments of a requested scope: its names as a JSON array
// of strings, which the rotation checks against the grant's, and its text, which
// the access token carries. With no scope they are "[]", which is within every
// grant, and NULL, which is the grant's own scope.
func scopeArgs(scope *input.OAuthScopes) (string, any) {
	if scope == nil {
		return "[]", nil
	}

	// A list of strings always encodes.
	names, err := json.Marshal(scope.Names())
	// coverage:ignore: marshalling a slice of strings cannot fail
	if err != nil {
		panic("store: scope names: " + err.Error())
	}

	return string(names), scope.String()
}

// rotationOf is the statements of one rotation: the UPDATE, its diagnosis, and
// the scope text the access token carries (nil for the grant's own).
type rotationOf struct {
	rotate   Statement
	diagnose Statement
	scope    any

	// after are the statements that follow the access token's in the batch, and
	// run only if the rotation matched: a code exchange's supersession of older
	// grants (supersedeStatements). A refresh has none.
	after []Statement
}

// rotate runs a rotation, its diagnosis and the statements that give its grant its
// access token as one batch, and reads the grant off the rotation's row. A
// rotation that matched nothing is told apart by the diagnosis, which reads the
// same grant under the same conditions in the same batch.
func (s *Store) rotate(
	ctx context.Context, o op, r rotationOf, tokens NewTokens, now time.Time,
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

	return Exchanged{}, why.refusal(found)
}

// diagnosis is what a rotation that matched nothing learned of the live grant it
// was presented for: whether the resource and the scope asked for are within it.
type diagnosis struct {
	resourceOK bool
	scopeOK    bool
}

// readDiagnosis reads the row of diagnoseCodeQuery and diagnoseRefreshQuery:
// resource_ok, scope_ok.
func readDiagnosis(r *row) diagnosis {
	return diagnosis{resourceOK: r.boolean(), scopeOK: r.boolean()}
}

// refusal is the error of a rotation that matched nothing. found is whether the
// diagnosis found the live grant: if it did not, nothing about the token is
// right and the answer is ErrInvalidGrant, which says nothing else. If it did
// and both asks are within the grant, the rotation cannot have failed for the
// reason the diagnosis tests, and the answer is the same ErrInvalidGrant.
func (d diagnosis) refusal(found bool) error {
	switch {
	case found && !d.resourceOK:
		return ErrInvalidTarget
	case found && !d.scopeOK:
		return ErrInvalidScope
	default:
		return ErrInvalidGrant
	}
}

// liveAccessTokenConditions are the tables and the conditions under which a
// presented access token is live, apart from the audience it is asked about: its
// secret, its own row, the grant, the grant's secret, the account and the agent.
// They are one constant, the FROM and WHERE of introspectQuery, resolveAPIAccessTokenQuery
// and the subject check of the token exchange's write (insertExchangedTokenQuery),
// so the reads and the write of an access token cannot disagree about what live
// means, and a condition added to one is in the others. Each statement appends its
// own condition on the token's audience (the resource the token is asked about, or
// none, for the UserInfo read), which is the only part that differs.
//
// The token is live only if all of these hold:
//
//   - its secret is active (activeSecretPredicate's rule, over the alias s) and
//     is an access token's, and its own row is joined on the id and the kind
//     together;
//   - the grant's secret is active too, so revoking the grant (or its agent, or
//     its user, which revoke the same secret) ends every access token of it at
//     once, the ones a token exchange issued included: an exchanged token has
//     its own secret and row but is live only while the grant is;
//   - the account is not revoked, and the agent that holds the grant, if one
//     does, is not, and is in no sandbox: consent never attaches an agent of a
//     sandbox to a grant (insertAgentGrantQuery), so there is none, and a token
//     that somehow reached one is refused here rather than trusted. A grant the
//     user holds (a trusted client's) has no agent, which is the agent joined on
//     the left and nothing to be revoked (agentLiveOrAbsent).
//
// The audience is the TOKEN's own (t.resource), never the grant's: a grant has
// one resource, and its primary token is for it, but a token an exchange issued is
// for another, so only the row of the token says which a presented token is for.
// It is compared by exact string, so a token for one resource is not live at
// another. See tokenForResource.
//
// Arguments, by number: ?1 the token's hash, ?2 the access kind, ?3 now (unix
// seconds), ?5 the grant kind. The audience's own parameter, where a statement has
// one, is ?4.
const liveAccessTokenConditions = `FROM secrets s
JOIN oauth_access_tokens_v3 t ON t.id = s.id AND t.kind = s.kind
JOIN oauth_grants_v3 g ON g.id = t.grant_id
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

// tokenForResource is the audience condition of a statement that asks about one
// resource: the token's own resource is exactly ?4.
//
//nolint:gosec // SQL naming the token's resource column, not a credential
const tokenForResource = `
  AND t.resource = ?4`

// introspectQuery reads a presented access token's hash, as resolveSessionQuery
// reads a session's: the access token's secret, its own row, the grant, the
// grant's secret, the account and the agent in one statement, so whether the
// token is live, whose it is and what it was granted all come from the same
// instant. A token carries nothing that could go stale.
//
// The token is live under liveAccessTokenConditions, shared with
// resolveAPIAccessTokenQuery, and for exactly the resource the CALLER is (the
// resource server that asks, which the feature derives from who authenticated, and
// never from the request), compared with the TOKEN's own resource
// (tokenForResource): a token a token exchange issued for authsu's own API is not
// live when it is asked about as the app's, whatever its grant is for. A token
// that fails any of them has no row, and the answers are indistinguishable. The
// resource reported is the token's.
//
// What is read beyond liveness is what the effective scope needs, read in the same
// statement so a narrowing of the agent shows at the next question: the access
// token's own scope (a refresh may have narrowed it from the grant's, and it is
// never wider; an exchanged token's is the exchange's) and the two lists of the
// agent that holds the grant, as stored now: agents.scopes (the authsu scopes it
// allows) and agents.app_scopes (the app's scopes it allows). Both are NULL for a
// grant the user holds, which no agent narrows (the agent is joined on the left).
// The account's organization is reported
// (users.org_id, which is fixed when the account is created). The token's hash is
// not selected.
//
// Arguments, by number: ?1 the token's hash, ?2 the access kind, ?3 now (unix
// seconds), ?4 resource, ?5 the grant kind.
const introspectQuery = `
SELECT g.user_id AS user_id, g.agent_id AS agent_id, g.client_id AS client_id,
       t.resource AS resource, t.scope AS scope, a.scopes AS agent_scopes,
       a.app_scopes AS agent_app_scopes,
       s.created_at AS issued_at, s.expires_at AS expires_at, u.org_id AS org_id
` + liveAccessTokenConditions + tokenForResource

// ActiveAccessToken is an access token that may be used, with what it was
// granted. The caller adds what is not stored: the issuer, the token type.
type ActiveAccessToken struct {
	// UserID is the account it speaks for (the subject). AgentID is the agent
	// that holds the grant, empty for a grant the user holds.
	UserID  string
	AgentID string

	// ClientID is the client it was issued to, Resource the resource server it
	// is for and Scope the scopes this token carries, space-delimited: the
	// grant's, or the narrower list a refresh asked for.
	ClientID string
	Resource string
	Scope    string

	// AgentScopes is the scope list of the agent that holds the grant, as stored
	// and read now (a JSON array of names, bundles among them), and "" for a grant
	// the user holds, which has no agent (the column is NULL). "" is not the
	// empty list: the caller reads it as "no agent narrows", and a damaged or
	// empty stored list as one that allows nothing, so AgentID says which.
	AgentScopes string

	// AgentAppScopes is the app scope list of the agent that holds the grant
	// (agents.app_scopes), as stored and read now, read as any stored list is
	// (audience.ReadAppScopes: damaged text is the empty list, and a name the App
	// resource does not own is dropped). For a grant the user holds there is no
	// agent and the column is NULL, which is also the empty list here: AgentID
	// says which, and the caller does not consult the list without an agent.
	AgentAppScopes audience.AppScopes

	// IssuedAt is when this token was issued (it is replaced at each exchange
	// and refresh) and ExpiresAt when it stops being active.
	IssuedAt  time.Time
	ExpiresAt time.Time

	// OrgID is the standard organization the account belongs to (users.org_id,
	// fixed when the account is created), read in the statement that found the
	// token.
	OrgID string
}

// IntrospectAccessToken reads the access token the token names if it is live at
// now for exactly this resource: not revoked or expired, its grant not revoked
// or expired, its account and agent not revoked. It reports false otherwise, so
// an unknown, wrong-kind, expired, revoked, revoked-agent, revoked-user and
// other-resource token are indistinguishable.
func (s *Store) IntrospectAccessToken(
	ctx context.Context, token input.AccessToken, resource input.ResourceID, now time.Time,
) (ActiveAccessToken, bool, error) {
	o := op{failed: CodeOAuthIntrospectFailed, rejected: CodeOAuthIntrospectRejected, description: tokensDescription}

	return find(ctx, s, o,
		Statement{Query: introspectQuery, Args: []any{
			token.Hash(), KindOAuthAccess, now.Unix(), resource.String(), KindOAuthGrant,
		}},
		func(r *row) ActiveAccessToken {
			// Struct fields are evaluated in order, which is the column order.
			return ActiveAccessToken{
				UserID: r.text(), AgentID: r.optString(), ClientID: r.text(), Resource: r.text(),
				Scope: r.text(), AgentScopes: r.optString(), AgentAppScopes: audience.ReadAppScopes(r.optString()),
				IssuedAt: r.timestamp(), ExpiresAt: r.timestamp(), OrgID: r.text(),
			}
		})
}

// resolveAPIAccessTokenQuery reads a presented access token's hash as a credential of
// authsu's own API, as introspectQuery reads it for a resource server: the access
// token's secret, its own row, the grant, the grant's secret, the account and the
// agent in one statement, so whether the token is live, whose it is, what it
// carries and what the agent now allows all come from the same instant.
//
// The token resolves only if every condition of introspectQuery holds, and its own
// resource (t.resource, not the grant's) is exactly ?4, the Auth resource
// (audience.Table.Auth, authsu's own API), compared as a whole string: the audience
// of authsu's API is authsu's API alone. A token that an exchange issued is for the
// Auth resource and carries the exchange's scopes; it is what the API is for. A
// grant's own token for the App resource (the Pages app's, or any third-party client's) is
// the app's credential and is no credential here: it has no row, exactly as a token
// that does not exist, so a caller cannot tell a live token of another audience
// from an unknown one. A token for any other resource has no row either.
//
// What is read beyond introspection is what authsu's own API needs to judge the
// request: the account's role now (users.role, never a copy), its organization,
// the agent's scope list as stored now (agents.scopes, the primary permission set
// the token only narrows) and the access token's own scope, which a refresh may
// have narrowed from the grant's (never wider), or an exchange chose. The agent is
// joined on the left, on the grant's own agent_id: a grant the user holds has
// none, and its agent id and scope list read NULL (no agent narrows it, and the
// principal has no agent id). A sandboxed agent matches no row (agentLiveOrAbsent),
// as in introspectQuery: authsu's own API trusts a grant only for an agent that is
// in no sandbox, so there is no sandbox to carry.
//
// A token that fails any condition has no row, and the answers are
// indistinguishable. The token's hash is not selected.
//
// Arguments, by number: ?1 the token's hash, ?2 the access kind, ?3 now (unix
// seconds), ?4 the Auth resource's URL, ?5 the grant kind.
const resolveAPIAccessTokenQuery = `
SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id,
       g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope,
       a.sandbox_id AS sandbox_id
` + liveAccessTokenConditions + tokenForResource

// ActiveOAuthAccess is an OAuth access token that may be used at authsu's own API, with
// the account and agent it acts for. It is the grant's counterpart of
// ActiveAPIKey: every field is read now, in the statement that found the token.
type ActiveOAuthAccess struct {
	// ID is the access token's secret id: the identifier it is listed and
	// revoked by.
	ID string

	// UserID is the account whose authority the token carries, and Role the
	// account's current role.
	UserID string
	Role   string

	// ExpiresAt is when the token stops being active.
	ExpiresAt time.Time

	// OrgID is the standard organization the account belongs to.
	OrgID string

	// AgentID is the agent that holds the grant and AgentScopes its scope list as
	// stored, read now. Both are empty for a grant the user holds, which no agent
	// narrows.
	AgentID     string
	AgentScopes string

	// Scope is the access token's own scope, space-delimited, as stored: the
	// grant's, or the narrower list a refresh asked for. It names the resource's
	// scopes and may hold openid and profile, which are not authsu's.
	Scope string

	// SandboxID is the sandbox the agent that holds the grant is confined to,
	// read with it. The conditions of the statement (a.sandbox_id IS NULL) make
	// it always "", so no grant resolves for a sandboxed agent; it is read and
	// not assumed so that the credential's SandboxID is the row's and a grant of a
	// sandboxed agent, were the condition ever relaxed, would be confined by the
	// boundary (Access.InSandbox) and not silently unconfined.
	SandboxID string
}

// ResolveAPIAccessToken reads the access token the token names as a credential of authsu's
// own API, if it is live at now and is for exactly the Auth resource (the token's
// own resource: see resolveAPIAccessTokenQuery): not revoked or expired, its grant not
// revoked or expired, its account not revoked and its agent, if it has one, not
// revoked and in no sandbox. It reports false otherwise, so an unknown, wrong-kind,
// expired, revoked, revoked-agent, revoked-user, sandboxed-agent and
// other-resource token (the App resource's included) are indistinguishable.
//
// An access token a token exchange issued is one of these, and it is live exactly
// as long as the grant it was issued from: revoking that grant, its agent or its
// user ends it with the rest.
//
// It is introspection's read with what authsu's own API needs added, and shares
// its operation codes with the resolution of a session and a key, because it is
// that: the resolution of a presented credential.
func (s *Store) ResolveAPIAccessToken(
	ctx context.Context, token input.AccessToken, auth input.ResourceID, now time.Time,
) (ActiveOAuthAccess, bool, error) {
	o := op{failed: CodeSessionVerifyFailed, rejected: CodeSessionVerifyRejected, description: sessionsDescription}

	return find(ctx, s, o,
		Statement{Query: resolveAPIAccessTokenQuery, Args: []any{
			token.Hash(), KindOAuthAccess, now.Unix(), auth.String(), KindOAuthGrant,
		}},
		readActiveOAuthAccess)
}

// readActiveOAuthAccess reads the row of resolveAPIAccessTokenQuery and resolveAccessTokenQuery,
// which select the same columns: id, user_id, role, expires_at, org_id, agent_id,
// agent_scopes, scope, sandbox_id.
func readActiveOAuthAccess(r *row) ActiveOAuthAccess {
	// Struct fields are evaluated in order, which is the column order.
	grant := ActiveOAuthAccess{
		ID: r.text(), UserID: r.text(), Role: r.text(), ExpiresAt: r.timestamp(), OrgID: r.text(),
		AgentID: r.optString(), AgentScopes: r.optString(), Scope: r.text(), SandboxID: "",
	}

	if sandbox := r.optText(); sandbox != nil {
		grant.SandboxID = *sandbox
	}

	return grant
}

// resolveAccessTokenQuery is resolveAPIAccessTokenQuery for the question UserInfo asks,
// which the authorization server answers for every token it issued: the same
// columns and the same liveness (liveAccessTokenConditions), and no condition on
// the token's resource, so a live token of the App resource, of the Auth resource
// or an exchange's is found alike. The scope is the token's own: UserInfo returns
// what it names and an access token that was not issued for openid is refused there.
//
// The audience condition is optional here: ?4 is NULL for UserInfo's read, which
// asks for no resource (tokenForAnyResource), so the numbering of the shared
// conditions is kept and no placeholder is left out.
//
// Arguments, by number: ?1 the token's hash, ?2 the access kind, ?3 now (unix
// seconds), ?4 NULL, ?5 the grant kind.
const resolveAccessTokenQuery = `
SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id,
       g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope,
       a.sandbox_id AS sandbox_id
` + liveAccessTokenConditions + tokenForAnyResource

// tokenForAnyResource is the audience condition of resolveAccessTokenQuery: the
// token's own resource is ?4 when one is given and anything when it is NULL. The
// caller binds NULL: this read is the one that asks about a token whatever it is
// for.
//
//nolint:gosec // SQL naming the token's resource column, not a credential
const tokenForAnyResource = `
  AND (?4 IS NULL OR t.resource = ?4)`

// ResolveAccessToken reads the access token the token names if it is live at now,
// for whichever resource it was issued: the answer to UserInfo's question, "whose
// token is this, and what was it issued for", which is asked of the authorization
// server about every token it issued, the App resource's and an exchange's
// included. It reports false for the same tokens ResolveAPIAccessToken does apart from the
// resource: unknown, wrong-kind, expired, revoked, revoked-grant, revoked-agent,
// revoked-user and sandboxed-agent tokens are indistinguishable.
//
// It is not a credential of authsu's own API: nothing but UserInfo may rely on it
// (the boundary's Credential for that route is the only caller), because it
// carries no audience check. The ActiveOAuthAccess it returns has the token's own scope
// and the same agent, role and organization as ResolveAPIAccessToken's.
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

// revokeRefreshTokenQuery revokes the grant that a refresh token names, now,
// for the client that presented it (RFC 7009 section 2.1: a token is revoked
// only for the client it was issued to). The hash is of the whole token, so only
// a refresh token's can match a grant's secret that has been rotated.
//
// Only a secret that is not yet revoked as of now is changed, as for every
// revoke: one already revoked keeps its earlier time, so revoking twice cannot
// move a revocation later. An unknown token, another client's or one whose
// secret is of another kind matches nothing, and that is not an error: the
// endpoint answers the same either way (RFC 7009 section 2.2).
//
// Arguments, by number: ?1 revoked_at (unix seconds), ?2 the token's hash, ?3
// the grant kind, ?4 client_id.
const revokeRefreshTokenQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE hash = ?2 AND kind = ?3
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT g.id FROM oauth_grants_v3 g WHERE g.client_id = ?4)`

// revokeRefreshAccessQuery revokes the access token of the grant a refresh token
// names, in the same batch as revokeRefreshTokenQuery and after it, under the
// same conditions (the hash is the grant's secret's, the client the grant's), so
// revoking a refresh token takes the grant's access token with it (RFC 7009
// section 2.1 permits it and the grant is one thing to its user). A revocation
// already due keeps its time.
//
// Arguments, by number: ?1 revoked_at (unix seconds), ?2 the refresh token's
// hash, ?3 client_id, ?4 the grant kind.
const revokeRefreshAccessQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t
             JOIN oauth_grants_v3 g ON g.id = t.grant_id
             JOIN secrets gs ON gs.id = g.id AND gs.kind = ?4
             WHERE gs.hash = ?2 AND g.client_id = ?3)`

// RevokeRefreshToken revokes the grant the refresh token belongs to, and its
// access token, as of now, as one batch, if the grant is the client's. A token
// that is unknown, expired, already revoked, another client's or of no live
// grant is not an error: the caller answers the same either way, as RFC 7009
// requires, and learns nothing about the token. Of two concurrent revocations
// the first time is kept.
//
// As for the other revokes, a constraint failure of any kind is a defect.
func (s *Store) RevokeRefreshToken(
	ctx context.Context, token input.RefreshToken, client input.ClientID, now time.Time,
) error {
	o := op{failed: CodeOAuthRevokeFailed, rejected: CodeOAuthRevokeRejected, description: tokensDescription}

	_, err := s.run(ctx, o,
		Statement{Query: revokeRefreshTokenQuery, Args: []any{now.Unix(), token.Hash(), KindOAuthGrant, client.String()}},
		Statement{Query: revokeRefreshAccessQuery, Args: []any{now.Unix(), token.Hash(), client.String(), KindOAuthGrant}},
	)

	return rejectGrantConflict(o, err)
}

// revokeAccessTokenQuery revokes the access token's own secret, now, for the
// client it was issued to, and nothing else: the grant and its refresh token
// stay, so the client can refresh into a new access token (RFC 7009 section
// 2.1: revoking an access token need not revoke the refresh token). The token
// must be an access token of a grant of the presenting client, and an
// already-due revocation keeps its time. An unknown token matches nothing and
// is not an error.
//
// Arguments, by number: ?1 revoked_at (unix seconds), ?2 the token's hash, ?3
// the access kind, ?4 client_id.
const revokeAccessTokenQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE hash = ?2 AND kind = ?3
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t
             JOIN oauth_grants_v3 g ON g.id = t.grant_id
             WHERE g.client_id = ?4)`

// RevokeAccessToken revokes the access token, only, as of now, if it was issued
// to the client. The grant and its refresh token are not touched. As for
// RevokeRefreshToken, an unknown token or another client's is not an error.
func (s *Store) RevokeAccessToken(
	ctx context.Context, token input.AccessToken, client input.ClientID, now time.Time,
) error {
	o := op{failed: CodeOAuthRevokeFailed, rejected: CodeOAuthRevokeRejected, description: tokensDescription}

	_, err := s.run(ctx, o,
		Statement{Query: revokeAccessTokenQuery, Args: []any{now.Unix(), token.Hash(), KindOAuthAccess, client.String()}},
	)

	return rejectGrantConflict(o, err)
}

// Error codes of the token exchange operation. They are stable: clients and
// dashboards may match on them.
//
//nolint:gosec // names of the operation's errors, not credentials
const (
	CodeOAuthExchangeTokenFailed   = "oauth_exchange_token_failed"
	CodeOAuthExchangeTokenRejected = "oauth_exchange_token_rejected"
)

// ErrSubjectInactive means the access token an exchange was asked to act on is
// not an access token it may issue from: it is unknown, of another kind, expired
// or revoked, or its grant, account or agent is, or it is not for the resource the
// exchange accepts, or it is itself a token an exchange issued. The write cannot
// tell which and the answer must not, so the feature maps it to invalid_grant (RFC
// 8693 section 2.2.2). Nothing was written.
var ErrSubjectInactive = errors.New("the subject token is not a live access token to exchange")

// exchangedSubjectConditions are the conditions, over the aliases of
// liveAccessTokenConditions, that make a live access token a subject of a token
// exchange, beyond being live:
//
//   - it is the grant's PRIMARY token (t.exchanged = 0). A token an exchange issued
//     is never a subject, so an exchanged token cannot be exchanged again and its
//     reach cannot be extended by chaining: the app holds the user's own token, and
//     only that.
//   - it is for exactly the resource the exchange accepts as a subject (?6, the
//     App resource of the deployment): the audience check. The token's own resource
//     is compared (t.resource), so a token for authsu's own API, whatever kind of
//     grant holds it, is no subject. It is tokenForResource's condition, so ?4 is
//     the resource the subject must be for.
const exchangedSubjectConditions = tokenForResource + `
  AND t.exchanged = 0`

// insertExchangedTokenQuery writes the row of the access token a token exchange
// issues, after its secret (insertSecretQuery, in the same batch). The row is
// bound to the subject token's GRANT: grant_id is read, in this write, from the
// grant the presented access token belongs to under liveAccessTokenConditions, the
// same conditions that decide whether an access token is live anywhere else, and
// exchangedSubjectConditions, so a token that was revoked, expired or whose grant,
// account or agent is revoked between the request's authentication and here issues
// nothing, and so does a subject that is itself an exchanged token or is for
// another resource. Nothing the caller read before is trusted: the grant, and with
// it the user and the agent, are never arguments, so the exchange cannot name
// another user's. The issued token is not a copy of anything of the subject's: it
// has its own scope (the exchange's), its own resource (the Auth resource, ?9) and
// exchanged = 1, which keeps it out of oauth_access_primary, so the grant's own
// token, which a code exchange and a refresh replace in place, is untouched, and
// the refresh leaves this one alone.
//
// A conditional INSERT ... SELECT that matches nothing is not an error, and the
// secret that precedes it in the batch does not depend on the subject. So the
// row's grant_id is a subselect that is NULL when the subject token is not
// acceptable, grant_id is NOT NULL, and the whole batch fails as a conflict, which
// rolls the secret back with it. Without this the batch would commit a secret with
// no token. The failure names the column (oauth_access_tokens_v3.grant_id), and no
// other statement of the batch can fail on it, so it is read as "the subject is not
// acceptable" (ErrSubjectInactive).
//
// The grant's agent, when it has one, is what the issued token is attributed to
// and bounded by, with no copy: the token resolves through its grant, so the
// agent's own scope list narrows it at every request, as it narrows the grant's
// own token, and a grant the user holds has no agent for it to be narrowed by.
// Revoking the grant, the agent or the user ends the token with the grant's others.
//
// The subject access token's own scope (t.scope) is deliberately not read: it says
// what the subject may do, and the issued token's scope is the exchange's own, from
// its allow-list (docs/oauth_design.md, "Token exchange").
//
// The parameters ?1 to ?5 are the subject check's own (liveAccessTokenConditions'
// and exchangedSubjectConditions'), and ?6 to ?9 are this statement's. Arguments,
// by number: ?1 the subject token's hash, ?2 the access kind, ?3 now (unix
// seconds), ?4 the resource the subject token must be for, ?5 the grant kind, ?6
// the issued token's id (its secret's id), ?7 its kind, ?8 the resource it is for,
// ?9 its scope.
const insertExchangedTokenQuery = `
INSERT INTO oauth_access_tokens_v3 (id, kind, scope, grant_id, resource, exchanged)
VALUES (?6, ?7, ?9,
        (SELECT g.id ` + liveAccessTokenConditions + exchangedSubjectConditions + `),
        ?8, 1)`

// ExchangedToken is the access token a token exchange issues: a short-lived access
// token of the subject token's own grant, for another resource, that is not
// replaced and has no refresh token. The caller has already issued the token
// (auth.IssueExchangedToken): the store only records its hash.
type ExchangedToken struct {
	// Subject is the access token the exchange was presented, whose grant (and so
	// whose user and agent, if it has one) the issued token is for. It must be the
	// grant's primary token and for SubjectResource.
	Subject input.AccessToken

	// SubjectResource is the resource the subject token must be for (the app
	// resource of the deployment: the exchange's subject is the app's token), and
	// Resource the resource the issued token is for (the Auth resource, authsu's
	// own API). They are never the same.
	SubjectResource input.ResourceID
	Resource        input.ResourceID

	// ID is the token's id, which is also its secret's id. Scope is the token's
	// scope, space-delimited as an access token's is stored: the exchange's own.
	ID    string
	Scope input.ExchangeScopes

	// Hash is the SHA-256 of the token (32 bytes): the token itself is never
	// stored. ExpiresAt is when it stops working, and CreatedAt is when it was
	// issued and the instant "live" is judged at.
	Hash      []byte
	ExpiresAt time.Time
	CreatedAt time.Time
}

// CreateExchangedToken writes the access token of a token exchange, its secret
// then its own row, as one batch: either both exist or neither does. The token is
// of the subject token's grant, read in the write, and the write is conditional on
// the subject token being a live primary access token of the right resource as of
// CreatedAt (see insertExchangedTokenQuery).
//
// It returns ErrSubjectInactive when it is not (nothing was written): the write
// cannot tell an unknown token from a revoked one, an expired one, one of another
// resource, an exchanged one, or one whose grant, account or agent was revoked, and
// neither may the answer. A conflict that does not name the row's grant is a defect:
// the id is fresh and the hash is that of 256 random bits, so nothing else can
// collide.
func (s *Store) CreateExchangedToken(ctx context.Context, token ExchangedToken) error {
	o := op{
		failed: CodeOAuthExchangeTokenFailed, rejected: CodeOAuthExchangeTokenRejected, description: tokensDescription,
	}

	created := token.CreatedAt.Unix()

	_, err := s.run(ctx, o,
		insertSecret(token.ID, KindOAuthAccess, token.Hash, token.ExpiresAt.Unix(), created),
		Statement{Query: insertExchangedTokenQuery, Args: []any{
			token.Subject.Hash(), KindOAuthAccess, created, token.SubjectResource.String(), KindOAuthGrant,
			token.ID, KindOAuthAccess, token.Resource.String(), token.Scope.String(),
		}},
	)

	if errors.Is(err, ErrConflict) && failedOn(err, exchangedTokenGrantColumn) {
		return fmt.Errorf("%w: %w", ErrSubjectInactive, err)
	}

	return rejectGrantConflict(o, err)
}

// exchangedTokenGrantColumn is the column a refused exchange fails on: the row's
// grant, which is NULL when the subject token is not acceptable. No other statement
// of the batch writes it.
//
//nolint:gosec // the name of a column, not a credential
const exchangedTokenGrantColumn = "oauth_access_tokens_v3.grant_id"
