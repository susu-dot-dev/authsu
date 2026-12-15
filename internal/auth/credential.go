package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// CredentialReader is the part of the store the boundary resolves a presented
// token with. Each method reports false unless the secret, its account and any
// agent are all active at now. Failures must come back classified.
type CredentialReader interface {
	// ResolveSession returns the session the token names, with its account.
	ResolveSession(ctx context.Context, token input.SessionToken, now time.Time) (store.ActiveSession, bool, error)
	// ResolveAPIKey returns the API key the token names, with its account and any agent.
	ResolveAPIKey(ctx context.Context, token input.APIKeyToken, now time.Time) (store.ActiveAPIKey, bool, error)
	// ResolveAPIAccessToken returns the OAuth access token the token names, if
	// it is active and issued for one of the identifiers of the Auth resource.
	ResolveAPIAccessToken(
		ctx context.Context, token input.AccessToken, auth []input.ResourceID, now time.Time,
	) (store.ActiveOAuthAccess, bool, error)
	// ResolveAccessToken returns the OAuth access token the token names, if it
	// is active, whichever resource it is for. UserInfo uses it.
	ResolveAccessToken(
		ctx context.Context, token input.AccessToken, now time.Time,
	) (store.ActiveOAuthAccess, bool, error)
}

// Why a request was refused. They are causes for the log only: the client is
// told just that it is not signed in, so a credential's state is no oracle.
var (
	errNoCredential    = errors.New("no credential")
	errAmbiguousCookie = errors.New("more than one session cookie")
	errAmbiguousBearer = errors.New("more than one Authorization header")
	errBothCredentials = errors.New("both a session cookie and a bearer token")
	errNotBearer       = errors.New("the Authorization header is not a Bearer token")
	errNotActive       = errors.New("no active credential")
	errNoAuthResource  = errors.New("the deployment has no auth resource")
	errNotAccessToken  = errors.New("the Authorization header is not an OAuth access token")
	errCookieNotUsable = errors.New("the route does not take the session cookie")
)

// Unauthenticated is the one answer to a credential that is not valid: 401
// unauthenticated. cause is for the log only. A feature that learns mid-request
// that its caller's session is gone returns it too.
func Unauthenticated(cause error) error {
	return unauthenticated(cause)
}

// unauthenticated is Unauthenticated as the classified error itself.
func unauthenticated(cause error) *apierr.Error {
	return apierr.New(apierr.Unauthorized, CodeUnauthenticated, "not signed in").WithCause(cause)
}

// unavailable is a failure to read the store, which says nothing about the token.
func unavailable(cause error) error {
	return apierr.Wrap(cause, apierr.Unavailable, store.CodeSessionVerifyFailed, "sessions are temporarily unavailable")
}

// credential authenticates an Authenticated route: it reads the one credential
// the request carries, parses it as the kind its carrier and tag say, and
// resolves it in the store.
//
// A request with both the cookie and a bearer token is refused rather than
// picking one, as two cookies are: whoever controls the other would decide.
func (r *router) credential(call *Call) result.Result[Principal] {
	return requestToken(call.Request, choose).
		MapErr(func(cause error) error { return unauthenticated(cause) }).
		Then(func(resolve resolver) (Principal, error) {
			return resolve(call, r).Get()
		})
}

// resolver resolves one parsed token in the store, and says who it speaks for.
type resolver func(call *Call, r *router) result.Result[Principal]

// carriers is what a request holds in each of the two places a credential may
// be; has says whether one was present, which an empty value is.
type carriers struct {
	cookie, bearer       string
	hasCookie, hasBearer bool
}

// requestToken reads the one token a request carries and returns how to resolve it.
func requestToken(req httpapi.Request, choice chooser) result.Result[resolver] {
	return cookieValue(req.Cookies).
		Map(func(c cookie) carriers { return carriers{cookie: c.value, hasCookie: c.present} }).
		Then(func(held carriers) (carriers, error) {
			return bearerValue(req.Authorization).
				Map(func(b bearerHeader) carriers {
					held.bearer, held.hasBearer = b.value, b.present

					return held
				}).
				Get()
		}).
		Then(func(held carriers) (resolver, error) { return choice(held).Get() })
}

// chooser picks the carrier a request used, and so how its token is resolved.
type chooser func(carriers) result.Result[resolver]

// choose picks the carrier the request used, and refuses a request that used
// both or neither.
func choose(held carriers) result.Result[resolver] {
	switch {
	case held.hasCookie && held.hasBearer:
		return result.Fail[resolver](errBothCredentials)
	case held.hasCookie:
		return result.Of(input.ParseSessionToken(held.cookie)).Map(resolveSession)
	case held.hasBearer:
		return chooseBearer(held.bearer)
	default:
		return result.Fail[resolver](errNoCredential)
	}
}

// chooseBearer picks the kind of the bearer token by its tag: an access token
// when it has that prefix, an API key otherwise, so the key parser refuses
// every other value.
func chooseBearer(value string) result.Result[resolver] {
	if strings.HasPrefix(value, secret.Prefix(secret.TagOAuthAccess)) {
		return result.Of(input.ParseAccessToken(value)).Map(resolveOAuthAccess)
	}

	return result.Of(input.ParseAPIKeyToken(value)).Map(resolveAPIKey)
}

// cookieValue returns the value of the session cookie. More than one cookie of
// that name, an empty one included, is refused rather than picking one.
func cookieValue(cookies []*http.Cookie) result.Result[cookie] {
	var found cookie

	count := 0

	for _, candidate := range cookies {
		if candidate.Name == CookieName {
			found.value = candidate.Value
			count++
		}
	}

	if count > 1 {
		return result.Fail[cookie](errAmbiguousCookie)
	}

	found.present = count == 1

	return result.Ok(found)
}

// cookie is what a request holds in the session cookie.
type cookie struct {
	value   string
	present bool
}

// bearerScheme is the Authorization scheme, case-insensitive, then one space.
const bearerScheme = "bearer "

// bearerValue returns the token of the Authorization header. Another scheme is
// refused, not ignored, so a client that sent a credential is never treated as
// having sent none.
func bearerValue(values []string) result.Result[bearerHeader] {
	switch len(values) {
	case 0:
		return result.Ok(bearerHeader{})
	case 1:
		scheme := len(bearerScheme)
		if len(values[0]) < scheme || !strings.EqualFold(values[0][:scheme], bearerScheme) {
			return result.Fail[bearerHeader](errNotBearer)
		}

		return result.Ok(bearerHeader{value: values[0][scheme:], present: true})
	default:
		return result.Fail[bearerHeader](errAmbiguousBearer)
	}
}

// bearerHeader is what a request holds in the Authorization header.
type bearerHeader struct {
	value   string
	present bool
}

// resolveSession resolves token as a session.
func resolveSession(token input.SessionToken) resolver {
	return func(call *Call, r *router) result.Result[Principal] {
		active, found, err := r.creds.ResolveSession(call.Request.Context, token, r.now())

		return resolved(sessionPrincipal(active), found, err)
	}
}

// resolveAPIKey resolves token as an API key.
func resolveAPIKey(token input.APIKeyToken) resolver {
	return func(call *Call, r *router) result.Result[Principal] {
		active, found, err := r.creds.ResolveAPIKey(call.Request.Context, token, r.now())

		return resolved(keyPrincipal(active), found, err)
	}
}

// resolveOAuthAccess resolves token as an OAuth access token at authsu's own
// API. Only a token issued for an identifier of the Auth resource is found; any
// other is answered as a token that does not exist, so a refusal does not reveal
// that it is live. See docs/oauth_design.md.
func resolveOAuthAccess(token input.AccessToken) resolver {
	return func(call *Call, r *router) result.Result[Principal] {
		return authResource(r.resources(call.Getenv(config.VarAPIOrigin))).
			Then(func(own []input.ResourceID) (Principal, error) {
				active, found, err := r.creds.ResolveAPIAccessToken(call.Request.Context, token, own, r.now())

				return resolved(oauthPrincipal(active), found, err).Get()
			})
	}
}

// authResource finds every identifier of the Auth resource of table and parses
// each as a resource id. An empty table has none, which is a refusal.
func authResource(table audience.Table) result.Result[[]input.ResourceID] {
	own := table.Identifiers(table.Auth())
	if len(own) == 0 {
		return result.Fail[[]input.ResourceID](unauthenticated(errNoAuthResource))
	}

	ids := make([]input.ResourceID, 0, len(own))

	for _, identifier := range own {
		id, err := input.ParseResourceID(identifier.String(), table)
		// coverage:ignore: a table's own identifiers are exactly what Parse finds them by
		if err != nil {
			return result.Fail[[]input.ResourceID](unauthenticated(err))
		}

		ids = append(ids, id)
	}

	return result.Ok(ids)
}

// resolved is the outcome of a read of a credential. A store failure is 503,
// never a 401, so a client does not take an outage for a sign-out.
func resolved(who Principal, found bool, err error) result.Result[Principal] {
	switch {
	case err != nil:
		return result.Fail[Principal](unavailable(err))
	case !found:
		return result.Fail[Principal](unauthenticated(errNotActive))
	default:
		return result.Ok(who)
	}
}

// SessionOAuthScope is the OAuth scope a signed-in session holds at UserInfo.
const SessionOAuthScope = "openid profile email"

// identified authenticates an Identified route as credential does, but the
// cookie is a session (refused when bearerOnly) and the header is an OAuth
// access token of any resource. Any other kind is 401, not 403, since this
// endpoint does not take it at all. See docs/oauth_design.md.
func (r *router) identified(call *Call, bearerOnly bool) result.Result[Principal] {
	return requestToken(call.Request, identifiedChoice(bearerOnly)).
		MapErr(func(cause error) error { return unauthenticated(cause) }).
		Then(func(resolve resolver) (Principal, error) {
			return resolve(call, r).Get()
		})
}

// identifiedChoice is the choice of carrier of an Identified route.
func identifiedChoice(bearerOnly bool) chooser {
	return func(held carriers) result.Result[resolver] {
		switch {
		case held.hasCookie && held.hasBearer:
			return result.Fail[resolver](errBothCredentials)
		case held.hasCookie && bearerOnly:
			return result.Fail[resolver](errCookieNotUsable)
		case held.hasCookie:
			return result.Of(input.ParseSessionToken(held.cookie)).Map(resolveIdentifiedSession)
		case held.hasBearer && strings.HasPrefix(held.bearer, secret.Prefix(secret.TagOAuthAccess)):
			return result.Of(input.ParseAccessToken(held.bearer)).Map(resolveAccessToken)
		case held.hasBearer:
			return result.Fail[resolver](errNotAccessToken)
		default:
			return result.Fail[resolver](errNoCredential)
		}
	}
}

// resolveIdentifiedSession resolves token as a session, as UserInfo's cookie.
func resolveIdentifiedSession(token input.SessionToken) resolver {
	return func(call *Call, r *router) result.Result[Principal] {
		active, found, err := r.creds.ResolveSession(call.Request.Context, token, r.now())

		who := sessionPrincipal(active)
		who.OAuthScope = SessionOAuthScope

		return resolved(who, found, err)
	}
}

// resolveAccessToken resolves token as an OAuth access token of any resource,
// for UserInfo. The principal holds the token's own OAuth scope as stored and no
// authsu scope.
func resolveAccessToken(token input.AccessToken) resolver {
	return func(call *Call, r *router) result.Result[Principal] {
		active, found, err := r.creds.ResolveAccessToken(call.Request.Context, token, r.now())

		who := oauthPrincipal(active)
		who.Scope, who.OAuthScope = scope.List{}, active.Scope

		return resolved(who, found, err)
	}
}

// sessionPrincipal is who a session speaks for. Its scope is the constant
// SessionScope, not stored.
func sessionPrincipal(active store.ActiveSession) Principal {
	granted := SessionScope()

	return Principal{
		UserID:     active.UserID,
		Role:       active.Role,
		SecretID:   active.ID,
		Kind:       KindSession,
		OrgID:      active.OrgID,
		AgentID:    "",
		SandboxID:  "",
		Scope:      granted,
		AgentScope: scope.List{},
	}
}

// keyPrincipal is who an API key speaks for. A damaged stored list reads as
// empty and grants nothing.
func keyPrincipal(active store.ActiveAPIKey) Principal {
	keyScope := scope.Read(active.Scope)
	agentScope := scope.Read(active.AgentScopes)

	return Principal{
		UserID:     active.UserID,
		Role:       active.Role,
		SecretID:   active.ID,
		Kind:       KindAPIKey,
		OrgID:      active.OrgID,
		AgentID:    active.AgentID,
		SandboxID:  active.SandboxID,
		Scope:      keyScope,
		AgentScope: agentScope,
	}
}

// oauthPrincipal is who an OAuth access token speaks for at authsu's own API:
// the user of its grant, and the agent that holds it, if any. It is treated as an
// API key is.
func oauthPrincipal(active store.ActiveOAuthAccess) Principal {
	return Principal{
		UserID:     active.UserID,
		Role:       active.Role,
		SecretID:   active.ID,
		Kind:       KindOAuthAccess,
		OrgID:      active.OrgID,
		AgentID:    active.AgentID,
		SandboxID:  active.SandboxID,
		Scope:      oauthScope(active.Scope),
		AgentScope: scope.Read(active.AgentScopes),
		// The write of a user-held grant also refuses an agent, so the second test only guards that invariant.
		FirstParty: active.HeldByUser && active.AgentID == "",
	}
}

// oauthScope is the credential list of an access token's stored scope text: the
// names that are scopes of the Auth resource, in order, each once. Text is cut
// on the single space only, with no trimming or case-folding, so a damaged
// value can only narrow the list.
func oauthScope(stored string) scope.List {
	kept := scope.List{}

	for name := range strings.SplitSeq(stored, " ") {
		if slices.Contains(audience.OwnOf(audience.KindAuth), scope.Scope(name)) && !slices.Contains(kept, name) {
			kept = append(kept, name)
		}
	}

	return kept
}
