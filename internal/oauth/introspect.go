package oauth

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Introspection is the body of POST /oauth/introspect (RFC 7662 section 2.2).
// Active is false, and every other member is absent, for any token that is not a
// live access token issued for the resource the authenticated caller is.
// Otherwise:
//
//   - Scope is the token's EFFECTIVE scope, space-delimited, in the token's own
//     order: the scopes the access token carries (the grant's, or the narrower list
//     a refresh asked for), limited to those the caller's resource defines now,
//     and, when an agent holds the grant, to those the agent allows now: its scopes
//     for the names that are authsu's own, its app scopes for the app's. See
//     effectiveScope. It is absent when
//     nothing is left: the token is live and grants nothing at the resource (RFC
//     7662 makes the member optional). ClientID is the client the token was issued
//     to.
//   - Sub is the user's id, who the request speaks for, and Act is the actor
//     claim of RFC 8693 section 4.1, whose sub is the id of the agent that holds
//     the grant, who acts for them (a resource server that attributes what it
//     does wants both). Act is absent when no agent holds the grant: the user
//     does.
//   - Aud is the resource, and Iss is this server's issuer.
//   - Oid is the id of the organization the user belongs to (an extension member,
//     and the claim of the same name in the ID token). An account's organization
//     is fixed when it is created, so this is the same at every question and in
//     every ID token of the user.
//   - Exp and Iat are the token's expiry and issue time, as integers of seconds
//     within 2^53-1. A replaced token has the issue time of its replacement.
type Introspection struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`  //nolint:tagliatelle // RFC 7662 section 2.2 names this member
	TokenType string `json:"token_type,omitempty"` //nolint:tagliatelle // RFC 7662 section 2.2 names this member
	Exp       int64  `json:"exp,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Sub       string `json:"sub,omitempty"`
	Act       *Actor `json:"act,omitempty"`
	Aud       string `json:"aud,omitempty"`
	Iss       string `json:"iss,omitempty"`
	Oid       string `json:"oid,omitempty"`
}

// Actor is the actor claim (act) of RFC 8693 section 4.1: the party acting for
// the subject. Its Sub is the agent's id. It is a pointer so that an answer
// that has no actor omits the member entirely, and it is shared by the ID token
// and the introspection answer so the two name the agent the same way.
type Actor struct {
	Sub string `json:"sub"`
}

// introspect answers POST /oauth/introspect (RFC 7662). The caller is the app
// client (AppClientID), the one resource server that is not authsu, and it
// authenticates as RFC 7662 section 2.1 requires, with the secret it already
// shares with this Worker for the token exchange (authenticateApp: the same
// client_secret_basic or client_secret_post, the same rules). A caller that does
// not is 401 invalid_client, with the Basic challenge, before the token is looked
// at, so the secret cannot be tried against anything else of the request.
//
// # The order: the form's syntax, then the client, then the token
//
// The form is parsed first, so a form that repeats a parameter the endpoint reads
// (token, token_type_hint, client_id, client_secret) is 400 invalid_request
// whoever sent it, with or without credentials, right or wrong. That is
// deliberate: RFC 6749 section 3.1 forbids a repeat and a request that does is
// malformed before it is anyone's, and the answer says nothing about any token or
// secret (it is the same for every caller and every value, so it is no oracle).
// Only after the syntax is accepted is the client authenticated, and only after
// that is the token required and looked at. A client that fails to authenticate
// therefore learns nothing of tokens, and one that sends a malformed form learns
// nothing of its secret.
// TestIntrospectOrder pins this for each repeated parameter against no, wrong and
// right credentials.
//
// # The audience is the caller's
//
// The resource a token must be for is a fact about who authenticated and not a
// claim of the request: the authenticated client is the app, so the token must be
// for the App resource (audience.Table.App). There is no resource parameter.
// One that is sent is an unknown parameter and is ignored (RFC 7662 section 2.1
// and RFC 6749 section 3.1, as at the token endpoint: ParseParams ignores what it
// is not asked for, even a repeat of it), so a caller cannot choose, or be
// confused about, what it is told of. A token for another resource, authsu's own
// API (one a token exchange issued, say), is not the app's to ask about and is
// {"active":false}, which is also how a token that leaked from one service is of
// no use at another.
//
// # The answer
//
// After the caller is authenticated the request needs the token, or it is an
// invalid_request. Everything after that is a 200, and the answer is
// {"active":false} for every way the token can fail to be a live access token for
// the caller's resource, the one answer for all of them, so the endpoint is no
// oracle:
//
//   - a token that is not an access token (a refresh token, a code, a session or
//     an API key, anything), and a token that is malformed;
//   - an access token that is unknown, expired or revoked, whose grant, account
//     or agent is revoked, or that was issued for another resource.
//
// token_type_hint (RFC 7662 section 2.1) is a recognised parameter, so a repeat of
// it is refused as any is, and then ignored, as at revocation: it is an
// optimisation, an unrecognised or wrong one must not make the request fail, and
// a token says what it is by its prefix, which is all the parsers read. Only an
// access token is introspectable here, so a refresh token is inactive, whatever
// hint came with it.
//
// There is no CORS (a server calls it, not a browser) and the answer is never
// cached (the boundary sets Cache-Control: no-store).
func (d Deps) introspect(call *auth.Call) result.Result[httpapi.Response] {
	now := d.Now()

	return result.Of(call.Config()).
		Then(func(cfg config.Config) (httpapi.Response, error) {
			return call.Request.FormParams(introspectParams()...).
				MapErr(refusing(oauthInvalidRequest)).
				Then(func(params httpapi.Params) (Introspection, error) {
					return d.authenticateApp(call, params).
						Then(func(struct{}) (string, error) {
							return required(params, "token").MapErr(refusing(oauthInvalidRequest)).Get()
						}).
						Then(func(raw string) (Introspection, error) { return d.answer(call, cfg, raw, now).Get() }).
						Get()
				}).
				Map(func(out Introspection) httpapi.Response { return httpapi.JSON(http.StatusOK, out) }).
				Get()
		})
}

// introspectParams are the parameters introspection reads: the token and its
// optional hint, and the two the client authenticates with.
func introspectParams() []string {
	return []string{"token", "token_type_hint", paramClientID, paramClientSecret}
}

// answer reads the token, if it parses as an access token, and answers for what
// the store finds for the App resource, which is the caller's. A token that does
// not parse is not a failure: it is an answer, the inactive one, and it reaches
// the store no more than any other token that is not live.
func (d Deps) answer(call *auth.Call, cfg config.Config, raw string, now time.Time) result.Result[Introspection] {
	table := d.table(cfg)

	token, tokenErr := input.ParseAccessToken(raw)
	target, targetErr := input.ParseResourceID(table.App().String(), table)

	// A table with no App resource (a deployment of no resources) has nothing to
	// answer for. The deployment's tables hold both resources, so this is the
	// defence of a table that does not.
	if tokenErr != nil || targetErr != nil {
		return result.Ok(Introspection{})
	}

	live, found, err := d.Store.IntrospectAccessToken(call.Request.Context, token, target, now)

	return result.Of(live, err).Map(func(live store.ActiveAccessToken) Introspection {
		if !found {
			return Introspection{}
		}

		return activeIntrospection(cfg, live, target)
	})
}

// activeIntrospection is the answer for a live access token of the resource the
// caller is, which the store matched against the token's own.
func activeIntrospection(cfg config.Config, live store.ActiveAccessToken, resource input.ResourceID) Introspection {
	out := Introspection{
		Active: true, Scope: effectiveScope(live, resource), ClientID: live.ClientID, TokenType: bearer,
		Exp: live.ExpiresAt.Unix(), Iat: live.IssuedAt.Unix(), Sub: live.UserID, Act: nil,
		Aud: live.Resource, Iss: cfg.API.String, Oid: live.OrgID,
	}

	if live.AgentID != "" {
		out.Act = &Actor{Sub: live.AgentID}
	}

	return out
}

// effectiveScope is what the token may do at its resource, now. It is computed
// here, at every question, from what is stored, and never stored itself: the names
// of the token's own scope that
//
//   - the resource the caller is defines, now (audience.Allowed), so a scope
//     removed from the resource cuts the live tokens that hold it, and the
//     protocol words and any name that is not the resource's (openid, a name no
//     longer defined, a repeat) are dropped;
//   - the agent that holds the grant, if one does, allows now, from the list that
//     matches who owns the name (audience.Owner):
//     authsu's own names (the authsu resource defines them) must be in the agent's
//     scopes, read as scope.Read reads it and expanded (scope.List.Expand), and
//     the app's own names (pages:*, mcp:*) must be in the agent's app_scopes, read
//     as audience.ReadAppScopes reads it. Narrowing either list shows at the next
//     question, and an agent whose list is empty or damaged allows nothing of what
//     that list governs.
//
// The OpenID Connect words (profile, email), which both resources define, and a
// grant the user holds (no agent) are limited by the resource alone: the words are
// no agent's to give, and the user is limited by their own role at the resource,
// which this server does not know. A name no resource owns is not the resource's
// either, so the first term has already dropped it.
//
// The order is the token's, each name once, so what a resource server reads is
// what the client was told. The token's text is cut on the single space and each
// name kept only if it is exactly the resource's, as at authsu's own API
// (auth.oauthScope), so a damaged value fails closed and can only narrow.
//
// An empty result is not inactive: the token is live. The member is omitted.
func effectiveScope(live store.ActiveAccessToken, resource input.ResourceID) string {
	allowed := audience.Allowed(resource.Resource())
	agent := scope.Read(live.AgentScopes).Expand()
	kept := make([]string, 0, len(allowed))

	for name := range strings.SplitSeq(live.Scope, " ") {
		defined := slices.Contains(allowed, scope.Scope(name))
		permitted := live.AgentID == "" || agentAllows(live, agent, scope.Scope(name))

		if defined && permitted && !slices.Contains(kept, name) {
			kept = append(kept, name)
		}
	}

	return strings.Join(kept, " ")
}

// agentAllows reports whether the agent that holds the grant allows the scope: the
// list of the resource that owns the name must hold it (agent is the agent's
// expanded authsu list, live.AgentAppScopes its app list). A name no resource owns
// alone, the OpenID Connect words, is not the agent's to allow or refuse.
func agentAllows(live store.ActiveAccessToken, agent scope.Set, name scope.Scope) bool {
	owner, owned := audience.Owner(name)

	switch {
	case owned && owner == audience.KindAuth:
		return agent.Has(name)
	case owned && owner == audience.KindApp:
		return slices.Contains(live.AgentAppScopes.Claim(), string(name))
	default:
		return true
	}
}
