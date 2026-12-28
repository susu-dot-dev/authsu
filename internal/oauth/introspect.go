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

// Introspection is the RFC 7662 answer. Active is false, and every other member
// absent, for any token that is not a live access token for the caller's
// resource. Scope is the effective scope (see effectiveScope).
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
	// Roles is a pointer so an inactive answer omits it while an active answer
	// without roles writes [].
	Roles *[]string `json:"roles,omitempty"`
}

// Actor is the RFC 8693 actor claim: Sub is the id of the agent acting for the
// subject.
type Actor struct {
	Sub string `json:"sub"`
}

// introspect answers POST /oauth/introspect (RFC 7662) for the app client: form
// syntax, then client, then token. Every way a token can fail to be live is the
// same {"active":false}. See docs/oauth_design.md.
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

func introspectParams() []string {
	return []string{"token", "token_type_hint", paramClientID}
}

// answer looks the token up for the App resource, which is the caller's. A token
// that does not parse is the inactive answer, not a failure.
func (d Deps) answer(call *auth.Call, cfg config.Config, raw string, now time.Time) result.Result[Introspection] {
	table := d.table(cfg)

	token, tokenErr := input.ParseAccessToken(raw)
	target, targetErr := input.ParseResourceID(table.App().String(), table)

	if tokenErr != nil || targetErr != nil {
		return result.Ok(Introspection{})
	}

	live, found, err := d.Store.IntrospectAccessToken(
		call.Request.Context, token, identifiersOf(table, target), now)

	return result.Of(live, err).Map(func(live store.ActiveAccessToken) Introspection {
		if !found {
			return Introspection{}
		}

		return activeIntrospection(cfg, live, target)
	})
}

func activeIntrospection(cfg config.Config, live store.ActiveAccessToken, resource input.ResourceID) Introspection {
	roles := userRoles(roleSet{role: live.Role, orgAdmin: live.OrgAdmin})
	out := Introspection{
		Active: true, Scope: effectiveScope(live, resource), ClientID: live.ClientID, TokenType: bearer,
		Exp: live.ExpiresAt.Unix(), Iat: live.IssuedAt.Unix(), Sub: live.UserID, Act: nil,
		Aud: live.Resource, Iss: cfg.API.String, Oid: live.OrgID, Roles: &roles,
	}

	if live.AgentID != "" {
		out.Act = &Actor{Sub: live.AgentID}
	}

	return out
}

// effectiveScope is the token's names that the resource still defines and, when
// an agent holds the grant, that the agent still allows. It is computed at every
// question and never stored; a damaged value can only narrow.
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

// agentAllows reports whether the list of the resource that owns the name holds
// it. The OpenID Connect words are not the agent's to allow or refuse.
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
