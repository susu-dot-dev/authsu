//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package oauth_test

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/oauth"
)

// This file holds that the App's MCP endpoint is an identifier of the App and not a third
// resource: a client may name either, and what differs is the audience the token carries.

// mcpGrantRig consents to a grant naming the identifier, with scope, and exchanges its code.
func mcpGrantRig(t *testing.T, identifier, scope string) (*rig, tokenBody) {
	t.Helper()

	r := newRig(t)
	code := r.approve(func(v url.Values) {
		v.Set("resource", identifier)
		v.Set("scope", scope)
	})

	r.now = r.now.Add(30 * time.Second)
	tokens := wantTokens(t, r.postForm(oauth.PathToken, codeForm(code)))
	r.now = r.now.Add(time.Minute)

	return r, tokens
}

// TestEitherIdentifierOfTheAppIsGrantedTheAppsScopes: whichever identifier the request names,
// the same scopes are granted, the token is bound to that identifier, and introspection by the
// App's client answers for both and says which.
func TestEitherIdentifierOfTheAppIsGrantedTheAppsScopes(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		identifier string
		scope      string
		want       string
	}{
		"the origin, with a scope of each kind":       {resourceURL, "openid pages:read mcp:write", "pages:read mcp:write"},
		"the MCP endpoint, with a scope of each kind": {mcpResourceURL, "openid pages:read mcp:write", "pages:read mcp:write"},
		"the MCP endpoint, with every app scope":      {mcpResourceURL, "pages:read pages:write pages:share pages:policy mcp:read mcp:write", "pages:read pages:write pages:share pages:policy mcp:read mcp:write"},
		"the MCP endpoint, with profile and email":    {mcpResourceURL, "openid profile email mcp:read", "profile email mcp:read"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r, tokens := mcpGrantRig(t, tt.identifier, tt.scope)

			got := r.introspected(tokens.access)
			if got["active"] != true || got["aud"] != tt.identifier || got["scope"] != tt.want {
				t.Errorf("introspection = %v, want active for %s with scope %q", got, tt.identifier, tt.want)
			}
		})
	}
}

// TestTheMCPIdentifierTakesNoScopeOfAuth: the MCP identifier is the App, so the scopes of
// authsu's own API are refused there as at the origin.
func TestTheMCPIdentifierTakesNoScopeOfAuth(t *testing.T) {
	t.Parallel()

	for _, identifier := range []string{resourceURL, mcpResourceURL} {
		for _, scope := range []string{"org:read", "pages:read org:read", "agent:create", "directory:read"} {
			t.Run(identifier+" "+scope, func(t *testing.T) {
				t.Parallel()

				r := newRig(t)
				params := authorizeParams()
				params.Set("resource", identifier)
				params.Set("scope", scope)

				wantClientError(t, r, r.authorize(params), redirectURL, "invalid_scope", descInvalidScope, "xyz")
			})
		}
	}
}

// TestAGrantIsRefreshedForItsOwnIdentifierOnly: a refresh may name the identifier the grant was
// made for, and the other identifier of the same resource is another target; the refreshed
// token keeps the grant's identifier as its audience.
func TestAGrantIsRefreshedForItsOwnIdentifierOnly(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		granted string
		named   string
		ok      bool
	}{
		"the MCP endpoint, named":              {mcpResourceURL, mcpResourceURL, true},
		"the MCP endpoint, not named":          {mcpResourceURL, "", true},
		"the MCP endpoint, the origin named":   {mcpResourceURL, resourceURL, false},
		"the origin, the MCP endpoint named":   {resourceURL, mcpResourceURL, false},
		"the origin, named":                    {resourceURL, resourceURL, true},
		"the MCP endpoint, authsu named":       {mcpResourceURL, authResourceURL, false},
		"the MCP endpoint, a lookalike named":  {mcpResourceURL, mcpResourceURL + "/", false},
		"the MCP endpoint, upper case named":   {mcpResourceURL, resourceURL + "/MCP", false},
		"the origin, a path of it named":       {resourceURL, resourceURL + "/x", false},
		"the MCP endpoint, the empty string":   {mcpResourceURL, "", true},
		"the MCP endpoint, another host named": {mcpResourceURL, "https://evil.example/mcp", false},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r, tokens := mcpGrantRig(t, tt.granted, "mcp:read")

			form := refreshForm(tokens.refresh)
			if tt.named != "" {
				form.Set("resource", tt.named)
			}

			rec := r.postForm(oauth.PathToken, form)

			if !tt.ok {
				wantOAuthError(t, rec, http.StatusBadRequest, codeInvalidTarget)

				return
			}

			refreshed := wantTokens(t, rec)

			if got := r.introspected(refreshed.access); got["active"] != true || got["aud"] != tt.granted {
				t.Errorf("the refreshed token = %v, want active for %s", got, tt.granted)
			}
		})
	}
}

// TestAnExchangeAcceptsASubjectForEitherIdentifier: the App's token exchange takes a subject
// token bound to the origin or to the MCP endpoint, and what it issues is for authsu alone.
func TestAnExchangeAcceptsASubjectForEitherIdentifier(t *testing.T) {
	t.Parallel()

	for _, identifier := range []string{resourceURL, mcpResourceURL} {
		t.Run(identifier, func(t *testing.T) {
			t.Parallel()

			r, tokens := mcpGrantRig(t, identifier, "mcp:read")
			exchange := &exchangeRig{rig: r, subject: tokens.access}

			issued := wantExchange(t, exchange.post(exchange.exchangeForm(), ""), allowedScopes)

			if r.activeAt(issued, authResourceURL) != true || r.active(issued) {
				t.Errorf("the exchanged token is live at the App's introspection or not at authsu's API")
			}
		})
	}
}

// TestAnExchangeIssuesNothingForTheMCPAudience: only authsu's own API is an audience of an
// exchange, whichever identifier of the App is asked for.
func TestAnExchangeIssuesNothingForTheMCPAudience(t *testing.T) {
	t.Parallel()

	for _, audience := range []string{resourceURL, mcpResourceURL} {
		t.Run(audience, func(t *testing.T) {
			t.Parallel()

			r, tokens := mcpGrantRig(t, mcpResourceURL, "mcp:read")
			exchange := &exchangeRig{rig: r, subject: tokens.access}

			form := exchange.exchangeForm()
			form.Set("audience", audience)

			wantOAuthError(t, exchange.post(form, ""), http.StatusBadRequest, codeInvalidTarget)

			if len(r.store.tokens) != 0 {
				t.Errorf("%d tokens issued for the App as an audience", len(r.store.tokens))
			}
		})
	}
}

// TestANewerGrantForEitherIdentifierSupersedesAnOlderForEither: the App is one resource, so a
// user holds one live grant per client of it, whichever identifier it was made for.
func TestANewerGrantForEitherIdentifierSupersedesAnOlderForEither(t *testing.T) {
	t.Parallel()

	same := func(resource string) grantSpec { return grantSpec{user: userA, client: clientURL, resource: resource} }

	tests := map[string]supersedeScenario{
		"the MCP endpoint ends the origin's": {
			grants: []grantSpec{same(resourceURL), same(mcpResourceURL)}, exchanges: []int{0, 1}, live: []int{1},
		},
		"the origin ends the MCP endpoint's": {
			grants: []grantSpec{same(mcpResourceURL), same(resourceURL)}, exchanges: []int{0, 1}, live: []int{1},
		},
		"the MCP endpoint ends its own": {
			grants: []grantSpec{same(mcpResourceURL), same(mcpResourceURL)}, exchanges: []int{0, 1}, live: []int{1},
		},
		"an older code exchanged after the newer never ends it": {
			grants: []grantSpec{same(resourceURL), same(mcpResourceURL)}, exchanges: []int{1, 0}, live: []int{1},
		},
		"a grant for authsu stays": {
			grants: []grantSpec{same(authResourceURL), same(mcpResourceURL)}, exchanges: []int{0, 1}, live: []int{0, 1},
		},
		"a grant of another user stays": {
			grants:    []grantSpec{{user: userB, client: clientURL, resource: resourceURL}, same(mcpResourceURL)},
			exchanges: []int{0, 1}, live: []int{0, 1},
		},
		"a grant of another client stays": {
			grants:    []grantSpec{{user: userA, client: otherClientURL, resource: resourceURL}, same(mcpResourceURL)},
			exchanges: []int{0, 1}, live: []int{0, 1},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			issued := r.exchangeAll(tt, r.consentAll(tt.grants))

			for i, tokens := range issued {
				if got, want := r.activeAt(tokens.access, tt.grants[i].resource), slices.Contains(tt.live, i); got != want {
					t.Errorf("grant %d (%s): live = %v, want %v", i, tt.grants[i].resource, got, want)
				}
			}
		})
	}
}

// TestEitherIdentifierOfAuthsuIsATokenForItsAPI: a client that names authsu's MCP endpoint as the
// resource (as one told so by the protected resource metadata does) is granted authsu's scopes, the
// token is bound to that identifier, and the token is a credential at authsu's API as one for the
// origin is. It is no token of the App's.
func TestEitherIdentifierOfAuthsuIsATokenForItsAPI(t *testing.T) {
	t.Parallel()

	for _, identifier := range []string{authResourceURL, authMCPResourceURL} {
		t.Run(identifier, func(t *testing.T) {
			t.Parallel()

			r, tokens := mcpGrantRig(t, identifier, "org:read")

			if !r.activeAt(tokens.access, authResourceURL) {
				t.Errorf("a token for %s is no credential at authsu's API", identifier)
			}

			if r.active(tokens.access) {
				t.Errorf("a token for %s is live at the App's introspection", identifier)
			}

			refreshed := wantTokens(t, r.postForm(oauth.PathToken, withParams(refreshForm(tokens.refresh), setParam("resource", identifier))))
			if !r.activeAt(refreshed.access, authResourceURL) {
				t.Errorf("a refreshed token for %s is no credential at authsu's API", identifier)
			}
		})
	}
}

// TestAGrantIsRefreshedForAuthsusOwnIdentifierOnly: as for the App, the other identifier of the
// same resource is another target.
func TestAGrantIsRefreshedForAuthsusOwnIdentifierOnly(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		granted, named string
		ok             bool
	}{
		"the MCP endpoint, named":            {authMCPResourceURL, authMCPResourceURL, true},
		"the origin, named":                  {authResourceURL, authResourceURL, true},
		"the MCP endpoint, the origin named": {authMCPResourceURL, authResourceURL, false},
		"the origin, the MCP endpoint named": {authResourceURL, authMCPResourceURL, false},
		"the MCP endpoint, the App named":    {authMCPResourceURL, mcpResourceURL, false},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r, tokens := mcpGrantRig(t, tt.granted, "org:read")

			rec := r.postForm(oauth.PathToken, withParams(refreshForm(tokens.refresh), setParam("resource", tt.named)))
			if !tt.ok {
				wantOAuthError(t, rec, http.StatusBadRequest, codeInvalidTarget)

				return
			}

			if !r.activeAt(wantTokens(t, rec).access, authResourceURL) {
				t.Errorf("the token refreshed for %s is no credential at authsu's API", tt.named)
			}
		})
	}
}
