//go:build e2e

//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package e2e_test

// oauth_mcpresource_test.go: the app's MCP endpoint is a second identifier of the app, not a
// third resource. See docs/oauth_design.md.

import (
	"net/http"
	"net/url"
	"testing"
)

// oauthMCPResource is the development table's identifier of the app's MCP endpoint.
const oauthMCPResource = oauthResource + "/mcp"

// approveFor approves a grant naming the resource, as the session's user.
func approveFor(t *testing.T, session, resource string) (approved, tokens) {
	t.Helper()

	a := approveWith(t, newOAuthClient(t), session, newAgentChoice("mcp-"+resource[len(resource)-3:]),
		func(q url.Values) { q.Set(paramResource, resource) })

	return a, a.mustExchange(t)
}

// TestOAuthTheMCPEndpointIsAnIdentifierOfTheApp: a client may name either identifier, is granted
// the app's scopes either way, and the app's introspection answers for both and says which the
// token is bound to.
//
//nolint:paralleltest // shares one database
func TestOAuthTheMCPEndpointIsAnIdentifierOfTheApp(t *testing.T) {
	holder := newOAuthHolder(t)

	for _, resource := range []string{oauthResource, oauthMCPResource} {
		t.Run(resource, func(t *testing.T) {
			_, issued := approveFor(t, holder.session, resource)

			got, body := introspect(t, issued.AccessToken)
			if !got.Active || got.Aud != resource || got.Scope != "mcp:read mcp:write" {
				t.Errorf("introspection = %s, want active for %s with the app's scopes", body, resource)
			}

			send(t, request{path: pathOrg, bearer: issued.AccessToken}).
				expect(t, "the app's token at authsu's API", http.StatusUnauthorized, codeUnauthenticated)
		})
	}
}

// TestOAuthTheMCPEndpointTakesNoScopeOfAuthsu: the identifier is the app, so authsu's own scopes
// are refused there.
//
//nolint:paralleltest // shares one database
func TestOAuthTheMCPEndpointTakesNoScopeOfAuthsu(t *testing.T) {
	newOAuthHolder(t)

	for _, scope := range []string{"org:read", "mcp:read org:read", "agent:create"} {
		client := newOAuthClient(t)
		query := client.authorizeQuery(newPKCE())
		query.Set(paramResource, oauthMCPResource)
		query.Set(paramScope, scope)

		got := authorize(t, query)
		if got.status != http.StatusFound || got.locationURL(t).Query().Get("error") != "invalid_scope" {
			t.Errorf("scope %q at the MCP endpoint = %d %s, want invalid_scope", scope, got.status, got.location())
		}
	}
}

// TestOAuthAGrantIsRefreshedForItsOwnIdentifierOnly: a refresh may name the identifier the grant
// was made for, and the other identifier of the same resource is another target.
//
//nolint:paralleltest // shares one database
func TestOAuthAGrantIsRefreshedForItsOwnIdentifierOnly(t *testing.T) {
	holder := newOAuthHolder(t)
	a, issued := approveFor(t, holder.session, oauthMCPResource)

	for _, named := range []string{oauthResource, authAudience, oauthMCPResource + "/"} {
		form := a.refreshForm(issued.RefreshToken)
		form.Set(paramResource, named)

		postForm(t, pathOAuthToken, form).expectOAuth(t, "refresh naming "+named, http.StatusBadRequest, "invalid_target")
	}

	form := a.refreshForm(issued.RefreshToken)
	form.Set(paramResource, oauthMCPResource)

	refreshed := mustTokens(t, postForm(t, pathOAuthToken, form))

	if got, _ := introspect(t, refreshed.AccessToken); !got.Active || got.Aud != oauthMCPResource {
		t.Errorf("the refreshed token = %+v, want active for the MCP endpoint", got)
	}
}

// TestOAuthAnExchangeTakesASubjectForEitherIdentifier: the app's token exchange accepts a subject
// bound to the origin or to the MCP endpoint, and issues for authsu's API alone.
//
//nolint:paralleltest // shares one database
func TestOAuthAnExchangeTakesASubjectForEitherIdentifier(t *testing.T) {
	holder := newOAuthHolder(t)

	for _, resource := range []string{oauthResource, oauthMCPResource} {
		_, issued := approveFor(t, holder.session, resource)

		form := exchangeForm(issued.AccessToken)
		form.Set("scope", "org:read")

		got := postExchange(t, form)
		got.expect(t, "exchange for a subject bound to "+resource, http.StatusOK, "")

		for _, audience := range []string{oauthResource, oauthMCPResource} {
			form := exchangeForm(issued.AccessToken)
			form.Set("audience", audience)

			postExchange(t, form).expectOAuth(t, "exchange for audience "+audience, http.StatusBadRequest, "invalid_target")
		}
	}
}

// TestOAuthTheAppsIdentifiersSupersedeEachOther: a user holds one live grant per client and
// resource, and the app is one resource whichever identifier a grant names.
//
//nolint:paralleltest // shares one database
func TestOAuthTheAppsIdentifiersSupersedeEachOther(t *testing.T) {
	holder := newOAuthHolder(t)

	tests := []struct {
		name         string
		older, newer string
		olderLive    bool
	}{
		{"the MCP endpoint ends the origin's", oauthResource, oauthMCPResource, false},
		{"the origin ends the MCP endpoint's", oauthMCPResource, oauthResource, false},
		{"the MCP endpoint ends its own", oauthMCPResource, oauthMCPResource, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newOAuthClient(t)

			older := approveWith(t, client, holder.session, newAgentChoice("older"),
				func(q url.Values) { q.Set(paramResource, tt.older) })
			newer := approveWith(t, client, holder.session, newAgentChoice("newer"),
				func(q url.Values) { q.Set(paramResource, tt.newer) })

			olderTokens := older.mustExchange(t)
			newerTokens := newer.mustExchange(t)

			if got, _ := introspect(t, newerTokens.AccessToken); !got.Active {
				t.Error("the newer grant's token is not active")
			}

			if got, _ := introspect(t, olderTokens.AccessToken); got.Active != tt.olderLive {
				t.Errorf("the older grant's token active = %v, want %v", got.Active, tt.olderLive)
			}
		})
	}
}
