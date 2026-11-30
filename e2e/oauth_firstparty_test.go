//go:build e2e

//nolint:goconst,funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// oauth_firstparty_test.go drives the trusted client's login of docs/oauth_design.md
// through the real Worker: the trusted client (http://localhost:9894, the
// development table's entry, because the Worker's API_ORIGIN is localhost), either
// resource, consent with no agent (the grant is held by the user), and the ID token
// verified against the key set with the standard library.
//
// The trusted client's id is fixed by the Worker's code, so the document is served
// from this process on that port, and the tests that use it cannot run beside
// another that does: they take the port in firstPartyClient and skip when it is
// taken, which would be a developer's own Pages on the same machine.

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	// The development table's trusted client and its App resource, which are
	// audience.DevelopmentClientID and audience.DevelopmentApp, restated so a
	// change to either is a visible test change.
	trustedClientID = "http://localhost:9894/oauth/client.json"
	loginResource   = "http://localhost:9894"
	trustedRedirect = "http://localhost:9894/oidc"
	trustedAddress  = "127.0.0.1:9894"

	loginScopes = "openid email profile offline_access pages:read"

	// pkceMethod is the one code_challenge_method the server supports.
	pkceMethod = "S256"
)

// firstPartyMu serialises the tests that take the trusted client's port.
var firstPartyMu sync.Mutex //nolint:gochecknoglobals // one port, so one holder at a time

// firstPartyClient serves the trusted client's metadata document on its fixed
// port until the test ends, and returns an oauthClient for it. Its redirect is
// the one the document lists.
func firstPartyClient(t *testing.T) *oauthClient {
	t.Helper()

	firstPartyMu.Lock()
	t.Cleanup(firstPartyMu.Unlock)

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", trustedAddress)
	if err != nil {
		t.Skipf("the trusted client's port %s is taken: %v", trustedAddress, err)
	}

	client := &oauthClient{name: "Pages", id: trustedClientID, redirect: trustedRedirect}
	client.server = &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(client.handle)}}
	client.server.Start()

	t.Cleanup(func() {
		client.server.CloseClientConnections()
		client.server.Close()
	})

	return client
}

// loginQuery is the authorization request the Pages app sends: the App resource,
// with the scopes of a standard OpenID Connect client.
func loginQuery(c *oauthClient, p pkce) url.Values {
	query := c.authorizeQuery(p)
	query.Set(paramResource, loginResource)
	query.Set("scope", loginScopes)

	return query
}

// authLoginQuery is the same request for the Auth resource (authsu's own API),
// asking for the authsu scopes given.
func authLoginQuery(c *oauthClient, p pkce, scopes string) url.Values {
	query := c.authorizeQuery(p)
	query.Set(paramResource, oauthAuthResource)
	query.Set("scope", scopes)

	return query
}

// loginPage is the page of the UI an acceptable login request is sent to.
func loginPage(t *testing.T, got reply) string {
	t.Helper()

	if got.status != http.StatusFound || !strings.HasPrefix(got.location(), target.origin+"/oauth/login?request=") {
		t.Fatalf("authorize = %d Location %q, want 302 to %s/oauth/login", got.status, got.location(), target.origin)
	}

	return got.locationURL(t).Query().Get("request")
}

// TestFirstPartyLogin is the whole login through the real Worker: authorize, to the
// page that only signs in, consent with no agent, the client's token exchange, the
// ID token verified with the key set and its profile claims, and what the grant is.
//
//nolint:paralleltest // shares one database
func TestFirstPartyLogin(t *testing.T) {
	holder := newOAuthHolder(t)
	client := firstPartyClient(t)
	pub, kid := oaPublicKey(t)
	pair := newPKCE()
	query := loginQuery(client, pair)

	text := loginPage(t, authorize(t, query))

	// The UI reads what was asked: the claims and the Pages scope of the App
	// resource, with openid read.
	view := get(t, pathOAuthRequest+"?request="+url.QueryEscape(text), "")
	if view.status != http.StatusOK || !strings.Contains(view.body, `"resource":"`+loginResource+`"`) ||
		!strings.Contains(view.body, `"scopes":["email","profile","pages:read"]`) || !strings.Contains(view.body, `"openid":true`) {
		t.Errorf("request view = %d %s", view.status, view.body)
	}

	// No agent is named, and none is made: the user holds the grant.
	expectCount(t, tableAgents+" WHERE user_id = ?", "0", holder.userID)

	approval := consent(t, holder.session, text, true, nil)
	redirect := consentRedirect(t, approval)
	code := redirect.Query().Get("code")
	expectToken(t, code, tagOAuthCode)

	if got := redirect.Scheme + "://" + redirect.Host + redirect.Path; got != trustedRedirect ||
		redirect.Query().Get("state") != query.Get("state") || redirect.Query().Get("iss") != target.apiOrigin {
		t.Errorf("redirect = %s, want the client's with its state and the issuer", redirect)
	}

	grantID := idOfToken(t, code)

	if got := scalar(t, "SELECT agent_id IS NULL FROM oauth_grants_v2 WHERE id = ?", grantID); got != "1" {
		t.Errorf("the grant has an agent, want one the user holds")
	}

	if got := scalar(t, "SELECT resource || '|' || scope FROM oauth_grants_v2 WHERE id = ?", grantID); got != loginResource+"|openid email profile pages:read" {
		t.Errorf("the grant = %q, want the App resource with the scope stored as written, email as itself", got)
	}

	tokenReply := (approved{client: client, pkce: pair, query: query, code: code}).exchange(t)
	issued := mustTokens(t, tokenReply)

	if issued.Scope != "openid email profile pages:read" || issued.RefreshToken == "" {
		t.Errorf("token response = %+v, want the scope stored and a refresh token", issued)
	}

	claims := oaVerifyJWT(t, issued.IDToken, pub, kid)

	want := map[string]any{
		"iss": target.apiOrigin, "sub": holder.userID, "aud": client.id, "nonce": query.Get("nonce"),
		"name": "Admin", "email": testEmail, "email_verified": false,
		"oid": scalar(t, "SELECT org_id FROM users WHERE id = ?", holder.userID),
	}
	for name, value := range want {
		if claims[name] != value || value == "" {
			t.Errorf("claim %s = %v, want %v", name, claims[name], value)
		}
	}

	if _, found := claims["act"]; found {
		t.Errorf("the ID token of a grant the user holds has act %v, want none", claims["act"])
	}

	if len(claims) != len(want)+3 {
		t.Errorf("the ID token has claims %v, want %d members and iat, exp, auth_time", claims, len(want))
	}

	// The access token is the App resource's: live there, and inactive at the Auth
	// resource.
	live, _ := introspect(t, issued.AccessToken, loginResource)
	if !live.Active || live.Aud != loginResource || live.Sub != holder.userID || live.Act.Sub != "" ||
		live.Oid != want["oid"] {
		t.Errorf("introspection = %+v", live)
	}

	expectInactive(t, "the login token at the Auth resource", issued.AccessToken, oauthAuthResource)

	// The refresh token works and the grant keeps its resource.
	refreshed := mustTokens(t, (approved{client: client}).refresh(t, issued.RefreshToken))
	if refreshed.IDToken != "" || refreshed.Scope != "openid email profile pages:read" {
		t.Errorf("refresh = %+v", refreshed)
	}
}

// TestFirstPartyRefusals: an untrusted client is refused the login resource, a
// trusted client is refused an MCP scope through the no-agent path, and a
// first-party login cannot be attached to an agent.
//
//nolint:paralleltest // shares one database
func TestFirstPartyRefusals(t *testing.T) {
	holder := newOAuthHolder(t)
	trusted := firstPartyClient(t)
	ordinary := newOAuthClient(t)

	t.Run("an untrusted client is refused the login resource", func(t *testing.T) {
		query := ordinary.authorizeQuery(newPKCE())
		query.Set(paramResource, loginResource)
		query.Set("scope", "profile")

		got := authorize(t, query)
		redirect := got.locationURL(t)

		if got.status != http.StatusFound || !strings.HasPrefix(got.location(), ordinary.redirect) ||
			redirect.Query().Get("error") != "invalid_target" || redirect.Query().Get("code") != "" {
			t.Errorf("authorize = %d %s, want a redirect to the client with invalid_target", got.status, got.location())
		}
	})

	t.Run("a trusted client cannot get an MCP scope through the login resource", func(t *testing.T) {
		for _, scope := range []string{"openid profile mcp:read", "mcp:write", "email mcp:read"} {
			query := loginQuery(trusted, newPKCE())
			query.Set("scope", scope)

			got := authorize(t, query)
			if got.locationURL(t).Query().Get("error") != "invalid_scope" {
				t.Errorf("scope %q: authorize = %d %s, want invalid_scope", scope, got.status, got.location())
			}
		}
	})

	t.Run("a trusted client asking for the MCP resource must choose an agent", func(t *testing.T) {
		query := trusted.authorizeQuery(newPKCE())
		pending := pendingOf(t, authorize(t, query))

		consent(t, holder.session, pending, true, nil).expect(t, "no agent for an MCP grant", http.StatusBadRequest, codeInvalidConsent)
		expectCount(t, tableOAuthGrants, "0")
	})

	t.Run("a login cannot name an agent", func(t *testing.T) {
		seedAgent(t, idAgentA, holder.userID, "mine")

		pending := loginPage(t, authorize(t, loginQuery(trusted, newPKCE())))

		for _, choice := range []map[string]any{newAgentChoice("x"), agentChoiceID(idAgentA)} {
			consent(t, holder.session, pending, true, choice).expect(t, "a login naming an agent", http.StatusBadRequest, codeInvalidConsent)
		}

		expectCount(t, tableOAuthGrants, "0")
		expectCount(t, tableAgents, "1")
	})

	t.Run("the redirect URI must be the document's", func(t *testing.T) {
		query := loginQuery(trusted, newPKCE())
		query.Set(paramRedirectURI, "http://localhost:9894/elsewhere")

		got := authorize(t, query)
		if got.status != http.StatusFound || !strings.HasPrefix(got.location(), target.origin+"/oauth/error?error=invalid_redirect_uri") {
			t.Errorf("authorize = %d %s, want the UI's error page", got.status, got.location())
		}
	})
}

// TestFirstPartyDiscovery: the OpenID Connect discovery document says what the
// Pages app's client needs: the code flow with S256, no client authentication,
// RS256, the profile claims, and a key set whose key a verifier can use.
//
//nolint:paralleltest // shares one database
func TestFirstPartyDiscovery(t *testing.T) {
	got := get(t, pathOpenIDConfig, "")
	if got.status != http.StatusOK {
		t.Fatalf("GET %s = %d %s", pathOpenIDConfig, got.status, got.body)
	}

	var doc map[string]any

	err := json.Unmarshal([]byte(got.body), &doc)
	if err != nil {
		t.Fatalf("the discovery document %q: %v", got.body, err)
	}

	list := func(name string) []string {
		items, _ := doc[name].([]any)
		out := make([]string, len(items))

		for i, item := range items {
			out[i], _ = item.(string)
		}

		return out
	}

	for name, wanted := range map[string][]string{
		"response_types_supported":              {"code"},
		"grant_types_supported":                 {"authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"},
		"code_challenge_methods_supported":      {pkceMethod},
		"token_endpoint_auth_methods_supported": {"none", "client_secret_basic", "client_secret_post"},
		"id_token_signing_alg_values_supported": {"RS256"},
		"subject_types_supported":               {"public"},
	} {
		if !slices.Equal(list(name), wanted) {
			t.Errorf("%s = %v, want %v", name, list(name), wanted)
		}
	}

	for _, claim := range []string{"name", "email", "email_verified"} {
		if !slices.Contains(list("claims_supported"), claim) {
			t.Errorf("claims_supported = %v, want %s", list("claims_supported"), claim)
		}
	}

	for _, scope := range []string{"openid", "profile", "email", "offline_access"} {
		if !slices.Contains(list("scopes_supported"), scope) {
			t.Errorf("scopes_supported = %v, want %s", list("scopes_supported"), scope)
		}
	}

	if doc["issuer"] != target.apiOrigin || doc["jwks_uri"] != target.apiOrigin+pathJWKS ||
		doc["token_endpoint"] != target.apiOrigin+pathOAuthToken {
		t.Errorf("issuer %v, jwks_uri %v, token_endpoint %v", doc["issuer"], doc["jwks_uri"], doc["token_endpoint"])
	}

	// oaPublicKey checks kid, use sig, alg RS256 and the exponent.
	oaPublicKey(t)
}

// TestTrustedLoginMakesNoAgent: logging in as the trusted client any number of
// times, for either resource and by several users, creates no agent, is not
// counted against the agent limit and is not stopped by it, and each grant is held
// by its user alone: its agent_id is NULL. Signing in again ends the earlier grant
// for the same resource only.
//
//nolint:paralleltest // shares one database
func TestTrustedLoginMakesNoAgent(t *testing.T) {
	holder := newOAuthHolder(t)
	other, otherSession := secondUser(t)
	client := firstPartyClient(t)

	for i := range maxAgents {
		seedAgent(t, idN("d200", i+1), holder.userID, "bulk")
	}

	login := func(session string, query url.Values) string {
		pending := loginPage(t, authorize(t, query))

		return idOfToken(t, consentRedirect(t, consent(t, session, pending, true, nil)).Query().Get("code"))
	}

	app1 := login(holder.session, loginQuery(client, newPKCE()))
	app2 := login(holder.session, loginQuery(client, newPKCE()))
	auth1 := login(holder.session, authLoginQuery(client, newPKCE(), "openid org:read"))
	theirs := login(otherSession, loginQuery(client, newPKCE()))

	for _, id := range []string{app1, app2, auth1, theirs} {
		if got := scalar(t, "SELECT agent_id IS NULL FROM oauth_grants_v2 WHERE id = ?", id); got != "1" {
			t.Errorf("grant %s has an agent", id)
		}
	}

	expectCount(t, tableAgents+" WHERE user_id = ?", strconv.Itoa(maxAgents), holder.userID)
	expectCount(t, tableAgents+" WHERE user_id = ?", "0", other)
	expectCount(t, "agents WHERE first_party = 1", "0")
	expectNoOrphanSecrets(t)
}

// TestUserGrantIsRefusedForAnUntrustedClient: through the real write, a user's
// grant (no agent) is written for a trusted client only. The consent of any other
// client must name an agent, and one that names none is refused before anything is
// written, so no grant of an untrusted client ever has a NULL agent.
//
//nolint:paralleltest // shares one database
func TestUserGrantIsRefusedForAnUntrustedClient(t *testing.T) {
	holder := newOAuthHolder(t)
	ordinary := newOAuthClient(t)

	pending := pendingOf(t, authorize(t, ordinary.authorizeQuery(newPKCE())))
	consent(t, holder.session, pending, true, nil).expect(t, "no agent for an ordinary client", http.StatusBadRequest, codeInvalidConsent)

	expectCount(t, tableOAuthGrants, "0")
	expectCount(t, "oauth_grants_v2 WHERE agent_id IS NULL", "0")
	expectNoOrphanSecrets(t)
}

// TestAgentGrantMissingAgentIsRefused: every way the consent of an ordinary client
// can find no agent is refused with the reason, and writes nothing: an agent grant's
// agent is read in the write, and a missing one fails the batch.
//
//nolint:paralleltest // shares one database
func TestAgentGrantMissingAgentIsRefused(t *testing.T) {
	tests := []struct {
		name      string
		agents    int
		consentOf func(t *testing.T, holder oauthHolder, pending string) reply
		status    int
		code      string
	}{
		{name: "a new agent at the limit", agents: maxAgents, status: http.StatusConflict, code: codeAgentLimit,
			consentOf: func(t *testing.T, holder oauthHolder, pending string) reply {
				t.Helper()

				return consent(t, holder.session, pending, true, newAgentChoice("the 26th"))
			}},
		{name: "an agent that does not exist", status: http.StatusNotFound, code: codeAgentNotFound,
			consentOf: func(t *testing.T, holder oauthHolder, pending string) reply {
				t.Helper()

				return consent(t, holder.session, pending, true, agentChoiceID(idMissing))
			}},
		{name: "another user's agent", status: http.StatusNotFound, code: codeAgentNotFound,
			consentOf: func(t *testing.T, holder oauthHolder, pending string) reply {
				t.Helper()

				other, _ := secondUser(t)
				seedAgent(t, idAgentA, other, "someone else's")

				return consent(t, holder.session, pending, true, agentChoiceID(idAgentA))
			}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			holder := newOAuthHolder(t)

			for i := range test.agents {
				seedAgent(t, idN("d210", i+1), holder.userID, "bulk")
			}

			pending := pendingOf(t, authorize(t, newOAuthClient(t).authorizeQuery(newPKCE())))
			test.consentOf(t, holder, pending).expect(t, test.name, test.status, test.code)

			expectCount(t, tableOAuthGrants, "0")
			expectCount(t, "secrets WHERE kind = ?", "0", kindOAuthGrant)
			expectNoOrphanSecrets(t)
		})
	}
}

// TestThirdPartyCeilingAtTheWorker: an ordinary client is refused every admin, key
// and grant scope of authsu's own API at the authorization endpoint, as
// invalid_scope, and the trusted client is not.
//
//nolint:paralleltest // shares one database
func TestThirdPartyCeilingAtTheWorker(t *testing.T) {
	ordinary := newOAuthClient(t)
	trusted := firstPartyClient(t)

	for _, name := range []string{"user:read", "user:revoke", "invitation:create", "key:create", "key:read", "grant:read", "grant:revoke"} {
		query := ordinary.authorizeQuery(newPKCE())
		query.Set(paramResource, oauthAuthResource)
		query.Set("scope", "org:read "+name)

		got := authorize(t, query)
		if got.locationURL(t).Query().Get("error") != "invalid_scope" {
			t.Errorf("an ordinary client asking for %s: %d %s, want invalid_scope", name, got.status, got.location())
		}

		loginPage(t, authorize(t, authLoginQuery(trusted, newPKCE(), "org:read "+name)))
	}
}
