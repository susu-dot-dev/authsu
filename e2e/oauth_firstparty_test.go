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

	if got := scalar(t, "SELECT agent_id IS NULL FROM oauth_grants_v3 WHERE id = ?", grantID); got != "1" {
		t.Errorf("the grant has an agent, want one the user holds")
	}

	if got := scalar(t, "SELECT resource || '|' || scope FROM oauth_grants_v3 WHERE id = ?", grantID); got != loginResource+"|openid email profile pages:read" {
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
	live, _ := introspect(t, issued.AccessToken)
	if !live.Active || live.Aud != loginResource || live.Sub != holder.userID || live.Act.Sub != "" ||
		live.Oid != want["oid"] {
		t.Errorf("introspection = %+v", live)
	}

	send(t, request{path: pathOrg, bearer: issued.AccessToken}).
		expect(t, "the login token at authsu's API", http.StatusUnauthorized, codeUnauthenticated)

	// The refresh token works and the grant keeps its resource.
	refreshed := mustTokens(t, (approved{client: client}).refresh(t, issued.RefreshToken))
	if refreshed.IDToken != "" || refreshed.Scope != "openid email profile pages:read" {
		t.Errorf("refresh = %+v", refreshed)
	}
}

// TestFirstPartyRefusals: what authorize and consent refuse around client trust
// and the two resources. A resource that is neither is invalid_target; a client
// that is not trusted may name the app resource but is sent to consent, where it
// must choose an agent; the trusted client is sent to the login and may choose
// none; a scope of the other resource, or of none, is invalid_scope.
//
//nolint:paralleltest // shares one database
func TestFirstPartyRefusals(t *testing.T) {
	holder := newOAuthHolder(t)
	trusted := firstPartyClient(t)
	ordinary := newOAuthClient(t)

	t.Run("an untrusted client naming the app resource is sent to consent", func(t *testing.T) {
		query := ordinary.authorizeQuery(newPKCE())
		query.Set(paramResource, loginResource)
		query.Set("scope", "profile")

		pendingOf(t, authorize(t, query))
		expectCount(t, tableOAuthGrants, "0")
	})

	t.Run("an unknown resource is invalid_target", func(t *testing.T) {
		for _, unknown := range []string{
			"http://localhost:9895", loginResource + "/", loginResource + "/mcp", "https://app.susu.dev", "https://auth.susu.dev",
		} {
			for _, client := range []*oauthClient{ordinary, trusted} {
				query := client.authorizeQuery(newPKCE())
				query.Set(paramResource, unknown)
				query.Set("scope", "profile")

				got := authorize(t, query)
				redirect := got.locationURL(t)

				if got.status != http.StatusFound || !strings.HasPrefix(got.location(), client.redirect) ||
					redirect.Query().Get("error") != "invalid_target" || redirect.Query().Get("code") != "" {
					t.Errorf("resource %q for %s: authorize = %d %s, want a redirect to the client with invalid_target",
						unknown, client.id, got.status, got.location())
				}
			}
		}
	})

	t.Run("a scope of another resource, or of none, is invalid_scope", func(t *testing.T) {
		for _, tt := range []struct {
			name, resource, scope string
		}{
			{"an auth scope at the app resource", loginResource, "org:read"},
			{"an auth scope beside an app scope at the app resource", loginResource, "pages:read org:read"},
			{"an app scope at the auth resource", oauthAuthResource, "pages:read"},
			{"a name no resource defines at the app resource", loginResource, "pages:delete"},
			{"a name no resource defines at the auth resource", oauthAuthResource, "org:delete"},
			{"a bundle is no scope", loginResource, "default:user"},
		} {
			for _, client := range []*oauthClient{ordinary, trusted} {
				query := client.authorizeQuery(newPKCE())
				query.Set(paramResource, tt.resource)
				query.Set("scope", tt.scope)

				got := authorize(t, query)
				if got.locationURL(t).Query().Get("error") != "invalid_scope" {
					t.Errorf("%s for %s: authorize = %d %s, want invalid_scope", tt.name, client.id, got.status, got.location())
				}
			}
		}
	})

	t.Run("an untrusted client's approval must choose an agent", func(t *testing.T) {
		query := ordinary.authorizeQuery(newPKCE())
		query.Set(paramResource, loginResource)
		query.Set("scope", "pages:read")
		pending := pendingOf(t, authorize(t, query))

		consent(t, holder.session, pending, true, nil).expect(t, "no agent for an untrusted client's grant", http.StatusBadRequest, codeInvalidConsent)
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
		if got := scalar(t, "SELECT agent_id IS NULL FROM oauth_grants_v3 WHERE id = ?", id); got != "1" {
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
	expectCount(t, "oauth_grants_v3 WHERE agent_id IS NULL", "0")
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
		{name: "the user's own agent, revoked", status: http.StatusNotFound, code: codeAgentNotFound,
			consentOf: func(t *testing.T, holder oauthHolder, pending string) reply {
				t.Helper()

				seedAgent(t, idAgentA, holder.userID, "revoked")
				seed(t, "UPDATE agents SET revoked_at = strftime('%s','now') WHERE id = ?", idAgentA)

				return consent(t, holder.session, pending, true, agentChoiceID(idAgentA))
			}},
		{name: "the user's own agent, in a sandbox", status: http.StatusNotFound, code: codeAgentNotFound,
			consentOf: func(t *testing.T, holder oauthHolder, pending string) reply {
				t.Helper()

				seedSandbox(t, idN("d2a0", 1), holder.userID)
				seedAgent(t, idAgentA, holder.userID, "confined")
				seed(t, "UPDATE agents SET sandbox_id = ? WHERE id = ?", idN("d2a0", 1), idAgentA)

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

// TestAgentGrantRefusalPrecedenceAndFalseAlarms: the grant_held_by CHECK that
// turns a missing agent into a failed batch (insertAgentGrantQuery) is read
// against the real SQLite. A revoked account that names an agent that is not there
// is the account's refusal and not the agent's (NOT NULL is checked before CHECK);
// a valid agent does not trip the CHECK when something else is wrong with the
// approval (a session that ended is the session's); and a valid agent is attached,
// with exactly one grant that names it.
//
//nolint:paralleltest // shares one database
func TestAgentGrantRefusalPrecedenceAndFalseAlarms(t *testing.T) {
	tests := []struct {
		name   string
		act    func(t *testing.T, holder oauthHolder)
		agent  string
		status int
		code   string
		grants string
	}{
		{name: "a revoked account naming an agent that is not there is the account's refusal",
			act: func(t *testing.T, holder oauthHolder) {
				t.Helper()

				seed(t, "UPDATE users SET revoked_at = strftime('%s','now') WHERE id = ?", holder.userID)
			},
			agent: idMissing, status: http.StatusUnauthorized, code: codeUnauthenticated, grants: "0"},
		{name: "a valid agent with the session ended is the session's refusal",
			act: func(t *testing.T, holder oauthHolder) {
				t.Helper()

				post(t, pathLogout, nil, holder.session).expect(t, "logout", http.StatusNoContent, "")
			},
			agent: idAgentA, status: http.StatusUnauthorized, code: codeUnauthenticated, grants: "0"},
		{name: "a valid agent of the user is attached", act: func(*testing.T, oauthHolder) {},
			agent: idAgentA, status: http.StatusOK, grants: "1"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			holder := newOAuthHolder(t)
			seedAgent(t, idAgentA, holder.userID, "mine")

			pending := pendingOf(t, authorize(t, newOAuthClient(t).authorizeQuery(newPKCE())))

			test.act(t, holder)
			consent(t, holder.session, pending, true, agentChoiceID(test.agent)).
				expect(t, test.name, test.status, test.code)

			expectCount(t, tableOAuthGrants, test.grants)
			expectCount(t, "oauth_grants_v3 WHERE agent_id = ?", test.grants, idAgentA)
			expectNoOrphanSecrets(t)
		})
	}
}

// TestTrustedConsentRefusals: the trusted client's consent is refused for the
// reasons any consent is, against the real write (insertUserGrantQuery), and
// writes nothing: a session that ended, an account that was revoked, and a
// request already used. The grant has no agent, so none of the agent refusals
// exist for it, and one that names an agent is refused before the write.
//
//nolint:paralleltest // shares one database
func TestTrustedConsentRefusals(t *testing.T) {
	tests := []struct {
		name   string
		act    func(t *testing.T, holder oauthHolder, pending string)
		status int
		code   string
		grants string
	}{
		{name: "the session ended", status: http.StatusUnauthorized, code: codeUnauthenticated, grants: "0",
			act: func(t *testing.T, holder oauthHolder, _ string) {
				t.Helper()

				post(t, pathLogout, nil, holder.session).expect(t, "logout", http.StatusNoContent, "")
			}},
		{name: "the account was revoked", status: http.StatusUnauthorized, code: codeUnauthenticated, grants: "0",
			act: func(t *testing.T, holder oauthHolder, _ string) {
				t.Helper()

				seed(t, "UPDATE users SET revoked_at = strftime('%s','now') WHERE id = ?", holder.userID)
			}},
		{name: "the request was already used", status: http.StatusConflict, code: codeConsentReplayed, grants: "1",
			act: func(t *testing.T, holder oauthHolder, pending string) {
				t.Helper()

				consent(t, holder.session, pending, true, nil).expect(t, "the first approval", http.StatusOK, "")
			}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			holder := newOAuthHolder(t)
			client := firstPartyClient(t)
			pending := loginPage(t, authorize(t, loginQuery(client, newPKCE())))

			test.act(t, holder, pending)
			consent(t, holder.session, pending, true, nil).expect(t, test.name, test.status, test.code)

			expectCount(t, tableOAuthGrants, test.grants)
			expectCount(t, "oauth_grants_v3 WHERE agent_id IS NOT NULL", "0")
			expectCount(t, tableAgents, "0")
			expectNoOrphanSecrets(t)
		})
	}
}

// TestTrustedConsentRaces: concurrent approvals of the trusted client's one
// request create one grant, which no agent holds, and a consent racing the
// revocation of its user either creates a grant that is dead afterwards or is
// refused as unauthenticated. Neither ever answers with a server error or leaves
// an orphan secret behind.
//
//nolint:paralleltest // shares one database
func TestTrustedConsentRaces(t *testing.T) {
	const callers = 8

	t.Run("submitted twice", func(t *testing.T) {
		holder := newOAuthHolder(t)
		client := firstPartyClient(t)

		for round := range oaRaceRounds {
			pending := loginPage(t, authorize(t, loginQuery(client, newPKCE())))

			replies := oaRace(callers, func(int) reply { return consent(t, holder.session, pending, true, nil) })
			tally := oaTally(replies)
			t.Logf("round %d: %v", round, tally)

			oaNo5xx(t, "a trusted consent", replies)

			if tally["200"] != 1 || tally["409 "+codeConsentReplayed] != callers-1 {
				t.Fatalf("round %d: consents answered %v, want one 200 and %d consent_replayed", round, tally, callers-1)
			}

			expectCount(t, tableOAuthGrants, strconv.Itoa(round+1))
			expectCount(t, "oauth_grants_v3 WHERE agent_id IS NOT NULL", "0")
			expectCount(t, "secrets WHERE kind = ?", strconv.Itoa(round+1), kindOAuthGrant)
			expectNoOrphanSecrets(t)
		}

		expectCount(t, tableAgents, "0")
	})

	t.Run("an approval and a refusal", func(t *testing.T) {
		holder := newOAuthHolder(t)
		client := firstPartyClient(t)
		pending := loginPage(t, authorize(t, loginQuery(client, newPKCE())))

		replies := oaRace(callers, func(i int) reply { return consent(t, holder.session, pending, i != 0, nil) })

		oaNo5xx(t, "a trusted consent", replies)
		expectCount(t, tableOAuthGrants, "1")
		expectCount(t, "oauth_grants_v3 WHERE agent_id IS NOT NULL", "0")
	})

	t.Run("racing the revocation of the user", func(t *testing.T) {
		holder := newOAuthHolder(t)
		client := firstPartyClient(t)

		for round := range oaRaceRounds {
			id := idN("b310", round+1)
			seedUser(t, id, roleMember)
			session := seedSession(t, idN("5e31", round+1), id)
			pending := loginPage(t, authorize(t, loginQuery(client, newPKCE())))

			replies := oaRace(2, func(i int) reply {
				if i == 0 {
					return consent(t, session, pending, true, nil)
				}

				return usrRevoke(t, holder.session, id)
			})
			oaNo5xx(t, "a trusted consent or a revocation", replies)

			if replies[0].status != http.StatusOK {
				replies[0].expect(t, "the consent that lost", http.StatusUnauthorized, codeUnauthenticated)
			}

			expectCount(t, "oauth_grants_v3 WHERE user_id = ? AND agent_id IS NOT NULL", "0", id)
			expectNoOrphanSecrets(t)
		}
	})
}
