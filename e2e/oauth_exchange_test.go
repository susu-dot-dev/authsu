//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose; a constant or a line break per row would hide it
package e2e_test

// oauth_exchange_test.go drives the RFC 8693 token exchange through the real Worker, with a
// real login's access token as the subject. See docs/oauth_design.md.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	authAudience       = "http://localhost:8787"
	appAudience        = "app.susu.dev"
)

// exchangeTokens is a successful exchange response.
//
//nolint:tagliatelle // RFC 8693 section 2.2.1 names these members
type exchangeTokens struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	Scope           string `json:"scope"`
	RefreshToken    string `json:"refresh_token"`
}

// exchangeForm is the body of an exchange request from the app client, which authenticates in
// the Authorization header (postExchange adds it).
func exchangeForm(subject string) url.Values {
	return url.Values{
		"grant_type":    {grantTokenExchange},
		"subject_token": {subject}, "subject_token_type": {tokenTypeAccess}, "audience": {authAudience},
	}
}

// postExchange sends an exchange form as the app client, by client_secret_basic.
func postExchange(t *testing.T, form url.Values) reply {
	t.Helper()

	return send(t, request{
		method: http.MethodPost, path: pathOAuthToken, body: []byte(form.Encode()),
		headers: map[string]string{hdrContentType: formType, "Authorization": basicOf(appAudience, appClientSecret)},
	})
}

// loginAccessToken runs the trusted client's login and returns the user's access token.
func loginAccessToken(t *testing.T, holder oauthHolder) string {
	t.Helper()

	client := firstPartyClient(t)
	pair := newPKCE()
	query := loginQuery(client, pair)

	text := loginPage(t, authorize(t, query))
	code := consentRedirect(t, consent(t, holder.session, text, true, nil)).Query().Get("code")

	return mustTokens(t, (approved{client: client, pkce: pair, query: query, code: code}).exchange(t)).AccessToken
}

// TestTokenExchange is the whole exchange: the app trades the user's login token for a short
// token at authsu's own API, which works within its scope and is gone with the grant.
//
//nolint:paralleltest // shares one database
func TestTokenExchange(t *testing.T) {
	const defaultScope = "org:read directory:read agent:read agent:update profile:read profile:update sandbox:revoke"

	holder := newOAuthHolder(t)
	subject := loginAccessToken(t, holder)

	issued := mustExchange(t, subject)

	if issued.IssuedTokenType != tokenTypeAccess || issued.TokenType != "Bearer" || issued.ExpiresIn != 300 ||
		issued.Scope != defaultScope || issued.RefreshToken != "" {
		t.Errorf("exchange response = %+v", issued)
	}

	expectToken(t, issued.AccessToken, tagOAuthAccess)

	grant := scalar(t, "SELECT id FROM oauth_grants_v4 WHERE user_id = ?", holder.userID)
	row := mustSecretOf(t, issued.AccessToken)
	stored := scalar(t, "SELECT grant_id || '|' || resource || '|' || exchanged || '|' || scope "+
		"FROM oauth_access_tokens_v4 WHERE id = ?", row.id)

	if stored != grant+"|"+oauthAuthResource+"|1|"+defaultScope {
		t.Errorf("the token = %q, want the login grant's, for the auth resource, exchanged, with the exchange's scope", stored)
	}

	expectCount(t, tableKeys+" WHERE user_id = ?", "0", holder.userID)

	useExchangedToken(t, issued.AccessToken)
	expectExchangedAudience(t, holder, subject, issued)

	expectNoOrphanSecrets(t)
	mustExchange(t, subject)

	postExchange(t, exchangeForm(issued.AccessToken)).
		expectOAuth(t, "exchange of an exchanged token", http.StatusBadRequest, "invalid_grant")

	del(t, "/api/grant/"+grant, holder.session).expect(t, "revoke the login grant", http.StatusOK, "")

	postExchange(t, exchangeForm(subject)).
		expectOAuth(t, "exchange after the grant was revoked", http.StatusBadRequest, "invalid_grant")

	send(t, request{path: "/api/org", bearer: issued.AccessToken}).
		expect(t, "the exchanged token after its grant was revoked", http.StatusUnauthorized, codeUnauthenticated)
	expectInactive(t, "the exchanged token after its grant was revoked", issued.AccessToken)
}

// expectExchangedAudience holds that the exchanged token is for authsu's API and not the app.
func expectExchangedAudience(t *testing.T, holder oauthHolder, subject string, issued exchangeTokens) {
	t.Helper()

	send(t, request{path: pathOrg, bearer: issued.AccessToken}).
		expect(t, "the exchanged token at authsu's API", http.StatusOK, "")
	send(t, request{path: pathOrg, bearer: subject}).
		expect(t, "the user's token for the app at authsu's API", http.StatusUnauthorized, codeUnauthenticated)

	expectInactive(t, "the exchanged token, which is for authsu's API, asked by the app", issued.AccessToken)

	if live, _ := introspect(t, subject); !live.Active || live.Sub != holder.userID || live.Aud != oauthResource {
		t.Errorf("the user's own token introspected by the app = %+v", live)
	}
}

func mustExchange(t *testing.T, subject string) exchangeTokens {
	t.Helper()

	got := postExchange(t, exchangeForm(subject))
	if got.status != http.StatusOK {
		t.Fatalf("exchange = %d %s, want 200", got.status, got.body)
	}

	var issued exchangeTokens

	err := json.Unmarshal([]byte(got.body), &issued)
	if err != nil {
		t.Fatalf("parse exchange response: %v\n%s", err, got.body)
	}

	return issued
}

// useExchangedToken holds that the scopes the exchange issues work, as the trusted app uses them: it reads the
// person's organizations, agents and profile and renames the person, and a scope the exchange never issues is
// refused.
func useExchangedToken(t *testing.T, token string) {
	t.Helper()

	for _, path := range []string{"/api/org", pathAgent, "/api/profile"} {
		got := send(t, request{path: path, bearer: token})
		if got.status != http.StatusOK {
			t.Errorf("GET %s with the exchanged token = %d %s, want 200", path, got.status, got.body)
		}
	}

	// The profile write needs no approval and no other credential: the person's own name, edited by their app.
	send(t, request{method: http.MethodPatch, path: "/api/profile", body: []byte(`{"name":"Ada"}`), bearer: token}).
		expect(t, "rename the person with the exchanged token", http.StatusOK, "")

	// Minting a credential is never issued to the app's token, however it asks.
	send(t, request{path: "/api/key", bearer: token}).
		expect(t, "list keys with the exchanged token", http.StatusForbidden, "insufficient_scope")
}

// exchangeRefusal is a way an exchange fails, and the answer to it. An empty authorization
// sends no header.
type exchangeRefusal struct {
	edit          func(url.Values)
	authorization string
	status        int
	code          string
}

// exchangeRefusals are the refused requests; subject is the user's token, valid the app's header.
func exchangeRefusals(subject, valid string) map[string]exchangeRefusal {
	return map[string]exchangeRefusal{
		"a bad secret": {
			authorization: basicOf(appAudience, strings.Repeat("x", len(appClientSecret))),
			status:        http.StatusUnauthorized, code: "invalid_client",
		},
		"no header": {status: http.StatusUnauthorized, code: "invalid_client"},
		"the secret in the body": {
			edit: func(v url.Values) {
				v.Set("client_id", appAudience)
				v.Set("client_secret", appClientSecret)
			},
			status: http.StatusUnauthorized, code: "invalid_client",
		},
		"a body client_id that is not the header's": {
			edit:          func(v url.Values) { v.Set("client_id", "someone.else") },
			authorization: valid,
			status:        http.StatusUnauthorized, code: "invalid_client",
		},
		"a client_assertion": {
			edit: func(v url.Values) {
				v.Set("client_assertion", subject)
				v.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			},
			authorization: valid,
			status:        http.StatusBadRequest, code: "invalid_request",
		},
		"the app's own audience": {
			edit:          func(v url.Values) { v.Set("audience", appAudience) },
			authorization: valid,
			status:        http.StatusBadRequest, code: "invalid_target",
		},
		"an app-only scope": {
			edit:          func(v url.Values) { v.Set("scope", "pages:read") },
			authorization: valid,
			status:        http.StatusBadRequest, code: "invalid_scope",
		},
	}
}

// exchangeAcceptances are edits that leave the exchange accepted. An empty parameter is an
// omitted one, so an empty client_id beside Basic is no claim.
func exchangeAcceptances() map[string]func(url.Values) {
	return map[string]func(url.Values){
		"client_secret_basic":                  func(url.Values) {},
		"an empty client_id beside the header": func(v url.Values) { v.Set("client_id", "") },
		"the same client_id beside the header": func(v url.Values) { v.Set("client_id", appAudience) },
		"an empty client_assertion":            func(v url.Values) { v.Set("client_assertion", "") },
		"an empty client_assertion_type":       func(v url.Values) { v.Set("client_assertion_type", "") },
	}
}

// TestTokenExchangeAuthentication: the app authenticates by client_secret_basic alone, and
// every failure is the one invalid_client. A secret in the body is no credential, and a
// client_assertion is refused so it is not mistaken for one.
//
//nolint:paralleltest // shares one database
func TestTokenExchangeAuthentication(t *testing.T) {
	holder := newOAuthHolder(t)
	subject := loginAccessToken(t, holder)

	exchangeWith := func(form url.Values, authorization string) reply {
		return send(t, request{
			method: http.MethodPost, path: pathOAuthToken, body: []byte(form.Encode()),
			headers: map[string]string{hdrContentType: formType, "Authorization": authorization},
		})
	}

	valid := basicOf(appAudience, appClientSecret)

	refusals := exchangeRefusals(subject, valid)

	for name, tt := range refusals {
		t.Run(name, func(t *testing.T) {
			form := exchangeForm(subject)
			if tt.edit != nil {
				tt.edit(form)
			}

			got := exchangeWith(form, tt.authorization)
			got.expectOAuth(t, name, tt.status, tt.code)

			if strings.Contains(got.body, "access_token") {
				t.Errorf("a refused exchange answered with a token: %s", got.body)
			}
		})
	}

	accepts := exchangeAcceptances()

	for name, edit := range accepts {
		t.Run(name+" is accepted", func(t *testing.T) {
			form := exchangeForm(subject)
			edit(form)

			got := exchangeWith(form, valid)
			if got.status != http.StatusOK {
				t.Errorf("exchange = %d %s, want 200", got.status, got.body)
			}
		})
	}
}

// agentSubject is an agent-held access token for the App resource, with its grant and agent.
type agentSubject struct{ token, grant, agent string }

// agentHeldSubject signs the holder in to an ordinary client for the App resource, creating an agent.
func agentHeldSubject(t *testing.T, holder oauthHolder) agentSubject {
	t.Helper()

	client := newOAuthClient(t)
	choice := newAgentChoiceWith("exchange bot", "courier", []string{"org:read", "directory:read"})
	issued := approve(t, client, holder.session, choice).mustExchange(t)

	const lookup = "SELECT %s FROM oauth_grants_v4 WHERE user_id = ? AND client_id = ?"

	return agentSubject{
		token: issued.AccessToken,
		grant: scalar(t, fmt.Sprintf(lookup, "id"), holder.userID, client.id),
		agent: scalar(t, fmt.Sprintf(lookup, "agent_id"), holder.userID, client.id),
	}
}

// TestTokenExchangeIsBoundedByTheAgent: an exchanged token is narrowed by the scope list of the
// agent holding the subject's grant, read at every request, so cutting the agent after the
// exchange cuts tokens already issued too.
//
//nolint:paralleltest // shares one database
func TestTokenExchangeIsBoundedByTheAgent(t *testing.T) {
	holder := newOAuthHolder(t)
	held := agentHeldSubject(t, holder)
	subject, agent := held.token, held.agent
	org := scalar(t, "SELECT org_id FROM users WHERE id = ?", holder.userID)
	lookup := []byte(`{"memberId":"` + holder.userID + `"}`)

	steps := []struct {
		name  string
		agent string
		// orgs and directory are the statuses of an org list and of a directory lookup.
		orgs, directory int
	}{
		{"the agent holds both", `["org:read","directory:read"]`, http.StatusOK, http.StatusOK},
		{"the agent is cut to org:read", `["org:read"]`, http.StatusOK, http.StatusForbidden},
		{"the agent is cut to directory:read", `["directory:read"]`, http.StatusForbidden, http.StatusOK},
		{"the agent is cut to a scope that is not asked for", `["agent:read"]`, http.StatusForbidden, http.StatusForbidden},
		{"the agent is cut to nothing", `[]`, http.StatusForbidden, http.StatusForbidden},
		{"the agent holds a bundle that has neither", `["default:agent"]`, http.StatusForbidden, http.StatusForbidden},
	}

	early := mustExchange(t, subject).AccessToken

	for _, step := range steps {
		seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", step.agent, agent)

		late := mustExchange(t, subject).AccessToken

		for name, token := range map[string]string{"the earlier token": early, "a new token": late} {
			send(t, request{path: pathOrg, bearer: token}).
				expect(t, step.name+": "+name+" at /api/org", step.orgs, "")
			send(t, request{method: http.MethodPost, path: orgItem(org) + "/directory", body: lookup, bearer: token}).
				expect(t, step.name+": "+name+" at the directory", step.directory, "")
		}
	}

	row := mustSecretOf(t, early)
	if got := scalar(t, "SELECT scope FROM oauth_access_tokens_v4 WHERE id = ?", row.id); got != "org:read directory:read agent:read agent:update profile:read profile:update sandbox:revoke" {
		t.Errorf("the earlier token's stored scope = %s, want it as issued", got)
	}

	if live, _ := introspect(t, subject); live.Act.Sub != agent {
		t.Errorf("the grant's actor = %q, want the agent %s", live.Act.Sub, agent)
	}
}

// TestTokenExchangeEndsWithItsGrant: whatever ends the grant ends its exchanged tokens;
// revoking one exchanged token, or refreshing the grant, leaves the others.
//
//nolint:paralleltest // shares one database
func TestTokenExchangeEndsWithItsGrant(t *testing.T) {
	holder := newOAuthHolder(t)
	client := newOAuthClient(t)
	grantOf := approve(t, client, holder.session, newAgentChoiceWith("exchange bot", "courier", []string{"org:read", "directory:read"}))
	tokens := grantOf.mustExchange(t)
	grant := scalar(t, "SELECT id FROM oauth_grants_v4 WHERE user_id = ? AND client_id = ?", holder.userID, client.id)

	first, second := mustExchange(t, tokens.AccessToken).AccessToken, mustExchange(t, tokens.AccessToken).AccessToken

	work := func(token string) bool {
		return send(t, request{path: pathOrg, bearer: token}).status == http.StatusOK
	}

	postForm(t, pathOAuthRevoke, url.Values{paramToken: {first}, paramClientID: {client.id}}).
		expect(t, "revoke an exchanged token", http.StatusOK, "")

	if work(first) || !work(second) {
		t.Errorf("after revoking one exchanged token: first works %t, second works %t, want only the second", work(first), work(second))
	}

	rotated := mustTokens(t, grantOf.refresh(t, tokens.RefreshToken))

	if !work(second) {
		t.Error("a refresh ended an exchanged token")
	}

	expectInactive(t, "the replaced own token", tokens.AccessToken)

	postForm(t, pathOAuthRevoke, url.Values{paramToken: {rotated.RefreshToken}, paramClientID: {client.id}}).
		expect(t, "revoke the refresh token", http.StatusOK, "")

	if work(second) {
		t.Error("an exchanged token outlived its grant's revoked refresh token")
	}

	expectInactive(t, "the exchanged token of a revoked grant", second)
	expectCount(t, "oauth_access_tokens_v4 t JOIN secrets s ON s.id = t.id WHERE t.grant_id = ? AND s.revoked_at IS NULL", "0", grant)
}
