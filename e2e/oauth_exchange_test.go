//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose; a constant or a line break per row would hide it
package e2e_test

// oauth_exchange_test.go drives the RFC 8693 token exchange of docs/oauth_design.md
// through the real Worker: the app client's secret from the environment the
// harness started it with, a real login's access token for the App resource as the
// subject (the trusted client's, held by the user, or an ordinary client's, held by
// an agent), and the access token it is exchanged for, used at authsu's own API.

import (
	"encoding/base64"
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

// exchangeForm is an exchange request from the app client, with the secret in the
// body.
func exchangeForm(subject string) url.Values {
	return url.Values{
		"grant_type": {grantTokenExchange}, "client_id": {appAudience}, "client_secret": {appClientSecret},
		"subject_token": {subject}, "subject_token_type": {tokenTypeAccess}, "audience": {authAudience},
	}
}

// loginAccessToken runs the trusted client's login for the holder and returns the
// user's access token, the one the app holds. The grant is held by the user.
func loginAccessToken(t *testing.T, holder oauthHolder) string {
	t.Helper()

	client := firstPartyClient(t)
	pair := newPKCE()
	query := loginQuery(client, pair)

	text := loginPage(t, authorize(t, query))
	code := consentRedirect(t, consent(t, holder.session, text, true, nil)).Query().Get("code")

	return mustTokens(t, (approved{client: client, pkce: pair, query: query, code: code}).exchange(t)).AccessToken
}

// TestTokenExchange is the whole exchange through the real Worker: the app trades
// the user's login token for a short access token at authsu's own API, which works
// there within its scope and not beyond it, is recorded as an exchanged token of
// the login's grant for the Auth resource, and is gone with the user's grant.
//
//nolint:paralleltest // shares one database
func TestTokenExchange(t *testing.T) {
	holder := newOAuthHolder(t)
	subject := loginAccessToken(t, holder)

	issued := mustExchange(t, subject)

	if issued.IssuedTokenType != tokenTypeAccess || issued.TokenType != "Bearer" || issued.ExpiresIn != 300 ||
		issued.Scope != "org:read directory:read" || issued.RefreshToken != "" {
		t.Errorf("exchange response = %+v", issued)
	}

	expectToken(t, issued.AccessToken, tagOAuthAccess)

	// The token is a row of the login's grant, for authsu's own API, five minutes
	// long, with the exchange's scope and not the grant's primary token: no key was
	// written for it.
	grant := scalar(t, "SELECT id FROM oauth_grants_v3 WHERE user_id = ?", holder.userID)
	row := mustSecretOf(t, issued.AccessToken)
	stored := scalar(t, "SELECT grant_id || '|' || resource || '|' || exchanged || '|' || scope "+
		"FROM oauth_access_tokens_v3 WHERE id = ?", row.id)

	if stored != grant+"|"+oauthAuthResource+"|1|org:read directory:read" {
		t.Errorf("the token = %q, want the login grant's, for the auth resource, exchanged, with the exchange's scope", stored)
	}

	expectCount(t, tableKeys+" WHERE user_id = ?", "0", holder.userID)

	useExchangedToken(t, issued.AccessToken)
	expectExchangedAudience(t, holder, subject, issued)

	// The user's own token is not consumed, and does not become the token.
	expectNoOrphanSecrets(t)
	mustExchange(t, subject)

	// An exchanged token is not a subject: it is for authsu's API, and is not the
	// grant's own token.
	postForm(t, pathOAuthToken, exchangeForm(issued.AccessToken)).
		expectOAuth(t, "exchange of an exchanged token", http.StatusBadRequest, "invalid_grant")

	// Revoking the login's grant ends the subject, so the next exchange is refused,
	// and the tokens already issued from it die with it.
	del(t, "/api/grant/"+grant, holder.session).expect(t, "revoke the login grant", http.StatusOK, "")

	postForm(t, pathOAuthToken, exchangeForm(subject)).
		expectOAuth(t, "exchange after the grant was revoked", http.StatusBadRequest, "invalid_grant")

	send(t, request{path: "/api/org", bearer: issued.AccessToken}).
		expect(t, "the exchanged token after its grant was revoked", http.StatusUnauthorized, codeUnauthenticated)
	expectInactive(t, "the exchanged token after its grant was revoked", issued.AccessToken)
}

// expectExchangedAudience holds that the exchanged token is for authsu's API and
// not the app: introspection is the app's, so it answers inactive for the exchanged
// token (it is no token of the app) and active for the user's own, and the exchanged
// token is live where it is good, at authsu's own API, which the user's own token for
// the app is not.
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

// mustExchange exchanges subject with the app's secret and returns the response.
func mustExchange(t *testing.T, subject string) exchangeTokens {
	t.Helper()

	got := postForm(t, pathOAuthToken, exchangeForm(subject))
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

// useExchangedToken holds what the token does at authsu's own API: org:read works,
// and a scope it was not given is refused.
func useExchangedToken(t *testing.T, token string) {
	t.Helper()

	list := send(t, request{path: "/api/org", bearer: token})
	if list.status != http.StatusOK {
		t.Errorf("GET /api/org with the exchanged token = %d %s, want 200", list.status, list.body)
	}

	send(t, request{path: pathAgent, bearer: token}).
		expect(t, "list agents with an org token", http.StatusForbidden, "insufficient_scope")
}

// TestTokenExchangeAuthentication: the app's secret is checked at the Worker, by
// either standard form, and every failure is the one invalid_client with 401.
//
//nolint:paralleltest // shares one database
func TestTokenExchangeAuthentication(t *testing.T) {
	holder := newOAuthHolder(t)
	subject := loginAccessToken(t, holder)

	t.Run("a bad secret is a 401", func(t *testing.T) {
		form := exchangeForm(subject)
		form.Set("client_secret", strings.Repeat("x", len(appClientSecret)))

		got := postForm(t, pathOAuthToken, form)
		got.expectOAuth(t, "a wrong secret", http.StatusUnauthorized, "invalid_client")

		if strings.Contains(got.body, "access_token") {
			t.Errorf("a refused exchange answered with a token: %s", got.body)
		}
	})

	t.Run("no secret is a 401", func(t *testing.T) {
		form := exchangeForm(subject)
		form.Del("client_secret")

		postForm(t, pathOAuthToken, form).expectOAuth(t, "no secret", http.StatusUnauthorized, "invalid_client")
	})

	t.Run("client_secret_basic is accepted", func(t *testing.T) {
		form := exchangeForm(subject)
		form.Del("client_secret")
		form.Del("client_id")

		got := send(t, request{
			method: http.MethodPost, path: pathOAuthToken, body: []byte(form.Encode()),
			headers: map[string]string{
				hdrContentType:  formType,
				"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(appAudience+":"+appClientSecret)),
			},
		})
		if got.status != http.StatusOK {
			t.Errorf("exchange with Basic = %d %s, want 200", got.status, got.body)
		}
	})

	t.Run("a refused request is refused for its audience too", func(t *testing.T) {
		form := exchangeForm(subject)
		form.Set("audience", appAudience)

		postForm(t, pathOAuthToken, form).expectOAuth(t, "the app's own audience", http.StatusBadRequest, "invalid_target")

		form = exchangeForm(subject)
		form.Set("scope", "pages:read")

		postForm(t, pathOAuthToken, form).expectOAuth(t, "an app-only scope", http.StatusBadRequest, "invalid_scope")
	})
}

// agentSubject is an access token for the App resource of an ordinary client's
// grant, which an agent holds, with the grant and the agent.
type agentSubject struct{ token, grant, agent string }

// agentHeldSubject signs the holder in to an ordinary client for the App resource
// (an agent holds the grant, which the consent creates) and returns the access
// token, the grant and the agent's id. Any client's grant for the app may be
// exchanged, and the agent that holds it bounds what the exchanged token can do.
func agentHeldSubject(t *testing.T, holder oauthHolder) agentSubject {
	t.Helper()

	client := newOAuthClient(t)
	choice := newAgentChoiceWith("exchange bot", "courier", []string{"org:read", "directory:read"})
	issued := approve(t, client, holder.session, choice).mustExchange(t)

	const lookup = "SELECT %s FROM oauth_grants_v3 WHERE user_id = ? AND client_id = ?"

	return agentSubject{
		token: issued.AccessToken,
		grant: scalar(t, fmt.Sprintf(lookup, "id"), holder.userID, client.id),
		agent: scalar(t, fmt.Sprintf(lookup, "agent_id"), holder.userID, client.id),
	}
}

// TestTokenExchangeIsBoundedByTheAgent holds the ceiling of an exchanged token: its
// own list is only what it was issued for, and what it may do at authsu's API is
// that list narrowed by the list of the agent that holds the subject's grant, read
// at every request. The user (or anyone who owns the agent) cuts the agent after
// the exchange, and the tokens the exchange issued, the new ones and the one
// already issued alike, lose what the agent lost, though the token's own stored
// scope still names it and the subject token has not changed. The general rule is
// held in internal/auth; this is that it holds for this credential on the real
// Worker, for a subject held by an agent.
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
		// orgs and directory are the statuses of listing organizations and of a
		// directory lookup in the user's own.
		orgs, directory int
	}{
		{"the agent holds both", `["org:read","directory:read"]`, http.StatusOK, http.StatusOK},
		{"the agent is cut to org:read", `["org:read"]`, http.StatusOK, http.StatusForbidden},
		{"the agent is cut to directory:read", `["directory:read"]`, http.StatusForbidden, http.StatusOK},
		{"the agent is cut to a scope that is not asked for", `["agent:read"]`, http.StatusForbidden, http.StatusForbidden},
		{"the agent is cut to nothing", `[]`, http.StatusForbidden, http.StatusForbidden},
		{"the agent holds a bundle that has neither", `["default:agent"]`, http.StatusForbidden, http.StatusForbidden},
	}

	// The token is issued while the agent holds everything the allow-list names.
	early := mustExchange(t, subject).AccessToken

	for _, step := range steps {
		seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", step.agent, agent)

		// A token issued before the cut, and one issued after it, are judged alike.
		late := mustExchange(t, subject).AccessToken

		for name, token := range map[string]string{"the earlier token": early, "a new token": late} {
			send(t, request{path: pathOrg, bearer: token}).
				expect(t, step.name+": "+name+" at /api/org", step.orgs, "")
			send(t, request{method: http.MethodPost, path: orgItem(org) + "/directory", body: lookup, bearer: token}).
				expect(t, step.name+": "+name+" at the directory", step.directory, "")
		}
	}

	// What the token's own scope names stays as issued: the cut is the agent's.
	row := mustSecretOf(t, early)
	if got := scalar(t, "SELECT scope FROM oauth_access_tokens_v3 WHERE id = ?", row.id); got != "org:read directory:read" {
		t.Errorf("the earlier token's stored scope = %s, want it as issued", got)
	}

	// The subject is a third party's token for the app, and is the grant's own: the
	// exchange is the grant's, so the agent that holds it is the actor of the grant's
	// own token (introspected by the app), which the exchanged token is of.
	if live, _ := introspect(t, subject); live.Act.Sub != agent {
		t.Errorf("the grant's actor = %q, want the agent %s", live.Act.Sub, agent)
	}
}

// TestTokenExchangeEndsWithItsGrant holds, on the real Worker, that everything that
// ends the grant a token was exchanged from ends the token, and that what does not
// end the grant does not: the client's revoking its refresh token, the user's
// revoking the grant, the agent's revocation; and the revocation of the exchanged
// token alone, or a refresh of the grant, leave the others.
//
//nolint:paralleltest // shares one database
func TestTokenExchangeEndsWithItsGrant(t *testing.T) {
	holder := newOAuthHolder(t)
	client := newOAuthClient(t)
	grantOf := approve(t, client, holder.session, newAgentChoiceWith("exchange bot", "courier", []string{"org:read", "directory:read"}))
	tokens := grantOf.mustExchange(t)
	grant := scalar(t, "SELECT id FROM oauth_grants_v3 WHERE user_id = ? AND client_id = ?", holder.userID, client.id)

	first, second := mustExchange(t, tokens.AccessToken).AccessToken, mustExchange(t, tokens.AccessToken).AccessToken

	work := func(token string) bool {
		return send(t, request{path: pathOrg, bearer: token}).status == http.StatusOK
	}

	// Revoking one exchanged token (RFC 7009) is that token only.
	postForm(t, pathOAuthRevoke, url.Values{paramToken: {first}, paramClientID: {client.id}}).
		expect(t, "revoke an exchanged token", http.StatusOK, "")

	if work(first) || !work(second) {
		t.Errorf("after revoking one exchanged token: first works %t, second works %t, want only the second", work(first), work(second))
	}

	// A refresh replaces the grant's own token and leaves the exchanged ones.
	rotated := mustTokens(t, grantOf.refresh(t, tokens.RefreshToken))

	if !work(second) {
		t.Error("a refresh ended an exchanged token")
	}

	expectInactive(t, "the replaced own token", tokens.AccessToken)

	// Revoking the refresh token ends the grant, and the exchanged token with it.
	postForm(t, pathOAuthRevoke, url.Values{paramToken: {rotated.RefreshToken}, paramClientID: {client.id}}).
		expect(t, "revoke the refresh token", http.StatusOK, "")

	if work(second) {
		t.Error("an exchanged token outlived its grant's revoked refresh token")
	}

	expectInactive(t, "the exchanged token of a revoked grant", second)
	expectCount(t, "oauth_access_tokens_v3 t JOIN secrets s ON s.id = t.id WHERE t.grant_id = ? AND s.revoked_at IS NULL", "0", grant)
}
