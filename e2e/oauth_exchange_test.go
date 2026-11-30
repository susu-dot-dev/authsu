//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose; a constant or a line break per row would hide it
package e2e_test

// oauth_exchange_test.go drives the RFC 8693 token exchange of docs/oauth_design.md
// through the real Worker: the app client's secret from the environment the
// harness started it with, a real first-party login's access token as the subject,
// and the key it is exchanged for, used at authsu's own API.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	authAudience       = "auth.susu.dev"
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

// loginAccessToken runs a first-party login for the holder and returns the
// user's access token, the one the app holds.
func loginAccessToken(t *testing.T, holder oauthHolder) string {
	t.Helper()

	client := firstPartyClient(t)
	pair := newPKCE()
	query := loginQuery(client, pair)

	// The app asks the login for the authsu scopes it will exchange for, because the
	// agent that holds the login narrows every key made from it to what the agent
	// holds, and a login that asked for none leaves it holding none.
	query.Set("scope", loginScopes+" org:read directory:read")

	text := loginPage(t, authorize(t, query))
	code := consentRedirect(t, consent(t, holder.session, text, true, nil)).Query().Get("code")

	return mustTokens(t, (approved{client: client, pkce: pair, query: query, code: code}).exchange(t)).AccessToken
}

// TestTokenExchange is the whole exchange through the real Worker: the app trades
// the user's login token for a short key at authsu's own API, which works there
// within its scope and not beyond it, and which is gone with the user's grant.
//
//nolint:paralleltest // shares one database
func TestTokenExchange(t *testing.T) {
	holder := newOAuthHolder(t)
	subject := loginAccessToken(t, holder)

	issued := mustExchange(t, subject)

	if issued.IssuedTokenType != tokenTypeAccess || issued.TokenType != "Bearer" || issued.ExpiresIn != 300 ||
		issued.Scope != "profile email org:read directory:read" || issued.RefreshToken != "" {
		t.Errorf("exchange response = %+v", issued)
	}

	expectToken(t, issued.AccessToken, tagAPIKey)

	// The key is the login's agent's, five minutes long, and is not the user's own.
	row := mustSecretOf(t, issued.AccessToken)
	stored := scalar(t, "SELECT user_id || '|' || agent_id || '|' || scope FROM api_keys WHERE id = ?", row.id)

	if !strings.HasPrefix(stored, holder.userID+"|") || !strings.HasSuffix(stored, `|["org:read","directory:read"]`) {
		t.Errorf("the key = %q, want the login's user and agent with the allowed authsu scopes", stored)
	}

	useExchangedKey(t, issued.AccessToken)

	// The user's own token is not consumed, and does not become the key.
	expectNoOrphanSecrets(t)
	mustExchange(t, subject)

	// Revoking the login's grant ends the subject, so the next exchange is refused.
	grant := scalar(t, "SELECT id FROM oauth_grants_v2 WHERE user_id = ?", holder.userID)
	del(t, "/api/grant/"+grant, holder.session).expect(t, "revoke the login grant", http.StatusOK, "")

	postForm(t, pathOAuthToken, exchangeForm(subject)).
		expectOAuth(t, "exchange after the grant was revoked", http.StatusBadRequest, "invalid_grant")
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

// useExchangedKey holds what the key does at authsu's own API: org:read works, and
// a scope it was not given is refused.
func useExchangedKey(t *testing.T, key string) {
	t.Helper()

	list := send(t, request{path: "/api/org", bearer: key})
	if list.status != http.StatusOK {
		t.Errorf("GET /api/org with the exchanged key = %d %s, want 200", list.status, list.body)
	}

	send(t, request{path: pathAgent, bearer: key}).
		expect(t, "list agents with an org key", http.StatusForbidden, "insufficient_scope")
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

// TestTokenExchangeIsBoundedByTheAgent holds the ceiling of an exchanged key: its
// own list is only what it was issued for, and what it may do at authsu's API is
// that list narrowed by the agent's list, read at every request. The user (or
// anyone who owns the agent) cuts the agent after the login, and the keys
// the exchange issues, the new ones and the one already issued alike, lose what
// the agent lost, though the key's own stored list still names it and the
// subject token has not changed. The general rule is held in internal/auth; this
// is that it holds for this credential on the real Worker.
//
//nolint:paralleltest // shares one database
func TestTokenExchangeIsBoundedByTheAgent(t *testing.T) {
	holder := newOAuthHolder(t)
	subject := loginAccessToken(t, holder)
	agent := scalar(t, "SELECT agent_id FROM oauth_grants_v2 WHERE user_id = ?", holder.userID)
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

	// The key is issued while the agent holds everything the allow-list names.
	early := mustExchange(t, subject).AccessToken

	for _, step := range steps {
		seed(t, "UPDATE agents SET scopes = ? WHERE id = ?", step.agent, agent)

		// A key issued before the cut, and one issued after it, are judged alike.
		late := mustExchange(t, subject).AccessToken

		for name, key := range map[string]string{"the earlier key": early, "a new key": late} {
			send(t, request{path: pathOrg, bearer: key}).
				expect(t, step.name+": "+name+" at /api/org", step.orgs, "")
			send(t, request{method: http.MethodPost, path: orgItem(org) + "/directory", body: lookup, bearer: key}).
				expect(t, step.name+": "+name+" at the directory", step.directory, "")
		}
	}

	// What the key's own list names stays as issued: the cut is the agent's.
	row := mustSecretOf(t, early)
	if got := scalar(t, "SELECT scope FROM api_keys WHERE id = ?", row.id); got != `["org:read","directory:read"]` {
		t.Errorf("the earlier key's stored list = %s, want it as issued", got)
	}
}
