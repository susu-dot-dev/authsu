//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package oauth_test

// exchange_test.go drives the RFC 8693 token exchange (exchange.go) through the
// real route boundary: POST /oauth/token with the token exchange grant type, over
// the fake store and a user's real login-resource token, issued by a first-party
// login through the routes.

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/oauth"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	codeInvalidClient = "invalid_client"
	codeInvalidGrant  = "invalid_grant"
	codeInvalidReq    = "invalid_request"
	codeInvalidScope  = "invalid_scope"
	codeUnavailable   = "temporarily_unavailable"

	// allowedScopes is the allow-list as a scope parameter, in the order
	// oauth.ExchangeScopes gives.
	allowedScopes = "profile email org:read directory:read"
)

// exchangeRig is a rig with one live first-party login: the user's access token,
// which is the subject of the exchanges.
type exchangeRig struct {
	*rig

	subject string
}

func newExchangeRig(t *testing.T) *exchangeRig {
	t.Helper()

	r := loginRig(t)

	return &exchangeRig{rig: r, subject: loginTokens(t, r, loginParams()).access}
}

// exchangeForm is a valid exchange request, as the app client sends it with the
// secret in the body.
func (r *exchangeRig) exchangeForm() url.Values {
	return url.Values{
		"grant_type":         {input.GrantTokenExchange},
		"client_id":          {audience.AppClientID},
		"client_secret":      {testAppSecret},
		"subject_token":      {r.subject},
		"subject_token_type": {input.TokenTypeAccessToken},
		"audience":           {authResourceURL},
	}
}

// basic is the Authorization header of client_secret_basic for id and secret.
func basic(id, secretValue string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id)+":"+url.QueryEscape(secretValue)))
}

// post sends values as the token request, with an Authorization header if one is
// given.
func (r *exchangeRig) post(values url.Values, authorization string) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(request{
		method: http.MethodPost, target: oauth.PathToken, body: values.Encode(), contentType: formType,
		authorization: authorization,
	})
}

// issuedExchange decodes a successful exchange response and checks its shape.
func wantExchange(t *testing.T, rec *httptest.ResponseRecorder, scopes string) string {
	t.Helper()

	wantNotCachedJSON(t, rec, http.StatusOK)

	members := decodeNumbers(t, rec.Body.Bytes())
	if len(members) != 5 {
		t.Errorf("response members = %v, want access_token, issued_token_type, token_type, expires_in and scope", members)
	}

	token := member(t, members, "access_token")
	_, err := input.ParseAPIKeyToken(token)
	if err != nil {
		t.Errorf("access_token %q is not an API key token: %v", token, err)
	}

	if got := member(t, members, "issued_token_type"); got != input.TokenTypeAccessToken {
		t.Errorf("issued_token_type = %q", got)
	}

	if got := member(t, members, "token_type"); got != "Bearer" {
		t.Errorf("token_type = %q", got)
	}

	if got := wantInteger(t, "expires_in", members["expires_in"]); got != int64(oauth.ExchangeLifetime/time.Second) {
		t.Errorf("expires_in = %d, want %d", got, int64(oauth.ExchangeLifetime/time.Second))
	}

	if got := member(t, members, "scope"); got != scopes {
		t.Errorf("scope = %q, want %q", got, scopes)
	}

	if members["refresh_token"] != nil || members["id_token"] != nil {
		t.Errorf("an exchange issues no refresh token or ID token: %v", members)
	}

	return token
}

// TestExchangeSucceeds: the app, with its secret, a live login token, the right
// audience and no scope, is issued a 5-minute API key of the login's agent,
// with the allow-list as its scope, and nothing else; the user's token is left
// as it was.
func TestExchangeSucceeds(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	writes := len(r.store.keys)

	rec := r.post(r.exchangeForm(), "")
	token := wantExchange(t, rec, allowedScopes)

	if len(r.store.keys) != writes+1 {
		t.Fatalf("%d keys written, want one", len(r.store.keys)-writes)
	}

	key := r.store.keys[writes]
	if !slices.Equal(key.Hash, hashOfToken(token)) || key.ExpiresAt != r.now.Add(oauth.ExchangeLifetime) ||
		key.CreatedAt != r.now || key.Name.String() != oauth.ExchangeName || key.Subject.String() != r.subject ||
		key.Resource.String() != appResourceURL {
		t.Errorf("key = %+v", key)
	}

	// profile and email are scopes of the response, and not a permission: the key
	// holds the ones that authsu's own API knows.
	if key.Scope != `["org:read","directory:read"]` {
		t.Errorf("the key's scope = %s", key.Scope)
	}

	// The subject is not consumed: a second exchange works.
	wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
}

// TestExchangeBasicAuthentication: client_secret_basic is the other standard
// form, and its credentials are form-urlencoded before they are joined.
func TestExchangeBasicAuthentication(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	form.Del("client_secret")
	form.Del("client_id")

	wantExchange(t, r.post(form, basic(audience.AppClientID, testAppSecret)), allowedScopes)

	// client_id may also be named in the body, if it is the same.
	form.Set("client_id", audience.AppClientID)
	wantExchange(t, r.post(form, basic(audience.AppClientID, testAppSecret)), allowedScopes)
}

// TestExchangeBasicSecretIsDecoded: the secret of a Basic header is
// form-urlencoded before it is joined (RFC 6749 section 2.3.1), so one with
// characters the encoding changes is compared after decoding.
func TestExchangeBasicSecretIsDecoded(t *testing.T) {
	t.Parallel()

	special := testAppSecret + "+:/"

	r := newExchangeRig(t)
	r.env["APP_CLIENT_SECRET"] = special

	form := r.exchangeForm()
	dropAll("client_secret", "client_id")(form)

	wantExchange(t, r.post(form, basic(audience.AppClientID, special)), allowedScopes)

	// The same bytes, sent without the encoding, are another secret.
	raw := "Basic " + base64.StdEncoding.EncodeToString([]byte(audience.AppClientID+":"+special))
	wantOAuthError(t, r.post(form, raw), http.StatusUnauthorized, codeInvalidClient)
}

// TestExchangeBasicIdIsFormDecoded pins that the id of a Basic header is
// form-urlencoded like the secret (RFC 6749 section 2.3.1), so a percent-encoded
// spelling of the same id is the same id, and nothing else decodes into it.
func TestExchangeBasicIdIsFormDecoded(t *testing.T) {
	t.Parallel()

	encoded := func(text string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(text)) }

	r := newExchangeRig(t)
	form := r.exchangeForm()
	dropAll("client_secret", "client_id")(form)

	wantExchange(t, r.post(form, encoded("app%2Esusu%2Edev:"+testAppSecret)), allowedScopes)

	// An encoding that decodes to another id is another id.
	another := encoded("app%2Esusu%2Edevx:" + testAppSecret)
	wantOAuthError(t, r.post(form, another), http.StatusUnauthorized, codeInvalidClient)
}

// TestAppClientIDIsNotTheCodeFlowClient: the app has two clients, and neither is
// the other's. The exchange's is the confidential name oauth.AppClientID, and the
// metadata URL of the code flow's (audience.ProductionClientID) is refused at the
// exchange (clientAuthenticationFailures, "another client"). Here the other
// direction: the confidential name is no client of the code or refresh grants,
// so a secret holder cannot use the exchange's identity for them.
func TestAppClientIDIsNotTheCodeFlowClient(t *testing.T) {
	t.Parallel()

	if oauth.AppClientID == audience.ProductionClientID || oauth.AppClientID == clientURL {
		t.Fatalf("the exchange client %q is a client of the code flow", oauth.AppClientID)
	}

	r := newExchangeRig(t)

	code := codeForm(r.approve(nil))
	code.Set("client_id", oauth.AppClientID)
	wantOAuthError(t, r.postForm(oauth.PathToken, code), http.StatusBadRequest, codeInvalidClient)

	refresh := refreshForm(tokenOf(t, secret.TagOAuthRefresh))
	refresh.Set("client_id", oauth.AppClientID)
	wantOAuthError(t, r.postForm(oauth.PathToken, refresh), http.StatusBadRequest, codeInvalidClient)

	// The secret is not read by the other grants either: it is only an unknown
	// parameter of them, and proves nothing.
	plain := codeForm(r.approve(nil))
	plain.Set("client_secret", testAppSecret)
	wantTokens(t, r.postForm(oauth.PathToken, plain))
}

// TestExchangeRefusesRepeatedParameters: every parameter of the exchange, the
// ones only it reads included, is refused when repeated. This is
// invalid_request and not invalid_client, because the form is read before the
// client is authenticated, and nothing is written.
func TestExchangeRefusesRepeatedParameters(t *testing.T) {
	t.Parallel()

	both := func(name, value string) func(url.Values) {
		return func(v url.Values) { v.Set(name, value); v.Add(name, value) }
	}

	runExchangeRefusals(t, map[string]exchangeRefusal{
		"grant_type":           refuseWith(codeInvalidReq, twice("grant_type")),
		"client_id":            refuseWith(codeInvalidReq, twice("client_id")),
		"client_secret":        refuseWith(codeInvalidReq, twice("client_secret")),
		"subject_token":        refuseWith(codeInvalidReq, twice("subject_token")),
		"subject_token_type":   refuseWith(codeInvalidReq, twice("subject_token_type")),
		"audience":             refuseWith(codeInvalidReq, twice("audience")),
		"resource":             refuseWith(codeInvalidReq, both("resource", authResourceURL)),
		"scope":                refuseWith(codeInvalidReq, both("scope", "email")),
		"requested_token_type": refuseWith(codeInvalidReq, both("requested_token_type", input.TokenTypeAccessToken)),
		"client_assertion": refuseWith(codeInvalidReq, func(v url.Values) {
			v.Set("client_assertion_type", input.ClientAssertionTypeAccessToken)
			both("client_assertion", "x")(v)
		}),
		"client_assertion_type": refuseWith(codeInvalidReq,
			both("client_assertion_type", input.ClientAssertionTypeAccessToken)),
	})
}

// TestExchangeOversizedRequests: a request over the token endpoint's cap is
// refused by the boundary whichever parameter is large, before the client is
// authenticated and with nothing written, and a value that fits the cap but not
// its type is refused as that parameter is.
func TestExchangeOversizedRequests(t *testing.T) {
	t.Parallel()

	const limit = oauth.MaxTokenBody

	big := func(name string, size int) func(url.Values) {
		return func(v url.Values) { v.Set(name, strings.Repeat("a", size)) }
	}

	tooLarge := func(name string) exchangeRefusal {
		return exchangeRefusal{edit: big(name, limit+1), status: http.StatusRequestEntityTooLarge, code: codeInvalidReq}
	}

	tests := map[string]exchangeRefusal{
		"a subject_token over the cap":      tooLarge("subject_token"),
		"a client_assertion over the cap":   tooLarge("client_assertion"),
		"a client_secret over the cap":      tooLarge("client_secret"),
		"a scope over the cap":              tooLarge("scope"),
		"an unknown parameter over the cap": tooLarge("padding"),
		"a subject_token that fits the cap": {big("subject_token", limit/2), http.StatusBadRequest, codeInvalidGrant},
		"a client_secret that fits the cap": {big("client_secret", limit/2), http.StatusUnauthorized, codeInvalidClient},
		"a scope that fits the cap":         {big("scope", limit/2), http.StatusBadRequest, codeInvalidScope},
		"a scope of too many known names": {
			setParam("scope", distinctNames(input.MaxExchangeScopeEntries+1)), http.StatusBadRequest, codeInvalidScope,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newExchangeRig(t)
			form := r.exchangeForm()
			tt.edit(form)

			before := len(r.store.calls)
			rec := r.post(form, "")

			if tt.status == http.StatusRequestEntityTooLarge {
				wantBoundaryError(t, rec, tt.status)
			} else {
				wantOAuthError(t, rec, tt.status, tt.code)
			}

			if len(r.store.keys) != 0 || len(r.store.calls) != before {
				t.Errorf("an oversized request reached the store: keys %d, calls %d -> %d",
					len(r.store.keys), before, len(r.store.calls))
			}
		})
	}
}

// distinctNames is n distinct, never repeated, space-separated names, so a scope
// of them is refused for how many it names and not for a repeat.
func distinctNames(n int) string {
	names := make([]string, n)
	for i := range names {
		names[i] = "org:read" + strings.Repeat("x", i)
	}

	return strings.Join(names, " ")
}

// clientFailure is one way the client fails to authenticate: an edit of the valid
// form, and the Authorization header sent with it.
type clientFailure struct {
	edit          func(url.Values)
	authorization string
}

// clientAuthenticationFailures are the ways the client fails to authenticate.
func clientAuthenticationFailures() map[string]clientFailure {
	wrong := strings.Repeat("x", len(testAppSecret))
	noIDs := dropAll("client_secret", "client_id")
	encoded := func(text string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(text)) }
	valid := basic(audience.AppClientID, testAppSecret)

	return map[string]clientFailure{
		"no secret at all":      {edit: dropAll("client_secret")},
		"a wrong secret":        {edit: setParam("client_secret", wrong)},
		"a secret one short":    {edit: setParam("client_secret", testAppSecret[1:])},
		"a secret one long":     {edit: setParam("client_secret", testAppSecret+"x")},
		"an empty secret":       {edit: setParam("client_secret", "")},
		"a trailing newline":    {edit: setParam("client_secret", testAppSecret+"\n")},
		"a leading space":       {edit: setParam("client_secret", " "+testAppSecret)},
		"a lower-case secret":   {edit: setParam("client_secret", strings.ToLower(testAppSecret))},
		"another client":        {edit: setParam("client_id", clientURL)},
		"no client_id in body":  {edit: dropAll("client_id")},
		"the auth audience":     {edit: setParam("client_id", authResourceURL)},
		"a long secret":         {edit: setParam("client_secret", strings.Repeat("a", 1<<12))},
		"basic with wrong":      {edit: noIDs, authorization: basic(audience.AppClientID, wrong)},
		"basic with no colon":   {edit: noIDs, authorization: encoded("x")},
		"basic not base64":      {edit: noIDs, authorization: "Basic !!!"},
		"basic of another id":   {edit: noIDs, authorization: basic(clientURL, testAppSecret)},
		"basic and body secret": {authorization: valid},
		"basic and body id differ": {
			edit:          func(v url.Values) { v.Del("client_secret"); v.Set("client_id", clientURL) },
			authorization: valid,
		},
		"a bearer header": {edit: noIDs, authorization: "Bearer " + testAppSecret},
		"basic with two spaces": {
			edit: noIDs, authorization: "Basic  " + encoded(audience.AppClientID + ":" + testAppSecret)[len("Basic "):],
		},
		"an upper-case scheme": {
			edit:          noIDs,
			authorization: "BASIC " + encoded(audience.AppClientID + ":" + testAppSecret)[len("Basic "):],
		},
		"basic with unpadded base64": {
			edit:          noIDs,
			authorization: strings.TrimRight(encoded(audience.AppClientID+":"+testAppSecret), "="),
		},
		"basic with a trailing space": {
			edit: noIDs, authorization: encoded(audience.AppClientID+":"+testAppSecret) + " ",
		},
		"basic with an empty credential": {edit: noIDs, authorization: "Basic "},
		"basic with the scheme alone":    {edit: noIDs, authorization: "Basic"},
		"basic with an empty secret":     {edit: noIDs, authorization: encoded(audience.AppClientID + ":")},
		"basic with an upper-case id": {
			edit: noIDs, authorization: encoded("APP.SUSU.DEV:" + testAppSecret),
		},
		"basic with the secret and more after a colon": {
			edit: noIDs, authorization: encoded(audience.AppClientID + ":" + testAppSecret + ":x"),
		},
		"basic with the id of the auth audience": {edit: noIDs, authorization: basic(authResourceURL, testAppSecret)},
		"an upper-case id in the body":           {edit: setParam("client_id", "APP.SUSU.DEV")},
		"the id with a trailing dot":             {edit: setParam("client_id", audience.AppClientID+".")},
		"a lower-case scheme": {
			edit:          noIDs,
			authorization: strings.Replace(encoded(audience.AppClientID+":"+testAppSecret), "Basic", "basic", 1),
		},
	}
}

// TestExchangeClientAuthentication: every way the client can fail to authenticate
// is the one invalid_client with 401, learns nothing, reads nothing else of the
// request and writes nothing.
func TestExchangeClientAuthentication(t *testing.T) {
	t.Parallel()

	tests := clientAuthenticationFailures()

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newExchangeRig(t)
			form := r.exchangeForm()

			if tt.edit != nil {
				tt.edit(form)
			}

			before := len(r.store.calls)
			rec := r.post(form, tt.authorization)

			wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
			wantChallenge(t, rec)

			if len(r.store.keys) != 0 || len(r.store.calls) != before {
				t.Errorf("a refused client reached the store: keys %d, calls %d -> %d",
					len(r.store.keys), before, len(r.store.calls))
			}
		})
	}
}

// wantChallenge asserts that a 401 carries the scheme the client may retry with
// (RFC 6749 section 5.2), and that it is Basic: the only one the endpoint reads.
func wantChallenge(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()

	if got := rec.Header().Get("WWW-Authenticate"); got != httpapi.OAuthChallenge || !strings.HasPrefix(got, "Basic ") {
		t.Errorf("WWW-Authenticate = %q, want %q", got, httpapi.OAuthChallenge)
	}
}

// dropAll is an edit that deletes every named parameter.
func dropAll(names ...string) func(url.Values) {
	return func(v url.Values) {
		for _, name := range names {
			v.Del(name)
		}
	}
}

// TestExchangeRefusesTwoAuthorizationHeaders: a request that sends the header
// twice is one whose credential cannot be read, and the secret in either is no
// proof.
func TestExchangeRefusesTwoAuthorizationHeaders(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	dropAll("client_secret", "client_id")(form)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, oauth.PathToken, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", formType)
	req.Header.Add("Authorization", basic(audience.AppClientID, testAppSecret))
	req.Header.Add("Authorization", basic(audience.AppClientID, testAppSecret))

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)

	wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
	wantChallenge(t, rec)
}

// TestExchangeBasicCredentialsThatAreNotEncodedAreNotTheApp: a Basic credential
// whose parts are not validly form-urlencoded is read as written, which is not the
// app's id.
func TestExchangeBasicCredentialsThatAreNotEncodedAreNotTheApp(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	dropAll("client_secret", "client_id")(form)

	bad := "Basic " + base64.StdEncoding.EncodeToString([]byte("%zz:"+testAppSecret))
	wantOAuthError(t, r.post(form, bad), http.StatusUnauthorized, codeInvalidClient)

	badSecret := "Basic " + base64.StdEncoding.EncodeToString([]byte(audience.AppClientID+":%zz"))
	wantOAuthError(t, r.post(form, badSecret), http.StatusUnauthorized, codeInvalidClient)
}

// TestExchangeWithoutAResourceTable: a deployment whose table has no resources
// names no audience the exchange could issue for, so the audience is refused
// (invalid_target) before any subject is read.
func TestExchangeWithoutAResourceTable(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	r.tables = func(_ int, _ string) audience.Table { return audience.Table{} }

	wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusBadRequest, "invalid_target")

	if len(r.store.keys) != 0 {
		t.Error("a key was written")
	}
}

// TestExchangeClientIsAuthenticatedBeforeTheRequestIsRead: a bad secret is
// invalid_client whatever else is wrong with the request, so the secret cannot
// be tried against the rest of the checks, and a good secret does not hide them.
func TestExchangeClientIsAuthenticatedBeforeTheRequestIsRead(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	form.Set("client_secret", strings.Repeat("z", 43))
	form.Set("audience", "evil.example")
	form.Set("subject_token_type", "x")
	form.Set("scope", "pages:read")

	wantOAuthError(t, r.post(form, ""), http.StatusUnauthorized, codeInvalidClient)
}

// TestExchangeSecretIsComparedInConstantTime: the comparison does not stop at the
// first differing byte. Timing cannot be asserted in a unit test, so the property
// is held as the thing that produces it: secrets that share a prefix of every
// length with the real one, and ones of every length, are all refused alike and
// the real one accepted, which a prefix comparison or a length check that
// returned early would also do, so the source is read as well (exchange.go,
// sameSecret: crypto/subtle over the SHA-256 of both sides).
func TestExchangeSecretIsComparedInConstantTime(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)

	for prefix := range len(testAppSecret) {
		forged := testAppSecret[:prefix] + strings.Repeat("!", len(testAppSecret)-prefix)

		form := r.exchangeForm()
		form.Set("client_secret", forged)

		wantOAuthError(t, r.post(form, ""), http.StatusUnauthorized, codeInvalidClient)
	}

	wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
}

// TestExchangeDeploymentWithoutASecret: a deployment whose APP_CLIENT_SECRET is
// missing or not a secret answers the exchange, and only it, with a 503, and
// never accepts an empty or short secret in its place.
func TestExchangeDeploymentWithoutASecret(t *testing.T) {
	t.Parallel()

	for name, configured := range map[string]string{
		"missing": "", "short": "short", "a space": strings.Repeat("a", 20) + " " + strings.Repeat("a", 20),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newExchangeRig(t)
			r.env["APP_CLIENT_SECRET"] = configured

			form := r.exchangeForm()
			if configured == "" {
				form.Set("client_secret", "")
			}

			wantOAuthError(t, r.post(form, ""), http.StatusServiceUnavailable, codeUnavailable)

			// The other grants are not affected.
			wantTokens(t, r.postForm(oauth.PathToken, codeForm(r.approve(nil))))
		})
	}
}

// exchangeRefusal is one way an exchange request can be wrong, and the answer to it.
type exchangeRefusal struct {
	edit   func(url.Values)
	status int
	code   string
}

// refuseWith is a exchangeRefusal with the standard 400.
func refuseWith(code string, edit func(url.Values)) exchangeRefusal {
	return exchangeRefusal{edit: edit, status: http.StatusBadRequest, code: code}
}

// runExchangeRefusals sends each request, after the client is authenticated, and holds
// the answer and that nothing was written.
func runExchangeRefusals(t *testing.T, tests map[string]exchangeRefusal) {
	t.Helper()

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newExchangeRig(t)
			form := r.exchangeForm()
			tt.edit(form)

			wantOAuthError(t, r.post(form, ""), tt.status, tt.code)

			if len(r.store.keys) != 0 {
				t.Errorf("a refused request wrote %d keys", len(r.store.keys))
			}
		})
	}
}

// TestExchangeRefusesTheSubject: the subject's type and value, and the code each
// is told.
func TestExchangeRefusesTheSubject(t *testing.T) {
	t.Parallel()

	const notAccess = "urn:ietf:params:oauth:token-type:jwt"

	runExchangeRefusals(t, map[string]exchangeRefusal{
		"no subject_token_type": refuseWith(codeInvalidReq, drop("subject_token_type")),
		"a jwt subject type":    refuseWith(codeInvalidReq, setParam("subject_token_type", notAccess)),
		"a refresh type": refuseWith(codeInvalidReq,
			setParam("subject_token_type", "urn:ietf:params:oauth:token-type:refresh_token")),
		"no subject at all":     refuseWith(codeInvalidReq, drop("subject_token")),
		"subject twice":         refuseWith(codeInvalidReq, twice("subject_token")),
		"a garbage subject":     refuseWith(codeInvalidGrant, setParam("subject_token", "nonsense")),
		"an api key as subject": refuseWith(codeInvalidGrant, setParam("subject_token", tokenOf(t, secret.TagAPIKey))),
		"a session as subject":  refuseWith(codeInvalidGrant, setParam("subject_token", tokenOf(t, secret.TagSession))),
		"a refresh as subject":  refuseWith(codeInvalidGrant, setParam("subject_token", tokenOf(t, secret.TagOAuthRefresh))),
		"an unknown access":     refuseWith(codeInvalidGrant, setParam("subject_token", tokenOf(t, secret.TagOAuthAccess))),
		"a requested type": refuseWith(codeInvalidReq,
			setParam("requested_token_type", "urn:ietf:params:oauth:token-type:id_token")),
		"a repeated secret": refuseWith(codeInvalidReq, twice("client_secret")),
	})
}

// TestExchangeRefusesTheAudience: only auth.susu.dev, spelt exactly, by audience,
// by resource, or by both when they agree.
func TestExchangeRefusesTheAudience(t *testing.T) {
	t.Parallel()

	const target = "invalid_target"

	named := func(v url.Values) { v.Del("audience"); v.Set("resource", appResourceURL) }

	runExchangeRefusals(t, map[string]exchangeRefusal{
		"no audience":            refuseWith(target, drop("audience")),
		"the app audience":       refuseWith(target, setParam("audience", appResourceURL)),
		"a bare host":            refuseWith(target, setParam("audience", "auth.susu.dev")),
		"the old bare app host":  refuseWith(target, setParam("audience", "app.susu.dev")),
		"a trailing slash":       refuseWith(target, setParam("audience", authResourceURL+"/")),
		"the old mcp resource":   refuseWith(target, setParam("audience", authResourceURL+"/mcp")),
		"a url audience":         refuseWith(target, setParam("audience", "HTTPS://auth.susu.dev")),
		"an upper-case audience": refuseWith(target, setParam("audience", "https://AUTH.susu.dev")),
		"a trailing dot":         refuseWith(target, setParam("audience", authResourceURL+".")),
		"a resource of the app":  refuseWith(target, named),
		"audience and resource differ": refuseWith(target,
			func(v url.Values) { v.Set("resource", appResourceURL) }),
		"a repeated audience": refuseWith(codeInvalidReq, twice("audience")),
	})
}

// TestExchangeRefusesTheScope: only names of the allow-list, spelt exactly, each
// once, and never an app scope, whatever else is asked for with it.
func TestExchangeRefusesTheScope(t *testing.T) {
	t.Parallel()

	ask := func(scopes string) exchangeRefusal { return refuseWith(codeInvalidScope, setParam("scope", scopes)) }

	runExchangeRefusals(t, map[string]exchangeRefusal{
		"an app-only scope":                 ask("pages:read"),
		"an mcp scope":                      ask("mcp:write"),
		"an unknown scope":                  ask("bogus:thing"),
		"an auth scope that is not allowed": ask("agent:create"),
		"an admin scope":                    ask("user:read"),
		"a bundle":                          ask("default:user"),
		"openid":                            ask("openid"),
		"offline_access":                    ask("profile offline_access"),
		"allowed and app":                   ask("org:read pages:read"),
		"a repeated scope":                  ask("email" + " " + "email"),
		"a double space":                    ask("org:read" + "  " + "email"),
		"a leading space":                   ask(" org:read"),
		"a trailing space":                  ask("org:read "),
		"a long scope":                      ask(strings.Repeat("org:read ", 100)),
	})
}

// TestExchangeAnEmptyScopeIsNone: a scope sent empty is a scope that was not sent
// (RFC 6749 section 3.1), which is the allow-list.
func TestExchangeAnEmptyScopeIsNone(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	form.Set("scope", "")

	wantExchange(t, r.post(form, ""), allowedScopes)
}

// TestExchangeScopes: the scope is the allow-list when omitted, and a subset of
// it, in the order asked, when named.
func TestExchangeScopes(t *testing.T) {
	t.Parallel()

	tests := map[string]struct{ ask, response, stored string }{
		"omitted is the allow-list": {"", allowedScopes, `["org:read","directory:read"]`},
		"one scope":                 {"org:read", "org:read", `["org:read"]`},
		"profile alone":             {"profile", "profile", `[]`},
		"two, in the order asked":   {"email directory:read", "email directory:read", `["directory:read"]`},
		"every one":                 {allowedScopes, allowedScopes, `["org:read","directory:read"]`},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newExchangeRig(t)
			form := r.exchangeForm()

			if tt.ask != "" {
				form.Set("scope", tt.ask)
			}

			wantExchange(t, r.post(form, ""), tt.response)

			if got := r.store.keys[len(r.store.keys)-1].Scope; got != tt.stored {
				t.Errorf("the key's scope = %s, want %s", got, tt.stored)
			}
		})
	}
}

// TestExchangeAllowList holds the allow-list: what it is, that every name is a
// scope of the Auth resource and none of the App's, and that it never holds a
// scope that creates, changes or revokes.
func TestExchangeAllowList(t *testing.T) {
	t.Parallel()

	got := oauth.ExchangeScopes()

	if !slices.Equal(got, []scope.Scope{scope.Profile, scope.Email, scope.OrgRead, scope.DirectoryRead}) {
		t.Errorf("ExchangeScopes() = %v", got)
	}

	err := audience.Check(audience.Select(apiOrigin).Auth(), got)
	if err != nil {
		t.Errorf("the allow-list is not scopes of the Auth resource: %v", err)
	}

	for _, name := range got {
		if owner, _ := audience.Owner(name); owner == audience.KindApp {
			t.Errorf("%s is a scope of the App resource", name)
		}

		for _, action := range []string{":create", ":update", ":revoke", ":share", ":write"} {
			if strings.HasSuffix(string(name), action) {
				t.Errorf("%s changes state; the allow-list only reads", name)
			}
		}
	}

	// It is a copy.
	got[0] = scope.PagesRead

	if oauth.ExchangeScopes()[0] != scope.Profile {
		t.Error("ExchangeScopes() shares storage between calls")
	}
}

// TestExchangeSubjectParameters: the user's token may be sent as subject_token,
// as client_assertion with its type, or as both when they agree.
func TestExchangeSubjectParameters(t *testing.T) {
	t.Parallel()

	assertion := input.ClientAssertionTypeAccessToken

	asAssertion := func(r *exchangeRig, v url.Values) {
		v.Del("subject_token")
		v.Set("client_assertion", r.subject)
		v.Set("client_assertion_type", assertion)
	}

	t.Run("subject_token alone", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
	})

	t.Run("client_assertion alone", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		form := r.exchangeForm()
		asAssertion(r, form)

		wantExchange(t, r.post(form, ""), allowedScopes)
	})

	t.Run("both, the same", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		form := r.exchangeForm()
		form.Set("client_assertion", r.subject)
		form.Set("client_assertion_type", assertion)

		wantExchange(t, r.post(form, ""), allowedScopes)
	})
}

// TestExchangeRefusesTheAssertion: a client_assertion needs its type and the type
// its assertion, the two cannot name different tokens, and the assertion is an
// access token like the subject.
func TestExchangeRefusesTheAssertion(t *testing.T) {
	t.Parallel()

	assertion := input.ClientAssertionTypeAccessToken
	other := tokenOf(t, secret.TagOAuthAccess)

	moved := func(v url.Values, token, kind string) {
		v.Del("subject_token")

		if token != "" {
			v.Set("client_assertion", token)
		}

		if kind != "" {
			v.Set("client_assertion_type", kind)
		}
	}

	runExchangeRefusals(t, map[string]exchangeRefusal{
		"both, different": refuseWith(codeInvalidReq, func(v url.Values) {
			v.Set("client_assertion", other)
			v.Set("client_assertion_type", assertion)
		}),
		"an assertion without its type": refuseWith(codeInvalidReq, func(v url.Values) { moved(v, other, "") }),
		"a type without an assertion": refuseWith(codeInvalidReq, func(v url.Values) {
			v.Set("client_assertion_type", assertion)
		}),
		"a jwt-bearer assertion type": refuseWith(codeInvalidReq, func(v url.Values) {
			moved(v, other, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		}),
		"an assertion that is not a token": refuseWith(codeInvalidGrant, func(v url.Values) {
			moved(v, "a.jwt.here", assertion)
		}),
		"an assertion that is unknown": refuseWith(codeInvalidGrant, func(v url.Values) { moved(v, other, assertion) }),
	})
}

// TestExchangeSubjectMustBeLive: a subject token that is revoked, expired, or
// whose grant, account or agent is gone, is an invalid_grant, and nothing is
// written; the answer is the same for all of them.
func TestExchangeSubjectMustBeLive(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*exchangeRig){
		"the access token is revoked": func(r *exchangeRig) { r.store.rows[0].accessRevoked = true },
		"the access token expired": func(r *exchangeRig) {
			r.now = r.store.rows[0].accessExpires.Add(time.Second)
		},
		"the grant is revoked": func(r *exchangeRig) {
			revoked := r.now.Add(-time.Second)
			r.store.rows[0].revokedAt = &revoked
		},
		"the account is revoked": func(r *exchangeRig) { r.store.inactiveUsers[userA] = true },
	}

	for name, undo := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newExchangeRig(t)
			undo(r)

			rec := r.post(r.exchangeForm(), "")

			wantOAuthError(t, rec, http.StatusBadRequest, codeInvalidGrant)

			if len(r.store.keys) != 0 {
				t.Errorf("a dead subject was issued %d keys", len(r.store.keys))
			}
		})
	}
}

// TestExchangeSubjectOfAnAgentMustBeLive: when an agent holds the subject's grant
// and is revoked, the subject is dead (invalid_grant), and nothing is written; a
// grant the user holds has no agent to have been revoked.
func TestExchangeSubjectOfAnAgentMustBeLive(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	form.Set("subject_token", r.exchanged(nil).access)

	agent := r.store.rows[1].grant.AgentID
	if agent == "" {
		t.Fatal("the ordinary client's grant has no agent")
	}

	r.store.revokedAgents[agent] = true

	wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidGrant)

	if len(r.store.keys) != 0 {
		t.Errorf("a dead subject was issued %d keys", len(r.store.keys))
	}

	// The user's own grant is not an agent's, whichever agent was revoked.
	if got := r.store.rows[0].grant.AgentID; got != "" {
		t.Fatalf("the login's grant has agent %q", got)
	}

	wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
}

// TestExchangeSubjectAudience: the subject token must be for the App resource, the
// resource of the grant the Pages app holds. A token of the Auth resource is not a
// subject (invalid_grant), and one of the App resource is accepted, whichever kind
// of grant holds it. For now this is the one resource authsu's own API accepts a
// grant at too, and a later change moves both to the token's audience.
func TestExchangeSubjectAudience(t *testing.T) {
	t.Parallel()

	t.Run("a token for the auth resource is invalid_grant", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		form := r.exchangeForm()
		form.Set("subject_token", loginTokens(t, r.rig, trustedParams(authResourceURL)).access)

		wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidGrant)
	})

	t.Run("a token for the app resource is accepted", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)

		wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
	})
}

// TestExchangeOfAGrantTheUserHolds: the subject's grant has no agent, so the key
// that is issued is the user's own: the write is given the subject and no agent,
// and the key carries the scope that was asked for.
func TestExchangeOfAGrantTheUserHolds(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)

	if r.store.rows[0].grant.AgentID != "" {
		t.Fatalf("the subject's grant has agent %q", r.store.rows[0].grant.AgentID)
	}

	wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)

	if len(r.store.keys) != 1 || r.store.keys[0].Scope != `["org:read","directory:read"]` {
		t.Errorf("keys = %+v", r.store.keys)
	}
}

// TestExchangeOfAnAgentsGrant: a subject token of an ordinary client's grant for
// the app resource, which an agent holds, is exchanged as well: the exchange does
// not ask who the client was.
func TestExchangeOfAnAgentsGrant(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	form.Set("subject_token", r.exchanged(nil).access)

	wantExchange(t, r.post(form, ""), allowedScopes)
}

// TestExchangeIsNotARefreshOrACode: the other grants still do not accept the
// exchange's parameters, and the exchange's grant type is not mistaken for them.
func TestExchangeIsNotARefreshOrACode(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)

	// A token exchange form with a code grant type is an invalid_request for the
	// parameters it lacks, as a code request is.
	form := r.exchangeForm()
	form.Set("grant_type", "authorization_code")

	wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidClient)

	// And the grant types that stay unsupported do.
	form.Set("grant_type", "client_credentials")
	wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, "unsupported_grant_type")
}

// TestExchangeIssuedKeyCannotBeExchangedAgain: only an access token is a
// subject, and the issued token is an API key.
func TestExchangeIssuedKeyCannotBeExchangedAgain(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	issued := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)

	form := r.exchangeForm()
	form.Set("subject_token", issued)

	wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidGrant)
}

// TestExchangeStoreFailures: a failure of the store, or of the entropy source,
// is the server's, with the cause only in the log.
func TestExchangeStoreFailures(t *testing.T) {
	t.Parallel()

	t.Run("the store fails", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		r.store.failure = errDB

		rec := r.post(r.exchangeForm(), "")

		wantOAuthError(t, rec, http.StatusInternalServerError, "server_error")
	})

	t.Run("the entropy fails", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		r.entropy = brokenReader{}

		wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusInternalServerError, "server_error")

		if len(r.store.keys) != 0 {
			t.Error("a key was written without a token")
		}
	})

	t.Run("a subject that went inactive between the checks is an invalid_grant", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		r.store.failure = store.ErrSubjectInactive

		wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusBadRequest, codeInvalidGrant)
	})
}

// TestExchangeIsOnlyOnTheTokenEndpoint: the exchange is a grant type of the token
// endpoint, which declares a form and the OAuth error format, and it is
// advertised in the metadata with the others.
func TestExchangeIsOnlyOnTheTokenEndpoint(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	doc := decodeObject(t, r.get(oauth.PathMetadata))

	if got := anyStrings(doc["grant_types_supported"]); !slices.Contains(got, input.GrantTokenExchange) ||
		!slices.Contains(got, "authorization_code") || !slices.Contains(got, "refresh_token") {
		t.Errorf("grant_types_supported = %v", got)
	}

	// A JSON body is refused as for every other grant.
	rec := r.serve(request{method: http.MethodPost, target: oauth.PathToken, body: "{}", contentType: jsonType})
	wantBoundaryError(t, rec, http.StatusUnsupportedMediaType)
}

// TestExchangeResponseIsNeverCachedAndHasNoSecretInTheLog: the refusals log a
// cause, and none of the logs holds a secret or a token.
func TestExchangeLogsHoldNoSecrets(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	form.Set("client_secret", strings.Repeat("q", 43))

	r.post(form, "")

	bad := r.exchangeForm()
	bad.Set("subject_token", tokenOf(t, secret.TagOAuthAccess))
	r.post(bad, "")

	if len(r.logged) == 0 {
		t.Fatal("nothing was logged")
	}

	for _, failure := range r.logged {
		text := failure.Error() + failure.Description
		if strings.Contains(text, testAppSecret) || strings.Contains(text, strings.Repeat("q", 43)) ||
			strings.Contains(text, r.subject) {
			t.Errorf("the log holds a secret: %q", text)
		}
	}
}

// TestExchangedKeyIsBoundedByTheAgent holds the ceiling of an exchanged key at the
// real boundary: the key's own list is what the exchange issued, and what it may
// do at authsu's API is that list narrowed by the agent's list as it is now, and
// by the user's role. The key is resolved as the store resolves an API key (its
// stored list and its agent's), and sent to routes that need each scope the
// allow-list names and some that it does not. The agent is cut after the
// exchange, and the key loses what it lost, though its own list still names it.
func TestExchangedKeyIsBoundedByTheAgent(t *testing.T) {
	t.Parallel()

	for name, tt := range agentCeilingCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The subject is an ordinary client's token for the app resource, which an
			// agent holds, so the agent's list narrows the key.
			r := loginRig(t)

			ex := &exchangeRig{rig: r, subject: r.exchanged(nil).access}
			form := ex.exchangeForm()

			if tt.ask != "" {
				form.Set("scope", tt.ask)
			}

			token := wantExchange(t, ex.post(form, ""), scopeResponse(tt.ask))
			issued := r.store.keys[len(r.store.keys)-1]

			// The key is resolved as the store resolves an API key: its own stored
			// list, and its agent's, as the agent's row is now.
			parsed, err := input.ParseAPIKeyToken(token)
			if err != nil {
				t.Fatal(err)
			}

			r.creds.keys[string(parsed.Hash())] = store.ActiveAPIKey{
				ID: issued.ID, UserID: userA, Role: roleMember, ExpiresAt: issued.ExpiresAt,
				AgentID: r.store.rows[0].grant.AgentID, AgentScopes: tt.agent, Scope: issued.Scope,
			}

			wantProbes(t, r, token, tt.allowed, issued.Scope, tt.agent)
		})
	}
}

// agentCeilingCase is an exchange, and the agent's list when its key is used.
type agentCeilingCase struct {
	// ask is the exchange's scope, "" for the allow-list.
	ask string
	// agent is the agent's stored list when the key is used.
	agent string
	// allowed are the probes that answer 204, and every other answers 403.
	allowed []string
}

// agentCeilingCases are the lists an agent may hold when a key issued by the
// exchange is used.
func agentCeilingCases() map[string]agentCeilingCase {
	both := []string{string(scope.OrgRead), string(scope.DirectoryRead)}
	orgOnly, directoryOnly := both[:1], both[1:]

	return map[string]agentCeilingCase{
		"the agent holds the allow-list": {"", `["org:read","directory:read"]`, both},
		"the agent holds more than the key": {
			"", `["org:read","directory:read","agent:read","agent:create"]`, both,
		},
		"the agent holds every scope":                  {"", `["default:session"]`, both},
		"the agent is cut to org:read":                 {"", `["org:read"]`, orgOnly},
		"the agent is cut to directory:read":           {"", `["directory:read"]`, directoryOnly},
		"the agent is cut to a scope outside the key":  {"", `["agent:read"]`, nil},
		"the agent is cut to nothing":                  {"", `[]`, nil},
		"the agent's list is damaged":                  {"", `not json`, nil},
		"the agent's list is a bundle with neither":    {"", `["default:agent"]`, nil},
		"the key asked for org:read alone":             {"org:read", `["org:read","directory:read"]`, orgOnly},
		"the key asked for org:read, the agent is cut": {"org:read", `["directory:read"]`, nil},
		"profile alone is a key with no scope":         {"profile", `["default:session"]`, nil},
	}
}

// wantProbes sends the key to a route for each scope the allow-list names and for
// some it does not, and holds that exactly the allowed ones answer 204.
func wantProbes(t *testing.T, r *rig, token string, allowed []string, keyList, agentList string) {
	t.Helper()

	probes := []string{
		string(scope.OrgRead), string(scope.DirectoryRead), string(scope.AgentRead), string(scope.AgentCreate),
		string(scope.SandboxCreate), string(scope.SandboxRevoke),
	}

	for _, probe := range probes {
		rec := r.serve(request{
			method: http.MethodGet, target: "/probe/" + probe, contentType: "-", authorization: "Bearer " + token,
		})

		want := http.StatusForbidden
		if slices.Contains(allowed, probe) {
			want = http.StatusNoContent
		}

		if rec.Code != want {
			t.Errorf("%s with the key (list %s) and the agent (list %s) = %d %s, want %d",
				probe, keyList, agentList, rec.Code, rec.Body.String(), want)
		}
	}
}

// scopeResponse is the scope member of the response for an exchange that asked for ask.
func scopeResponse(ask string) string {
	if ask == "" {
		return allowedScopes
	}

	return ask
}
