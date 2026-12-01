//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package oauth_test

// exchange_test.go drives the token exchange through the real route boundary.

import (
	"encoding/base64"
	"encoding/json"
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
	allowedScopes = "org:read directory:read"
)

// exchangeRig is a rig with one live trusted-client login: the user's access token,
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
	_, err := input.ParseAccessToken(token)
	if err != nil {
		t.Errorf("access_token %q is not an access token: %v", token, err)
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

// TestExchangeSucceeds: the app gets a 5-minute access token of the login's grant for authsu's
// own API with the allow-list as scope; the user's token is untouched.
func TestExchangeSucceeds(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)

	token := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)

	if len(r.store.tokens) != 1 {
		t.Fatalf("%d tokens written, want one", len(r.store.tokens))
	}

	issued := r.store.tokens[0]
	if !slices.Equal(issued.Hash, hashOfToken(token)) || issued.ExpiresAt != r.now.Add(oauth.ExchangeLifetime) ||
		issued.CreatedAt != r.now || issued.Subject.String() != r.subject ||
		issued.SubjectResource.String() != appResourceURL || issued.Resource.String() != authResourceURL {
		t.Errorf("token = %+v", issued)
	}

	// The scope is the response's whole scope; what it may do is decided where it is used.
	if issued.Scope.String() != allowedScopes {
		t.Errorf("the token's scope = %s", issued.Scope)
	}

	// The subject is not consumed: a second exchange works, and each is its own
	// token.
	if again := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes); again == token {
		t.Error("two exchanges issued the same token")
	}

	r.holdsNoKeyWasIssued()
}

// holdsNoKeyWasIssued holds that the exchange issues no key: the only store call it
// makes is its own.
func (r *exchangeRig) holdsNoKeyWasIssued() {
	r.t.Helper()

	for _, call := range r.store.calls {
		if call.op != opExchangeKey && strings.Contains(call.op, "Key") {
			r.t.Errorf("the exchange called %s", call.op)
		}
	}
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

// TestExchangeBasicSecretIsDecoded: a Basic secret is form-urlencoded before joining (RFC 6749
// section 2.3.1), so it is compared after decoding.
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

// TestExchangeBasicIdIsFormDecoded: the Basic id is decoded like the secret, and nothing else
// decodes into it.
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

// TestAppClientIDIsNotTheCodeFlowClient: the confidential name is no client of the code or refresh
// grants, so a secret holder cannot use it for them.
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

// TestExchangeRefusesRepeatedParameters: a repeat is invalid_request, not invalid_client, because
// the form is read before the client is authenticated.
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
		"scope":                refuseWith(codeInvalidReq, both("scope", "org:read")),
		"requested_token_type": refuseWith(codeInvalidReq, both("requested_token_type", input.TokenTypeAccessToken)),
		"client_assertion": refuseWith(codeInvalidReq, func(v url.Values) {
			v.Set("client_assertion_type", input.ClientAssertionTypeAccessToken)
			both("client_assertion", "x")(v)
		}),
		"client_assertion_type": refuseWith(codeInvalidReq,
			both("client_assertion_type", input.ClientAssertionTypeAccessToken)),
	})
}

// TestExchangeOversizedRequests: the boundary refuses an oversized request before the client is
// authenticated, and nothing is written.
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

			if len(r.store.tokens) != 0 || len(r.store.calls) != before {
				t.Errorf("an oversized request reached the store: tokens %d, calls %d -> %d",
					len(r.store.tokens), before, len(r.store.calls))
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
	}
}

// TestExchangeClientAuthentication: every failure is the one 401 invalid_client, learns nothing
// and writes nothing.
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

			if len(r.store.tokens) != 0 || len(r.store.calls) != before {
				t.Errorf("a refused client reached the store: tokens %d, calls %d -> %d",
					len(r.store.tokens), before, len(r.store.calls))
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

// TestExchangeRefusesTwoAuthorizationHeaders: a credential sent twice cannot be read, and the
// secret in either is no proof.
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

// TestExchangeBasicCredentialsThatAreNotEncodedAreNotTheApp: parts not validly encoded are read as
// written, which is not the app's id.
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

// TestExchangeWithoutAResourceTable: a table with no resources names no audience, so it is
// invalid_target before any subject is read.
func TestExchangeWithoutAResourceTable(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	r.tables = func(_ int, _ string) audience.Table { return audience.Table{} }

	wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusBadRequest, "invalid_target")

	if len(r.store.tokens) != 0 {
		t.Error("a token was written")
	}
}

// TestExchangeClientIsAuthenticatedBeforeTheRequestIsRead: a bad secret is invalid_client whatever
// else is wrong, so it cannot be tried against the other checks.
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

// TestExchangeSecretIsComparedInConstantTime: timing cannot be asserted, so secrets sharing every
// prefix length, and every length, are refused alike and the real one accepted.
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

// TestExchangeDeploymentWithoutASecret: a missing or invalid secret is a 503 on this grant alone,
// and never accepts an empty or short secret.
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

			if len(r.store.tokens) != 0 {
				t.Errorf("a refused request wrote %d tokens", len(r.store.tokens))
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
		"profile":                           ask("profile"),
		"email":                             ask("email"),
		"the claims with a good one":        ask("org:read profile"),
		"offline_access":                    ask("org:read offline_access"),
		"allowed and app":                   ask("org:read pages:read"),
		"a repeated scope":                  ask("org:read" + " " + "org:read"),
		"a double space":                    ask("org:read" + "  " + "directory:read"),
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

	tests := map[string]struct{ ask, response string }{
		"omitted is the allow-list": {"", allowedScopes},
		"one scope":                 {"org:read", "org:read"},
		"directory alone":           {"directory:read", "directory:read"},
		"two, in the order asked":   {"directory:read org:read", "directory:read org:read"},
		"every one":                 {allowedScopes, allowedScopes},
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

			if got := r.store.tokens[len(r.store.tokens)-1].Scope.String(); got != tt.response {
				t.Errorf("the token's scope = %s, want %s", got, tt.response)
			}
		})
	}
}

// TestExchangeAllowList: every name is a scope of Auth and none of the App's, and none creates,
// changes or revokes.
func TestExchangeAllowList(t *testing.T) {
	t.Parallel()

	got := oauth.ExchangeScopes()

	if !slices.Equal(got, []scope.Scope{scope.OrgRead, scope.DirectoryRead}) {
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

	// The OpenID Connect scopes are no part of it: who the person is comes from UserInfo.
	for _, name := range audience.Claims() {
		if slices.Contains(got, name) {
			t.Errorf("%s is an OpenID Connect scope, which an exchanged token does not carry", name)
		}
	}

	// It is a copy.
	got[0] = scope.PagesRead

	if oauth.ExchangeScopes()[0] != scope.OrgRead {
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

// TestExchangeRefusesTheAssertion: client_assertion needs its type and the same token as
// subject_token, and is an access token.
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

// subjectEnding is a way a subject stops being exchangeable, and which grant kinds it applies to.
type subjectEnding struct {
	undo        func(*exchangeRig, *grantRow)
	user, agent bool
}

// subjectEndings are the ways a subject ends: its own token, its grant, its account
// and its agent.
func subjectEndings() map[string]subjectEnding {
	revokedAt := func(r *exchangeRig) *time.Time {
		at := r.now.Add(-time.Second)

		return &at
	}

	return map[string]subjectEnding{
		"the access token is revoked": {
			undo: func(_ *exchangeRig, g *grantRow) { g.accessRevoked = true }, user: true, agent: true,
		},
		"the access token expired": {
			undo: func(r *exchangeRig, g *grantRow) { r.now = g.accessExpires.Add(time.Second) }, user: true, agent: true,
		},
		"the access token expires this second": {
			undo: func(r *exchangeRig, g *grantRow) { r.now = g.accessExpires }, user: true, agent: true,
		},
		"the grant is revoked": {
			undo: func(r *exchangeRig, g *grantRow) { g.revokedAt = revokedAt(r) }, user: true, agent: true,
		},
		"the grant is revoked this second": {
			undo: func(r *exchangeRig, g *grantRow) { now := r.now; g.revokedAt = &now }, user: true, agent: true,
		},
		"the grant expired": {
			undo: func(r *exchangeRig, g *grantRow) { r.now = g.refreshExpires.Add(time.Second) }, user: true, agent: true,
		},
		"the account is revoked": {
			undo: func(r *exchangeRig, _ *grantRow) { r.store.inactiveUsers[userA] = true }, user: true, agent: true,
		},
		"the agent is revoked": {
			undo: func(r *exchangeRig, g *grantRow) { r.store.revokedAgents[g.grant.AgentID] = true }, agent: true,
		},
		"the grant was superseded by a newer one": {
			undo: func(r *exchangeRig, g *grantRow) {
				newer := *g
				newer.grant.ID = "ffffffff-ffff-7fff-8fff-ffffffffffff"
				newer.rotated = true
				r.store.supersede(&newer, r.now)
			}, user: true, agent: true,
		},
	}
}

// subjectHolders make the rig of each kind of grant the subject may be of.
func subjectHolders() map[string]func(*testing.T) *exchangeRig {
	return map[string]func(*testing.T) *exchangeRig{
		"a grant the user holds": newExchangeRig,
		"a grant an agent holds": func(t *testing.T) *exchangeRig {
			t.Helper()

			r := loginRig(t)

			return &exchangeRig{rig: r, subject: r.exchanged(nil).access}
		},
	}
}

// TestExchangeSubjectMustBeLive: a dead subject is invalid_grant and writes nothing, for a grant
// the user holds and one an agent holds.
func TestExchangeSubjectMustBeLive(t *testing.T) {
	t.Parallel()

	for holder, rigFor := range subjectHolders() {
		for name, tt := range subjectEndings() {
			if (holder == "a grant the user holds" && !tt.user) || (holder == "a grant an agent holds" && !tt.agent) {
				continue
			}

			t.Run(holder+"/"+name, func(t *testing.T) {
				t.Parallel()

				r := rigFor(t)
				tt.undo(r, r.store.rows[len(r.store.rows)-1])

				wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusBadRequest, codeInvalidGrant)

				if len(r.store.tokens) != 0 {
					t.Errorf("a dead subject was issued %d tokens", len(r.store.tokens))
				}
			})
		}
	}
}

// TestExchangeSubjectAudience: the subject must be for the App resource; an Auth token is
// invalid_grant whoever holds the grant.
func TestExchangeSubjectAudience(t *testing.T) {
	t.Parallel()

	t.Run("a token for the auth resource is invalid_grant", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		form := r.exchangeForm()
		form.Set("subject_token", loginTokens(t, r.rig, trustedParams(authResourceURL)).access)

		wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidGrant)

		if len(r.store.tokens) != 0 {
			t.Errorf("a subject for the auth resource was issued %d tokens", len(r.store.tokens))
		}
	})

	t.Run("a token for the auth resource of an ordinary client's grant is invalid_grant", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		form := r.exchangeForm()
		form.Set("subject_token", r.exchanged(setParam("resource", authResourceURL)).access)

		wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidGrant)
	})

	t.Run("a token for the app resource is accepted", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)

		wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
	})

	t.Run("a token for the app resource of an ordinary client's grant is accepted", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		form := r.exchangeForm()
		form.Set("subject_token", r.exchanged(nil).access)

		wantExchange(t, r.post(form, ""), allowedScopes)
	})
}

// TestExchangeIssuedTokenAudience: the issued token is for authsu's own API only: not the
// subject's resource, not introspectable by the app, resolvable at the API.
func TestExchangeIssuedTokenAudience(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	issued := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
	token := r.store.tokens[len(r.store.tokens)-1]

	if token.Resource.String() != authResourceURL || token.SubjectResource.String() != appResourceURL {
		t.Errorf("the token is for %s from a subject for %s, want %s from %s",
			token.Resource, token.SubjectResource, authResourceURL, appResourceURL)
	}

	// Introspected as the app's, the token is inactive; as authsu's own API it is
	// live, for the exchange's scope and the user.
	if r.active(issued) {
		t.Error("the exchanged token is active for the app resource")
	}

	// Live at the API, but the app's introspection does not answer for it.
	if !r.activeAt(issued, authResourceURL) {
		t.Error("the exchanged token is not live at authsu's own API")
	}

	// The subject is a token of the app and is not one of authsu's.
	if !r.active(r.subject) || r.activeAt(r.subject, authResourceURL) {
		t.Errorf("the subject: active for the app resource: %t, live at authsu's API: %t",
			r.active(r.subject), r.activeAt(r.subject, authResourceURL))
	}

	// At authsu's API the token resolves, and carries the scopes of the exchange
	// that are authsu's own.
	wantProbes(t, r.rig, issued, []string{string(scope.OrgRead), string(scope.DirectoryRead)}, "", "")

	// The subject is no credential of the API: refused as unauthenticated, never as lacking a
	// scope, which would say it is live.
	for _, probe := range []string{string(scope.OrgRead), string(scope.DirectoryRead), string(scope.AgentRead)} {
		rec := r.serve(request{
			method: http.MethodGet, target: "/probe/" + probe, contentType: "-", authorization: "Bearer " + r.subject,
		})

		if rec.Code != http.StatusUnauthorized || rec.Body.String() != bodyUnauth {
			t.Errorf("%s with the app resource's token = %d %s, want the 401 of no credential", probe, rec.Code, rec.Body)
		}
	}
}

// TestExchangedTokenCannotBeExchangedAgain: only the grant's primary token is a subject, so a
// chain cannot extend a token's reach.
func TestExchangedTokenCannotBeExchangedAgain(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	issued := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)
	written := len(r.store.tokens)

	form := r.exchangeForm()
	form.Set("subject_token", issued)

	wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidGrant)

	if len(r.store.tokens) != written {
		t.Errorf("an exchanged token as the subject was issued %d tokens", len(r.store.tokens)-written)
	}
}

// TestExchangeOfAGrantTheUserHolds: the subject's grant has no agent, so the token
// is the user's own: it is of the grant, and nothing narrows it but its scope.
func TestExchangeOfAGrantTheUserHolds(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)

	if r.store.rows[0].grant.AgentID != "" {
		t.Fatalf("the subject's grant has agent %q", r.store.rows[0].grant.AgentID)
	}

	wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)

	if len(r.store.tokens) != 1 || r.store.tokens[0].Scope.String() != allowedScopes {
		t.Errorf("tokens = %+v", r.store.tokens)
	}
}

// TestExchangeOfAnAgentsGrant: the exchange does not ask who the client was; the token is of
// the grant, so of its agent.
func TestExchangeOfAnAgentsGrant(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	form := r.exchangeForm()
	form.Set("subject_token", r.exchanged(nil).access)

	wantExchange(t, r.post(form, ""), allowedScopes)

	if len(r.store.tokens) != 1 || len(r.store.rows[1].issued) != 1 || len(r.store.rows[0].issued) != 0 {
		t.Errorf("tokens %d, issued from the agent's grant %d and the user's %d, want one from the agent's",
			len(r.store.tokens), len(r.store.rows[1].issued), len(r.store.rows[0].issued))
	}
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

		if len(r.store.tokens) != 0 {
			t.Error("a token was written without a secret")
		}
	})

	t.Run("a subject that went inactive between the checks is an invalid_grant", func(t *testing.T) {
		t.Parallel()

		r := newExchangeRig(t)
		r.store.failure = store.ErrSubjectInactive

		wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusBadRequest, codeInvalidGrant)
	})
}

// TestExchangeIsOnlyOnTheTokenEndpoint: it is a grant type of the token endpoint and is
// advertised in the metadata.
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

// TestExchangedTokenIsBoundedByTheAgent: at the real boundary an exchanged token is its own list
// narrowed by the agent's current list and the user's role; cutting the agent after the
// exchange removes what it lost.
func TestExchangedTokenIsBoundedByTheAgent(t *testing.T) {
	t.Parallel()

	for name, tt := range agentCeilingCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := loginRig(t)

			ex := &exchangeRig{rig: r, subject: r.exchanged(nil).access}
			form := ex.exchangeForm()

			if tt.ask != "" {
				form.Set("scope", tt.ask)
			}

			token := wantExchange(t, ex.post(form, ""), scopeResponse(tt.ask))

			// The agent's list is the row's now, which the token's own is narrowed by.
			agent := r.store.rows[0].grant.AgentID
			r.store.agentScopes[agent] = nil

			if tt.agent != "" {
				var list []string

				err := json.Unmarshal([]byte(tt.agent), &list)
				if err != nil {
					// A damaged list is stored as it is, which the boundary reads as none.
					r.store.damagedLists = map[string]string{agent: tt.agent}
				} else {
					r.store.agentScopes[agent] = list
				}
			}

			wantProbes(t, r, token, tt.allowed, scopeResponse(tt.ask), tt.agent)
		})
	}
}

// agentCeilingCase is an exchange, and the agent's list when its token is used.
type agentCeilingCase struct {
	// ask is the exchange's scope, "" for the allow-list.
	ask string
	// agent is the agent's stored list when the token is used.
	agent string
	// allowed are the probes that answer 204, and every other answers 403.
	allowed []string
}

// agentCeilingCases are the lists an agent may hold when a token issued by the
// exchange is used.
func agentCeilingCases() map[string]agentCeilingCase {
	both := []string{string(scope.OrgRead), string(scope.DirectoryRead)}
	orgOnly, directoryOnly := both[:1], both[1:]

	return map[string]agentCeilingCase{
		"the agent holds the allow-list": {"", `["org:read","directory:read"]`, both},
		"the agent holds more than the token": {
			"", `["org:read","directory:read","agent:read","agent:create"]`, both,
		},
		"the agent holds every scope":                    {"", `["default:session"]`, both},
		"the agent is cut to org:read":                   {"", `["org:read"]`, orgOnly},
		"the agent is cut to directory:read":             {"", `["directory:read"]`, directoryOnly},
		"the agent is cut to a scope outside the token":  {"", `["agent:read"]`, nil},
		"the agent is cut to nothing":                    {"", `[]`, nil},
		"the agent's list is damaged":                    {"", `not json`, nil},
		"the agent's list is a bundle with neither":      {"", `["default:agent"]`, nil},
		"the token asked for org:read alone":             {"org:read", `["org:read","directory:read"]`, orgOnly},
		"the token asked for org:read, the agent is cut": {"org:read", `["directory:read"]`, nil},
	}
}

// wantProbes sends the token to a route for each scope the allow-list names and for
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
			t.Errorf("%s with the token (list %s) and the agent (list %s) = %d %s, want %d",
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

// exchangedRig is a rig of an ordinary client's grant with its own token exchanged.
type exchangedRig struct {
	*exchangeRig

	tokens tokenBody
	issued string
}

// newExchangedRig makes the grant, exchanges its token and holds that the issued
// token works at authsu's API and is active for authsu's own resource.
func newExchangedRig(t *testing.T) *exchangedRig {
	t.Helper()

	r := loginRig(t)
	tokens := r.exchanged(nil)
	ex := &exchangeRig{rig: r, subject: tokens.access}
	form := ex.exchangeForm()

	out := &exchangedRig{exchangeRig: ex, tokens: tokens, issued: wantExchange(t, ex.post(form, ""), allowedScopes)}

	// A refresh needs an agent whose list names what the token carries.
	r.store.agentScopes[r.store.rows[0].grant.AgentID] = []string{string(scope.OrgRead), string(scope.DirectoryRead)}

	return out
}

// usable reports whether the issued token still works at authsu's own API.
func (e *exchangedRig) usable() bool {
	e.t.Helper()

	rec := e.serve(request{
		method: http.MethodGet, target: "/probe/" + string(scope.OrgRead), contentType: "-",
		authorization: "Bearer " + e.issued,
	})

	switch rec.Code {
	case http.StatusNoContent:
		return true
	case http.StatusUnauthorized:
		return false
	default:
		e.t.Fatalf("probe = %d %s", rec.Code, rec.Body)

		return false
	}
}

// activeForAuth reports whether introspection finds the issued token live for
// authsu's own resource.
func (e *exchangedRig) activeForAuth() bool {
	e.t.Helper()

	return e.activeAt(e.issued, authResourceURL)
}

// TestExchangedTokenDiesWithItsGrant: everything that ends the grant ends the exchanged token, at
// the API and at introspection, though its own row is untouched.
func TestExchangedTokenDiesWithItsGrant(t *testing.T) {
	t.Parallel()

	revokeOf := func(r *exchangedRig) string {
		return grantPath(r.store.rows[0].grant.ID)
	}

	endings := map[string]func(*testing.T, *exchangedRig){
		"the user revokes the grant": func(t *testing.T, r *exchangedRig) {
			t.Helper()

			cookie, _ := r.signIn(userA)
			if rec := r.as(cookie, http.MethodDelete, revokeOf(r)); rec.Code != http.StatusOK {
				t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
			}
		},
		"the client revokes the refresh token": func(t *testing.T, r *exchangedRig) {
			t.Helper()

			wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(r.tokens.refresh, clientURL)))
		},
		"the agent is revoked": func(_ *testing.T, r *exchangedRig) {
			r.store.revokedAgents[r.store.rows[0].grant.AgentID] = true
		},
		"the account is revoked": func(_ *testing.T, r *exchangedRig) { r.store.inactiveUsers[userA] = true },
		"a newer grant of the client supersedes it": func(t *testing.T, r *exchangedRig) {
			t.Helper()

			r.exchanged(nil)
		},
		"the token expires": func(_ *testing.T, r *exchangedRig) { r.now = r.now.Add(oauth.ExchangeLifetime) },
	}

	for name, end := range endings {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newExchangedRig(t)

			if !r.usable() || !r.activeForAuth() {
				t.Fatalf("the exchanged token is not live to begin with: usable %t, active %t", r.usable(), r.activeForAuth())
			}

			end(t, r)

			if r.usable() || r.activeForAuth() {
				t.Errorf("the exchanged token outlived it: usable %t, active %t", r.usable(), r.activeForAuth())
			}
		})
	}
}

// TestRevokingAnExchangedTokenRevokesOnlyIt: the holder may revoke it as any access token, and that
// revokes it alone; another client finds nothing.
func TestRevokingAnExchangedTokenRevokesOnlyIt(t *testing.T) {
	t.Parallel()

	r := newExchangedRig(t)
	other := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)

	// Another client cannot revoke it.
	r.net.answers[otherClientURL] = served(document(otherClientURL, redirectURL))
	wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(r.issued, otherClientURL)))

	if !r.usable() {
		t.Fatal("another client's revocation ended the token")
	}

	wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(r.issued, clientURL)))

	if r.usable() || r.activeForAuth() {
		t.Error("the revoked exchanged token still works")
	}

	if !r.active(r.tokens.access) || !r.activeAt(other, authResourceURL) || !r.refreshWorks(r.tokens.refresh) {
		t.Error("revoking one exchanged token ended the grant's own token, another exchanged token or the refresh token")
	}
}

// TestRefreshLeavesExchangedTokensAlone: a refresh replaces the grant's own token and touches no
// exchanged token.
func TestRefreshLeavesExchangedTokensAlone(t *testing.T) {
	t.Parallel()

	r := newExchangedRig(t)

	refreshed := wantTokens(t, r.postForm(oauth.PathToken, refreshForm(r.tokens.refresh)))

	if refreshed.access == r.tokens.access {
		t.Fatal("the refresh did not replace the grant's own token")
	}

	if r.active(r.tokens.access) {
		t.Error("the replaced token is still active")
	}

	if !r.active(refreshed.access) {
		t.Error("the refreshed token is not active")
	}

	if !r.usable() || !r.activeForAuth() {
		t.Errorf("the refresh ended the exchanged token: usable %t, active %t", r.usable(), r.activeForAuth())
	}

	// The refreshed token is a subject, the replaced one is not: exchanging the new
	// one issues a second token and leaves the first.
	form := r.exchangeForm()
	form.Set("subject_token", refreshed.access)
	second := wantExchange(t, r.post(form, ""), allowedScopes)

	if second == r.issued || !r.usable() {
		t.Error("a second exchange replaced the first token")
	}

	// The replaced token is no subject any more.
	form.Set("subject_token", r.tokens.access)
	wantOAuthError(t, r.post(form, ""), http.StatusBadRequest, codeInvalidGrant)
}

// TestExchangedTokenInterleavings: the token is checked at each request, so a revocation between
// exchange and use ends it at the next one.
func TestExchangedTokenInterleavings(t *testing.T) {
	t.Parallel()

	t.Run("a revocation between the exchange and its use", func(t *testing.T) {
		t.Parallel()

		r := newExchangedRig(t)
		second := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)

		wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(r.tokens.refresh, clientURL)))

		if r.usable() || r.activeAt(second, authResourceURL) {
			t.Error("a token issued before the revocation works after it")
		}
	})

	t.Run("a revocation before the exchange issues nothing", func(t *testing.T) {
		t.Parallel()

		r := newExchangedRig(t)
		wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(r.tokens.refresh, clientURL)))

		written := len(r.store.tokens)
		wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusBadRequest, codeInvalidGrant)

		if len(r.store.tokens) != written {
			t.Error("a revoked subject was issued a token")
		}
	})

	t.Run("the subject's own token revoked alone leaves what was issued", func(t *testing.T) {
		t.Parallel()

		r := newExchangedRig(t)
		wantRevoked(t, r.postForm(oauth.PathRevoke, revokeForm(r.tokens.access, clientURL)))

		if !r.usable() {
			t.Error("revoking the subject's own access token ended an exchanged one: only the grant does")
		}

		wantOAuthError(t, r.post(r.exchangeForm(), ""), http.StatusBadRequest, codeInvalidGrant)
	})
}

// clientAccept is one accepted way the app authenticates: configured secret, a form edit, and
// the Authorization header.
type clientAccept struct {
	secret        string
	edit          func(url.Values)
	authorization string
}

// basicRaw is a Basic header over text exactly as written, with no form-encoding
// of its parts, and basicWith is the same with the scheme spelled as given.
func basicRaw(text string) string { return basicWith("Basic", text) }

func basicWith(scheme, text string) string {
	return scheme + " " + base64.StdEncoding.EncodeToString([]byte(text))
}

// clientAuthenticationSuccesses are the accepted edge cases, run against exchange and
// introspection, which share authenticateApp so cannot diverge.
func clientAuthenticationSuccesses() map[string]clientAccept {
	noIDs := dropAll("client_secret", "client_id")
	plain := testAppSecret
	id := audience.AppClientID

	// with is a secret the deployment holds, sent in basic (form-encoded as a client
	// does) or in the body.
	inBasic := func(secret string) clientAccept {
		return clientAccept{secret: secret, edit: noIDs, authorization: basic(id, secret)}
	}
	inBody := func(secret string) clientAccept {
		return clientAccept{secret: secret, edit: setParam("client_secret", secret)}
	}
	// spelled is the plain secret in basic with the scheme or the bytes given.
	spelled := func(scheme string) clientAccept {
		return clientAccept{edit: noIDs, authorization: basicWith(scheme, id+":"+plain)}
	}
	// escaped is a secret the deployment holds, sent as the raw bytes of a credential
	// the client already form-encoded by hand.
	escaped := func(secret, sent string) clientAccept {
		return clientAccept{secret: secret, edit: noIDs, authorization: basicRaw(id + ":" + sent)}
	}

	return map[string]clientAccept{
		"a secret in the body":               {},
		"basic":                              {edit: noIDs, authorization: basic(id, plain)},
		"basic and the same id in the body":  {edit: dropAll("client_secret"), authorization: basic(id, plain)},
		"a lower-case scheme":                spelled("basic"),
		"an upper-case scheme":               spelled("BASIC"),
		"a mixed-case scheme":                spelled("bAsIc"),
		"a secret with a colon, in basic":    inBasic(plain + ":x:y"),
		"a secret with a plus, in basic":     inBasic(plain + "+1"),
		"a secret with a percent, in basic":  inBasic(plain + "%41"),
		"a secret with a colon, in the body": inBody(plain + ":x"),
		"a secret with a plus, in the body":  inBody(plain + "+1"),
		"an escaped plus is a plus":          escaped(plain+"+1", plain+"%2B1"),
		"an escaped colon is a colon":        escaped(plain+":1", plain+"%3A1"),
		"an escaped id":                      {edit: noIDs, authorization: basicRaw("app%2Esusu%2Edev:" + plain)},
	}
}

// clientRefusals are the refused edge cases about the Basic credential's form.
func clientRefusals() map[string]clientFailure {
	noIDs := dropAll("client_secret", "client_id")
	plain := testAppSecret
	id := audience.AppClientID

	// header is a refusal made of the Authorization header alone.
	header := func(authorization string) clientFailure {
		return clientFailure{edit: noIDs, authorization: authorization}
	}
	bytesOf := func(parts ...[]byte) string {
		return "Basic " + base64.StdEncoding.EncodeToString(slices.Concat(parts...))
	}

	return map[string]clientFailure{
		// An unescaped "+" is a space once decoded, and a space is not in a secret.
		"a plus that decodes to a space":  header(basicRaw(id + ":" + plain[:20] + "+" + plain[21:])),
		"a plus in the id is a space":     header(basicRaw("app.susu+dev:" + plain)),
		"non-UTF-8 bytes in the secret":   header(bytesOf([]byte(id+":"), []byte{0xff, 0xfe})),
		"non-UTF-8 bytes in the id":       header(bytesOf([]byte{0xff, 0xfe}, []byte(":"+plain))),
		"a NUL in the secret":             header(basicRaw(id + ":" + plain + "\x00")),
		"an invalid escape in the secret": header(basicRaw(id + ":" + plain + "%zz")),
		"an invalid escape in the id":     header(basicRaw("app%zzsusu.dev:" + plain)),
		"basic with only a colon":         header(basicRaw(":")),
		"basic with an empty id":          header(basicRaw(":" + plain)),
		"basic with an empty secret":      header(basicRaw(id + ":")),
		"basic with no colon":             header(basicRaw(id + plain)),
		"basic with an empty header body": header("Basic "),
		// A blank header is a header, not an absent one, so a body secret beside it is two ways.
		"a blank Authorization and a body secret": {authorization: " "},
		"a scheme of another length":              header(basicWith("Basicx", id+":"+plain)),
		"a tab after the scheme":                  header("Basic\t" + basicRaw(id + ":" + plain)[len("Basic "):]),
	}
}

// bothEndpoints are the two endpoints that authenticate the app, with a valid form for each.
type endpoint struct {
	send func(*exchangeRig, url.Values, string) *httptest.ResponseRecorder
	form func(*exchangeRig) url.Values
}

func bothEndpoints() map[string]endpoint {
	return map[string]endpoint{
		"the token exchange": {
			send: func(r *exchangeRig, form url.Values, authorization string) *httptest.ResponseRecorder {
				return r.post(form, authorization)
			},
			form: func(r *exchangeRig) url.Values { return r.exchangeForm() },
		},
		"introspection": {
			send: func(r *exchangeRig, form url.Values, authorization string) *httptest.ResponseRecorder {
				return r.serve(request{
					method: http.MethodPost, target: oauth.PathIntrospect, body: form.Encode(), contentType: formType,
					authorization: authorization,
				})
			},
			form: func(r *exchangeRig) url.Values { return introspectForm(r.subject) },
		},
	}
}

// TestClientAuthenticationIsTheSameAtBothEndpoints: both endpoints share authenticateApp, so they
// cannot disagree about who the client is.
func TestClientAuthenticationIsTheSameAtBothEndpoints(t *testing.T) {
	t.Parallel()

	for name, ep := range bothEndpoints() {
		for caseName, tt := range clientAuthenticationSuccesses() {
			t.Run(name+"/accepts "+caseName, func(t *testing.T) {
				t.Parallel()

				r := newExchangeRig(t)
				form := ep.form(r)
				tt.apply(r, form)

				if rec := ep.send(r, form, tt.authorization); rec.Code != http.StatusOK {
					t.Errorf("= %d %s, want it accepted", rec.Code, rec.Body)
				}
			})
		}

		for caseName, tt := range clientRefusals() {
			t.Run(name+"/refuses "+caseName, func(t *testing.T) {
				t.Parallel()

				r := newExchangeRig(t)
				form := ep.form(r)

				if tt.edit != nil {
					tt.edit(form)
				}

				before := len(r.store.calls)
				rec := ep.send(r, form, tt.authorization)

				wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
				wantChallenge(t, rec)

				if len(r.store.calls) != before {
					t.Errorf("a refused client reached the store: calls %d -> %d", before, len(r.store.calls))
				}
			})
		}
	}
}

// apply sets up the rig and form for an accepted way.
func (c clientAccept) apply(r *exchangeRig, form url.Values) {
	if c.secret != "" {
		r.env["APP_CLIENT_SECRET"] = c.secret

		if c.edit == nil {
			form.Set("client_secret", c.secret)
		}
	}

	if c.edit != nil {
		c.edit(form)
	}
}

// TestAnEmptyAuthorizationHeaderIsAHeader: a present, empty header is a credential that cannot be
// read, never the body's secret taken alone.
func TestAnEmptyAuthorizationHeaderIsAHeader(t *testing.T) {
	t.Parallel()

	for _, endpoint := range []string{oauth.PathToken, oauth.PathIntrospect} {
		for name, withBody := range map[string]bool{"a body secret": true, "no body secret": false} {
			t.Run(endpoint+" with "+name, func(t *testing.T) {
				t.Parallel()

				r := newExchangeRig(t)

				form := r.exchangeForm()
				if endpoint == oauth.PathIntrospect {
					form = introspectForm(r.subject)
				}

				if !withBody {
					dropAll("client_secret", "client_id")(form)
				}

				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", formType)
				req.Header["Authorization"] = []string{""}

				rec := httptest.NewRecorder()
				r.handler.ServeHTTP(rec, req)

				wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
				wantChallenge(t, rec)
			})
		}
	}
}
