//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package oauth_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/oauth"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// bothMCP is the request scope of the App's two MCP scopes.
const bothMCP = "mcp:read mcp:write"

// inactiveBody is the one answer for everything that is not a live access token
// for the resource.
const inactiveBody = `{"active":false}` + "\n"

// introspectForm is what the app sends in the body: the token. The app authenticates in the
// Authorization header (postRaw adds it). There is no resource; the audience is the caller's.
func introspectForm(token string) url.Values {
	return url.Values{"token": {token}}
}

// introspected asks the endpoint about token, authenticated as the app client, and
// returns the answer's members with their numbers kept as sent.
func (r *rig) introspected(token string) map[string]any {
	r.t.Helper()

	rec := r.postForm(oauth.PathIntrospect, introspectForm(token))
	if rec.Code != http.StatusOK {
		r.t.Fatalf("introspect = %d %s, want 200", rec.Code, rec.Body)
	}

	return decodeNumbers(r.t, rec.Body.Bytes())
}

// liveRig is a rig with one live app-resource grant of an ordinary client, approved for openid
// and one scope.
func liveRig(t *testing.T) (*rig, tokenBody, time.Time) {
	t.Helper()

	r := newRig(t)
	code := r.approve(setParam("scope", "openid mcp:read"))

	r.now = r.now.Add(30 * time.Second)
	issuedAt := r.now
	tokens := wantTokens(t, r.postForm(oauth.PathToken, codeForm(code)))
	r.now = r.now.Add(5 * time.Minute)

	return r, tokens, issuedAt
}

// TestIntrospectActive: a live app token is described exactly; the store is asked with the
// App resource the caller's identity gave, never the request.
func TestIntrospectActive(t *testing.T) {
	t.Parallel()

	r, tokens, issuedAt := liveRig(t)

	rec := r.postForm(oauth.PathIntrospect, introspectForm(tokens.access))
	wantNotCachedJSON(t, rec, http.StatusOK)

	got := decodeNumbers(t, rec.Body.Bytes())

	want := map[string]any{
		"active": true, "oid": orgA, "roles": []any{}, "scope": "mcp:read", "client_id": clientURL, "token_type": "Bearer",
		"sub": userA, "act": map[string]any{"sub": newAgentID}, "aud": resourceURL, "iss": apiOrigin,
	}

	// The members of want, and the issue and expiry times, which are asserted below.
	if len(got) != len(want)+2 {
		t.Errorf("answer = %v, want the %d members of a live token", got, len(want)+2)
	}

	for name, value := range want {
		if !reflect.DeepEqual(got[name], value) {
			t.Errorf("member %s = %v, want %v", name, got[name], value)
		}
	}

	if wantInteger(t, "iat", got["iat"]) != issuedAt.Unix() ||
		wantInteger(t, "exp", got["exp"]) != issuedAt.Add(15*time.Minute).Unix() {
		t.Errorf("iat %v, exp %v, want %d and 15 minutes later", got["iat"], got["exp"], issuedAt.Unix())
	}

	call := r.store.calls[len(r.store.calls)-1]
	if !all(call.op == opIntrospect, call.token == tokens.access, sameResources(call.identifiers, resourceURL, mcpResourceURL),
		call.now.Equal(r.now), len(r.logged) == 0) {
		t.Errorf("store call = %+v, logged %v, want the token, the app resource and %v", call, r.loggedCodes(), r.now)
	}
}

// TestIntrospectAfterARefresh: a refresh replaces the access token and its issue
// time, and the replaced token is inactive.
func TestIntrospectAfterARefresh(t *testing.T) {
	t.Parallel()

	r, tokens, _ := liveRig(t)
	r.now = r.now.Add(time.Minute)

	next := wantTokens(t, r.postForm(oauth.PathToken, refreshForm(tokens.refresh)))
	got := r.introspected(next.access)

	if got["active"] != true || wantInteger(t, "iat", got["iat"]) != r.now.Unix() ||
		wantInteger(t, "exp", got["exp"]) != r.now.Add(15*time.Minute).Unix() {
		t.Errorf("answer = %v, want a token issued at %d", got, r.now.Unix())
	}

	if r.active(tokens.access) {
		t.Error("the replaced access token is still live")
	}
}

// TestOrganizationClaim: the ID token and introspection name the grant's own account's
// organization, and agree.
func TestOrganizationClaim(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		user string
		want string
	}{
		"the first account":  {userA, orgA},
		"the second account": {userB, orgB},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			code := r.approveFor(tt.user, setParam("scope", "openid mcp:read"))
			tokens := wantTokens(t, r.postForm(oauth.PathToken, codeForm(code)))

			claims := verifiedIDToken(t, tokens.idToken)
			if claims["oid"] != tt.want || claims["sub"] != tt.user {
				t.Errorf("ID token oid = %v for sub %v, want %s for %s", claims["oid"], claims["sub"], tt.want, tt.user)
			}

			answer := r.introspected(tokens.access)
			if answer["oid"] != tt.want || answer["sub"] != tt.user {
				t.Errorf("introspected oid = %v for sub %v, want %s for %s", answer["oid"], answer["sub"], tt.want, tt.user)
			}
		})
	}
}

// TestRolesClaim: the ID token, UserInfo and introspection emit the same sorted,
// namespaced roles array and never pass unknown stored role names through.
func TestRolesClaim(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		role     string
		orgAdmin bool
		want     []any
	}{
		"ordinary member":               {role: auth.RoleMember, orgAdmin: false, want: []any{}},
		"org admin only":                {role: auth.RoleMember, orgAdmin: true, want: []any{oauth.RoleOrgAdmin}},
		"platform admin only":           {role: auth.RoleAdmin, orgAdmin: false, want: []any{oauth.RolePlatformAdmin}},
		"platform and org admin":        {role: auth.RoleAdmin, orgAdmin: true, want: []any{oauth.RoleOrgAdmin, oauth.RolePlatformAdmin}},
		"unknown role is not emitted":   {role: "owner", orgAdmin: false, want: []any{}},
		"unknown role with org admin":   {role: "owner", orgAdmin: true, want: []any{oauth.RoleOrgAdmin}},
		"empty role with no org admin":  {role: "", orgAdmin: false, want: []any{}},
		"mixed-case Admin is not admin": {role: "Admin", orgAdmin: false, want: []any{}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			r.store.roles[userA] = tt.role
			r.store.orgAdmins[userA] = tt.orgAdmin

			code := r.approve(setParam("scope", "openid mcp:read"))
			tokens := wantTokens(t, r.postForm(oauth.PathToken, codeForm(code)))

			claims := verifiedIDToken(t, tokens.idToken)
			if !reflect.DeepEqual(claims["roles"], tt.want) {
				t.Errorf("ID token roles = %#v, want %#v", claims["roles"], tt.want)
			}

			intro := r.introspected(tokens.access)
			if !reflect.DeepEqual(intro["roles"], tt.want) {
				t.Errorf("introspection roles = %#v, want %#v", intro["roles"], tt.want)
			}

			info := decodeObject(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access))
			if !reflect.DeepEqual(info["roles"], tt.want) {
				t.Errorf("userinfo roles = %#v, want %#v", info["roles"], tt.want)
			}
		})
	}
}

// TestRolesClaimLiveUpdates: introspection and UserInfo read the user's current
// roles live after promotion or demotion.
func TestRolesClaimLiveUpdates(t *testing.T) {
	t.Parallel()

	r, tokens, _ := liveRig(t)

	if got := r.introspected(tokens.access)["roles"]; !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("initial roles = %#v, want []", got)
	}

	r.store.roles[userA] = auth.RoleAdmin
	r.store.orgAdmins[userA] = true

	wantBoth := []any{oauth.RoleOrgAdmin, oauth.RolePlatformAdmin}
	if got := r.introspected(tokens.access)["roles"]; !reflect.DeepEqual(got, wantBoth) {
		t.Errorf("after promotion introspection roles = %#v, want %#v", got, wantBoth)
	}

	if got := decodeObject(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access))["roles"]; !reflect.DeepEqual(got, wantBoth) {
		t.Errorf("after promotion userinfo roles = %#v, want %#v", got, wantBoth)
	}

	r.store.roles[userA] = auth.RoleMember
	r.store.orgAdmins[userA] = false

	if got := r.introspected(tokens.access)["roles"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("after demotion introspection roles = %#v, want []", got)
	}

	if got := decodeObject(t, r.userInfo(http.MethodGet, "Bearer "+tokens.access))["roles"]; !reflect.DeepEqual(got, []any{}) {
		t.Errorf("after demotion userinfo roles = %#v, want []", got)
	}
}

// inactive is a question that is answered {"active":false}.
type inactive struct {
	token func(tokenBody) string

	// undo changes the world after the token was issued, and grantFor gives the
	// grant another resource (of the development table).
	undo     func(*rig)
	grantFor string

	// wantAsked is whether the store is asked: it is when the token parses as an
	// access token.
	wantAsked bool
}

// literal is a token that is not the grant's.
func literal(token string) func(tokenBody) string { return func(tokenBody) string { return token } }

// inactives are the questions that are answered inactive: every way a token can
// fail to be a live access token for the app resource.
func inactives() map[string]inactive {
	own := func(token func(tokenBody) string) inactive { return inactive{token: token} }
	nobodys := tokenOf2(secret.TagOAuthAccess)

	asked := func(edit func(*inactive)) inactive {
		tc := own(accessOf)
		tc.wantAsked = true
		edit(&tc)

		return tc
	}
	of := func(token string) inactive { return own(literal(token)) }

	return map[string]inactive{
		"the refresh token":                   own(refreshOf),
		"a code":                              of(tokenOf2(secret.TagOAuthCode)),
		"a session token":                     of(tokenOf2(secret.TagSession)),
		"an API key":                          of(tokenOf2(secret.TagAPIKey)),
		"an invitation":                       of(tokenOf2(secret.TagInvitation)),
		"garbage":                             of("x"),
		"an access token in capitals":         own(func(b tokenBody) string { return strings.ToUpper(b.access) }),
		"an access token and a space":         own(func(b tokenBody) string { return b.access + " " }),
		"an access token nobody holds":        asked(func(c *inactive) { c.token = literal(nobodys) }),
		"a token revoked by its client":       asked(func(c *inactive) { c.undo = func(r *rig) { r.store.rows[0].accessRevoked = true } }),
		"a token of a grant that was revoked": asked(func(c *inactive) { c.undo = func(r *rig) { now := r.now; r.store.rows[0].revokedAt = &now } }),
		"a token of an account that was revoked": asked(func(c *inactive) {
			c.undo = func(r *rig) { r.store.inactiveUsers[userA] = true }
		}),
		"a token of an agent that was revoked": asked(func(c *inactive) {
			c.undo = func(r *rig) { r.store.revokedAgents[newAgentID] = true }
		}),
		"a token at the instant it expires": asked(func(c *inactive) {
			c.undo = func(r *rig) { r.now = r.now.Add(auth.AccessTokenLifetime) }
		}),
		// The token's own resource is compared, so an Auth token is not the app's to ask about.
		"a token for authsu's own API": asked(func(c *inactive) { c.grantFor = authResourceURL }),
		"a token for the development table's app resource": asked(func(c *inactive) {
			c.grantFor = audience.DevelopmentApp
		}),
	}
}

// arrange changes the world after the token was issued: the case's undo, and the
// grant's resource if it names one.
func (c inactive) arrange(t *testing.T, r *rig) {
	t.Helper()

	if c.grantFor != "" {
		// The development table's resources are not the production table's, and a
		// token for either is a token of a resource this deployment is not for.
		table := productionTable()
		if c.grantFor == audience.DevelopmentApp {
			table = audience.Select("http://localhost:8787")
		}

		target, err := input.ParseResourceID(c.grantFor, table)
		if err != nil {
			t.Fatal(err)
		}

		r.store.rows[0].grant.Resource = target
	}

	if c.undo != nil {
		c.undo(r)
	}
}

// TestIntrospectIsInactiveForEverythingElse: every way of not being a live app access token is
// the same answer, so there is no oracle; unparseable tokens never reach the store.
func TestIntrospectIsInactiveForEverythingElse(t *testing.T) {
	t.Parallel()

	for name, tt := range inactives() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			tokens := r.exchanged(nil)

			tt.arrange(t, r)

			before := len(r.store.calls)
			rec := r.postForm(oauth.PathIntrospect, introspectForm(tt.token(tokens)))

			if !all(rec.Code == http.StatusOK, rec.Body.String() == inactiveBody,
				rec.Header().Get("Content-Type") == jsonType) {
				t.Errorf("= %d %q, want 200 %q", rec.Code, rec.Body, inactiveBody)
			}

			if asked := len(r.store.calls) - before; (asked == 1) != tt.wantAsked || asked > 1 {
				t.Errorf("store was asked %d times, want it asked: %t", asked, tt.wantAsked)
			}

			if len(r.logged) != 0 {
				t.Errorf("logged %v: inactive is an answer, not a failure", r.loggedCodes())
			}
		})
	}
}

// TestIntrospectExchangedTokenIsInactive: an exchanged token is for authsu's API, so inactive to
// the app while its subject is active.
func TestIntrospectExchangedTokenIsInactive(t *testing.T) {
	t.Parallel()

	r := newExchangeRig(t)
	issued := wantExchange(t, r.post(r.exchangeForm(), ""), allowedScopes)

	if r.active(issued) || !r.active(r.subject) {
		t.Errorf("exchanged token active = %t, its subject active = %t, want false and true",
			r.active(issued), r.active(r.subject))
	}
}

// authFailures are the ways the caller fails to authenticate: one 401 with the Basic
// challenge, token unread.
func authFailures() map[string]clientFailure {
	failures := clientAuthenticationFailures()

	// A secret over the route's cap is refused by the boundary before the handler runs.
	delete(failures, "a long secret")

	return failures
}

// TestIntrospectClientAuthentication: the same rules as the exchange, else 401 invalid_client
// before anything is read.
func TestIntrospectClientAuthentication(t *testing.T) {
	t.Parallel()

	for name, tt := range authFailures() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			tokens := r.exchanged(nil)
			form := introspectForm(tokens.access)

			if tt.edit != nil {
				tt.edit(form)
			}

			authorization := tt.authorization
			if authorization == noHeader {
				authorization = ""
			}

			before := len(r.store.calls)
			rec := r.serve(request{
				method: http.MethodPost, target: oauth.PathIntrospect, body: form.Encode(), contentType: formType,
				authorization: authorization,
			})

			wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
			wantChallenge(t, rec)

			if len(r.store.calls) != before {
				t.Errorf("a refused client reached the store: calls %d -> %d", before, len(r.store.calls))
			}
		})
	}
}

// TestIntrospectClientAuthenticationSucceeds: the app authenticates with client_secret_basic,
// with or without its id repeated in the body.
func TestIntrospectClientAuthenticationSucceeds(t *testing.T) {
	t.Parallel()

	idOnly := func(v url.Values) { v.Set("client_id", audience.AppClientID) }

	tests := map[string]struct {
		edit          func(url.Values)
		authorization string
	}{
		"client_secret_basic": {authorization: basic(audience.AppClientID, testAppSecret)},
		"client_secret_basic and the same id in the body": {
			edit: idOnly, authorization: basic(audience.AppClientID, testAppSecret),
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			tokens := r.exchanged(setParam("scope", "mcp:read"))
			form := introspectForm(tokens.access)

			if tt.edit != nil {
				tt.edit(form)
			}

			rec := r.serve(request{
				method: http.MethodPost, target: oauth.PathIntrospect, body: form.Encode(), contentType: formType,
				authorization: tt.authorization,
			})

			wantNotCachedJSON(t, rec, http.StatusOK)

			if got := decodeNumbers(t, rec.Body.Bytes()); got["active"] != true || got["scope"] != "mcp:read" {
				t.Errorf("answer = %v, want an active token with scope mcp:read", got)
			}
		})
	}
}

// TestIntrospectRefusesTwoAuthorizationHeaders: a request that sends the header
// twice is one whose credential cannot be read.
func TestIntrospectRefusesTwoAuthorizationHeaders(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	tokens := r.exchanged(nil)

	form := introspectForm(tokens.access)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, oauth.PathIntrospect, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", formType)
	req.Header.Add("Authorization", basic(audience.AppClientID, testAppSecret))
	req.Header.Add("Authorization", basic(audience.AppClientID, testAppSecret))

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, req)

	wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
	wantChallenge(t, rec)
}

// TestIntrospectAuthenticatesBeforeReadingTheRequest: a bad secret is invalid_client whatever else
// is wrong, so it cannot be tried against the rest.
func TestIntrospectAuthenticatesBeforeReadingTheRequest(t *testing.T) {
	t.Parallel()

	r := newRig(t)

	bad := r.serve(request{
		method: http.MethodPost, target: oauth.PathIntrospect, body: introspectForm("").Encode(), contentType: formType,
		authorization: basic(audience.AppClientID, strings.Repeat("z", 43)),
	})
	wantOAuthError(t, bad, http.StatusUnauthorized, codeInvalidClient)

	good := introspectForm("")
	good.Del("token")
	wantOAuthError(t, r.postForm(oauth.PathIntrospect, good), http.StatusBadRequest, codeInvalidReq)
}

// TestIntrospectSecretIsComparedInConstantTime: as for the exchange, via the shared sameSecret.
func TestIntrospectSecretIsComparedInConstantTime(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	tokens := r.exchanged(nil)

	for prefix := range len(testAppSecret) {
		forged := testAppSecret[:prefix] + strings.Repeat("!", len(testAppSecret)-prefix)

		rec := r.serve(request{
			method: http.MethodPost, target: oauth.PathIntrospect, body: introspectForm(tokens.access).Encode(),
			contentType: formType, authorization: basic(audience.AppClientID, forged),
		})

		wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
	}

	if !r.active(tokens.access) {
		t.Error("the real secret was refused")
	}
}

// TestIntrospectDeploymentWithoutASecret: a missing or invalid secret is a 503, never an accepted
// empty or short secret.
func TestIntrospectDeploymentWithoutASecret(t *testing.T) {
	t.Parallel()

	for name, configured := range map[string]string{
		"missing": "", "short": "short", "a space": strings.Repeat("a", 20) + " " + strings.Repeat("a", 20),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			tokens := r.exchanged(nil)
			r.env["APP_CLIENT_SECRET"] = configured

			wantOAuthError(t, r.postForm(oauth.PathIntrospect, introspectForm(tokens.access)),
				http.StatusServiceUnavailable, oauthUnavailble)
		})
	}
}

// TestIntrospectRefusesAMalformedRequest: a missing token or repeated parameter is refused and the
// store is not asked.
func TestIntrospectRefusesAMalformedRequest(t *testing.T) {
	t.Parallel()

	good := introspectForm(tokenOf2(secret.TagOAuthAccess))

	tests := map[string]refusal{
		"no token":              refuse(oauthRequest, drop("token")),
		"an empty token":        refuse(oauthRequest, setParam("token", "")),
		"token twice":           refuse(oauthRequest, twice("token")),
		"token_type_hint twice": refuse(oauthRequest, func(v url.Values) { v.Add("token_type_hint", "access_token"); v.Add("token_type_hint", "access_token") }),
		"client_id twice": refuse(oauthRequest, func(v url.Values) {
			v.Set("client_id", audience.AppClientID)
			twice("client_id")(v)
		}),
		"a broken encoding":            rawRefusal(oauthRequest, "token=%zz"),
		"a broken encoding in a name":  rawRefusal(oauthRequest, "%zz=1"),
		"a parameter with no name":     rawRefusal(oauthRequest, "=x"),
		"an unrecognised value of NUL": rawRefusal(oauthRequest, "token=a%00b"),
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			body := withParams(good, tt.form).Encode()
			if tt.form == nil {
				body = tt.raw
			}

			// Syntax and repeats are judged before the client is authenticated.
			wantOAuthError(t, r.postRaw(oauth.PathIntrospect, body), http.StatusBadRequest, tt.code)

			if len(r.store.calls) != 0 {
				t.Errorf("store calls = %+v, want none", r.store.calls)
			}
		})
	}
}

// TestIntrospectAnEmptyBodyIsNoClient: an empty body from a caller with no credentials is
// unauthenticated, not malformed, because the client is authenticated before the token is
// required; with the credentials it is the missing token.
func TestIntrospectAnEmptyBodyIsNoClient(t *testing.T) {
	t.Parallel()

	r := newRig(t)

	rec := r.serve(request{method: http.MethodPost, target: oauth.PathIntrospect, contentType: formType})
	wantOAuthError(t, rec, http.StatusUnauthorized, codeInvalidClient)
	wantChallenge(t, rec)

	wantOAuthError(t, r.postRaw(oauth.PathIntrospect, ""), http.StatusBadRequest, codeInvalidReq)
}

// TestIntrospectIgnoresUnknownParameters: unknown parameters are ignored (RFC 6749 section 3.1), a
// resource included, because the audience is the caller's.
func TestIntrospectIgnoresUnknownParameters(t *testing.T) {
	t.Parallel()

	tests := map[string]func(url.Values){
		"a resource that is the app's":    setParam("resource", resourceURL),
		"a resource that is authsu's":     setParam("resource", authResourceURL),
		"a resource that is garbage":      setParam("resource", "nope"),
		"a resource twice":                twice("resource"),
		"a parameter nobody knows":        setParam("flavour", "vanilla"),
		"a parameter nobody knows, twice": func(v url.Values) { v.Add("flavour", "a"); v.Add("flavour", "b") },
		"the audience of an exchange":     setParam("audience", authResourceURL),
		"scope":                           setParam("scope", "pages:write"),
	}

	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			tokens := r.exchanged(setParam("scope", "mcp:read"))
			form := withParams(introspectForm(tokens.access), edit)

			got := decodeNumbers(t, r.postForm(oauth.PathIntrospect, form).Body.Bytes())

			if got["active"] != true || got["aud"] != resourceURL || got["scope"] != "mcp:read" {
				t.Errorf("answer = %v, want the app's token, whatever else was sent", got)
			}

			call := r.store.calls[len(r.store.calls)-1]
			if call.op != opIntrospect || !sameResources(call.identifiers, resourceURL, mcpResourceURL) {
				t.Errorf("store call = %+v, want an introspection for the app resource", call)
			}
		})
	}
}

// TestIntrospectTokenTypeHint: the hint is read and ignored; only the token decides.
func TestIntrospectTokenTypeHint(t *testing.T) {
	t.Parallel()

	hints := map[string]string{
		"none": "", "access_token": "access_token", "refresh_token": "refresh_token",
		"an unknown type": "id_token", "garbage": "x y", "capitals": "ACCESS_TOKEN",
	}

	tokens := map[string]struct {
		pick       func(tokenBody) string
		wantActive bool
	}{
		"an access token":  {accessOf, true},
		"a refresh token":  {refreshOf, false},
		"garbage":          {literal("x"), false},
		"an unknown token": {literal(tokenOf2(secret.TagOAuthAccess)), false},
	}

	for hintName, hint := range hints {
		for tokenName, token := range tokens {
			t.Run(tokenName+" with "+hintName, func(t *testing.T) {
				t.Parallel()

				r := newRig(t)
				issued := r.exchanged(nil)

				form := introspectForm(token.pick(issued))
				if hint != "" {
					form.Set("token_type_hint", hint)
				}

				rec := r.postForm(oauth.PathIntrospect, form)
				active := decodeNumbers(t, rec.Body.Bytes())["active"] == true

				if rec.Code != http.StatusOK || active != token.wantActive {
					t.Errorf("= %d %s, want 200 with active %t", rec.Code, rec.Body, token.wantActive)
				}
			})
		}
	}
}

// effectiveCase is a token and the agent that holds its grant, and the scope the
// answer must report for it.
type effectiveCase struct {
	// ask is the scope of the authorization request, for the app resource.
	ask string

	// chosen is the agent.new.appScopes the user chose (nil is none).
	chosen []string

	// agent, when set, replaces the app scope list consent wrote with this stored
	// text, which may be damaged; narrow, when set, is the scope a refresh asks for.
	agent  string
	narrow string

	// userHeld makes the grant one the user holds (no agent).
	userHeld bool

	want string
}

// effectiveCases are the scopes reported: the token's scope limited to what the app defines and
// to the agent's app scopes; OpenID Connect words and user-held grants are not bounded.
func effectiveCases() map[string]effectiveCase {
	const (
		all     = "openid profile email pages:read pages:write pages:share pages:policy mcp:read mcp:write"
		allApp  = "pages:read pages:write pages:share pages:policy mcp:read mcp:write"
		allList = `["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`
	)

	wholeList := strings.Fields(allApp)

	return map[string]effectiveCase{
		// An agent that holds all of the app scopes bounds nothing.
		"an agent of every app scope, every name approved": {
			ask: all, chosen: wholeList, want: "profile email " + allApp,
		},
		"an agent of every app scope, in the token's order": {
			ask: "openid mcp:write pages:read mcp:read", chosen: wholeList, want: "mcp:write pages:read mcp:read",
		},

		// A new agent's app scopes are what the user chose, and none if they chose none:
		// the token is live and grants nothing of the app, with no scope member.
		"the agent consent created, of no app scopes": {ask: "openid mcp:write mcp:read", want: ""},
		"no app scopes, claims alone survive":         {ask: "openid profile email pages:read", want: "profile email"},
		"an explicit empty list":                      {ask: "pages:read mcp:read", chosen: []string{}, want: ""},

		// Partial lists keep the names they hold, in the token's order.
		"one of two names": {ask: "mcp:read mcp:write", chosen: []string{"mcp:read"}, want: "mcp:read"},
		"the other of two": {ask: "mcp:read mcp:write", chosen: []string{"mcp:write"}, want: "mcp:write"},
		"order is the token's, not the list's": {
			ask: "mcp:write pages:read mcp:read", chosen: []string{"mcp:read", "mcp:write"}, want: "mcp:write mcp:read",
		},
		"a name the agent does not hold among those it does": {
			ask: "pages:read pages:write pages:share", chosen: []string{"pages:read", "pages:share"}, want: "pages:read pages:share",
		},
		"mixed claims and names": {
			ask: "openid profile pages:read mcp:write email", chosen: []string{"mcp:write"}, want: "profile mcp:write email",
		},

		// A damaged or odd stored list fails closed: it can only narrow.
		"a damaged list":                       {ask: "pages:read email", agent: `not json`, want: "email"},
		"a list that is not an array":          {ask: "pages:read", agent: `{"pages:read":true}`, want: ""},
		"a null list":                          {ask: "pages:read profile", agent: `null`, want: "profile"},
		"a list of names that do not exist":    {ask: "pages:read", agent: `["pages:reed","*","all"]`, want: ""},
		"a list of authsu's names":             {ask: "pages:read", agent: `["agent:read","org:read","default:agent"]`, want: ""},
		"a list that repeats a name":           {ask: "pages:read pages:write", agent: `["pages:read","pages:read"]`, want: "pages:read"},
		"a list with a name of another case":   {ask: "pages:read", agent: `["Pages:Read"]`, want: ""},
		"a list with a name and a stray space": {ask: "pages:read", agent: `["pages:read "]`, want: ""},
		"a list with a bad name beside a good": {ask: "pages:read mcp:read", agent: `["nope","mcp:read"]`, want: "mcp:read"},
		"the complete list as text":            {ask: "pages:read mcp:write", agent: allList, want: "pages:read mcp:write"},

		// A refresh may narrow the token's scope, and the agent's list still bounds it.
		"a refresh narrows the token": {
			ask: "pages:read pages:write", chosen: wholeList, narrow: "pages:write", want: "pages:write",
		},
		"a refresh and an agent of one name": {
			ask: "pages:read pages:write mcp:read", chosen: []string{"mcp:read"}, narrow: "pages:read mcp:read", want: "mcp:read",
		},
		"a refresh keeps openid, which is never reported": {
			ask: "openid pages:read", chosen: wholeList, narrow: "openid pages:read", want: "pages:read",
		},

		// A grant the user holds has no agent, so only the resource limits the token.
		"a user-held grant is limited by the token alone": {ask: "pages:read mcp:write", userHeld: true, want: "pages:read mcp:write"},
		"a user-held grant with openid":                   {ask: "openid profile pages:read", userHeld: true, want: "profile pages:read"},
	}
}

// consentFor is the consent body that approves text for a new agent named name
// whose app scopes are the list chosen (agent.new.appScopes), none when it is nil.
func consentFor(t *testing.T, text, name string, chosen []string) string {
	t.Helper()

	agent := map[string]any{"name": name}
	if chosen != nil {
		agent["appScopes"] = chosen
	}

	return consentJSON(t, map[string]any{"request": text, "approve": true, "agent": map[string]any{"new": agent}})
}

// exchangedWithApp is exchanged for a consent that gives the new agent the app
// scopes chosen.
func (r *rig) exchangedWithApp(edit func(url.Values), chosen []string) tokenBody {
	r.t.Helper()

	params := authorizeParams()
	if edit != nil {
		edit(params)
	}

	text := r.pending(edit)
	cookie, _ := r.signIn(userA)
	rec := r.consent(cookie, consentFor(r.t, text, "Claude Code", chosen))
	code := redirectOf(r.t, rec, params.Get("redirect_uri")).Get("code")

	return wantTokens(r.t, r.postForm(oauth.PathToken, codeForm(code)))
}

// TestIntrospectEffectiveScope: the reported scope is bounded as above; empty is still active.
func TestIntrospectEffectiveScope(t *testing.T) {
	t.Parallel()

	for name, tt := range effectiveCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var (
				r      *rig
				tokens tokenBody
			)

			if tt.userHeld {
				r = trustedRig(t)
				params := loginParams()
				params.Set("scope", tt.ask)
				tokens = loginTokens(t, r, params)
			} else {
				r = newRig(t)
				tokens = r.exchangedWithApp(setParam("scope", tt.ask), tt.chosen)

				if tt.agent != "" {
					r.store.damagedAppLists = map[string]string{newAgentID: tt.agent}
				}
			}

			if tt.narrow != "" {
				refresh := refreshForm(tokens.refresh)
				if tt.userHeld {
					refresh = url.Values{
						"grant_type": {"refresh_token"}, "refresh_token": {tokens.refresh}, "client_id": {trustedClient},
					}
				}

				refresh.Set("scope", tt.narrow)
				tokens = wantTokens(t, r.postForm(oauth.PathToken, refresh))
			}

			got := r.introspected(tokens.access)
			scope, hasScope := got["scope"].(string)

			if got["active"] != true || scope != tt.want || hasScope != (tt.want != "") {
				t.Errorf("answer = %v, want active with scope %q (present: %t)", got, tt.want, tt.want != "")
			}
		})
	}
}

// TestIntrospectEffectiveScopeIsReadLive: agent app scopes are read at every question, so changing
// them shows at the next introspection with no write to the token.
func TestIntrospectEffectiveScopeIsReadLive(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	tokens := r.exchangedWithApp(setParam("scope", "pages:read pages:write mcp:read"),
		[]string{"pages:read", "pages:write", "mcp:read"})

	steps := []struct {
		name string
		do   func()
		want string
	}{
		{"as consent left it", func() {}, "pages:read pages:write mcp:read"},
		{"narrowed to two", func() { r.store.agentAppScopes[newAgentID] = []string{"pages:read", "mcp:read"} }, "pages:read mcp:read"},
		{"the agent's authsu scopes change nothing", func() { r.store.agentScopes[newAgentID] = []string{"agent:read"} }, "pages:read mcp:read"},
		{"narrowed to none", func() { r.store.agentAppScopes[newAgentID] = []string{} }, ""},
		{"widened again", func() { r.store.agentAppScopes[newAgentID] = []string{"pages:write"} }, "pages:write"},
		{"damaged", func() { r.store.damagedAppLists[newAgentID] = "not json" }, ""},
	}

	for _, step := range steps {
		step.do()

		answer := r.introspected(tokens.access)

		if got, _ := answer["scope"].(string); got != step.want || answer["active"] != true {
			t.Errorf("%s: answer = %v, want active with scope %q", step.name, answer, step.want)
		}
	}
}

// TestEffectiveScopeBoundsNamesByTheAgentsLists calls the agent term directly, for both resources
// and every owner of a name.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestEffectiveScopeBoundsNamesByTheAgentsLists(t *testing.T) {
	t.Parallel()

	table := audience.Select(apiOrigin)

	const (
		token    = "openid profile agent:read agent:create org:read pages:read key:read agent:read"
		appToken = "openid profile email mcp:write pages:read agent:read pages:share mcp:read pages:read"
	)

	type agentCase struct {
		resource audience.Resource
		scope    string
		agentID  string // "" is a grant the user holds
		agent    string // agents.scopes text
		app      string // agents.app_scopes text
		want     string
	}

	// authsu is a case at the Auth resource, where only authsu's names (and the
	// words) are defined; app is one at the App resource, where only the app's are.
	authsu := func(scopes, agent, want string) agentCase {
		return agentCase{resource: table.Auth(), scope: scopes, agentID: agentA1, agent: agent, app: `[]`, want: want}
	}
	app := func(scopes, list, want string) agentCase {
		return agentCase{resource: table.App(), scope: scopes, agentID: agentA1, agent: `[]`, app: list, want: want}
	}

	tests := map[string]agentCase{
		// The authsu names are bounded by the agent's scopes, as before.
		"authsu: an agent of two names":       authsu(token, `["agent:read","org:read"]`, "profile agent:read org:read"),
		"authsu: an agent of a bundle":        authsu(token, `["default:agent"]`, "profile agent:read"),
		"authsu: a bundle beside a name":      authsu(token, `["default:agent","org:read"]`, "profile agent:read org:read"),
		"authsu: an agent in another order":   authsu(token, `["org:read","agent:read"]`, "profile agent:read org:read"),
		"authsu: an agent of nothing":         authsu(token, `[]`, "profile"),
		"authsu: an agent of the app's names": authsu(token, `["pages:read","mcp:read"]`, "profile"),
		"authsu: a damaged list":              authsu(token, `not json`, "profile"),
		"authsu: not an array":                authsu(token, `{"agent:read":true}`, "profile"),
		"authsu: a null list":                 authsu(token, `null`, "profile"),
		"authsu: a name in another case":      authsu("agent:read", `["Agent:Read"]`, ""),
		"authsu: a name with a space":         authsu("agent:read", `["agent:read "]`, ""),
		"authsu: nothing is left":             authsu("openid agent:read", `[]`, ""),
		"authsu: a repeat is kept once":       authsu("agent:read org:read agent:read", `["agent:read"]`, "agent:read"),
		"authsu: the app list is not the authsu list": {
			resource: table.Auth(), scope: "agent:read", agentID: agentA1, agent: `[]`, app: `["agent:read"]`, want: "",
		},
		"authsu: a grant the user holds": {resource: table.Auth(), scope: token, want: "profile agent:read agent:create org:read key:read"},

		// The app's names are bounded by the agent's app scopes.
		"app: every name held":                 app(appToken, `["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`, "profile email mcp:write pages:read pages:share mcp:read"),
		"app: some held, in the token's order": app(appToken, `["mcp:read","pages:read"]`, "profile email pages:read mcp:read"),
		"app: one held":                        app(appToken, `["mcp:write"]`, "profile email mcp:write"),
		"app: none held":                       app(appToken, `[]`, "profile email"),
		"app: a damaged list":                  app(appToken, `not json`, "profile email"),
		"app: not an array":                    app(appToken, `{"pages:read":true}`, "profile email"),
		"app: a null list":                     app(appToken, `null`, "profile email"),
		"app: names that do not exist":         app(appToken, `["pages:reed","*"]`, "profile email"),
		"app: a name in another case":          app("pages:read", `["Pages:Read"]`, ""),
		"app: a name with a space":             app("pages:read", `["pages:read "]`, ""),
		"app: a repeated name in the list":     app("pages:read", `["pages:read","pages:read"]`, "pages:read"),
		"app: authsu's names in the list":      app("pages:read agent:read", `["agent:read","pages:read"]`, "pages:read"),
		"app: nothing is left":                 app("openid pages:read", `[]`, ""),
		"app: a repeat is kept once":           app("pages:read mcp:read pages:read", `["pages:read","mcp:read"]`, "pages:read mcp:read"),
		"app: the authsu list is not the app's list": {
			resource: table.App(), scope: "pages:read mcp:read", agentID: agentA1, agent: `["pages:read","mcp:read"]`,
			app: `["mcp:read"]`, want: "mcp:read",
		},
		"app: a grant the user holds": {resource: table.App(), scope: appToken, want: "profile email mcp:write pages:read pages:share mcp:read"},
		"app: the words need no agent": {
			resource: table.App(), scope: "openid profile email", agentID: agentA1, agent: `[]`, app: `[]`, want: "profile email",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			target, err := input.ParseResourceID(tt.resource.String(), table)
			if err != nil {
				t.Fatal(err)
			}

			live := store.ActiveAccessToken{
				Scope: tt.scope, AgentID: tt.agentID, AgentScopes: tt.agent, AgentAppScopes: audience.ReadAppScopes(tt.app),
			}

			if got := oauth.EffectiveScope(live, target); got != tt.want {
				t.Errorf("EffectiveScope(%q, agent %q scopes %s app %s) = %q, want %q",
					tt.scope, tt.agentID, tt.agent, tt.app, got, tt.want)
			}
		})
	}
}

// consentAgentCases are the agent an approval names and the list the write must leave.
func consentAgentCases() map[string]struct {
	resource string
	ask      string
	agent    map[string]any
	held     []string
	want     []string
} {
	type c = struct {
		resource string
		ask      string
		agent    map[string]any
		held     []string
		want     []string
	}

	fresh := func(scopes []string) map[string]any {
		agent := map[string]any{"name": "Claude Code"}
		if scopes != nil {
			agent["scopes"] = scopes
		}

		return map[string]any{"new": agent}
	}
	existing := map[string]any{"id": agentA1}

	return map[string]c{
		"a new agent, nothing chosen, at the app":         {ask: "pages:read mcp:write", agent: fresh(nil), want: []string{"default:agent"}},
		"a new agent, the claims, at the app":             {ask: "openid profile email mcp:read", agent: fresh(nil), want: []string{"default:agent"}},
		"a new agent, an explicit empty list, at the app": {ask: "pages:read mcp:write", agent: fresh([]string{}), want: []string{}},
		"a new agent, an explicit empty list, at authsu":  {resource: authResourceURL, ask: "agent:read", agent: fresh([]string{}), want: []string{}},
		"a new agent, authsu names chosen, at the app":    {ask: "mcp:write mcp:read", agent: fresh([]string{"agent:read", "default:agent"}), want: []string{"agent:read", "default:agent"}},
		"a new agent, nothing chosen, at authsu":          {resource: authResourceURL, ask: "agent:read org:read", agent: fresh(nil), want: []string{"default:agent"}},
		"a new agent, a list chosen, at authsu":           {resource: authResourceURL, ask: "agent:read agent:create", agent: fresh([]string{"agent:read", "key:read"}), want: []string{"agent:read", "key:read"}},
		"an existing agent, an empty list, at the app":    {ask: bothMCP, agent: existing, want: []string{}},
		"an existing agent, a bundle held, at the app":    {ask: bothMCP, agent: existing, held: []string{"default:agent"}, want: []string{"default:agent"}},
		"an existing agent, a name held, at the app":      {ask: bothMCP, agent: existing, held: []string{"mcp:read", "agent:read"}, want: []string{"mcp:read", "agent:read"}},
		"an existing agent, only claims, at the app":      {ask: "openid profile", agent: existing, held: []string{"agent:read"}, want: []string{"agent:read"}},
		"an existing agent at authsu":                     {resource: authResourceURL, ask: "agent:read agent:create", agent: existing, held: []string{"agent:read"}, want: []string{"agent:read"}},
		"an existing agent, an empty list, at authsu":     {resource: authResourceURL, ask: "agent:read", agent: existing, want: []string{}},
	}
}

// TestConsentNeverWritesAnAgentsList: consent creates an agent with exactly the chosen list and
// attaches an existing one unchanged.
func TestConsentNeverWritesAnAgentsList(t *testing.T) {
	t.Parallel()

	for name, tt := range consentAgentCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)

			text := r.pending(func(v url.Values) {
				v.Set("scope", tt.ask)

				if tt.resource != "" {
					v.Set("resource", tt.resource)
				}
			})
			cookie, _ := r.signIn(userA)

			if tt.held != nil {
				r.store.agentScopes[agentA1] = slices.Clone(tt.held)
			}

			rec := r.consent(cookie, consentJSON(t, map[string]any{"request": text, "approve": true, "agent": tt.agent}))
			redirectOf(t, rec, redirectURL)

			grant := r.store.grants[0]

			stored := r.store.agentScopes[grant.AgentID]
			if stored == nil {
				stored = []string{}
			}

			if !slices.Equal(stored, tt.want) {
				t.Errorf("the agent's list = %v, want %v", stored, tt.want)
			}

			if _, existing := tt.agent["id"]; existing == (grant.NewAgent != nil) {
				t.Errorf("grant = %+v, want a new agent exactly when one was chosen", grant)
			}
		})
	}
}

// TestConsentToAnAgentThatIsGone: an existing agent that was revoked, or confined to
// a sandbox, between the user choosing it and the write is the one 404.
func TestConsentToAnAgentThatIsGone(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*rig){
		"revoked":   func(r *rig) { r.store.revokedAgents[agentA1] = true },
		"sandboxed": func(r *rig) { r.store.sandboxed[agentA1] = true },
		"deleted":   func(r *rig) { delete(r.store.agents, agentA1) },
	}

	for name, gone := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			r.store.agentScopes[agentA1] = []string{"agent:read"}
			gone(r)

			text := r.pending(setParam("scope", "mcp:read"))
			cookie, _ := r.signIn(userA)

			rec := r.consent(cookie, consentJSON(t, map[string]any{
				"request": text, "approve": true, "agent": map[string]any{"id": agentA1},
			}))

			if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "agent_not_found") {
				t.Errorf("= %d %s, want the one 404", rec.Code, rec.Body)
			}

			if !slices.Equal(r.store.agentScopes[agentA1], []string{"agent:read"}) || len(r.store.grants) != 0 {
				t.Errorf("a refused approval wrote: grants %d, list %v", len(r.store.grants), r.store.agentScopes[agentA1])
			}
		})
	}
}

// TestIntrospectIsAFormEndpoint: the form is the one body, and it is bounded.
func TestIntrospectIsAFormEndpoint(t *testing.T) {
	t.Parallel()

	wantFormEndpoint(t, oauth.PathIntrospect, oauth.MaxIntrospectBody)
}

// TestIntrospectMethods: only POST, answered by the boundary, and the store and the
// secret are untouched.
func TestIntrospectMethods(t *testing.T) {
	t.Parallel()

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			rec := r.serve(request{method: method, target: oauth.PathIntrospect, contentType: "-"})

			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost ||
				len(r.store.calls) != 0 {
				t.Errorf("%s = %d (Allow %q), want 405 allowing POST", method, rec.Code, rec.Header().Get("Allow"))
			}
		})
	}
}

// TestIntrospectReadsNoOtherCredential: a session, key, bearer token or cookie beside the client's
// credentials changes nothing.
//
//nolint:tparallel // the rows share one rig, whose fake store appends to its call record unguarded
func TestIntrospectReadsNoOtherCredential(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	tokens := r.exchanged(nil)
	body := introspectForm(tokens.access).Encode()

	reference := r.postRaw(oauth.PathIntrospect, body)
	if !strings.Contains(reference.Body.String(), `"active":true`) {
		t.Fatalf("= %d %q, want a live token", reference.Code, reference.Body)
	}

	//nolint:gosec // a request cookie carries no attributes
	garbage := &http.Cookie{Name: auth.CookieName, Value: "x"}

	//nolint:paralleltest // the rows share one rig, whose fake store appends to its call record unguarded
	for name, req := range map[string]request{
		"a session of another user": {cookies: []*http.Cookie{r.cookieFor(userB)}},
		"a garbage cookie":          {cookies: []*http.Cookie{garbage}},
	} {
		req.method, req.target, req.body, req.contentType = http.MethodPost, oauth.PathIntrospect, body, formType
		req.authorization = basic(audience.AppClientID, testAppSecret)

		// Serial: the rows share one rig and so one store.
		t.Run(name, func(t *testing.T) {
			rec := r.serve(req)

			if rec.Code != reference.Code || rec.Body.String() != reference.Body.String() {
				t.Errorf("= %d %q, want what no other credential gets: %q", rec.Code, rec.Body, reference.Body)
			}
		})
	}

	// The token as a bearer credential is not the client's: the one Authorization header
	// is read as Basic, so a bearer is a 401.
	withBearer := request{
		method: http.MethodPost, target: oauth.PathIntrospect, body: body, contentType: formType,
		authorization: "Bearer " + tokens.access,
	}
	if rec := r.serve(withBearer); rec.Code != http.StatusUnauthorized {
		t.Errorf("a bearer in place of the client's credentials = %d %q", rec.Code, rec.Body)
	}

	noClient := request{
		method: http.MethodPost, target: oauth.PathIntrospect, contentType: formType,
		body: url.Values{"token": {tokens.access}}.Encode(), authorization: "Bearer " + tokens.access,
	}
	wantOAuthError(t, r.serve(noClient), http.StatusUnauthorized, codeInvalidClient)
}

// TestIntrospectFailures: a store failure is not "inactive"; a resource server must tell them
// apart.
func TestIntrospectFailures(t *testing.T) {
	t.Parallel()

	for name, tt := range storeOutcomes(store.CodeOAuthIntrospectFailed) {
		if tt.status == http.StatusBadRequest {
			continue
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			r.store.failure = tt.failure

			rec := r.postForm(oauth.PathIntrospect, introspectForm(tokenOf2(secret.TagOAuthAccess)))

			wantOAuthError(t, rec, tt.status, tt.code)

			if strings.Contains(rec.Body.String(), "fire") {
				t.Errorf("body = %s, want no cause", rec.Body)
			}
		})
	}

	t.Run("a deployment that is not configured", func(t *testing.T) {
		t.Parallel()

		env := fullEnv()
		delete(env, config.SecretHMAC)

		r := newRigWith(t, env)

		wantOAuthError(t, r.postForm(oauth.PathIntrospect, introspectForm(tokenOf2(secret.TagOAuthAccess))),
			http.StatusServiceUnavailable, oauthUnavailble)
	})

	t.Run("a deployment with no resource table", func(t *testing.T) {
		t.Parallel()

		r := newRig(t)
		tokens := r.exchanged(nil)
		r.tables = func(_ int, _ string) audience.Table { return audience.Table{} }

		rec := r.postForm(oauth.PathIntrospect, introspectForm(tokens.access))
		if rec.Body.String() != inactiveBody {
			t.Errorf("= %q, want %q: a table with no resources has nothing to answer for", rec.Body, inactiveBody)
		}
	})
}

// TestIntrospectInTheDevelopmentDeployment: the audience is the development table's
// app resource, and the production one is not a resource there.
func TestIntrospectInTheDevelopmentDeployment(t *testing.T) {
	t.Parallel()

	r := newRigWith(t, devEnv())
	r.net.answers[clientURL] = served(document(clientURL, redirectURL))

	tokens := r.exchanged(setParam("resource", audience.DevelopmentApp))

	answer := r.introspected(tokens.access)

	if answer["active"] != true || answer["aud"] != audience.DevelopmentApp || answer["iss"] != "http://localhost:8787" {
		t.Errorf("answer = %v, want a live token for the development resource", answer)
	}
}

// TestIntrospectionMetadata: the discovery document says introspection is
// authenticated, by the one method of the one confidential client, and not "none".
func TestIntrospectionMetadata(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	doc := decodeObject(t, r.get(oauth.PathMetadata))

	got, _ := doc["introspection_endpoint_auth_methods_supported"].([]any)
	if !reflect.DeepEqual(got, []any{"client_secret_basic"}) {
		t.Errorf("introspection_endpoint_auth_methods_supported = %v", got)
	}
}

// orderCredential is a way of presenting the client, with its form, header and expected
// status without a repeat.
type orderCredential struct {
	form   func(url.Values)
	header string
	status int
}

// orderCredentials are the presentations: 401 for none or wrong, 200 for right.
func orderCredentials() map[string]orderCredential {
	wrong := strings.Repeat("z", len(testAppSecret))

	return map[string]orderCredential{
		"no credentials":    {status: http.StatusUnauthorized},
		"wrong credentials": {header: basic(audience.AppClientID, wrong), status: http.StatusUnauthorized},
		"right credentials": {header: basic(audience.AppClientID, testAppSecret), status: http.StatusOK},
		"right credentials and the id in the body": {
			form:   func(v url.Values) { v.Set("client_id", audience.AppClientID) },
			header: basic(audience.AppClientID, testAppSecret), status: http.StatusOK,
		},
	}
}

// TestIntrospectOrder pins the order: form syntax, then client, then token. A repeated parameter is
// 400 whatever the credentials.
func TestIntrospectOrder(t *testing.T) {
	t.Parallel()

	for _, param := range []string{"token", "token_type_hint", "client_id"} {
		for name, tt := range orderCredentials() {
			t.Run(param+" repeated with "+name, func(t *testing.T) {
				t.Parallel()

				r := newRig(t)
				form := introspectForm(r.exchanged(nil).access)

				if tt.form != nil {
					tt.form(form)
				}

				// The same form once: the client's authentication decides.
				once := r.serve(request{
					method: http.MethodPost, target: oauth.PathIntrospect, body: form.Encode(), contentType: formType,
					authorization: tt.header,
				})
				if once.Code != tt.status {
					t.Fatalf("without the repeat = %d %s, want %d", once.Code, once.Body, tt.status)
				}

				// The parameter twice, whatever the credentials left of it (it is replaced by
				// two pairs here): the form is refused before the client is looked at.
				form.Del(param)

				body := form.Encode() + "&" + url.Values{param: {"one", "two"}}.Encode()
				calls := len(r.store.calls)
				rec := r.serve(request{
					method: http.MethodPost, target: oauth.PathIntrospect, body: body, contentType: formType,
					authorization: tt.header,
				})

				wantOAuthError(t, rec, http.StatusBadRequest, codeInvalidReq)

				if challenge := rec.Header().Get("WWW-Authenticate"); challenge != "" {
					t.Errorf("a malformed form carries a challenge %q: the client was not judged", challenge)
				}

				if len(r.store.calls) != calls {
					t.Errorf("a malformed form reached the store: calls %d -> %d", calls, len(r.store.calls))
				}
			})
		}
	}
}
