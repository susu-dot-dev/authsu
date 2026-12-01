//nolint:goconst,lll,dupword,cyclop // table-driven tests repeat inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package oauth_test

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/oauth"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file holds what the trust of a client decides, which is one thing: who
// holds the grant when it is created (docs/oauth_design.md). The trusted client
// (audience.Table.Trusted, the Pages app) goes to the UI's login page and its
// grant is held by the user, with no agent; every other client goes through
// consent and names an agent. Either may ask for either resource. A client that is
// not trusted may not be given an admin, key or grant scope at authsu's own API.

const (
	// trustedClient is the production table's trusted client and its one
	// redirect URI, which its document registers.
	trustedClient   = audience.ProductionClientID
	trustedRedirect = "https://app.susu.dev/oidc"

	// authResourceURL and appResourceURL are the two resources of the table under
	// test.
	authResourceURL = audience.ProductionAuth
	appResourceURL  = audience.ProductionApp

	codeInvalidConsent = "invalid_consent"
	codeAgentLimit     = "agent_limit_reached"
	codeNoAgent        = "agent_not_found"
	codeInvalidTarget  = "invalid_target"
)

// trustedParams are the parameters of a valid request of the trusted client, as
// the Pages app sends it, for the resource.
func trustedParams(target string) url.Values {
	return url.Values{
		"client_id": {trustedClient}, "redirect_uri": {trustedRedirect}, "response_type": {"code"},
		"code_challenge": {challengeVal}, "code_challenge_method": {"S256"}, "state": {"xyz"},
		"nonce": {"n-1"}, "resource": {target}, "scope": {"openid email profile offline_access " + ownScope(target)},
	}
}

// ownScope is a scope of the resource and no other, which a request of either
// kind of client may carry.
func ownScope(target string) string {
	if target == authResourceURL {
		return "org:read"
	}

	return "pages:read"
}

// loginParams is a request of the trusted client for the app resource.
func loginParams() url.Values { return trustedParams(appResourceURL) }

// trustedRig is a rig whose network serves the trusted client's document.
func trustedRig(t *testing.T) *rig {
	t.Helper()

	r := newRig(t)
	r.net.answers[trustedClient] = served(document(trustedClient, trustedRedirect))

	return r
}

// loginRig is trustedRig.
func loginRig(t *testing.T) *rig {
	t.Helper()

	return trustedRig(t)
}

// loginCodeForm is the token request that exchanges the code of a trusted client.
func loginCodeForm(code string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {trustedRedirect},
		"client_id": {trustedClient}, "code_verifier": {verifierVal},
	}
}

// loginPending sends a request of the trusted client through the endpoint and
// returns the sealed request the UI is sent to, checking it is the login page and
// not the consent one.
func loginPending(t *testing.T, r *rig, params url.Values) string {
	t.Helper()

	rec := r.authorize(params)

	to, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusFound || to.Path != "/oauth/login" ||
		to.Scheme+"://"+to.Host != r.config().UI.String || to.RawQuery != "request="+to.Query().Get("request") {
		t.Fatalf("authorize = %d %q (%v), want 302 to the UI's login page with one request parameter",
			rec.Code, rec.Header().Get("Location"), err)
	}

	return to.Query().Get("request")
}

// loginBody is a consent body of the trusted client, with members added.
func loginBody(t *testing.T, text string, approve bool, agent map[string]any) string {
	t.Helper()

	members := map[string]any{"request": text, "approve": approve}
	if agent != nil {
		members["agent"] = agent
	}

	return consentJSON(t, members)
}

// loginConsent approves a pending request of the trusted client with no agent,
// signed in as cookie, and returns the code.
func loginConsent(r *rig, userCookie *http.Cookie, text string) string {
	r.t.Helper()

	rec := r.consent(userCookie, loginBody(r.t, text, true, nil))

	return redirectOf(r.t, rec, trustedRedirect).Get("code")
}

// loginTokens runs a whole login for userA, with params, and returns its tokens.
func loginTokens(t *testing.T, r *rig, params url.Values) tokenBody {
	t.Helper()

	cookie, _ := r.signIn(userA)
	code := loginConsent(r, cookie, loginPending(t, r, params))

	r.now = r.now.Add(5 * time.Second)

	return wantTokens(t, r.postForm(oauth.PathToken, loginCodeForm(code)))
}

// clientKind is who asks: the trusted client or an ordinary one.
type clientKind struct {
	name    string
	trusted bool
}

// kinds are the two kinds of client.
func kinds() []clientKind {
	return []clientKind{{"the trusted client", true}, {"an ordinary client", false}}
}

// askParams are the parameters of a request of the kind of client, for a
// resource and a scope.
func askParams(kind clientKind, target, scopes string) url.Values {
	params := authorizeParams()
	if kind.trusted {
		params = trustedParams(target)
	}

	params.Set("resource", target)

	if scopes == "" {
		params.Del("scope")
	} else {
		params.Set("scope", scopes)
	}

	return params
}

// redirectFor is where a request of the kind of client is sent back to.
func redirectFor(kind clientKind) string {
	if kind.trusted {
		return trustedRedirect
	}

	return redirectURL
}

// TestTheClientBranch: the trusted client is sent to the login page and an
// ordinary one to the consent page, for either resource, and each is held to the
// agent its kind needs: the trusted client's approval names none and creates a
// grant the user holds (no agent), an ordinary client's names one and creates a
// grant an agent holds. Nothing else is different.
func TestTheClientBranch(t *testing.T) {
	t.Parallel()

	for _, kind := range kinds() {
		for _, target := range []string{appResourceURL, authResourceURL} {
			t.Run(kind.name+" at "+target, func(t *testing.T) {
				t.Parallel()

				r := trustedRig(t)
				cookie, _ := r.signIn(userA)

				params := askParams(kind, target, "openid profile")
				rec := r.authorize(params)

				if kind.trusted {
					text := loginPending(t, r, params)
					redirectOf(t, r.consent(cookie, loginBody(t, text, true, nil)), trustedRedirect)

					if len(r.store.grants) != 1 || !r.store.grants[0].UserHeld || r.store.grants[0].AgentID != "" ||
						r.store.grants[0].NewAgent != nil ||
						!slices.Equal(r.store.grants[0].Trusted, audience.TrustedClients()) {
						t.Fatalf("grants = %+v, want one held by the user, with the trusted list from code", r.store.grants)
					}

					if r.store.activeAgents[userA] != 1 || len(r.store.agents) != 2 {
						t.Errorf("an agent was created for the trusted client: %v", r.store.agents)
					}

					return
				}

				text := wantConsentRedirect(t, r, rec)

				// An approval with no agent is refused, and one that names an agent
				// creates a grant that agent holds.
				wantAPIError(t, r.consent(cookie, loginBody(t, text, true, nil)), http.StatusBadRequest, codeInvalidConsent)

				redirectOf(t, r.consent(cookie, approval(t, text, "Claude Code")), redirectURL)

				if len(r.store.grants) != 1 || r.store.grants[0].UserHeld || r.store.grants[0].AgentID != newAgentID ||
					r.store.grants[0].NewAgent == nil || r.store.grants[0].Trusted != nil {
					t.Fatalf("grants = %+v, want one held by a new agent", r.store.grants)
				}
			})
		}
	}
}

// TestTheTrustedClientNamesNoAgent: every way of naming an agent in the trusted
// client's approval is refused before anything is written, and a refusal is as for
// any request.
func TestTheTrustedClientNamesNoAgent(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		approve  bool
		agent    map[string]any
		wantCode string
	}{
		"an approval with no agent":            {approve: true},
		"an approval naming a new agent":       {approve: true, agent: newAgent("x"), wantCode: codeInvalidConsent},
		"an approval naming an existing agent": {approve: true, agent: map[string]any{"id": agentA1}, wantCode: codeInvalidConsent},
		"an approval naming an empty agent":    {approve: true, agent: map[string]any{}, wantCode: codeInvalidConsent},
		"a refusal":                            {approve: false},
		"a refusal naming an agent":            {approve: false, agent: newAgent("x"), wantCode: codeInvalidConsent},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := trustedRig(t)
			cookie, _ := r.signIn(userA)
			rec := r.consent(cookie, loginBody(t, loginPending(t, r, loginParams()), tt.approve, tt.agent))

			switch {
			case tt.wantCode != "":
				wantAPIError(t, rec, http.StatusBadRequest, tt.wantCode)

				if len(r.store.grants) != 0 || r.handedIDs() != 0 {
					t.Errorf("a refused answer wrote %d grants and issued %d ids", len(r.store.grants), r.handedIDs())
				}
			case !tt.approve:
				if params := redirectOf(t, rec, trustedRedirect); params.Get("error") != "access_denied" || len(r.store.grants) != 0 {
					t.Errorf("params = %v, grants %d", params, len(r.store.grants))
				}
			default:
				redirectOf(t, rec, trustedRedirect)

				if len(r.store.grants) != 1 {
					t.Errorf("%d grants, want 1", len(r.store.grants))
				}
			}
		})
	}
}

// scopeRow is a scope parameter and what comes of it for a resource.
type scopeRow struct {
	scope  string
	absent bool
	// want is the stored scope; empty means the request is refused as invalid_scope.
	want string
}

// commonScopeRows are the requests whose outcome is the same for both kinds of
// client at a resource: the protocol words, the claims and the refusals of names
// that no resource defines or the other does.
func commonScopeRows(own, other string) map[string]scopeRow {
	return map[string]scopeRow{
		"openid and the claims":                  {scope: "openid profile email " + own, want: "openid profile email " + own},
		"openid alone is nothing to approve":     {scope: "openid"},
		"offline_access alone is nothing":        {scope: "offline_access"},
		"openid and offline_access is nothing":   {scope: "openid offline_access"},
		"profile alone":                          {scope: "profile", want: "profile"},
		"email alone is stored as itself":        {scope: "email", want: "email"},
		"email and profile are two scopes":       {scope: "email profile", want: "email profile"},
		"openid and email":                       {scope: "openid email", want: "openid email"},
		"offline_access is dropped":              {scope: own + " offline_access", want: own},
		"offline_access first is dropped":        {scope: "offline_access " + own, want: own},
		"the whole OpenID Connect request":       {scope: "openid email profile offline_access " + own, want: "openid email profile " + own},
		"a scope of the other resource":          {scope: other},
		"a scope of the other resource with own": {scope: own + " " + other},
		"a scope that is not defined":            {scope: own + " nope:read"},
		"a bundle":                               {scope: "default:user"},
		"a bundle with a scope":                  {scope: own + " default:session"},
		"a repeated scope":                       {scope: own + " " + own},
		"a repeated claim":                       {scope: "profile profile " + own},
		"a repeated email":                       {scope: "email email"},
		"a repeated openid":                      {scope: "openid " + own + " openid"},
		"a repeated offline_access":              {scope: "offline_access " + own + " offline_access"},
		"upper case":                             {scope: strings.ToUpper(own)},
		"two spaces":                             {scope: "openid  " + own},
		"a trailing space":                       {scope: own + " "},
		"a tab":                                  {scope: "openid\t" + own},
		"a resource URI":                         {scope: appResourceURL},
	}
}

// appScopeRows are the requests at the app resource, for both kinds of client.
func appScopeRows() map[string]scopeRow {
	rows := commonScopeRows("pages:read", "org:read")

	maps.Copy(rows, map[string]scopeRow{
		"no scope is the app's defaults":        {absent: true, want: "pages:read pages:write"},
		"every pages and mcp scope":             {scope: "pages:read pages:write pages:share mcp:read mcp:write", want: "pages:read pages:write pages:share mcp:read mcp:write"},
		"the share scope":                       {scope: "pages:share", want: "pages:share"},
		"the mcp scopes":                        {scope: "openid mcp:write mcp:read", want: "openid mcp:write mcp:read"},
		"an admin scope of authsu":              {scope: "user:read"},
		"a key scope of authsu":                 {scope: "key:create"},
		"a grant scope of authsu":               {scope: "grant:read"},
		"an agent scope of authsu":              {scope: "agent:read"},
		"every authsu scope the old login held": {scope: "profile sandbox:create org:read agent:read"},
	})

	return rows
}

// authScopeRows are the requests at the Auth resource that both kinds of client
// may make: names that are not past the third-party ceiling.
func authScopeRows() map[string]scopeRow {
	rows := commonScopeRows("org:read", "pages:read")

	maps.Copy(rows, map[string]scopeRow{
		"no scope is the claims alone":         {absent: true, want: "profile email"},
		"the ordinary scopes of the old login": {scope: "openid profile sandbox:create sandbox:revoke org:read agent:create agent:read", want: "openid profile sandbox:create sandbox:revoke org:read agent:create agent:read"},
		"the directory and membership":         {scope: "directory:read member:read", want: "directory:read member:read"},
		"an mcp scope: the app's":              {scope: "org:read mcp:read"},
		"a pages scope with the claims":        {scope: "profile pages:write"},
	})

	return rows
}

// TestScopesAtTheAppResource: what either kind of client may ask the app resource
// for, and what is stored. Every name must be one the resource defines (the Pages
// and MCP scopes and the OpenID Connect scopes), each once; openid is kept,
// offline_access is dropped, email is stored as itself.
func TestScopesAtTheAppResource(t *testing.T) {
	t.Parallel()

	runScopeRows(t, appResourceURL, appScopeRows())
}

// TestScopesAtTheAuthResource: the same at authsu's own API, for the scopes both
// kinds of client may have there.
func TestScopesAtTheAuthResource(t *testing.T) {
	t.Parallel()

	runScopeRows(t, authResourceURL, authScopeRows())
}

// runScopeRows runs the rows for both kinds of client, through the real
// endpoints: a refused row is the one fixed error to the client's redirect with
// nothing stored, and an accepted one is stored as written.
func runScopeRows(t *testing.T, target string, rows map[string]scopeRow) {
	t.Helper()

	for _, kind := range kinds() {
		for name, tt := range rows {
			t.Run(kind.name+": "+name, func(t *testing.T) {
				t.Parallel()

				r := trustedRig(t)
				params := askParams(kind, target, tt.scope)

				if tt.absent {
					params.Del("scope")
				}

				if tt.want == "" {
					wantClientError(t, r, r.authorize(params), redirectFor(kind), "invalid_scope", descInvalidScope, "xyz")

					return
				}

				cookie, _ := r.signIn(userA)

				if kind.trusted {
					loginConsent(r, cookie, loginPending(t, r, params))
				} else {
					redirectOf(t, r.consent(cookie, approval(t, wantConsentRedirect(t, r, r.authorize(params)), "A")), redirectFor(kind))
				}

				if got := r.store.grants[0].Scope.String(); got != tt.want {
					t.Errorf("stored scope %q, want %q", got, tt.want)
				}

				if got := r.store.grants[0].Resource.String(); got != target {
					t.Errorf("stored resource %q, want %q", got, target)
				}
			})
		}
	}
}

// ceilingRows are the scopes of the Auth resource past the third-party ceiling,
// each spelled out as a request would carry it: every admin scope, every key scope
// and every grant scope.
func ceilingRows() []string {
	return []string{
		"user:read", "user:revoke",
		"invitation:read", "invitation:create", "invitation:update", "invitation:revoke",
		"key:read", "key:create", "key:update", "key:revoke",
		"grant:read", "grant:revoke",
	}
}

// TestTheThirdPartyCeiling: a client that is not trusted is refused, at the
// authorization endpoint and as invalid_scope, every admin, key and grant scope at
// authsu's own API, alone and beside an allowed one; the trusted client is held to
// what the resource defines and no further. The same scopes at the app resource
// are refused to both, as names the resource does not define.
func TestTheThirdPartyCeiling(t *testing.T) {
	t.Parallel()

	for _, name := range ceilingRows() {
		for _, scopes := range []string{name, "org:read " + name, name + " profile", "openid org:read agent:read " + name} {
			t.Run("an ordinary client: "+scopes, func(t *testing.T) {
				t.Parallel()

				r := trustedRig(t)
				params := askParams(clientKind{"ordinary", false}, authResourceURL, scopes)

				wantClientError(t, r, r.authorize(params), redirectURL, "invalid_scope", descInvalidScope, "xyz")
			})

			t.Run("the trusted client: "+scopes, func(t *testing.T) {
				t.Parallel()

				r := trustedRig(t)
				cookie, _ := r.signIn(userA)

				loginConsent(r, cookie, loginPending(t, r, askParams(clientKind{"trusted", true}, authResourceURL, scopes)))

				if got := r.store.grants[0].Scope.String(); got != scopes {
					t.Errorf("stored scope %q, want %q", got, scopes)
				}
			})
		}

		for _, kind := range kinds() {
			t.Run(kind.name+" at the app resource: "+name, func(t *testing.T) {
				t.Parallel()

				r := trustedRig(t)

				wantClientError(t, r, r.authorize(askParams(kind, appResourceURL, name)), redirectFor(kind),
					"invalid_scope", descInvalidScope, "xyz")
			})
		}
	}
}

// TestTheCeilingCoversEveryScopeOfTheAuthResource: the ceiling is exactly the admin
// scopes, the key scopes and the grant scopes: an ordinary client is accepted for
// every other scope of the Auth resource, one at a time, and refused for each of
// those, so a scope added to the resource is either under the ceiling or not by a
// stated rule and not by omission.
func TestTheCeilingCoversEveryScopeOfTheAuthResource(t *testing.T) {
	t.Parallel()

	for _, s := range audience.Own(audience.Select(apiOrigin).Auth()) {
		name := string(s)
		past := scope.IsAdmin(s) || strings.HasPrefix(name, "key:") || strings.HasPrefix(name, "grant:")

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := trustedRig(t)
			params := askParams(clientKind{"ordinary", false}, authResourceURL, name)

			if past != slices.Contains(ceilingRows(), name) {
				t.Fatalf("ceilingRows disagrees with the rule about %q", name)
			}

			if past {
				wantClientError(t, r, r.authorize(params), redirectURL, "invalid_scope", descInvalidScope, "xyz")

				return
			}

			wantConsentRedirect(t, r, r.authorize(params))
		})
	}
}

// TestTheCeilingIsHeldWhereASealedRequestIsReadBack: a sealed request that carries
// a scope past the ceiling for a client that is not trusted is refused when it is
// read, though it is signed with this deployment's key, and the same payload with
// the trusted client is accepted: the rule is applied to what is read, not only to
// what authorize sealed.
func TestTheCeilingIsHeldWhereASealedRequestIsReadBack(t *testing.T) {
	t.Parallel()

	set := func(member, value string) func(map[string]any) {
		return func(f map[string]any) { f[member] = value }
	}
	both := func(edits ...func(map[string]any)) func(map[string]any) {
		return func(f map[string]any) {
			for _, edit := range edits {
				edit(f)
			}
		}
	}

	tests := map[string]struct {
		edit   func(fields map[string]any)
		wantOK bool
	}{
		"the trusted client":                                {edit: func(map[string]any) {}, wantOK: true},
		"the trusted client with a key scope at auth":       {edit: both(set("resource", authResourceURL), set("scope", "key:create")), wantOK: true},
		"the trusted client with an admin scope at auth":    {edit: both(set("resource", authResourceURL), set("scope", "user:read")), wantOK: true},
		"an ordinary client with an ordinary scope at auth": {edit: both(set("clientId", clientURL), set("resource", authResourceURL), set("scope", "org:read")), wantOK: true},
		"an ordinary client with a key scope at auth":       {edit: both(set("clientId", clientURL), set("resource", authResourceURL), set("scope", "key:create"))},
		"an ordinary client with a grant scope at auth":     {edit: both(set("clientId", clientURL), set("resource", authResourceURL), set("scope", "org:read grant:read"))},
		"an ordinary client with an admin scope at auth":    {edit: both(set("clientId", clientURL), set("resource", authResourceURL), set("scope", "user:revoke"))},
		"an ordinary client with an app scope":              {edit: both(set("clientId", clientURL), set("scope", "pages:read")), wantOK: true},
		"an ordinary client with an app scope at auth":      {edit: both(set("clientId", clientURL), set("resource", authResourceURL), set("scope", "pages:read"))},
		"an ordinary client with an auth scope at the app":  {edit: both(set("clientId", clientURL), set("scope", "org:read"))},
		"the trusted client with an auth scope at the app":  {edit: set("scope", "org:read")},
		"an ordinary client with email":                     {edit: both(set("clientId", clientURL), set("scope", "email pages:read")), wantOK: true},
		"an ordinary client with only offline_access":       {edit: both(set("clientId", clientURL), set("scope", "offline_access"))},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := trustedRig(t)
			fields := pendingFields(t, r, loginPending(t, r, loginParams()))

			tt.edit(fields)

			rec := r.get(requestTarget(sealed(t, r, nil, oauth.PendingLifetime, encodeFields(t, fields))))

			if tt.wantOK {
				if rec.Code != http.StatusOK {
					t.Errorf("= %d %s, want 200", rec.Code, rec.Body)
				}

				return
			}

			wantInvalidPending(t, r, rec.Code, rec.Body.String())
		})
	}
}

// TestTrustIsExact: only the trusted client's exact client_id is trusted. Another
// client on the app's host, or the development client at the production table, is
// an ordinary client: it goes to consent and is held to the ceiling.
func TestTrustIsExact(t *testing.T) {
	t.Parallel()

	const otherOnTheHost = "https://app.susu.dev/oauth/other.json"

	for name, id := range map[string]string{
		"another client on the app's host":     otherOnTheHost,
		"the development client in production": audience.DevelopmentClientID,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := newRig(t)
			r.net.answers[otherOnTheHost] = served(document(otherOnTheHost, trustedRedirect))

			params := trustedParams(authResourceURL)
			params.Set("client_id", id)
			params.Set("scope", "org:read key:create")

			if id == audience.DevelopmentClientID {
				// The production table refuses a localhost client outright.
				wantUIError(t, r, r.authorize(params), "invalid_client")

				return
			}

			wantClientError(t, r, r.authorize(params), trustedRedirect, "invalid_scope", descInvalidScope, "xyz")
		})
	}
}

// TestTheTrustedClientOfTheDevelopmentTable: under a localhost API_ORIGIN the
// trusted client is the development one, at its development origin, and the
// resources are the development table's.
func TestTheTrustedClientOfTheDevelopmentTable(t *testing.T) {
	t.Parallel()

	r := newRigWith(t, devEnv())
	r.net.answers[audience.DevelopmentClientID] = served(document(audience.DevelopmentClientID,
		"http://localhost:9894/oidc"))

	params := url.Values{
		"client_id": {audience.DevelopmentClientID}, "redirect_uri": {"http://localhost:9894/oidc"},
		"response_type": {"code"}, "code_challenge": {challengeVal}, "code_challenge_method": {"S256"},
		"state": {"xyz"}, "resource": {audience.DevelopmentApp}, "scope": {"openid pages:read"},
	}

	rec := r.authorize(params)

	to, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || to.Path != "/oauth/login" {
		t.Fatalf("authorize = %d %q (%v), want the login page", rec.Code, rec.Header().Get("Location"), err)
	}

	cookie, _ := r.signIn(userA)
	redirectOf(t, r.consent(cookie, loginBody(t, to.Query().Get("request"), true, nil)), "http://localhost:9894/oidc")

	if g := r.store.grants[0]; !g.UserHeld || g.Resource.String() != audience.DevelopmentApp ||
		!slices.Contains(g.Trusted, audience.DevelopmentClientID) {
		t.Errorf("grant = %+v", g)
	}

	// The production resources are no resources of this table.
	other := newRigWith(t, devEnv())
	other.net.answers[audience.DevelopmentClientID] = served(document(audience.DevelopmentClientID,
		"http://localhost:9894/oidc"))
	params.Set("resource", audience.ProductionApp)
	location := other.authorize(params).Header().Get("Location")
	if !strings.HasPrefix(location, "http://localhost:9894/oidc?error=invalid_target") {
		t.Errorf("location = %q, want invalid_target", location)
	}
}

// TestTheUserHeldGrantFlow: a trusted client's whole flow, for each resource, works
// through the exchange, the ID token (with no actor and the claims its scope asks
// for), the refresh, introspection, revocation and the grant routes, with a grant
// that has no agent. Nothing downstream asks who the client was.
func TestTheUserHeldGrantFlow(t *testing.T) {
	t.Parallel()

	for _, target := range []string{appResourceURL, authResourceURL} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()

			r := trustedRig(t)
			params := trustedParams(target)
			params.Set("scope", "openid email profile")

			tokens := loginTokens(t, r, params)

			if tokens.scope != "openid email profile" || tokens.idToken == "" {
				t.Fatalf("tokens = %+v", tokens)
			}

			claims := verifiedIDToken(t, tokens.idToken)
			if _, found := claims["act"]; found {
				t.Errorf("an ID token of a grant with no agent has an actor: %v", claims["act"])
			}

			for name, value := range map[string]any{
				"sub": userA, "aud": trustedClient, "name": "Alice A", "email": "alice@example.com",
				"email_verified": false, "oid": orgA, "nonce": "n-1",
			} {
				if claims[name] != value {
					t.Errorf("claim %s = %v, want %v", name, claims[name], value)
				}
			}

			wantUserHeldIntrospection(t, r, tokens.access, target)

			// Refresh keeps the resource, issues no ID token, and narrows.
			refreshed := wantTokens(t, r.postForm(oauth.PathToken, url.Values{
				"grant_type": {"refresh_token"}, "refresh_token": {tokens.refresh}, "client_id": {trustedClient},
				"scope": {"openid profile"},
			}))
			if refreshed.idToken != "" || refreshed.scope != "openid profile" {
				t.Errorf("refresh = %+v", refreshed)
			}

			// The grant is listed, with no agent, and revocable.
			cookie, _ := r.signIn(userA)
			assertUserHeldGrantRoutes(t, r, cookie, target)

			// Revoked: the token is inactive.
			if r.activeAt(refreshed.access, target) {
				t.Errorf("a revoked grant's token is active at %s", target)
			}
		})
	}
}

// wantUserHeldIntrospection holds what introspection says of the access token of a
// grant the user holds. It answers for the app's tokens only: for one it is active
// with no act and the token's own scope (no agent narrows a grant the user holds,
// and openid is not reported); a token for authsu's own API is not the app's to ask
// about, and is inactive.
func wantUserHeldIntrospection(t *testing.T, r *rig, token, target string) {
	t.Helper()

	active := r.introspected(token)

	if target != appResourceURL {
		if active["active"] != false || len(active) != 1 {
			t.Errorf("introspection of a token for authsu's own API = %v, want inactive", active)
		}

		return
	}

	if active["active"] != true || active["sub"] != userA || active["aud"] != target || active["scope"] != "email profile" {
		t.Errorf("introspection = %v", active)
	}

	if _, found := active["act"]; found {
		t.Errorf("an introspection of a grant with no agent has an actor: %v", active["act"])
	}
}

// assertUserHeldGrantRoutes lists, reads and revokes the one grant, which has no
// agent: it is shown without an agent member.
func assertUserHeldGrantRoutes(t *testing.T, r *rig, cookie *http.Cookie, target string) {
	t.Helper()

	list := decodeObject(t, r.as(cookie, http.MethodGet, oauth.PathGrants))

	grants, _ := list["grants"].([]any)
	if len(grants) != 1 {
		t.Fatalf("grants = %v, want one", list)
	}

	view, _ := grants[0].(map[string]any)
	if _, found := view["agent"]; found || view["resource"] != target || view["clientId"] != trustedClient {
		t.Errorf("grant view = %v, want no agent member", view)
	}

	id, _ := view["id"].(string)

	if got := decodeObject(t, r.as(cookie, http.MethodGet, grantPath(id))); !reflect.DeepEqual(got, view) {
		t.Errorf("read = %v, want %v", got, view)
	}

	revoked := decodeObject(t, r.as(cookie, http.MethodDelete, grantPath(id)))
	if _, found := revoked["agent"]; found || revoked["revokedAt"] == nil {
		t.Errorf("revoked = %v", revoked)
	}
}

// TestClaimsFollowTheScopeNotTheResource: the ID token's profile claims are read
// from the scope alone: profile gives the name, email gives the email with
// email_verified false, and neither gives neither, for either resource and either
// kind of client.
func TestClaimsFollowTheScopeNotTheResource(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		scope  string
		want   map[string]any
		absent []string
	}{
		"profile": {scope: "openid profile", want: map[string]any{"name": "Alice A"},
			absent: []string{"email", "email_verified"}},
		"email": {scope: "openid email", want: map[string]any{"email": "alice@example.com", "email_verified": false},
			absent: []string{"name"}},
		"both": {scope: "openid profile email",
			want: map[string]any{"name": "Alice A", "email": "alice@example.com", "email_verified": false}},
		"neither": {scope: "openid", absent: []string{"name", "email", "email_verified"}},
	}

	for _, target := range []string{appResourceURL, authResourceURL} {
		for _, kind := range kinds() {
			for name, tt := range tests {
				t.Run(target+"/"+kind.name+"/"+name, func(t *testing.T) {
					t.Parallel()

					scopes := tt.scope
					if tt.scope == "openid" {
						scopes += " " + ownScope(target)
					}

					claims := verifiedIDToken(t, idTokenOf(t, trustedRig(t), kind, target, scopes))

					wantClaims(t, claims, tt.want, tt.absent)

					// An ordinary client's grant is held by its agent, the actor.
					if _, hasActor := claims["act"]; hasActor == kind.trusted {
						t.Errorf("act present = %v for a client that is trusted = %v", hasActor, kind.trusted)
					}
				})
			}
		}
	}
}

// wantClaims checks that each member of want has its value and none of absent is
// present.
func wantClaims(t *testing.T, claims, want map[string]any, absent []string) {
	t.Helper()

	for member, value := range want {
		if claims[member] != value {
			t.Errorf("claim %s = %v, want %v", member, claims[member], value)
		}
	}

	for _, member := range absent {
		if _, found := claims[member]; found {
			t.Errorf("claim %s is present in %v", member, claims)
		}
	}
}

// idTokenOf runs a whole flow of the kind of client and returns its ID token.
func idTokenOf(t *testing.T, r *rig, kind clientKind, target, scopes string) string {
	t.Helper()

	params := askParams(kind, target, scopes)
	cookie, _ := r.signIn(userA)

	if kind.trusted {
		code := loginConsent(r, cookie, loginPending(t, r, params))
		r.now = r.now.Add(5 * time.Second)

		return wantTokens(t, r.postForm(oauth.PathToken, loginCodeForm(code))).idToken
	}

	code := redirectOf(t, r.consent(cookie, approval(t, wantConsentRedirect(t, r, r.authorize(params)), "A")),
		redirectURL).Get("code")

	r.now = r.now.Add(5 * time.Second)

	return wantTokens(t, r.postForm(oauth.PathToken, codeForm(code))).idToken
}

// TestAnUntrustedClientCannotMakeAUserGrant: the write of a user's grant carries
// its own authorization, so one for a client the table does not trust creates
// nothing, whatever the caller meant: the fake of the store refuses it as the real
// write does, and the feature surfaces it as a defect and not as an answer to the
// person.
func TestAnUntrustedClientCannotMakeAUserGrant(t *testing.T) {
	t.Parallel()

	r := newRig(t)

	// Give the store the ordinary client as if the feature had chosen the user's
	// grant for it: it is refused, and nothing is written.
	client, err := input.ParseClientID(clientURL, audience.Select(apiOrigin))
	if err != nil {
		t.Fatal(err)
	}

	grant := store.UserGrant{Trusted: audience.TrustedClients()}
	grant.ClientID, grant.Owner, grant.SessionID, grant.GrantedFrom = client, userA, "s", []byte("g")

	err = r.store.CreateUserGrant(t.Context(), grant)
	if !errors.Is(err, store.ErrClientNotTrusted) || len(r.store.grants) != 0 {
		t.Fatalf("a user grant for an ordinary client = %v, %d grants", err, len(r.store.grants))
	}
}

// TestAGrantTheUserHoldsIsNotAnAgentsToRevoke: revoking an agent never touches a
// grant the user holds, because it names no agent; and the grant of an ordinary
// client held by the revoked agent is dead. Supersession and the grant list work
// across the two kinds.
func TestAGrantTheUserHoldsIsNotAnAgentsToRevoke(t *testing.T) {
	t.Parallel()

	r := trustedRig(t)

	held := loginTokens(t, r, loginParams())
	byAgent := r.exchanged(setParam("scope", "openid pages:read"))

	// Revoke the ordinary client's agent.
	r.store.revokedAgents[r.store.rows[1].grant.AgentID] = true

	if got := r.introspected(held.access); got["active"] != true {
		t.Errorf("a grant the user holds died with an agent it never had: %v", got)
	}

	if got := r.introspected(byAgent.access); got["active"] != false {
		t.Errorf("the revoked agent's grant is still active: %v", got)
	}
}

// TestSupersessionOfUserHeldGrants: signing in again at the trusted client for the
// same resource ends the earlier grant, as for any client (one live grant per
// user, client and resource), with no agent on either, and a grant for the other
// resource is left alone.
func TestSupersessionOfUserHeldGrants(t *testing.T) {
	t.Parallel()

	r := trustedRig(t)

	first := loginTokens(t, r, loginParams())
	other := loginTokens(t, r, trustedParams(authResourceURL))
	second := loginTokens(t, r, loginParams())

	active := r.activeAt

	if active(first.access, appResourceURL) {
		t.Error("the earlier grant at the same resource is still live")
	}

	if !active(second.access, appResourceURL) || !active(other.access, authResourceURL) {
		t.Error("the newest grant, or the grant at the other resource, was ended")
	}

	// The refresh token of the superseded grant is dead.
	wantOAuthError(t, r.postForm(oauth.PathToken, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {first.refresh}, "client_id": {trustedClient},
	}), http.StatusBadRequest, "invalid_grant")

	if r.store.activeAgents[userA] != 1 {
		t.Errorf("an agent was created by a login: %v", r.store.activeAgents)
	}
}

// profileCase is a stored profile and the claims an ID token has of it when the
// grant holds both profile and email.
type profileCase struct {
	profile string
	want    map[string]any
	absent  []string
}

// profileCases are the stored profiles an ID token is made from. email_verified
// goes with the email claim, always false, and is absent when there is no email.
func profileCases() map[string]profileCase {
	nothing := []string{"name", "email", "email_verified"}

	with := func(members map[string]any) map[string]any {
		out := map[string]any{}
		maps.Copy(out, members)

		if _, found := out["email"]; found {
			out["email_verified"] = false
		}

		return out
	}

	return map[string]profileCase{
		"name and email": {
			profile: `{"name":"Alice A","email":"alice@example.com"}`,
			want:    with(map[string]any{"name": "Alice A", "email": "alice@example.com"}),
		},
		"a profile with only a name": {
			profile: `{"name":"Alice A"}`, want: with(map[string]any{"name": "Alice A"}),
			absent: []string{"email", "email_verified"},
		},
		"an empty profile":                         {profile: `{}`, absent: nothing},
		"a profile that is not an object":          {profile: `[1]`, absent: nothing},
		"a profile with members of the wrong type": {profile: `{"name":5,"email":true}`, absent: nothing},
		"a wrong name does not cost the email": {
			profile: `{"name":5,"email":"a@b.c"}`, want: with(map[string]any{"email": "a@b.c"}), absent: []string{"name"},
		},
		"null members are no claims": {profile: `{"name":null,"email":null}`, absent: nothing},
		"a null name does not cost the email": {
			profile: `{"name":null,"email":"a@b.c"}`, want: with(map[string]any{"email": "a@b.c"}), absent: []string{"name"},
		},
		"members that are structures are no claims": {profile: `{"name":{},"email":[]}`, absent: nothing},
		"escaped and multibyte text is kept": {
			profile: `{"name":"A\u003c\"ボット 🤖","email":"a@b.c"}`,
			want:    with(map[string]any{"name": "A<\"ボット 🤖", "email": "a@b.c"}),
		},
		"unknown members are not claims": {
			profile: `{"name":"A","email":"a@b.c","role":"admin"}`,
			want:    with(map[string]any{"name": "A", "email": "a@b.c"}), absent: []string{"role"},
		},
	}
}

// TestProfileClaims: the profile claims are read from the stored profile, and a
// profile that is not usable is no profile and not a failure.
func TestProfileClaims(t *testing.T) {
	t.Parallel()

	for name, tt := range profileCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			r := loginRig(t)
			r.store.profiles[userA] = tt.profile

			params := loginParams()
			params.Set("scope", "openid profile email pages:read")

			wantClaims(t, verifiedIDToken(t, loginTokens(t, r, params).idToken), tt.want, tt.absent)
		})
	}
}

// TestNoIDTokenWithoutOpenID: a login that did not ask for openid has no ID token,
// whichever claims it asked for.
func TestNoIDTokenWithoutOpenID(t *testing.T) {
	t.Parallel()

	params := loginParams()
	params.Set("scope", "profile email pages:read")

	if tokens := loginTokens(t, loginRig(t), params); tokens.idToken != "" {
		t.Errorf("an ID token %q without openid", tokens.idToken)
	}
}

// TestResourceIsExact: a request names a resource of the table exactly: the
// lookalikes of either are refused as any unknown resource, for both kinds of
// client.
func TestResourceIsExact(t *testing.T) {
	t.Parallel()

	for _, kind := range kinds() {
		for _, target := range []string{
			appResourceURL + "/", appResourceURL + "/oidc", "https://APP.susu.dev", "https://app.susu.dev:443",
			"http://app.susu.dev", audience.DevelopmentApp, "https://app.susu.dev.evil.com", "app.susu.dev",
			authResourceURL + "/", "auth.susu.dev", authResourceURL + "/mcp", appResourceURL + "/mcp", "",
		} {
			t.Run(kind.name+": "+target, func(t *testing.T) {
				t.Parallel()

				r := trustedRig(t)
				params := askParams(kind, appResourceURL, "pages:read")

				if target == "" {
					params.Del("resource")
				} else {
					params.Set("resource", target)
				}

				wantClientError(t, r, r.authorize(params), redirectFor(kind), codeInvalidTarget, descInvalidTarget, "xyz")
			})
		}
	}
}

// TestIDTokenWithoutAnOrganizationIsADefect: an ID token cannot be signed for a
// user that has no organization, whichever kind of grant holds it, and is the
// service's defect and not the client's.
func TestIDTokenWithoutAnOrganizationIsADefect(t *testing.T) {
	t.Parallel()

	r := trustedRig(t)
	r.store.orgs[userA] = ""

	cookie, _ := r.signIn(userA)
	code := loginConsent(r, cookie, loginPending(t, r, loginParams()))

	wantOAuthError(t, r.postForm(oauth.PathToken, loginCodeForm(code)), http.StatusInternalServerError, oauthServer)
}
