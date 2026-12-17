//nolint:goconst,lll,dupword // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package input_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// The identifiers of the two tables, spelled out.
const (
	prodAuth = "https://auth.susu.dev"
	prodApp  = "https://app.susu.dev"
	prodMCP  = "https://app.susu.dev/mcp"
	devAuth  = "http://localhost:8787"
	devApp   = "http://localhost:9894"
	devMCP   = "http://localhost:9894/mcp"
)

// resourceRows is the table of ParseResourceID, with the outcome in each of the
// two resource tables.
func resourceRows() []tableCase {
	return []tableCase{
		{"the production auth resource", prodAuth, true, false},
		{"the production app resource", prodApp, true, false},
		{"the development auth resource", devAuth, false, true},
		{"the development app resource", devApp, false, true},
		{"the production app resource by its MCP endpoint", prodMCP, true, false},
		{"the development app resource by its MCP endpoint", devMCP, false, true},
		{"the production auth resource by its MCP endpoint", prodAuth + "/mcp", true, false},
		{"the development auth resource by its MCP endpoint", devAuth + "/mcp", false, true},
		same("a trailing slash on the auth MCP endpoint", prodAuth+"/mcp/", false),
		same("the auth MCP endpoint in upper case", prodAuth+"/MCP", false),
		same("a trailing slash on the MCP endpoint", prodMCP+"/", false),
		same("a path under the MCP endpoint", prodMCP+"/x", false),
		same("the MCP endpoint in upper case", prodApp+"/MCP", false),
		same("an encoded MCP path", prodApp+"/%6dcp", false),
		same("a dot segment into the MCP path", prodApp+"/x/../mcp", false),
		same("the MCP endpoint twice", prodMCP+" "+prodMCP, false),
		same("a trailing slash", prodAuth+"/", false),
		same("a trailing slash on the development one", devAuth+"/", false),
		same("a bare host", "auth.susu.dev", false),
		same("a bare app host", "app.susu.dev", false),
		same("an upper-case host", "https://AUTH.susu.dev", false),
		same("an upper-case scheme", "HTTPS://auth.susu.dev", false),
		same("the default port written out", "https://auth.susu.dev:443", false),
		same("a query", prodAuth+"?a=1", false),
		same("a fragment", prodAuth+"#f", false),
		same("a path", prodApp+"/pages", false),
		same("the old development MCP resource", "http://localhost:8788/mcp", false),
		same("a subdomain", "https://x.auth.susu.dev", false),
		same("a lookalike host", "https://auth.susu.dev.evil.com", false),
		same("userinfo that hides a host", "https://auth.susu.dev@evil.com", false),
		same("an encoded host", "https://auth%2esusu.dev", false),
		same("http for the production resource", "http://auth.susu.dev", false),
		same("https for the development resource", "https://localhost:8787", false),
		same("an unrelated origin", "https://auth.example.com", false),
		same("empty", "", false),
		same("a space", " "+prodAuth, false),
		same("a trailing space", prodAuth+" ", false),
		same("a trailing newline", prodAuth+"\n", false),
		same("NUL", prodAuth+"\x00", false),
		same("non-ASCII", "https://auth.susu.d\u0435v", false),
		same("two resources", prodAuth+" "+prodApp, false),
		same("a megabyte", strings.Repeat("a", 1<<20), false),
	}
}

func TestParseResourceID(t *testing.T) {
	t.Parallel()

	parse := func(table audience.Table) func(string) (string, error) {
		return strAdapter(withTable(input.ParseResourceID, table), input.ResourceID.String)
	}

	t.Run("production", func(t *testing.T) {
		t.Parallel()
		runStringTable(t, casesFor(resourceRows(), false), parse(productionTable()), input.CodeInvalidResource)
	})

	t.Run("development", func(t *testing.T) {
		t.Parallel()
		runStringTable(t, casesFor(resourceRows(), true), parse(developmentTable()), input.CodeInvalidResource)
	})

	t.Run("the zero table", func(t *testing.T) {
		t.Parallel()

		_, err := input.ParseResourceID(prodAuth, audience.Table{})
		requireRefusal(t, err, input.CodeInvalidResource)
	})
}

func TestResourceIDResource(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		raw  string
		kind audience.Kind
	}{{prodAuth, audience.KindAuth}, {prodApp, audience.KindApp}} {
		id, err := input.ParseResourceID(tt.raw, productionTable())
		if err != nil {
			t.Fatal(err)
		}

		if id.Resource().Kind() != tt.kind || id.Resource().String() != tt.raw || id.String() != tt.raw {
			t.Errorf("%q: Resource() = %v", tt.raw, id.Resource())
		}
	}
}

func FuzzParseResourceID(f *testing.F) {
	for _, seed := range []string{prodAuth, prodApp, devAuth, devApp, "", prodAuth + "/", "x"} {
		f.Add(seed, false)
		f.Add(seed, true)
	}

	_, probe := input.ParseResourceID("\x00", productionTable())
	description := probeDescription(probe)

	f.Fuzz(func(t *testing.T, raw string, development bool) {
		table, wants := productionTable(), []string{prodAuth, prodApp}
		if development {
			table, wants = developmentTable(), []string{devAuth, devApp}
		}

		id, err := input.ParseResourceID(raw, table)
		if err != nil {
			if slices.Contains(wants, raw) {
				t.Fatalf("refused the table's own URI: %v", err)
			}

			requireFixedRefusal(t, err, input.CodeInvalidResource, description)

			return
		}

		if !slices.Contains(wants, raw) || id.String() != raw {
			t.Fatalf("accepted %q, the table's are %q", raw, wants)
		}
	})
}

// scopeCase is one row of the ParseOAuthScopes table.
type scopeCase struct {
	name    string
	in      string
	present bool
	// ok is whether it is accepted; when it is, want is String() and openid
	// OpenID().
	ok     bool
	want   string
	openid bool
}

// appScopeCases is the table against the App resource.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func appScopeCases() []scopeCase {
	return []scopeCase{
		// Absent: the defaults, written out.
		{"absent", "", false, true, "pages:read pages:write", false},
		{"absent, with a value that is ignored", "anything at all", false, true, "pages:read pages:write", false},

		// Accepted.
		{"one scope", "pages:read", true, true, "pages:read", false},
		{"the share scope", "pages:share", true, true, "pages:share", false},
		{"the mcp scopes", "mcp:read mcp:write", true, true, "mcp:read mcp:write", false},
		{"every own scope, in the table's order", "pages:read pages:write pages:share mcp:read mcp:write", true, true,
			"pages:read pages:write pages:share mcp:read mcp:write", false},
		{"in another order, kept", "mcp:write pages:read", true, true, "mcp:write pages:read", false},
		{"openid alone", "openid", true, true, "openid", true},
		{"openid first", "openid pages:read", true, true, "openid pages:read", true},
		{"openid last", "pages:read openid", true, true, "pages:read openid", true},
		{"openid between", "pages:read openid pages:write", true, true, "pages:read openid pages:write", true},

		// The OpenID Connect scopes are the app's, kept as written.
		{"profile", "profile", true, true, "profile", false},
		{"email", "email", true, true, "email", false},
		{"email is not read as profile", "openid email", true, true, "openid email", true},
		{"email and profile are two", "email profile", true, true, "email profile", false},
		{"profile then email", "profile email", true, true, "profile email", false},
		{"the whole OpenID Connect request", "openid email profile pages:read", true, true,
			"openid email profile pages:read", true},

		// offline_access is read and dropped, wherever it stands.
		{"offline_access alone", "offline_access", true, true, "", false},
		{"a scope then offline_access", "pages:read offline_access", true, true, "pages:read", false},
		{"offline_access then a scope", "offline_access pages:read", true, true, "pages:read", false},
		{"offline_access between", "pages:read offline_access pages:write", true, true, "pages:read pages:write", false},
		{"the whole MCP client request", "mcp:read mcp:write offline_access", true, true, "mcp:read mcp:write", false},
		{"openid and offline_access", "openid offline_access", true, true, "openid", true},
		{"openid, offline_access and a scope", "openid offline_access pages:write", true, true, "openid pages:write", true},
		{"openid, email, profile and offline_access", "openid email profile offline_access", true, true,
			"openid email profile", true},

		// Present and empty.
		{"present and empty", "", true, false, "", false},
		{"a single space", " ", true, false, "", false},
		{"two spaces", "  ", true, false, "", false},

		// Separators.
		{"a leading space", " pages:read", true, false, "", false},
		{"a trailing space", "pages:read ", true, false, "", false},
		{"a doubled space", "pages:read  pages:write", true, false, "", false},
		{"a tab", "pages:read\tpages:write", true, false, "", false},
		{"a newline", "pages:read\npages:write", true, false, "", false},
		{"a carriage return", "pages:read\rpages:write", true, false, "", false},
		{"a vertical tab", "pages:read\vpages:write", true, false, "", false},
		{"a form feed", "pages:read\fpages:write", true, false, "", false},
		{"a comma", "pages:read,pages:write", true, false, "", false},
		{"a comma and a space", "pages:read, pages:write", true, false, "", false},
		{"a plus", "pages:read+pages:write", true, false, "", false},
		{"a percent-encoded space", "pages:read%20pages:write", true, false, "", false},
		{"a semicolon", "pages:read;pages:write", true, false, "", false},
		{"a no-break space", "pages:read\u00a0pages:write", true, false, "", false},
		{"an ideographic space", "pages:read\u3000pages:write", true, false, "", false},
		{"a zero-width space", "pages:read\u200bpages:write", true, false, "", false},
		{"NUL", "pages:read\x00", true, false, "", false},
		{"NUL as a separator", "pages:read\x00pages:write", true, false, "", false},
		{"a trailing newline", "pages:read\n", true, false, "", false},

		// Names the resource does not define.
		{"an unknown scope", "pages:admin", true, false, "", false},
		{"a known and an unknown scope", "pages:read pages:admin", true, false, "", false},
		{"openid and an unknown scope", "openid address", true, false, "", false},
		{"upper-case scope", "PAGES:READ", true, false, "", false},
		{"a capitalised scope", "Pages:read", true, false, "", false},
		{"upper-case openid", "OpenID", true, false, "", false},
		{"upper-case profile", "Profile", true, false, "", false},
		{"upper-case email", "EMAIL", true, false, "", false},
		{"upper-case offline_access", "OFFLINE_ACCESS", true, false, "", false},
		{"offline-access", "offline-access", true, false, "", false},
		{"a prefix of a scope", "pages", true, false, "", false},
		{"a scope with no action", "pages:", true, false, "", false},
		{"a scope with an extra part", "pages:read:all", true, false, "", false},
		{"a scope with a suffix", "pages:read2", true, false, "", false},
		{"a wildcard", "*", true, false, "", false},
		{"a resource wildcard", "pages:*", true, false, "", false},
		{"all", "all", true, false, "", false},
		{"a Cyrillic lookalike", "pages:r\u0435ad", true, false, "", false},
		{"a fullwidth colon", "pages\uff1aread", true, false, "", false},
		{"invalid UTF-8", "pages:read\xff", true, false, "", false},
		{"an authsu scope: the other resource's", string(scope.UserRead), true, false, "", false},
		{"an authsu scope with an app one", "pages:read " + string(scope.OrgRead), true, false, "", false},
		{"an authsu key scope", string(scope.KeyCreate), true, false, "", false},
		{"an authsu bundle", scope.DefaultSession, true, false, "", false},
		{"the admin bundle", scope.DefaultAdmin, true, false, "", false},
		{"a resource URI", prodApp, true, false, "", false},

		// Duplicates.
		{"a repeated scope", "pages:read pages:read", true, false, "", false},
		{"a repeated scope, not adjacent", "pages:read pages:write pages:read", true, false, "", false},
		{"a repeated openid", "openid openid", true, false, "", false},
		{"a repeated openid, not adjacent", "openid pages:read openid", true, false, "", false},
		{"a repeated profile", "profile profile", true, false, "", false},
		{"a repeated email", "email pages:read email", true, false, "", false},
		{"a repeated offline_access", "offline_access pages:read offline_access", true, false, "", false},
		{"a repeated offline_access, adjacent", "pages:read offline_access offline_access", true, false, "", false},

		// Size.
		{"a megabyte", strings.Repeat("pages:read ", 1<<17), true, false, "", false},
		{"a megabyte of one scope", strings.Repeat("a", 1<<20), true, false, "", false},
		{"more names than a request may have",
			strings.Repeat("offline_access ", input.MaxOAuthScopeEntries+1) + "pages:read", true, false, "", false},
	}
}

// authScopeCases is the table against the Auth resource: authsu's own scopes and
// the claims, defaulting to the claims alone.
func authScopeCases() []scopeCase {
	return []scopeCase{
		{"absent: the claims alone", "", false, true, "profile email", false},
		{"one scope", "org:read", true, true, "org:read", false},
		{"several, in the written order", "agent:read org:read sandbox:create", true, true,
			"agent:read org:read sandbox:create", false},
		{"every own scope may be named at once", strings.Join(wantAuthNames(), " "), true, true,
			strings.Join(wantAuthNames(), " "), false},
		{"every own scope and the protocol words", "openid profile email offline_access " + strings.Join(wantAuthNames(), " "),
			true, true, "openid profile email " + strings.Join(wantAuthNames(), " "), true},
		{"the scopes a client is told about, as one request", strings.Join(advertisedAuthNames(), " ") + " offline_access",
			true, true, strings.Join(advertisedAuthNames(), " "), false},
		{"a scope text one byte over the bound", strings.Repeat("a", input.MaxOAuthScopeBytes+1), true, false, "", false},
		{"openid and the claims", "openid profile email", true, true, "openid profile email", true},
		{"openid and a scope", "openid directory:read", true, true, "openid directory:read", true},
		{"offline_access is dropped", "org:read offline_access", true, true, "org:read", false},
		{"email is stored as itself", "email org:read", true, true, "email org:read", false},
		{"an admin scope is a scope of the resource", "user:read", true, true, "user:read", false},
		{"a key scope is a scope of the resource", "key:create", true, true, "key:create", false},
		{"a grant scope is a scope of the resource", "grant:revoke", true, true, "grant:revoke", false},
		{"an app scope: the other resource's", "pages:read", true, false, "", false},
		{"an mcp scope: the other resource's", "org:read mcp:read", true, false, "", false},
		{"an unknown scope", "org:delete", true, false, "", false},
		{"a bundle", scope.DefaultUser, true, false, "", false},
		{"a repeated scope", "org:read org:read", true, false, "", false},
		{"a repeated claim", "profile profile", true, false, "", false},
		{"upper case", "Org:read", true, false, "", false},
		{"two spaces", "org:read  agent:read", true, false, "", false},
		{"offline_access alone", "offline_access", true, true, "", false},
	}
}

// advertisedAuthNames are the scopes the protected resource metadata advertises, which a client asks for
// together: they must fit a request.
func advertisedAuthNames() []string {
	return []string{
		"invitation:read", "invitation:create", "invitation:update", "invitation:revoke", "user:read", "user:revoke",
		"scim:read", "scim:create", "scim:revoke",
		"org:read", "org:update", "sandbox:revoke", "member:read", "member:update", "member:revoke",
		"key:read", "key:create", "key:update", "key:revoke", "agent:read", "agent:create", "agent:update", "agent:revoke",
	}
}

// wantAuthNames is the Auth resource's own scopes as strings, for the one case
// that names them all: it is longer than a request may be, and so is refused.
func wantAuthNames() []string {
	return []string{
		"agent:read", "agent:create", "agent:update", "agent:revoke", "key:read", "key:create", "key:update",
		"key:revoke", "grant:read", "grant:revoke", "org:read", "sandbox:create", "org:update", "sandbox:revoke",
		"directory:read", "member:read", "member:update", "member:revoke", "invitation:read", "invitation:create",
		"invitation:update", "invitation:revoke", "user:read", "user:revoke",
		"scim:read", "scim:create", "scim:revoke",
	}
}

func TestParseOAuthScopes(t *testing.T) {
	t.Parallel()

	resources := map[string]struct {
		resource audience.Resource
		cases    []scopeCase
	}{"app": {appResource(), appScopeCases()}, "auth": {authResource(), authScopeCases()}}

	for name, spec := range resources {
		_, probe := input.ParseOAuthScopes("\x00", true, spec.resource)
		description := descriptionOf(t, probe, input.CodeInvalidOAuthScope)

		for _, tc := range spec.cases {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				got, err := input.ParseOAuthScopes(tc.in, tc.present, spec.resource)
				if !tc.ok {
					requireFixedRefusal(t, err, input.CodeInvalidOAuthScope, description)

					if got.String() != "" || got.OpenID() {
						t.Errorf("a refused value returned %q", got.String())
					}

					return
				}

				if err != nil {
					t.Fatalf("refused: %v", err)
				}

				requireStoredScopes(t, tc, got, spec.resource)
			})
		}
	}
}

// requireStoredScopes checks an accepted value: it is what was sent without
// offline_access, or the defaults, and its stored form reads back as itself.
func requireStoredScopes(t *testing.T, tc scopeCase, got input.OAuthScopes, target audience.Resource) {
	t.Helper()

	if got.String() != tc.want || got.OpenID() != tc.openid || slices.Contains(got.Names(), input.OfflineAccessScope) {
		t.Errorf("String() = %q, OpenID() = %v; want %q, %v and no offline_access",
			got.String(), got.OpenID(), tc.want, tc.openid)
	}

	if got.String() == "" {
		return
	}

	again, err := input.ParseOAuthScopes(got.String(), true, target)
	if err != nil || again != got {
		t.Errorf("the stored form %q reads back as %v, %v", got.String(), again, err)
	}
}

// TestOAuthScopesBounds: the request may name only so many scopes, and only so
// long. The widest request of a resource is every scope it defines, with openid
// and offline_access, and it must be refused only for its size and never for what
// it names.
func TestOAuthScopesBounds(t *testing.T) {
	t.Parallel()

	for name, target := range map[string]audience.Resource{"app": appResource(), "auth": authResource()} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			owned := audience.Allowed(target)
			names := make([]string, 0, len(owned)+2)

			for _, s := range owned {
				names = append(names, string(s))
			}

			// A prefix of the resource's scopes that is exactly as many as a request
			// may name, and the same plus one.
			fits := names[:min(len(names), input.MaxOAuthScopeEntries)]
			text := strings.Join(fits, " ")

			if len(text) > input.MaxOAuthScopeBytes {
				t.Fatalf("%d names are %d bytes, over %d", len(fits), len(text), input.MaxOAuthScopeBytes)
			}

			_, err := input.ParseOAuthScopes(text, true, target)
			if err != nil {
				t.Errorf("%d names refused: %v", len(fits), err)
			}

			if len(names) > input.MaxOAuthScopeEntries {
				_, err := input.ParseOAuthScopes(strings.Join(names[:input.MaxOAuthScopeEntries+1], " "), true, target)
				requireRefusal(t, err, input.CodeInvalidOAuthScope)
			}
		})
	}

	long := strings.Repeat("a", input.MaxOAuthScopeBytes+1)
	_, err := input.ParseOAuthScopes(long, true, appResource())
	requireRefusal(t, err, input.CodeInvalidOAuthScope)
}

// TestOAuthScopesDefaultsAreWrittenOut: absent is the resource's defaults, in the
// table's order and never aliased to it.
func TestOAuthScopesDefaultsAreWrittenOut(t *testing.T) {
	t.Parallel()

	for name, tt := range map[string]struct {
		resource audience.Resource
		want     string
	}{
		"app": {appResource(), "pages:read pages:write"}, "auth": {authResource(), "profile email"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := input.ParseOAuthScopes("", false, tt.resource)
			if err != nil || got.String() != tt.want || got.OpenID() {
				t.Fatalf("= %q, %v, %v", got.String(), got.OpenID(), err)
			}

			again, err := input.ParseOAuthScopes(got.String(), true, tt.resource)
			if err != nil || again != got {
				t.Errorf("the defaults are not accepted as a request: %v", err)
			}
		})
	}
}

// TestOAuthScopesOfTheZeroResource: the zero resource defines nothing, so no
// scope is accepted for it, and the defaults are empty.
func TestOAuthScopesOfTheZeroResource(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"pages:read", "profile", "org:read"} {
		_, err := input.ParseOAuthScopes(raw, true, audience.Resource{})
		requireRefusal(t, err, input.CodeInvalidOAuthScope)
	}

	got, err := input.ParseOAuthScopes("openid", true, audience.Resource{})
	if err != nil || !got.OpenID() {
		t.Errorf("openid for the zero resource = %v, %v", got, err)
	}
}

func scopesOf(t *testing.T, raw string) input.OAuthScopes {
	t.Helper()

	got, err := input.ParseOAuthScopes(raw, true, appResource())
	if err != nil {
		t.Fatal(err)
	}

	return got
}

func TestOAuthScopesAccessors(t *testing.T) {
	t.Parallel()

	all := scopesOf(t, "mcp:write openid mcp:read")

	if got := all.Names(); !slices.Equal(got, []string{"mcp:write", "openid", "mcp:read"}) {
		t.Errorf("Names() = %v", got)
	}

	if got := all.Resource(); !slices.Equal(got, []string{"mcp:write", "mcp:read"}) {
		t.Errorf("Resource() = %v", got)
	}

	if got := scopesOf(t, "openid").Resource(); len(got) != 0 {
		t.Errorf("Resource() of openid alone = %v", got)
	}
}

// TestOAuthScopesSlicesAreCopies: what a caller does to a returned slice does not
// reach the value.
func TestOAuthScopesSlicesAreCopies(t *testing.T) {
	t.Parallel()

	all := scopesOf(t, "mcp:write openid mcp:read")

	all.Names()[0] = "evil"
	all.Resource()[0] = "evil"

	if got := all.String(); got != "mcp:write openid mcp:read" || slices.Contains(all.Names(), "evil") {
		t.Errorf("a returned slice changed the value: %q", got)
	}
}

func TestZeroOAuthScopesIsEmpty(t *testing.T) {
	t.Parallel()

	var zero input.OAuthScopes

	requireNoFlaws(t, "the zero value",
		flaw{len(zero.Names()) != 0 || len(zero.Resource()) != 0, "has names"},
		flaw{zero.OpenID(), "has openid"},
	)
}

// TestResourceTablesFitTheirBounds: a table that outgrows the schema bounds fails
// here and not in a client's login.
func TestResourceTablesFitTheirBounds(t *testing.T) {
	t.Parallel()

	for _, table := range []audience.Table{productionTable(), developmentTable()} {
		for _, target := range table.Resources() {
			if len(target.String()) > input.MaxResourceBytes {
				t.Errorf("%s is %d bytes, over MaxResourceBytes %d", target, len(target.String()), input.MaxResourceBytes)
			}

			requireDefaultsFit(t, target)
		}
	}
}

// requireDefaultsFit checks that the resource has default scopes, that they are
// accepted and fit what a grant stores, and that the protocol words are none of
// the resource's scopes.
func requireDefaultsFit(t *testing.T, target audience.Resource) {
	t.Helper()

	if len(audience.Defaults(target)) == 0 {
		t.Errorf("%s has no default scopes", target)
	}

	defaults, err := input.ParseOAuthScopes("", false, target)
	if err != nil || len(defaults.String()) > input.MaxOAuthScopeBytes ||
		len(defaults.Names()) > input.MaxOAuthScopeEntries {
		t.Errorf("%s: defaults = %q, %v", target, defaults.String(), err)
	}

	// The two names that no resource defines are tolerated, so a resource may not
	// define either of them.
	for _, word := range []string{input.OpenIDScope, input.OfflineAccessScope} {
		if audience.Has(target, scope.Scope(word)) {
			t.Errorf("%s defines the protocol word %q", target, word)
		}
	}
}

// TestWidestRequestsFitWhatAGrantStores: the claims plus a resource's own scopes
// that a third party or the trusted client may ask for together fit the bounds,
// so the requests the apps make are never refused for their size.
func TestWidestRequestsFitWhatAGrantStores(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		resource audience.Resource
		asked    []string
	}{
		"the app asks for everything it defines": {
			appResource(),
			[]string{"openid", "profile", "email", "pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write", "offline_access"},
		},
		"the trusted client asks for authsu's sandbox and agent scopes": {
			authResource(),
			[]string{"openid", "profile", "email", "sandbox:create", "sandbox:revoke", "org:read", "agent:create", "agent:read", "directory:read", "offline_access"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			text := strings.Join(tt.asked, " ")
			if len(text) > input.MaxOAuthScopeBytes || len(tt.asked) > input.MaxOAuthScopeEntries {
				t.Fatalf("%d bytes and %d names, over %d and %d",
					len(text), len(tt.asked), input.MaxOAuthScopeBytes, input.MaxOAuthScopeEntries)
			}

			got, err := input.ParseOAuthScopes(text, true, tt.resource)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}

			if len(got.String()) > input.MaxOAuthScopeBytes || strings.Contains(got.String(), "offline_access") {
				t.Errorf("stored %q", got.String())
			}
		})
	}
}

// FuzzParseOAuthScopes asserts that an accepted list holds only names the
// resource defines or openid, distinct and never offline_access, and that its
// stored form reads back as itself.
func FuzzParseOAuthScopes(f *testing.F) {
	for _, tc := range slices.Concat(appScopeCases(), authScopeCases()) {
		f.Add(tc.in, true)
		f.Add(tc.in, false)
	}

	_, probe := input.ParseOAuthScopes("\x00", true, appResource())
	description := probeDescription(probe)

	f.Fuzz(func(t *testing.T, raw string, app bool) {
		target := authResource()
		if app {
			target = appResource()
		}

		got, err := input.ParseOAuthScopes(raw, true, target)
		if err != nil {
			requireFixedRefusal(t, err, input.CodeInvalidOAuthScope, description)

			return
		}

		if len(raw) > input.MaxOAuthScopeBytes || slices.Contains(got.Names(), input.OfflineAccessScope) {
			t.Fatalf("accepted %q as %q", raw, got.String())
		}

		requireKnownDistinctNames(t, raw, got, target)

		if got.String() == "" {
			return
		}

		again, err := input.ParseOAuthScopes(got.String(), true, target)
		if err != nil || again != got {
			t.Fatalf("re-parse of %q = %v, %v", got.String(), again, err)
		}
	})
}

// requireKnownDistinctNames checks an accepted scope: every name is known and
// appears once, in the order written, and OpenID says whether openid is one.
func requireKnownDistinctNames(t *testing.T, raw string, got input.OAuthScopes, target audience.Resource) {
	t.Helper()

	seen := map[string]bool{}

	for name := range strings.SplitSeq(raw, " ") {
		if seen[name] {
			t.Fatalf("accepted %q with the name %q twice", raw, name)
		}

		seen[name] = true

		if name == input.OfflineAccessScope {
			continue
		}

		if (name != input.OpenIDScope && !audience.Has(target, scope.Scope(name))) || !slices.Contains(got.Names(), name) {
			t.Fatalf("accepted %q with the name %q", raw, name)
		}
	}

	if got.OpenID() != seen["openid"] {
		t.Fatalf("OpenID() = %v for %q", got.OpenID(), raw)
	}
}
