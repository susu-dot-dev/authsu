//nolint:goconst,lll,cyclop // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package audience_test

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// TestSelect: the development table is chosen only for a true http://localhost
// origin; every other value gets the production table, whose identifiers are
// absolute URIs.
func TestSelect(t *testing.T) {
	t.Parallel()

	for name, tt := range selectCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			table := audience.Select(tt.origin)
			if table.Development() != tt.development {
				t.Fatalf("Development = %v, want %v", table.Development(), tt.development)
			}

			wantAuth, wantApp := prodAuth, prodApp
			if tt.development {
				wantAuth, wantApp = devAuth, devApp
			}

			if table.Auth().String() != wantAuth || table.App().String() != wantApp {
				t.Errorf("resources = %q, %q; want %q, %q", table.Auth(), table.App(), wantAuth, wantApp)
			}

			if got := table.Resources(); len(got) != 2 || got[0] != table.Auth() || got[1] != table.App() {
				t.Errorf("Resources = %v, want Auth then App", got)
			}
		})
	}
}

// TestIdentifiersAreAbsoluteURIs: every identifier of both tables is an absolute
// URI of a bare origin (RFC 8707): a scheme and a host, an optional port, and no
// path, query, fragment or userinfo. It is the one text a client names and a token
// is bound to.
func TestIdentifiersAreAbsoluteURIs(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{originProd, originLocal} {
		table := audience.Select(origin)

		for _, r := range table.Resources() {
			u, err := url.Parse(r.String())
			if err != nil || !u.IsAbs() || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
				u.User != nil || u.String() != r.String() || strings.HasSuffix(r.String(), "/") {
				t.Errorf("%q is not a bare absolute origin (%v)", r, err)
			}

			if len(r.String()) > 128 {
				t.Errorf("%q is longer than the schema's resource column", r)
			}
		}
	}
}

// TestTheTablesAreTheSameResources: the development table is production's with
// other origins, so what a developer sees is what production does.
func TestTheTablesAreTheSameResources(t *testing.T) {
	t.Parallel()

	prod, dev := audience.Select(originProd), audience.Select(originLocal)

	if prod.Auth().Kind() != audience.KindAuth || dev.Auth().Kind() != audience.KindAuth ||
		prod.App().Kind() != audience.KindApp || dev.App().Kind() != audience.KindApp {
		t.Error("the tables' resources are not of the same kinds")
	}

	if !prod.Auth().IsAuth() || prod.Auth().IsApp() || !dev.App().IsApp() || dev.App().IsAuth() {
		t.Error("IsAuth and IsApp do not say which resource it is")
	}

	if prod.Auth().Name() == "" || prod.App().Name() == "" || prod.Auth().Name() == prod.App().Name() {
		t.Errorf("names = %q, %q", prod.Auth().Name(), prod.App().Name())
	}

	if (audience.Resource{}).Name() != "" || (audience.Resource{}).Kind() != audience.KindNone {
		t.Error("the zero Resource has a name or a kind")
	}
}

// TestZeroTable: the zero Table has no resource and trusts nobody.
func TestZeroTable(t *testing.T) {
	t.Parallel()

	var table audience.Table

	if table.Development() || table.Auth() != (audience.Resource{}) || table.App() != (audience.Resource{}) ||
		len(table.Resources()) != 0 || table.Resources() == nil {
		t.Errorf("the zero table = %v, %v, %v", table.Development(), table.Auth(), table.Resources())
	}

	_, err := table.Parse(prodAuth)
	if !errors.Is(err, audience.ErrUnknownResource) {
		t.Errorf("the zero table parsed a resource: %v", err)
	}

	if table.Trusted("") || table.Trusted(audience.ProductionClientID) || table.Trusted(audience.DevelopmentClientID) {
		t.Error("the zero table trusts a client")
	}
}

// TestParse: only the exact identifier of a resource of the table is one, and
// the other table's is not.
func TestParse(t *testing.T) {
	t.Parallel()

	tables := map[string]struct {
		table audience.Table
		want  func(parseCase) string
	}{
		"production":  {audience.Select(originProd), func(c parseCase) string { return c.production }},
		"development": {audience.Select(originLocal), func(c parseCase) string { return c.development }},
	}

	for name, tt := range parseResourceCases() {
		for tableName, spec := range tables {
			t.Run(tableName+"/"+name, func(t *testing.T) {
				t.Parallel()

				got, err := spec.table.Parse(tt.in)
				want := spec.want(tt)

				if want == "" {
					if !errors.Is(err, audience.ErrUnknownResource) || got != (audience.Resource{}) {
						t.Errorf("Parse(%q) = %v, %v; want a refusal and the zero Resource", tt.in, got, err)
					}

					return
				}

				if err != nil || got.String() != want || (got != spec.table.Auth() && got != spec.table.App()) {
					t.Errorf("Parse(%q) = %v, %v; want %q", tt.in, got, err, want)
				}
			})
		}
	}
}

// TestParseRoundTrips: what a Resource prints is what Parse reads back, to the
// same Resource.
func TestParseRoundTrips(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{originProd, originLocal} {
		table := audience.Select(origin)

		for _, r := range table.Resources() {
			got, err := table.Parse(r.String())
			if err != nil || got != r {
				t.Errorf("Parse(%q) = %v, %v; want %v", r.String(), got, err, r)
			}
		}
	}
}

// TestTrusted: a client is trusted by the exact client_id of its table and no
// other spelling, in the table of its deployment only.
func TestTrusted(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id          string
		production  bool
		development bool
	}{
		"the production client":  {id: "https://app.susu.dev/oauth/client.json", production: true},
		"the development client": {id: "http://localhost:9894/oauth/client.json", development: true},
		"empty":                  {id: ""},
		"another path":           {id: "https://app.susu.dev/oauth/other.json"},
		"a trailing slash":       {id: "https://app.susu.dev/oauth/client.json/"},
		"upper case":             {id: "https://APP.susu.dev/oauth/client.json"},
		"the default port":       {id: "https://app.susu.dev:443/oauth/client.json"},
		"http":                   {id: "http://app.susu.dev/oauth/client.json"},
		"the resource":           {id: "https://app.susu.dev"},
		"the exchange client":    {id: audience.AppClientID},
		"a lookalike":            {id: "https://app.susu.dev.evil.com/oauth/client.json"},
		"a trailing space":       {id: "https://app.susu.dev/oauth/client.json "},
		"development, other":     {id: "http://localhost:9895/oauth/client.json"},
		"development, https":     {id: "https://localhost:9894/oauth/client.json"},
		"development, 127":       {id: "http://127.0.0.1:9894/oauth/client.json"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := audience.Select(originProd).Trusted(tt.id); got != tt.production {
				t.Errorf("production: Trusted(%q) = %v, want %v", tt.id, got, tt.production)
			}

			if got := audience.Select(originLocal).Trusted(tt.id); got != tt.development {
				t.Errorf("development: Trusted(%q) = %v, want %v", tt.id, got, tt.development)
			}
		})
	}
}

// TestTrustedClientsAreTheDatabasesList: the list code binds into the write is
// the one the migration's CHECK holds, both tables' clients, production first.
func TestTrustedClientsAreTheDatabasesList(t *testing.T) {
	t.Parallel()

	want := []string{"https://app.susu.dev/oauth/client.json", "http://localhost:9894/oauth/client.json"}
	if got := audience.TrustedClients(); !slices.Equal(got, want) {
		t.Errorf("TrustedClients = %q, want %q", got, want)
	}

	got := audience.TrustedClients()
	got[0] = "tampered"

	if audience.TrustedClients()[0] == "tampered" {
		t.Error("TrustedClients returned the shared slice")
	}

	// The exchange client is not a client of the code flow, and the other way round.
	for _, id := range audience.TrustedClients() {
		if id == audience.AppClientID {
			t.Errorf("the exchange client %q is a trusted client", id)
		}
	}
}

// TestAllowsLocalHTTP: plain http is allowed only in the development table, for
// the scheme http and the host localhost, on any port.
func TestAllowsLocalHTTP(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		url         string
		production  bool
		development bool
	}{
		"localhost":             {url: "http://localhost/client.json", development: true},
		"localhost with a port": {url: "http://localhost:9894/client.json", development: true},
		"https localhost":       {url: "https://localhost/client.json"},
		"127.0.0.1":             {url: "http://127.0.0.1/client.json"},
		"a lookalike":           {url: "http://localhost.evil.com/client.json"},
		"another host":          {url: "http://example.com/client.json"},
		"https elsewhere":       {url: "https://example.com/client.json"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}

			if got := audience.Select(originProd).AllowsLocalHTTP(u); got != tt.production {
				t.Errorf("production = %v, want %v", got, tt.production)
			}

			if got := audience.Select(originLocal).AllowsLocalHTTP(u); got != tt.development {
				t.Errorf("development = %v, want %v", got, tt.development)
			}

			if (audience.Table{}).AllowsLocalHTTP(u) {
				t.Error("the zero table allows local http")
			}
		})
	}
}

// TestAllowedIsTheDocumentedTable pins each resource's scopes, in order.
func TestAllowedIsTheDocumentedTable(t *testing.T) {
	t.Parallel()

	table := audience.Select(originProd)

	tests := map[string]struct {
		resource audience.Resource
		allowed  []string
		own      []string
	}{
		prodAuth:   {table.Auth(), wantAuth(), wantAuthOwn()},
		prodApp:    {table.App(), wantApp(), wantAppOwn()},
		"the zero": {audience.Resource{}, []string{}, []string{}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := audience.Allowed(tt.resource)
			if !slices.Equal(names(got), tt.allowed) || got == nil {
				t.Errorf("Allowed = %v (nil: %v), want %v", names(got), got == nil, tt.allowed)
			}

			own := audience.Own(tt.resource)
			if !slices.Equal(names(own), tt.own) || own == nil {
				t.Errorf("Own = %v (nil: %v), want %v", names(own), own == nil, tt.own)
			}
		})
	}
}

// TestDefaults: a request that names no scope gets the Pages scopes at the app
// resource and the OpenID Connect scopes alone at the Auth resource, and each is
// a subset of what the resource allows.
func TestDefaults(t *testing.T) {
	t.Parallel()

	table := audience.Select(originProd)

	tests := map[string]struct {
		resource audience.Resource
		want     []string
	}{
		"auth":     {table.Auth(), []string{"profile", "email"}},
		"app":      {table.App(), []string{"pages:read", "pages:write"}},
		"the zero": {audience.Resource{}, []string{}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := audience.Defaults(tt.resource)
			if !slices.Equal(names(got), tt.want) || got == nil {
				t.Errorf("Defaults = %v, want %v", names(got), tt.want)
			}

			err := audience.Check(tt.resource, got)
			if err != nil {
				t.Errorf("the defaults are not allowed: %v", err)
			}
		})
	}

	// Leaving the scope out never gives authority at authsu's API.
	for _, s := range audience.Defaults(table.Auth()) {
		if _, own := audience.Owner(s); own {
			t.Errorf("the Auth default %q is a scope of its own", s)
		}
	}
}

// TestClaimsAreDefinedByBothResources: profile and email are allowed at either
// resource and owned by neither alone.
func TestClaimsAreDefinedByBothResources(t *testing.T) {
	t.Parallel()

	table := audience.Select(originProd)

	for _, r := range table.Resources() {
		for _, s := range audience.Claims() {
			if !audience.Has(r, s) {
				t.Errorf("%s does not define %q", r, s)
			}

			if kind, owned := audience.Owner(s); owned || kind != audience.KindNone {
				t.Errorf("Owner(%q) = %v, %v; want no single owner", s, kind, owned)
			}
		}
	}

	claims := audience.Claims()
	claims[0] = "tampered"

	if audience.Claims()[0] == "tampered" {
		t.Error("Claims returned the shared slice")
	}
}

// TestAllowedReturnsCopies: changing what Allowed, Own or Defaults return changes
// nothing.
func TestAllowedReturnsCopies(t *testing.T) {
	t.Parallel()

	for _, r := range audience.Select(originProd).Resources() {
		for name, list := range map[string]func(audience.Resource) []scope.Scope{
			"Allowed": audience.Allowed, "Own": audience.Own, "Defaults": audience.Defaults,
		} {
			first := list(r)
			first[0] = "tampered:read"

			if list(r)[0] == "tampered:read" || audience.Has(r, "tampered:read") {
				t.Errorf("%s %s returned the shared slice", r, name)
			}
		}
	}

	if got := audience.OwnOf(audience.KindNone); len(got) != 0 || got == nil {
		t.Errorf("OwnOf(KindNone) = %v", got)
	}
}

// TestOwnScopeSetsAreDisjoint: no scope is a scope of both resources' own, and
// none is listed twice at one.
func TestOwnScopeSetsAreDisjoint(t *testing.T) {
	t.Parallel()

	owners := map[scope.Scope]audience.Kind{}

	for _, kind := range []audience.Kind{audience.KindAuth, audience.KindApp} {
		seen := map[scope.Scope]bool{}

		for _, s := range audience.OwnOf(kind) {
			if seen[s] {
				t.Errorf("kind %d lists %q twice", kind, s)
			}

			seen[s] = true

			if other, taken := owners[s]; taken {
				t.Errorf("%q is a scope of both kind %d and kind %d", s, other, kind)
			}

			owners[s] = kind
		}
	}
}

// TestEveryConstantIsDefinedExactlyOnce: each scope constant of internal/scope
// that a resource defines is in the table: the OpenID Connect scopes at both
// resources, every other at exactly one, and Owner says which.
func TestEveryConstantIsDefinedExactlyOnce(t *testing.T) {
	t.Parallel()

	table := audience.Select(originProd)

	for _, s := range everyConstant() {
		t.Run(string(s), func(t *testing.T) {
			t.Parallel()

			var definers []audience.Resource

			for _, r := range table.Resources() {
				if audience.Has(r, s) {
					definers = append(definers, r)
				}
			}

			claim := slices.Contains(audience.Claims(), s)

			switch {
			case claim && len(definers) != 2:
				t.Fatalf("the claim %q is defined at %d resources, want 2", s, len(definers))
			case !claim && len(definers) != 1:
				t.Fatalf("%q is defined at %d resources, want 1", s, len(definers))
			case claim:
				return
			}

			kind, found := audience.Owner(s)
			if !found || kind != definers[0].Kind() {
				t.Errorf("Owner(%q) = %v, %v; want %v", s, kind, found, definers[0].Kind())
			}
		})
	}
}

// TestTheTablesHoldNothingButConstants: the other half of completeness: every
// entry of a table is a scope constant of internal/scope, so the tables and the
// constants are the same set.
func TestTheTablesHoldNothingButConstants(t *testing.T) {
	t.Parallel()

	constants := everyConstant()
	listed := len(audience.Claims())

	for _, kind := range []audience.Kind{audience.KindAuth, audience.KindApp} {
		for _, s := range audience.OwnOf(kind) {
			listed++

			if !slices.Contains(constants, s) {
				t.Errorf("kind %d defines %q, which is no scope constant", kind, s)
			}
		}
	}

	if listed != len(constants) {
		t.Errorf("the tables list %d scopes and there are %d constants", listed, len(constants))
	}
}

// TestProtocolWordsBelongToNoResource: openid and offline_access are protocol
// words, in no resource's set, and no bundle name is a scope of either.
func TestProtocolWordsBelongToNoResource(t *testing.T) {
	t.Parallel()

	for _, word := range []string{scope.OpenID, scope.OfflineAccess} {
		if _, found := audience.Owner(scope.Scope(word)); found {
			t.Errorf("%q is a protocol word and must belong to no resource", word)
		}

		for _, r := range audience.Select(originProd).Resources() {
			if audience.Has(r, scope.Scope(word)) {
				t.Errorf("%s defines the protocol word %q", r, word)
			}
		}
	}

	for _, r := range audience.Select(originProd).Resources() {
		for _, s := range audience.Allowed(r) {
			if strings.HasPrefix(string(s), "default:") {
				t.Errorf("%s allows %q, which looks like a bundle", r, s)
			}
		}
	}
}

func TestOwnerOfAnUnknownName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"", "org:delete", "default:user", "openid", "Org:read", "pages:read "} {
		if got, found := audience.Owner(scope.Scope(name)); found || got != audience.KindNone {
			t.Errorf("Owner(%q) = %v, %v", name, got, found)
		}
	}
}

func TestHas(t *testing.T) {
	t.Parallel()

	table := audience.Select(originProd)
	auth, app := table.Auth(), table.App()

	tests := []struct {
		name     string
		resource audience.Resource
		scope    scope.Scope
		want     bool
	}{
		{"auth has its own", auth, scope.OrgRead, true},
		{"auth has profile", auth, scope.Profile, true},
		{"auth has email", auth, scope.Email, true},
		{"auth lacks pages", auth, scope.PagesRead, false},
		{"auth lacks mcp", auth, scope.MCPRead, false},
		{"app has its own", app, scope.PagesShare, true},
		{"app has mcp", app, scope.MCPWrite, true},
		{"app has profile", app, scope.Profile, true},
		{"app has email", app, scope.Email, true},
		{"app lacks auth's", app, scope.OrgRead, false},
		{"empty", app, "", false},
		{"case", app, "Pages:read", false},
		{"the zero resource has nothing", audience.Resource{}, scope.PagesRead, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := audience.Has(tt.resource, tt.scope); got != tt.want {
				t.Errorf("Has(%v, %q) = %v, want %v", tt.resource, tt.scope, got, tt.want)
			}
		})
	}
}

// TestCheck: a set is accepted whole or refused at its first bad scope, and a
// refusal says where and why without repeating the scope.
func TestCheck(t *testing.T) {
	t.Parallel()

	for name, tt := range checkCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before := slices.Clone(tt.requested)
			err := audience.Check(tt.resource, tt.requested)

			if !slices.Equal(tt.requested, before) {
				t.Errorf("Check changed its argument: %v, was %v", tt.requested, before)
			}

			requireSameAsNames(t, tt, err)

			if tt.ok {
				if err != nil {
					t.Errorf("Check = %v, want nil", err)
				}

				return
			}

			requireRefusal(t, tt, err)
		})
	}
}

// requireSameAsNames fails unless CheckNames answers as Check did.
func requireSameAsNames(t *testing.T, tt checkCase, err error) {
	t.Helper()

	named := audience.CheckNames(tt.resource, names(tt.requested))

	if (err == nil) != (named == nil) || (err != nil && err.Error() != named.Error()) {
		t.Errorf("Check = %v but CheckNames = %v", err, named)
	}
}

// requireRefusal fails unless err is the ScopeError tt expects, and does not
// repeat the refused scope.
func requireRefusal(t *testing.T, tt checkCase, err error) {
	t.Helper()

	var refusal audience.ScopeError
	if !errors.As(err, &refusal) || refusal.Index != tt.index || refusal.Repeated != tt.repeated {
		t.Fatalf("Check = %#v, want ScopeError{Index: %d, Repeated: %v}", err, tt.index, tt.repeated)
	}

	if bad := string(tt.requested[tt.index]); bad != "" && strings.Contains(err.Error(), bad) {
		t.Errorf("the error %q repeats the scope %q", err, bad)
	}
}

// TestCheckAcceptsEverySingleScopeAtItsOwnResourceOnly: for every scope and
// every resource, a one-scope request is accepted exactly where the resource
// defines it: at the owner, and for a claim at both. It is the cross-resource
// guarantee stated as a property of the whole table.
func TestCheckAcceptsEverySingleScopeAtItsOwnResourceOnly(t *testing.T) {
	t.Parallel()

	table := audience.Select(originProd)

	for _, s := range everyConstant() {
		owner, owned := audience.Owner(s)

		for _, r := range table.Resources() {
			err := audience.Check(r, []scope.Scope{s})

			if accepted, want := err == nil, !owned || r.Kind() == owner; accepted != want {
				t.Errorf("Check(%s, %q) = %v, but the owner is %v (owned %v)", r, s, err, owner, owned)
			}
		}
	}
}

// TestExceedsThirdPartyCeiling: at the Auth resource a client that is not trusted
// may never be given an admin scope, a key scope or a grant scope, and nothing
// else is refused; at the Pages resource nothing is, whatever the name. It is
// tried against every scope of both resources.
func TestExceedsThirdPartyCeiling(t *testing.T) {
	t.Parallel()

	table := audience.Select(originProd)

	for name, tt := range ceilingCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			target := table.App()
			if tt.auth {
				target = table.Auth()
			}

			if got := audience.ExceedsThirdPartyCeiling(target, tt.requested); got != tt.exceeds {
				t.Errorf("ExceedsThirdPartyCeiling(%v, %v) = %v, want %v", target, tt.requested, got, tt.exceeds)
			}
		})
	}

	if audience.ExceedsThirdPartyCeiling(audience.Resource{}, scopes("key:read")) {
		t.Error("the zero resource has a ceiling")
	}
}

// TestCeilingNamesEveryAdminKeyAndGrantScope: the ceiling is exactly the admin
// scopes, the key scopes and the grant scopes of the Auth resource, found from the
// scope package and not from a list written here, so a new admin scope is
// covered.
func TestCeilingNamesEveryAdminKeyAndGrantScope(t *testing.T) {
	t.Parallel()

	target := audience.Select(originProd).Auth()

	for _, s := range audience.Own(target) {
		name := string(s)
		want := scope.IsAdmin(s) || strings.HasPrefix(name, "key:") || strings.HasPrefix(name, "grant:")

		if got := audience.ExceedsThirdPartyCeiling(target, []scope.Scope{s}); got != want {
			t.Errorf("ExceedsThirdPartyCeiling(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestErrMessages(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  audience.ScopeError
		want string
	}{
		"not defined": {audience.ScopeError{Index: 3, Repeated: false}, "scope 3 is not defined by the resource"},
		"repeated":    {audience.ScopeError{Index: 0, Repeated: true}, "scope 0 repeats an earlier scope"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
