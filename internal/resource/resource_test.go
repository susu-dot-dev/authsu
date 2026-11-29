package resource_test

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/resource"
)

// TestSelect: the development table is chosen only for a true
// http://localhost origin; every other value gets the production table. The
// lookalikes are the ones config.ParseOrigin is tested with.
func TestSelect(t *testing.T) {
	t.Parallel()

	tests := selectCases()

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			table := resource.Select(tt.origin)
			if table.Development() != tt.wantDevelopment {
				t.Fatalf("Development = %v, want %v", table.Development(), tt.wantDevelopment)
			}

			wantURLs, others := tableURLs(tt.wantDevelopment)

			entries := table.Entries()
			if got := entryURLs(entries); !slices.Equal(got, wantURLs) {
				t.Errorf("entries = %+v, want the resource, the login resource, then the Pages resource at %q",
					entries, wantURLs)
			}

			// A table never lists the other table's resources.
			for _, other := range others {
				if _, found := table.Lookup(other); found {
					t.Errorf("the table also knows %q", other)
				}
			}
		})
	}
}

// tableURLs are the URLs of a table in its order (the MCP resource, the login
// resource, the Pages MCP resource), and those of the other table.
func tableURLs(development bool) ([]string, []string) {
	production := []string{resource.ProductionURL, resource.ProductionLoginURL, resource.ProductionPagesURL}
	local := []string{resource.DevelopmentURL, resource.DevelopmentLoginURL, resource.DevelopmentPagesURL}

	if development {
		return local, production
	}

	return production, local
}

// entryURLs are the URLs of entries, in order.
func entryURLs(entries []resource.Entry) []string {
	urls := make([]string, 0, len(entries))
	for _, e := range entries {
		urls = append(urls, e.URL)
	}

	return urls
}

// TestTablesAreWellFormed: in both tables every URL parses as an absolute URL
// with a host and no more than a scheme, host and path; names are set; scopes
// are unique and follow the "resource:action" grammar of internal/scope; and
// the defaults are a subset of the scopes.
func TestTablesAreWellFormed(t *testing.T) {
	t.Parallel()

	// "resource:action": lower-case ASCII words, underscores between words.
	grammar := regexp.MustCompile(`^[a-z]+(_[a-z]+)*:[a-z]+(_[a-z]+)*$`)

	for name, table := range bothTables() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			entries := table.Entries()
			if len(entries) == 0 {
				t.Fatal("no resources")
			}

			urls := map[string]bool{}

			for _, e := range entries {
				checkURL(t, e)
				checkScopes(t, e, grammar)
				checkDefaults(t, e)

				if urls[e.URL] {
					t.Errorf("URL %q is listed twice", e.URL)
				}

				urls[e.URL] = true

				// Lookup finds each by its exact URL.
				got, found := table.Lookup(e.URL)
				if !found || got.URL != e.URL || got.Name != e.Name {
					t.Errorf("Lookup(%q) = %+v, %v", e.URL, got, found)
				}
			}
		})
	}
}

// TestTheTablesAreTheSameResource: development differs from production in the
// URLs alone, so what a developer sees is what production does.
func TestTheTablesAreTheSameResource(t *testing.T) {
	t.Parallel()

	prod := resource.Select(originProd).Entries()
	dev := resource.Select(originLocal).Entries()

	if len(prod) != 3 || len(dev) != 3 {
		t.Fatalf("prod %d entries, dev %d", len(prod), len(dev))
	}

	wantURLs := []string{
		"https://auth.susu.dev/mcp", "http://localhost:8788/mcp", "https://app.susu.dev", "http://localhost:9894",
		"https://app.susu.dev/mcp", "http://localhost:9894/mcp",
	}
	if got := []string{prod[0].URL, dev[0].URL, prod[1].URL, dev[1].URL, prod[2].URL, dev[2].URL}; !slices.Equal(
		got, wantURLs) {
		t.Errorf("urls = %q, want %q", got, wantURLs)
	}

	if resource.DevelopmentPort != 8788 {
		t.Errorf("DevelopmentPort = %d", resource.DevelopmentPort)
	}

	for i := range prod {
		dev[i].URL = prod[i].URL
		if !sameEntry(prod[i], dev[i]) {
			t.Errorf("tables differ beyond the URL: %+v and %+v", prod[i], dev[i])
		}
	}
}

// TestTheThreeResources: the MCP resource defines the two mcp scopes for anyone,
// the login resource is first-party and defines only profile and authsu's names,
// and the Pages MCP resource is a third-party resource with the two mcp scopes
// (so its consent names an agent).
func TestTheThreeResources(t *testing.T) {
	t.Parallel()

	entries := resource.Select(originProd).Entries()

	if !slices.Equal(entries[0].Scopes, []string{scopeRead, scopeWrite}) || entries[0].FirstParty {
		t.Errorf("the MCP resource = %+v", entries[0])
	}

	login := entries[1]
	if !login.FirstParty || !slices.Equal(login.Scopes, wantLoginScopes()) ||
		!slices.Equal(login.Defaults, []string{resource.ScopeProfile}) || login.HasScope(scopeRead) {
		t.Errorf("the login resource = %+v", login)
	}

	want := resource.Entry{
		Name: "Susu Pages MCP", URL: resource.ProductionPagesURL, Scopes: []string{scopeRead, scopeWrite},
		Defaults: []string{scopeRead, scopeWrite}, FirstParty: false,
	}
	if pages := entries[2]; !sameEntry(pages, want) {
		t.Errorf("the Pages MCP resource = %+v, want %+v", pages, want)
	}
}

// TestLoginScopes: the login resource defines profile and exactly the fixed
// authsu scopes, and defaults to profile alone so that asking for nothing never
// widens.
func TestLoginScopes(t *testing.T) {
	t.Parallel()

	for name, table := range bothTables() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			login, found := table.Login()
			if !found || !login.FirstParty || !slices.Equal(login.Scopes, wantLoginScopes()) {
				t.Fatalf("Login = %+v, %v", login, found)
			}

			if !slices.Equal(login.Defaults, []string{resource.ScopeProfile}) {
				t.Errorf("defaults = %v, want profile alone", login.Defaults)
			}

			for _, authsu := range wantLoginScopes()[1:] {
				if !login.HasScope(authsu) {
					t.Errorf("the login resource does not define %q", authsu)
				}
			}
		})
	}
}

// TestOnlyTheLoginResourceDefinesAuthsuScopes: no other resource defines any of
// authsu's scopes, and AuthsuScopes is empty and not nil for it.
func TestOnlyTheLoginResourceDefinesAuthsuScopes(t *testing.T) {
	t.Parallel()

	for name, table := range bothTables() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			for _, other := range table.Entries() {
				if other.FirstParty {
					continue
				}

				if got := other.AuthsuScopes(); len(got) != 0 || got == nil {
					t.Errorf("%s: AuthsuScopes = %#v, want none and not nil", other.URL, got)
				}

				for _, authsu := range wantLoginScopes()[1:] {
					if other.HasScope(authsu) {
						t.Errorf("%s defines the authsu scope %q", other.URL, authsu)
					}
				}
			}
		})
	}
}

// TestLoginIsACopyAndTheZeroTableHasNone: what Login returns is a copy, and a
// table with no entries has no login resource, so nothing is allowlisted.
func TestLoginIsACopyAndTheZeroTableHasNone(t *testing.T) {
	t.Parallel()

	table := resource.Select(originProd)

	login, _ := table.Login()
	login.Scopes[0] = scopeEvil
	login.Scopes = append(login.Scopes[:1], scopeEvil)

	again, _ := table.Login()
	if !slices.Equal(again.Scopes, wantLoginScopes()) {
		t.Errorf("the table was changed through a copy: %v", again.Scopes)
	}

	changed := resource.LoginAuthsuScopes()
	changed[0] = scopeEvil

	if resource.LoginAuthsuScopes()[0] == scopeEvil {
		t.Error("LoginAuthsuScopes returns the table's own slice")
	}

	if got, found := (resource.Table{}).Login(); found || got.URL != "" {
		t.Errorf("the zero table's Login = %+v, %v", got, found)
	}
}

// sameEntry reports whether two entries are equal.
func sameEntry(a, b resource.Entry) bool {
	return a.URL == b.URL && a.Name == b.Name && slices.Equal(a.Scopes, b.Scopes) &&
		slices.Equal(a.Defaults, b.Defaults) && a.FirstParty == b.FirstParty
}

// TestTrusted: a client is trusted by the exact client_id of its table and no
// other spelling, in the table of its deployment only, and the zero table
// trusts nobody.
func TestTrusted(t *testing.T) {
	t.Parallel()

	for name, want := range trustedCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			id := want.id

			if got := resource.Select(originProd).Trusted(id); got != want.production {
				t.Errorf("production: Trusted(%q) = %v, want %v", id, got, want.production)
			}

			if got := resource.Select(originLocalPort).Trusted(id); got != want.development {
				t.Errorf("development: Trusted(%q) = %v, want %v", id, got, want.development)
			}

			if (resource.Table{}).Trusted(id) {
				t.Errorf("the zero table trusts %q", id)
			}
		})
	}
}

// TestLookupIsExact: only the exact URL is a resource. A client that writes it
// another way is a client that has not named the resource, so it is refused
// rather than corrected.
func TestLookupIsExact(t *testing.T) {
	t.Parallel()

	tests := lookupCases()

	table := resource.Select(originProd)

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, found := table.Lookup(tt.url)
			if found != tt.found {
				t.Fatalf("found = %v, want %v", found, tt.found)
			}

			if !found && (got.URL != "" || got.Scopes != nil || got.Defaults != nil) {
				t.Errorf("a miss returned %+v", got)
			}
		})
	}
}

// TestLookupInOtherTables: the development table knows only its own URL, and
// the zero table none.
func TestLookupInOtherTables(t *testing.T) {
	t.Parallel()

	dev := resource.Select(originLocal)
	zero := resource.Table{}

	tests := []struct {
		name string
		got  func() bool
		want bool
	}{
		{"development knows its URL", func() bool { _, found := dev.Lookup(resource.DevelopmentURL); return found }, true},
		{"development does not know the production URL", func() bool {
			_, found := dev.Lookup(resource.ProductionURL)

			return found
		}, false},
		{"the zero table knows no resource", func() bool {
			_, found := zero.Lookup(resource.ProductionURL)

			return found
		}, false},
		{"the zero table is production", zero.Development, false},
		{"the zero table has no entries", func() bool { return len(zero.Entries()) != 0 }, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.got(); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// TestHasScope: a scope is exactly one of the resource's, nothing near it.
func TestHasScope(t *testing.T) {
	t.Parallel()

	entry, found := resource.Select(originProd).Lookup(resource.ProductionURL)
	if !found {
		t.Fatal("no resource")
	}

	tests := hasScopeCases()

	for scope, want := range tests {
		// %q keeps an empty scope and one with a space at either end readable.
		t.Run(fmt.Sprintf("%q", scope), func(t *testing.T) {
			t.Parallel()

			if got := entry.HasScope(scope); got != want {
				t.Errorf("HasScope(%q) = %v, want %v", scope, got, want)
			}
		})
	}
}

// TestTablesAreIsolatedCopies: what a caller gets is a copy, so changing it
// cannot change the resource another request sees.
func TestTablesAreIsolatedCopies(t *testing.T) {
	t.Parallel()

	table := resource.Select(originProd)

	entries := table.Entries()
	entries[0].URL = "https://evil.example/mcp"
	entries[0].Scopes[0] = scopeEvil
	entries[0].Defaults[0] = scopeEvil

	looked, found := table.Lookup(resource.ProductionURL)
	if !found {
		t.Fatal("the resource is gone")
	}

	looked.Scopes[0] = scopeEvil
	looked.Defaults[1] = scopeEvil

	fresh := table.Entries()[0]
	if fresh.URL != resource.ProductionURL ||
		!slices.Equal(fresh.Scopes, []string{scopeRead, scopeWrite}) ||
		!slices.Equal(fresh.Defaults, []string{scopeRead, scopeWrite}) {
		t.Errorf("the table was changed through a copy: %+v", fresh)
	}

	if _, found := table.Lookup("https://evil.example/mcp"); found {
		t.Error("a URL written to a copy became a resource")
	}
}

// TestAllowsLocalHTTP: only the development table, and only http://localhost,
// on any port, allows a plain-http client URL.
func TestAllowsLocalHTTP(t *testing.T) {
	t.Parallel()

	tests := localCases()

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			parsed, err := url.Parse(tt.url)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			if got := resource.Select(originLocalPort).AllowsLocalHTTP(parsed); got != tt.development {
				t.Errorf("development: AllowsLocalHTTP = %v, want %v", got, tt.development)
			}

			if got := resource.Select(originProd).AllowsLocalHTTP(parsed); got != tt.production {
				t.Errorf("production: AllowsLocalHTTP = %v, want %v", got, tt.production)
			}

			if got := (resource.Table{}).AllowsLocalHTTP(parsed); got != tt.production {
				t.Errorf("zero table: AllowsLocalHTTP = %v, want %v", got, tt.production)
			}
		})
	}
}
