//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package audience_test

import (
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// TestAppScopeTables pins the three ways of making an AppScopes that need no
// text: the empty list, and every scope the App resource owns.
func TestAppScopeTables(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		got  audience.AppScopes
		want []string
		json string
	}{
		{"none", audience.NoAppScopes(), []string{}, `[]`},
		{"the zero value", audience.AppScopes{}, []string{}, `[]`},
		{"all of them, in the table's order", audience.AllAppScopes(), wantAppOwn(),
			`["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			claim := test.got.Claim()
			if claim == nil || !slices.Equal(claim, test.want) {
				t.Errorf("Claim = %#v, want %#v", claim, test.want)
			}

			if got := test.got.JSON(); got != test.json {
				t.Errorf("JSON = %q, want %q", got, test.json)
			}

			if got := names(test.got.Scopes()); !slices.Equal(got, test.want) || test.got.Scopes() == nil {
				t.Errorf("Scopes = %v, want %v", got, test.want)
			}
		})
	}
}

// TestReadAppScopes holds the lenient read: it never fails, never widens, and
// keeps the names the App resource owns, once each, in the table's order.
func TestReadAppScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		stored string
		want   []string
	}{
		{"every app scope", `["pages:read","pages:write","pages:share","mcp:read","mcp:write"]`, wantAppOwn()},
		{"one", `["mcp:write"]`, []string{"mcp:write"}},
		{"out of order", `["mcp:write","mcp:read","pages:read"]`, []string{"pages:read", "mcp:read", "mcp:write"}},
		{"a repeat", `["pages:share","pages:share"]`, []string{"pages:share"}},
		{"an authsu scope", `["agent:read","pages:read"]`, []string{"pages:read"}},
		{"every authsu scope", `["agent:read","key:read","user:revoke"]`, []string{}},
		{"a bundle", `["default:session"]`, []string{}},
		{"a claim scope", `["profile","email"]`, []string{}},
		{"a protocol word", `["openid","offline_access"]`, []string{}},
		{"an unknown name", `["pages:delete"]`, []string{}},
		{"another case", `["PAGES:READ"]`, []string{}},
		{"padded", `["pages:read "]`, []string{}},
		{"empty list", `[]`, []string{}},
		{"null", `null`, []string{}},
		{"empty text", ``, []string{}},
		{"an object", `{"a":1}`, []string{}},
		{"a string", `"pages:read"`, []string{}},
		{"a number", `1`, []string{}},
		{"mixed types", `["pages:read",1]`, []string{}},
		{"truncated", `["pages:read"`, []string{}},
		{"bare text", `pages:read`, []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := audience.ReadAppScopes(test.stored)

			if claim := got.Claim(); claim == nil || !slices.Equal(claim, test.want) {
				t.Errorf("ReadAppScopes(%q) = %#v, want %#v", test.stored, claim, test.want)
			}

			for _, s := range scopes(wantAppOwn()...) {
				if want := slices.Contains(test.want, string(s)); got.Has(s) != want {
					t.Errorf("Has(%s) = %v, want %v", s, got.Has(s), want)
				}
			}
		})
	}
}

// TestAppScopesNeverNameAnotherResourcesScope holds, for every scope any
// resource defines and every name that is not one, that an AppScopes keeps it
// only if it is a scope the App resource owns.
func TestAppScopesNeverNameAnotherResourcesScope(t *testing.T) {
	t.Parallel()

	for _, s := range everyConstant() {
		t.Run(string(s), func(t *testing.T) {
			t.Parallel()

			stored := `["` + string(s) + `"]`
			got := audience.ReadAppScopes(stored)

			owner, owned := audience.Owner(s)
			want := owned && owner == audience.KindApp

			if got.Has(s) != want || (len(got.Claim()) == 1) != want {
				t.Errorf("ReadAppScopes(%s) = %v, want it to hold the scope: %v", stored, got.Claim(), want)
			}
		})
	}
}

// TestAppScopesRoundTrip holds that the stored form reads back as the same list.
func TestAppScopesRoundTrip(t *testing.T) {
	t.Parallel()

	for _, list := range []audience.AppScopes{
		audience.NoAppScopes(), audience.AllAppScopes(), audience.ReadAppScopes(`["mcp:read"]`),
	} {
		if got := audience.ReadAppScopes(list.JSON()); !slices.Equal(got.Claim(), list.Claim()) {
			t.Errorf("ReadAppScopes(JSON(%v)) = %v", list.Claim(), got.Claim())
		}
	}
}

// TestAppScopesReturnCopies holds that no accessor shares the list's storage, so
// a caller cannot widen a list it was handed.
func TestAppScopesReturnCopies(t *testing.T) {
	t.Parallel()

	list := audience.AllAppScopes()

	list.Claim()[0] = "tampered"
	list.Scopes()[0] = scope.AgentRead

	if got := list.Claim(); got[0] != "pages:read" {
		t.Errorf("Claim shares storage: %v", got)
	}

	if got := list.Scopes(); got[0] != scope.PagesRead {
		t.Errorf("Scopes shares storage: %v", got)
	}

	all := audience.AllAppScopes().Scopes()
	all[0] = scope.AgentRead

	if got := audience.AllAppScopes().Claim(); got[0] != "pages:read" {
		t.Errorf("AllAppScopes shares the table: %v", got)
	}
}
