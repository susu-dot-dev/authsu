//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package audience_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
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
		// What encoding/json does with text that is not the plain shape.
		{"a unicode escape of a name is the name", `["pages\u003aread"]`, []string{"pages:read"}},
		{"trailing text", `["pages:read"] x`, []string{}},
		{"a second list after the first", `["pages:read"]["mcp:read"]`, []string{}},
		{"a byte order mark", "\ufeff" + `["pages:read"]`, []string{}},
		{"a nested list", `[["pages:read"]]`, []string{}},
		{"an object with a repeated key", `{"pages:read":1,"pages:read":2}`, []string{}},
		{"an escaped NUL in a name", `["pages:read\u0000"]`, []string{}},
		{"a raw NUL in a name", "[\"pages:read\x00\"]", []string{}},
		{"invalid UTF-8 in a name", "[\"pages:read\xff\"]", []string{}},
		{"surrounding whitespace is JSON's own", " \n[\"pages:read\"]\t", []string{"pages:read"}},
		{"a very long list of one name", `["pages:read"` + strings.Repeat(`,"pages:read"`, 200_000) + `]`,
			[]string{"pages:read"}},
		{"a very long name", `["` + strings.Repeat("a", 1<<20) + `"]`, []string{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := audience.ReadAppScopes(test.stored)

			if claim := got.Claim(); claim == nil || !slices.Equal(claim, test.want) {
				t.Errorf("ReadAppScopes(%q) = %#v, want %#v", test.stored, claim, test.want)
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

			if kept := slices.Contains(got.Claim(), string(s)); kept != want || (len(got.Claim()) == 1) != want {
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

	if got := list.Claim(); got[0] != "pages:read" {
		t.Errorf("Claim shares storage: %v", got)
	}

	if got := audience.AllAppScopes().Claim(); got[0] != "pages:read" {
		t.Errorf("AllAppScopes shares the table: %v", got)
	}
}

// FuzzReadAppScopes holds the properties of ReadAppScopes for every input: it
// never panics, every name it keeps is one the App resource owns, once each and
// in the table's order, and what it wrote is read back as the same list.
func FuzzReadAppScopes(f *testing.F) {
	for _, stored := range []string{
		`["pages:read","mcp:write"]`, `[]`, `null`, ``, `{"a":1}`, `["pages\u003aread"]`, `["pages:read"] x`,
		"\ufeff[\"pages:read\"]", "[\"pages:read\xff\"]", `["agent:read","default:agent","openid"]`,
	} {
		f.Add(stored)
	}

	f.Fuzz(func(t *testing.T, stored string) {
		got := audience.ReadAppScopes(stored).Claim()

		if got == nil {
			t.Fatalf("ReadAppScopes(%q).Claim() is nil", stored)
		}

		// Every kept name is owned by the App resource, once, in the table's order.
		owned := wantAppOwn()
		last := -1

		for _, name := range got {
			at := slices.Index(owned, name)
			if at <= last {
				t.Fatalf("ReadAppScopes(%q) = %v: %q is not an app scope after the one before it", stored, got, name)
			}

			last = at
		}

		again := audience.ReadAppScopes(audience.ReadAppScopes(stored).JSON()).Claim()
		if !slices.Equal(again, got) {
			t.Fatalf("ReadAppScopes(%q) = %v, but its stored form reads back as %v", stored, got, again)
		}
	})
}

// TestNewAppScopes holds the strict constructor: it keeps exactly what was
// written, in the order written, and refuses the whole list for any name that is
// not an app scope or that repeats (never dropping, trimming or reordering).
func TestNewAppScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []string
		want []string
		ok   bool
	}{
		{"nil", nil, []string{}, true},
		{"empty", []string{}, []string{}, true},
		{"one", []string{"mcp:write"}, []string{"mcp:write"}, true},
		{"every one", wantAppOwn(), wantAppOwn(), true},
		{"the order written is kept", []string{"mcp:write", "pages:read"}, []string{"mcp:write", "pages:read"}, true},
		{"an authsu scope", []string{"agent:read"}, nil, false},
		{"a bundle", []string{"default:agent"}, nil, false},
		{"a claim scope", []string{"profile"}, nil, false},
		{"a protocol word", []string{"openid"}, nil, false},
		{"another case", []string{"Pages:read"}, nil, false},
		{"padded", []string{"pages:read "}, nil, false},
		{"empty name", []string{""}, nil, false},
		{"a repeat", []string{"pages:read", "pages:read"}, nil, false},
		{"a good name then a bad one", []string{"pages:read", "nope"}, nil, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := audience.NewAppScopes(test.in).Get()
			if !test.ok {
				if !errors.Is(err, audience.ErrNotAppScopes) || len(got.Claim()) != 0 {
					t.Errorf("NewAppScopes(%q) = %v, %v; want a refusal and the empty list", test.in, got.Claim(), err)
				}

				return
			}

			if err != nil || !slices.Equal(got.Claim(), test.want) {
				t.Errorf("NewAppScopes(%q) = %v, %v; want %v", test.in, got.Claim(), err, test.want)
			}
		})
	}

	// The list is a copy of the input.
	in := []string{"pages:read"}

	got, err := audience.NewAppScopes(in).Get()
	if err != nil {
		t.Fatal(err)
	}

	in[0] = "mcp:read"

	if got.Claim()[0] != "pages:read" {
		t.Error("NewAppScopes shares the caller's slice")
	}
}

// TestAppScopesSubsetOf holds the containment the agent-created-agent rule is
// built on, by literal names.
func TestAppScopesSubsetOf(t *testing.T) {
	t.Parallel()

	of := func(names ...string) audience.AppScopes {
		list, err := audience.NewAppScopes(names).Get()
		if err != nil {
			t.Fatal(err)
		}

		return list
	}

	tests := []struct {
		name string
		list audience.AppScopes
		in   audience.AppScopes
		want bool
	}{
		{"empty in empty", of(), of(), true},
		{"empty in anything", of(), of("pages:read"), true},
		{"the zero value in anything", audience.AppScopes{}, of("pages:read"), true},
		{"something in empty", of("pages:read"), of(), false},
		{"something in the zero value", of("pages:read"), audience.AppScopes{}, false},
		{"equal", of("pages:read", "mcp:read"), of("pages:read", "mcp:read"), true},
		{"equal in another order", of("mcp:read", "pages:read"), of("pages:read", "mcp:read"), true},
		{"strictly inside", of("pages:read"), of("pages:read", "mcp:read"), true},
		{"one outside", of("pages:read", "mcp:write"), of("pages:read", "mcp:read"), false},
		{"disjoint", of("mcp:write"), of("pages:read"), false},
		{"everything in everything", audience.AllAppScopes(), audience.AllAppScopes(), true},
		{"everything in less", audience.AllAppScopes(), of("pages:read"), false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.list.SubsetOf(test.in); got != test.want {
				t.Errorf("%v.SubsetOf(%v) = %v, want %v", test.list.Claim(), test.in.Claim(), got, test.want)
			}
		})
	}
}
