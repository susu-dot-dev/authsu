//nolint:goconst,funlen,cyclop,prealloc,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package input_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// appScopeListCase is a list a client might send and whether it is accepted.
type appScopeListCase struct {
	name string
	in   []string
	ok   bool
}

// appScopeNames are the names the App resource owns, spelled out here and not
// derived from the package under test.
func appScopeNames() []string {
	return []string{"pages:read", "pages:write", "pages:share", "mcp:read", "mcp:write"}
}

// appScopeListCases are the lists ParseAppScopeList is held to.
func appScopeListCases() []appScopeListCase {
	tooMany := make([]string, input.MaxAppScopeEntries+1)
	for i := range tooMany {
		tooMany[i] = "pages:read"
	}

	atBound := slices.Repeat([]string{"pages:read"}, input.MaxAppScopeEntries)

	cases := []appScopeListCase{
		{"nil is the empty list", nil, true},
		{"empty list", []string{}, true},
		{"one scope", []string{"pages:read"}, true},
		{"every app scope", appScopeNames(), true},
		{"order is kept", []string{"mcp:write", "pages:read"}, true},
		{"reverse of the table's order", []string{"mcp:write", "mcp:read", "pages:share", "pages:write", "pages:read"}, true},
		{"an authsu scope", []string{"agent:read"}, false},
		{"an authsu scope beside an app scope", []string{"pages:read", "agent:read"}, false},
		{"an admin scope", []string{"user:read"}, false},
		{"a bundle", []string{"default:agent"}, false},
		{"the session bundle", []string{"default:session"}, false},
		{"the admin bundle", []string{"default:admin"}, false},
		{"an OpenID Connect word", []string{"openid"}, false},
		{"a claim scope", []string{"profile"}, false},
		{"another claim scope", []string{"email"}, false},
		{"offline access", []string{"offline_access"}, false},
		{"unknown scope of a known resource", []string{"pages:delete"}, false},
		{"unknown resource", []string{"nope:read"}, false},
		{"all is not a name", []string{"all"}, false},
		{"star", []string{"*"}, false},
		{"a wildcard action", []string{"pages:*"}, false},
		{"empty name", []string{""}, false},
		{"known then empty", []string{"pages:read", ""}, false},
		{"unknown after known", []string{"pages:read", "pages:reed"}, false},
		{"capitalised", []string{"Pages:read"}, false},
		{"upper case", []string{"PAGES:READ"}, false},
		{"capitalised action", []string{"pages:Read"}, false},
		{"trailing space", []string{"pages:read "}, false},
		{"leading space", []string{" pages:read"}, false},
		{"a tab", []string{"pages:read\t"}, false},
		{"two names in one string", []string{"pages:read pages:write"}, false},
		{"comma joined", []string{"pages:read,pages:write"}, false},
		{"trailing newline", []string{"pages:read\n"}, false},
		{"NUL after a name", []string{"pages:read\x00"}, false},
		{"NUL only", []string{"\x00"}, false},
		{"NUL inside", []string{"pages:\x00read"}, false},
		{"fullwidth colon", []string{"pages\uff1aread"}, false},
		{"a homoglyph of a letter", []string{"p\u0430ges:read"}, false},
		{"a zero-width space", []string{"pages:\u200bread"}, false},
		{"unicode", []string{"\u30da\u30fc\u30b8:\u8aad\u3080"}, false},
		{"invalid utf8", []string{"pages:\xff"}, false},
		{"repeated scope", []string{"pages:read", "pages:read"}, false},
		{"repeated after others", []string{"pages:read", "mcp:read", "pages:read"}, false},
		{"repeated last", []string{"pages:read", "mcp:read", "mcp:read"}, false},
		{"one over the entry bound", tooMany, false},
		{"the entry bound, all repeats", atBound, false},
		{"huge name", []string{strings.Repeat("a", 1<<20)}, false},
		{"huge list", slices.Repeat([]string{"pages:read"}, 100_000), false},
	}

	// Every scope any resource defines but the App's own is refused.
	for _, s := range scope.Scopes() {
		cases = append(cases, appScopeListCase{"authsu scope " + string(s), []string{string(s)}, false})
	}

	return cases
}

func TestParseAppScopeList(t *testing.T) {
	t.Parallel()

	for _, test := range appScopeListCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := input.ParseAppScopeList(test.in)
			if !test.ok {
				requireRefusal(t, err, input.CodeInvalidAppScopes)

				if claim := got.AppScopes().Claim(); claim == nil || len(claim) != 0 {
					t.Errorf("a refusal returned a non-zero list %v", claim)
				}

				return
			}

			if err != nil {
				t.Fatalf("ParseAppScopeList(%v) refused: %v", test.in, err)
			}

			claim := got.AppScopes().Claim()
			if claim == nil || (len(test.in) > 0 && !slices.Equal(claim, test.in)) || len(claim) != len(test.in) {
				t.Errorf("list = %v, want exactly %v", claim, test.in)
			}
		})
	}
}

// TestParseAppScopeListEntryBound holds the count bound at its edge: the most
// names there can be that are distinct is every app scope, and the bound is
// above it, so the count bound is refused only for a list that must repeat. It
// is checked before the names are, so an oversized list is refused by its length
// alone and does no per-name work.
func TestParseAppScopeListEntryBound(t *testing.T) {
	t.Parallel()

	if input.MaxAppScopeEntries < len(appScopeNames()) {
		t.Errorf("MaxAppScopeEntries %d refuses a list of every app scope (%d)",
			input.MaxAppScopeEntries, len(appScopeNames()))
	}

	// A list of the bound's size whose names are all unknown is refused, and so
	// is one a name over: the same code either way, never anything that reveals
	// which check fired.
	for _, n := range []int{input.MaxAppScopeEntries, input.MaxAppScopeEntries + 1} {
		_, err := input.ParseAppScopeList(slices.Repeat([]string{"nope"}, n))
		requireRefusal(t, err, input.CodeInvalidAppScopes)
	}
}

func TestParseAppScopeListRefusalIsFixedAndDoesNotEchoInput(t *testing.T) {
	t.Parallel()

	_, first := input.ParseAppScopeList([]string{"secret-typo-aaa"})
	_, second := input.ParseAppScopeList([]string{"pages:read", "pages:read"})
	_, third := input.ParseAppScopeList(slices.Repeat([]string{"pages:read"}, input.MaxAppScopeEntries+1))

	want := descriptionOf(t, first, input.CodeInvalidAppScopes)

	for _, err := range []error{second, third} {
		if got := descriptionOf(t, err, input.CodeInvalidAppScopes); got != want {
			t.Errorf("descriptions differ: %q vs %q", got, want)
		}
	}

	if strings.Contains(want, "typo") {
		t.Errorf("the description echoes the input: %q", want)
	}

	requireMentions(t, want, input.MaxAppScopeEntries)
}

func TestParseAppScopeListReturnsACopy(t *testing.T) {
	t.Parallel()

	in := []string{"pages:read"}

	parsed, err := input.ParseAppScopeList(in)
	if err != nil {
		t.Fatal(err)
	}

	in[0] = "mcp:read"

	if got := parsed.AppScopes().Claim(); got[0] != "pages:read" {
		t.Error("the parsed list shares the caller's slice")
	}
}

func TestZeroAppScopeListIsEmpty(t *testing.T) {
	t.Parallel()

	var zero input.AppScopeList

	if got := zero.AppScopes().Claim(); got == nil || len(got) != 0 {
		t.Errorf("zero AppScopeList = %#v, want an empty non-nil list", got)
	}

	if got := zero.AppScopes().JSON(); got != "[]" {
		t.Errorf("zero AppScopeList stores as %q, want []", got)
	}
}

// TestAppScopeListBoundsFitTheSchema reads the migrations: the stored form of
// the most that is accepted must fit the CHECK of the column that holds it, and
// the constant is that CHECK's upper limit.
func TestAppScopeListBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	limits := migrationNumbers(t,
		`ALTER TABLE agents ADD COLUMN app_scopes TEXT .*?length\(cast\(app_scopes AS BLOB\)\) BETWEEN 2 AND (\d+)`)
	if len(limits) != 1 {
		t.Fatalf("%d declarations of agents.app_scopes, want exactly one", len(limits))
	}

	if input.MaxAppScopeListJSONBytes != limits[0] {
		t.Errorf("MaxAppScopeListJSONBytes %d is not the CHECK's %d bytes", input.MaxAppScopeListJSONBytes, limits[0])
	}

	// Every app scope once is the longest list there is, far below the bound.
	parsed, err := input.ParseAppScopeList(appScopeNames())
	if err != nil {
		t.Fatalf("every app scope once was refused: %v", err)
	}

	stored := parsed.AppScopes().JSON()
	if len(stored) > input.MaxAppScopeListJSONBytes/4 {
		t.Errorf("every app scope once is %d bytes, over a quarter of the %d bound: raise the bound deliberately",
			len(stored), input.MaxAppScopeListJSONBytes)
	}

	// Whatever the count bound lets through, if it could be distinct names, fits.
	worst := 0

	for _, name := range audience.OwnOf(audience.KindApp) {
		worst = max(worst, len(name))
	}

	if input.MaxAppScopeEntries*(worst+3)+2 > input.MaxAppScopeListJSONBytes {
		t.Errorf("%d names of %d bytes would not fit the %d byte bound", input.MaxAppScopeEntries, worst,
			input.MaxAppScopeListJSONBytes)
	}
}

// FuzzParseAppScopeList holds the properties of the parser for every input: an
// accepted list is exactly what was written (so it round-trips through its
// stored form), within the bounds, with no repeat and only app scopes, and a
// refusal always carries the type's code.
func FuzzParseAppScopeList(f *testing.F) {
	for _, test := range appScopeListCases() {
		encoded, err := json.Marshal(test.in)
		if err == nil {
			f.Add(string(encoded))
		}
	}

	f.Fuzz(func(t *testing.T, raw string) {
		var names []string

		if json.Unmarshal([]byte(raw), &names) != nil {
			return
		}

		parsed, err := input.ParseAppScopeList(names)
		if err != nil {
			requireRefusal(t, err, input.CodeInvalidAppScopes)

			return
		}

		claim := parsed.AppScopes().Claim()
		if len(names) == 0 && len(claim) == 0 {
			return
		}

		if !slices.Equal(claim, names) || len(claim) > input.MaxAppScopeEntries {
			t.Fatalf("accepted %q but holds %v", names, claim)
		}

		stored := parsed.AppScopes().JSON()
		if len(stored) > input.MaxAppScopeListJSONBytes ||
			!slices.Equal(audience.ReadAppScopes(stored).Claim(), slices.SortedFunc(slices.Values(claim), func(a, b string) int {
				return slices.Index(appScopeNames(), a) - slices.Index(appScopeNames(), b)
			})) {
			t.Fatalf("%q stores as %q, which does not read back", names, stored)
		}
	})
}
