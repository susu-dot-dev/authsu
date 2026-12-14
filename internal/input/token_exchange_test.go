//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package input_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

func TestParseClientSecret(t *testing.T) {
	t.Parallel()

	valid := strings.Repeat("Ab-_9", 8) + "xyz"

	runStringTable(t, []parseCase{
		{"generated, 43 characters", valid, true},
		{"the shortest, 32", strings.Repeat("a", input.MinClientSecretBytes), true},
		{"the longest, 256", strings.Repeat("a", input.MaxClientSecretBytes), true},
		{"standard base64 with padding", strings.Repeat("a+/", 14) + "==", true},
		{"punctuation", strings.Repeat("!~", 20), true},
		{"one short", strings.Repeat("a", input.MinClientSecretBytes-1), false},
		{"one long", strings.Repeat("a", input.MaxClientSecretBytes+1), false},
		{"empty", "", false},
		{"a space inside", strings.Repeat("a", 20) + " " + strings.Repeat("a", 20), false},
		{"a leading space", " " + valid, false},
		{"a trailing space", valid + " ", false},
		{"a trailing newline", valid + "\n", false},
		{"a tab", valid + "\t", false},
		{"NUL", valid + "\x00", false},
		{"DEL", valid + "\x7f", false},
		{"non-ASCII", valid + "é", false},
		{"a megabyte", strings.Repeat("a", 1<<20), false},
	}, strAdapter(input.ParseClientSecret, input.ClientSecret.String), input.CodeInvalidClientSecret)
}

func FuzzParseClientSecret(f *testing.F) {
	fuzzString(f, []string{strings.Repeat("a", 32), "", strings.Repeat("a", 31), strings.Repeat("a", 257), "a b"},
		input.ParseClientSecret, input.ClientSecret.String, input.CodeInvalidClientSecret,
		func(s string) bool {
			if len(s) < 32 || len(s) > 256 {
				return false
			}

			for i := range len(s) {
				if s[i] <= 0x20 || s[i] >= 0x7f {
					return false
				}
			}

			return true
		})
}

func TestParseExchangeAudience(t *testing.T) {
	t.Parallel()

	rows := []tableCase{
		{"the production auth audience", prodAuth, true, false},
		{"the development auth audience", devAuth, false, true},
		same("the production app audience", prodApp, false),
		same("the development app audience", devApp, false),
		same("the production app's MCP endpoint", prodMCP, false),
		same("the development app's MCP endpoint", devMCP, false),
		same("a bare host", "auth.susu.dev", false),
		same("the old bare app host", "app.susu.dev", false),
		same("a trailing slash", prodAuth+"/", false),
		same("the auth MCP endpoint, never the audience issued", prodAuth+"/mcp", false),
		same("upper case", "HTTPS://AUTH.SUSU.DEV", false),
		same("a trailing dot", prodAuth+".", false),
		same("a trailing space", prodAuth+" ", false),
		same("a port", prodAuth+":443", false),
		same("empty", "", false),
		same("another host", "https://evil.example", false),
	}

	adapt := func(table audience.Table) func(string) (string, error) {
		return strAdapter(withTable(input.ParseExchangeAudience, table),
			func(a input.ExchangeAudience) string { return a.Resource().String() })
	}

	t.Run("production", func(t *testing.T) {
		t.Parallel()
		runStringTable(t, casesFor(rows, false), adapt(productionTable()), input.CodeInvalidExchangeAudience)
	})

	t.Run("development", func(t *testing.T) {
		t.Parallel()
		runStringTable(t, casesFor(rows, true), adapt(developmentTable()), input.CodeInvalidExchangeAudience)
	})

	t.Run("the zero table", func(t *testing.T) {
		t.Parallel()

		_, err := input.ParseExchangeAudience(prodAuth, audience.Table{})
		requireRefusal(t, err, input.CodeInvalidExchangeAudience)
	})
}

func FuzzParseExchangeAudience(f *testing.F) {
	for _, seed := range []string{prodAuth, prodApp, devAuth, "", prodAuth + "."} {
		f.Add(seed, false)
		f.Add(seed, true)
	}

	_, probe := input.ParseExchangeAudience("\x00", productionTable())
	description := probeDescription(probe)

	f.Fuzz(func(t *testing.T, raw string, development bool) {
		table, want := productionTable(), prodAuth
		if development {
			table, want = developmentTable(), devAuth
		}

		got, err := input.ParseExchangeAudience(raw, table)
		if err != nil {
			if raw == want {
				t.Fatalf("refused the table's own audience: %v", err)
			}

			requireFixedRefusal(t, err, input.CodeInvalidExchangeAudience, description)

			return
		}

		if raw != want || got.Resource().String() != raw {
			t.Fatalf("accepted %q, the table's is %q", raw, want)
		}
	})
}

// exchangeAudience is the audience the scope tests parse against: the production
// Auth resource.
func exchangeAudience() input.ExchangeAudience {
	target, err := input.ParseExchangeAudience(prodAuth, productionTable())
	if err != nil {
		panic(err)
	}

	return target
}

// exchangeAllowed is the allow-list the scope tests parse against.
func exchangeAllowed() []scope.Scope {
	return []scope.Scope{scope.OrgRead, scope.DirectoryRead}
}

// exchangeScopesAdapter parses a present scope against allowed and returns its text.
func exchangeScopesAdapter(allowed []scope.Scope) func(string) (string, error) {
	return func(raw string) (string, error) {
		got, err := input.ParseExchangeScopes(raw, true, exchangeAudience(), allowed)

		return got.String(), err
	}
}

func TestParseExchangeScopes(t *testing.T) {
	t.Parallel()

	runStringTable(t, []parseCase{
		{"one", "org:read", true},
		{"two, in the order asked", "directory:read org:read", true},
		{"the claims, which are not allowed", "profile", false},
		{"the claims with a good one", "org:read email", false},
		{"empty", "", false},
		{"an app scope", "pages:read", false},
		{"an app scope with a good one", "org:read pages:read", false},
		{"an auth scope not allowed", "agent:create", false},
		{"an admin scope", "user:read", false},
		{"unknown", "bogus", false},
		{"a bundle", "default:user", false},
		{"openid", "openid", false},
		{"offline_access", "offline_access", false},
		{"a repeat", strings.Repeat("org:read ", 2)[:17], false},
		{"a double space", "org:read" + "  " + "directory:read", false},
		{"a leading space", " org:read", false},
		{"a trailing space", "org:read ", false},
		{"a comma", "org:read,directory:read", false},
		{"a newline", "org:read\ndirectory:read", false},
		{"too long", strings.Repeat("org:read ", 40) + "org:read", false},
		{"upper case", "ORG:READ", false},
	}, exchangeScopesAdapter(exchangeAllowed()), input.CodeInvalidExchangeScope)
}

func TestParseExchangeScopesAbsent(t *testing.T) {
	t.Parallel()

	got, err := input.ParseExchangeScopes("", false, exchangeAudience(), exchangeAllowed())
	if err != nil || got.String() != "org:read directory:read" ||
		!slices.Equal(got.Names(), []string{"org:read", "directory:read"}) {
		t.Errorf("got %q, %v", got.String(), err)
	}

	// Names is a copy.
	got.Names()[0] = "evil"

	if got.Names()[0] != "org:read" {
		t.Error("Names shares storage")
	}
}

func TestParseExchangeScopesCount(t *testing.T) {
	t.Parallel()

	// Scopes of the Auth resource with the shortest names: 17 of them are within
	// 256 bytes, so only the count can refuse the list.
	short := []scope.Scope{
		scope.Profile, scope.Email, scope.OrgRead, scope.KeyRead, scope.KeyCreate,
		scope.KeyUpdate, scope.KeyRevoke, scope.AgentRead, scope.AgentCreate, scope.AgentUpdate,
		scope.AgentRevoke, scope.GrantRead, scope.GrantRevoke, scope.OrgUpdate, scope.UserRead,
		scope.UserRevoke, scope.MemberRead,
	}

	names := make([]string, len(short))
	for i, name := range short {
		names[i] = string(name)
	}

	raw := strings.Join(names, " ")
	if len(short) <= input.MaxExchangeScopeEntries || len(raw) > input.MaxExchangeScopeBytes {
		t.Fatalf("fixture: %d names in %d bytes does not isolate the count", len(short), len(raw))
	}

	_, err := input.ParseExchangeScopes(raw, true, exchangeAudience(), short)
	requireRefusal(t, err, input.CodeInvalidExchangeScope)

	// One fewer is within it.
	_, err = input.ParseExchangeScopes(
		strings.Join(names[:input.MaxExchangeScopeEntries], " "), true, exchangeAudience(), short)
	if err != nil {
		t.Errorf("%d names refused: %v", input.MaxExchangeScopeEntries, err)
	}
}
