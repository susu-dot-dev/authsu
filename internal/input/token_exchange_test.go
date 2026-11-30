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

	runStringTable(t, []parseCase{
		{"the auth audience", audience.AuthHost, true},
		{"the app audience", audience.AppHost, false},
		{"a url", "https://" + audience.AuthHost, false},
		{"upper case", "AUTH.SUSU.DEV", false},
		{"a trailing dot", audience.AuthHost + ".", false},
		{"a trailing space", audience.AuthHost + " ", false},
		{"a port", audience.AuthHost + ":443", false},
		{"empty", "", false},
		{"another host", "evil.example", false},
	}, strAdapter(input.ParseExchangeAudience, func(a input.ExchangeAudience) string { return a.Resource().String() }),
		input.CodeInvalidExchangeAudience)
}

func FuzzParseExchangeAudience(f *testing.F) {
	fuzzString(f, []string{audience.AuthHost, audience.AppHost, "", audience.AuthHost + "."},
		input.ParseExchangeAudience, func(a input.ExchangeAudience) string { return a.Resource().String() },
		input.CodeInvalidExchangeAudience, func(s string) bool { return s == audience.AuthHost })
}

// exchangeAllowed is the allow-list the scope tests parse against.
func exchangeAllowed() []scope.Scope {
	return []scope.Scope{scope.Profile, scope.Email, scope.OrgRead, scope.DirectoryRead}
}

// exchangeScopesAdapter parses a present scope against allowed and returns its text.
func exchangeScopesAdapter(allowed []scope.Scope) func(string) (string, error) {
	return func(raw string) (string, error) {
		got, err := input.ParseExchangeScopes(raw, true, allowed)

		return got.String(), err
	}
}

func TestParseExchangeScopes(t *testing.T) {
	t.Parallel()

	runStringTable(t, []parseCase{
		{"one", "org:read", true},
		{"two, in the order asked", "directory:read profile", true},
		{"all four", "profile email org:read directory:read", true},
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
		{"a double space", "org:read" + "  " + "email", false},
		{"a leading space", " org:read", false},
		{"a trailing space", "org:read ", false},
		{"a comma", "org:read,email", false},
		{"a newline", "org:read\nemail", false},
		{"too long", strings.Repeat("org:read ", 40) + "org:read", false},
		{"upper case", "ORG:READ", false},
	}, exchangeScopesAdapter(exchangeAllowed()), input.CodeInvalidExchangeScope)
}

func TestParseExchangeScopesAbsent(t *testing.T) {
	t.Parallel()

	got, err := input.ParseExchangeScopes("", false, exchangeAllowed())
	if err != nil || got.String() != "profile email org:read directory:read" ||
		!slices.Equal(got.Names(), []string{"profile", "email", "org:read", "directory:read"}) {
		t.Errorf("got %q, %v", got.String(), err)
	}

	// Names is a copy.
	got.Names()[0] = "evil"

	if got.Names()[0] != "profile" {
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

	_, err := input.ParseExchangeScopes(raw, true, short)
	requireRefusal(t, err, input.CodeInvalidExchangeScope)

	// One fewer is within it.
	_, err = input.ParseExchangeScopes(strings.Join(names[:input.MaxExchangeScopeEntries], " "), true, short)
	if err != nil {
		t.Errorf("%d names refused: %v", input.MaxExchangeScopeEntries, err)
	}
}
