//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package input_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
)

func scimDescriptionSpec() textSpec {
	return textSpec{max: input.MaxSCIMDescriptionBytes, runes: false, allowEmpty: false, identifying: true}
}

func parseSCIMDescription(raw string) (string, error) {
	return strAdapter(input.ParseSCIMDescription, input.SCIMDescription.String)(raw)
}

func TestParseSCIMDescription(t *testing.T) {
	t.Parallel()
	runStringTable(t, textCases(scimDescriptionSpec()), parseSCIMDescription, input.CodeInvalidSCIMDescription)
}

func FuzzParseSCIMDescription(f *testing.F) {
	fuzzString(f, seedsOf(textCases(scimDescriptionSpec())), input.ParseSCIMDescription, input.SCIMDescription.String,
		input.CodeInvalidSCIMDescription, textOracle(scimDescriptionSpec()))
}

func TestSCIMDescriptionStatesItsBound(t *testing.T) {
	t.Parallel()

	_, err := input.ParseSCIMDescription("\x00")
	requireMentions(t, descriptionOf(t, err, input.CodeInvalidSCIMDescription), input.MaxSCIMDescriptionBytes)

	if got := (input.SCIMDescription{}).String(); got != "" {
		t.Errorf("zero description = %q, want empty", got)
	}
}

// TestParseSCIMScope: no organization is everything, an organization must be an id, and a malformed one is refused
// with the id's own code rather than read as everything.
func TestParseSCIMScope(t *testing.T) {
	t.Parallel()

	const org = "0194f3a2-7b1c-7d3e-9a4b-123456789abc"

	empty, upper := "", strings.ToUpper(org)
	valid, trailing := org, org+"\n"

	tests := map[string]struct {
		in       *string
		wantOrg  string
		wantCode string
	}{
		"absent is everything": {nil, "", ""},
		"an organization id":   {&valid, org, ""},
		"an empty string":      {&empty, "", input.CodeInvalidID},
		"an upper-case id":     {&upper, "", input.CodeInvalidID},
		"an id and a newline":  {&trailing, "", input.CodeInvalidID},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := input.ParseSCIMScope(tt.in)
			if tt.wantCode != "" {
				requireRefusal(t, err, tt.wantCode)

				return
			}

			if err != nil {
				t.Fatalf("refused: %v", err)
			}

			id, limited := got.Org()
			if limited != (tt.wantOrg != "") || id.String() != tt.wantOrg {
				t.Errorf("Org() = %q, %v, want %q", id.String(), limited, tt.wantOrg)
			}
		})
	}
}

// TestZeroSCIMScopeIsEverything: forgetting to build a scope can only widen to what an administrator could have
// asked for, never narrow into a hole that reads as "no one".
func TestZeroSCIMScopeIsEverything(t *testing.T) {
	t.Parallel()

	for name, scope := range map[string]input.SCIMScope{"zero": {}, "constructor": input.SCIMEverything()} {
		if _, limited := scope.Org(); limited {
			t.Errorf("%s scope is limited to an organization", name)
		}
	}
}

// scimBaseURLCases is the table of ParseSCIMBaseURL.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func scimBaseURLCases() []parseCase {
	const base = "https://example.com/"

	label64 := strings.Repeat("a", 64)

	return []parseCase{
		// Accepted.
		{"https with a path", "https://scim.example.com/scim/v2", true},
		{"https with no path", "https://scim.example.com", true},
		{"https with a trailing slash", "https://scim.example.com/scim/v2/", true},
		{"https with a port", "https://scim.example.com:8443/scim/v2", true},
		{"https with an encoded path", "https://example.com/%41/b", true},
		{"https with an @ in the path, which is no userinfo", "https://example.com/@x", true},
		{"https for a name that starts like loopback", "https://127.0.0.1.evil.com/scim", true},
		{"IPv4 loopback over http", "http://127.0.0.1/scim/v2", true},
		{"IPv4 loopback over http with a port", "http://127.0.0.1:8080/scim/v2", true},
		{"localhost over http", "http://localhost/scim/v2", true},
		{"localhost over http with a port", "http://localhost:3000", true},
		{"exactly the bound", base + strings.Repeat("a", input.MaxSCIMBaseURLBytes-len(base)), true},

		// Refused: plain http to anything but localhost or 127.0.0.1.
		{"http for a public host", "http://example.com/scim", false},
		{"http for a public host with a port", "http://example.com:8080/scim", false},
		{"http for IPv6 loopback", "http://[::1]/scim", false},
		{"http for a lookalike of loopback", "http://127.0.0.1.evil.com/scim", false},
		{"http for another loopback address", "http://127.0.0.2/scim", false},
		{"http for a short loopback", "http://127.1/scim", false},
		{"http for a one-number loopback", "http://2130706433/scim", false},
		{"http for a subdomain of localhost", "http://a.localhost/scim", false},
		{"http for localhost with a trailing dot", "http://localhost./scim", false},
		{"http for upper-case localhost", "http://LOCALHOST/scim", false},
		{"http for a name under .local", "http://printer.local/scim", false},
		{"http for a private address", "http://10.0.0.1/scim", false},
		{"http localhost, the default port written out", "http://localhost:80/scim", false},

		// Refused: https to a host that is not a public DNS name.
		{"https IPv4 loopback", "https://127.0.0.1/scim", false},
		{"https localhost", "https://localhost/scim", false},
		{"https IPv6 loopback", "https://[::1]/scim", false},
		{"https IPv4 address", "https://192.168.0.1/scim", false},
		{"https IPv4 as a number", "https://2130706433/scim", false},
		{"https one label", "https://intranet/scim", false},
		{"https default port written out", "https://example.com:443/scim", false},
		{"https empty port", "https://example.com:/scim", false},
		{"https port 0", "https://example.com:0/scim", false},
		{"https port 65536", "https://example.com:65536/scim", false},
		{"https trailing dot", "https://example.com./scim", false},
		{"https a label of 64 characters", "https://" + label64 + ".com/scim", false},
		{"https underscore", "https://exa_mple.com/scim", false},
		{"https non-ASCII host", "https://ex\u00e4mple.com/scim", false},
		{"https encoded host", "https://%65xample.com/scim", false},

		// Refused: userinfo.
		{"userinfo", "https://user@example.com/scim", false},
		{"userinfo with a password", "https://user:pw@example.com/scim", false},
		{"empty userinfo", "https://@example.com/scim", false},
		{"userinfo that looks like a host", "https://good.com@evil.com/scim", false},
		{"loopback userinfo that hides a host", "http://127.0.0.1@evil.com/scim", false},
		{"localhost userinfo that hides a host", "http://localhost:80@evil.com/scim", false},
		{"a backslash before an @", "https://good.com\\@evil.com/scim", false},

		// Refused: query and fragment.
		{"a query", "https://example.com/scim?x=1", false},
		{"an empty query", "https://example.com/scim?", false},
		{"a query on a bare host", "https://example.com?x=1", false},
		{"a query on loopback", "http://127.0.0.1/scim?x=1", false},
		{"a fragment", "https://example.com/scim#f", false},
		{"an empty fragment", "https://example.com/scim#", false},
		{"a fragment that looks like userinfo", "https://evil.com#@good.com", false},
		{"a query and a fragment", "https://example.com/scim?a=1#f", false},

		// Refused: other schemes and shapes.
		{"ftp", "ftp://example.com/scim", false},
		{"file", "file:///etc/passwd", false},
		{"javascript", "javascript:alert(1)", false},
		{"a custom scheme", "myapp://example.com/scim", false},
		{"ws", "ws://localhost/scim", false},
		{"a scheme only", "https://", false},
		{"an empty host", "https:///scim", false},
		{"an opaque https", "https:example.com/scim", false},
		{"no scheme", "example.com/scim", false},
		{"a scheme-relative URL", "//example.com/scim", false},
		{"a bare path", "/scim", false},
		{"empty", "", false},
		{"an upper-case scheme", "HTTPS://example.com/scim", false},
		{"an upper-case host", "https://EXAMPLE.com/scim", false},
		{"a backslash for a slash", "https://example.com\\scim", false},

		// Refused: characters that are never in a URL.
		{"a leading space", " https://example.com/scim", false},
		{"a trailing space", "https://example.com/scim ", false},
		{"a space in the path", "https://example.com/a b", false},
		{"a tab", "https://example.com/a\tb", false},
		{"a trailing newline", "https://example.com/scim\n", false},
		{"NUL at the end", "https://example.com/scim\x00", false},
		{"DEL", "https://example.com/a\x7fb", false},
		{"a non-ASCII letter in the path", "https://example.com/caf\u00e9", false},
		{"invalid UTF-8", "https://example.com/a\xffb", false},

		// Size.
		{"one over the bound", base + strings.Repeat("a", input.MaxSCIMBaseURLBytes-len(base)+1), false},
		{"a megabyte of path", base + strings.Repeat("a", 1<<20), false},
	}
}

func TestParseSCIMBaseURL(t *testing.T) {
	t.Parallel()

	runStringTable(t, scimBaseURLCases(), strAdapter(input.ParseSCIMBaseURL, input.SCIMBaseURL.String),
		input.CodeInvalidSCIMBaseURL)
}

func FuzzParseSCIMBaseURL(f *testing.F) {
	fuzzInvariants(f, seedsOf(scimBaseURLCases()), input.ParseSCIMBaseURL, input.SCIMBaseURL.String,
		input.CodeInvalidSCIMBaseURL, requireSafeSCIMBaseURL)
}

// requireSafeSCIMBaseURL states what is true of every accepted base URL: it is canonical, carries nothing that
// could redirect the signed token to another host, and is https unless it names this machine.
func requireSafeSCIMBaseURL(t *testing.T, raw string) {
	t.Helper()

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("%q does not parse: %v", raw, err)
	}

	local := u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")

	requireNoFlaws(t, raw,
		flaw{u.String() != raw, "is not the canonical spelling"},
		flaw{u.Scheme != "https" && !local, "is neither https nor local"},
		flaw{u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery, "has userinfo, a query or a fragment"},
		flaw{strings.ContainsAny(raw, "#?\\ "), "has a fragment, query, backslash or space"},
		flaw{len(raw) > input.MaxSCIMBaseURLBytes, "is over the bound"},
	)
}

// TestSCIMBaseURLOrigin: the origin is the audience a token is made for, so it carries the scheme, host and port
// and never the path.
func TestSCIMBaseURLOrigin(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"https://scim.example.com/scim/v2":  "https://scim.example.com",
		"https://scim.example.com":          "https://scim.example.com",
		"https://scim.example.com:8443/a/b": "https://scim.example.com:8443",
		"http://localhost:3000/scim":        "http://localhost:3000",
		"http://127.0.0.1/scim/v2/":         "http://127.0.0.1",
	}

	for raw, want := range tests {
		parsed, err := input.ParseSCIMBaseURL(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}

		if got := parsed.Origin(); got != want {
			t.Errorf("Origin(%q) = %q, want %q", raw, got, want)
		}
	}
}
