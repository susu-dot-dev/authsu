//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package input_test

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// TestParseClientKeepsWhatFits: an observed value that is displayable text within its bound is kept as it is.
func TestParseClientKeepsWhatFits(t *testing.T) {
	t.Parallel()

	got := input.ParseClient(input.ClientFacts{
		IP: "203.0.113.7", UserAgent: "Mozilla/5.0 (X11) Gecko/20100101", Ray: "8a1b2c3d4e5f-AMS", Country: "NL",
		Detail: map[string]string{"colo": "AMS", "asn": "1136"},
	})

	if got.IP() != "203.0.113.7" || got.UserAgent() != "Mozilla/5.0 (X11) Gecko/20100101" ||
		got.Ray() != "8a1b2c3d4e5f-AMS" || got.Country() != "NL" {
		t.Errorf("client = %q %q %q %q, want every fact as observed", got.IP(), got.UserAgent(), got.Ray(), got.Country())
	}

	// The keys are sorted, so the same facts always give the same JSON.
	if got.Detail() != `{"asn":"1136","colo":"AMS"}` {
		t.Errorf("detail = %q, want the entries as JSON with sorted keys", got.Detail())
	}
}

// TestParseClientDropsWhatIsNotDisplayable: a fact that is empty, not UTF-8, or holds a control character is
// dropped, never rewritten, and the others are kept: an odd header never loses the event.
func TestParseClientDropsWhatIsNotDisplayable(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"empty":                  "",
		"unreported":             "<undefined>",
		"NUL":                    "a\x00b",
		"a newline":              "a\nb",
		"a tab":                  "a\tb",
		"DEL":                    "a\x7fb",
		"a C1 control character": "a\u0085b",
		"invalid UTF-8":          "a\xffb",
		"a lone continuation":    "\x80",
	}

	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := input.ParseClient(input.ClientFacts{
				IP: value, UserAgent: value, Ray: value, Country: value, Detail: map[string]string{"k": value, value: "v"},
			})

			if got.IP() != "" || got.UserAgent() != "" || got.Ray() != "" || got.Country() != "" || got.Detail() != "" {
				t.Errorf("client = %+v, want every fact dropped", got)
			}
		})
	}

	// One bad fact does not cost the others.
	mixed := input.ParseClient(input.ClientFacts{IP: "203.0.113.7", UserAgent: "a\x00b", Country: "NL"})
	if mixed.IP() != "203.0.113.7" || mixed.UserAgent() != "" || mixed.Country() != "NL" {
		t.Errorf("client = %q %q %q, want the good facts kept", mixed.IP(), mixed.UserAgent(), mixed.Country())
	}
}

// TestParseClientBounds: a value at its bound is kept and one over is dropped, except the user agent, which is
// a client's free text and is cut at a character boundary: a cut address or id would be wrong, not shorter.
func TestParseClientBounds(t *testing.T) {
	t.Parallel()

	at := func(n int) string { return strings.Repeat("a", n) }

	tests := []struct {
		name  string
		facts func(string) input.ClientFacts
		read  func(input.Client) string
		limit int
	}{
		{"IP", func(v string) input.ClientFacts { return input.ClientFacts{IP: v} },
			input.Client.IP, input.MaxClientIPBytes},
		{"ray id", func(v string) input.ClientFacts { return input.ClientFacts{Ray: v} },
			input.Client.Ray, input.MaxClientRayBytes},
		{"country", func(v string) input.ClientFacts { return input.ClientFacts{Country: v} },
			input.Client.Country, input.MaxClientCountryBytes},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.read(input.ParseClient(tt.facts(at(tt.limit)))); got != at(tt.limit) {
				t.Errorf("a value of %d bytes = %q, want it kept", tt.limit, got)
			}

			if got := tt.read(input.ParseClient(tt.facts(at(tt.limit + 1)))); got != "" {
				t.Errorf("a value of %d bytes = %q, want it dropped", tt.limit+1, got)
			}
		})
	}
}

// TestParseClientCutsTheUserAgentOnACharacter: a long user agent is cut to the longest prefix that fits and
// never in the middle of a character, since the cut is only for display.
func TestParseClientCutsTheUserAgentOnACharacter(t *testing.T) {
	t.Parallel()

	limit := input.MaxClientUserAgentBytes

	tests := map[string]string{
		"ASCII":                strings.Repeat("a", limit+10),
		"two-byte characters":  strings.Repeat("é", limit),
		"three-byte, odd fit":  "a" + strings.Repeat("€", limit),
		"four-byte characters": strings.Repeat("😀", limit),
	}

	for name, value := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := input.ParseClient(input.ClientFacts{UserAgent: value}).UserAgent()

			if len(got) > limit || !utf8.ValidString(got) || !strings.HasPrefix(value, got) {
				t.Errorf("user agent is %d bytes, valid=%v, prefix=%v; want a valid prefix of at most %d bytes",
					len(got), utf8.ValidString(got), strings.HasPrefix(value, got), limit)
			}

			// It is the longest such prefix: one more character would not fit.
			_, size := utf8.DecodeRuneInString(value[len(got):])
			if len(got)+size <= limit {
				t.Errorf("user agent was cut at %d bytes, but the next character fits within %d", len(got), limit)
			}
		})
	}

	exact := strings.Repeat("a", limit)
	if got := input.ParseClient(input.ClientFacts{UserAgent: exact}).UserAgent(); got != exact {
		t.Errorf("a user agent of exactly %d bytes was changed", limit)
	}
}

// TestParseClientDetail: only string entries that fit are kept, and the whole is dropped when the JSON would
// pass its bound.
func TestParseClientDetail(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("v", input.MaxClientRayBytes+1)

	got := input.ParseClient(input.ClientFacts{Detail: map[string]string{"ok": "1", "long": long, long: "1", "": "1"}})
	if got.Detail() != `{"ok":"1"}` {
		t.Errorf("detail = %q, want only the entry that fits", got.Detail())
	}

	if got := input.ParseClient(input.ClientFacts{Detail: map[string]string{}}).Detail(); got != "" {
		t.Errorf("detail of no entries = %q, want none", got)
	}

	// Enough entries, each within its own bound, to pass the bound of the whole.
	many := map[string]string{}
	for i := range 100 {
		key := strings.Repeat("k", 10) + string(rune('a'+i%26)) + string(rune('A'+i/26))
		many[key] = strings.Repeat("v", input.MaxClientRayBytes)
	}

	if got := input.ParseClient(input.ClientFacts{Detail: many}).Detail(); got != "" {
		t.Errorf("detail of %d bytes = kept, want it dropped for passing %d", len(got), input.MaxClientDetailBytes)
	}

	// Just inside the bound is kept, and is valid JSON.
	fits := map[string]string{}

	for i := range 10 {
		fits[strings.Repeat("k", 5)+string(rune('a'+i))] = strings.Repeat("v", 50)
	}

	kept := input.ParseClient(input.ClientFacts{Detail: fits}).Detail()
	if kept == "" || len(kept) > input.MaxClientDetailBytes || !json.Valid([]byte(kept)) {
		t.Errorf("detail = %q, want valid JSON within %d bytes", kept, input.MaxClientDetailBytes)
	}
}

// TestParseClientOfNothing: no observation gives a client that records nothing, the way a local run or a
// request that bypassed the edge looks.
func TestParseClientOfNothing(t *testing.T) {
	t.Parallel()

	got := input.ParseClient(input.ClientFacts{IP: "", UserAgent: "", Ray: "", Country: "", Detail: nil})

	if got != (input.Client{}) {
		t.Errorf("client of nothing = %+v, want the zero client", got)
	}
}
