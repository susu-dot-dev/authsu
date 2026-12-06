//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package input_test

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/susu-dot-dev/authsu/internal/input"
)

func routeCases() []parseCase {
	return []parseCase{
		{"a method and path", "DELETE /api/user/{id}", true},
		{"one character", "a", true},
		{"every printable ASCII character inside", "a !\"#$%&'()*+,-./0123456789:;<=>?@[\\]^_`{|}~z", true},
		{"exactly the maximum", strings.Repeat("a", input.MaxApprovalRouteBytes), true},
		{"one over the maximum", strings.Repeat("a", input.MaxApprovalRouteBytes+1), false},
		{"far over the maximum", strings.Repeat("a", 1<<16), false},
		{"empty", "", false},
		{"a leading space", " GET /x", false},
		{"a trailing space", "GET /x ", false},
		{"only a space", " ", false},
		{"a tab", "GET\t/x", false},
		{"a newline", "GET /x\n", false},
		{"a carriage return", "GET /x\r", false},
		{"NUL", "GET /x\x00", false},
		{"DEL", "GET /x\x7f", false},
		{"non-ASCII", "GET /caf\u00e9", false},
		{"an invalid UTF-8 byte", "GET /\xff", false},
		{"a zero-width space", "GET /\u200b", false},
		{"a bidi override", "GET /\u202e", false},
	}
}

func routeOracle(s string) bool {
	return s != "" && len(s) <= input.MaxApprovalRouteBytes && s[0] != ' ' && s[len(s)-1] != ' ' &&
		!strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

func TestParseApprovalRoute(t *testing.T) {
	t.Parallel()

	runStringTable(t, routeCases(), strAdapter(input.ParseApprovalRoute, input.ApprovalRoute.String),
		input.CodeInvalidApprovalRoute)
}

func FuzzParseApprovalRoute(f *testing.F) {
	fuzzString(f, seedsOf(routeCases()), input.ParseApprovalRoute, input.ApprovalRoute.String,
		input.CodeInvalidApprovalRoute, routeOracle)
}

func detailsCases() []parseCase {
	big := `{"k":"` + strings.Repeat("a", input.MaxApprovalDetailsBytes-len(`{"k":""}`)) + `"}`

	return []parseCase{
		{"the empty object", `{}`, true},
		{"one member", `{"action":"revoke user"}`, true},
		{"nested values", `{"a":{"b":[1,2,{"c":null}]},"d":true,"e":1.5e3}`, true},
		{"text outside ASCII", `{"name":"caf\u00e9 \u2603 ` + "\u2603" + `"}`, true},
		{"exactly the maximum", big, true},
		{"one over the maximum", big[:len(big)-2] + `a"}`, false},
		{"empty", ``, false},
		{"one byte", `{`, false},
		{"an array", `[]`, false},
		{"a string", `"{}"`, false},
		{"a number", `1`, false},
		{"null", `null`, false},
		{"leading space", ` {}`, false},
		{"trailing space", `{} `, false},
		{"trailing newline", "{}\n", false},
		{"two objects", `{}{}`, false},
		{"trailing data", `{} x`, false},
		{"truncated", `{"a":1`, false},
		{"a trailing comma", `{"a":1,}`, false},
		{"single quotes", `{'a':1}`, false},
		{"an unquoted key", `{a:1}`, false},
		{"a comment", `{/**/}`, false},
		{"NUL inside a string", "{\"a\":\"\x00\"}", false},
		{"a raw control character inside a string", "{\"a\":\"\n\"}", false},
		{"an invalid UTF-8 byte", "{\"a\":\"\xff\"}", false},
		{"a truncated multibyte sequence", "{\"a\":\"\xe2\x82\"}", false},
		{"far over the maximum", `{"k":"` + strings.Repeat("a", 1<<16) + `"}`, false},
	}
}

func detailsOracle(s string) bool {
	return len(s) >= 2 && len(s) <= input.MaxApprovalDetailsBytes && s[0] == '{' && s[len(s)-1] == '}' &&
		utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r == 0 }) && json.Valid([]byte(s))
}

func TestParseApprovalDetails(t *testing.T) {
	t.Parallel()

	runStringTable(t, detailsCases(), strAdapter(input.ParseApprovalDetails, input.ApprovalDetails.String),
		input.CodeInvalidApprovalDetails)
}

func FuzzParseApprovalDetails(f *testing.F) {
	fuzzString(f, seedsOf(detailsCases()), input.ParseApprovalDetails, input.ApprovalDetails.String,
		input.CodeInvalidApprovalDetails, detailsOracle)
}

func TestParseRequestHash(t *testing.T) {
	t.Parallel()

	sum := sha256.Sum256([]byte("a request"))

	tests := []struct {
		name string
		in   []byte
		ok   bool
	}{
		{"a SHA-256 digest", sum[:], true},
		{"thirty-two zero bytes", make([]byte, 32), true},
		{"nil", nil, false},
		{"empty", []byte{}, false},
		{"one short", sum[:31], false},
		{"one long", append(slices.Clone(sum[:]), 0), false},
		{"double", append(slices.Clone(sum[:]), sum[:]...), false},
		{"far too long", make([]byte, 1<<16), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			hash, err := input.ParseRequestHash(tt.in)
			if !tt.ok {
				requireRefusal(t, err, input.CodeInvalidRequestHash)

				return
			}

			if err != nil {
				t.Fatalf("refused: %v", err)
			}

			if got := hash.Bytes(); !slices.Equal(got, tt.in) {
				t.Errorf("Bytes = %x, want %x", got, tt.in)
			}
		})
	}
}

// TestRequestHashIsACopy: neither the slice a parser was given nor the one Bytes returns aliases the value, so a
// caller cannot change a hash after it was parsed.
func TestRequestHashIsACopy(t *testing.T) {
	t.Parallel()

	given := make([]byte, input.RequestHashLen)
	given[0] = 1

	hash, err := input.ParseRequestHash(given)
	if err != nil {
		t.Fatal(err)
	}

	given[0] = 2
	hash.Bytes()[1] = 3

	if got := hash.Bytes(); got[0] != 1 || got[1] != 0 {
		t.Errorf("hash changed under its holder: %x", got)
	}

	if input.RequestHashLen != sha256.Size {
		t.Errorf("RequestHashLen = %d, want SHA-256's size", input.RequestHashLen)
	}
}

// hashRoute parses a route that the test wrote.
func hashRoute(t *testing.T, raw string) input.ApprovalRoute {
	t.Helper()

	parsed, err := input.ParseApprovalRoute(raw)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

// hashDetails parses details that the test wrote.
func hashDetails(t *testing.T, raw string) input.ApprovalDetails {
	t.Helper()

	parsed, err := input.ParseApprovalDetails(raw)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

// TestHashRequest: the hash binds the administrator, the route and the details, and no two requests, including
// ones that move text between the parts, share a hash.
func TestHashRequest(t *testing.T) {
	t.Parallel()

	const (
		admin   = "01900000-0000-7000-8000-000000000001"
		deleteU = "DELETE /api/user/{id}"
		details = `{"a":"b"}`
	)

	reference := input.HashRequest(admin, hashRoute(t, deleteU), hashDetails(t, details))

	if again := input.HashRequest(admin, hashRoute(t, deleteU), hashDetails(t, details)); again != reference {
		t.Error("the same request has two hashes")
	}

	others := []struct {
		name    string
		admin   string
		route   string
		details string
	}{
		{"another administrator", "01900000-0000-7000-8000-000000000002", deleteU, details},
		{"another route", admin, "DELETE /api/invitation/{id}", details},
		{"another method on the route", admin, "PATCH /api/user/{id}", details},
		{"other details", admin, deleteU, `{"a":"c"}`},
		{"empty details", admin, deleteU, `{}`},
		{"a byte moved from the route into the details", admin, deleteU[:len(deleteU)-1], `{"a":"b"}`},
		{"the administrator moved into the route", "", admin + " " + deleteU, details},
	}

	seen := map[input.RequestHash]string{reference: "the reference"}

	for _, tt := range others {
		hash := input.HashRequest(tt.admin, hashRoute(t, tt.route), hashDetails(t, tt.details))

		if other, clash := seen[hash]; clash {
			t.Errorf("%s has the hash of %s", tt.name, other)
		}

		seen[hash] = tt.name
	}

	if len(reference.Bytes()) != input.RequestHashLen {
		t.Errorf("a hash is %d bytes, want %d", len(reference.Bytes()), input.RequestHashLen)
	}
}

// TestHashRequestIsNotAPlainDigestOfItsParts: the hash is domain separated, so a SHA-256 of the same text made
// elsewhere in the service is not a hash of any request.
func TestHashRequestIsNotAPlainDigestOfItsParts(t *testing.T) {
	t.Parallel()

	route, details := hashRoute(t, "DELETE /api/user/{id}"), hashDetails(t, `{}`)
	plain := sha256.Sum256([]byte("admin" + route.String() + details.String()))

	if got := input.HashRequest("admin", route, details).Bytes(); slices.Equal(got, plain[:]) {
		t.Error("the hash is the plain digest of its parts")
	}
}

func FuzzHashRequest(f *testing.F) {
	f.Add("admin", "a")
	f.Add("", "")
	f.Add("a\x00", "é")

	route, err := input.ParseApprovalRoute("POST /api/invitation")
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, admin, text string) {
		details, err := input.ParseApprovalDetails(`{"v":` + strconv.Quote(text) + `}`)
		if err != nil {
			t.Skip()
		}

		hash := input.HashRequest(admin, route, details)

		// Whatever the parts hold, a hash is a valid RequestHash, and moving a byte from the administrator to the
		// route's side changes it.
		_, err = input.ParseRequestHash(hash.Bytes())
		if err != nil {
			t.Fatalf("not a request hash: %v", err)
		}

		if admin != "" && input.HashRequest(admin[:len(admin)-1], route, details) == hash {
			t.Errorf("dropping the last byte of %q kept the hash", admin)
		}
	})
}
