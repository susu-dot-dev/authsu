//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package input_test

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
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
		{"exactly the maximum, in four-byte runes",
			`{"k":"` + strings.Repeat("\U0001F600", (input.MaxApprovalDetailsBytes-len(`{"k":""}`))/4) + `"}`, true},
		{"one over the maximum", big[:len(big)-2] + `a"}`, false},
		{"the old maximum, which a patch can now reach", `{"k":"` + strings.Repeat("a", 4096) + `"}`, true},
		{"the maximum with an invalid byte", big[:len(big)-3] + "\xff\"}", false},
		{"the maximum with a NUL", big[:len(big)-3] + "\x00\"}", false},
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
		{"far over the maximum", `{"k":"` + strings.Repeat("a", 1<<17) + `"}`, false},
		{"only dashes", strings.Repeat("-", 36), false},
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

// hashLevel and hashTarget parse values that the test wrote.
func hashLevel(t *testing.T, raw string) input.ApprovalLevel {
	t.Helper()

	parsed, err := input.ParseApprovalLevel(raw)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

func hashTarget(t *testing.T, kind, id string) input.ApprovalTarget {
	t.Helper()

	parsed, err := input.ParseApprovalTarget(kind, id)
	if err != nil {
		t.Fatal(err)
	}

	return parsed
}

// TestHashRequest: the hash binds the account, the credential, the level, the target, the route and the details, and
// no two requests, including ones that move text between the parts, share a hash.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestHashRequest(t *testing.T) {
	t.Parallel()

	const (
		admin   = "01900000-0000-7000-8000-000000000001"
		deleteU = "DELETE /api/user/{id}"
		details = `{"a":"b"}`
		other   = "01900000-0000-7000-8000-000000000002"
		keyA    = "01900000-0000-7000-8000-0000000000a1"
		keyB    = "01900000-0000-7000-8000-0000000000a2"
	)

	type parts struct {
		admin, credential, level, kind, id, route, details string
	}

	base := parts{admin, keyA, input.ApprovalLevelPlatformAdmin, input.ApprovalTargetPlatform, "", deleteU, details}

	hash := func(p parts) input.RequestHash {
		return input.HashRequest(
			p.admin, p.credential, hashLevel(t, p.level), hashTarget(t, p.kind, p.id), hashRoute(t, p.route),
			hashDetails(t, p.details))
	}

	reference := hash(base)

	if hash(base) != reference {
		t.Error("the same request has two hashes")
	}

	vary := func(change func(*parts)) parts {
		p := base
		change(&p)

		return p
	}

	others := []struct {
		name string
		p    parts
	}{
		{"another account", vary(func(p *parts) { p.admin = other })},
		{"another credential of the account", vary(func(p *parts) { p.credential = keyB })},
		{"no credential", vary(func(p *parts) { p.credential = "" })},
		{"the credential moved into the account", vary(func(p *parts) { p.admin, p.credential = admin+keyA, "" })},
		{"another route", vary(func(p *parts) { p.route = "DELETE /api/invitation/{id}" })},
		{"another method on the route", vary(func(p *parts) { p.route = "PATCH /api/user/{id}" })},
		{"other details", vary(func(p *parts) { p.details = `{"a":"c"}` })},
		{"empty details", vary(func(p *parts) { p.details = `{}` })},
		{"another level", vary(func(p *parts) { p.level = input.ApprovalLevelUser })},
		{"a third level", vary(func(p *parts) { p.level = input.ApprovalLevelOrgAdmin })},
		{"another target kind", vary(func(p *parts) { p.kind = input.ApprovalTargetNone })},
		{"a target that names a thing", vary(func(p *parts) { p.kind, p.id = input.ApprovalTargetOrg, other })},
		{"the same id under another kind", vary(func(p *parts) { p.kind, p.id = input.ApprovalTargetMember, other })},
		{"another id under the same kind", vary(func(p *parts) { p.kind, p.id = input.ApprovalTargetMember, admin })},
		{"a byte moved from the route into the details",
			vary(func(p *parts) { p.route, p.details = deleteU[:len(deleteU)-1], `{"a":"b"}` })},
		{"the account moved into the route", vary(func(p *parts) { p.admin, p.route = "", admin+" "+deleteU })},
	}

	seen := map[input.RequestHash]string{reference: "the reference"}

	for _, tt := range others {
		got := hash(tt.p)

		if clash, found := seen[got]; found {
			t.Errorf("%s has the hash of %s", tt.name, clash)
		}

		seen[got] = tt.name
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
	level, target := hashLevel(t, input.ApprovalLevelUser), hashTarget(t, input.ApprovalTargetNone, "")
	plain := sha256.Sum256([]byte("admin" + "key" + level.String() + target.Kind() + route.String() + details.String()))

	if got := input.HashRequest("admin", "key", level, target, route, details).Bytes(); slices.Equal(got, plain[:]) {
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

	level, target := hashLevelFor(f), hashTargetFor(f)

	f.Fuzz(func(t *testing.T, admin, text string) {
		details, err := input.ParseApprovalDetails(`{"v":` + strconv.Quote(text) + `}`)
		if err != nil {
			t.Skip()
		}

		hash := input.HashRequest(admin, "key", level, target, route, details)

		// Whatever the parts hold, a hash is a valid RequestHash, and moving a byte from the administrator to the
		// route's side changes it.
		_, err = input.ParseRequestHash(hash.Bytes())
		if err != nil {
			t.Fatalf("not a request hash: %v", err)
		}

		if admin != "" && input.HashRequest(admin[:len(admin)-1], "key", level, target, route, details) == hash {
			t.Errorf("dropping the last byte of %q kept the hash", admin)
		}
	})
}

func hashLevelFor(f *testing.F) input.ApprovalLevel {
	f.Helper()

	level, err := input.ParseApprovalLevel(input.ApprovalLevelPlatformAdmin)
	if err != nil {
		f.Fatal(err)
	}

	return level
}

func hashTargetFor(f *testing.F) input.ApprovalTarget {
	f.Helper()

	target, err := input.ParseApprovalTarget(input.ApprovalTargetPlatform, "")
	if err != nil {
		f.Fatal(err)
	}

	return target
}

func levelCases() []parseCase {
	return []parseCase{
		{"user", "user", true},
		{"org admin", "org_admin", true},
		{"platform admin", "platform_admin", true},
		{"empty", "", false},
		{"a capital", "User", false},
		{"all capitals", "PLATFORM_ADMIN", false},
		{"a trailing space", "user ", false},
		{"a leading space", " user", false},
		{"the old role name", "admin", false},
		{"two levels", "user org_admin", false},
		{"NUL", "user\x00", false},
		{"NUL alone", "\x00", false},
		{"invalid UTF-8", "user\xff", false},
		{"unicode look-alike", "us\u0435r", false},
		{"exactly the bound, of another name", strings.Repeat("a", input.MaxApprovalLevelBytes), false},
		{"one past the bound", strings.Repeat("a", input.MaxApprovalLevelBytes+1), false},
		{"far past the bound", strings.Repeat("a", 1<<16), false},
	}
}

func levelOracle(s string) bool {
	return s == input.ApprovalLevelUser || s == input.ApprovalLevelOrgAdmin || s == input.ApprovalLevelPlatformAdmin
}

func TestParseApprovalLevel(t *testing.T) {
	t.Parallel()

	runStringTable(t, levelCases(), strAdapter(input.ParseApprovalLevel, input.ApprovalLevel.String),
		input.CodeInvalidApprovalLevel)
}

func FuzzParseApprovalLevel(f *testing.F) {
	fuzzString(f, seedsOf(levelCases()), input.ParseApprovalLevel, input.ApprovalLevel.String,
		input.CodeInvalidApprovalLevel, levelOracle)
}

// TestApprovalNamesFitTheirBounds: every name the parsers accept is within the bound the schema holds them to.
func TestApprovalNamesFitTheirBounds(t *testing.T) {
	t.Parallel()

	for _, name := range allLevels() {
		if len(name) < 1 || len(name) > input.MaxApprovalLevelBytes {
			t.Errorf("level %q is %d bytes, outside 1 to %d", name, len(name), input.MaxApprovalLevelBytes)
		}
	}

	for _, name := range allKinds() {
		if len(name) < 1 || len(name) > input.MaxApprovalTargetKindBytes {
			t.Errorf("kind %q is %d bytes, outside 1 to %d", name, len(name), input.MaxApprovalTargetKindBytes)
		}
	}
}

const someApprovalID = "01900000-0000-7000-8000-000000000001"

func allLevels() []string {
	return []string{input.ApprovalLevelUser, input.ApprovalLevelOrgAdmin, input.ApprovalLevelPlatformAdmin}
}

func allKinds() []string {
	return []string{
		input.ApprovalTargetNone, input.ApprovalTargetKey, input.ApprovalTargetAgent, input.ApprovalTargetMember,
		input.ApprovalTargetOrg, input.ApprovalTargetPlatform,
	}
}

func namesNothing(kind string) bool {
	return kind == input.ApprovalTargetNone || kind == input.ApprovalTargetPlatform
}

type targetCase struct {
	name, kind, id string
	ok             bool
}

func targetCases() []targetCase {
	upper := "01900000-0000-7000-8000-00000000000A"

	return []targetCase{
		{"none, with no id", "none", "", true},
		{"platform, with no id", "platform", "", true},
		{"a key with its id", "key", someApprovalID, true},
		{"an agent with its id", "agent", someApprovalID, true},
		{"an account with its id", "account", someApprovalID, true},
		{"an org with its id", "org", someApprovalID, true},
		{"none, with an id", "none", someApprovalID, false},
		{"platform, with an id", "platform", someApprovalID, false},
		{"none, with a dash as its id", "none", "-", false},
		{"a key with no id", "key", "", false},
		{"an account with a malformed id", "account", "not-an-id", false},
		{"an org with an upper-case id", "org", upper, false},
		{"an id of 35 characters", "key", someApprovalID[:35], false},
		{"an id of 37 characters", "key", someApprovalID + "0", false},
		{"an id of dashes only", "key", strings.Repeat("-", 36), false},
		{"an id with a NUL", "key", someApprovalID[:35] + "\x00", false},
		{"an id of invalid UTF-8", "key", someApprovalID[:35] + "\xff", false},
		{"an id of unicode digits", "key", strings.Repeat("\u0661", 12), false},
		{"an unknown kind", "grant", someApprovalID, false},
		{"no kind", "", "", false},
		{"a capitalised kind", "None", "", false},
		{"a kind with a space", "key ", someApprovalID, false},
		{"a kind with a NUL", "none\x00", "", false},
		{"a kind of invalid UTF-8", "\xff", "", false},
		{"a kind past the bound", strings.Repeat("k", input.MaxApprovalTargetKindBytes+1), someApprovalID, false},
	}
}

func targetOracle(kind, id string) bool {
	switch kind {
	case input.ApprovalTargetNone, input.ApprovalTargetPlatform:
		return id == ""
	case input.ApprovalTargetKey, input.ApprovalTargetAgent, input.ApprovalTargetMember, input.ApprovalTargetOrg:
		return uuidShape.MatchString(id)
	default:
		return false
	}
}

var uuidShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func TestParseApprovalTarget(t *testing.T) {
	t.Parallel()

	for _, tt := range targetCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			target, err := input.ParseApprovalTarget(tt.kind, tt.id)
			if !tt.ok {
				requireFixedRefusal(t, err, input.CodeInvalidApprovalTarget,
					"an approval's target must be a known kind, with an id exactly when the kind names one")

				if target != (input.ApprovalTarget{}) {
					t.Errorf("a refused target returned %+v", target)
				}

				return
			}

			if err != nil || target.Kind() != tt.kind || target.ID() != tt.id {
				t.Errorf("ParseApprovalTarget(%q, %q) = {%q %q}, %v; want it unchanged",
					tt.kind, tt.id, target.Kind(), target.ID(), err)
			}
		})
	}
}

func FuzzParseApprovalTarget(f *testing.F) {
	for _, tt := range targetCases() {
		f.Add(tt.kind, tt.id)
	}

	_, probe := input.ParseApprovalTarget("\x00", "\x00")
	description := probeDescription(probe)

	f.Fuzz(func(t *testing.T, kind, id string) {
		target, err := input.ParseApprovalTarget(kind, id)

		if !requireOutcome(t, [2]string{kind, id}, err, targetOracle(kind, id), input.CodeInvalidApprovalTarget) {
			requireFixedRefusal(t, err, input.CodeInvalidApprovalTarget, description)

			if target != (input.ApprovalTarget{}) {
				t.Fatalf("a refused target returned %+v", target)
			}

			return
		}

		if target.Kind() != kind || target.ID() != id {
			t.Fatalf("ParseApprovalTarget(%q, %q) = {%q %q}, want it unchanged", kind, id, target.Kind(), target.ID())
		}

		again, err := input.ParseApprovalTarget(target.Kind(), target.ID())
		if err != nil || again != target {
			t.Fatalf("re-parse of %+v = %+v, %v; want the same value", target, again, err)
		}
	})
}

// TestCheckApprovalScope is the whole matrix of level by target kind: an organization administrator's approval
// needs a target that belongs to an organization, and every other pairing is allowed here and decided by the write.
func TestCheckApprovalScope(t *testing.T) {
	t.Parallel()

	refused := map[[2]string]bool{
		{input.ApprovalLevelOrgAdmin, input.ApprovalTargetNone}:     true,
		{input.ApprovalLevelOrgAdmin, input.ApprovalTargetKey}:      true,
		{input.ApprovalLevelOrgAdmin, input.ApprovalTargetAgent}:    true,
		{input.ApprovalLevelOrgAdmin, input.ApprovalTargetPlatform}: true,
	}

	for _, level := range allLevels() {
		for _, kind := range allKinds() {
			t.Run(level+" over "+kind, func(t *testing.T) {
				t.Parallel()

				id := someApprovalID
				if namesNothing(kind) {
					id = ""
				}

				err := input.CheckApprovalScope(hashLevel(t, level), hashTarget(t, kind, id))
				if !refused[[2]string{level, kind}] {
					if err != nil {
						t.Errorf("CheckApprovalScope = %v, want it allowed", err)
					}

					return
				}

				requireFixedRefusal(t, err, input.CodeInvalidApprovalScope,
					"an organization-administrator approval must be over an account or an organization")
			})
		}
	}
}

// TestCheckApprovalScopeOfTheZeroValues: only the organization-administrator level is refused here, and a target
// nobody parsed names no organization.
func TestCheckApprovalScopeOfTheZeroValues(t *testing.T) {
	t.Parallel()

	err := input.CheckApprovalScope(input.ApprovalLevel{}, input.ApprovalTarget{})
	if err != nil {
		t.Errorf("CheckApprovalScope(zero, zero) = %v, want nil: it only refuses the org-admin level", err)
	}

	orgAdmin := hashLevel(t, input.ApprovalLevelOrgAdmin)

	err = input.CheckApprovalScope(orgAdmin, input.ApprovalTarget{})
	if err == nil {
		t.Error("CheckApprovalScope(org_admin, zero) = nil, want a refusal")
	}
}

func FuzzCheckApprovalScope(f *testing.F) {
	for _, level := range allLevels() {
		for _, tt := range targetCases() {
			f.Add(level, tt.kind, tt.id)
		}
	}

	f.Fuzz(func(t *testing.T, rawLevel, kind, id string) {
		level, levelErr := input.ParseApprovalLevel(rawLevel)
		target, targetErr := input.ParseApprovalTarget(kind, id)

		if levelErr != nil || targetErr != nil {
			t.Skip()
		}

		err := input.CheckApprovalScope(level, target)
		wantRefused := rawLevel == input.ApprovalLevelOrgAdmin &&
			kind != input.ApprovalTargetMember && kind != input.ApprovalTargetOrg

		if (err != nil) != wantRefused {
			t.Fatalf("CheckApprovalScope(%q, {%q %q}) = %v, want refused = %t", rawLevel, kind, id, err, wantRefused)
		}

		if err != nil {
			requireRefusal(t, err, input.CodeInvalidApprovalScope)
		}
	})
}

// TestTheZeroApprovalValuesAreEmpty: a value nobody parsed names nothing, so a forgotten one never reads as a
// level or a target.
func TestTheZeroApprovalValuesAreEmpty(t *testing.T) {
	t.Parallel()

	if (input.ApprovalLevel{}).String() != "" || (input.ApprovalTarget{}).Kind() != "" ||
		(input.ApprovalTarget{}).ID() != "" {
		t.Error("a zero level or target is not empty")
	}
}
