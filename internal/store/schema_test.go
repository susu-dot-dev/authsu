//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scimwire"
	"github.com/susu-dot-dev/authsu/internal/seal"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/webauthn"
)

// This file reads each migration CHECK and asserts the largest and smallest value Go can send
// fits inside it. To cover a new column, add a row to schemaBounds: pattern has one capture
// group (the limit, equal when exact) or two (a range), or none for a presence check.

type bound struct {
	name    string
	pattern string

	lowest, highest int

	exact bool
}

var comment = regexp.MustCompile(`--[^\n]*`)

// migrations returns the schema the migrations leave, comments removed and whitespace
// collapsed. What a later migration drops (a table, index or column) is removed, so a test
// is never satisfied by a declaration that no longer holds.
func migrations(t *testing.T) string {
	t.Helper()

	paths, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}

	slices.Sort(paths)

	var text strings.Builder

	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // the paths are a glob of the repository's own migrations
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}

		text.WriteString(comment.ReplaceAllString(string(raw), ""))
		text.WriteString("\n")
	}

	return withoutDroppedColumns(withoutDroppedIndexes(withoutDropped(withRenamed(squash(text.String())))))
}

var renameTable = regexp.MustCompile(`ALTER TABLE (\w+) RENAME TO (\w+);`)

// withRenamed gives a renamed table's declaration and indexes the name it was renamed to, in the order the
// migrations ran, so that the table a migration then drops is the old one and the one it created stays.
func withRenamed(text string) string {
	for {
		match := renameTable.FindStringSubmatchIndex(text)
		if match == nil {
			return text
		}

		from, to := text[match[2]:match[3]], text[match[4]:match[5]]
		before, after := text[:match[0]], text[match[1]:]

		before = regexp.MustCompile(`CREATE TABLE `+regexp.QuoteMeta(from)+` \(`).
			ReplaceAllString(before, "CREATE TABLE "+to+" (")
		before = regexp.MustCompile(`(CREATE (?:UNIQUE )?INDEX \w+ ON )`+regexp.QuoteMeta(from)+` \(`).
			ReplaceAllString(before, "${1}"+to+" (")

		text = before + after
	}
}

var dropTable = regexp.MustCompile(`DROP TABLE (\w+);`)

func withoutDropped(text string) string {
	for _, drop := range dropTable.FindAllStringSubmatch(text, -1) {
		table := regexp.QuoteMeta(drop[1])

		for _, declaration := range []*regexp.Regexp{
			regexp.MustCompile(`CREATE TABLE ` + table + ` \(.*?\n?\) ?;`),
			regexp.MustCompile(`CREATE (?:UNIQUE )?INDEX \w+ ON ` + table + ` \(.*?\);`),
			regexp.MustCompile(`CREATE TRIGGER \w+ AFTER DELETE ON ` + table + ` BEGIN .*? END;`),
		} {
			text = declaration.ReplaceAllString(text, "")
		}
	}

	return text
}

var dropIndex = regexp.MustCompile(`DROP INDEX (\w+);`)

func withoutDroppedIndexes(text string) string {
	for _, drop := range dropIndex.FindAllStringSubmatch(text, -1) {
		text = regexp.MustCompile(`CREATE (?:UNIQUE )?INDEX `+regexp.QuoteMeta(drop[1])+` ON [^;]*;`).
			ReplaceAllString(text, "")
	}

	return text
}

var dropColumn = regexp.MustCompile(`ALTER TABLE (\w+) DROP COLUMN (\w+);`)

// withoutDroppedColumns removes a dropped column's declaration from its CREATE TABLE, a CHECK's
// own parentheses included.
func withoutDroppedColumns(text string) string {
	for _, drop := range dropColumn.FindAllStringSubmatch(text, -1) {
		table, column := regexp.QuoteMeta(drop[1]), regexp.QuoteMeta(drop[2])

		// A column's declaration ends at the next comma at the table's own nesting depth, so the
		// nesting is counted by hand.
		start := regexp.MustCompile(`CREATE TABLE ` + table + ` \(`).FindStringIndex(text)
		if start == nil {
			continue
		}

		text = text[:start[1]] + withoutColumn(text[start[1]:], column)
	}

	return text
}

func withoutColumn(body, column string) string {
	declaration := regexp.MustCompile(` ?` + column + ` [A-Z]`).FindStringIndex(body)
	if declaration == nil {
		return body
	}

	depth := 0

	for i := declaration[0]; i < len(body); i++ {
		switch body[i] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return body[:declaration[0]] + body[i:]
			}

			depth--
		case ',':
			if depth == 0 {
				return body[:declaration[0]] + body[i+1:]
			}
		case ';':
			if depth == 0 {
				return body
			}
		}
	}

	return body
}

func worstAccountName(t *testing.T) input.AccountName {
	t.Helper()

	return mustName(t, strings.Repeat("<", input.MaxAccountNameBytes))
}

func worstEmail(t *testing.T) input.Email {
	t.Helper()

	const local = "a@"

	var domain strings.Builder

	for domain.Len() < input.MaxEmailBytes-len(local) {
		if domain.Len() > 0 {
			domain.WriteByte('.')
		}

		size := min(input.MaxEmailLabelBytes, input.MaxEmailBytes-len(local)-domain.Len())
		if rest := input.MaxEmailBytes - len(local) - domain.Len() - size; rest == 1 {
			size--
		}

		domain.WriteString(strings.Repeat("a", size))
	}

	return mustEmail(t, local+domain.String())
}

func worstNewAccount(t *testing.T) (string, string, string) {
	t.Helper()

	// The longest transport list webauthn allows, of the longest entries, made of characters
	// JSON escapes.
	transports := make([]string, webauthn.MaxTransports)
	for i := range transports {
		transports[i] = strings.Repeat(`"`, 32)
	}

	fake := newFake(applied(8))

	err := fake.store().CreateAccount(context.Background(), store.NewAccount{
		UserID: "u", UserHandle: []byte{1}, Role: "admin", OrgID: "o",
		OrgName: mustOrgName(t, strings.Repeat("<", input.MaxAccountNameBytes)),
		Name:    worstAccountName(t), Email: worstEmail(t),
		Token: mustInvitationToken(t, 1), InvitationType: "member", CredentialRowID: "c", CredentialID: []byte{1},
		PublicKey: []byte{1}, Flags: 0, AAGUID: strings.Repeat("0", 36), Transports: transports, CreatedAt: now,
		FirstRunID: "f", FirstRunLabel: "l", FirstRunExpiresAt: now,
		Audit: anEvent(store.EventAccountRegister),
	})
	if err != nil {
		t.Fatalf("create worst-case account: %v", err)
	}

	statements := fake.calls[0]

	name, _ := statements[2].Args[3].(string)
	email, _ := statements[2].Args[4].(string)
	metadata, _ := statements[5].Args[5].(string)

	return name, email, metadata
}

// secretHashCheck: a BLOB, since length() counts a TEXT value in characters.
//
//nolint:gosec // a pattern naming the hash column, not a credential
const secretHashCheck = `CHECK \(typeof\(hash\) = 'blob' AND length\(hash\) = (\d+)\)`

func schemaBounds(t *testing.T) []bound {
	t.Helper()

	return slices.Concat(coreBounds(t), auditBounds(), approvalBounds(), scimBounds())
}

func coreBounds(t *testing.T) []bound {
	t.Helper()

	_, _, metadata := worstNewAccount(t)

	return []bound{

		{name: "id length", pattern: `length\(id\) = (\d+)`, lowest: input.IDLen, highest: input.IDLen, exact: true},
		{name: "id alphabet", pattern: `NOT GLOB '\*\[\^0-9a-f-\]\*'`, lowest: 0, highest: 0, exact: false},

		{name: "agent name bytes", pattern: `length\(cast\(name AS BLOB\)\) BETWEEN (\d+) AND (\d+)`,
			lowest: 1, highest: input.MaxAgentNameRunes * utf8.UTFMax, exact: false},
		{name: "invitation label bytes",
			pattern: `CHECK \(typeof\(label\) = 'text' AND instr\(label, char\(0\)\) = 0 ` +
				`AND length\(cast\(label AS BLOB\)\) <= (\d+)\)`,
			lowest: 0, highest: input.MaxInvitationLabelRunes * utf8.UTFMax, exact: false},

		{name: "invitation token hash", pattern: secretHashCheck,
			lowest: len(mustInvitationToken(t, 1).Hash()), highest: len(mustInvitationToken(t, 1).Hash()), exact: true},
		{name: "session token hash", pattern: secretHashCheck,
			lowest: len(mustSessionToken(t, 1).Hash()), highest: len(mustSessionToken(t, 1).Hash()), exact: true},
		{name: "API key token hash", pattern: secretHashCheck,
			lowest: len(mustAPIKeyToken(t, 1).Hash()), highest: len(mustAPIKeyToken(t, 1).Hash()), exact: true},
		{name: "authorization code hash", pattern: secretHashCheck,
			lowest: len(mustAuthorizationCode(t, 1).Hash()), highest: len(mustAuthorizationCode(t, 1).Hash()), exact: true},
		{name: "refresh token hash", pattern: secretHashCheck,
			lowest: len(mustRefreshToken(t, 1).Hash()), highest: len(mustRefreshToken(t, 1).Hash()), exact: true},
		{name: "access token hash", pattern: secretHashCheck,
			lowest: len(mustAccessToken(t, 1).Hash()), highest: len(mustAccessToken(t, 1).Hash()), exact: true},

		// 1023 is webauthn's maxCredentialIDLen; the user handle is the registration challenge's nonce.
		{name: "credential id", pattern: `length\(credential_id\) BETWEEN (\d+) AND (\d+)`,
			lowest: 1, highest: 1023, exact: false},
		{name: "user handle", pattern: `length\(user_handle\) BETWEEN (\d+) AND (\d+)`,
			lowest: challenge.NonceLen, highest: challenge.NonceLen, exact: false},
		{name: "credential flags are one byte", pattern: `flags BETWEEN (\d+) AND (\d+)`,
			lowest: 0, highest: 255, exact: false},
		{name: "credential metadata JSON of the longest transport list",
			pattern: `metadata TEXT NOT NULL CHECK \(typeof\(metadata\) = 'text' ` +
				`AND json_valid\(metadata\) AND length\(metadata\) <= (\d+)\)`,
			lowest: 0, highest: len(metadata), exact: false},

		{name: "secret kind", pattern: `typeof\(kind\) = 'text' AND length\(kind\) BETWEEN (\d+) AND (\d+)`,
			lowest: min(len(store.KindInvitation), len(store.KindSession), len(store.KindAPIKey),
				len(store.KindOAuthGrant), len(store.KindOAuthAccess)),
			highest: max(len(store.KindInvitation), len(store.KindSession), len(store.KindAPIKey),
				len(store.KindOAuthGrant), len(store.KindOAuthAccess)), exact: false},

		// Also matches an OAuth grant's column, the hash of the sealed pending request.
		{name: "login grant hash", pattern: `typeof\(granted_from\) = 'blob' AND length\(granted_from\) = (\d+)`,
			lowest: sha256.Size, highest: sha256.Size, exact: true},
		{name: "completed passkey enrollment hash",
			pattern: `typeof\(enrollment_challenge\) = 'blob' AND length\(enrollment_challenge\) = (\d+)`,
			lowest:  sha256.Size, highest: sha256.Size, exact: true},
	}
}

func TestGoBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, b := range schemaBounds(t) {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			matches := regexp.MustCompile(b.pattern).FindAllStringSubmatch(text, -1)
			if len(matches) == 0 {
				t.Fatalf("no CHECK matches %s; was the migration text changed?", b.pattern)
			}

			for _, match := range matches {
				checkBound(t, b, match[1:])
			}
		})
	}
}

func checkBound(t *testing.T, b bound, limits []string) {
	t.Helper()

	numbers := make([]int, len(limits))

	for i, limit := range limits {
		number, err := strconv.Atoi(limit)
		if err != nil {
			t.Fatalf("limit %q is not a number: %v", limit, err)
		}

		numbers[i] = number
	}

	if problem := b.violation(numbers); problem != "" {
		t.Error(problem)
	}
}

func (b bound) violation(limits []int) string {
	switch len(limits) {
	case 2:
		if b.lowest < limits[0] || b.highest > limits[1] {
			return fmt.Sprintf("Go sends %d to %d; the schema allows %d to %d", b.lowest, b.highest, limits[0], limits[1])
		}
	case 1:
		if b.exact && b.highest != limits[0] {
			return fmt.Sprintf("Go sends %d; the schema requires exactly %d", b.highest, limits[0])
		}

		if !b.exact && b.highest > limits[0] {
			return fmt.Sprintf("Go sends up to %d; the schema allows %d", b.highest, limits[0])
		}
	}

	return ""
}

func TestSchemaBoundsAreMeaningful(t *testing.T) {
	t.Parallel()

	name, email, metadata := worstNewAccount(t)

	if len(name) != input.MaxAccountNameBytes {
		t.Errorf("worst-case name is %d bytes, want %d", len(name), input.MaxAccountNameBytes)
	}

	if len(email) != input.MaxEmailBytes {
		t.Errorf("worst-case email is %d bytes, want %d", len(email), input.MaxEmailBytes)
	}

	if len(metadata) < webauthn.MaxTransports*32 {
		t.Errorf("worst-case metadata is only %d bytes", len(metadata))
	}
}

// auditBounds are the audit table's bounded columns. user_agent is the one client-chosen string, and the
// parser caps it; the rest are server-chosen or observed and refused when they do not fit.
func auditBounds() []bound {
	text := func(column string) string {
		return `length\(cast\(` + column + ` AS BLOB\)\) BETWEEN (\d+) AND (\d+)`
	}

	kinds := []int{
		len(store.KindInvitation), len(store.KindSession), len(store.KindAPIKey),
		len(store.KindOAuthGrant), len(store.KindOAuthAccess),
	}

	return []bound{
		{name: "audit event type", pattern: text("type"), lowest: 1, highest: input.MaxEventTypeBytes, exact: false},
		{name: "audit client IP", pattern: text("ip"), lowest: 1, highest: input.MaxClientIPBytes, exact: false},
		{name: "audit user agent", pattern: text("user_agent"), lowest: 1, highest: input.MaxClientUserAgentBytes,
			exact: false},
		{name: "audit ray id", pattern: text("ray_id"), lowest: 1, highest: input.MaxClientRayBytes, exact: false},
		{name: "audit country", pattern: text("country"), lowest: 1, highest: input.MaxClientCountryBytes, exact: false},
		{name: "audit client detail JSON",
			pattern: `typeof\(client\) = 'text' AND json_valid\(client\) AND length\(client\) <= (\d+)`,
			lowest:  0, highest: input.MaxClientDetailBytes, exact: false},
		{name: "audit credential kind",
			pattern: `typeof\(credential_kind\) = 'text' AND length\(credential_kind\) BETWEEN (\d+) AND (\d+)`,
			lowest:  slices.Min(kinds), highest: slices.Max(kinds), exact: false},
	}
}

// approvalBounds are the approval table's bounded columns. The route, details and hash are the server's own
// values, parsed in internal/input; the client text columns are what ParseClient kept.
func approvalBounds() []bound {
	text := func(column string) string {
		return `length\(cast\(` + column + ` AS BLOB\)\) BETWEEN (\d+) AND (\d+)`
	}

	kinds := []int{
		len(store.KindInvitation), len(store.KindSession), len(store.KindAPIKey),
		len(store.KindOAuthGrant), len(store.KindOAuthAccess),
	}

	return []bound{
		{name: "approval route", pattern: text("route"), lowest: 1, highest: input.MaxApprovalRouteBytes, exact: false},
		{name: "approval details", pattern: text("details"), lowest: len("{}"), highest: input.MaxApprovalDetailsBytes,
			exact: false},
		{name: "approval request hash",
			pattern: `typeof\(request_hash\) = 'blob' AND length\(request_hash\) = (\d+)`,
			lowest:  input.RequestHashLen, highest: input.RequestHashLen, exact: true},
		{name: "approval level", pattern: text("level"), lowest: 1, highest: input.MaxApprovalLevelBytes, exact: false},
		{name: "approval target kind", pattern: text("target_kind"), lowest: 1,
			highest: input.MaxApprovalTargetKindBytes, exact: false},
		{name: "approval sealing key", pattern: `typeof\(sealing_key\) = 'blob' AND length\(sealing_key\) = (\d+)`,
			lowest: seal.RecipientLen, highest: seal.RecipientLen, exact: true},
		{name: "approval proof challenge",
			pattern: `typeof\(proof_challenge\) = 'blob' AND length\(proof_challenge\) = (\d+)`,
			lowest:  sha256.Size, highest: sha256.Size, exact: true},
		{name: "approval requester credential kind",
			pattern: `typeof\(requester_kind\) = 'text' AND length\(requester_kind\) BETWEEN (\d+) AND (\d+)`,
			lowest:  slices.Min(kinds), highest: slices.Max(kinds), exact: false},
		{name: "approval requester IP", pattern: text("requester_ip"), lowest: 1, highest: input.MaxClientIPBytes,
			exact: false},
		{name: "approval requester user agent", pattern: text("requester_user_agent"), lowest: 1,
			highest: input.MaxClientUserAgentBytes, exact: false},
		{name: "approval requester country", pattern: text("requester_country"), lowest: 1,
			highest: input.MaxClientCountryBytes, exact: false},
		{name: "approval approver IP", pattern: text("approver_ip"), lowest: 1, highest: input.MaxClientIPBytes,
			exact: false},
		{name: "approval approver user agent", pattern: text("approver_user_agent"), lowest: 1,
			highest: input.MaxClientUserAgentBytes, exact: false},
		{name: "approval approver country", pattern: text("approver_country"), lowest: 1,
			highest: input.MaxClientCountryBytes, exact: false},
	}
}

// scimBounds are the outbound SCIM tables' bounded columns. The URL is parsed in internal/input,
// and the outbox's text is the store's own.
func scimBounds() []bound {
	text := func(column string) string {
		return `length\(cast\(` + column + ` AS BLOB\)\) BETWEEN (\d+) AND (\d+)`
	}

	return []bound{
		{name: "receiver base URL", pattern: text("base_url"), lowest: 1, highest: input.MaxSCIMBaseURLBytes, exact: false},
		{name: "receiver description", pattern: text("description"), lowest: 1, highest: input.MaxSCIMDescriptionBytes,
			exact: false},
		{name: "outbox remote id", pattern: text("remote_id"), lowest: 1, highest: scimwire.MaxIDBytes, exact: false},
		{name: "outbox error text", pattern: `length\(cast\(last_error AS BLOB\)\) <= (\d+)`, lowest: 0,
			highest: store.MaxSCIMErrorBytes, exact: false},
	}
}
