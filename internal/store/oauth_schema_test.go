package store_test

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file extends schema_test.go's seam to the OAuth tables. Every text column
// of oauth_grants_v3 bounds BYTES and refuses NUL, because SQLite's length() on
// TEXT stops at the first NUL. Patterns name the table: oauth_grants_v3.scope has
// the same CHECK as api_keys.scope with its own bound.

func oauthWorstClientID(t *testing.T) input.ClientID {
	t.Helper()

	const prefix = "https://example.com/"

	return mustClientID(t, prefix+strings.Repeat("a", input.MaxClientIDBytes-len(prefix)), oauthTable)
}

func oauthWorstRedirectURI(t *testing.T) input.RedirectURI {
	t.Helper()

	const prefix = "https://example.com/"

	return mustRedirectURI(t, prefix+strings.Repeat("a", input.MaxRedirectURIBytes-len(prefix)))
}

func oauthWorstClientName(t *testing.T) string {
	t.Helper()

	client := mustClientID(t, oauthClient, oauthTable)
	body := fmt.Sprintf(`{"client_id":%q,"client_name":%q,"redirect_uris":[%q]}`,
		client.String(), strings.Repeat("a", input.MaxClientNameBytes), oauthRedirect)

	metadata, err := input.ParseClientMetadata(client, []byte(body))
	if err != nil {
		t.Fatalf("parse the metadata of the longest client name: %v", err)
	}

	return metadata.Name()
}

func oauthWorstScope(t *testing.T) input.OAuthScopes {
	t.Helper()

	return mustOAuthScopes(t, strings.Join(append([]string{input.OpenIDScope}, scopeNamesOf(mustResourceID(t))...), " "))
}

func scopeNamesOf(target input.ResourceID) []string {
	return namesOf(audience.Allowed(target.Resource()))
}

func namesOf(scopes []scope.Scope) []string {
	names := make([]string, 0, len(scopes))

	for _, s := range scopes {
		names = append(names, string(s))
	}

	return names
}

func oauthWorstNonce(t *testing.T) input.Nonce {
	t.Helper()

	return mustNonce(t, strings.Repeat("~", input.MaxNonceBytes))
}

func oauthWorstGrant(t *testing.T, farthest time.Time) store.AgentGrant {
	t.Helper()

	return store.AgentGrant{
		GrantRequest: oauthWorstRequest(t, farthest), AgentID: "agent",
		NewAgent: &store.GrantAgent{
			Name: agentWorstName(t), MaxActive: 1 << 30,
			Profile: mustAgentProfile(t, strings.Repeat("a", input.MaxSpriteBytes)),
		},
	}
}

func oauthWorstUserGrant(t *testing.T, farthest time.Time) store.UserGrant {
	t.Helper()

	return store.UserGrant{GrantRequest: oauthWorstRequest(t, farthest), Trusted: audience.TrustedClients()}
}

func oauthWorstRequest(t *testing.T, farthest time.Time) store.GrantRequest {
	t.Helper()

	nonce := oauthWorstNonce(t)

	return store.GrantRequest{
		ID: "id", Owner: grantOwner,
		ClientID: oauthWorstClientID(t), ClientName: oauthWorstClientName(t), RedirectURI: oauthWorstRedirectURI(t),
		Resource: mustResourceID(t), Scope: oauthWorstScope(t),
		CodeChallenge: mustVerifier(t, strings.Repeat("a", input.MaxCodeVerifierLen)).Challenge(), Nonce: &nonce,
		SessionID: grantSession, GrantedFrom: hashOf(2), CodeHash: hashOf(1), RetainUntil: farthest, CreatedAt: farthest,
		Audit: oauthWorstAudit(store.EventGrantCreate),
	}
}

// oauthWorstAudit is an event whose every bounded column is at its limit, whichever write carries it.
func oauthWorstAudit(kind string) store.Audit { return worstAudit(kind) }

func oauthWorstTokens(farthest time.Time) store.NewTokens {
	return store.NewTokens{
		RefreshHash: hashOf(1), RefreshExpiresAt: farthest, AccessID: "access-id", AccessHash: hashOf(2),
		AccessExpiresAt: farthest,
	}
}

func oauthText(column string) string {
	return fmt.Sprintf(`CREATE TABLE oauth_grants_v3 \(.*? %[1]s TEXT NOT NULL CHECK \(typeof\(%[1]s\) = 'text' `+
		`AND instr\(%[1]s, char\(0\)\) = 0 AND length\(cast\(%[1]s AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`, column)
}

func oauthSchemaBounds(t *testing.T) []bound {
	t.Helper()

	// The resource URL's bound is the parser's constant, which every entry of both
	// tables must fit (see TestOAuthBoundsAreMeaningful).
	return []bound{
		{name: "oauth_grants_v3.client_id bytes", pattern: oauthText("client_id"),
			lowest: 1, highest: len(oauthWorstClientID(t).String()), exact: false},
		{name: "oauth_grants_v3.client_name bytes", pattern: oauthText("client_name"),
			lowest: 1, highest: len(oauthWorstClientName(t)), exact: false},
		{name: "oauth_grants_v3.redirect_uri bytes", pattern: oauthText("redirect_uri"),
			lowest: 1, highest: len(oauthWorstRedirectURI(t).String()), exact: false},
		{name: "oauth_grants_v3.resource bytes", pattern: oauthText("resource"),
			lowest: 1, highest: input.MaxResourceBytes, exact: false},
		{name: "oauth_grants_v3.scope bytes", pattern: oauthText("scope"),
			lowest: 1, highest: input.MaxOAuthScopeBytes, exact: false},
		// The access token's scope is bounded as the grant's is.
		{name: "oauth_access_tokens_v3.scope bytes",
			pattern: `CREATE TABLE oauth_access_tokens_v3 \(.*? scope TEXT NOT NULL CHECK \(typeof\(scope\) = 'text' ` +
				`AND instr\(scope, char\(0\)\) = 0 AND length\(cast\(scope AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: 1, highest: input.MaxOAuthScopeBytes, exact: false},
		// The access token's resource is bounded as the grant's is.
		{name: "oauth_access_tokens_v3.resource bytes",
			pattern: `CREATE TABLE oauth_access_tokens_v3 \(.*? resource TEXT NOT NULL CHECK \(typeof\(resource\) = 'text' ` +
				`AND instr\(resource, char\(0\)\) = 0 AND length\(cast\(resource AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: 1, highest: input.MaxResourceBytes, exact: false},
		{name: "oauth_grants_v3.code_challenge bytes",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? code_challenge TEXT NOT NULL ` +
				`CHECK \(typeof\(code_challenge\) = 'text' AND instr\(code_challenge, char\(0\)\) = 0 ` +
				`AND length\(cast\(code_challenge AS BLOB\)\) = (\d+)\)`,
			lowest:  len(mustVerifier(t, strings.Repeat("a", input.MinCodeVerifierLen)).Challenge().String()),
			highest: len(mustVerifier(t, strings.Repeat("a", input.MaxCodeVerifierLen)).Challenge().String()),
			exact:   true},
		{name: "oauth_grants_v3.nonce bytes",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? nonce TEXT CHECK \(nonce IS NULL OR \(typeof\(nonce\) = 'text' ` +
				`AND instr\(nonce, char\(0\)\) = 0 AND length\(cast\(nonce AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)\)`,
			lowest: 1, highest: len(oauthWorstNonce(t).String()), exact: false},
		{name: "oauth_grants_v3.granted_from hash",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? granted_from BLOB NOT NULL UNIQUE ` +
				`CHECK \(typeof\(granted_from\) = 'blob' AND length\(granted_from\) = (\d+)\)`,
			lowest: sha256.Size, highest: sha256.Size, exact: true},
	}
}

func TestOAuthBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, b := range oauthSchemaBounds(t) {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			matches := regexp.MustCompile(b.pattern).FindAllStringSubmatch(text, -1)
			if len(matches) != 1 {
				t.Fatalf("%d CHECKs match %s, want exactly one; was the migration text changed?", len(matches), b.pattern)
			}

			checkBound(t, b, matches[0][1:])
		})
	}
}

// TestOAuthBoundsAreMeaningful guards against a pattern that matches but proves
// nothing: each worst case must be the largest the parser accepts, and one more
// must be refused.
func TestOAuthBoundsAreMeaningful(t *testing.T) {
	t.Parallel()

	for name, got := range map[string][2]int{
		"client_id":    {len(oauthWorstClientID(t).String()), input.MaxClientIDBytes},
		"redirect_uri": {len(oauthWorstRedirectURI(t).String()), input.MaxRedirectURIBytes},
		"client_name":  {len(oauthWorstClientName(t)), input.MaxClientNameBytes},
		"nonce":        {len(oauthWorstNonce(t).String()), input.MaxNonceBytes},
	} {
		t.Run("the worst "+name+" is as long as its constant", func(t *testing.T) {
			t.Parallel()

			if got[0] != got[1] {
				t.Errorf("the worst %s is %d bytes, want %d", name, got[0], got[1])
			}
		})
	}

	// A challenge has the column's length whatever the verifier.
	for name, length := range map[string]int{
		"shortest verifier": input.MinCodeVerifierLen,
		"middle verifier":   100,
		"longest verifier":  input.MaxCodeVerifierLen,
	} {
		t.Run("the challenge of the "+name+" has the column's length", func(t *testing.T) {
			t.Parallel()

			challenge := mustVerifier(t, strings.Repeat("v", length)).Challenge().String()
			if len(challenge) != input.CodeChallengeLen {
				t.Errorf("the challenge of a verifier of %d bytes is %d, want %d", length, len(challenge), input.CodeChallengeLen)
			}
		})
	}
}

func TestOAuthBoundsAreEnforcedByTheParsers(t *testing.T) {
	t.Parallel()

	const prefix = "https://example.com/"

	client := mustClientID(t, oauthClient, oauthTable)
	longName := fmt.Sprintf(`{"client_id":%q,"client_name":%q,"redirect_uris":[%q]}`,
		client.String(), strings.Repeat("a", input.MaxClientNameBytes+1), oauthRedirect)

	tests := []struct {
		name  string
		parse func() error
	}{
		{"a client_id over the bound", func() error {
			return lastErr(input.ParseClientID(prefix+strings.Repeat("a", input.MaxClientIDBytes), oauthTable))
		}},
		{"a redirect_uri over the bound", func() error {
			return lastErr(input.ParseRedirectURI(prefix + strings.Repeat("a", input.MaxRedirectURIBytes)))
		}},
		{"a nonce over the bound", func() error {
			return lastErr(input.ParseNonce(strings.Repeat("~", input.MaxNonceBytes+1)))
		}},
		{"a client_name over the bound", func() error {
			return lastErr(input.ParseClientMetadata(client, []byte(longName)))
		}},
		{"a scope text over the bound", func() error {
			return lastErr(input.ParseOAuthScopes(
				strings.Repeat("a", input.MaxOAuthScopeBytes+1), true, mustResourceID(t).Resource()))
		}},
		{"a client_id holding NUL", func() error { return lastErr(input.ParseClientID(prefix+"a\x00b", oauthTable)) }},
		{"a redirect_uri holding NUL", func() error { return lastErr(input.ParseRedirectURI(prefix + "a\x00b")) }},
		{"a nonce holding NUL", func() error { return lastErr(input.ParseNonce("a\x00b")) }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if test.parse() == nil {
				t.Error("the value was accepted")
			}
		})
	}
}

func TestOAuthStoredTextFitsItsBounds(t *testing.T) {
	t.Parallel()

	for _, selected := range []audience.Table{oauthTable, oauthDevTable} {
		for _, target := range selected.Resources() {
			if len(target.String()) > input.MaxResourceBytes {
				t.Errorf("resource %q is %d bytes, over the bound %d", target, len(target.String()), input.MaxResourceBytes)
			}

			// A resource that defines more scopes than one grant may store (the Auth
			// resource) is asked for a part at a time; the longest part fits by construction.
			text := input.OpenIDScope + " " + strings.Join(namesOf(audience.Allowed(target)), " ")
			if target.IsApp() && len(text) > input.MaxOAuthScopeBytes {
				t.Errorf("the scopes of %q are %d bytes, over the bound %d", target, len(text), input.MaxOAuthScopeBytes)
			}
		}
	}
}

// TestOAuthMigrationShape holds the schema properties the store depends on that
// no Go value can show: uniqueness, NOT NULL columns that fail a conditional
// insert, cascades and indexes.
func TestOAuthMigrationShape(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	tests := []struct {
		name    string
		pattern string
	}{
		{name: "a grant's account is NOT NULL and cascades",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? user_id TEXT NOT NULL REFERENCES users \(id\) ON DELETE CASCADE,`},
		// The agent is nullable: a grant the user holds has none.
		{name: "a grant says who holds it",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? held_by TEXT NOT NULL CHECK \(held_by IN \('user', 'agent'\)\),`},
		{name: "a grant's agent is nullable and cascades",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? agent_id TEXT REFERENCES agents \(id\) ON DELETE CASCADE,`},
		// The CHECK states the structure only, with no trusted-client list.
		// TestGrantHeldByCheck runs it.
		{name: "a grant held by an agent has one and a grant held by the user has none, by name",
			pattern: `FOREIGN KEY \(id, kind\) REFERENCES secrets \(id, kind\) ON DELETE CASCADE, ` +
				`CONSTRAINT grant_held_by CHECK \(\(held_by = 'agent' AND agent_id IS NOT NULL\) ` +
				`OR \(held_by = 'user' AND agent_id IS NULL\)\) \);`},
		{name: "auth_time is NOT NULL: no session, no grant",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? auth_time INTEGER NOT NULL,`},
		// client_id is NOT NULL and sits between user_id and auth_time, so the account is
		// reported before the client and the client before the session.
		// TestGrantRefusalOrderIsTheDatabases runs it.
		{name: "the user, the client and auth_time are checked in that order",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? user_id TEXT NOT NULL .*? client_id TEXT NOT NULL ` +
				`.*? auth_time INTEGER NOT NULL`},
		{name: "a consent is used once",
			pattern: `CREATE TABLE oauth_grants_v3 \(.*? granted_from BLOB NOT NULL UNIQUE CHECK`},
		{name: "the nonce is nullable", pattern: `CREATE TABLE oauth_grants_v3 \(.*? nonce TEXT CHECK \(nonce IS NULL OR`},
		// An access token's grant has no ON DELETE action; its grant's trigger deletes
		// it. A grant has one primary token (exchanged = 0) and any number of exchanged
		// ones.
		{name: "an access token's grant has no ON DELETE action and the column is not UNIQUE",
			pattern: `CREATE TABLE oauth_access_tokens_v3 \(.*? grant_id TEXT NOT NULL ` +
				`REFERENCES oauth_grants_v3 \(id\),`},
		{name: "a token is for a resource, bounded as a grant's is",
			pattern: `CREATE TABLE oauth_access_tokens_v3 \(.*? resource TEXT NOT NULL CHECK \(typeof\(resource\) = 'text' `},
		{name: "a token is not exchanged unless it says so, and is one or the other",
			pattern: `CREATE TABLE oauth_access_tokens_v3 \(.*? exchanged INTEGER NOT NULL DEFAULT 0 ` +
				`CHECK \(exchanged IN \(0, 1\)\),`},
		{name: "a grant has one primary access token",
			pattern: `CREATE UNIQUE INDEX oauth_access_primary ON oauth_access_tokens_v3 \(grant_id\) WHERE exchanged = 0;`},
		// The partial index serves only lookups with exchanged = 0; other lookups of a
		// grant's tokens need this one.
		{name: "a grant's access tokens are found by grant, whatever they are",
			pattern: `CREATE INDEX oauth_access_tokens_v3_grant_id ON oauth_access_tokens_v3 \(grant_id\);`},
		{name: "a user's grants are listed by id",
			pattern: `CREATE INDEX oauth_grants_v3_user_id ON oauth_grants_v3 \(user_id, id\);`},
		{name: "an agent's grants are found to revoke them",
			pattern: `CREATE INDEX oauth_grants_v3_agent_id ON oauth_grants_v3 \(agent_id\);`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if !regexp.MustCompile(test.pattern).MatchString(text) {
				t.Errorf("no declaration matches %s; was the migration text changed?", test.pattern)
			}
		})
	}
}
