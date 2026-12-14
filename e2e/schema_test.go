//go:build e2e

//nolint:goconst,funlen,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// Schema tests run against the real SQLite file with foreign keys on, as D1 has
// them: the store's unit tests can only parse the migration's text. No request
// goes to the Worker. See docs/secrets_design.md.

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// schemaWorld resets the deployment and seeds what rows of every kind need to
// exist: an invitation (which an account refers to), the account idUserB, and a
// passkey of it, so a session row can be written.
func schemaWorld(t *testing.T) {
	t.Helper()

	reset(t)
	seedInvitation(t, idInvitationA, 5)
	seedUser(t, idUserB, roleMember)
	seed(t, "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) "+
		"VALUES (?, randomblob(32), ?, randomblob(77), 0, '{}', strftime('%s','now'))", idN("0f00", 1), idUserB)
}

// kindRowInserts writes a kind's own row for a secret id, and names the kind it must be.
var kindRowInserts = map[string]struct{ kind, insert string }{ //nolint:gochecknoglobals // a read-only table of statements
	tableInvitations: {kindInvitation, "INSERT INTO invitations (id, type, label, num_invites) VALUES (?, 'x', '', 1)"},
	tableSessions: {kindSession, "INSERT INTO sessions (id, user_id, credential_id, granted_from) " +
		"VALUES (?, '" + idUserB + "', '" + idN("0f00", 1) + "', randomblob(32))"},
	tableKeys: {kindAPIKey, "INSERT INTO api_keys (id, user_id, agent_id, name, scope) VALUES (?, '" + idUserB + "', NULL, 'k', '[]')"},
}

// TestSchemaAKindRowAttachesOnlyToItsOwnKind: a kind's table accepts only a secret of
// its own kind, so an API key cannot be attached to a session's secret and two
// tables cannot claim one secret.
//
//nolint:paralleltest // shares one database
func TestSchemaAKindRowAttachesOnlyToItsOwnKind(t *testing.T) {
	schemaWorld(t)

	kinds := []string{kindInvitation, kindSession, kindAPIKey}
	secrets := map[string]string{}

	for i, kind := range kinds {
		id := idN("0f10", i+1)
		secrets[kind] = id

		seedSecret(t, id, kind, newToken(tagSession))
	}

	for table, row := range kindRowInserts {
		for _, secretKind := range kinds {
			t.Run(table+" row on a "+secretKind+" secret", func(t *testing.T) {
				got := refused(t, row.insert, secrets[secretKind])

				if want := secretKind != row.kind; got != want {
					t.Errorf("a %s row under a %s secret: refused = %v, want %v", table, secretKind, got, want)
				}
			})
		}
	}

	for table, row := range kindRowInserts {
		t.Run(table+" has one row per secret", func(t *testing.T) {
			id := secrets[row.kind]

			seed(t, row.insert, id)

			if !refused(t, row.insert, id) {
				t.Errorf("a second %s row for one secret was accepted", table)
			}
		})
	}
}

// TestSchemaTheKindColumnIsFixed: each kind's table fixes its kind column to one
// literal, so a row cannot claim another kind even where the foreign key would allow it.
//
//nolint:paralleltest // shares one database
func TestSchemaTheKindColumnIsFixed(t *testing.T) {
	schemaWorld(t)

	seedSecret(t, idN("0f20", 1), kindAPIKey, newToken(tagAPIKey))
	seedSecret(t, idN("0f20", 2), kindSession, newToken(tagSession))
	seedSecret(t, idN("0f20", 3), kindInvitation, newToken(tagInvitation))

	insertKey := "INSERT INTO api_keys (id, kind, user_id, name, scope) VALUES (?, ?, '" + idUserB + "', 'k', '[]')"
	insertSession := "INSERT INTO sessions (id, kind, user_id, credential_id, granted_from) " +
		"VALUES (?, ?, '" + idUserB + "', '" + idN("0f00", 1) + "', randomblob(32))"
	insertInvitation := "INSERT INTO invitations (id, kind, type, label, num_invites) VALUES (?, ?, 'x', '', 1)"

	tests := []struct {
		name  string
		query string
		id    string
		kind  string
		want  bool // refused
	}{
		{"api_keys with its own kind", insertKey, idN("0f20", 1), kindAPIKey, false},
		{"api_keys with the session kind", insertKey, idN("0f20", 1), kindSession, true},
		{"api_keys with the session kind on a session secret", insertKey, idN("0f20", 2), kindSession, true},
		{"api_keys with a kind in another case", insertKey, idN("0f20", 1), "API_KEY", true},
		{"api_keys with a kind and a trailing space", insertKey, idN("0f20", 1), "api_key ", true},
		{"api_keys with an empty kind", insertKey, idN("0f20", 1), "", true},
		{"sessions with its own kind", insertSession, idN("0f20", 2), kindSession, false},
		{"sessions with the api_key kind", insertSession, idN("0f20", 2), kindAPIKey, true},
		{"sessions with the api_key kind on a key secret", insertSession, idN("0f20", 1), kindAPIKey, true},
		{"sessions with the invitation kind", insertSession, idN("0f20", 2), kindInvitation, true},
		{"invitations with its own kind", insertInvitation, idN("0f20", 3), kindInvitation, false},
		{"invitations with the session kind", insertInvitation, idN("0f20", 3), kindSession, true},
		{"invitations with the session kind on a session secret", insertInvitation, idN("0f20", 2), kindSession, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := refused(t, tt.query, tt.id, tt.kind); got != tt.want {
				t.Errorf("refused = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestSchemaSecretsAreBounded: a hash is a BLOB of exactly 32 bytes (TEXT would be
// counted differently), and the hash and the replay guard are unique.
//
//nolint:paralleltest // shares one database
func TestSchemaSecretsAreBounded(t *testing.T) {
	schemaWorld(t)

	seedSession(t, idN("0f30", 1), idUserB)

	collide := tokenHash(newToken(tagSession))
	seedSecret(t, idN("0f30", 2), kindSession, newToken(tagSession))
	seed(t, "UPDATE secrets SET hash = ? WHERE id = ?", collide, idN("0f30", 2))

	const insert = "INSERT INTO secrets (id, kind, hash, expires_at, revoked_at, created_at) VALUES (?, ?, ?, ?, ?, ?)"

	good := func(mutate func(args []any)) []any {
		args := []any{idN("0f30", 3), "x", tokenHash(newToken(tagSession)), int64(1), nil, int64(1)}
		mutate(args)

		return args
	}

	tests := []struct {
		name string
		args []any
		want bool // refused
	}{
		{"a well-formed secret", good(func([]any) {}), false},
		{"a kind this schema has no table for (Go owns the set)", good(func(a []any) { a[1] = "no_such_kind" }), false},
		{"a revoked secret", good(func(a []any) { a[4] = int64(0) }), false},
		{"an id of 35 characters", good(func(a []any) { a[0] = idN("0f30", 3)[1:] }), true},
		{"an id in upper case", good(func(a []any) { a[0] = strings.ToUpper(idN("0f30", 3)) }), true},
		{"an id with a space", good(func(a []any) { a[0] = strings.Replace(idN("0f30", 3), "-", " ", 1) }), true},
		{"an empty kind", good(func(a []any) { a[1] = "" }), true},
		{"a kind of 65 characters", good(func(a []any) { a[1] = strings.Repeat("k", 65) }), true},
		{"a kind that is not text", good(func(a []any) { a[1] = []byte("x") }), true},
		{"a hash of 31 bytes", good(func(a []any) { a[2] = tokenHash("x")[:31] }), true},
		{"a hash of 33 bytes", good(func(a []any) { a[2] = append(tokenHash("x"), 0) }), true},
		{"a hash that is text of 32 characters", good(func(a []any) { a[2] = strings.Repeat("a", 32) }), true},
		{"a hash that is hex text of 64 characters", good(func(a []any) { a[2] = hex.EncodeToString(tokenHash("x")) }), true},
		{"a hash that is already stored", good(func(a []any) { a[2] = collide }), true},
		{"no expiry", good(func(a []any) { a[3] = nil }), true},
		{"no creation time", good(func(a []any) { a[5] = nil }), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := refused(t, insert, tt.args...); got != tt.want {
				t.Errorf("refused = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("a login that was already used", func(t *testing.T) {
		grant := scalar(t, "SELECT hex(granted_from) FROM sessions WHERE id = ?", idN("0f30", 1))
		if grant == "" {
			t.Fatal("the seeded session has no grant")
		}

		const insertSession = "INSERT INTO sessions (id, user_id, credential_id, granted_from) VALUES (?, ?, ?, %s)"

		seedSecret(t, idN("0f30", 4), kindSession, newToken(tagSession))

		for name, tt := range map[string]struct {
			grant string
			want  bool
		}{
			"the same login again":  {"x'" + grant + "'", true},
			"another login":         {"randomblob(32)", false},
			"31 bytes":              {"randomblob(31)", true},
			"33 bytes":              {"randomblob(33)", true},
			"text of 32 characters": {"'" + strings.Repeat("a", 32) + "'", true},
			"no grant at all":       {"NULL", true},
		} {
			query := fmt.Sprintf(insertSession, tt.grant)
			if got := refused(t, query, idN("0f30", 4), idUserB, idN("0f00", 1)); got != tt.want {
				t.Errorf("%s: refused = %v, want %v", name, got, tt.want)
			}
		}
	})

	t.Run("an API key's scope text", func(t *testing.T) {
		seedSecret(t, idN("0f30", 5), kindAPIKey, newToken(tagAPIKey))

		const insertKey = "INSERT INTO api_keys (id, user_id, name, scope) VALUES (?, ?, 'k', ?)"

		for name, tt := range map[string]struct {
			scope string
			want  bool
		}{
			"an empty list":         {"[]", false},
			"1024 bytes":            {strings.Repeat("a", 1024), false},
			"1025 bytes":            {strings.Repeat("a", 1025), true},
			"empty":                 {"", true},
			"a NUL then more bytes": {"a\x00" + strings.Repeat("b", 2000), true},
			"only a NUL":            {"\x00", true},
			"256 four-byte letters": {strings.Repeat("😀", 256), false},
			"257 four-byte letters": {strings.Repeat("😀", 257), true},
			"513 two-byte letters":  {strings.Repeat("é", 513), true},
		} {
			if got := refused(t, insertKey, idN("0f30", 5), idUserB, tt.scope); got != tt.want {
				t.Errorf("%s: refused = %v, want %v", name, got, tt.want)
			}
		}
	})
}

// TestSchemaUserProfileIsBounded: the name/email/picture CHECKs backstop the parsers' bounds.
//
//nolint:paralleltest // shares one database
func TestSchemaUserProfileIsBounded(t *testing.T) {
	schemaWorld(t)

	const insert = "INSERT INTO users (id, user_handle, role, invitation_id, name, email, picture, created_at, org_id) " +
		"VALUES (?, randomblob(16), 'member', ?, ?, ?, ?, 1, (SELECT id FROM orgs LIMIT 1))"

	tests := []struct {
		name          string
		uName, uEmail any
		uPicture      any
		want          bool // refused
	}{
		{"the worst case the parsers allow", strings.Repeat("a", 128), strings.Repeat("e", 254), "sprite:" + strings.Repeat("s", 63), false},
		{"name over 128 bytes", strings.Repeat("a", 129), "", "", true},
		{"email over 256 bytes", "a", strings.Repeat("e", 257), "", true},
		{"picture over 256 bytes", "a", "", strings.Repeat("p", 257), true},
		{"nul in name", "a\x00b", "", "", true},
		{"nul in picture", "a", "", "a\x00b", true},
		{"blob name", []byte("a"), "", "", true},
		{"null name", nil, "", "", true},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := refused(t, insert, idN("0f70", i+1), idInvitationA, tt.uName, tt.uEmail, tt.uPicture)
			if got != tt.want {
				t.Errorf("refused = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestSchemaDeletionGoesBothWays: a secret and its kind's row are removed together,
// whichever side the delete starts from and however far above them it starts.
//
//nolint:paralleltest // shares one database
func TestSchemaDeletionGoesBothWays(t *testing.T) {
	type set struct{ invitation, session, key, agentKey, agent string }

	seedSet := func(t *testing.T) set {
		t.Helper()

		schemaWorld(t)

		out := set{
			invitation: idN("0f40", 1), session: idN("0f40", 2), key: idN("0f40", 3), agentKey: idN("0f40", 4),
			agent: idN("0f40", 5),
		}

		seedInvitation(t, out.invitation, 1)
		seedSession(t, out.session, idUserB)
		seedAPIKey(t, out.key, idUserB, "")
		seedAgent(t, out.agent, idUserB, "bot")
		seedAPIKey(t, out.agentKey, idUserB, out.agent)

		return out
	}

	gone := func(t *testing.T, ids ...string) {
		t.Helper()

		for _, id := range ids {
			expectCount(t, "secrets WHERE id = ?", "0", id)

			for _, table := range []string{tableInvitations, tableSessions, tableKeys} {
				expectCount(t, table+" WHERE id = ?", "0", id)
			}
		}
	}

	intact := func(t *testing.T, ids ...string) {
		t.Helper()

		for _, id := range ids {
			expectCount(t, "secrets WHERE id = ?", "1", id)
			expectCount(t, "(SELECT id FROM invitations UNION ALL SELECT id FROM sessions UNION ALL SELECT id FROM api_keys) WHERE id = ?", "1", id)
		}
	}

	t.Run("deleting a secret deletes its kind's row", func(t *testing.T) {
		for _, kind := range []string{"invitation", "session", "key", "agentKey"} {
			ids := seedSet(t)
			id := map[string]string{"invitation": ids.invitation, "session": ids.session, "key": ids.key, "agentKey": ids.agentKey}[kind]

			seed(t, "DELETE FROM secrets WHERE id = ?", id)

			gone(t, id)

			rest := []string{ids.invitation, ids.session, ids.key, ids.agentKey}
			for _, other := range rest {
				if other != id {
					intact(t, other)
				}
			}
		}
	})

	t.Run("deleting a kind's row deletes its secret", func(t *testing.T) {
		for table, pick := range map[string]func(set) string{
			tableInvitations: func(s set) string { return s.invitation },
			tableSessions:    func(s set) string { return s.session },
			tableKeys:        func(s set) string { return s.key },
		} {
			ids := seedSet(t)
			id := pick(ids)

			seed(t, "DELETE FROM "+table+" WHERE id = ?", id)

			gone(t, id)
		}
	})

	t.Run("deleting a user deletes its sessions, keys and their secrets", func(t *testing.T) {
		ids := seedSet(t)

		seedUser(t, idUserC, roleMember)
		seedSession(t, idN("0f40", 9), idUserC)
		seedAPIKey(t, idN("0f40", 10), idUserC, "")

		deleteAccount(t, idUserB)

		gone(t, ids.session, ids.key, ids.agentKey)
		expectCount(t, "agents WHERE user_id = ?", "0", idUserB)
		expectCount(t, "credentials WHERE user_id = ?", "0", idUserB)

		intact(t, ids.invitation, idN("0f40", 9), idN("0f40", 10))
		expectCount(t, "secrets", "4") // both invitations and the bystander's session and key

		expectNoOrphanSecrets(t)
	})

	t.Run("deleting a passkey deletes its sessions and their secrets", func(t *testing.T) {
		ids := seedSet(t)
		seedSession(t, idN("0f40", 6), idUserB)

		seed(t, "DELETE FROM credentials WHERE id = ?", ids.session)

		gone(t, ids.session)
		intact(t, ids.invitation, ids.key, ids.agentKey, idN("0f40", 6))
		expectNoOrphanSecrets(t)
	})

	t.Run("deleting an agent deletes its keys and their secrets", func(t *testing.T) {
		ids := seedSet(t)

		seed(t, "DELETE FROM agents WHERE id = ?", ids.agent)

		gone(t, ids.agentKey)
		intact(t, ids.invitation, ids.session, ids.key)
		expectNoOrphanSecrets(t)
	})

	t.Run("an invitation that has accounts cannot be deleted", func(t *testing.T) {
		schemaWorld(t)

		if !refused(t, "DELETE FROM invitations WHERE id = ?", idInvitationA) {
			t.Error("deleting an invitation with an account was accepted")
		}

		if !refused(t, "DELETE FROM secrets WHERE id = ?", idInvitationA) {
			t.Error("deleting the secret of an invitation with an account was accepted")
		}

		intact(t, idInvitationA)
		expectCount(t, "users WHERE invitation_id = ?", "1", idInvitationA)
	})

	t.Run("an invitation that has no accounts can be deleted, with its secret", func(t *testing.T) {
		schemaWorld(t)
		seedInvitation(t, idInvitationB, 1)

		seed(t, "DELETE FROM invitations WHERE id = ?", idInvitationB)

		gone(t, idInvitationB)
		intact(t, idInvitationA)
	})

	t.Run("deleting the creator of an invitation keeps it, with no creator", func(t *testing.T) {
		schemaWorld(t)
		invInsert(t, idInvitationB, "made by B", 1, 1, nil, nil, new(idUserB))

		deleteAccount(t, idUserB)

		intact(t, idInvitationB)
		expectCount(t, "invitations WHERE id = ? AND created_by IS NULL", "1", idInvitationB)
	})
}

// oauthSchemaWorld seeds schemaWorld and an agent of the account idUserB.
func oauthSchemaWorld(t *testing.T) {
	t.Helper()

	schemaWorld(t)
	seedAgent(t, idAgentA, idUserB, "bot")
}

const insertOAuthGrant = "INSERT INTO oauth_grants_v4 (id, kind, user_id, held_by, agent_id, client_id, client_name, " +
	"redirect_uri, resource, scope, code_challenge, nonce, auth_time, granted_from) " +
	"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"

// oauthGrantArgs are the insertOAuthGrant arguments of a well-formed grant, changed by mutate.
func oauthGrantArgs(mutate func(args []any)) []any {
	args := []any{
		idN("0f50", 1), kindOAuthGrant, idUserB, "agent", idAgentA, "https://client.example/app", "Client",
		"https://client.example/cb", "https://app.susu.dev", "mcp:read openid", strings.Repeat("c", 43), "n-1",
		int64(1_700_000_000), tokenHash("a pending request"),
	}

	mutate(args)

	return args
}

// seedOAuthGrant inserts the secret and the row of a grant for the agent of idUserB.
func seedOAuthGrant(t *testing.T, id string) {
	t.Helper()

	seedSecret(t, id, kindOAuthGrant, newToken("code"))
	seed(t, insertOAuthGrant, oauthGrantArgs(func(a []any) { a[0], a[13] = id, tokenHash(id) })...)
}

func seedOAuthAccess(t *testing.T, id, grant string) {
	t.Helper()

	seedSecret(t, id, kindOAuthAccess, newToken("at"))
	seed(t, "INSERT INTO oauth_access_tokens_v4 (id, grant_id, scope, resource) VALUES (?, ?, ?, ?)",
		id, grant, "mcp:read", "https://auth.susu.dev/mcp")
}

// TestSchemaOAuthGrants: the CHECKs of oauth_grants_v4, each at its bound and one past
// it. Free text is bounded in bytes and refuses NUL (length() on TEXT stops at one).
//
//nolint:paralleltest // shares one database
func TestSchemaOAuthGrants(t *testing.T) {
	oauthSchemaWorld(t)

	seedSecret(t, idN("0f50", 1), kindOAuthGrant, newToken("code"))

	seedSecret(t, idN("0f50", 2), kindOAuthGrant, newToken("code"))
	seed(t, insertOAuthGrant, oauthGrantArgs(func(a []any) {
		a[0], a[13] = idN("0f50", 2), tokenHash(idN("0f50", 2))
	})...)

	text := func(column int, value any) []any { return oauthGrantArgs(func(a []any) { a[column] = value }) }

	const (
		kind = iota + 1
		user
		heldBy
		agent
		clientID
		clientName
		redirect
		resourceColumn
		scope
		challenge
		nonce
		authTime
		granted
	)

	tests := []struct {
		name string
		args []any
		want bool // refused
	}{
		{"a well-formed grant", oauthGrantArgs(func([]any) {}), false},
		{"no nonce", text(nonce, nil), false},
		{"a client_id of 512 bytes", text(clientID, strings.Repeat("a", 512)), false},
		{"a client_id at the guard, 4096 bytes", text(clientID, strings.Repeat("a", 4096)), false},
		{"a client_id past the guard, 4097 bytes", text(clientID, strings.Repeat("a", 4097)), true},
		{"an empty client_id", text(clientID, ""), true},
		{"a client_id of a NUL then megabytes", text(clientID, "a\x00"+strings.Repeat("b", 4096)), true},
		{"a client_id that is a blob", text(clientID, []byte("https://client.example/app")), true},
		{"no client_id", text(clientID, nil), true},
		{"a client_name of 128 bytes", text(clientName, strings.Repeat("a", 128)), false},
		{"a client_name of 128 two-byte letters is 256 bytes", text(clientName, strings.Repeat("é", 128)), false},
		{"a client_name at the guard, 1024 bytes", text(clientName, strings.Repeat("a", 1024)), false},
		{"a client_name past the guard, 1025 bytes", text(clientName, strings.Repeat("a", 1025)), true},
		{"an empty client_name", text(clientName, ""), true},
		{"a redirect_uri of 512 bytes", text(redirect, strings.Repeat("a", 512)), false},
		{"a redirect_uri at the guard, 4096 bytes", text(redirect, strings.Repeat("a", 4096)), false},
		{"a redirect_uri past the guard, 4097 bytes", text(redirect, strings.Repeat("a", 4097)), true},
		{"a redirect_uri holding NUL", text(redirect, "https://a\x00.example"), true},
		{"a resource of 128 bytes", text(resourceColumn, strings.Repeat("a", 128)), false},
		{"a resource at the guard, 1024 bytes", text(resourceColumn, strings.Repeat("a", 1024)), false},
		{"a resource past the guard, 1025 bytes", text(resourceColumn, strings.Repeat("a", 1025)), true},
		{"an empty resource", text(resourceColumn, ""), true},
		{"a scope of 256 bytes", text(scope, strings.Repeat("a", 256)), false},
		{"a scope of 258 bytes, the twenty a client is told about", text(scope, strings.Repeat("a", 258)), false},
		{"a scope at the guard, 8192 bytes", text(scope, strings.Repeat("a", 8192)), false},
		{"a scope past the guard, 8193 bytes", text(scope, strings.Repeat("a", 8193)), true},
		{"an empty scope", text(scope, ""), true},
		{"only a NUL as the scope", text(scope, "\x00"), true},
		{"a challenge of 43 characters", text(challenge, strings.Repeat("c", 43)), false},
		{"a challenge of 42 characters", text(challenge, strings.Repeat("c", 42)), true},
		{"a challenge of 44 characters", text(challenge, strings.Repeat("c", 44)), true},
		{"no challenge", text(challenge, nil), true},
		{"a nonce of 128 bytes", text(nonce, strings.Repeat("n", 128)), false},
		{"a nonce at the guard, 1024 bytes", text(nonce, strings.Repeat("n", 1024)), false},
		{"a nonce past the guard, 1025 bytes", text(nonce, strings.Repeat("n", 1025)), true},
		{"an empty nonce", text(nonce, ""), true},
		{"a nonce holding NUL", text(nonce, "a\x00b"), true},
		{"no session time", text(authTime, nil), true},
		{"a consent hash of 31 bytes", text(granted, tokenHash("x")[:31]), true},
		{"a consent hash of 33 bytes", text(granted, append(tokenHash("x"), 0)), true},
		{"a consent hash that is text of 32 characters", text(granted, strings.Repeat("a", 32)), true},
		{"no consent hash", text(granted, nil), true},
		{"a consent that was already used", text(granted, tokenHash(idN("0f50", 2))), true},
		{"no account", text(user, nil), true},
		{"an account that does not exist", text(user, idMissing), true},
		{"no agent for a grant an agent holds", text(agent, nil), true},
		{"an agent that does not exist", text(agent, idMissing), true},
		// The schema holds no list of trusted clients: the write refuses a user's grant for one.
		{"the user holds it and no agent does",
			oauthGrantArgs(func(a []any) { a[heldBy], a[agent] = "user", nil }), false},
		{"the user holds it for a trusted client",
			oauthGrantArgs(func(a []any) {
				a[heldBy], a[agent], a[clientID] = "user", nil, "https://app.susu.dev/oauth/client.json"
			}), false},
		{"the user holds it and an agent has it too",
			oauthGrantArgs(func(a []any) { a[heldBy] = "user" }), true},
		{"a holder that is neither", text(heldBy, "robot"), true},
		{"a holder in another case", text(heldBy, "AGENT"), true},
		{"an empty holder", text(heldBy, ""), true},
		{"no holder", text(heldBy, nil), true},
		{"the api_key kind", text(kind, kindAPIKey), true},
		{"a kind in another case", text(kind, "OAUTH_GRANT"), true},
		{"an id of 35 characters", oauthGrantArgs(func(a []any) { a[0] = idN("0f50", 1)[1:] }), true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := refused(t, insertOAuthGrant, tt.args...); got != tt.want {
				t.Errorf("refused = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("a grant's row attaches only to a grant's secret", func(t *testing.T) {
		for _, secretKind := range []string{kindInvitation, kindSession, kindAPIKey, kindOAuthAccess} {
			id := idN("0f51", 1)
			seedSecret(t, id, secretKind, newToken("code"))

			args := oauthGrantArgs(func(a []any) { a[0], a[13] = id, tokenHash(secretKind) })
			if !refused(t, insertOAuthGrant, args...) {
				t.Errorf("a grant row on a %s secret was accepted", secretKind)
			}

			seed(t, "DELETE FROM secrets WHERE id = ?", id)
		}
	})
}

// TestSchemaOAuthAccessTokens: a grant has at most one access token, a secret of its
// own kind, which lives and dies with the grant.
//
//nolint:paralleltest // shares one database
func TestSchemaOAuthAccessTokens(t *testing.T) {
	oauthSchemaWorld(t)

	grant, other := idN("0f60", 1), idN("0f60", 2)

	seedOAuthGrant(t, grant)
	seedOAuthGrant(t, other)
	seedOAuthAccess(t, idN("0f60", 3), grant)

	const insert = "INSERT INTO oauth_access_tokens_v4 (id, kind, grant_id, scope, resource, exchanged) " +
		"VALUES (?, ?, ?, ?, ?, ?)"

	const resource = "https://app.susu.dev"

	row := func(id, kind string, grant, scope, resourceValue, exchanged any) []any {
		return []any{id, kind, grant, scope, resourceValue, exchanged}
	}

	t.Run("one primary row per grant, and any number of exchanged ones", func(t *testing.T) {
		fresh := idN("0f60", 4)
		seedSecret(t, fresh, kindOAuthAccess, newToken("at"))

		tests := []struct {
			name string
			args []any
			want bool // refused
		}{
			{"a second primary token for a grant that has one",
				row(fresh, kindOAuthAccess, grant, "mcp:read", resource, 0), true},
			{"a second token for a grant that has one, by default not exchanged",
				[]any{fresh, kindOAuthAccess, grant, "mcp:read", resource, nil}, true},
			{"an exchanged token for a grant that has a primary one",
				row(fresh, kindOAuthAccess, grant, "mcp:read", resource, 1), false},
			{"a first primary token for a grant that has none",
				row(fresh, kindOAuthAccess, other, "mcp:read", resource, 0), false},
			{"an exchanged token for a grant that has no primary one",
				row(fresh, kindOAuthAccess, other, "mcp:read", resource, 1), false},
			{"an exchanged flag of 2", row(fresh, kindOAuthAccess, other, "mcp:read", resource, 2), true},
			{"an exchanged flag of -1", row(fresh, kindOAuthAccess, other, "mcp:read", resource, -1), true},
			{"an exchanged flag of words", row(fresh, kindOAuthAccess, other, "mcp:read", resource, "yes"), true},
			{"a token for a grant that does not exist",
				row(fresh, kindOAuthAccess, idMissing, "mcp:read", resource, 0), true},
			{"an exchanged token for a grant that does not exist",
				row(fresh, kindOAuthAccess, idMissing, "mcp:read", resource, 1), true},
			{"a token for no grant", row(fresh, kindOAuthAccess, nil, "mcp:read", resource, 0), true},
			{"a token with the grant's kind", row(fresh, kindOAuthGrant, other, "mcp:read", resource, 0), true},
			{"a token under the secret of a grant", row(other, kindOAuthAccess, grant, "mcp:read", resource, 1), true},
			{"a token with another kind", row(fresh, kindAPIKey, other, "mcp:read", resource, 0), true},
			{"a token the same row twice", row(idN("0f60", 3), kindOAuthAccess, other, "mcp:read", resource, 1), true},
		}

		scope := func(value any) []any { return row(fresh, kindOAuthAccess, other, value, resource, 0) }

		scopeTests := []struct {
			name string
			args []any
			want bool
		}{
			{"a scope of 256 bytes", scope(strings.Repeat("s", 256)), false},
			{"a scope of 258 bytes, the twenty a client is told about", scope(strings.Repeat("s", 258)), false},
			{"a scope at the guard, 8192 bytes", scope(strings.Repeat("s", 8192)), false},
			{"a scope past the guard, 8193 bytes", scope(strings.Repeat("s", 8193)), true},
			{"a scope at the guard that is 4096 characters", scope(strings.Repeat("\u00e9", 4096)), false},
			{"a scope past the guard that is 4097 characters", scope(strings.Repeat("\u00e9", 4097)), true},
			{"an empty scope", scope(""), true},
			{"a scope with a NUL", scope("mcp:read\x00"), true},
			{"no scope", scope(nil), true},
			{"a scope that is a BLOB", scope([]byte("mcp:read")), true},
		}

		target := func(value any) []any { return row(fresh, kindOAuthAccess, other, "mcp:read", value, 0) }

		resourceTests := []struct {
			name string
			args []any
			want bool
		}{
			{"a resource of 128 bytes", target(strings.Repeat("r", 128)), false},
			{"a resource at the guard, 1024 bytes", target(strings.Repeat("r", 1024)), false},
			{"a resource past the guard, 1025 bytes", target(strings.Repeat("r", 1025)), true},
			{"an empty resource", target(""), true},
			{"a resource with a NUL", target("https://a\x00.example"), true},
			{"no resource", target(nil), true},
			{"a resource that is a BLOB", target([]byte(resource)), true},
		}

		for _, tt := range slices.Concat(tests, scopeTests, resourceTests) {
			if got := refused(t, insert, tt.args...); got != tt.want {
				t.Errorf("%s: refused = %v, want %v", tt.name, got, tt.want)
			}
		}

		seed(t, "DELETE FROM secrets WHERE id = ?", fresh)
	})

	t.Run("deleting the access token's secret keeps the grant", func(t *testing.T) {
		seed(t, "DELETE FROM secrets WHERE id = ?", idN("0f60", 3))

		expectCount(t, "oauth_access_tokens_v4 WHERE id = ?", "0", idN("0f60", 3))
		expectCount(t, "oauth_grants_v4 WHERE id = ?", "1", grant)
		expectCount(t, "secrets WHERE id = ?", "1", grant)
		expectNoOrphanSecrets(t)
	})

	// D1 refuses a delete whose triggers nest too deep, so this row has no delete trigger.
	t.Run("deleting the access token's row alone leaves an inert secret", func(t *testing.T) {
		seedOAuthAccess(t, idN("0f60", 5), grant)

		seed(t, "DELETE FROM oauth_access_tokens_v4 WHERE id = ?", idN("0f60", 5))

		expectCount(t, "secrets WHERE id = ?", "1", idN("0f60", 5))
		expectCount(t, "secrets WHERE id = ?", "1", grant)

		seed(t, "DELETE FROM secrets WHERE id = ?", idN("0f60", 5))
		expectNoOrphanSecrets(t)
	})

	t.Run("deleting a grant deletes its access token and both secrets", func(t *testing.T) {
		seedOAuthAccess(t, idN("0f60", 6), grant)

		seed(t, "DELETE FROM oauth_grants_v4 WHERE id = ?", grant)

		for _, id := range []string{grant, idN("0f60", 6)} {
			expectCount(t, "secrets WHERE id = ?", "0", id)
		}

		expectCount(t, "oauth_access_tokens_v4 WHERE grant_id = ?", "0", grant)
		expectCount(t, "secrets WHERE id = ?", "1", other)
		expectNoOrphanSecrets(t)
	})

	t.Run("deleting a grant's secret deletes the grant and its access token", func(t *testing.T) {
		seedOAuthAccess(t, idN("0f60", 7), other)

		seed(t, "DELETE FROM secrets WHERE id = ?", other)

		expectCount(t, "oauth_grants_v4 WHERE id = ?", "0", other)
		expectCount(t, "secrets WHERE id = ?", "0", idN("0f60", 7))
		expectNoOrphanSecrets(t)
	})
}

// TestSchemaOAuthDeletionCascades: deleting an agent or a user removes its grants, their
// access tokens and the secrets behind them, and no one else's.
//
//nolint:paralleltest // shares one database
func TestSchemaOAuthDeletionCascades(t *testing.T) {
	const (
		agentGrant, agentAccess = "0f70", "0f71"
		userGrant, userAccess   = "0f72", "0f73"
	)

	seedWorld := func(t *testing.T) {
		t.Helper()

		oauthSchemaWorld(t)
		seedUser(t, idUserC, roleMember)
		seedAgent(t, idAgentB, idUserC, "other bot")

		seedOAuthGrant(t, idN(agentGrant, 1))
		seedOAuthAccess(t, idN(agentAccess, 1), idN(agentGrant, 1))

		seedSecret(t, idN(userGrant, 1), kindOAuthGrant, newToken("code"))
		seed(t, insertOAuthGrant, oauthGrantArgs(func(a []any) {
			a[0], a[2], a[4], a[13] = idN(userGrant, 1), idUserC, idAgentB, tokenHash("bystander")
		})...)
		seedOAuthAccess(t, idN(userAccess, 1), idN(userGrant, 1))
	}

	bystander := []string{idN(userGrant, 1), idN(userAccess, 1)}

	t.Run("deleting an agent deletes its grants", func(t *testing.T) {
		seedWorld(t)

		seed(t, "DELETE FROM agents WHERE id = ?", idAgentA)

		for _, id := range []string{idN(agentGrant, 1), idN(agentAccess, 1)} {
			expectCount(t, "secrets WHERE id = ?", "0", id)
		}

		for _, id := range bystander {
			expectCount(t, "secrets WHERE id = ?", "1", id)
		}

		expectNoOrphanSecrets(t)
	})

	t.Run("deleting a user deletes its grants", func(t *testing.T) {
		seedWorld(t)

		deleteAccount(t, idUserB)

		for _, id := range []string{idN(agentGrant, 1), idN(agentAccess, 1)} {
			expectCount(t, "secrets WHERE id = ?", "0", id)
		}

		expectCount(t, "oauth_grants_v4 WHERE user_id = ?", "0", idUserB)

		for _, id := range bystander {
			expectCount(t, "secrets WHERE id = ?", "1", id)
		}

		expectNoOrphanSecrets(t)
	})
}

// TestSchemaAccessTokensAreFoundByGrantWithoutAScan: no lookup of a grant's access tokens
// scans the table. Only the real SQLite has a query plan; the statements restate the store's.
//
//nolint:paralleltest // shares one database
func TestSchemaAccessTokensAreFoundByGrantWithoutAScan(t *testing.T) {
	oauthSchemaWorld(t)

	tests := []struct {
		name         string
		query        string
		placeholders int
	}{
		{"the delete trigger of a grant finds its access tokens",
			"SELECT id FROM oauth_access_tokens_v4 WHERE grant_id = ?", 1},
		{"the key from a token to its grant finds its children",
			"SELECT 1 FROM oauth_access_tokens_v4 WHERE grant_id = ? LIMIT 1", 1},
		{"an account's tokens, to revoke them",
			"SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id WHERE g.user_id = ?", 1},
		{"an agent's tokens, to revoke them",
			"SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id " +
				"WHERE g.agent_id = ? AND g.user_id = ?", 2},
		{"a grant's tokens, to revoke them",
			"SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id " +
				"WHERE g.id = ? AND g.user_id = ?", 2},
		{"the older grants' tokens a code exchange supersedes",
			"SELECT t.id FROM oauth_access_tokens_v4 t WHERE t.grant_id IN (SELECT id FROM oauth_grants_v4 WHERE user_id = ?)", 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, line := range planOf(t, test.query, test.placeholders) {
				if strings.HasPrefix(line, "SCAN oauth_access_tokens_v4") || strings.HasPrefix(line, "SCAN t") {
					t.Errorf("the plan reads every access token: %s", line)
				}
			}
		})
	}
}
