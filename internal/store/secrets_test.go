//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	sessionsDescription = "sessions are temporarily unavailable"
	loginDescription    = "login is temporarily unavailable"
)

func sessionRow() []any {
	return row("session-1", "user-1", "admin", int64(1_700_000_600), "", int64(0))
}

func TestResolveSessionDecoding(t *testing.T) {
	t.Parallel()

	active := store.ActiveSession{
		ID: "session-1", UserID: "user-1", Role: "admin",
		ExpiresAt: time.Unix(1_700_000_600, 0),
	}
	member := active
	member.Role = "member"
	inOrg := active
	inOrg.OrgID = "org-1"
	orgAdmin := active
	orgAdmin.OrgAdmin = true

	tests := []struct {
		name  string
		rows  [][]any
		want  store.ActiveSession
		found bool
	}{
		{name: "an active session", rows: [][]any{sessionRow()}, want: active, found: true},
		{name: "the role is the account's current one", rows: [][]any{with(sessionRow(), 2, "member")},
			want: member, found: true},
		{name: "the organization is the account's current one", rows: [][]any{with(sessionRow(), 4, "org-1")},
			want: inOrg, found: true},
		{name: "an organization administrator", rows: [][]any{with(sessionRow(), 5, int64(1))},
			want: orgAdmin, found: true},
		{name: "unknown, wrong kind, expired, revoked or its account revoked", rows: nil},
		{name: "an empty result", rows: [][]any{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().ResolveSession(context.Background(), mustSessionToken(t, 2), now)

			checkErr(t, err, nil)

			if found != test.found {
				t.Errorf("found = %v, want %v", found, test.found)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("session = %+v, want %+v", got, test.want)
			}
		})
	}
}

// TestResolveSessionDefects: a result that is not the promised row is a defect,
// never "no session".
func TestResolveSessionDefects(t *testing.T) {
	t.Parallel()

	for name, rows := range defectResults(sessionRow(), "text", "text", "text", "integer", "text", "boolean") {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(rows...))

			got, found, err := fake.store().ResolveSession(context.Background(), mustSessionToken(t, 2), now)

			checkErr(t, err, defectOf(store.CodeSessionVerifyRejected))

			if found || !reflect.DeepEqual(got, store.ActiveSession{}) {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

// TestResolveSessionStatement pins what makes a session usable: the hash of the
// whole token, the kind asked for twice, the shared active predicate, and an
// unrevoked account.
func TestResolveSessionStatement(t *testing.T) {
	t.Parallel()

	token := mustSessionToken(t, 2)
	fake := newFake(returning())

	_, _, err := fake.store().ResolveSession(context.Background(), token, now)
	checkErr(t, err, nil)

	checkStatements(t, fake, wantStatement{
		fragments: []string{
			"FROM secrets s",
			"JOIN sessions x ON x.id = s.id AND x.kind = s.kind",
			"JOIN users u ON u.id = x.user_id",
			"WHERE s.hash = ?",
			"AND s.kind = ?",
			"AND " + activeFragment,
			"AND u.revoked_at IS NULL",
			"u.role AS role",
			"u.org_id AS org_id",
			"EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = u.org_id AND oa.user_id = u.id) AS org_admin",
		},
		args: []any{token.Hash(), store.KindSession, now.Unix(), now.Unix()},
	})
}

func TestResolveSessionFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeSessionVerifyFailed, store.CodeSessionVerifyRejected, sessionsDescription,
		func(s *store.Store) error {
			return lastErr2(s.ResolveSession(context.Background(), mustSessionToken(t, 1), now))
		})
}

func apiKeyRow() []any {
	return row("key-1", "user-1", "member", int64(1_700_000_600), "", "", `["agent:read"]`, "", "", int64(0))
}

// TestResolveAPIKeyDecoding: a user's own key reads no agent; an agent's key reads
// the agent's current scopes; the key's scope is returned as stored.
func TestResolveAPIKeyDecoding(t *testing.T) {
	t.Parallel()

	own := store.ActiveAPIKey{
		ID: "key-1", UserID: "user-1", Role: "member", ExpiresAt: time.Unix(1_700_000_600, 0),
		AgentID: "", AgentScopes: "", Scope: `["agent:read"]`,
	}
	agent := own
	agent.AgentID, agent.AgentScopes = "agent-1", `["default:agent"]`
	member := own
	member.OrgID = "org-1"
	sandboxed := agent
	sandboxed.SandboxID = "sandbox-1"
	orgAdmin := own
	orgAdmin.OrgAdmin = true

	tests := []struct {
		name  string
		rows  [][]any
		want  store.ActiveAPIKey
		found bool
	}{
		{name: "a user's own key", rows: [][]any{apiKeyRow()}, want: own, found: true},
		{name: "an agent's key reads the agent's id and current scopes",
			rows: [][]any{with(with(apiKeyRow(), 4, "agent-1"), 5, `["default:agent"]`)}, want: agent, found: true},
		{name: "the organization is the account's current one", rows: [][]any{with(apiKeyRow(), 7, "org-1")},
			want: member, found: true},
		{name: "an agent in a sandbox reads the sandbox",
			rows: [][]any{with(with(with(apiKeyRow(), 4, "agent-1"), 5, `["default:agent"]`), 8, "sandbox-1")},
			want: sandboxed, found: true},
		{name: "an organization administrator", rows: [][]any{with(apiKeyRow(), 9, int64(1))},
			want: orgAdmin, found: true},
		{name: "unknown, wrong kind, expired, revoked, or its account or agent revoked", rows: nil},
		{name: "an empty result", rows: [][]any{}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().ResolveAPIKey(context.Background(), mustAPIKeyToken(t, 2), now)

			checkErr(t, err, nil)

			if found != test.found {
				t.Errorf("found = %v, want %v", found, test.found)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("key = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestResolveAPIKeyDefects(t *testing.T) {
	t.Parallel()

	columns := []string{"text", "text", "text", "integer", "text", "text", "text", "text", "text", "boolean"}

	for name, rows := range defectResults(apiKeyRow(), columns...) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(rows...))

			got, found, err := fake.store().ResolveAPIKey(context.Background(), mustAPIKeyToken(t, 2), now)

			checkErr(t, err, defectOf(store.CodeSessionVerifyRejected))

			if found || !reflect.DeepEqual(got, store.ActiveAPIKey{}) {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

// TestResolveAPIKeyStatement pins what makes a key usable, reading as a session
// does, plus: agent scopes are read now, and a key of a revoked agent is inactive
// whether or not its own secret was revoked.
func TestResolveAPIKeyStatement(t *testing.T) {
	t.Parallel()

	token := mustAPIKeyToken(t, 2)
	fake := newFake(returning())

	_, _, err := fake.store().ResolveAPIKey(context.Background(), token, now)
	checkErr(t, err, nil)

	checkStatements(t, fake, wantStatement{
		fragments: []string{
			"FROM secrets s",
			"JOIN api_keys k ON k.id = s.id AND k.kind = s.kind",
			"JOIN users u ON u.id = k.user_id",
			"WHERE s.hash = ?",
			"AND s.kind = ?",
			"AND " + activeFragment,
			"AND u.revoked_at IS NULL",
			"k.scope AS scope",
			"LEFT JOIN agents a ON a.id = k.agent_id",
			"COALESCE(a.scopes, '') AS agent_scopes",
			"COALESCE(k.agent_id, '') AS agent_id",
			"AND (k.agent_id IS NULL OR (a.id IS NOT NULL AND a.revoked_at IS NULL))",
			"u.org_id AS org_id",
			"COALESCE(a.sandbox_id, '') AS sandbox_id",
			"EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = u.org_id AND oa.user_id = u.id) AS org_admin",
			// A sandboxed agent's key needs a standing, unexpired sandbox of the agent's kind.
			"AND (a.sandbox_id IS NULL OR EXISTS (SELECT 1 FROM orgs g " +
				"WHERE g.id = a.sandbox_id AND g.kind = a.sandbox_kind AND g.expires_at > ?))",
		},
		args: []any{token.Hash(), store.KindAPIKey, now.Unix(), now.Unix(), now.Unix()},
	})
}

func TestResolveAPIKeyFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeSessionVerifyFailed, store.CodeSessionVerifyRejected, sessionsDescription,
		func(s *store.Store) error {
			return lastErr2(s.ResolveAPIKey(context.Background(), mustAPIKeyToken(t, 1), now))
		})
}

// TestResolveQueriesShareTheActivePredicate: every query that decides whether a
// presented secret may be used includes the one predicate, so none can drift.
func TestResolveQueriesShareTheActivePredicate(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	for _, name := range []string{
		"resolveSessionQuery", "resolveAPIKeyQuery", "invitationQuery", "preRegisterQuery", "insertUserQuery",
	} {
		if !strings.Contains(squash(queries[name]), activeFragment) {
			t.Errorf("%s does not use the active predicate %q:\n%s", name, activeFragment, queries[name])
		}
	}
}

func TestCreateSession(t *testing.T) {
	t.Parallel()

	expires := time.Unix(1_700_003_723, 0)
	granted := []byte("0123456789abcdef0123456789abcdef")

	tests := []struct {
		name  string
		flags uint8
	}{
		{name: "no flags", flags: 0},
		{name: "user verified and backup eligible", flags: 0x1d},
		{name: "every flag", flags: 0xff},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(applied(4))
			event := anEvent(store.EventSessionCreate)

			err := fake.store().CreateSession(context.Background(), store.NewSession{
				ID: "session-1", Hash: hashOf(7), CredentialRowID: "cred-row-1", GrantedFrom: granted,
				Flags: test.flags, ExpiresAt: expires, CreatedAt: now, Audit: event,
			})
			checkErr(t, err, nil)

			checkStatements(t, fake,
				wantStatement{
					fragments: []string{"UPDATE credentials SET flags = ? WHERE id = ?"},
					args:      []any{int64(test.flags), "cred-row-1"},
				},
				wantStatement{
					fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
					args:      []any{"session-1", store.KindSession, hashOf(7), expires.Unix(), now.Unix()},
				},
				wantStatement{
					fragments: []string{
						"INSERT INTO sessions (id, kind, user_id, credential_id, granted_from)",
						// The account is read in the write: a revoked account makes user_id NULL and
						// fails the batch, rolling the secret and flags back.
						"(SELECT c.user_id FROM credentials c JOIN users u ON u.id = c.user_id " +
							"WHERE c.id = ? AND u.revoked_at IS NULL)",
					},
					args: []any{"session-1", store.KindSession, "cred-row-1", "cred-row-1", granted},
				},
				// Last, so a login that cannot stand records nothing, and a login that stands records itself.
				wantEvent(event, now),
			)
		})
	}
}

// TestCreateSessionOrder: the session row is written before its event, so its failure undoes
// the flags and the secret and no event is recorded for a login that did not happen.
func TestCreateSessionOrder(t *testing.T) {
	t.Parallel()

	fake := newFake(applied(4))

	err := fake.store().CreateSession(context.Background(), store.NewSession{
		ID: "session-1", Hash: hashOf(7), CredentialRowID: "cred-row-1", GrantedFrom: hashOf(8),
		Flags: 1, ExpiresAt: now, CreatedAt: now,
	})
	checkErr(t, err, nil)

	tables := make([]string, 0, len(fake.calls[0]))

	for _, statement := range fake.calls[0] {
		fields := strings.Fields(statement.Query)
		tables = append(tables, fields[1]+" "+fields[2])
	}

	want := []string{"credentials SET", "INTO secrets", "INTO sessions", "INTO audit_events"}
	if !reflect.DeepEqual(tables, want) {
		t.Errorf("statements write %q, want %q", tables, want)
	}
}

func TestCreateSessionFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 4, store.CodeLoginAcceptFailed, store.CodeLoginAcceptRejected, loginDescription,
		func(s *store.Store) error {
			return passErr(s.CreateSession(context.Background(), store.NewSession{
				ID: "session-1", Hash: hashOf(7), CredentialRowID: "cred-row-1", GrantedFrom: hashOf(8),
				Flags: 1, ExpiresAt: now, CreatedAt: now,
			}))
		})
}

func TestRevokeSecret(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		changes int64
		revoked bool
		err     *wantErr
	}{
		{name: "this request ended the secret", changes: 1, revoked: true},
		{name: "already revoked, unknown, or not the user's", changes: 0},
		{name: "more than one row is impossible for a secret id", changes: 2,
			err: defectOf(store.CodeSessionLogoutRejected)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(outcome{results: []store.Result{{Changes: test.changes}, {Changes: min(test.changes, 1)}}})
			event := anEvent(store.EventSessionRevoke)

			revoked, err := fake.store().RevokeSecret(context.Background(), "user-1", "secret-1", now, event)

			checkErr(t, err, test.err)

			if revoked != test.revoked {
				t.Errorf("revoked = %v, want %v", revoked, test.revoked)
			}

			// Only a not-yet-revoked secret is changed, so revoking twice cannot move a
			// revocation later; ownership is checked in the write.
			checkStatements(t, fake, wantStatement{
				fragments: []string{
					"UPDATE secrets SET revoked_at = ?1",
					"WHERE id = ?2",
					"AND (revoked_at IS NULL OR revoked_at > ?1)",
					"AND id IN (SELECT id FROM sessions WHERE user_id = ?3 " +
						"UNION ALL SELECT id FROM api_keys WHERE user_id = ?3)",
				},
				args: []any{now.Unix(), "secret-1", "user-1"},
			},
				// Directly after the revoke, so its change count is the revoke's: a no-op records nothing.
				wantEventIfChanged(event, now),
			)
		})
	}
}

func TestRevokeSecretFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 2, store.CodeSessionLogoutFailed, store.CodeSessionLogoutRejected, sessionsDescription,
		func(s *store.Store) error {
			return lastErr(s.RevokeSecret(context.Background(), "user-1", "secret-1", now, anEvent(store.EventSessionRevoke)))
		})
}

// TestSecretCodes pins the wire codes clients match on, and the kinds the store
// binds, which must equal the migration's literals.
func TestSecretCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeSessionVerifyFailed, "session_verify_failed"},
		{store.CodeSessionVerifyRejected, "session_verify_rejected"},
		{store.CodeLoginAcceptFailed, "login_accept_failed"},
		{store.CodeLoginAcceptRejected, "login_accept_rejected"},
		{store.CodeSessionLogoutFailed, "session_logout_failed"},
		{store.CodeSessionLogoutRejected, "session_logout_rejected"},
		{store.KindInvitation, "invitation"},
		{store.KindSession, "session"},
		{store.KindAPIKey, "api_key"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}

// TestRevokeSecretStaysWithinTheUsersSecrets holds that no revoke statement writes
// a bare secret id: every write to secrets is scoped through the owner's rows,
// except the invitation revokes, which are matched by the bound invitation kind.
func TestRevokeSecretStaysWithinTheUsersSecrets(t *testing.T) {
	t.Parallel()

	for name, query := range packageQueries(t) {
		text := squash(query)
		if !strings.HasPrefix(text, "UPDATE secrets ") {
			continue
		}

		scoped := strings.Contains(text, "id IN (SELECT id FROM sessions") ||
			strings.Contains(text, "id IN (SELECT id FROM api_keys") ||
			strings.Contains(text, "id IN (SELECT g.id FROM oauth_grants g") ||
			strings.Contains(text, "id IN (SELECT t.id FROM oauth_access_tokens t") ||
			strings.Contains(text, "WHERE id = ?2 AND kind IN (?3, ?4)") ||
			strings.Contains(text, "WHERE kind = ?2 AND revoked_at IS NULL AND id IN (SELECT r.id FROM recovery_tokens r "+
				"WHERE r.target_user_id = ?3")
		if !scoped {
			t.Errorf("%s updates secrets without scoping them to an owner or a kind:\n%s", name, text)
		}
	}
}
