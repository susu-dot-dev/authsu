//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	keysUnavailable = "keys are temporarily unavailable"
	keyOwner        = "user-1"
	keyTarget       = "01900000-0000-7000-8000-000000000042"
	keyPresented    = "01900000-0000-7000-8000-000000000099"
)

func keyIDAt(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-%012d", n) }

func keyRowAt(n int) []any {
	return row(keyIDAt(n), "key "+strconv.Itoa(n), `["agent:read"]`, int64(1_800_000_000+n), nil, int64(1_700_000_000+n))
}

func keyRow() []any {
	return row(keyTarget, "ci", `["agent:read"]`, int64(1_800_000_000), nil, int64(1_700_000_000))
}

func keyRevokedRow() []any { return with(keyRow(), 4, int64(1_700_000_100)) }

// issuedOf is a stored list as the bounded form the writes accept; the store trusts it, its callers bound it.
func issuedOf(names ...string) scope.Issued { return scope.Unbounded(scope.List(names)) }

func mustKeyName(tb testing.TB, raw string) input.KeyName {
	tb.Helper()

	name, err := input.ParseKeyName(raw)
	if err != nil {
		tb.Fatalf("parse key name %q: %v", raw, err)
	}

	return name
}

func mustKeyID(tb testing.TB) input.ID {
	tb.Helper()

	id, err := input.ParseID(keyTarget)
	if err != nil {
		tb.Fatalf("parse id %q: %v", keyTarget, err)
	}

	return id
}

type keyRead struct {
	name     string
	rejected string

	one bool

	outcome func(rows ...[]any) outcome

	call func(*store.Store) ([]store.Key, error)
}

// afterWriteAndEvent is a batch that records an event between the write and the read: the
// event's own change count follows the write's, since it is written only when the write changed a row.
// keyRevokeEvent is the event the revoke tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var keyRevokeEvent = anEvent(store.EventKeyRevoke)

func afterWriteAndEvent(n int64, rows ...[]any) outcome {
	return outcome{
		results: []store.Result{{Changes: n}, {Changes: min(n, 1)}, {Changes: 0, Rows: rows}}, err: nil,
	}
}

func keyReadOps(t *testing.T) []keyRead {
	t.Helper()

	ctx := context.Background()
	id := mustKeyID(t)
	name := mustKeyName(t, "renamed")

	single := func(key store.Key, err error) ([]store.Key, error) { return []store.Key{key}, err }

	return []keyRead{
		{
			name: "list", rejected: store.CodeKeyListRejected, one: false, outcome: returning,
			call: func(s *store.Store) ([]store.Key, error) {
				page, err := s.ListKeys(ctx, keyOwner, mustAgentCursor(t), mustAgentLimit(t))

				return page.Keys, passErr(err)
			},
		},
		{
			name: "get", rejected: store.CodeKeyLookupRejected, one: true, outcome: returning,
			call: func(s *store.Store) ([]store.Key, error) { return single(s.GetKey(ctx, keyOwner, id)) },
		},
		{
			name: "rename", rejected: store.CodeKeyUpdateRejected, one: true,
			outcome: func(rows ...[]any) outcome { return afterWriteAndEvent(1, rows...) },
			call: func(s *store.Store) ([]store.Key, error) {
				return single(s.RenameKey(ctx, keyOwner, id, name, now, anEvent(store.EventKeyUpdate)))
			},
		},
		{
			name: "revoke", rejected: store.CodeKeyRevokeRejected, one: true,
			outcome: func(rows ...[]any) outcome { return afterWriteAndEvent(1, rows...) },
			call: func(s *store.Store) ([]store.Key, error) {
				return single(s.RevokeKey(ctx, keyOwner, id, keyPresented, now, keyRevokeEvent))
			},
		},
	}
}

func TestKeyDecoding(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_100)

	tests := []struct {
		name string
		row  []any
		want store.Key
	}{
		{name: "an active key", row: keyRow(), want: store.Key{
			ID: keyTarget, Name: "ci", Scope: `["agent:read"]`, ExpiresAt: 1_800_000_000, RevokedAt: nil,
			CreatedAt: 1_700_000_000,
		}},
		{name: "a revoked key", row: keyRevokedRow(), want: store.Key{
			ID: keyTarget, Name: "ci", Scope: `["agent:read"]`, ExpiresAt: 1_800_000_000, RevokedAt: &revokedAt,
			CreatedAt: 1_700_000_000,
		}},
		{name: "a multibyte name is kept as is", row: with(keyRow(), 1, "デプロイ 🔑"), want: store.Key{
			ID: keyTarget, Name: "デプロイ 🔑", Scope: `["agent:read"]`, ExpiresAt: 1_800_000_000, RevokedAt: nil,
			CreatedAt: 1_700_000_000,
		}},
		{name: "an empty scope list is kept", row: with(keyRow(), 2, "[]"), want: store.Key{
			ID: keyTarget, Name: "ci", Scope: "[]", ExpiresAt: 1_800_000_000, RevokedAt: nil, CreatedAt: 1_700_000_000,
		}},
	}

	for _, op := range keyReadOps(t) {
		for _, test := range tests {
			t.Run(op.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(op.outcome(test.row))

				got, err := op.call(fake.store())
				checkErr(t, err, nil)

				if !reflect.DeepEqual(got, []store.Key{test.want}) {
					t.Errorf("keys = %+v, want %+v", got, test.want)
				}
			})
		}
	}
}

func TestKeyDefects(t *testing.T) {
	t.Parallel()

	for _, op := range keyReadOps(t) {
		for name, rows := range defectResults(keyRow(), "text", "text", "text", "integer", "optInteger", "integer") {
			// A page may hold several rows.
			if name == "two rows" && !op.one {
				continue
			}

			t.Run(op.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(op.outcome(rows...))

				got, err := op.call(fake.store())

				checkErr(t, err, defectOf(op.rejected))

				if len(got) > 0 && got[0].ID != "" {
					t.Errorf("a defective row returned %+v", got)
				}
			})
		}
	}
}

func TestKeyNoRowIsNotFound(t *testing.T) {
	t.Parallel()

	for _, op := range keyReadOps(t) {
		if !op.one {
			continue
		}

		t.Run(op.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(op.outcome())

			_, err := op.call(fake.store())
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("error = %v, want ErrNotFound", err)
			}

			if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
				t.Errorf("a missing key %v is classified; the feature must decide that", err)
			}
		})
	}
}

type keyPaging struct {
	size, returned, keys int
	next                 bool
}

func keyPagingCases() map[string]keyPaging {
	return map[string]keyPaging{
		"no keys":                              {size: 3, returned: 0, keys: 0, next: false},
		"fewer than the limit":                 {size: 3, returned: 2, keys: 2, next: false},
		"exactly the limit: no next page":      {size: 3, returned: 3, keys: 3, next: false},
		"one more than the limit: a next page": {size: 3, returned: 4, keys: 3, next: true},
		"a limit of one, with a next page":     {size: 1, returned: 2, keys: 1, next: true},
		"a limit of one, the last key":         {size: 1, returned: 1, keys: 1, next: false},
		"the default limit":                    {size: 25, returned: 26, keys: 25, next: true},
		"the largest limit":                    {size: 100, returned: 101, keys: 100, next: true},
	}
}

func pageLimitOf(t *testing.T, size int) input.PageLimit {
	t.Helper()

	if size == 25 {
		return mustAgentLimit(t)
	}

	return mustAgentLimit(t, strconv.Itoa(size))
}

type pageResult struct {
	ids  []string
	next string
	args []any
	argc int
	idAt func(int) string
}

type pageWant struct {
	size, ids int
	next      bool
}

func checkPage(t *testing.T, got pageResult, want pageWant) {
	t.Helper()

	if len(got.ids) != want.ids {
		t.Fatalf("page has %d ids, want %d", len(got.ids), want.ids)
	}

	for i, id := range got.ids {
		if id != got.idAt(1000-i) {
			t.Errorf("row %d is %s, want %s: order must be the database's", i, id, got.idAt(1000-i))
		}
	}

	wantNext := ""
	if want.next {
		wantNext = got.idAt(1000 - (want.ids - 1))
	}

	if got.next != wantNext {
		t.Errorf("next = %q, want %q", got.next, wantNext)
	}

	if len(got.args) != got.argc || got.args[2] != int64(want.size+1) {
		t.Errorf("args = %#v, want %d of them with the page size plus one (%d) third", got.args, got.argc, want.size+1)
	}
}

func checkKeyPage(t *testing.T, page store.KeyPage, fake *fakeExec, test keyPaging) {
	t.Helper()

	if page.Keys == nil {
		t.Fatalf("page has nil keys, want %d", test.keys)
	}

	ids := make([]string, len(page.Keys))
	for i, key := range page.Keys {
		ids[i] = key.ID
	}

	checkPage(t, pageResult{ids: ids, next: page.Next, args: fake.calls[0][0].Args, argc: 3, idAt: keyIDAt},
		pageWant{size: test.size, ids: test.keys, next: test.next})
}

func TestListKeysPaging(t *testing.T) {
	t.Parallel()

	for name, test := range keyPagingCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rows := make([][]any, test.returned)
			for i := range rows {
				rows[i] = keyRowAt(1000 - i)
			}

			fake := newFake(returning(rows...))

			page, err := fake.store().ListKeys(
				context.Background(), keyOwner, mustAgentCursor(t), pageLimitOf(t, test.size))
			checkErr(t, err, nil)

			checkKeyPage(t, page, fake, test)
		})
	}

	t.Run("a zero PageLimit is read as 1", func(t *testing.T) {
		t.Parallel()

		fake := newFake(returning(keyRowAt(1000), keyRowAt(999)))

		page, err := fake.store().ListKeys(context.Background(), keyOwner, mustAgentCursor(t), input.PageLimit{})
		checkErr(t, err, nil)

		checkKeyPage(t, page, fake, keyPaging{size: 1, returned: 2, keys: 1, next: true})
	})
}

func TestListKeysMoreRowsThanAsked(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(keyRowAt(5), keyRowAt(4), keyRowAt(3)))

	page, err := fake.store().ListKeys(context.Background(), keyOwner, mustAgentCursor(t), mustAgentLimit(t, "1"))

	checkErr(t, err, defectOf(store.CodeKeyListRejected))

	if page.Keys != nil || page.Next != "" {
		t.Errorf("a defective page returned %+v", page)
	}
}

func TestListKeysStatement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		cursor input.Cursor
		limit  input.PageLimit
		before string
		rows   int64
	}{
		{name: "first page", cursor: mustAgentCursor(t), limit: mustAgentLimit(t), before: "", rows: 26},
		{name: "after a cursor", cursor: mustAgentCursor(t, agentCursorID), limit: mustAgentLimit(t, "7"),
			before: agentCursorID, rows: 8},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning())

			_, err := fake.store().ListKeys(context.Background(), keyOwner, test.cursor, test.limit)
			checkErr(t, err, nil)

			before := test.before
			if before == "" {
				before = store.KeysFirstPage
			}

			checkBatch(t, fake, wantStatement{
				fragments: []string{
					"FROM api_keys k",

					"JOIN secrets s ON s.id = k.id AND s.kind = k.kind",

					"WHERE k.user_id = ?1 AND k.agent_id IS NULL AND k.id < ?2",
					"ORDER BY k.id DESC",
					"LIMIT ?3",
				},
				args: []any{keyOwner, before, test.rows},
			})
		})
	}
}

func TestListKeysFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeKeyListFailed, store.CodeKeyListRejected, keysUnavailable,
		func(s *store.Store) error {
			return lastErr(s.ListKeys(context.Background(), keyOwner, mustAgentCursor(t), mustAgentLimit(t)))
		})
}

func TestGetKeyStatement(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(keyRow()))

	_, err := fake.store().GetKey(context.Background(), keyOwner, mustKeyID(t))
	checkErr(t, err, nil)

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			"FROM api_keys k",
			"JOIN secrets s ON s.id = k.id AND s.kind = k.kind",
			"WHERE k.id = ?1 AND k.user_id = ?2 AND k.agent_id IS NULL",
		},
		args: []any{keyTarget, keyOwner},
	})
}

func TestGetKeyFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeKeyLookupFailed, store.CodeKeyLookupRejected, keysUnavailable,
		func(s *store.Store) error {
			return lastErr(s.GetKey(context.Background(), keyOwner, mustKeyID(t)))
		})
}

type createKeyCase struct {
	name string
	key  store.NewKey
}

func createKeyCases(t *testing.T) []createKeyCase {
	t.Helper()

	expires := time.Unix(1_707_776_123, 0)

	return []createKeyCase{
		{name: "a typical key", key: store.NewKey{
			ID: keyTarget, Owner: keyOwner, Name: mustKeyName(t, "ci"), Scope: issuedOf("agent:read"), Hash: hashOf(1),
			ExpiresAt: expires, MaxActive: 50, CreatedAt: now, Audit: anEvent(store.EventKeyCreate),
		}},
		{name: "a multibyte name, no scopes and another limit", key: store.NewKey{
			ID: keyIDAt(7), Owner: "user-2", Name: mustKeyName(t, "デプロイ 🔑"), Scope: issuedOf(), Hash: hashOf(2),
			ExpiresAt: expires.Add(time.Hour), MaxActive: 1, CreatedAt: now.Add(time.Minute),
			Audit: anEvent(store.EventKeyCreate),
		}},
	}
}

// The owner is a subselect that is NULL when the owner is revoked or at the limit, so no key
// means a failed batch and the secret rolls back.
func TestCreateKeyStatements(t *testing.T) {
	t.Parallel()

	for _, test := range createKeyCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(applied(3))

			err := fake.store().CreateKey(context.Background(), test.key)
			checkErr(t, err, nil)

			key := test.key

			checkBatch(t, fake,
				wantStatement{
					fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
					args:      []any{key.ID, store.KindAPIKey, key.Hash, key.ExpiresAt.Unix(), key.CreatedAt.Unix()},
				},
				wantStatement{
					fragments: []string{
						"INSERT INTO api_keys (id, kind, user_id, agent_id, name, scope)",

						"(SELECT u.id FROM users u WHERE u.id = ?7 AND u.revoked_at IS NULL",

						"AND (SELECT count(*) FROM api_keys a JOIN secrets s ON s.id = a.id AND s.kind = a.kind " +
							"WHERE a.user_id = u.id AND a.agent_id IS NULL " +
							"AND (s.revoked_at IS NULL OR s.revoked_at > ?6) AND s.expires_at > ?6) < ?5)",

						"NULL, ?3, ?4)",
					},
					args: []any{
						key.ID, store.KindAPIKey, key.Name.String(), key.Scope.JSON(), int64(key.MaxActive),
						key.CreatedAt.Unix(), key.Owner,
					},
				},
				// Last: the key insert fails the batch for a revoked owner or one at the limit, so an event is
				// recorded only for a key that exists.
				wantEvent(key.Audit, key.CreatedAt),
			)

			for i := range 2 {
				if strings.Contains(squash(fake.calls[0][i].Query), "'api_key'") {
					t.Errorf("statement %d writes the kind as a literal; bind store.KindAPIKey", i)
				}
			}
		})
	}
}

func TestCreateKeyFailures(t *testing.T) {
	t.Parallel()

	key := createKeyCases(t)[0].key

	runFailures(t, 3, store.CodeKeyCreateFailed, store.CodeKeyCreateRejected, keysUnavailable,
		func(s *store.Store) error { return passErr(s.CreateKey(context.Background(), key)) })
}

func keyWriteFailures(statements int, failed, rejected string) []failure {
	return defectConflicts(infraFailures(statements, failed, rejected, keysUnavailable), rejected)
}

func renameStatements() []wantStatement {
	return []wantStatement{
		{
			fragments: []string{
				"UPDATE api_keys SET name = ?1",

				"WHERE id = ?2 AND user_id = ?3 AND agent_id IS NULL",

				"AND id IN (SELECT s.id FROM secrets s WHERE s.id = ?2 " +
					"AND (s.revoked_at IS NULL OR s.revoked_at > ?4) AND s.expires_at > ?4)",
			},
			args: []any{"renamed", keyTarget, keyOwner, now.Unix()},
		},
		wantEventIfChanged(anEvent(store.EventKeyUpdate), now),
		{
			fragments: []string{"FROM api_keys k", "WHERE k.id = ?1 AND k.user_id = ?2 AND k.agent_id IS NULL"},
			args:      []any{keyTarget, keyOwner},
		},
	}
}

// A key that is no longer active comes back unchanged for the feature to refuse.
func TestRenameKey(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_100)
	revoked := store.Key{
		ID: keyTarget, Name: "ci", Scope: `["agent:read"]`, ExpiresAt: 1_800_000_000, RevokedAt: &revokedAt,
		CreatedAt: 1_700_000_000,
	}
	renamed := store.Key{
		ID: keyTarget, Name: "renamed", Scope: `["agent:read"]`, ExpiresAt: 1_800_000_000, RevokedAt: nil,
		CreatedAt: 1_700_000_000,
	}

	tests := []struct {
		name    string
		outcome outcome
		want    store.Key
		err     error
	}{
		{name: "renamed", outcome: afterWriteAndEvent(1, with(keyRow(), 1, "renamed")), want: renamed},
		{name: "revoked: the write changed nothing", outcome: afterWriteAndEvent(0, keyRevokedRow()), want: revoked},
		{name: "no such key", outcome: afterWriteAndEvent(0), err: store.ErrNotFound},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(test.outcome)

			got, err := fake.store().RenameKey(
				context.Background(), keyOwner, mustKeyID(t), mustKeyName(t, "renamed"), now, anEvent(store.EventKeyUpdate))

			if !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("key = %+v, want %+v", got, test.want)
			}

			checkBatch(t, fake, renameStatements()...)
		})
	}
}

func TestRenameKeyFailures(t *testing.T) {
	t.Parallel()

	for _, f := range keyWriteFailures(3, store.CodeKeyUpdateFailed, store.CodeKeyUpdateRejected) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			_, err := fake.store().RenameKey(
				context.Background(), keyOwner, mustKeyID(t), mustKeyName(t, "renamed"), now, anEvent(store.EventKeyUpdate))

			checkFailure(t, err, f)

			if errors.Is(err, store.ErrNotFound) {
				t.Error("a failure is reported as a missing key")
			}
		})
	}
}

func revokeKeyStatements() []wantStatement {
	return []wantStatement{
		{
			fragments: []string{
				"UPDATE secrets SET revoked_at = ?1",

				"WHERE id = ?2 AND id <> ?4",

				"AND (revoked_at IS NULL OR revoked_at > ?1)",

				"AND id IN (SELECT id FROM api_keys WHERE id = ?2 AND user_id = ?3 AND agent_id IS NULL)",
			},
			args: []any{now.Unix(), keyTarget, keyOwner, keyPresented},
		},
		// Directly after the revoke, so its change count is the revoke's: a repeat or a miss records nothing.
		wantEventIfChanged(keyRevokeEvent, now),
		{
			fragments: []string{
				"FROM api_keys k",

				"WHERE k.id = ?1 AND k.user_id = ?2 AND k.agent_id IS NULL AND k.id <> ?3",
			},
			args: []any{keyTarget, keyOwner, keyPresented},
		},
	}
}

func TestRevokeKey(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_100)
	revoked := store.Key{
		ID: keyTarget, Name: "ci", Scope: `["agent:read"]`, ExpiresAt: 1_800_000_000, RevokedAt: &revokedAt,
		CreatedAt: 1_700_000_000,
	}

	tests := []struct {
		name    string
		outcome outcome
		want    store.Key
		err     error
	}{
		{name: "revoked now", outcome: afterWriteAndEvent(1, keyRevokedRow()), want: revoked},
		{name: "revoked already: the write changed nothing", outcome: afterWriteAndEvent(0, keyRevokedRow()), want: revoked},
		{name: "no such key, or the presented credential", outcome: afterWriteAndEvent(0), err: store.ErrNotFound},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(test.outcome)

			got, err := fake.store().RevokeKey(context.Background(), keyOwner, mustKeyID(t), keyPresented, now, keyRevokeEvent)

			if !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("key = %+v, want %+v", got, test.want)
			}

			checkBatch(t, fake, revokeKeyStatements()...)
		})
	}
}

func TestRevokeKeyFailures(t *testing.T) {
	t.Parallel()

	for _, f := range keyWriteFailures(3, store.CodeKeyRevokeFailed, store.CodeKeyRevokeRejected) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			_, err := fake.store().RevokeKey(context.Background(), keyOwner, mustKeyID(t), keyPresented, now, keyRevokeEvent)

			checkFailure(t, err, f)

			if errors.Is(err, store.ErrNotFound) {
				t.Error("a failure is reported as a missing key")
			}
		})
	}
}

func TestKeyQueriesAreChecked(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	for _, name := range []string{
		"keyListQuery", "keyGetQuery", "insertUserKeyQuery", "keyRenameQuery", "keyRevokeQuery", "keyRevokeReadQuery",
		"insertSecretQuery",
	} {
		if _, ok := queries[name]; !ok {
			t.Errorf("query %s was not found", name)
		}
	}
}

// A key of another user, or of an agent, must be neither seen nor changed.
func TestKeyQueriesScopeToTheOwnersOwnKeys(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	for _, name := range []string{
		"keyListQuery", "keyGetQuery", "keyRenameQuery", "keyRevokeQuery", "keyRevokeReadQuery",
	} {
		text := squash(queries[name])

		if !strings.Contains(text, "user_id = ?") || !strings.Contains(text, "agent_id IS NULL") {
			t.Errorf("%s does not match on the owner and on no agent:\n%s", name, text)
		}
	}
}

func TestKeyCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeKeyListFailed, "key_list_failed"},
		{store.CodeKeyListRejected, "key_list_rejected"},
		{store.CodeKeyLookupFailed, "key_lookup_failed"},
		{store.CodeKeyLookupRejected, "key_lookup_rejected"},
		{store.CodeKeyCreateFailed, "key_create_failed"},
		{store.CodeKeyCreateRejected, "key_create_rejected"},
		{store.CodeKeyUpdateFailed, "key_update_failed"},
		{store.CodeKeyUpdateRejected, "key_update_rejected"},
		{store.CodeKeyRevokeFailed, "key_revoke_failed"},
		{store.CodeKeyRevokeRejected, "key_revoke_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}

func TestKeysFirstPageSortsAboveEveryID(t *testing.T) {
	t.Parallel()

	if store.KeysFirstPage != store.AgentsFirstPage {
		t.Errorf("the keys' first page bound %q differs from the agents' %q", store.KeysFirstPage, store.AgentsFirstPage)
	}

	if store.KeysFirstPage <= agentLargestID {
		t.Errorf("the first page bound %q does not sort above the greatest id %q", store.KeysFirstPage, agentLargestID)
	}

	_, err := input.ParseID(store.KeysFirstPage)
	if err == nil {
		t.Errorf("the first page bound %q parses as an id", store.KeysFirstPage)
	}
}
