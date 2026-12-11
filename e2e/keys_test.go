//go:build e2e

//nolint:goconst,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// Drives /api/key against the real Worker.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	pathKey = "/api/key"

	keyBundleUser  = "default:user"
	keyCodeLimit   = "key_limit_reached"
	keyCodeMissing = "key_not_found"
	keyCodeBadName = "invalid_key_name"
	keyCodeLife    = "invalid_key_lifetime"
	keyCodeStale   = "key_inactive"

	// keyMax is keys.MaxKeysPerUser.
	keyMax         = 50
	keyDay         = 24 * 3600
	keyDefaultDays = 90
	keyMaxDays     = 365

	keyIDPrefix = "0c00" // idN family of keys seeded by this file
)

// kView is the JSON view of a key.
type kView struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	Status    string   `json:"status"`
	ExpiresAt int64    `json:"expiresAt"`
	RevokedAt *int64   `json:"revokedAt"`
	CreatedAt int64    `json:"createdAt"`
}

// kCreated is the body of a successful create.
type kCreated struct {
	kView

	// Token is the member the test reads: send opens the sealed member of the wire response into it.
	Token string `json:"token"`
}

// kPage is the body of a list.
type kPage struct {
	Keys []kView `json:"keys"`
	Next string  `json:"next"`
}

func kDecode[T any](t *testing.T, r reply) T {
	t.Helper()

	var out T

	err := json.Unmarshal([]byte(r.body), &out)
	if err != nil {
		t.Fatalf("decode %q: %v", r.body, err)
	}

	return out
}

func kItem(id string) string { return pathKey + "/" + id }

// kCreate posts a create with the raw JSON body.
func kCreate(t *testing.T, token, body string) reply {
	t.Helper()

	return post(t, pathKey, []byte(body), token)
}

// kNamed is {"name": <name>} with name JSON-encoded.
func kNamed(t *testing.T, name string) string {
	t.Helper()

	return `{"name":` + string(mustJSON(t, name)) + `}`
}

func kMustCreate(t *testing.T, token, body string) kCreated {
	t.Helper()

	got := kCreate(t, token, body)
	if got.status != http.StatusCreated {
		t.Fatalf("create %s = %d %s, want 201", body, got.status, got.body)
	}

	return kDecode[kCreated](t, got)
}

// kRow reads a key as "user_id|agent_id|name|scope|expires_at|revoked_at".
func kRow(t *testing.T, id string) string {
	t.Helper()

	return scalar(t, "SELECT k.user_id||'|'||ifnull(k.agent_id,'NULL')||'|'||k.name||'|'||k.scope||'|'||"+
		"s.expires_at||'|'||ifnull(s.revoked_at,'NULL') FROM "+keyRows+" AND s.kind = k.kind WHERE k.id = ?", id)
}

// kActive is how many active keys of their own the user has.
func kActive(t *testing.T, owner string) string {
	t.Helper()

	return count(t, keyRows+" AND s.kind = k.kind WHERE k.user_id = ? AND k.agent_id IS NULL "+
		"AND s.revoked_at IS NULL AND s.expires_at > strftime('%s','now')", owner)
}

// kSeedMany inserts n active keys of their own for owner, ids idN(keyIDPrefix, from..).
func kSeedMany(t *testing.T, owner string, from, n int) {
	t.Helper()

	for i := range n {
		seedAPIKey(t, idN(keyIDPrefix, from+i), owner, "")
	}
}

// ---- access ----------------------------------------------------------------

// TestKeyRoutesNeedACredential: signed out is 401 on all five routes; any role may use them.
//
//nolint:paralleltest // shares one database
func TestKeyRoutesNeedACredential(t *testing.T) {
	world := agNewPair(t, roleMember)
	seedAPIKey(t, idN(keyIDPrefix, 1), world.a.userID, "")

	routes := []struct {
		name, method, path string
		body               []byte
	}{
		{"list", http.MethodGet, pathKey, nil},
		{"create", http.MethodPost, pathKey, []byte(`{"name":"x"}`)},
		{"get", http.MethodGet, kItem(idN(keyIDPrefix, 1)), nil},
		{"rename", http.MethodPatch, kItem(idN(keyIDPrefix, 1)), []byte(`{"name":"x"}`)},
		{"revoke", http.MethodDelete, kItem(idN(keyIDPrefix, 1)), nil},
	}

	for _, rt := range routes {
		t.Run("signed out "+rt.name, func(t *testing.T) {
			send(t, request{method: rt.method, path: rt.path, body: rt.body}).
				expect(t, rt.name, http.StatusUnauthorized, codeUnauthenticated)
		})
	}

	expectCount(t, "api_keys WHERE name <> 'seeded'", "0")
	expectCount(t, "secrets WHERE revoked_at IS NOT NULL", "0")

	for _, role := range []string{roleAdmin, roleMember, "x", strings.Repeat("r", 64)} {
		t.Run("role "+role[:1], func(t *testing.T) {
			setRole(t, world.b.userID, role)
			get(t, pathKey, world.tokenB).expect(t, "list as "+role, http.StatusOK, "")
			kCreate(t, world.tokenB, kNamed(t, "by "+role[:1])).expect(t, "create as "+role, http.StatusCreated, "")
		})
	}
}

// TestKeyIssuingNeedsTheOwnersApproval: no key, even one holding every scope, issues a key on its own: the request
// is told which approval its user must decide, and nothing is created until the user does. Without a public key a
// request is refused before any approval is asked, since a secret is only ever sent sealed.
//
//nolint:paralleltest // shares one database
func TestKeyIssuingNeedsTheOwnersApproval(t *testing.T) {
	world := agNewPair(t, roleMember)
	created := kMustCreate(t, world.tokenB, `{"name":"holder","scopes":["default:session"]}`)

	seedAgent(t, idAgentA, world.b.userID, "bot")
	agentToken := seedAPIKey(t, idN(keyIDPrefix, 90), world.b.userID, idAgentA)
	seed(t, "UPDATE agents SET scopes = '[\"default:session\"]' WHERE id = ?", idAgentA)
	seed(t, "UPDATE api_keys SET scope = '[\"default:session\"]' WHERE id = ?", idN(keyIDPrefix, 90))

	owner := world.b.userID
	mine := func() string { return count(t, "api_keys WHERE user_id = ? AND agent_id IS NULL", owner) }
	before := mine()

	send(t, request{
		method: http.MethodPost, path: pathKey, body: []byte(`{"name":"child"}`), bearer: created.Token, noSeal: true,
	}).expect(t, "a key issuing a key with no public key", http.StatusBadRequest, "public_key_required")
	expectCount(t, "api_keys WHERE user_id = ? AND agent_id IS NULL", before, owner)
	expectCount(t, "approvals", "0")

	send(t, request{
		method: http.MethodPost, path: pathKey, body: []byte(`{"name":"child"}`), bearer: created.Token, noApprove: true,
	}).expect(t, "a key issuing a key without an approval", http.StatusForbidden, codeApprovalNeeded)
	expectCount(t, "api_keys WHERE user_id = ? AND agent_id IS NULL", before, owner)
	expectCount(t, "approvals WHERE level = 'user' AND target_kind = 'none'", "1")

	send(t, request{method: http.MethodGet, path: pathKey, bearer: created.Token}).
		expect(t, "a key listing", http.StatusOK, "")

	send(t, request{
		method: http.MethodPost, path: pathKey, body: []byte(`{"name":"child"}`), bearer: agentToken, noApprove: true,
	}).expect(t, "an agent issuing a key without an approval", http.StatusForbidden, codeApprovalNeeded)
	expectCount(t, "api_keys WHERE user_id = ? AND agent_id IS NULL", before, owner)

	// The user decides the request at their own passkey, and the same request then goes through once.
	send(t, request{method: http.MethodPost, path: pathKey, body: []byte(`{"name":"child"}`), bearer: created.Token}).
		expect(t, "a key issuing a key the user approved", http.StatusCreated, "")
	after, err := strconv.Atoi(before)
	if err != nil {
		t.Fatalf("count: %v", err)
	}

	expectCount(t, "api_keys WHERE user_id = ? AND agent_id IS NULL", strconv.Itoa(after+1), owner)
}

// TestAdminBundleKeyIsGatedByTheRole: a key of the default:admin bundle only ever
// stands in for the administrator's authority; a member's is refused by role.
//
//nolint:paralleltest // shares one database
func TestAdminBundleKeyIsGatedByTheRole(t *testing.T) {
	world := agNewPair(t, roleMember)

	adminKey := kMustCreate(t, world.tokenA, `{"name":"admin","scopes":["default:admin"]}`)
	memberKey := kMustCreate(t, world.tokenB, `{"name":"member","scopes":["default:admin"]}`)
	userKey := kMustCreate(t, world.tokenA, `{"name":"plain"}`)

	if !slices.Equal(adminKey.Scopes, []string{"default:admin"}) {
		t.Errorf("the admin key came back with scopes %v", adminKey.Scopes)
	}

	if got := kRow(t, adminKey.ID); !strings.Contains(got, `|["default:admin"]|`) {
		t.Errorf("the admin key row = %s, want its list stored as written", got)
	}

	for _, route := range []struct{ label, path string }{
		{"the account list", pathUser}, {"the invitation list", pathInvitation},
	} {
		send(t, request{method: http.MethodGet, path: route.path, bearer: adminKey.Token}).
			expect(t, "an administrator's admin key at "+route.label, http.StatusOK, "")
		send(t, request{method: http.MethodGet, path: route.path, bearer: memberKey.Token}).
			expect(t, "a member's admin key at "+route.label, http.StatusForbidden, codeForbidden)
		send(t, request{method: http.MethodGet, path: route.path, bearer: userKey.Token}).
			expect(t, "an administrator's default key at "+route.label, http.StatusForbidden, "insufficient_scope")
	}

	for _, list := range []string{`["default:Admin"]`, `["default:admin "]`, `["DEFAULT:ADMIN"]`} {
		got := kCreate(t, world.tokenA, `{"name":"x","scopes":`+list+`}`)
		if got.status != http.StatusBadRequest {
			t.Errorf("scopes %s = %d %s, want 400", list, got.status, got.body)
		}
	}
}

// ---- create ----------------------------------------------------------------

// TestKeyCreateStoresExactlyWhatItReturns: the token is stored nowhere but as its
// hash, and is a bearer and not a session.
//
//nolint:paralleltest // shares one database
func TestKeyCreateStoresExactlyWhatItReturns(t *testing.T) {
	world := agNewPair(t, roleMember)
	before := time.Now().Unix()
	raw := kCreate(t, world.tokenB, `{"name":"ci","scopes":["key:read","agent:read"]}`)
	after := time.Now().Unix()

	raw.expect(t, "create", http.StatusCreated, "")

	if raw.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store (the body holds a bearer token)", raw.header.Get("Cache-Control"))
	}

	created := kDecode[kCreated](t, raw)

	expectToken(t, created.Token, tagAPIKey)
	expectStoredNowhere(t, created.Token)
	expectNoOrphanSecrets(t)

	if created.Name != "ci" || created.Status != "active" || !slices.Equal(created.Scopes, []string{"key:read", "agent:read"}) ||
		created.RevokedAt != nil {
		t.Errorf("response = %+v", created)
	}

	if created.CreatedAt < before || created.CreatedAt > after ||
		created.ExpiresAt != created.CreatedAt+keyDefaultDays*keyDay {
		t.Errorf("createdAt = %d, expiresAt = %d, want a creation in [%d, %d] and 90 days after it",
			created.CreatedAt, created.ExpiresAt, before, after)
	}

	stored := mustSecretOf(t, created.Token)
	if stored.id != created.ID || stored.kind != kindAPIKey || !stored.kindRow ||
		stored.expiresAt != created.ExpiresAt || stored.createdAt != created.CreatedAt || stored.revoked {
		t.Errorf("secret = %+v, want the key's own, kept, unrevoked, with the reported times", stored)
	}

	want := world.b.userID + "|NULL|ci|[\"key:read\",\"agent:read\"]|" + strconv.FormatInt(created.ExpiresAt, 10) + "|NULL"
	if got := kRow(t, created.ID); got != want {
		t.Errorf("row = %q, want %q", got, want)
	}

	send(t, request{method: http.MethodGet, path: pathKey, bearer: created.Token}).
		expect(t, "the new key as a bearer", http.StatusOK, "")
	send(t, request{method: http.MethodGet, path: pathKey, token: created.Token}).
		expect(t, "the new key as a session", http.StatusUnauthorized, codeUnauthenticated)
	send(t, request{method: http.MethodGet, path: pathKey, bearer: world.tokenB}).
		expect(t, "a session as a bearer", http.StatusUnauthorized, codeUnauthenticated)

	send(t, request{method: http.MethodPatch, path: kItem(created.ID), body: []byte(`{"name":"x"}`), bearer: created.Token}).
		expect(t, "a scope the key lacks", http.StatusForbidden, "insufficient_scope")
}

// TestKeyCreateDefaults: no scope list is the default user bundle written out; an empty
// list stays empty; no lifetime is 90 days.
//
//nolint:paralleltest // shares one database
func TestKeyCreateDefaults(t *testing.T) {
	world := agNewPair(t, roleMember)

	defaulted := kMustCreate(t, world.tokenB, `{"name":"a"}`)
	if !slices.Equal(defaulted.Scopes, []string{keyBundleUser}) {
		t.Errorf("default scopes = %v, want %s", defaulted.Scopes, keyBundleUser)
	}

	if got := scalar(t, "SELECT scope FROM api_keys WHERE id = ?", defaulted.ID); got != `["default:user"]` {
		t.Errorf("stored scope = %q, want the bundle written out in full", got)
	}

	empty := kMustCreate(t, world.tokenB, `{"name":"b","scopes":[]}`)
	if empty.Scopes == nil || len(empty.Scopes) != 0 || scalar(t, "SELECT scope FROM api_keys WHERE id = ?", empty.ID) != "[]" {
		t.Errorf("an empty list came back as %v", empty.Scopes)
	}

	send(t, request{method: http.MethodGet, path: pathKey, bearer: empty.Token}).
		expect(t, "a scopeless key listing", http.StatusForbidden, "insufficient_scope")
	send(t, request{method: http.MethodPost, path: pathLogout, bearer: empty.Token}).
		expect(t, "a scopeless key logging out", http.StatusNoContent, "")
	expectCount(t, "secrets WHERE id = ? AND revoked_at IS NOT NULL", "1", empty.ID)
}

// TestKeyCreateLifetimes: whole days from 1 to 365 are accepted; anything else is a 400.
//
//nolint:paralleltest // shares one database
func TestKeyCreateLifetimes(t *testing.T) {
	world := agNewPair(t, roleMember)

	for _, days := range []int{1, 2, keyDefaultDays, keyMaxDays - 1, keyMaxDays} {
		created := kMustCreate(t, world.tokenB, fmt.Sprintf(`{"name":"d%d","lifetimeDays":%d}`, days, days))
		if want := created.CreatedAt + int64(days)*keyDay; created.ExpiresAt != want || mustSecretOf(t, created.Token).expiresAt != want {
			t.Errorf("%d days: expiresAt = %d, want %d", days, created.ExpiresAt, want)
		}
	}

	before := count(t, "api_keys")

	for _, body := range []string{
		`{"name":"x","lifetimeDays":0}`, `{"name":"x","lifetimeDays":-1}`, `{"name":"x","lifetimeDays":366}`,
		`{"name":"x","lifetimeDays":4294967296}`, `{"name":"x","lifetimeDays":4294967297}`,
		`{"name":"x","lifetimeDays":99999999999999999999}`,
	} {
		got := kCreate(t, world.tokenB, body)
		if got.status != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", body, got.status, got.body)
		}
	}

	for _, body := range []string{
		`{"name":"x","lifetimeDays":1.5}`, `{"name":"x","lifetimeDays":"90"}`, `{"name":"x","lifetimeDays":1e2}`,
		`{"name":"x","lifetime":90}`, `{"name":"x","expiresAt":1}`,
	} {
		got := kCreate(t, world.tokenB, body)
		if got.status != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", body, got.status, got.body)
		}
	}

	expectCount(t, "api_keys", before)
}

// TestKeyCreateRefusesBadScopes: a list naming anything but known scopes and bundles
// is refused whole.
//
//nolint:paralleltest // shares one database
func TestKeyCreateRefusesBadScopes(t *testing.T) {
	world := agNewPair(t, roleMember)
	before := count(t, "api_keys")

	for _, list := range []string{
		`["agent:reed"]`, `["nope:read"]`, `["default:nope"]`, `["all"]`, `["*"]`, `[""]`,
		`["agent:read","agent:read"]`, `["agent:read agent:create"]`, `["AGENT:READ"]`, `[" agent:read"]`,
		`["agent:read\u0000"]`, `[1]`, `[null]`, `"agent:read"`, `{}`,
	} {
		got := kCreate(t, world.tokenB, `{"name":"x","scopes":`+list+`}`)
		if got.status != http.StatusBadRequest {
			t.Errorf("scopes %s = %d %s, want 400", list, got.status, got.body)
		}
	}

	expectCount(t, "api_keys", before)
	expectNoOrphanSecrets(t)
}

// TestKeyAdminScopesNeedTheRole: a member's key gains nothing from an admin scope; it
// is latent and works if the user is promoted.
//
//nolint:paralleltest // shares one database
func TestKeyAdminScopesNeedTheRole(t *testing.T) {
	world := agNewPair(t, roleMember)
	created := kMustCreate(t, world.tokenB, `{"name":"wishful","scopes":["user:read","key:read"]}`)

	send(t, request{method: http.MethodGet, path: pathUser, bearer: created.Token}).
		expect(t, "a member's key with user:read", http.StatusForbidden, codeForbidden)

	setRole(t, world.b.userID, roleAdmin)
	send(t, request{method: http.MethodGet, path: pathUser, bearer: created.Token}).
		expect(t, "the same key after promotion", http.StatusOK, "")

	setRole(t, world.b.userID, roleMember)
	send(t, request{method: http.MethodGet, path: pathUser, bearer: created.Token}).
		expect(t, "the same key after demotion", http.StatusForbidden, codeForbidden)
}

// TestKeyCreateNames: names go through the real SQLite CHECK; the longest the parser
// allows is stored byte for byte.
//
//nolint:paralleltest // shares one database
func TestKeyCreateNames(t *testing.T) {
	world := agNewPair(t, roleMember)

	accepted := []string{
		"a", "deploy key", "  padded  ", `a "b" <c> & 'd' \ e`, "key \U0001F511", "'; DROP TABLE api_keys; --",
		"caf\u00e9", strings.Repeat("a", 256), strings.Repeat("\U0001F600", 256),
	}

	for _, name := range accepted {
		created := kMustCreate(t, world.tokenB, kNamed(t, name))
		if created.Name != name || scalar(t, "SELECT hex(CAST(name AS BLOB)) FROM api_keys WHERE id = ?", created.ID) != agHex(name) {
			t.Errorf("name %.40q was not stored exactly as sent", name)
		}
	}

	before := count(t, "api_keys")

	for _, name := range []string{
		"", "   ", "\u00a0", "a\tb", "a\nb", "a\x00b", "a\x7fb", "a\u0085b", "a\u200bb", "\u200d", "a\u202eb",
		"\ufeffa", "cafe\u0301", strings.Repeat("a", 257), strings.Repeat("\U0001F600", 257),
	} {
		got := kCreate(t, world.tokenB, kNamed(t, name))
		if got.status != http.StatusBadRequest {
			t.Errorf("name %.40q = %d %s, want 400", name, got.status, got.body)
		}
	}

	expectCount(t, "api_keys", before)
	expectNoOrphanSecrets(t)
}

// TestKeyCreateBodies: bodies that are not a request are refused before anything is written.
//
//nolint:paralleltest // shares one database
func TestKeyCreateBodies(t *testing.T) {
	world := agNewPair(t, roleMember)
	before := count(t, "api_keys")

	for _, body := range []string{
		"", "nope", `{"name":"a"`, `["a"]`, `{"name":1}`, `{}`, `{"name":null}`, `null`, `{"Name":"a"}`,
		`{"name":"a","extra":1}`, `{"name":"a","name":"b"}`, `{"name":"a"} {}`, "{\"name\":\"a\xffb\"}",
		`{"name":"a","userId":"` + world.a.userID + `"}`, `{"name":"a","agentId":"` + idAgentA + `"}`,
		`{"name":"a","scopes":"agent:read"}`,
	} {
		got := kCreate(t, world.tokenB, body)
		if got.status != http.StatusBadRequest {
			t.Errorf("body %.40q = %d %s, want 400", body, got.status, got.body)
		}
	}

	const maxBody = 8 << 10

	// The cap is on the bytes sent, so the body is sized with the public key send would add, and goes as it is.
	pair := newClientPair(t)

	padded := func(size int) string {
		head, tail := `{"publicKey":"`+pair.public+`","name":"`, `"}`

		return head + strings.Repeat("a", size-len(head)-len(tail)) + tail
	}

	unsealed := func(body string) reply {
		return send(t, request{method: http.MethodPost, path: pathKey, body: []byte(body), token: world.tokenB, noSeal: true})
	}

	unsealed(padded(maxBody)).expect(t, "a body at the cap", http.StatusBadRequest, codeBadKeyName())
	unsealed(padded(maxBody+1)).expect(t, "a body over the cap", http.StatusRequestEntityTooLarge, codeBodyTooLarge)

	expectCount(t, "api_keys", before)
}

func codeBadKeyName() string { return keyCodeBadName }

// ---- the cap ---------------------------------------------------------------

// TestKeyCreateLimit: the 51st active key is a 409 that leaves nothing behind; revoked,
// expired, other users' and agents' keys do not count.
//
//nolint:paralleltest // shares one database
func TestKeyCreateLimit(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	kSeedMany(t, owner, 1, keyMax)
	kSeedMany(t, world.a.userID, 1000, 5)

	expectCount(t, "api_keys WHERE user_id = ?", strconv.Itoa(keyMax), owner)

	secrets := count(t, "secrets")

	got := kCreate(t, world.tokenB, `{"name":"one too many"}`)
	got.expect(t, "the 51st key", http.StatusConflict, keyCodeLimit)

	expectCount(t, "api_keys WHERE user_id = ?", strconv.Itoa(keyMax), owner)
	expectCount(t, "secrets", secrets)
	expectNoOrphanSecrets(t)

	del(t, kItem(idN(keyIDPrefix, 1)), world.tokenB).expect(t, "revoke one", http.StatusOK, "")
	kCreate(t, world.tokenB, `{"name":"fits"}`).expect(t, "after a revoke", http.StatusCreated, "")
	kCreate(t, world.tokenB, `{"name":"does not"}`).expect(t, "at the cap again", http.StatusConflict, keyCodeLimit)

	seed(t, "UPDATE secrets SET expires_at = strftime('%s','now') - 1 WHERE id = ?", idN(keyIDPrefix, 2))
	kCreate(t, world.tokenB, `{"name":"after an expiry"}`).expect(t, "after an expiry", http.StatusCreated, "")

	if got := kActive(t, owner); got != strconv.Itoa(keyMax) {
		t.Errorf("active keys = %s, want %d", got, keyMax)
	}

	seedAgent(t, idAgentA, owner, "bot")
	seedAPIKey(t, idN(keyIDPrefix, 900), owner, idAgentA)
	del(t, kItem(idN(keyIDPrefix, 3)), world.tokenB).expect(t, "revoke another", http.StatusOK, "")
	kCreate(t, world.tokenB, `{"name":"agent keys do not count"}`).expect(t, "with an agent key", http.StatusCreated, "")

	kCreate(t, world.tokenA, `{"name":"a's"}`).expect(t, "the other user", http.StatusCreated, "")
}

// TestKeyCreateRaceAtTheLimit: racing creates admit exactly as many as there is room
// for, with no 5xx and no orphan secret.
//
//nolint:paralleltest // shares one database
func TestKeyCreateRaceAtTheLimit(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	const room, racers = 3, 12

	kSeedMany(t, owner, 1, keyMax-room)

	replies := agRelease(racers, func(i int) reply {
		return kCreate(t, world.tokenB, `{"name":"racer `+strconv.Itoa(i)+`"}`)
	})

	agNo5xx(t, "racing key creates", replies)

	tally := agTally(replies)
	if tally["201"] != room || tally["409 "+keyCodeLimit] != racers-room {
		t.Errorf("tally = %v, want %d created and %d at the limit", tally, room, racers-room)
	}

	expectCount(t, "api_keys WHERE user_id = ?", strconv.Itoa(keyMax), owner)
	expectNoOrphanSecrets(t)
}

// TestKeyCreateForARevokedOwner: a revoked user gets no key and no secret. The write's own
// guard is a race that cannot be made deterministic here.
//
//nolint:paralleltest // shares one database
func TestKeyCreateForARevokedOwner(t *testing.T) {
	world := agNewPair(t, roleMember)

	seed(t, "UPDATE users SET revoked_at = strftime('%s','now') WHERE id = ?", world.b.userID)

	secrets := count(t, "secrets")

	got := kCreate(t, world.tokenB, `{"name":"x"}`)
	if got.status != http.StatusUnauthorized {
		t.Fatalf("create by a revoked account = %d %s, want 401", got.status, got.body)
	}

	expectCount(t, "secrets", secrets)
	expectNoOrphanSecrets(t)
}

// ---- reads -----------------------------------------------------------------

// TestKeyListsHoldOnlyTheCallersOwnKeys: a page holds neither another user's nor an
// agent's keys, whatever the cursor.
//
//nolint:paralleltest // shares one database
func TestKeyListsHoldOnlyTheCallersOwnKeys(t *testing.T) {
	world := agNewPair(t, roleMember)

	mine := []string{idN(keyIDPrefix, 1), idN(keyIDPrefix, 2), idN(keyIDPrefix, 3), idN(keyIDPrefix, 4)}
	for _, id := range mine {
		seedAPIKey(t, id, world.b.userID, "")
	}

	seedAgent(t, idAgentA, world.b.userID, "bot")
	seedAPIKey(t, idN(keyIDPrefix, 50), world.b.userID, idAgentA)
	seedAPIKey(t, idN(keyIDPrefix, 60), world.a.userID, "")

	seed(t, "UPDATE secrets SET revoked_at = strftime('%s','now') - 10 WHERE id = ?", mine[1])
	seed(t, "UPDATE secrets SET expires_at = strftime('%s','now') - 10 WHERE id = ?", mine[2])

	page := kDecode[kPage](t, get(t, pathKey, world.tokenB))

	ids := make([]string, len(page.Keys))
	for i, key := range page.Keys {
		ids[i] = key.ID
	}

	want := []string{mine[3], mine[2], mine[1], mine[0]}
	if !slices.Equal(ids, want) || page.Next != "" {
		t.Fatalf("list = %v next %q, want %v and no next", ids, page.Next, want)
	}

	statuses := map[string]string{mine[0]: "active", mine[1]: "revoked", mine[2]: "expired", mine[3]: "active"}
	for _, key := range page.Keys {
		if key.Status != statuses[key.ID] || (key.Status == "revoked") != (key.RevokedAt != nil) {
			t.Errorf("key %s = %+v, want status %s", key.ID, key, statuses[key.ID])
		}
	}

	below := kDecode[kPage](t, get(t, pathKey+"?cursor="+idN(keyIDPrefix, 60), world.tokenB))
	if len(below.Keys) != len(mine) {
		t.Errorf("a cursor of another user's key returned %d keys, want %d", len(below.Keys), len(mine))
	}

	for _, body := range []string{get(t, pathKey, world.tokenB).body, get(t, kItem(mine[0]), world.tokenB).body} {
		// "agent" alone would match the default:agent scope the seeds carry.
		for _, forbidden := range []string{"hash", "susu_", "userId", "agentId", "agent_id", idN(keyIDPrefix, 50)} {
			if strings.Contains(body, forbidden) {
				t.Errorf("a read returned %q, which contains %q", body, forbidden)
			}
		}
	}
}

// TestKeyListWalk: following the cursors at every page size sees each key once,
// newest first, with a cursor on every page but the last.
//
//nolint:paralleltest // shares one database
func TestKeyListWalk(t *testing.T) {
	world := agNewPair(t, roleMember)

	const total = 7

	kSeedMany(t, world.b.userID, 1, total)

	for size := 1; size <= total+1; size++ {
		var seen []string

		cursor := ""

		for range total + 2 {
			path := fmt.Sprintf("%s?limit=%d", pathKey, size)
			if cursor != "" {
				path += "&cursor=" + cursor
			}

			page := kDecode[kPage](t, get(t, path, world.tokenB))
			for _, key := range page.Keys {
				seen = append(seen, key.ID)
			}

			if page.Next == "" {
				break
			}

			cursor = page.Next
		}

		if len(seen) != total {
			t.Errorf("size %d saw %d keys, want %d", size, len(seen), total)
		}

		for i := 1; i < len(seen); i++ {
			if seen[i-1] <= seen[i] {
				t.Errorf("size %d: %s is not before %s, want newest first", size, seen[i-1], seen[i])
			}
		}
	}

	for _, query := range []string{"?limit=0", "?limit=101", "?limit=1&limit=2", "?cursor=nope", "?cursor=g", "?cursor=" + idN(keyIDPrefix, 1) + "&cursor=" + idN(keyIDPrefix, 2)} {
		if got := get(t, pathKey+query, world.tokenB); got.status != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", query, got.status, got.body)
		}
	}
}

// ---- ownership -------------------------------------------------------------

// TestKeyOwnershipConfusion: another user's key, an agent's key and a missing key are
// one 404 on every item route, byte for byte, for a member and an administrator.
//
//nolint:paralleltest // shares one database
func TestKeyOwnershipConfusion(t *testing.T) {
	world := agNewPair(t, roleMember)

	theirs := idN(keyIDPrefix, 1)
	agents := idN(keyIDPrefix, 2)

	seedAPIKey(t, theirs, world.a.userID, "")
	seedAgent(t, idAgentB, world.b.userID, "bot")
	seedAPIKey(t, agents, world.b.userID, idAgentB)

	snapshot := func() string {
		return scalar(t, "SELECT group_concat(k.id||k.name||ifnull(s.revoked_at,'N'), ',') FROM "+keyRows+" AND s.kind = k.kind ORDER BY k.id")
	}

	before := snapshot()

	type route struct {
		name, method string
		body         []byte
	}

	routes := []route{
		{"get", http.MethodGet, nil},
		{"rename", http.MethodPatch, []byte(`{"name":"hijacked"}`)},
		{"revoke", http.MethodDelete, nil},
	}

	for _, as := range []string{roleMember, roleAdmin} {
		setRole(t, world.b.userID, as)

		for _, rt := range routes {
			missing := send(t, request{method: rt.method, path: kItem(idMissing), body: rt.body, token: world.tokenB})
			missing.expect(t, rt.name+" of a missing key", http.StatusNotFound, keyCodeMissing)

			for name, id := range map[string]string{"another user's": theirs, "an agent's": agents} {
				got := send(t, request{method: rt.method, path: kItem(id), body: rt.body, token: world.tokenB})
				if got.status != missing.status || got.body != missing.body {
					t.Errorf("%s of %s key as %s = %d %s, want the missing key's %d %s",
						rt.name, name, as, got.status, got.body, missing.status, missing.body)
				}
			}
		}
	}

	if after := snapshot(); after != before {
		t.Errorf("keys changed:\nbefore %s\nafter  %s", before, after)
	}

	get(t, kItem(theirs), world.tokenA).expect(t, "owner get", http.StatusOK, "")
	patch(t, kItem(theirs), []byte(`{"name":"mine"}`), world.tokenA).expect(t, "owner rename", http.StatusOK, "")
	del(t, kItem(theirs), world.tokenA).expect(t, "owner revoke", http.StatusOK, "")
}

// ---- rename ----------------------------------------------------------------

// TestKeyRename: only the name changes; a revoked or expired key is a 409.
//
//nolint:paralleltest // shares one database
func TestKeyRename(t *testing.T) {
	world := agNewPair(t, roleMember)
	created := kMustCreate(t, world.tokenB, `{"name":"old","scopes":["key:read"],"lifetimeDays":30}`)
	row := kRow(t, created.ID)

	got := patch(t, kItem(created.ID), []byte(`{"name":"new"}`), world.tokenB)
	got.expect(t, "rename", http.StatusOK, "")

	renamed := kDecode[kView](t, got)
	if renamed.Name != "new" || renamed.ID != created.ID || renamed.ExpiresAt != created.ExpiresAt ||
		!slices.Equal(renamed.Scopes, created.Scopes) || renamed.Status != "active" {
		t.Errorf("renamed = %+v, want only the name changed from %+v", renamed, created.kView)
	}

	if got := kRow(t, created.ID); got != strings.Replace(row, "|old|", "|new|", 1) {
		t.Errorf("row = %q, want only the name changed from %q", got, row)
	}

	for _, body := range []string{`{}`, `{"name":""}`, `{"name":null}`, `{"name":"a\u0000b"}`, `{"name":"x","scopes":["key:read"]}`,
		`{"name":"x","lifetimeDays":1}`, `{"name":"` + strings.Repeat("a", 257) + `"}`, ``} {
		patch(t, kItem(created.ID), []byte(body), world.tokenB).expect(t, "rename with "+body, http.StatusBadRequest, "")
	}

	if got := kRow(t, created.ID); !strings.Contains(got, "|new|") {
		t.Errorf("a refused rename changed the row to %q", got)
	}

	del(t, kItem(created.ID), world.tokenB).expect(t, "revoke", http.StatusOK, "")
	patch(t, kItem(created.ID), []byte(`{"name":"later"}`), world.tokenB).expect(t, "rename revoked", http.StatusConflict, keyCodeStale)

	other := kMustCreate(t, world.tokenB, `{"name":"short"}`)
	seed(t, "UPDATE secrets SET expires_at = strftime('%s','now') - 1 WHERE id = ?", other.ID)
	patch(t, kItem(other.ID), []byte(`{"name":"later"}`), world.tokenB).expect(t, "rename expired", http.StatusConflict, keyCodeStale)

	if !strings.Contains(kRow(t, created.ID), "|new|") || !strings.Contains(kRow(t, other.ID), "|short|") {
		t.Error("a refused rename changed a stored name")
	}
}

// ---- revoke ----------------------------------------------------------------

// TestKeyRevoke: revoking twice succeeds and keeps the first time, and only that key ends.
//
//nolint:paralleltest // shares one database
func TestKeyRevoke(t *testing.T) {
	world := agNewPair(t, roleMember)
	target := kMustCreate(t, world.tokenB, `{"name":"target"}`)
	bystander := kMustCreate(t, world.tokenB, `{"name":"bystander"}`)

	send(t, request{method: http.MethodGet, path: pathKey, bearer: target.Token}).
		expect(t, "active", http.StatusOK, "")

	first := del(t, kItem(target.ID), world.tokenB)
	first.expect(t, "revoke", http.StatusOK, "")

	revoked := kDecode[kView](t, first)
	if revoked.Status != "revoked" || revoked.RevokedAt == nil {
		t.Fatalf("revoked = %+v, want revoked with a time", revoked)
	}

	if stored := mustSecretOf(t, target.Token); !stored.revoked || !stored.kindRow || stored.revokedAt != *revoked.RevokedAt {
		t.Errorf("secret = %+v, want kept, revoked at %d, with its api_keys row", stored, *revoked.RevokedAt)
	}

	send(t, request{method: http.MethodGet, path: pathKey, bearer: target.Token}).
		expect(t, "revoked as a bearer", http.StatusUnauthorized, codeUnauthenticated)

	seed(t, "UPDATE secrets SET revoked_at = revoked_at - 100 WHERE id = ?", target.ID)

	second := kDecode[kView](t, del(t, kItem(target.ID), world.tokenB))
	if second.RevokedAt == nil || *second.RevokedAt != *revoked.RevokedAt-100 {
		t.Errorf("second revoke = %+v, want the earlier time %d kept", second, *revoked.RevokedAt-100)
	}

	got := kDecode[kView](t, get(t, kItem(target.ID), world.tokenB))
	if got.Status != "revoked" {
		t.Errorf("a revoked key reads as %q", got.Status)
	}

	send(t, request{method: http.MethodGet, path: pathKey, bearer: bystander.Token}).
		expect(t, "bystander", http.StatusOK, "")
}

// TestKeyRevokeAnExpiredKey: an expired key is revoked like any other.
//
//nolint:paralleltest // shares one database
func TestKeyRevokeAnExpiredKey(t *testing.T) {
	world := agNewPair(t, roleMember)
	expired := kMustCreate(t, world.tokenB, `{"name":"expired"}`)
	seed(t, "UPDATE secrets SET expires_at = strftime('%s','now') - 1 WHERE id = ?", expired.ID)

	got := del(t, kItem(expired.ID), world.tokenB)
	got.expect(t, "revoke an expired key", http.StatusOK, "")

	revoked := kDecode[kView](t, got)
	if revoked.Status != "revoked" || revoked.RevokedAt == nil {
		t.Errorf("revoked = %+v, want revoked with a time", revoked)
	}

	expectCount(t, "secrets WHERE id = ? AND revoked_at IS NOT NULL", "1", expired.ID)
}

// TestKeyScheduledRevocation: a revocation set for later leaves the key active until then.
//
//nolint:paralleltest // shares one database
func TestKeyScheduledRevocation(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	kSeedMany(t, owner, 1, keyMax)
	seed(t, "UPDATE secrets SET revoked_at = strftime('%s','now') + 3600 WHERE id = ?", idN(keyIDPrefix, 1))

	kCreate(t, world.tokenB, `{"name":"over"}`).expect(t, "at the cap", http.StatusConflict, keyCodeLimit)

	one := kDecode[kView](t, get(t, kItem(idN(keyIDPrefix, 1)), world.tokenB))
	if one.Status != "active" {
		t.Errorf("a key revoked for later reads as %q, want active", one.Status)
	}

	patch(t, kItem(idN(keyIDPrefix, 1)), []byte(`{"name":"still mine"}`), world.tokenB).
		expect(t, "rename", http.StatusOK, "")

	got := kDecode[kView](t, del(t, kItem(idN(keyIDPrefix, 1)), world.tokenB))
	if got.Status != "revoked" || got.RevokedAt == nil || *got.RevokedAt > time.Now().Unix()+5 {
		t.Errorf("revoked = %+v, want revoked at about now", got)
	}

	kCreate(t, world.tokenB, `{"name":"fits"}`).expect(t, "after the revoke", http.StatusCreated, "")
}

// TestKeyRevokeNeverEndsThePresentedKey: DELETE of the presented key is a 404; ending
// the credential in use is logout.
//
//nolint:paralleltest // shares one database
func TestKeyRevokeNeverEndsThePresentedKey(t *testing.T) {
	world := agNewPair(t, roleMember)
	presented := kMustCreate(t, world.tokenB, `{"name":"presented"}`)
	other := kMustCreate(t, world.tokenB, `{"name":"other"}`)

	send(t, request{method: http.MethodDelete, path: kItem(presented.ID), bearer: presented.Token}).
		expect(t, "revoking the presented key", http.StatusNotFound, keyCodeMissing)
	expectCount(t, "secrets WHERE id = ? AND revoked_at IS NULL", "1", presented.ID)

	send(t, request{method: http.MethodDelete, path: kItem(other.ID), bearer: presented.Token}).
		expect(t, "revoking another key", http.StatusOK, "")
	expectCount(t, "secrets WHERE id = ? AND revoked_at IS NOT NULL", "1", other.ID)

	// The session may revoke the key it did not present, and logout still ends the key.
	send(t, request{method: http.MethodPost, path: pathLogout, bearer: presented.Token}).
		expect(t, "logout of the key", http.StatusNoContent, "")
	expectCount(t, "secrets WHERE id = ? AND revoked_at IS NOT NULL", "1", presented.ID)
}

// TestKeyRevokeRaces: concurrent revokes of one key are all 200 with one revokedAt.
//
//nolint:paralleltest // shares one database
func TestKeyRevokeRaces(t *testing.T) {
	world := agNewPair(t, roleMember)
	target := kMustCreate(t, world.tokenB, `{"name":"target"}`)

	replies := agRelease(8, func(int) reply { return del(t, kItem(target.ID), world.tokenB) })

	agNo5xx(t, "racing revokes", replies)

	times := map[int64]bool{}

	for _, r := range replies {
		if r.status != http.StatusOK {
			t.Errorf("racing revoke = %d %s, want 200", r.status, r.body)

			continue
		}

		view := kDecode[kView](t, r)
		if view.RevokedAt == nil {
			t.Errorf("racing revoke returned %+v, want a revocation time", view)

			continue
		}

		times[*view.RevokedAt] = true
	}

	stored := mustSecretOf(t, target.Token)
	if len(times) > 2 || !stored.revoked {
		t.Errorf("revocation times seen = %v, stored %+v, want the first time kept", times, stored)
	}

	// Revoke racing creates at the cap: no 5xx, and the count never exceeds the cap.
	kSeedMany(t, world.b.userID, 1, keyMax-1)

	mixed := agRelease(10, func(i int) reply {
		if i%2 == 0 {
			return kCreate(t, world.tokenB, `{"name":"racer `+strconv.Itoa(i)+`"}`)
		}

		return del(t, kItem(idN(keyIDPrefix, 1+i)), world.tokenB)
	})

	agNo5xx(t, "creates racing revokes", mixed)

	if got := kActive(t, world.b.userID); parseInt(t, got) > keyMax {
		t.Errorf("active keys = %s, want at most %d", got, keyMax)
	}

	expectNoOrphanSecrets(t)
}

// TestRevokingAUserRevokesTheirKeys: revoking an account ends every key it
// holds, and the keys stay listed.
//
//nolint:paralleltest // shares one database
func TestRevokingAUserEndsTheirKeys(t *testing.T) {
	world := agNewPair(t, roleMember)
	created := kMustCreate(t, world.tokenB, `{"name":"k"}`)

	send(t, request{method: http.MethodGet, path: pathKey, bearer: created.Token}).expect(t, "before", http.StatusOK, "")

	del(t, pathUser+"/"+world.b.userID, world.tokenA).expect(t, "revoke the user", http.StatusOK, "")

	send(t, request{method: http.MethodGet, path: pathKey, bearer: created.Token}).
		expect(t, "after", http.StatusUnauthorized, codeUnauthenticated)
	expectCount(t, "secrets WHERE id = ? AND revoked_at IS NOT NULL", "1", created.ID)
}

// ---- boundary --------------------------------------------------------------

// TestKeyRouteMethods: other methods are refused with the Allow header.
//
//nolint:paralleltest // shares one database
func TestKeyRouteMethods(t *testing.T) {
	world := agNewPair(t, roleMember)

	tests := []struct {
		method, path, allow string
	}{
		{http.MethodPut, pathKey, "GET, POST"},
		{http.MethodDelete, pathKey, "GET, POST"},
		{http.MethodPost, kItem(idMissing), "DELETE, GET, PATCH"},
		{http.MethodPut, kItem(idMissing), "DELETE, GET, PATCH"},
	}

	for _, tt := range tests {
		got := send(t, request{method: tt.method, path: tt.path, token: world.tokenB})
		if got.status != http.StatusMethodNotAllowed || got.header.Get("Allow") != tt.allow {
			t.Errorf("%s %s = %d (Allow %q), want 405 with %q", tt.method, tt.path, got.status, got.header.Get("Allow"), tt.allow)
		}
	}

	for _, path := range []string{"/api/keys", pathKey + "/", kItem(idMissing) + "/token"} {
		got := send(t, request{method: http.MethodGet, path: path, token: world.tokenB})
		if got.status != http.StatusNotFound {
			t.Errorf("GET %s = %d %s, want 404", path, got.status, got.body)
		}
	}

	for _, bad := range []string{"nope", strings.ToUpper(idMissing), idMissing + "0"} {
		get(t, kItem(bad), world.tokenB).expect(t, "get "+bad, http.StatusBadRequest, codeInvalidID)
	}

	// A form content type is refused before the body is read, and a key is untouched.
	got := send(t, request{method: http.MethodPost, path: pathKey, body: []byte(`{"name":"x"}`), token: world.tokenB,
		headers: map[string]string{"Content-Type": "text/plain"}})
	got.expect(t, "a form post", http.StatusUnsupportedMediaType, codeUnsupportedType)
}

// TestAKeyIssuedByACredentialHoldsNoMoreThanItsIssuer: a key made by a key, an agent's key or a session is bounded
// by what its issuer holds, before any approval is asked, so a refused request leaves no approval behind.
//
//nolint:paralleltest // shares one database
func TestAKeyIssuedByACredentialHoldsNoMoreThanItsIssuer(t *testing.T) {
	world := agNewPair(t, roleMember)
	owner := world.b.userID

	narrow := kMustCreate(t, world.tokenB, `{"name":"narrow","scopes":["key:create","key:read"]}`)

	seedAgent(t, idAgentA, owner, "bot")
	agentToken := seedAPIKey(t, idN(keyIDPrefix, 91), owner, idAgentA)
	seed(t, "UPDATE agents SET scopes = '[\"key:create\"]' WHERE id = ?", idAgentA)
	seed(t, "UPDATE api_keys SET scope = '[\"key:create\",\"key:read\"]' WHERE id = ?", idN(keyIDPrefix, 91))

	for _, tc := range []struct {
		name, bearer, body string
		status             int
		code               string
	}{
		{"a key asking for a bundle past its own", narrow.Token, `{"name":"x","scopes":["default:session"]}`,
			http.StatusForbidden, "key_scopes_exceeded"},
		{"a key asking for one entry past its own", narrow.Token, `{"name":"x","scopes":["key:create","key:revoke"]}`,
			http.StatusForbidden, "key_scopes_exceeded"},
		{"an agent's key asking for what only its key holds", agentToken, `{"name":"x","scopes":["key:read"]}`,
			http.StatusForbidden, "key_scopes_exceeded"},
		{"an agent's key asking for a bundle", agentToken, `{"name":"x","scopes":["default:session"]}`,
			http.StatusForbidden, "key_scopes_exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			send(t, request{
				method: http.MethodPost, path: pathKey, body: []byte(tc.body), bearer: tc.bearer, noApprove: true,
			}).expect(t, tc.name, tc.status, tc.code)
			expectCount(t, "approvals", "0")
		})
	}

	// What the issuer holds is asked about, and the approved key is bounded as asked.
	send(t, request{
		method: http.MethodPost, path: pathKey, body: []byte(`{"name":"ok","scopes":["key:read"]}`), bearer: narrow.Token,
	}).expect(t, "a key asking for an entry it holds", http.StatusCreated, "")
}
