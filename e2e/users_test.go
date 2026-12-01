//go:build e2e

//nolint:goconst,funlen,cyclop,gocognit,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// users_test.go drives /api/user (admin only) against the real Worker and D1: routing
// under TinyGo's ServeMux, profiles served as JSON objects, the revoke batch and its
// last-admin guard, and races between revocations. See docs/users_design.md.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	usrCodeNotFound  = "user_not_found"
	usrCodeLastAdmin = "user_last_admin"
	// An internal error is served as the bare "internal", so a client never sees its code.
	usrCodeInternal = "internal"
	usrActive       = "active"
	usrRevoked      = "revoked"
)

// usrView is the JSON an account is served as; Profile is raw to tell an object from a string.
type usrView struct {
	ID           string          `json:"id"`
	Role         string          `json:"role"`
	InvitationID string          `json:"invitationId"`
	Profile      json.RawMessage `json:"profile"`
	Status       string          `json:"status"`
	RevokedAt    *int64          `json:"revokedAt"`
	CreatedAt    int64           `json:"createdAt"`
}

func usrDecode(t *testing.T, body string, out any) {
	t.Helper()

	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()

	err := dec.Decode(out)
	if err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
}

type usrPage struct {
	Users []usrView `json:"users"`
	Next  string    `json:"next"`
}

func usrListPage(t *testing.T, token, query string) usrPage {
	t.Helper()

	got := get(t, pathUser+query, token)
	if got.status != http.StatusOK {
		t.Fatalf("GET %s%s = %d %s, want 200", pathUser, query, got.status, got.body)
	}

	var out usrPage

	usrDecode(t, got.body, &out)

	return out
}

func usrList(t *testing.T, token string) []usrView {
	t.Helper()

	var all []usrView

	query := "?limit=100"

	for {
		page := usrListPage(t, token, query)
		all = append(all, page.Users...)

		if page.Next == "" {
			return all
		}

		query = "?limit=100&cursor=" + page.Next
	}
}

func usrOne(t *testing.T, token, id string) usrView {
	t.Helper()

	got := get(t, usrItem(id), token)
	if got.status != http.StatusOK {
		t.Fatalf("GET user %s = %d %s, want 200", id, got.status, got.body)
	}

	var view usrView

	usrDecode(t, got.body, &view)

	return view
}

func usrItem(id string) string { return pathUser + "/" + id }

func usrRevoke(t *testing.T, token, id string) reply { t.Helper(); return del(t, usrItem(id), token) }

func usrStoredRevoked(t *testing.T, id string) string {
	t.Helper()

	return scalar(t, "SELECT revoked_at FROM users WHERE id = ?", id)
}

// usrAssertNoHandle fails when a response names the user handle in any spelling or encoding.
func usrAssertNoHandle(t *testing.T, what, body string, handles ...[]byte) {
	t.Helper()

	lower := strings.ToLower(body)
	for _, banned := range []string{"handle", "user_handle", "userhandle"} {
		if strings.Contains(lower, banned) {
			t.Errorf("%s mentions %q:\n%s", what, banned, body)
		}
	}

	for _, handle := range handles {
		for _, form := range []string{
			b64(handle), hex.EncodeToString(handle), strings.ToUpper(hex.EncodeToString(handle)), string(handle),
		} {
			if form != "" && strings.Contains(body, form) {
				t.Errorf("%s leaks the user handle as %q:\n%s", what, form, body)
			}
		}
	}
}

// ---- access ---------------------------------------------------------------------

// TestUserRoutesSpotCheckAccess: each route is 401 without a session and 403 for a
// non-admin, and nothing is revoked.
//
//nolint:paralleltest // shares one database
func TestUserRoutesSpotCheckAccess(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	seedUser(t, idUserB, roleMember)
	setRole(t, admin.userID, roleMember)

	routes := []struct {
		name         string
		method, path string
	}{
		{"list", http.MethodGet, pathUser},
		{"get", http.MethodGet, usrItem(idUserB)},
		{"revoke", http.MethodDelete, usrItem(idUserB)},
	}

	for _, rt := range routes {
		t.Run(rt.name+" signed out", func(t *testing.T) {
			send(t, request{method: rt.method, path: rt.path}).
				expect(t, rt.method+" "+rt.path, http.StatusUnauthorized, codeUnauthenticated)
		})

		t.Run(rt.name+" member", func(t *testing.T) {
			send(t, request{method: rt.method, path: rt.path, token: token}).
				expect(t, rt.method+" "+rt.path, http.StatusForbidden, codeForbidden)
		})
	}

	expectCount(t, "users WHERE revoked_at IS NOT NULL", "0")
}

// TestUserRoleSpellingsAreNotAdmin: only the exact role "admin" administers; a role
// differing in case, whitespace or a look-alike is a 403 on every route.
//
//nolint:paralleltest // shares one database
func TestUserRoleSpellingsAreNotAdmin(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	roles := []string{
		"Admin", "ADMIN", "admin ", " admin", "admin\n", "admin\x00", "admin\u200b", "аdmin", // Cyrillic a
		"administrator", "root", "e2e_member", "member", "user", "e2e_none", "adm", "admin:admin", "default:admin",
	}

	for _, role := range roles {
		t.Run(fmt.Sprintf("%q", role), func(t *testing.T) {
			setRole(t, admin.userID, role)

			for _, rt := range []struct{ method, path string }{
				{http.MethodGet, pathUser}, {http.MethodGet, usrItem(admin.userID)},
				{http.MethodDelete, usrItem(admin.userID)}, {http.MethodGet, pathInvitation},
			} {
				send(t, request{method: rt.method, path: rt.path, token: token}).
					expect(t, rt.method+" "+rt.path+" as "+role, http.StatusForbidden, codeForbidden)
			}

			expectCount(t, "users WHERE revoked_at IS NOT NULL", "0")
		})
	}

	setRole(t, admin.userID, roleAdmin)
	get(t, pathUser, token).expect(t, "GET /api/user as admin", http.StatusOK, "")
}

// ---- list and get --------------------------------------------------------------------

// TestUserListShape: the exact JSON an account is served as, ordered by id DESC, with
// the user handle nowhere and the profile a JSON object.
//
//nolint:paralleltest // shares one database
func TestUserListShape(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	invitation := scalar(t, "SELECT id FROM invitations")

	handles := map[string][]byte{}

	rows := []struct {
		id      string
		created int64
		revoked any
	}{
		{idN("0c00", 1), 1000, nil}, {idN("0c00", 2), 1000, 5}, {idN("0c00", 3), 1000, nil},
		{idN("0c00", 0x10), 999, nil}, {idN("0c00", 0xf), 999, 0}, {idN("0c00", 4), 5, nil},
	}

	for _, r := range rows {
		handle := randomBytes(16)
		handles[r.id] = handle

		seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, profile, revoked_at, created_at) "+
			"VALUES (?, ?, 'e2e_none', ?, '{\"name\":\"seeded\"}', ?, ?)", r.id, handle, invitation, r.revoked, r.created)
	}

	got := get(t, pathUser+"?limit=100", token)
	if got.status != http.StatusOK {
		t.Fatalf("GET = %d %s", got.status, got.body)
	}

	if ct := got.header.Get("Content-Type"); !strings.HasPrefix(ct, jsonType) {
		t.Errorf("Content-Type = %q, want %s", ct, jsonType)
	}

	allHandles := make([][]byte, 0, 1+len(handles))
	allHandles = append(allHandles, admin.handle)

	for _, h := range handles {
		allHandles = append(allHandles, h)
	}

	usrAssertNoHandle(t, "list", got.body, allHandles...)

	var top map[string]json.RawMessage

	usrDecode(t, got.body, &top)

	if len(top) != 1 || top["users"] == nil {
		t.Fatalf("members = %v, want only users (everything fits one page)", top)
	}

	var items []map[string]json.RawMessage

	usrDecode(t, string(top["users"]), &items)

	for _, item := range items {
		keys := make([]string, 0, len(item))
		for k := range item {
			keys = append(keys, k)
		}

		slices.Sort(keys)

		var id string

		usrDecode(t, string(item["id"]), &id)

		want := "createdAt,id,invitationId,profile,revokedAt,role,status"
		if string(item["revokedAt"]) == "" {
			want = "createdAt,id,invitationId,profile,role,status"
		}

		if strings.Join(keys, ",") != want {
			t.Errorf("%s members = %v, want %s", id, keys, want)
		}

		if !strings.HasPrefix(string(item["profile"]), "{") {
			t.Errorf("%s profile = %s, want a JSON object and not a string", id, item["profile"])
		}
	}

	// The id is the cursor, whatever created_at says.
	var ids []string

	for _, view := range usrList(t, token) {
		if strings.HasPrefix(view.ID, "00000000-0000-7000-8000-0c00") {
			ids = append(ids, view.ID)
		}
	}

	want := []string{idN("0c00", 0x10), idN("0c00", 0xf), idN("0c00", 4), idN("0c00", 3), idN("0c00", 2), idN("0c00", 1)}
	if !slices.Equal(ids, want) {
		t.Errorf("order = %v\nwant    %v", ids, want)
	}

	if first := usrList(t, token)[0]; first.ID == "" {
		t.Errorf("first = %+v, want an account", first)
	}

	byID := map[string]usrView{}
	for _, view := range usrList(t, token) {
		byID[view.ID] = view
	}

	for _, r := range rows {
		view := byID[r.id]
		wantStatus := usrActive

		if r.revoked != nil {
			wantStatus = usrRevoked

			if view.RevokedAt == nil || *view.RevokedAt != int64(r.revoked.(int)) { //nolint:forcetypeassert // seeded as int
				t.Errorf("%s revokedAt = %v, want %v", r.id, view.RevokedAt, r.revoked)
			}
		}

		if view.Status != wantStatus {
			t.Errorf("%s status = %s, want %s (revoked_at %v)", r.id, view.Status, wantStatus, r.revoked)
		}

		if view.InvitationID != invitation || view.Role != "e2e_none" || view.CreatedAt != r.created {
			t.Errorf("%s = %+v", r.id, view)
		}
	}
}

// TestUserGet: a revoked account is still readable, an unknown id is 404, and a
// malformed id is 400 before the session is read.
//
//nolint:paralleltest // shares one database
func TestUserGet(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	seedUser(t, idUserB, roleMember)
	seed(t, "UPDATE users SET revoked_at = 12345 WHERE id = ?", idUserB)

	t.Run("active admin", func(t *testing.T) {
		view := usrOne(t, token, admin.userID)
		if view.Role != roleAdmin || view.Status != usrActive || view.RevokedAt != nil ||
			string(view.Profile) != `{"name":"Admin","email":"`+testEmail+`"}` || view.InvitationID == "" {
			t.Errorf("view = %+v profile %s", view, view.Profile)
		}
	})

	t.Run("revoked account is readable", func(t *testing.T) {
		view := usrOne(t, token, idUserB)
		if view.Status != usrRevoked || view.RevokedAt == nil || *view.RevokedAt != 12345 ||
			string(view.Profile) != `{"name":"seeded"}` {
			t.Errorf("view = %+v profile %s", view, view.Profile)
		}
	})

	t.Run("one account matches the list entry", func(t *testing.T) {
		for _, listed := range usrList(t, token) {
			one := usrOne(t, token, listed.ID)
			if one.ID != listed.ID || one.Role != listed.Role || one.Status != listed.Status ||
				string(one.Profile) != string(listed.Profile) || one.CreatedAt != listed.CreatedAt {
				t.Errorf("get %+v differs from list %+v", one, listed)
			}
		}
	})

	t.Run("no route answers with the user handle", func(t *testing.T) {
		seedAgent(t, idAgentA, idUserB, "bot")

		replies := map[string]reply{
			"get":            get(t, usrItem(admin.userID), token),
			"get revoked":    get(t, usrItem(idUserB), token),
			"list":           get(t, pathUser, token),
			"get unknown":    get(t, usrItem(idMissing), token),
			"revoke":         usrRevoke(t, token, idUserB),
			"revoke again":   usrRevoke(t, token, idUserB),
			"revoke last":    usrRevoke(t, token, admin.userID),
			"revoke unknown": usrRevoke(t, token, idMissing),
			"bad id":         get(t, usrItem("nope"), token),
			"signed out":     get(t, pathUser, ""),
		}

		seedHandle, err := hex.DecodeString(scalar(t, "SELECT hex(user_handle) FROM users WHERE id = ?", idUserB))
		if err != nil {
			t.Fatalf("handle: %v", err)
		}

		for what, got := range replies {
			usrAssertNoHandle(t, what, got.body, admin.handle, seedHandle)
		}
	})

	t.Run("unknown", func(t *testing.T) {
		get(t, usrItem(idMissing), token).expect(t, "GET unknown", http.StatusNotFound, usrCodeNotFound)
	})

	for _, id := range []string{"nope", "0", strings.ToUpper(idUserB), idUserB + "x", idUserB[:35], "%20", strings.Repeat("a", 3000)} {
		t.Run("bad id "+id[:min(len(id), 12)], func(t *testing.T) {
			for _, method := range []string{http.MethodGet, http.MethodDelete} {
				send(t, request{method: method, path: usrItem(id), token: token}).
					expect(t, method+" bad id", http.StatusBadRequest, codeInvalidID)
				send(t, request{method: method, path: usrItem(id)}).
					expect(t, method+" bad id signed out", http.StatusUnauthorized, codeUnauthenticated)
			}
		})
	}

	t.Run("routing", func(t *testing.T) {
		send(t, request{method: http.MethodPatch, path: usrItem(idUserB), body: []byte(`{}`), token: token}).
			expect(t, "PATCH item", http.StatusMethodNotAllowed, codeMethodNotAllow)
		send(t, request{method: http.MethodPost, path: pathUser, body: []byte(`{}`), token: token}).
			expect(t, "POST collection", http.StatusMethodNotAllowed, codeMethodNotAllow)
		send(t, request{method: http.MethodDelete, path: pathUser, token: token}).
			expect(t, "DELETE collection", http.StatusMethodNotAllowed, codeMethodNotAllow)
		get(t, usrItem(idUserB)+"/x", token).expect(t, "GET extra segment", http.StatusNotFound, "")
	})

	t.Run("a body on a bodiless route is bounded", func(t *testing.T) {
		got := send(t, request{method: http.MethodDelete, path: usrItem(idMissing), token: token,
			body: []byte(strings.Repeat(" ", 2000))})
		got.expect(t, "DELETE 2000 byte body", http.StatusRequestEntityTooLarge, codeBodyTooLarge)
		expectCount(t, "users WHERE revoked_at IS NOT NULL", "1")
	})
}

// TestUserProfileServedAsObject: a registered profile is served as a JSON object, even
// for the worst case, 128 bytes of '<', which JSON-escapes six-fold.
//
//nolint:paralleltest // shares one database
func TestUserProfileServedAsObject(t *testing.T) {
	names := map[string]string{
		"plain":         "Ada",
		"unicode":       "Ada \u00e9\u4e16\u754c",
		"emoji":         "\U0001f600\U0001f468\U0001f469",
		"quote":         `He said "hi"`,
		"backslash":     `a\b`,
		"html":          `<b>&</b>`,
		"128 lt":        strings.Repeat("<", 128),
		"128 amp":       strings.Repeat("&", 128),
		"128 quote":     strings.Repeat(`"`, 128),
		"128 backslash": strings.Repeat(`\`, 128),
		"u2028":         "a\u2028b",
		"128 bytes":     strings.Repeat("a", 128),
	}

	for name, value := range names {
		t.Run(name, func(t *testing.T) {
			reset(t)
			get(t, pathFirstRun, "").expect(t, "first run", http.StatusOK, "")

			pk := registerWith(t, value)
			token := login(t, pk)

			stored := scalar(t, "SELECT profile FROM users WHERE id = ?", pk.userID)

			var want, fromDB struct {
				Name  string `json:"name"`
				Email string `json:"email"`
			}

			usrDecode(t, stored, &fromDB)

			if fromDB.Name != value || fromDB.Email != testEmail {
				t.Fatalf("stored profile %s does not hold the name %q and the email %q", stored, value, testEmail)
			}

			for what, body := range map[string]string{
				"list": get(t, pathUser, token).body, "get": get(t, usrItem(pk.userID), token).body,
			} {
				var raw struct {
					Profile json.RawMessage `json:"profile"`
					Users   []struct {
						Profile json.RawMessage `json:"profile"`
					} `json:"users"`
				}

				err := json.Unmarshal([]byte(body), &raw)
				if err != nil {
					t.Fatalf("%s: response is not valid JSON: %v\n%s", what, err, body)
				}

				profile := raw.Profile
				if what == "list" {
					profile = raw.Users[0].Profile
				}

				if len(profile) == 0 || profile[0] != '{' {
					t.Fatalf("%s: profile = %s, want a JSON object and not an escaped string", what, profile)
				}

				usrDecode(t, string(profile), &want)

				if want.Name != value || want.Email != testEmail {
					t.Errorf("%s: profile = %q, %q, want %q, %q (profile %s)", what, want.Name, want.Email, value, testEmail, profile)
				}
			}
		})
	}
}

// TestUserProfileDefects: stored profiles that json_valid accepts but are not objects
// are served as {} without failing the request.
//
// Invalid UTF-8 never reaches Go: the D1 driver goes through JS strings, which replace
// the bytes with U+FFFD, so the profile is served with the replacement character.
//
//nolint:paralleltest // shares one database
func TestUserProfileDefects(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	invitation := scalar(t, "SELECT id FROM invitations")

	cases := []struct {
		name    string
		profile any
		ok      bool
		// served is the profile expected in a 200; a non-object is served as {}.
		served string
	}{
		{"empty object", `{}`, true, `{}`},
		{"whitespace around is dropped", " \n{ \"a\" : 1 }\t\n", true, `{"a":1}`},
		{"nested", `{"a":[1,{"b":null}],"c":{"d":"e"}}`, true, `{"a":[1,{"b":null}],"c":{"d":"e"}}`},
		{"duplicate keys are valid JSON", `{"a":1,"a":2}`, true, `{"a":1,"a":2}`},
		{"lone surrogate escape", `{"name":"\ud800"}`, true, `{"name":"\ud800"}`},
		{"escaped NUL", `{"name":"\u0000"}`, true, `{"name":"\u0000"}`},
		{"array", `[1]`, false, ""},
		{"string", `"x"`, false, ""},
		{"number", `1`, false, ""},
		{"null", `null`, false, ""},
		{"true", `true`, false, ""},
		{"leading whitespace then array", ` [1]`, false, ""},
		{"invalid UTF-8 inside a string", "{\"name\":\"\xff\"}", true, "{\"name\":\"\ufffd\"}"},
		{"2 byte overlong", "{\"name\":\"\xc0\xaf\"}", true, "{\"name\":\"\ufffd\ufffd\"}"},
		{"BOM", "\ufeff{}", false, ""},
		{"trailing text", `{} x`, false, ""},
	}

	for i, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			id := idN("0c20", i+1)

			deleteAccount(t, id)

			refusedBySchema := refused(t, "INSERT INTO users (id, user_handle, role, invitation_id, profile, created_at, org_id) "+
				"VALUES (?, randomblob(16), 'e2e_none', ?, ?, 1, (SELECT id FROM orgs LIMIT 1))", id, invitation, tt.profile)
			if refusedBySchema {
				t.Skipf("the schema's json_valid CHECK refuses %q already; the handler's check is unreachable for it", tt.profile)
			}

			usrSeedProfileFor(t, id, invitation, tt.profile)

			one := get(t, usrItem(id), token)
			list := get(t, pathUser, token)

			if tt.ok {
				one.expect(t, "GET "+tt.name, http.StatusOK, "")
				list.expect(t, "list with "+tt.name, http.StatusOK, "")

				var view usrView

				usrDecode(t, one.body, &view)

				if string(view.Profile) != tt.served {
					t.Errorf("profile served = %s, want %s", view.Profile, tt.served)
				}

				return
			}

			one.expect(t, "GET "+tt.name, http.StatusOK, "")
			list.expect(t, "list with "+tt.name, http.StatusOK, "")

			var view usrView

			usrDecode(t, one.body, &view)

			if string(view.Profile) != "{}" {
				t.Errorf("profile served = %s, want {}", view.Profile)
			}

			if !strings.Contains(list.body, id) || !strings.Contains(list.body, admin.userID) {
				t.Errorf("the list lost an account: %s", list.body)
			}

			get(t, usrItem(admin.userID), token).expect(t, "GET the admin", http.StatusOK, "")
			deleteAccount(t, id)
		})
	}

	get(t, pathUser, token).expect(t, "list after cleanup", http.StatusOK, "")
}

func usrSeedProfileFor(t *testing.T, id, invitation string, profile any) {
	t.Helper()

	seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, profile, created_at) "+
		"VALUES (?, randomblob(16), 'e2e_none', ?, ?, 1)", id, invitation, profile)
}

// TestUserListLarge: 300 accounts are listed in full, in pages no larger than the route allows.
//
//nolint:paralleltest // shares one database
func TestUserListLarge(t *testing.T) {
	token := login(t, newAdmin(t))

	const n = 300

	invitation := scalar(t, "SELECT id FROM invitations")

	for i := range n {
		seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, profile, created_at) "+
			"VALUES (?, randomblob(16), 'e2e_none', ?, ?, ?)", idN("0c30", i+1), invitation,
			`{"name":"`+strings.Repeat("<", 128)+`"}`, 1000+i)
	}

	started := time.Now()

	var (
		listed []usrView
		pages  int
	)

	for query := "?limit=100"; ; {
		page := usrListPage(t, token, query)
		pages++

		if len(page.Users) > 100 {
			t.Fatalf("a page holds %d accounts, want at most 100", len(page.Users))
		}

		listed = append(listed, page.Users...)

		if page.Next == "" {
			break
		}

		query = "?limit=100&cursor=" + page.Next
	}

	elapsed := time.Since(started)

	if len(listed) != n+1 || pages != 4 {
		t.Errorf("listed %d accounts in %d pages, want %d in 4", len(listed), pages, n+1)
	}

	t.Logf("list of %d accounts in %d pages in %s", n+1, pages, elapsed)

	if elapsed > 10*time.Second {
		t.Errorf("listing took %s, want under 10s", elapsed)
	}
}

// TestUserListPaging: pages together are every account exactly once, an account made
// between two pages does not disturb the later ones, and a refused limit or cursor is a 400.
//
//nolint:paralleltest // shares one database
func TestUserListPaging(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	invitation := scalar(t, "SELECT id FROM invitations")

	const n = 7

	for i := range n {
		seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, profile, created_at) "+
			"VALUES (?, randomblob(16), 'e2e_none', ?, '{}', ?)", idN("0c40", i+1), invitation, 1000)
	}

	everyone := usrList(t, token)
	if len(everyone) != n+1 {
		t.Fatalf("listed %d accounts, want %d", len(everyone), n+1)
	}

	t.Run("pages of three cover everyone once, in order", func(t *testing.T) {
		var got []string

		query := "?limit=3"

		for pages := 1; ; pages++ {
			page := usrListPage(t, token, query)

			if (page.Next == "") != (len(got)+len(page.Users) == n+1) {
				t.Errorf("page %d has next %q after %d of %d accounts", pages, page.Next, len(got)+len(page.Users), n+1)
			}

			if page.Next != "" && page.Next != page.Users[len(page.Users)-1].ID {
				t.Errorf("next = %s, want the last account of the page %s", page.Next, page.Users[len(page.Users)-1].ID)
			}

			for _, view := range page.Users {
				got = append(got, view.ID)
			}

			if page.Next == "" {
				break
			}

			query = "?limit=3&cursor=" + page.Next
		}

		want := make([]string, 0, len(everyone))
		for _, view := range everyone {
			want = append(want, view.ID)
		}

		if !slices.Equal(got, want) {
			t.Errorf("pages = %v\nwant    %v", got, want)
		}
	})

	t.Run("the default page is 25 and the last page has no next", func(t *testing.T) {
		page := usrListPage(t, token, "")
		if len(page.Users) != n+1 || page.Next != "" {
			t.Errorf("default page = %d accounts, next %q, want %d and none", len(page.Users), page.Next, n+1)
		}
	})

	t.Run("an exact multiple has no empty trailing page", func(t *testing.T) {
		page := usrListPage(t, token, "?limit="+strconv.Itoa(n+1))
		if len(page.Users) != n+1 || page.Next != "" {
			t.Errorf("page = %d accounts, next %q, want %d and none", len(page.Users), page.Next, n+1)
		}
	})

	t.Run("an account made after the first page does not move the second", func(t *testing.T) {
		first := usrListPage(t, token, "?limit=3")

		seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, profile, created_at) "+
			"VALUES (?, randomblob(16), 'e2e_none', ?, '{}', ?)", idN("ffff", 1), invitation, 1)

		second := usrListPage(t, token, "?limit=3&cursor="+first.Next)

		for _, view := range second.Users {
			if view.ID == idN("ffff", 1) {
				t.Errorf("the second page holds the newer account %s", view.ID)
			}
		}

		if len(second.Users) != 3 || second.Users[0].ID != everyone[3].ID {
			t.Errorf("second page = %v, want it to start at %s", second.Users, everyone[3].ID)
		}

		deleteAccount(t, idN("ffff", 1))
	})

	t.Run("a cursor past the end is an empty page", func(t *testing.T) {
		page := usrListPage(t, token, "?cursor=00000000-0000-0000-0000-000000000000")
		if len(page.Users) != 0 || page.Next != "" {
			t.Errorf("page = %+v, want an empty one", page)
		}
	})

	for _, tt := range []struct{ name, query, code string }{
		{"a limit of zero", "?limit=0", "invalid_limit"},
		{"a limit over the maximum", "?limit=101", "invalid_limit"},
		{"a limit that is not a number", "?limit=ten", "invalid_limit"},
		{"a limit given twice", "?limit=1&limit=2", "invalid_limit"},
		{"a cursor that is not an id", "?cursor=abc", "invalid_cursor"},
		{"an upper-case cursor", "?cursor=" + strings.ToUpper(admin.userID), "invalid_cursor"},
		{"a cursor given twice", "?cursor=" + admin.userID + "&cursor=" + admin.userID, "invalid_cursor"},
	} {
		get(t, pathUser+tt.query, token).expect(t, tt.name, http.StatusBadRequest, tt.code)
	}
}

// TestUserSelf: GET /api/user/me is the caller's own account, found by the credential,
// and "me" is not an id: TinyGo's ServeMux must prefer the literal path over /api/user/{id}.
//
//nolint:paralleltest // shares one database
func TestUserSelf(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	seedUser(t, idUserB, roleMember)

	t.Run("the caller's own account, the same as reading it by id", func(t *testing.T) {
		got := get(t, pathUser+"/me", token)
		got.expect(t, "GET /api/user/me", http.StatusOK, "")

		var me usrView

		usrDecode(t, got.body, &me)

		if me.ID != admin.userID || me.Role != roleAdmin || me.Status != usrActive ||
			string(me.Profile) != `{"name":"Admin","email":"`+testEmail+`"}` {
			t.Errorf("me = %+v profile %s", me, me.Profile)
		}

		byID := get(t, usrItem(admin.userID), token)
		if byID.body != got.body {
			t.Errorf("/me = %s, by id = %s, want the same body", got.body, byID.body)
		}

		usrAssertNoHandle(t, "me", got.body, admin.handle)
	})

	t.Run("a query that names another account changes nothing", func(t *testing.T) {
		got := get(t, pathUser+"/me?id="+idUserB, token)
		got.expect(t, "GET /api/user/me?id=other", http.StatusOK, "")

		var me usrView

		usrDecode(t, got.body, &me)

		if me.ID != admin.userID {
			t.Errorf("me = %s, want the caller %s", me.ID, admin.userID)
		}
	})

	t.Run("a member is refused, as for every account route", func(t *testing.T) {
		setRole(t, admin.userID, roleMember)
		get(t, pathUser+"/me", token).expect(t, "GET /api/user/me as a member", http.StatusForbidden, codeForbidden)
		setRole(t, admin.userID, roleAdmin)
	})

	t.Run("a revoked caller is signed out and not shown", func(t *testing.T) {
		seed(t, "UPDATE users SET revoked_at = strftime('%s','now') - 1 WHERE id = ?", admin.userID)
		get(t, pathUser+"/me", token).expect(t, "GET /api/user/me revoked", http.StatusUnauthorized, "unauthenticated")
	})

	t.Run("no credential", func(t *testing.T) {
		get(t, pathUser+"/me", "").expect(t, "GET /api/user/me signed out", http.StatusUnauthorized, "unauthenticated")
	})

	t.Run("other methods and paths", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
			send(t, request{method: method, path: pathUser + "/me", token: token}).
				expect(t, method+" /api/user/me", http.StatusMethodNotAllowed, "method_not_allowed")
		}
	})
}

// ---- revoke --------------------------------------------------------------------------

// usrKeys are the secrets and the agent usrSeedKeys gives a user.
type usrKeys struct {
	session, key, otherKey string
	agent                  string
}

func usrSeedKeys(t *testing.T, family, user string) usrKeys {
	t.Helper()

	out := usrKeys{
		session: idN(family, 1), key: idN(family, 2), otherKey: idN(family, 3), agent: idN(family, 4),
	}

	seedSession(t, out.session, user)
	seedAgent(t, out.agent, user, "bot")
	seedAPIKey(t, out.key, user, out.agent)
	seedAPIKey(t, out.otherKey, user, out.agent)

	return out
}

func usrRevokedKeys(t *testing.T, user string) string {
	t.Helper()

	return count(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at IS NOT NULL", user)
}

// TestUserRevoke: revoking a member revokes the account, its keys and its agents in the
// same write, touches nobody else, deletes no row, and a second revoke keeps the first time.
//
//nolint:paralleltest // shares one database
func TestUserRevoke(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	seedUser(t, idUserB, roleMember)
	seedUser(t, idUserC, roleMember)

	victim := usrSeedKeys(t, "0c40", idUserB)
	bystander := usrSeedKeys(t, "0c41", idUserC)

	seed(t, "UPDATE secrets SET revoked_at = 100 WHERE id = ?", victim.otherKey)
	seed(t, "UPDATE secrets SET revoked_at = ? WHERE id = ?", invUnixFar, victim.key)

	adminKeysBefore := count(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at IS NULL", admin.userID)
	usersBefore, credsBefore := count(t, "users"), count(t, "credentials")

	before := time.Now().Unix()
	first := usrRevoke(t, token, idUserB)
	after := time.Now().Unix()

	first.expect(t, "DELETE", http.StatusOK, "")

	var view usrView

	usrDecode(t, first.body, &view)

	if view.ID != idUserB || view.Status != usrRevoked || view.RevokedAt == nil || *view.RevokedAt < before ||
		*view.RevokedAt > after || view.Role != roleMember || string(view.Profile) != `{"name":"seeded"}` {
		t.Fatalf("revoke body = %+v, want revoked at now (%d..%d)", view, before, after)
	}

	revokedAt := strconv.FormatInt(*view.RevokedAt, 10)

	if stored := usrStoredRevoked(t, idUserB); stored != revokedAt {
		t.Errorf("stored revoked_at = %s, response %s", stored, revokedAt)
	}

	expectCount(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at IS NULL", "0", idUserB)

	if got := scalar(t, "SELECT revoked_at FROM secrets WHERE id = ?", victim.otherKey); got != "100" {
		t.Errorf("earlier key revocation = %s, want 100 kept", got)
	}

	if got := scalar(t, "SELECT revoked_at FROM secrets WHERE id = ?", victim.key); got != revokedAt {
		t.Errorf("far-future key revocation = %s, want brought forward to %s", got, revokedAt)
	}

	if got := scalar(t, "SELECT revoked_at FROM secrets WHERE id = ?", victim.session); got != revokedAt {
		t.Errorf("session revoked_at = %s, want %s", got, revokedAt)
	}

	expectCount(t, "agents WHERE user_id = ? AND revoked_at = ?", "1", idUserB, revokedAt)

	expectCount(t, "users WHERE revoked_at IS NOT NULL", "1")
	expectCount(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at IS NULL", "3", idUserC)
	expectCount(t, "agents WHERE user_id = ? AND revoked_at IS NULL", "1", idUserC)
	expectCount(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at IS NULL", adminKeysBefore, admin.userID)

	if usrRevokedKeys(t, idUserC) != "0" || bystander.agent == "" {
		t.Errorf("a bystander's keys were revoked")
	}

	expectCount(t, "users", usersBefore)
	expectCount(t, "credentials", credsBefore)

	time.Sleep(2100 * time.Millisecond)

	second := usrRevoke(t, token, idUserB)
	second.expect(t, "second DELETE", http.StatusOK, "")

	var again usrView

	usrDecode(t, second.body, &again)

	if again.RevokedAt == nil || *again.RevokedAt != *view.RevokedAt || again.Status != usrRevoked {
		t.Errorf("second revoke = %+v, want the original time %s", again, revokedAt)
	}

	if stored := usrStoredRevoked(t, idUserB); stored != revokedAt {
		t.Errorf("stored revoked_at moved to %s, want %s", stored, revokedAt)
	}

	if got := scalar(t, "SELECT revoked_at FROM secrets WHERE id = ?", victim.session); got != revokedAt {
		t.Errorf("session revoked_at moved to %s, want %s", got, revokedAt)
	}

	if one := usrOne(t, token, idUserB); one.Status != usrRevoked || *one.RevokedAt != *view.RevokedAt {
		t.Errorf("get after revoke = %+v", one)
	}

	usrRevoke(t, token, idMissing).expect(t, "DELETE unknown", http.StatusNotFound, usrCodeNotFound)
}

// TestUserRevokeLastAdminGuard: the only active admin cannot be revoked (409, nothing
// changed); revoked admins and non-admins do not count as "another admin".
//
//nolint:paralleltest // shares one database
func TestUserRevokeLastAdminGuard(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	seedSession(t, idN("0c60", 1), admin.userID)
	seedAgent(t, idN("0c60", 2), admin.userID, "bot")
	seedAPIKey(t, idN("0c60", 3), admin.userID, idN("0c60", 2))

	unchanged := func(t *testing.T, step string) {
		t.Helper()

		expectCount(t, "users WHERE id = ? AND revoked_at IS NOT NULL", "0", admin.userID)
		expectCount(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at IS NOT NULL", "0", admin.userID)
		expectCount(t, "agents WHERE user_id = ? AND revoked_at IS NOT NULL", "0", admin.userID)

		if got := get(t, pathUserInfo, token); got.status != http.StatusOK {
			t.Errorf("%s: session = %d %s, want it alive", step, got.status, got.body)
		}
	}

	steps := []struct {
		name  string
		setup func()
	}{
		{"the only admin", func() {}},
		{"with an active member beside", func() { seedUser(t, idUserB, roleMember) }},
		{"with the removed e2e_member role beside", func() { seedUser(t, idUserC, "e2e_member") }},
		{"with look-alike admin roles beside", func() {
			for i, role := range []string{"Admin", "ADMIN", "admin ", " admin", "administrator", "e2e_none"} {
				seedUser(t, idN("0c61", i+1), role)
			}
		}},
		{"with a revoked admin beside", func() {
			seedUser(t, idN("0c62", 1), roleAdmin)
			seed(t, "UPDATE users SET revoked_at = 1 WHERE id = ?", idN("0c62", 1))
		}},
	}

	for _, step := range steps {
		t.Run(step.name, func(t *testing.T) {
			step.setup()

			usrRevoke(t, token, admin.userID).expect(t, "DELETE the only active admin", http.StatusConflict, usrCodeLastAdmin)
			unchanged(t, step.name)
		})
	}

	got := usrRevoke(t, token, admin.userID)
	if strings.Contains(got.body, admin.userID) {
		t.Errorf("refusal names the account: %s", got.body)
	}

	t.Run("a second active admin may be revoked", func(t *testing.T) {
		seedUser(t, idN("0c63", 1), roleAdmin)
		seedSession(t, idN("0c63", 2), idN("0c63", 1))

		usrRevoke(t, token, idN("0c63", 1)).expect(t, "DELETE the second admin", http.StatusOK, "")
		expectCount(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at IS NOT NULL", "1", idN("0c63", 1))

		usrRevoke(t, token, admin.userID).expect(t, "DELETE the last admin again", http.StatusConflict, usrCodeLastAdmin)
		unchanged(t, "after revoking the second admin")
	})

	t.Run("a second admin makes self revoke possible", func(t *testing.T) {
		other := idN("0c64", 1)

		seedUser(t, other, roleAdmin)

		usrRevoke(t, token, admin.userID).expect(t, "DELETE self with another admin", http.StatusOK, "")
		expectCount(t, "users WHERE id = ? AND revoked_at IS NOT NULL", "1", admin.userID)
		expectCount(t, "users WHERE id = ? AND revoked_at IS NULL", "1", other)

		expectCount(t, "users WHERE role = 'admin' AND revoked_at IS NULL", "1")
	})
}

// ---- interleavings ----------------------------------------------------------------------

func usrRace(n int, call func(i int) reply) []reply {
	replies := make([]reply, n)
	start := make(chan struct{})

	var wg sync.WaitGroup

	for i := range n {
		wg.Go(func() {
			<-start

			replies[i] = call(i)
		})
	}

	close(start)
	wg.Wait()

	return replies
}

func usrStatuses(replies []reply) map[string]int {
	out := map[string]int{}

	for _, r := range replies {
		key := strconv.Itoa(r.status)
		if c := r.errorCode(); c != "" {
			key += " " + c
		}

		out[key]++
	}

	return out
}

// TestUserConcurrentRevokesOfOneMember: 16 DELETEs of one member at once are all 200
// with one revokedAt, and revoke the member's keys and agent exactly once.
//
//nolint:paralleltest // shares one database
func TestUserConcurrentRevokesOfOneMember(t *testing.T) {
	token := login(t, newAdmin(t))

	for round := range 4 {
		seed(t, "DELETE FROM api_keys WHERE user_id = ?", idUserB)
		seed(t, "DELETE FROM sessions WHERE user_id = ?", idUserB)
		seed(t, "DELETE FROM agents WHERE user_id = ?", idUserB)
		deleteAccount(t, idUserB)
		seedUser(t, idUserB, roleMember)
		usrSeedKeys(t, "0c80", idUserB)

		replies := usrRace(16, func(int) reply { return usrRevoke(t, token, idUserB) })

		t.Logf("round %d: %v", round, usrStatuses(replies))

		stored := usrStoredRevoked(t, idUserB)

		for _, r := range replies {
			if r.status != http.StatusOK {
				t.Errorf("DELETE = %d %s, want 200", r.status, r.body)

				continue
			}

			if !strings.Contains(r.body, `"revokedAt":`+stored) {
				t.Errorf("response %s reports a time other than the stored %s", r.body, stored)
			}
		}

		expectCount(t, ownedSecrets+" WHERE o.user_id = ? AND s.revoked_at = ?", "3", idUserB, stored)
		expectCount(t, "agents WHERE user_id = ? AND revoked_at = ?", "1", idUserB, stored)
	}
}

// TestUserRevokeKeepsTheInvitationUseCount: revoking an account does not give its
// invitation a use back. See docs/invitations_design.md.
//
//nolint:paralleltest // shares one database
func TestUserRevokeKeepsTheInvitationUseCount(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	invSeedAt(t, idInvitationA, 2, 1000, nil, nil)
	seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, created_at) "+
		"VALUES (?, randomblob(16), 'e2e_none', ?, 1000)", idUserB, idInvitationA)
	seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, created_at) "+
		"VALUES (?, randomblob(16), 'e2e_none', ?, 1000)", idUserC, idInvitationA)

	before := invFind(t, token, idInvitationA)
	if before.Uses != 2 || before.Status != invStatusExhausted {
		t.Fatalf("before = %+v, want 2 uses, exhausted", before)
	}

	usrRevoke(t, token, idUserB).expect(t, "revoke an account of the invitation", http.StatusOK, "")

	after := invFind(t, token, idInvitationA)
	if after.Uses != 2 || after.Status != invStatusExhausted {
		t.Errorf("after revoking an account = %+v, want the same 2 uses, still exhausted", after)
	}

	patch(t, invItem(idInvitationA), []byte(`{"numInvites":1}`), token).
		expect(t, "PATCH below uses", http.StatusConflict, invCodeBelowUses)
}
