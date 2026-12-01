//go:build e2e

//nolint:goconst,funlen,cyclop,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// invitations_test.go drives /api/invitation (admin only) against the real Worker and
// D1: the strict JSON decoder under TinyGo, the conditional UPDATE ... RETURNING
// statements, and races between updates, revokes and registrations. See
// docs/invitations_design.md.

import (
	"crypto/sha256"
	"encoding/base64"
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
	invCodeInvalidType  = "invalid_invitation_type"
	invCodeNotFound     = "invitation_not_found"
	invCodeRevoked      = "invitation_revoked"
	invCodeBelowUses    = "num_invites_below_uses"
	invCodeMissingNum   = "missing_num_invites"
	invCodeInvalidNum   = "invalid_num_invites"
	invCodeInvalidReg   = "invalid_invitation"
	invStatusActive     = "active"
	invStatusExhausted  = "exhausted"
	invStatusExpired    = "expired"
	invStatusRevoked    = "revoked"
	invUnixFar          = 4102444800 // 2100-01-01
	invNoStatusOverride = ""
)

// invView is the JSON an invitation is served as; pointers tell absent from zero.
type invView struct {
	ID         string  `json:"id"`
	Type       string  `json:"type"`
	Label      string  `json:"label"`
	NumInvites int64   `json:"numInvites"`
	Uses       int64   `json:"uses"`
	Status     string  `json:"status"`
	ExpiresAt  int64   `json:"expiresAt"`
	RevokedAt  *int64  `json:"revokedAt"`
	CreatedBy  *string `json:"createdBy"`
	CreatedAt  int64   `json:"createdAt"`
}

// invDecode strictly decodes body into out: an unknown field is an error.
func invDecode(t *testing.T, body string, out any) {
	t.Helper()

	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()

	err := dec.Decode(out)
	if err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
}

func invList(t *testing.T, token string) []invView {
	t.Helper()

	got := get(t, pathInvitation, token)
	if got.status != http.StatusOK {
		t.Fatalf("GET %s = %d %s, want 200", pathInvitation, got.status, got.body)
	}

	var out struct {
		Invitations []invView `json:"invitations"`
	}

	invDecode(t, got.body, &out)

	return out.Invitations
}

func invFind(t *testing.T, token, id string) invView {
	t.Helper()

	for _, view := range invList(t, token) {
		if view.ID == id {
			return view
		}
	}

	t.Fatalf("invitation %s is not listed", id)

	return invView{}
}

func invItem(id string) string { return pathInvitation + "/" + id }

func invPatch(t *testing.T, token, id, body string) reply {
	t.Helper()

	return patch(t, invItem(id), []byte(body), token)
}

func invRows(t *testing.T) string {
	t.Helper()

	return count(t, "invitations")
}

func invStored(t *testing.T, id string) string {
	t.Helper()

	return scalar(t, "SELECT num_invites FROM invitations WHERE id = ?", id)
}

// invHashForms returns every textual form the code hash of invitation id could leak in.
func invHashForms(t *testing.T, id string) []string {
	t.Helper()

	raw := scalar(t, "SELECT hex(hash) FROM secrets WHERE id = ?", id)

	hash, err := hex.DecodeString(raw)
	if err != nil || len(hash) != sha256.Size {
		t.Fatalf("hash of %s: %q %v", id, raw, err)
	}

	return []string{
		hex.EncodeToString(hash), strings.ToUpper(hex.EncodeToString(hash)),
		base64.StdEncoding.EncodeToString(hash), base64.RawStdEncoding.EncodeToString(hash),
		base64.URLEncoding.EncodeToString(hash), base64.RawURLEncoding.EncodeToString(hash),
	}
}

// invAssertNoHash fails when body contains any form of any listed hash, or a
// member that names a code or hash.
func invAssertNoHash(t *testing.T, what, body string, forms []string) {
	t.Helper()

	bareCodeAllowed := what == "create"

	for _, form := range forms {
		if strings.Contains(body, form) {
			t.Errorf("%s leaks a code hash form %q:\n%s", what, form, body)
		}
	}

	// The error envelope's own "code" member is the one allowed.
	var names []string

	invCollectKeys(body, &names)

	for _, name := range names {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "hash") || strings.Contains(lower, "secret") || (strings.Contains(lower, "code") && lower != "code") {
			t.Errorf("%s has a member named %q:\n%s", what, name, body)
		}
	}

	if !bareCodeAllowed && !strings.Contains(body, `{"error":{"code":"`) && strings.Contains(body, `"code":`) {
		t.Errorf("%s has a bare code member:\n%s", what, body)
	}
}

func invCollectKeys(body string, out *[]string) {
	var value any

	err := json.Unmarshal([]byte(body), &value)
	if err != nil {
		return
	}

	var walk func(v any)

	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				*out = append(*out, k)

				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}

	walk(value)
}

// invSeedAt inserts an invitation of type 'e2e_invite' with explicit columns. A nil
// expires is far in the future, and a nil revoked is NULL.
func invSeedAt(t *testing.T, id string, numInvites int64, createdAt int64, expires, revoked *int64) {
	t.Helper()

	invInsert(t, id, "seeded", numInvites, createdAt, expires, revoked, nil)
}

func invInsert(t *testing.T, id, label string, numInvites, createdAt int64, expires, revoked *int64, createdBy *string) {
	t.Helper()

	expiresAt := int64(invUnixFar)
	if expires != nil {
		expiresAt = *expires
	}

	seed(t, "INSERT INTO secrets (id, kind, hash, expires_at, revoked_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
		id, kindInvitation, tokenHash(newToken(tagInvitation)), expiresAt, revoked, createdAt)
	seed(t, "INSERT INTO invitations (id, type, label, num_invites, created_by) VALUES (?, 'e2e_invite', ?, ?, ?)",
		id, label, numInvites, createdBy)
}

func invUsersOf(t *testing.T, family, invitation string, n int, revokedAt *int64) {
	t.Helper()

	for i := range n {
		seedAccount(t, "INSERT INTO users (id, user_handle, role, invitation_id, revoked_at, created_at) "+
			"VALUES (?, randomblob(16), 'e2e_none', ?, ?, strftime('%s','now'))", idN(family, i+1), invitation, revokedAt)
	}
}

// invRace runs n calls together and returns their replies in call order.
func invRace(n int, call func(i int) reply) []reply {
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

func invStatuses(replies []reply) map[string]int {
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

// ---- permissions spot check ---------------------------------------------------

// TestInvitationRoutesSpotCheckAccess: each route is 401 without a session and 403 for
// a non-admin, and nothing is written.
//
//nolint:paralleltest // shares one database
func TestInvitationRoutesSpotCheckAccess(t *testing.T) {
	admin := newAdmin(t)
	adminToken := login(t, admin)

	seedInvitation(t, idInvitationA, 3)
	seedUser(t, idUserB, roleMember)
	setRole(t, admin.userID, roleMember)

	routes := []struct {
		name         string
		method, path string
		body         []byte
	}{
		{"list", http.MethodGet, pathInvitation, nil},
		{"create", http.MethodPost, pathInvitation, []byte(`{"type":"first_run","numInvites":1}`)},
		{"create with a body that would be refused", http.MethodPost, pathInvitation, []byte(`{`)},
		{"update", http.MethodPatch, invItem(idInvitationA), []byte(`{"numInvites":9}`)},
		{"update with a body that would be refused", http.MethodPatch, invItem(idInvitationA), []byte(`{"x":1}`)},
		{"revoke", http.MethodDelete, invItem(idInvitationA), nil},
	}

	rows, num := invRows(t), invStored(t, idInvitationA)

	for _, rt := range routes {
		t.Run(rt.name+" signed out", func(t *testing.T) {
			got := send(t, request{method: rt.method, path: rt.path, body: rt.body})
			got.expect(t, rt.method+" "+rt.path, http.StatusUnauthorized, codeUnauthenticated)
		})

		t.Run(rt.name+" member", func(t *testing.T) {
			got := send(t, request{method: rt.method, path: rt.path, body: rt.body, token: adminToken})
			got.expect(t, rt.method+" "+rt.path, http.StatusForbidden, codeForbidden)
		})
	}

	expectCount(t, "invitations", rows)
	expectCount(t, "secrets WHERE kind = 'invitation' AND revoked_at IS NOT NULL", "0")

	if got := invStored(t, idInvitationA); got != num {
		t.Errorf("num_invites = %s after refused callers, want %s", got, num)
	}
}

// ---- create ---------------------------------------------------------------------

// TestInvitationCreateIsRefusedForEveryOtherType: only "member" and "admin" are
// creatable; every other type gets the same 400 body and nothing is written.
//
//nolint:paralleltest // shares one database
func TestInvitationCreateIsRefusedForEveryOtherType(t *testing.T) {
	token := login(t, newAdmin(t))

	valid := `"numInvites":1,"label":"x"`

	cases := []struct {
		name string
		body string
	}{
		{"first_run", `{"type":"first_run",` + valid + `}`},
		{"e2e_invite", `{"type":"e2e_invite",` + valid + `}`},
		{"empty", `{"type":"",` + valid + `}`},
		{"unicode", `{"type":"\u00e9\u4e16\u754c",` + valid + `}`},
		{"emoji zwj", `{"type":"\ud83d\udc68\u200d\ud83d\udc69",` + valid + `}`},
		{"64 chars", `{"type":"` + strings.Repeat("a", 64) + `",` + valid + `}`},
		{"65 chars", `{"type":"` + strings.Repeat("a", 65) + `",` + valid + `}`},
		{"NUL escape", `{"type":"member\u0000",` + valid + `}`},
		{"newline", `{"type":"member\n",` + valid + `}`},
		{"trailing space", `{"type":"member ",` + valid + `}`},
		{"upper case member", `{"type":"MEMBER",` + valid + `}`},
		{"upper case admin", `{"type":"Admin",` + valid + `}`},
		{"upper case first run", `{"type":"FIRST_RUN",` + valid + `}`},
		{"owner", `{"type":"owner",` + valid + `}`},
		{"3k", `{"type":"` + strings.Repeat("a", 3000) + `",` + valid + `}`},
		{"type missing", `{` + valid + `}`},
		{"type null", `{"type":null,` + valid + `}`},
	}

	rows := invRows(t)

	var want string

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := post(t, pathInvitation, []byte(tt.body), token)
			got.expect(t, "POST "+tt.name, http.StatusBadRequest, invCodeInvalidType)

			if want == "" {
				want = got.body
			}

			if got.body != want {
				t.Errorf("POST %s body = %s, want the same body for every refused type: %s", tt.name, got.body, want)
			}

			expectCount(t, "invitations", rows)
		})
	}

	t.Run("10k", func(t *testing.T) {
		got := post(t, pathInvitation, []byte(`{"type":"`+strings.Repeat("a", 10000)+`",`+valid+`}`), token)
		got.expect(t, "POST 10k type", http.StatusRequestEntityTooLarge, codeBodyTooLarge)
		expectCount(t, "invitations", rows)
	})

	for name, body := range map[string]string{
		"type number": `{"type":1,` + valid + `}`,
		"type true":   `{"type":true,` + valid + `}`,
		"type array":  `{"type":["member"],` + valid + `}`,
		"type object": `{"type":{},` + valid + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			got := post(t, pathInvitation, []byte(body), token)
			got.expect(t, "POST "+name, http.StatusBadRequest, "invalid_field_type")
			expectCount(t, "invitations", rows)
		})
	}
}

// TestInvitationCreateThenRegister: registering with a created invitation's code makes
// an account with the role its type grants, exactly numInvites times.
//
//nolint:paralleltest // shares one database
func TestInvitationCreateThenRegister(t *testing.T) {
	token := login(t, newAdmin(t))

	for _, invitationType := range []string{"member", "admin"} {
		t.Run(invitationType, func(t *testing.T) {
			got := post(t, pathInvitation, []byte(`{"type":"`+invitationType+`","numInvites":1,"label":"e2e"}`), token)
			got.expect(t, "POST create "+invitationType, http.StatusCreated, "")

			var created struct {
				invView

				Code string `json:"code"`
			}

			invDecode(t, got.body, &created)

			if created.Type != invitationType || created.Status != invStatusActive {
				t.Fatalf("created = %+v", created)
			}

			expectToken(t, created.Code, tagInvitation)

			stored := mustSecretOf(t, created.Code)
			if stored.id != created.ID || stored.kind != kindInvitation || !stored.kindRow || stored.revoked {
				t.Errorf("secret of the code = %+v, want an active invitation secret under %s", stored, created.ID)
			}

			if stored.expiresAt != created.ExpiresAt {
				t.Errorf("stored expires_at = %d, response expiresAt = %d", stored.expiresAt, created.ExpiresAt)
			}

			expectStoredNowhere(t, created.Code)

			user := registerWithCode(t, created.Code, "invited-"+invitationType)

			if role := scalar(t, "SELECT role FROM users WHERE id = ?", user.userID); role != invitationType {
				t.Errorf("registered role = %q, want %q", role, invitationType)
			}

			beginRegistration(t, created.Code, "again").expect(t, "second use", http.StatusForbidden, invCodeInvalidReg)
		})
	}
}

// TestInvitationExpiry: every invitation expires; a create naming no expiry gets the
// horizon, and an expiry in the past, beyond the horizon or not a Unix time is refused.
//
//nolint:paralleltest // shares one database
func TestInvitationExpiry(t *testing.T) {
	token := login(t, newAdmin(t))

	const horizon = 10 * 365 * 24 * 3600

	create := func(body string) reply {
		return post(t, pathInvitation, []byte(`{"type":"member","numInvites":1`+body+`}`), token)
	}

	accepted := []struct {
		name string
		body string
		// want is relative to the test's clock when sent; a defaulted expiry may be later
		// by the Worker's clock, within lgClockSlack.
		want func(sent int64) int64
	}{
		{"no expiresAt", ``, func(sent int64) int64 { return sent + horizon }},
		{"null expiresAt", `,"expiresAt":null`, func(sent int64) int64 { return sent + horizon }},
		{"a chosen expiry in an hour", `,"expiresAt":%d`, func(sent int64) int64 { return sent + 3600 }},
		{"a chosen expiry at the horizon", `,"expiresAt":%d`, func(sent int64) int64 { return sent + horizon }},
	}

	for _, tt := range accepted {
		t.Run(tt.name, func(t *testing.T) {
			sent := time.Now().Unix()
			want := tt.want(sent)
			body := tt.body

			if strings.Contains(body, "%d") {
				body = fmt.Sprintf(body, want)
			}

			got := create(body)
			got.expect(t, "POST "+tt.name, http.StatusCreated, "")

			var view invView

			invDecode(t, got.body, &struct {
				*invView

				Code string `json:"code"`
			}{invView: &view})

			if !strings.Contains(got.body, `"expiresAt":`) {
				t.Errorf("the create response has no expiresAt: %s", got.body)
			}

			chosen := strings.Contains(tt.body, "%d")
			slack := int64(lgClockSlack.Seconds())

			switch {
			case chosen && view.ExpiresAt != want:
				t.Errorf("expiresAt = %d, want exactly the chosen %d", view.ExpiresAt, want)
			case !chosen && (view.ExpiresAt < want || view.ExpiresAt > want+slack):
				t.Errorf("expiresAt = %d, want the default %d (+%ds)", view.ExpiresAt, want, slack)
			}

			if stored := scalar(t, "SELECT expires_at FROM secrets WHERE id = ?", view.ID); stored != strconv.FormatInt(view.ExpiresAt, 10) {
				t.Errorf("stored expires_at = %s, response %d", stored, view.ExpiresAt)
			}

			if listed := invFind(t, token, view.ID); listed.ExpiresAt != view.ExpiresAt {
				t.Errorf("listed expiresAt = %d, created %d", listed.ExpiresAt, view.ExpiresAt)
			}
		})
	}

	rows := invRows(t)

	refused := []struct{ name, body string }{
		{"in the past", `,"expiresAt":1`},
		{"zero", `,"expiresAt":0`},
		{"negative", `,"expiresAt":-1`},
		{"one second ago", `,"expiresAt":%d`},
		{"a day past the horizon", `,"expiresAt":%d`},
		{"far beyond the horizon", `,"expiresAt":99999999999`},
		{"a string", `,"expiresAt":"2100"`},
		{"a fraction", `,"expiresAt":1.5`},
	}

	for _, tt := range refused {
		t.Run("refused: "+tt.name, func(t *testing.T) {
			now := time.Now().Unix()
			body := tt.body

			switch tt.name {
			case "one second ago":
				body = fmt.Sprintf(body, now-1)
			case "a day past the horizon":
				body = fmt.Sprintf(body, now+horizon+24*3600)
			}

			got := create(body)
			if got.status != http.StatusBadRequest {
				t.Errorf("POST %s = %d %s, want 400", tt.name, got.status, got.body)
			}

			expectCount(t, "invitations", rows)
		})
	}

	for _, view := range invList(t, token) {
		if view.ExpiresAt <= time.Now().Unix() {
			t.Errorf("invitation %s lists expiresAt %d, want one in the future", view.ID, view.ExpiresAt)
		}
	}
}

// TestInvitationCreateLabelJoiners: a label may hold zero-width joiners (emoji, Persian and
// Indic text) and is stored as sent, but a label of nothing but joiners is refused.
//
//nolint:paralleltest // shares one database
func TestInvitationCreateLabelJoiners(t *testing.T) {
	token := login(t, newAdmin(t))

	for name, label := range map[string]string{
		"emoji ZWJ sequence": `\ud83d\udc68\u200d\ud83d\udc69`,
		"Persian ZWNJ":       `\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645`,
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"type":"member","numInvites":1,"label":"` + label + `"}`
			post(t, pathInvitation, []byte(body), token).expect(t, "POST "+name, http.StatusCreated, "")
		})
	}

	t.Run("only joiners", func(t *testing.T) {
		rows := invRows(t)
		body := `{"type":"member","numInvites":1,"label":"\u200d\u200c"}`
		post(t, pathInvitation, []byte(body), token).expect(t, "POST joiners", http.StatusBadRequest, "invalid_label")
		expectCount(t, "invitations", rows)
	})
}

// TestInvitationCreateChecksTypeBeforeAnyOtherValue: a body with an uncreatable type
// and any other defect reports the type.
//
//nolint:paralleltest // shares one database
func TestInvitationCreateChecksTypeBeforeAnyOtherValue(t *testing.T) {
	token := login(t, newAdmin(t))
	rows := invRows(t)

	badType := map[string]string{
		"numInvites zero":     `{"type":"first_run","numInvites":0}`,
		"numInvites missing":  `{"type":"first_run"}`,
		"label too long":      `{"type":"first_run","numInvites":1,"label":"` + strings.Repeat("l", 257) + `"}`,
		"expiresAt in past":   `{"type":"first_run","numInvites":1,"expiresAt":1}`,
		"everything wrong":    `{"type":"nope","numInvites":0,"label":"` + strings.Repeat("l", 300) + `","expiresAt":1}`,
		"numInvites too many": `{"type":"nope","numInvites":10001}`,
	}

	for name, body := range badType {
		t.Run("bad type, "+name, func(t *testing.T) {
			post(t, pathInvitation, []byte(body), token).expect(t, "POST "+name, http.StatusBadRequest, invCodeInvalidType)
			expectCount(t, "invitations", rows)
		})
	}

	goodType := map[string]struct{ body, code string }{
		"numInvites zero":      {`{"type":"member","numInvites":0}`, invCodeInvalidNum},
		"numInvites negative":  {`{"type":"member","numInvites":-1}`, invCodeInvalidNum},
		"numInvites too big":   {`{"type":"member","numInvites":10001}`, invCodeInvalidNum},
		"numInvites missing":   {`{"type":"member"}`, invCodeInvalidNum},
		"label too long":       {`{"type":"member","numInvites":1,"label":"` + strings.Repeat("l", 257) + `"}`, "invalid_label"},
		"label bidi":           {`{"type":"member","numInvites":1,"label":"a\u202eb"}`, "invalid_label"},
		"label whitespace":     {`{"type":"member","numInvites":1,"label":"   "}`, "invalid_label"},
		"expiresAt in past":    {`{"type":"member","numInvites":1,"expiresAt":1}`, "invalid_expires_at"},
		"expiresAt far":        {`{"type":"member","numInvites":1,"expiresAt":99999999999}`, "invalid_expires_at"},
		"expiresAt 2^53":       {`{"type":"member","numInvites":1,"expiresAt":9007199254740992}`, "invalid_expires_at"},
		"numInvites wrong tpe": {`{"type":"member","numInvites":"1"}`, "invalid_field_type"},
	}

	for name, tt := range goodType {
		t.Run("member, "+name, func(t *testing.T) {
			post(t, pathInvitation, []byte(tt.body), token).expect(t, "POST "+name, http.StatusBadRequest, tt.code)
			expectCount(t, "invitations", rows)
		})
	}
}

// TestInvitationCreateBodyDefects: malformed bodies are refused before the type is
// looked at; nothing is written.
//
//nolint:paralleltest // shares one database
func TestInvitationCreateBodyDefects(t *testing.T) {
	token := login(t, newAdmin(t))
	rows := invRows(t)

	cases := []struct {
		name string
		body string
		code string
	}{
		{"empty body", ``, "empty_body"},
		{"not JSON", `nope`, "invalid_json"},
		{"truncated", `{"type":"first_run"`, "invalid_json"},
		{"array", `[]`, "invalid_field_type"},
		{"string", `"first_run"`, "invalid_field_type"},
		{"number", `1`, "invalid_field_type"},
		{"null", `null`, ""},
		{"unknown member", `{"type":"first_run","numInvites":1,"role":"admin"}`, codeUnknownField},
		{"member case differs", `{"Type":"first_run","numInvites":1}`, codeUnknownField},
		{"duplicate type", `{"type":"first_run","type":"admin","numInvites":1}`, "duplicate_field"},
		{"trailing garbage", `{"type":"first_run","numInvites":1} x`, ""},
		{"two documents", `{"type":"first_run","numInvites":1}{"type":"x"}`, ""},
		{"lone surrogate in label", `{"type":"first_run","label":"\ud800"}`, "invalid_text"},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := post(t, pathInvitation, []byte(tt.body), token)

			// null decodes to the zero body and reaches the type check.
			switch {
			case tt.name == "null":
				got.expect(t, "POST null", http.StatusBadRequest, invCodeInvalidType)
			case tt.code == "":
				if got.status != http.StatusBadRequest {
					t.Errorf("POST %s = %d %s, want 400", tt.name, got.status, got.body)
				}
			default:
				got.expect(t, "POST "+tt.name, http.StatusBadRequest, tt.code)
			}

			expectCount(t, "invitations", rows)
		})
	}

	t.Run("body over the limit", func(t *testing.T) {
		body := []byte(`{"type":"first_run","label":"` + strings.Repeat("a", 5000) + `"}`)
		post(t, pathInvitation, body, token).expect(t, "POST 5000 label", http.StatusRequestEntityTooLarge, codeBodyTooLarge)
		expectCount(t, "invitations", rows)
	})

	t.Run("unsupported media type", func(t *testing.T) {
		got := send(t, request{method: http.MethodPost, path: pathInvitation, body: []byte(`{}`), token: token,
			headers: map[string]string{"Content-Type": "text/plain"}})
		got.expect(t, "POST text/plain", http.StatusUnsupportedMediaType, codeUnsupportedType)
		expectCount(t, "invitations", rows)
	})
}

// ---- list -----------------------------------------------------------------------

// TestInvitationListShape: the exact JSON an invitation is served as.
//
//nolint:paralleltest // shares one database
func TestInvitationListShape(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	invInsert(t, idInvitationA, "full", 7, 1600000000, new(int64(invUnixFar)), new(int64(1700000000)), &admin.userID)
	invInsert(t, idInvitationB, "", 2, 1500000000, nil, nil, nil)

	got := get(t, pathInvitation, token)
	if got.status != http.StatusOK {
		t.Fatalf("GET = %d %s", got.status, got.body)
	}

	if ct := got.header.Get("Content-Type"); !strings.HasPrefix(ct, jsonType) {
		t.Errorf("Content-Type = %q, want %s", ct, jsonType)
	}

	var top map[string]json.RawMessage

	invDecode(t, got.body, &top)

	if len(top) != 1 || top["invitations"] == nil {
		t.Fatalf("top-level members = %v, want only invitations", top)
	}

	var items []map[string]any

	invDecode(t, string(top["invitations"]), &items)

	if len(items) != 3 {
		t.Fatalf("listed %d invitations, want 3 (first run, A, B): %s", len(items), got.body)
	}

	members := func(m map[string]any) []string {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}

		slices.Sort(keys)

		return keys
	}

	wantFull := "createdAt,createdBy,expiresAt,id,label,numInvites,revokedAt,status,type,uses"
	wantBare := "createdAt,expiresAt,id,label,numInvites,status,type,uses"

	byID := map[string]map[string]any{}
	for _, item := range items {
		byID[item["id"].(string)] = item //nolint:forcetypeassert // id is a string by the shape asserted below
	}

	if got := strings.Join(members(byID[idInvitationA]), ","); got != wantFull {
		t.Errorf("A members = %s, want %s", got, wantFull)
	}

	for _, id := range []string{idInvitationB} {
		if got := strings.Join(members(byID[id]), ","); got != wantBare {
			t.Errorf("%s members = %s, want %s (optional members absent, never null)", id, got, wantBare)
		}
	}

	full := invFind(t, token, idInvitationA)

	want := invView{
		ID: idInvitationA, Type: "e2e_invite", Label: "full", NumInvites: 7, Uses: 0, Status: invStatusRevoked,
		ExpiresAt: invUnixFar, RevokedAt: new(int64(1700000000)), CreatedBy: &admin.userID, CreatedAt: 1600000000,
	}

	if full.ID != want.ID || full.Type != want.Type || full.Label != want.Label || full.NumInvites != want.NumInvites ||
		full.Uses != want.Uses || full.Status != want.Status || full.CreatedAt != want.CreatedAt ||
		full.ExpiresAt != want.ExpiresAt || deref(full.RevokedAt) != deref(want.RevokedAt) ||
		derefS(full.CreatedBy) != derefS(want.CreatedBy) {
		t.Errorf("A = %+v, want %+v", full, want)
	}

	for _, frag := range []string{`"numInvites":7`, `"uses":0`, `"revokedAt":1700000000`, `"createdAt":1600000000`, `"expiresAt":4102444800`} {
		if !strings.Contains(got.body, frag) {
			t.Errorf("list lacks %s:\n%s", frag, got.body)
		}
	}
}

func deref(p *int64) int64 {
	if p == nil {
		return -1
	}

	return *p
}

func derefS(p *string) string {
	if p == nil {
		return "<nil>"
	}

	return *p
}

// TestInvitationListOrder: newest first by created_at then id, with several sharing a second.
//
//nolint:paralleltest // shares one database
func TestInvitationListOrder(t *testing.T) {
	token := login(t, newAdmin(t))

	// The admin's own first-run invitation is created now; seed the rest far from it.
	seed(t, "DELETE FROM invitations WHERE type = 'e2e_never'")

	type row struct {
		id      string
		created int64
	}

	rows := []row{
		{idN("a100", 1), 2000000000}, {idN("a100", 2), 2000000000}, {idN("a100", 3), 2000000000},
		{idN("a100", 0xf), 1999999999}, {idN("a100", 0x10), 1999999999},
		{idN("a100", 4), 1000000000}, {idN("a100", 5), 3000000000},
	}

	for _, r := range rows {
		invSeedAt(t, r.id, 1, r.created, nil, nil)
	}

	want := []string{
		idN("a100", 5),
		idN("a100", 3), idN("a100", 2), idN("a100", 1),
		idN("a100", 0x10), idN("a100", 0xf),
		idN("a100", 4),
	}

	var got []string

	for _, view := range invList(t, token) {
		if strings.HasPrefix(view.ID, "00000000-0000-7000-8000-a100") {
			got = append(got, view.ID)
		}
	}

	if !slices.Equal(got, want) {
		t.Errorf("order = %v\nwant    %v", got, want)
	}

	var last int64 = 1 << 62

	for _, view := range invList(t, token) {
		if view.CreatedAt > last {
			t.Errorf("list is not newest first at %s: %d after %d", view.ID, view.CreatedAt, last)
		}

		last = view.CreatedAt
	}
}

// TestInvitationListStatus is the derived-status table: revoked, then expired, then
// exhausted, then active.
//
//nolint:paralleltest // shares one database
func TestInvitationListStatus(t *testing.T) {
	token := login(t, newAdmin(t))

	now := time.Now().Unix()
	past, future := now-3600, now+3600

	cases := []struct {
		name    string
		num     int64
		users   int
		revUser bool
		expires *int64
		revoked *int64
		want    string
	}{
		{"active", 3, 1, false, nil, nil, invStatusActive},
		{"active with a future expiry", 3, 0, false, new(future), nil, invStatusActive},
		{"exhausted exactly at the cap", 2, 2, false, nil, nil, invStatusExhausted},
		{"uses count revoked accounts", 2, 2, true, nil, nil, invStatusExhausted},
		{"still active below the cap with a revoked account", 3, 2, true, nil, nil, invStatusActive},
		{"over the cap (seeded) is exhausted", 1, 3, false, nil, nil, invStatusExhausted},
		{"expired in the past", 3, 0, false, new(past), nil, invStatusExpired},
		{"expires_at equal to now is expired", 3, 0, false, new(now), nil, invStatusExpired},
		{"expires_at 0 is expired", 3, 0, false, new(int64(0)), nil, invStatusExpired},
		{"expires_at negative is expired", 3, 0, false, new(int64(-5)), nil, invStatusExpired},
		{"revoked", 3, 0, false, nil, new(past), invStatusRevoked},
		{"revoked at 0 is revoked", 3, 0, false, nil, new(int64(0)), invStatusRevoked},
		{"revoked at a future time is still active", 3, 0, false, nil, new(future), invStatusActive},
		{"revoked beats expired", 3, 0, false, new(past), new(past), invStatusRevoked},
		{"revoked beats exhausted", 1, 1, false, nil, new(past), invStatusRevoked},
		{"expired beats exhausted", 1, 1, false, new(past), nil, invStatusExpired},
		{"revoked beats expired and exhausted", 1, 1, false, new(past), new(past), invStatusRevoked},
		{"future expiry with exhausted is exhausted", 1, 1, false, new(future), nil, invStatusExhausted},
	}

	for i, tt := range cases {
		id := idN("a200", i+1)

		invSeedAt(t, id, tt.num, now, tt.expires, tt.revoked)

		var revoked *int64
		if tt.revUser {
			revoked = new(past)
		}

		invUsersOf(t, "0b"+fmt.Sprintf("%02x", i), id, tt.users, revoked)
	}

	listed := map[string]invView{}
	for _, view := range invList(t, token) {
		listed[view.ID] = view
	}

	for i, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			view, ok := listed[idN("a200", i+1)]
			if !ok {
				t.Fatalf("not listed")
			}

			if view.Status != tt.want {
				t.Errorf("status = %s, want %s (%+v)", view.Status, tt.want, view)
			}

			if view.Uses != int64(tt.users) {
				t.Errorf("uses = %d, want %d: revoked accounts still count", view.Uses, tt.users)
			}
		})
	}
}

// TestInvitationFirstRunIsListed: the redeemed first-run invitation is listed exhausted,
// with no creator.
//
//nolint:paralleltest // shares one database
func TestInvitationFirstRunIsListed(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	list := invList(t, token)
	if len(list) != 1 {
		t.Fatalf("list = %+v, want exactly the first-run invitation", list)
	}

	got := list[0]
	if got.Type != "first_run" || got.NumInvites != 1 || got.Uses != 1 || got.Status != invStatusExhausted ||
		got.CreatedBy != nil || got.RevokedAt != nil || got.Label == "" {
		t.Errorf("first-run invitation = %+v", got)
	}

	if want := got.CreatedAt + 10*365*24*3600; got.ExpiresAt != want {
		t.Errorf("first-run expiresAt = %d, want createdAt + 10 years = %d", got.ExpiresAt, want)
	}
}

// TestInvitationsNeverExposeTheCode: no route answers with the code or its hash, in any
// encoding, except the create response, which returns the code once.
//
//nolint:paralleltest // shares one database
func TestInvitationsNeverExposeTheCode(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	seedInvitation(t, idInvitationA, 5)

	firstRunID := scalar(t, "SELECT id FROM invitations WHERE type = 'first_run'")
	forms := slices.Concat(invHashForms(t, idInvitationA), invHashForms(t, firstRunID))

	forms = append(forms, firstRunSecret)

	replies := map[string]reply{
		"list":            get(t, pathInvitation, token),
		"create":          post(t, pathInvitation, []byte(`{"type":"member","numInvites":1}`), token),
		"create refused":  post(t, pathInvitation, []byte(`{"type":"first_run","numInvites":1}`), token),
		"patch ok":        invPatch(t, token, idInvitationA, `{"numInvites":6}`),
		"patch below":     invPatch(t, token, idInvitationA, `{"numInvites":0}`),
		"patch missing":   invPatch(t, token, idMissing, `{"numInvites":6}`),
		"revoke":          del(t, invItem(idInvitationA), token),
		"revoke again":    del(t, invItem(idInvitationA), token),
		"patch revoked":   invPatch(t, token, idInvitationA, `{"numInvites":7}`),
		"revoke missing":  del(t, invItem(idMissing), token),
		"list after":      get(t, pathInvitation, token),
		"bad id":          del(t, invItem("nope"), token),
		"signed out list": get(t, pathInvitation, ""),
	}

	for name, got := range replies {
		invAssertNoHash(t, name, got.body, forms)
	}

	var created struct {
		Code string `json:"code"`
	}

	_ = json.Unmarshal([]byte(replies["create"].body), &created)

	expectToken(t, created.Code, tagInvitation)
	expectStoredNowhere(t, created.Code, firstRunSecret)

	for name, got := range replies {
		if name != "create" && strings.Contains(got.body, created.Code) {
			t.Errorf("%s repeats the code the create returned: %s", name, got.body)
		}
	}
}

// TestInvitationListLarge: 300 seeded invitations are listed in full, newest first.
//
//nolint:paralleltest // shares one database
func TestInvitationListLarge(t *testing.T) {
	token := login(t, newAdmin(t))

	const n = 300

	for i := range n {
		invSeedAt(t, idN("a300", i+1), 10, int64(1000+i), nil, nil)
	}

	started := time.Now()
	got := get(t, pathInvitation, token)
	elapsed := time.Since(started)

	if got.status != http.StatusOK {
		t.Fatalf("GET = %d (%d bytes), want 200", got.status, len(got.body))
	}

	var out struct {
		Invitations []invView `json:"invitations"`
	}

	invDecode(t, got.body, &out)

	if len(out.Invitations) != n+1 {
		t.Errorf("listed %d, want %d (every seeded row and the first-run one): unbounded list", len(out.Invitations), n+1)
	}

	t.Logf("list of %d invitations: %d bytes in %s (~%d bytes per row, unpaged)",
		n+1, len(got.body), elapsed, len(got.body)/(n+1))

	if elapsed > 5*time.Second {
		t.Errorf("list of %d invitations took %s, want under 5s", n+1, elapsed)
	}

	var seen []int64

	for _, view := range out.Invitations {
		if strings.HasPrefix(view.ID, "00000000-0000-7000-8000-a300") {
			seen = append(seen, view.CreatedAt)
		}
	}

	if !slices.IsSortedFunc(seen, func(a, b int64) int { return int(b - a) }) || len(seen) != n {
		t.Errorf("seeded rows are not newest first (%d rows)", len(seen))
	}
}

// ---- update ---------------------------------------------------------------------

// TestInvitationUpdateOutcomes: PATCH numInvites against the stored uses and
// revocation, including the exactly-at-uses boundary and the no-op.
//
//nolint:paralleltest // shares one database
func TestInvitationUpdateOutcomes(t *testing.T) {
	token := login(t, newAdmin(t))

	invSeedAt(t, idInvitationA, 5, 1000, nil, nil)
	invUsersOf(t, "0b10", idInvitationA, 2, nil)
	invUsersOf(t, "0b11", idInvitationA, 1, new(int64(1)))
	invSeedAt(t, idInvitationB, 5, 1001, nil, new(int64(2000)))
	invUsersOf(t, "0b12", idInvitationB, 3, nil)

	cases := []struct {
		name      string
		id        string
		body      string
		status    int
		code      string
		wantNum   string // stored value afterwards
		wantUses  string // "uses" in data for below_uses
		wantState string // status of the invitation in a 200
	}{
		{"raise", idInvitationA, `{"numInvites":9}`, http.StatusOK, "", "9", "", invStatusActive},
		{"lower above uses", idInvitationA, `{"numInvites":4}`, http.StatusOK, "", "4", "", invStatusActive},
		{"lower to exactly uses is exhausted", idInvitationA, `{"numInvites":3}`, http.StatusOK, "", "3", "", invStatusExhausted},
		{"same value is a no-op that applies", idInvitationA, `{"numInvites":3}`, http.StatusOK, "", "3", "", invStatusExhausted},
		{"one below uses", idInvitationA, `{"numInvites":2}`, http.StatusConflict, invCodeBelowUses, "3", "3", ""},
		{"far below uses", idInvitationA, `{"numInvites":1}`, http.StatusConflict, invCodeBelowUses, "3", "3", ""},
		{"raise after exhausted", idInvitationA, `{"numInvites":10000}`, http.StatusOK, "", "10000", "", invStatusActive},
		{"revoked above uses", idInvitationB, `{"numInvites":9}`, http.StatusConflict, invCodeRevoked, "5", "", ""},
		{"revoked and below uses is revoked", idInvitationB, `{"numInvites":1}`, http.StatusConflict, invCodeRevoked, "5", "", ""},
		{"revoked and equal to the stored value", idInvitationB, `{"numInvites":5}`, http.StatusConflict, invCodeRevoked, "5", "", ""},
		{"unknown id", idMissing, `{"numInvites":9}`, http.StatusNotFound, invCodeNotFound, "", "", ""},
		{"unknown id with a bad cap is the body's refusal", idMissing, `{"numInvites":0}`, http.StatusBadRequest, invCodeInvalidNum, "", "", ""},
		{"missing member", idInvitationA, `{}`, http.StatusBadRequest, invCodeMissingNum, "10000", "", ""},
		{"null member", idInvitationA, `{"numInvites":null}`, http.StatusBadRequest, invCodeMissingNum, "10000", "", ""},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			got := invPatch(t, token, tt.id, tt.body)
			got.expect(t, "PATCH "+tt.name, tt.status, tt.code)

			if tt.wantNum != "" {
				if stored := invStored(t, tt.id); stored != tt.wantNum {
					t.Errorf("stored num_invites = %s, want %s", stored, tt.wantNum)
				}
			}

			switch tt.status {
			case http.StatusOK:
				var view invView

				invDecode(t, got.body, &view)

				if view.Status != tt.wantState || view.ID != tt.id || strconv.FormatInt(view.NumInvites, 10) != tt.wantNum || view.Uses != 3 {
					t.Errorf("PATCH body = %+v, want status %s num %s uses 3", view, tt.wantState, tt.wantNum)
				}
			case http.StatusConflict:
				if tt.wantUses != "" {
					want := `"data":{"uses":` + tt.wantUses + `}`
					if !strings.Contains(got.body, want) {
						t.Errorf("body %s lacks %s", got.body, want)
					}
				} else if strings.Contains(got.body, `"uses"`) {
					t.Errorf("revoked refusal carries uses: %s", got.body)
				}
			}
		})
	}
}

// TestInvitationUpdateRevocationTime holds that a PATCH is refused once the revocation
// has come and applied while it is still scheduled, so the write's conditions and its
// RETURNING verdict agree. State is set in the Worker's clock terms (strftime).
//
//nolint:paralleltest // shares one database
func TestInvitationUpdateRevocationTime(t *testing.T) {
	const (
		secondsPerDay = 86400
		margin        = 3600
		notRevoked    = "NULL"
	)

	cases := []struct {
		name    string
		revoked string // SQL expression for secrets.revoked_at
		status  int
		code    string
		wantNum string // num_invites afterwards
	}{
		{"never revoked", notRevoked, http.StatusOK, "", "9"},
		{"revoked a day ago", "strftime('%s','now') - " + strconv.Itoa(secondsPerDay), http.StatusConflict, invCodeRevoked, "5"},
		{"revoked a second ago", "strftime('%s','now') - 1", http.StatusConflict, invCodeRevoked, "5"},
		{"revoked at second zero", "0", http.StatusConflict, invCodeRevoked, "5"},
		{"revoked later, not yet in force", "strftime('%s','now') + " + strconv.Itoa(margin), http.StatusOK, "", "9"},
		{"revoked far in the future", strconv.Itoa(invUnixFar), http.StatusOK, "", "9"},
	}

	token := login(t, newAdmin(t))

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			seed(t, "DELETE FROM invitations WHERE id = ?", idInvitationA)
			seed(t, "DELETE FROM secrets WHERE id = ?", idInvitationA)
			invSeedAt(t, idInvitationA, 5, 1000, nil, nil)
			seed(t, "UPDATE secrets SET revoked_at = "+tt.revoked+" WHERE id = ?", idInvitationA)

			got := invPatch(t, token, idInvitationA, `{"numInvites":9}`)
			got.expect(t, "PATCH "+tt.name, tt.status, tt.code)

			if stored := invStored(t, idInvitationA); stored != tt.wantNum {
				t.Errorf("stored num_invites = %s, want %s", stored, tt.wantNum)
			}

			if tt.status == http.StatusOK && !strings.Contains(got.body, `"numInvites":9`) {
				t.Errorf("PATCH body = %s, want the applied cap in the row it returns", got.body)
			}
		})
	}

	// Two seconds of margin keep the first request from straddling the boundary.
	t.Run("revocation one second away is applied then refused", func(t *testing.T) {
		seed(t, "DELETE FROM invitations WHERE id = ?", idInvitationA)
		seed(t, "DELETE FROM secrets WHERE id = ?", idInvitationA)
		invSeedAt(t, idInvitationA, 5, 1000, nil, nil)
		seed(t, "UPDATE secrets SET revoked_at = strftime('%s','now') + 2 WHERE id = ?", idInvitationA)

		invPatch(t, token, idInvitationA, `{"numInvites":6}`).expect(t, "PATCH with 2s left", http.StatusOK, "")

		time.Sleep(2500 * time.Millisecond)

		invPatch(t, token, idInvitationA, `{"numInvites":7}`).
			expect(t, "PATCH after the revocation came", http.StatusConflict, invCodeRevoked)

		if stored := invStored(t, idInvitationA); stored != "6" {
			t.Errorf("stored num_invites = %s, want 6 (the second PATCH must not apply)", stored)
		}
	})
}

// TestInvitationUpdateNumInvitesBoundaries: every numeric form and type of numInvites;
// anything refused leaves the stored cap unchanged.
//
//nolint:paralleltest // shares one database
func TestInvitationUpdateNumInvitesBoundaries(t *testing.T) {
	token := login(t, newAdmin(t))

	const start = "7"

	cases := []struct {
		name   string
		body   string
		status int
		code   string
		stored string // the stored cap afterwards ("" = start)
	}{
		{"1", `{"numInvites":1}`, 200, "", "1"},
		{"10000", `{"numInvites":10000}`, 200, "", "10000"},
		{"0", `{"numInvites":0}`, 400, invCodeInvalidNum, ""},
		{"-1", `{"numInvites":-1}`, 400, invCodeInvalidNum, ""},
		{"-0", `{"numInvites":-0}`, 400, invCodeInvalidNum, ""},
		{"10001", `{"numInvites":10001}`, 400, invCodeInvalidNum, ""},
		{"2^53-1", `{"numInvites":9007199254740991}`, 400, invCodeInvalidNum, ""},
		{"2^53", `{"numInvites":9007199254740992}`, 400, invCodeInvalidNum, ""},
		{"2^53+1", `{"numInvites":9007199254740993}`, 400, invCodeInvalidNum, ""},
		{"int64 max", `{"numInvites":9223372036854775807}`, 400, invCodeInvalidNum, ""},
		{"int64 max+1", `{"numInvites":9223372036854775808}`, 400, "", ""},
		{"int64 min", `{"numInvites":-9223372036854775808}`, 400, invCodeInvalidNum, ""},
		{"20 digits", `{"numInvites":99999999999999999999}`, 400, "", ""},
		{"1e3", `{"numInvites":1e3}`, 400, "", ""},
		{"1E3", `{"numInvites":1E3}`, 400, "", ""},
		{"1.0", `{"numInvites":1.0}`, 400, "", ""},
		{"5.0", `{"numInvites":5.0}`, 400, "", ""},
		{"1.5", `{"numInvites":1.5}`, 400, "", ""},
		{"1e999", `{"numInvites":1e999}`, 400, "", ""},
		{"-1e999", `{"numInvites":-1e999}`, 400, "", ""},
		{"string 5", `{"numInvites":"5"}`, 400, "invalid_field_type", ""},
		{"string empty", `{"numInvites":""}`, 400, "invalid_field_type", ""},
		{"true", `{"numInvites":true}`, 400, "invalid_field_type", ""},
		{"false", `{"numInvites":false}`, 400, "invalid_field_type", ""},
		{"array", `{"numInvites":[]}`, 400, "invalid_field_type", ""},
		{"array of 5", `{"numInvites":[5]}`, 400, "invalid_field_type", ""},
		{"object", `{"numInvites":{}}`, 400, "invalid_field_type", ""},
		{"0x10", `{"numInvites":0x10}`, 400, "invalid_json", ""},
		{"00005", `{"numInvites":00005}`, 400, "invalid_json", ""},
		{"+5", `{"numInvites":+5}`, 400, "invalid_json", ""},
		{".5", `{"numInvites":.5}`, 400, "invalid_json", ""},
		{"5.", `{"numInvites":5.}`, 400, "invalid_json", ""},
		{"NaN", `{"numInvites":NaN}`, 400, "invalid_json", ""},
		{"Infinity", `{"numInvites":Infinity}`, 400, "invalid_json", ""},
		{"-Infinity", `{"numInvites":-Infinity}`, 400, "invalid_json", ""},
		{"duplicate keys", `{"numInvites":1,"numInvites":99999}`, 400, "duplicate_field", ""},
		{"duplicate keys same value", `{"numInvites":5,"numInvites":5}`, 400, "duplicate_field", ""},
		{"case differs", `{"NumInvites":5}`, 400, codeUnknownField, ""},
		{"snake case", `{"num_invites":5}`, 400, codeUnknownField, ""},
		{"extra field", `{"numInvites":5,"label":"x"}`, 400, codeUnknownField, ""},
		{"extra field first", `{"label":"x","numInvites":5}`, 400, codeUnknownField, ""},
		{"extra field null", `{"numInvites":5,"expiresAt":null}`, 400, codeUnknownField, ""},
		{"escaped key", `{"num\u0049nvites":5}`, 200, "", "5"},
		{"trailing garbage", `{"numInvites":5} x`, 400, "", ""},
		{"trailing comma", `{"numInvites":5,}`, 400, "invalid_json", ""},
		{"two documents", `{"numInvites":5}{"numInvites":6}`, 400, "", ""},
		{"empty body", ``, 400, "empty_body", ""},
		{"whitespace body", `   `, 400, "empty_body", ""},
		{"truncated", `{"numInvites":5`, 400, "", ""},
		{"not JSON", `numInvites=5`, 400, "invalid_json", ""},
		{"array body", `[{"numInvites":5}]`, 400, "invalid_field_type", ""},
		{"number body", `5`, 400, "invalid_field_type", ""},
		{"string body", `"numInvites"`, 400, "invalid_field_type", ""},
		{"null body", `null`, 400, invCodeMissingNum, ""},
		{"BOM", "\ufeff" + `{"numInvites":5}`, 400, "invalid_json", ""},
		{"whitespace around is fine", " \n{ \"numInvites\" : 6 }\t\n", 200, "", "6"},
		{"lone surrogate in key", `{"numInvites":5,"\ud800":1}`, 400, "invalid_text", ""},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			seed(t, "DELETE FROM invitations WHERE id = ?", idInvitationA)
			seedInvitation(t, idInvitationA, 7)

			got := invPatch(t, token, idInvitationA, tt.body)
			if got.status != tt.status || (tt.code != "" && got.errorCode() != tt.code) {
				t.Errorf("PATCH %s = %d %s, want %d %s", tt.body, got.status, got.body, tt.status, tt.code)
			}

			want := tt.stored
			if want == "" {
				want = start
			}

			if stored := invStored(t, idInvitationA); stored != want {
				t.Errorf("stored num_invites = %s after %s, want %s", stored, tt.body, want)
			}

			if got.status >= 400 && got.status < 500 && got.errorCode() == "" {
				t.Errorf("refusal %d has no error code: %s", got.status, got.body)
			}
		})
	}
}

// TestInvitationPathIDs: a malformed id is 400 invalid_id once the caller is known to be
// an admin, and a trailing segment is not a route.
//
//nolint:paralleltest // shares one database
func TestInvitationPathIDs(t *testing.T) {
	token := login(t, newAdmin(t))
	seedInvitation(t, idInvitationA, 7)

	bad := []string{
		"nope", "0", strings.Repeat("a", 36), strings.ToUpper(idInvitationA),
		idInvitationA + "x", idInvitationA[:35], "%00", "%20", strings.Repeat("a", 5000),
	}

	for _, id := range bad {
		for _, method := range []string{http.MethodPatch, http.MethodDelete} {
			t.Run(method+" "+id[:min(len(id), 20)], func(t *testing.T) {
				got := send(t, request{method: method, path: invItem(id), body: []byte(`{"numInvites":5}`), token: token})
				got.expect(t, method+" "+id[:min(len(id), 20)], http.StatusBadRequest, codeInvalidID)

				got = send(t, request{method: method, path: invItem(id), body: []byte(`{"numInvites":5}`)})
				got.expect(t, method+" signed out "+id[:min(len(id), 20)], http.StatusUnauthorized, codeUnauthenticated)
			})
		}
	}

	t.Run("extra segment", func(t *testing.T) {
		del(t, invItem(idInvitationA)+"/x", token).expect(t, "DELETE extra segment", http.StatusNotFound, codeNotFound)
	})

	t.Run("wrong methods", func(t *testing.T) {
		send(t, request{method: http.MethodPut, path: invItem(idInvitationA), body: []byte(`{}`), token: token}).
			expect(t, "PUT item", http.StatusMethodNotAllowed, codeMethodNotAllow)
		send(t, request{method: http.MethodPatch, path: pathInvitation, body: []byte(`{}`), token: token}).
			expect(t, "PATCH collection", http.StatusMethodNotAllowed, codeMethodNotAllow)
		send(t, request{method: http.MethodDelete, path: pathInvitation, token: token}).
			expect(t, "DELETE collection", http.StatusMethodNotAllowed, codeMethodNotAllow)
	})

	if stored := invStored(t, idInvitationA); stored != "7" {
		t.Errorf("stored = %s, want 7", stored)
	}
}

// ---- revoke ---------------------------------------------------------------------

// TestInvitationRevoke: a revoke keeps the row and its accounts, and a second revoke
// keeps the first time.
//
//nolint:paralleltest // shares one database
func TestInvitationRevoke(t *testing.T) {
	token := login(t, newAdmin(t))

	invSeedAt(t, idInvitationA, 5, 1000, nil, nil)
	invUsersOf(t, "0b20", idInvitationA, 2, nil)

	before := time.Now().Unix()
	first := del(t, invItem(idInvitationA), token)
	after := time.Now().Unix()

	first.expect(t, "DELETE", http.StatusOK, "")

	var view invView

	invDecode(t, first.body, &view)

	if view.Status != invStatusRevoked || view.RevokedAt == nil || *view.RevokedAt < before || *view.RevokedAt > after ||
		view.Uses != 2 || view.NumInvites != 5 {
		t.Fatalf("revoke body = %+v, want revoked at now (%d..%d), uses 2", view, before, after)
	}

	if stored := scalar(t, "SELECT revoked_at FROM secrets WHERE id = ?", idInvitationA); stored != strconv.FormatInt(*view.RevokedAt, 10) {
		t.Errorf("stored revoked_at = %s, response %d", stored, *view.RevokedAt)
	}

	expectCount(t, "invitations WHERE id = ?", "1", idInvitationA)
	expectCount(t, "users WHERE invitation_id = ?", "2", idInvitationA)
	expectCount(t, "users WHERE invitation_id = ? AND revoked_at IS NOT NULL", "0", idInvitationA)

	time.Sleep(2100 * time.Millisecond)

	second := del(t, invItem(idInvitationA), token)
	second.expect(t, "second DELETE", http.StatusOK, "")

	var again invView

	invDecode(t, second.body, &again)

	if again.RevokedAt == nil || *again.RevokedAt != *view.RevokedAt {
		t.Errorf("second revoke revokedAt = %v, want the original %d", again.RevokedAt, *view.RevokedAt)
	}

	if other := invFind(t, token, scalar(t, "SELECT id FROM invitations WHERE type = 'first_run'")); other.RevokedAt != nil {
		t.Errorf("an unrelated invitation was revoked: %+v", other)
	}

	if listed := invFind(t, token, idInvitationA); listed.RevokedAt == nil || *listed.RevokedAt != *view.RevokedAt {
		t.Errorf("listed revokedAt = %v, want %d", listed.RevokedAt, *view.RevokedAt)
	}

	invPatch(t, token, idInvitationA, `{"numInvites":9}`).expect(t, "PATCH revoked", http.StatusConflict, invCodeRevoked)

	// A revocation scheduled for later is brought forward, never moved later.
	invSeedAt(t, idInvitationB, 5, 1000, nil, new(int64(invUnixFar)))

	before = time.Now().Unix()
	got := del(t, invItem(idInvitationB), token)
	got.expect(t, "DELETE scheduled revoked_at", http.StatusOK, "")

	var revoked struct {
		RevokedAt *int64 `json:"revokedAt"`
		Status    string `json:"status"`
	}

	err := json.Unmarshal([]byte(got.body), &revoked)
	if err != nil {
		t.Fatalf("decode revoke response: %v (%s)", err, got.body)
	}

	if revoked.RevokedAt == nil || *revoked.RevokedAt < before || *revoked.RevokedAt > time.Now().Unix() ||
		revoked.Status != invStatusRevoked {
		t.Errorf("revoke of a scheduled revoked_at = %s, want it brought forward to now and revoked", got.body)
	}

	del(t, invItem(idMissing), token).expect(t, "DELETE unknown", http.StatusNotFound, invCodeNotFound)
	expectCount(t, "secrets WHERE kind = 'invitation' AND revoked_at IS NOT NULL", "2")
}

// ---- interleavings ---------------------------------------------------------------

// TestInvitationConcurrentUpdates: 16 PATCHes race on an invitation with 3 accounts; the
// stored cap is the value of a 200 and never below the uses.
//
//nolint:paralleltest // shares one database
func TestInvitationConcurrentUpdates(t *testing.T) {
	token := login(t, newAdmin(t))

	const n = 16

	for round := range 4 {
		for _, id := range rowsOf(t, "SELECT id FROM users WHERE role = 'e2e_none'") {
			deleteAccount(t, id)
		}

		seed(t, "DELETE FROM invitations WHERE id = ?", idInvitationA)
		seedInvitation(t, idInvitationA, 20)
		seedUsers(t, idInvitationA, 3)

		replies := invRace(n, func(i int) reply {
			return invPatch(t, token, idInvitationA, fmt.Sprintf(`{"numInvites":%d}`, i+1))
		})

		t.Logf("round %d: %v", round, invStatuses(replies))

		stored := invStored(t, idInvitationA)
		won := map[string]bool{}

		for i, r := range replies {
			value := i + 1

			switch {
			case r.status == http.StatusOK && value >= 3:
				var view invView

				invDecode(t, r.body, &view)

				if view.NumInvites != int64(value) || view.Uses != 3 {
					t.Errorf("PATCH %d answered %+v, want numInvites %d uses 3", value, view, value)
				}

				won[strconv.Itoa(value)] = true
			case r.status == http.StatusConflict && value < 3 && r.errorCode() == invCodeBelowUses:
				if !strings.Contains(r.body, `"uses":3`) {
					t.Errorf("PATCH %d refusal lacks uses 3: %s", value, r.body)
				}
			default:
				t.Errorf("PATCH %d = %d %s, want 200 (>=3) or 409 below_uses (<3)", value, r.status, r.body)
			}
		}

		if !won[stored] {
			t.Errorf("round %d: stored num_invites %s is the value of no 200 response %v", round, stored, won)
		}

		if n, _ := strconv.Atoi(stored); n < 3 {
			t.Errorf("round %d: stored num_invites %s is below the 3 accounts", round, stored)
		}
	}
}

// TestInvitationConcurrentRevokes: 16 DELETEs at once all answer 200 with the same revokedAt.
//
//nolint:paralleltest // shares one database
func TestInvitationConcurrentRevokes(t *testing.T) {
	token := login(t, newAdmin(t))

	for round := range 4 {
		seed(t, "DELETE FROM invitations WHERE id = ?", idInvitationA)
		seedInvitation(t, idInvitationA, 5)

		replies := invRace(16, func(int) reply { return del(t, invItem(idInvitationA), token) })

		t.Logf("round %d: %v", round, invStatuses(replies))

		times := map[int64]int{}

		for _, r := range replies {
			if r.status != http.StatusOK {
				t.Errorf("DELETE = %d %s, want 200", r.status, r.body)

				continue
			}

			var view invView

			invDecode(t, r.body, &view)

			if view.RevokedAt == nil || view.Status != invStatusRevoked {
				t.Errorf("DELETE body = %+v, want revoked", view)

				continue
			}

			times[*view.RevokedAt]++
		}

		stored := scalar(t, "SELECT revoked_at FROM secrets WHERE id = ?", idInvitationA)

		for at := range times {
			if strconv.FormatInt(at, 10) != stored {
				t.Errorf("a response says revokedAt %d, stored %s: every response must report the winner", at, stored)
			}
		}
	}
}

// TestInvitationRevokeRacesUpdates: revokes race PATCHes on one invitation; once a PATCH
// is refused as revoked, no later PATCH may be 200.
//
//nolint:paralleltest // shares one database
func TestInvitationRevokeRacesUpdates(t *testing.T) {
	token := login(t, newAdmin(t))

	for round := range 5 {
		seed(t, "DELETE FROM invitations WHERE id = ?", idInvitationA)
		seedInvitation(t, idInvitationA, 5)

		replies := invRace(17, func(i int) reply {
			if i == 8 {
				return del(t, invItem(idInvitationA), token)
			}

			return invPatch(t, token, idInvitationA, fmt.Sprintf(`{"numInvites":%d}`, 100+i))
		})

		t.Logf("round %d: %v", round, invStatuses(replies))

		revoked := scalar(t, "SELECT revoked_at FROM secrets WHERE id = ?", idInvitationA)
		if revoked == "" {
			t.Fatalf("round %d: the invitation is not revoked", round)
		}

		if replies[8].status != http.StatusOK {
			t.Errorf("revoke = %d %s, want 200", replies[8].status, replies[8].body)
		}

		stored := invStored(t, idInvitationA)
		last := ""

		for i, r := range replies {
			if i == 8 {
				continue
			}

			switch {
			case r.status == http.StatusOK:
				last = strconv.Itoa(100 + i)
			case r.status == http.StatusConflict && r.errorCode() == invCodeRevoked:
			default:
				t.Errorf("PATCH %d = %d %s, want 200 or 409 invitation_revoked", 100+i, r.status, r.body)
			}
		}

		if stored != "5" && stored != last && !won200(replies, stored) {
			t.Errorf("round %d: stored %s is the value of no 200 PATCH", round, stored)
		}
	}
}

func won200(replies []reply, stored string) bool {
	for i, r := range replies {
		if r.status == http.StatusOK && strconv.Itoa(100+i) == stored {
			return true
		}
	}

	return false
}

// invFirstRunFinishes begins n ceremonies with code and returns their finish bodies.
func invFirstRunFinishes(t *testing.T, code string, n int) [][]byte {
	t.Helper()

	bodies := make([][]byte, n)

	for i := range n {
		name := fmt.Sprintf("Racer %d", i)
		options := mustBeginRegistration(t, code, name)
		auth := newAuthenticator()
		auth.priv = newKey(t)
		bodies[i] = auth.finishBody(t, options, code, name)
	}

	return bodies
}

// TestInvitationFirstRunSingleUse: four ceremonies begun with the first-run code are
// finished together; exactly one account results.
//
//nolint:paralleltest // shares one database
func TestInvitationFirstRunSingleUse(t *testing.T) {
	for round := range 4 {
		reset(t)
		get(t, pathFirstRun, "").expect(t, "first run", http.StatusOK, "")

		bodies := invFirstRunFinishes(t, firstRunSecret, 4)

		replies := invRace(len(bodies), func(i int) reply { return post(t, pathRegisterEnd, bodies[i], "") })

		t.Logf("round %d: %v", round, invStatuses(replies))

		created := 0

		for _, r := range replies {
			switch {
			case r.status == http.StatusCreated:
				created++
			case r.status == http.StatusForbidden && r.errorCode() == invCodeInvalidReg:
			// The race the read before the write cannot close. See docs/registration_design.md.
			case r.status == http.StatusConflict && r.errorCode() == "registration_accept_failed":
			default:
				t.Errorf("finish = %d %s, want 201, 403 invalid_invitation or 409 registration_accept_failed", r.status, r.body)
			}
		}

		if created != 1 {
			t.Fatalf("round %d: %d accounts created, want exactly 1", round, created)
		}

		expectCount(t, "users", "1")
		expectCount(t, "credentials", "1")
		expectCount(t, "users WHERE role = 'admin'", "1")
	}
}

// TestInvitationRevokeClosesRegistration: a revoked first-run invitation is refused at
// begin and at finish, with no account.
//
// Revoking needs an admin session, but first run is redeemable only while no account
// exists, so the accounts are removed behind the idle Worker after the revoke.
//
//nolint:paralleltest // shares one database
func TestInvitationRevokeClosesRegistration(t *testing.T) {
	admin := newAdmin(t)
	token := login(t, admin)

	code := regSpareCode

	regSeedInvitation(t, idInvitationA, code, "first_run", 3, "")

	del(t, invItem(idInvitationA), token).expect(t, "revoke", http.StatusOK, "")

	seed(t, "DELETE FROM sessions")
	seed(t, "DELETE FROM credentials")
	deleteAccounts(t)

	beginRegistration(t, code, "Late").expect(t, "begin after revoke", http.StatusForbidden, invCodeInvalidReg)

	expectCount(t, "users", "0")

	// Control: unrevoked, the same invitation is redeemable.
	seed(t, "UPDATE secrets SET revoked_at = NULL WHERE id = ?", idInvitationA)

	options := mustBeginRegistration(t, code, "Late")
	auth := newAuthenticator()
	auth.priv = newKey(t)
	finish := auth.finishBody(t, options, code, "Late")

	seed(t, "UPDATE secrets SET revoked_at = strftime('%s','now') WHERE id = ?", idInvitationA)

	post(t, pathRegisterEnd, finish, "").expect(t, "finish after revoke", http.StatusForbidden, invCodeInvalidReg)

	expectCount(t, "users", "0")
	expectCount(t, "credentials", "0")
}

// TestInvitationExpiredInvitation: an expired invitation is listed expired and can
// still be re-capped and revoked.
//
//nolint:paralleltest // shares one database
func TestInvitationExpiredInvitation(t *testing.T) {
	token := login(t, newAdmin(t))
	past := time.Now().Unix() - 3600

	invSeedAt(t, idInvitationA, 3, 1000, &past, nil)

	got := invPatch(t, token, idInvitationA, `{"numInvites":9}`)
	got.expect(t, "PATCH expired", http.StatusOK, "")

	var view invView

	invDecode(t, got.body, &view)

	if view.Status != invStatusExpired || view.NumInvites != 9 || view.ExpiresAt != past {
		t.Errorf("PATCH expired = %+v, want it still expired with cap 9", view)
	}

	got = del(t, invItem(idInvitationA), token)
	got.expect(t, "DELETE expired", http.StatusOK, "")

	invDecode(t, got.body, &view)

	if view.Status != invStatusRevoked {
		t.Errorf("DELETE expired = %+v, want revoked (it beats expired)", view)
	}
}
