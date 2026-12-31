//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package app_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/registration"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs whole ceremonies through the real stack over a fake database,
// feeding what one request wrote into the answers of the next, typed as D1 would
// return them. It crosses the seams between features that their own tests fake.

// Where the values are in the statements the account batch binds (see
// store.CreateAccount). The user and the credential are what accountOf returns.
const (
	userArgID      = 0
	userArgHandle  = 1
	userArgRole    = 2
	userArgName    = 3
	userArgEmail   = 4
	userArgPicture = 5
	userArgCreated = 6
	userArgOrg     = 7
	userArgHash    = 8
	userArgKind    = 9
	userArgType    = 10

	credArgRowID    = 0
	credArgID       = 1
	credArgHandle   = 2
	credArgKey      = 3
	credArgFlags    = 4
	credArgMetadata = 5
)

// Where the values are in the statements of a login (see store.CreateSession).
const (
	secretArgID      = 0
	secretArgKind    = 1
	secretArgHash    = 2
	secretArgExpires = 3
	secretArgCreated = 4

	sessionArgID            = 0
	sessionArgKind          = 1
	sessionArgCredentialSub = 2
	sessionArgCredentialRow = 3
	sessionArgGrant         = 4
)

// Where the values are in the statements of an agent create (see store.CreateAgent).
const (
	agentArgID     = 0
	agentArgScopes = 2
	agentArgOwner  = 4

	keyArgID     = 0
	keyArgKind   = 1
	keyArgAgent  = 2
	keyArgScopes = 3
)

const (
	pathRegisterBegin  = "/api/register/begin"
	pathRegisterFinish = "/api/register/finish"
	pathLoginBegin     = "/api/login/begin"
	pathLoginFinish    = "/api/login/finish"
	pathUserInfo       = "/oauth/userinfo"
	pathLogout         = "/api/logout"

	readInvitation = "SELECT type FROM ("
	readOffer      = "SELECT type, org_name, org_role FROM ("
	readCredential = "FROM credentials c"
	// writeAccount is the first statement of the account batch, which a step matches.
	writeAccount   = "INSERT INTO secrets (id, kind, hash, expires_at, created_at)"
	writeSession   = "UPDATE credentials SET flags"
	registeredName = "Alice"
	// registeredEmail is the address every registration in these tests gives.
	registeredEmail = "alice@example.com"
)

// errD1Unique is what D1 says when a UNIQUE constraint refuses a write, before the store has classified it.
var errD1Unique = errors.New("D1_ERROR: UNIQUE constraint failed: SQLITE_CONSTRAINT_UNIQUE")

// errD1NotNull is the failure of an insert whose subselect found no row.
var errD1NotNull = errors.New("D1_ERROR: NOT NULL constraint failed: SQLITE_CONSTRAINT_NOTNULL")

// registerBegin runs a registration begin for pk and returns the challenge and the user handle it issued.
func registerBegin(t *testing.T, h *harness, pk *passkey, name string) string {
	t.Helper()

	h.expect(step{match: readInvitation, results: rows([]any{store.InvitationFirstRun}), err: nil})

	rec := h.do(request{
		method: http.MethodPost, path: pathRegisterBegin,
		body: `{"invitationCode":"` + someCode + `","name":` + jsonString(t, name) +
			`,"email":` + jsonString(t, registeredEmail) + `}`,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("register begin = %d %s", rec.Code, rec.Body)
	}

	challenge, handle := optionsOf(t, rec.Body.Bytes())
	pk.handle = handle

	return challenge
}

// jsonString is the JSON text of a Go string.
func jsonString(t *testing.T, text string) string {
	t.Helper()

	encoded, err := json.Marshal(text)
	if err != nil {
		t.Fatalf("encode %q: %v", text, err)
	}

	return string(encoded)
}

// register runs a whole registration of pk under name, with the one outcome the
// account write answers with, and returns the response and the user and passkey
// statements of the batch.
func register(t *testing.T, h *harness, pk *passkey, name string, write step) (int, string, []store.Statement) {
	t.Helper()

	challenge := registerBegin(t, h, pk, name)

	h.expect(step{match: readInvitation, results: rows([]any{store.InvitationFirstRun}), err: nil}, write)

	rec := h.do(request{
		method: http.MethodPost, path: pathRegisterFinish, body: pk.registrationBody(t, challenge, someCode, name),
	})

	return rec.Code, rec.Body.String(), accountOf(h.lastCall())
}

// accountBatchLen is the number of statements of the account write, the audit event last.
const accountBatchLen = 8

// sessionBatchLen is the number of statements of the login write, the audit event last.
const sessionBatchLen = 4

// The positions of the statements of the account batch that are not the user's or the passkey's.
const (
	accountOrg      = 2
	accountUser     = 3
	accountOrgAdmin = 5
	accountPasskey  = 6
)

// accepted is the answer of the account write when it took effect.
func accepted() step {
	return step{match: writeAccount, results: batchOf(accountBatchLen), err: nil}
}

// accountOf is the user and passkey statements of an account batch. A batch of
// any other length is returned unchanged, so a test fails on its length and not on an index.
func accountOf(batch []store.Statement) []store.Statement {
	if len(batch) != accountBatchLen {
		return batch
	}

	return []store.Statement{batch[accountUser], batch[accountPasskey]}
}

// credentialRowOf is the row the credential lookup answers for what a
// registration wrote, as D1 returns it.
func credentialRowOf(batch []store.Statement) []any {
	user, credential := batch[0].Args, batch[1].Args

	return []any{credential[credArgRowID], user[userArgID], credential[credArgKey], credential[credArgFlags],
		credential[credArgHandle], "admin"}
}

// sizeOf is the size of a bound text or blob argument, and -1 for anything else.
func sizeOf(arg any) int {
	switch value := arg.(type) {
	case string:
		return len(value)
	case []byte:
		return len(value)
	default:
		return -1
	}
}

// fit is one bound argument held to one CHECK of the migrations, whose text the
// pattern reads: the size is within 1 to the captured limit, or exactly it when exact.
type fit struct {
	name    string
	pattern string
	arg     any
	exact   bool
}

// checkFits holds every argument of fits to its CHECK.
func checkFits(t *testing.T, fits []fit) {
	t.Helper()

	for _, f := range fits {
		size, limit := sizeOf(f.arg), migrationLimit(t, f.pattern)

		if size < 1 || size > limit || (f.exact && size != limit) {
			t.Errorf("%s = %v is %d bytes; the schema allows %d (exactly: %t)", f.name, f.arg, size, limit, f.exact)
		}
	}
}

// TestRegistrationWritesWhatTheSchemaAndLoginExpect crosses registration's
// writes: the account batch fits the schema and carries the values the ceremony fixed.
func TestRegistrationWritesWhatTheSchemaAndLoginExpect(t *testing.T) {
	t.Parallel()

	pk := newPasskey(t)
	h := newHarness(t, fullEnv())

	status, body, batch := register(t, h, &pk, registeredName, accepted())
	if status != http.StatusCreated || len(batch) != 2 {
		t.Fatalf("register finish = %d %s, batch of %d statements", status, body, len(batch))
	}

	t.Run("the first-run invitation's inserts", func(t *testing.T) {
		t.Parallel()

		checkFirstRunInserts(t, h.lastCall())
	})

	user, credential := batch[0].Args, batch[1].Args

	t.Run("the values the ceremony fixed", func(t *testing.T) {
		t.Parallel()

		checkCeremonyValues(t, pk, user, credential)

		if !strings.Contains(body, `"userId":"`+asText(user[userArgID])+`"`) {
			t.Errorf("response %s does not name user %v", body, user[userArgID])
		}
	})

	t.Run("the organization the account is given", func(t *testing.T) {
		t.Parallel()

		checkOrgBinds(t, h.lastCall(), user)
	})

	t.Run("generated ids are UUIDv7 that the routes accept back", func(t *testing.T) {
		t.Parallel()

		for _, id := range []any{user[userArgID], credential[credArgRowID]} {
			_, err := input.ParseID(asText(id))
			if !uuidV7.MatchString(asText(id)) || err != nil {
				t.Errorf("id = %v, want a canonical UUIDv7 that the path parser accepts back: %v", id, err)
			}
		}
	})

	t.Run("sizes the schema allows", func(t *testing.T) {
		t.Parallel()

		checkFits(t, []fit{
			{"public key", `length\(public_key\) BETWEEN 1 AND (\d+)`, credential[credArgKey], false},
			{"credential id", `length\(credential_id\) BETWEEN 1 AND (\d+)`, credential[credArgID], false},
			{"user handle", `length\(user_handle\) BETWEEN 1 AND (\d+)`, user[userArgHandle], false},
			{"user name", `length\(cast\(name AS BLOB\)\) <= (\d+)`, user[userArgName], false},
			{"user email", `length\(cast\(email AS BLOB\)\) <= (\d+)`, user[userArgEmail], false},
			{"user picture", `length\(cast\(picture AS BLOB\)\) <= (\d+)`, user[userArgPicture], false},
			{"metadata", `length\(cast\(metadata AS BLOB\)\) BETWEEN 2 AND (\d+)`, credential[credArgMetadata], false},
			{"role", `length\(cast\(role AS BLOB\)\) BETWEEN 1 AND (\d+)`, user[userArgRole], false},
			{"invitation type", `length\(cast\(type AS BLOB\)\) BETWEEN 1 AND (\d+)`, user[userArgType], false},
		})
	})
}

// checkOrgBinds checks the statements about the account's organization: its kind,
// name, creator and a fresh UUIDv7, and that the user, the organization insert
// and the administrator row all agree on it.
func checkOrgBinds(t *testing.T, batch []store.Statement, user []any) {
	t.Helper()

	org, admin := batch[accountOrg].Args, batch[accountOrgAdmin].Args

	if len(org) != 11 || len(admin) != 5 {
		t.Fatalf("the organization statements bind %d and %d arguments, want 11 and 5", len(org), len(admin))
	}

	checkOrgInsert(t, org, user)

	if user[userArgOrg] != org[0] {
		t.Errorf("the user is written with organization %v, want %v", user[userArgOrg], org[0])
	}

	if admin[0] != user[userArgCreated] || admin[1] != user[userArgID] ||
		admin[3] != store.KindInvitation || admin[4] != store.OrgRoleAdmin {
		t.Errorf("the administrator insert binds %v, want the creation time, the account, %s and %s",
			admin, store.KindInvitation, store.OrgRoleAdmin)
	}
}

// checkOrgInsert checks the arguments of the statement that creates the account's organization.
func checkOrgInsert(t *testing.T, org, user []any) {
	t.Helper()

	_, err := input.ParseID(asText(org[0]))
	if !uuidV7.MatchString(asText(org[0])) || err != nil || org[0] == user[userArgID] {
		t.Errorf("organization id = %v, want a fresh UUIDv7 that the path parser accepts back (%v)", org[0], err)
	}

	wantName := registeredName + "'s org"

	if org[1] != store.OrgKindStandard || org[2] != wantName ||
		org[3] != user[userArgID] || org[4] != user[userArgCreated] {
		t.Errorf("the organization binds %v, want %s named %q, created with the account %v at %v",
			org[1:5], store.OrgKindStandard, wantName, user[userArgID], user[userArgCreated])
	}

	const nameBound = `length\(cast\(name AS BLOB\)\) BETWEEN 1 AND (\d+)\), created_by TEXT NOT NULL CHECK`

	checkFits(t, []fit{
		{"organization id", `CHECK \(length\(id\) = (\d+)`, org[0], true},
		{"organization name", nameBound, org[2], false},
	})
}

// checkFirstRunInserts checks the two statements that open an account batch,
// which create the first-run invitation when the registering token is the
// configured first-run secret on an empty database. They are sent with every
// registration and decide for themselves, so what is held here is what they carry.
func checkFirstRunInserts(t *testing.T, batch []store.Statement) {
	t.Helper()

	if len(batch) != accountBatchLen {
		t.Fatalf("batch has %d statements, want %d", len(batch), accountBatchLen)
	}

	secretArgs, invitationArgs, user := batch[0].Args, batch[1].Args, batch[accountUser].Args

	if len(secretArgs) != 7 || len(invitationArgs) != 6 {
		t.Fatalf("first-run inserts bind %d and %d arguments, want 7 and 6", len(secretArgs), len(invitationArgs))
	}

	checkFirstRunIDs(t, secretArgs, invitationArgs, user)
	checkFirstRunHashes(t, secretArgs)
	checkFirstRunValues(t, secretArgs, invitationArgs)

	checkFits(t, []fit{
		{"first-run invitation id", `CHECK \(length\(id\) = (\d+)`, secretArgs[0], true},
		{"first-run invitation label", `length\(cast\(label AS BLOB\)\) <= (\d+)`, invitationArgs[3], false},
		{"first-run invitation type", `length\(cast\(type AS BLOB\)\) BETWEEN 1 AND (\d+)`, invitationArgs[2], false},
	})
}

// checkFirstRunIDs checks that the secret and its row share one canonical UUIDv7 that is not the user's.
func checkFirstRunIDs(t *testing.T, secretArgs, invitationArgs, user []any) {
	t.Helper()

	ids := []any{secretArgs[0], invitationArgs[0], invitationArgs[4]}
	if !uuidV7.MatchString(asText(ids[0])) || !slices.Equal(ids, []any{ids[0], ids[0], ids[0]}) {
		t.Errorf("ids = %v, want one canonical UUIDv7 throughout", ids)
	}

	if ids[0] == user[userArgID] {
		t.Errorf("the first-run invitation shares the user's id %v", ids[0])
	}
}

// checkFirstRunHashes checks that the secret row is the presented token's hash and no configured hash was sent.
func checkFirstRunHashes(t *testing.T, secretArgs []any) {
	t.Helper()

	presented := secret.Hash(someCode)
	if !slices.Equal(asBlob(secretArgs[2]), presented[:]) || !slices.Equal(asBlob(secretArgs[5]), presented[:]) {
		t.Errorf("secret hashes = %x and %x, want the presented token's hash %x", secretArgs[2], secretArgs[5], presented)
	}

	if secretArgs[6] != nil {
		t.Errorf("configured first-run hash = %v, want NULL: none is configured", secretArgs[6])
	}
}

// checkFirstRunValues checks the kinds, the type, the label and the expiry.
func checkFirstRunValues(t *testing.T, secretArgs, invitationArgs []any) {
	t.Helper()

	for name, got := range map[string]any{
		"secret kind": secretArgs[1], "invitation kind": invitationArgs[1], "referenced kind": invitationArgs[5],
	} {
		if got != store.KindInvitation {
			t.Errorf("%s = %v, want %s", name, got, store.KindInvitation)
		}
	}

	if invitationArgs[2] != store.InvitationFirstRun {
		t.Errorf("type = %v, want %s", invitationArgs[2], store.InvitationFirstRun)
	}

	if label := asText(invitationArgs[3]); label != registration.FirstRunLabel {
		t.Errorf("label = %q, want %q", label, registration.FirstRunLabel)
	}

	created, _ := secretArgs[secretArgCreated].(int64)
	expires, _ := secretArgs[secretArgExpires].(int64)

	if horizon := int64(input.ExpiryHorizon / time.Second); expires != created+horizon {
		t.Errorf("expires %d, created %d, want an expiry %ds after the creation time", expires, created, horizon)
	}
}

// asText is an argument that must be text, as a string.
func asText(arg any) string {
	text, _ := arg.(string)

	return text
}

// asBlob is an argument that must be a blob, as bytes.
func asBlob(arg any) []byte {
	blob, _ := arg.([]byte)

	return blob
}

// checkInvitationLookup checks that the account write finds the invitation by the hash of the whole token.
func checkInvitationLookup(t *testing.T, user []any) {
	t.Helper()

	invitation := secret.Hash(someCode)
	if !slices.Equal(asBlob(user[userArgHash]), invitation[:]) || user[userArgKind] != store.KindInvitation {
		t.Errorf("hash and kind = %x, %v, want the invitation token's hash and %s",
			user[userArgHash], user[userArgKind], store.KindInvitation)
	}
}

// checkCeremonyValues checks the account batch's arguments against what the passkey and the begin fixed.
func checkCeremonyValues(t *testing.T, pk passkey, user, credential []any) {
	t.Helper()

	if !slices.Equal(asBlob(credential[credArgID]), pk.credID) {
		t.Errorf("credential id = %x, want the passkey's %x", credential[credArgID], pk.credID)
	}

	if !slices.Equal(asBlob(credential[credArgKey]), pk.coseKey(t)) {
		t.Errorf("public key = %x, want the canonical COSE key", credential[credArgKey])
	}

	for name, handle := range map[string]any{"user": user[userArgHandle], "credential": credential[credArgHandle]} {
		if !slices.Equal(asBlob(handle), pk.handle) {
			t.Errorf("%s handle = %x, want the one begin issued, %x", name, handle, pk.handle)
		}
	}

	if user[userArgRole] != "admin" || user[userArgType] != store.InvitationFirstRun {
		t.Errorf("role %v for type %v, want admin for first_run", user[userArgRole], user[userArgType])
	}

	checkInvitationLookup(t, user)

	checkUserProfile(t, user)

	if credential[credArgFlags] != int64(0x05) {
		t.Errorf("flags = %#v, want the int64 UP|UV", credential[credArgFlags])
	}
}

func checkUserProfile(t *testing.T, user []any) {
	t.Helper()

	if user[userArgName] != registeredName || user[userArgEmail] != registeredEmail {
		t.Errorf("name/email = (%v, %v)", user[userArgName], user[userArgEmail])
	}

	wantPicture := "monogram:" + input.DefaultMonogramTheme + ":AL"
	if user[userArgPicture] != wantPicture {
		t.Errorf("picture = %v, want %q", user[userArgPicture], wantPicture)
	}
}

// TestRegistrationFinishOutcomes crosses the account write's outcomes from the
// database's error text through the store's classification to what registration
// tells the client; none leaks the cause.
func TestRegistrationFinishOutcomes(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		write      step
		wantStatus int
		wantCode   string
		wantLogged string
	}{
		"invitation used up since the read: the credential insert met a NULL user": {
			write:      step{match: writeAccount, results: nil, err: store.Classify(errD1NotNull)},
			wantStatus: http.StatusConflict, wantCode: "registration_accept_failed", wantLogged: "registration_accept_failed",
		},
		"a replay: the handle or the credential is already stored": {
			write:      step{match: writeAccount, results: nil, err: store.Classify(errD1Unique)},
			wantStatus: http.StatusConflict, wantCode: "registration_accept_failed", wantLogged: "registration_accept_failed",
		},
		"the schema refuses a value": {
			write:      step{match: writeAccount, results: nil, err: store.Classify(errCheck)},
			wantStatus: http.StatusInternalServerError, wantCode: "internal", wantLogged: store.CodeRegistrationAcceptRejected,
		},
		"the database is down": {
			write:      step{match: writeAccount, results: nil, err: errDB},
			wantStatus: http.StatusServiceUnavailable, wantCode: store.CodeRegistrationAcceptFailed,
			wantLogged: store.CodeRegistrationAcceptFailed,
		},
		"the batch answers for one statement only": {
			write:      step{match: writeAccount, results: batchOf(1), err: nil},
			wantStatus: http.StatusInternalServerError, wantCode: "internal", wantLogged: store.CodeRegistrationAcceptRejected,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pk := newPasskey(t)
			h := newHarness(t, fullEnv())

			status, body, _ := register(t, h, &pk, registeredName, tt.write)

			if status != tt.wantStatus || !strings.Contains(body, `"code":"`+tt.wantCode+`"`) {
				t.Errorf("= %d %s, want %d with code %s", status, body, tt.wantStatus, tt.wantCode)
			}

			if strings.Contains(body, errDB.Error()) || strings.Contains(body, "SQLITE") {
				t.Errorf("body leaks the cause: %s", body)
			}

			if got := h.loggedCodes(); !slices.Equal(got, []string{tt.wantLogged}) {
				t.Errorf("logged codes = %v, want [%s]", got, tt.wantLogged)
			}
		})
	}
}

// loginBegin runs a login begin and returns the challenge it issued.
func loginBegin(t *testing.T, h *harness) string {
	t.Helper()

	rec := h.do(request{method: http.MethodPost, path: pathLoginBegin, body: "{}"})
	if rec.Code != http.StatusOK {
		t.Fatalf("login begin = %d %s", rec.Code, rec.Body)
	}

	challenge, _ := optionsOf(t, rec.Body.Bytes())

	return challenge
}

// loggedIn is what a login answered and wrote.
type loggedIn struct {
	// cookie is the session cookie the browser would send back.
	cookie *http.Cookie
	// secret and session are the arguments of the secret insert and of the session insert.
	secret, session []any
	// body is the answer.
	UserID    string `json:"userId"`
	Role      string `json:"role"`
	ExpiresAt int64  `json:"expiresAt"`
}

// logIn runs a login of pk over the credential lookup, with the one outcome the session write answers with.
func logIn(t *testing.T, h *harness, pk passkey, lookup, write step) (*httptest.ResponseRecorder, string) {
	t.Helper()

	challenge := loginBegin(t, h)

	h.expect(lookup, write)

	return h.do(request{method: http.MethodPost, path: pathLoginFinish, body: pk.assertionBody(t, challenge)}), challenge
}

// sessionCookieOf returns the one cookie of a login, which must be the
// HttpOnly, Secure, Lax, host-only session cookie, and not in the body.
func sessionCookieOf(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()

	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != auth.CookieName || !cookies[0].HttpOnly || !cookies[0].Secure ||
		cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatalf("cookies = %v, want one HttpOnly Secure Lax host-only session cookie", cookies)
	}

	if strings.Contains(rec.Body.String(), cookies[0].Value) {
		t.Error("the response body carries the session token")
	}

	return cookies[0]
}

// checkLogin checks a login that was accepted and returns what it wrote, without the token in the body.
// checkLoginBatch asserts the login's write is the registered credential's flags, the secret, the session and
// then its event, and returns it. The event is last, so it stands or falls with the session; the account is the
// passkey owner's, found by the write, and the event names the session it created.
func checkLoginBatch(t *testing.T, h *harness, account []store.Statement) []store.Statement {
	t.Helper()

	batch := h.lastCall()
	flagsOK := len(batch) == sessionBatchLen && batch[0].Args[0] == int64(0x05)

	if !flagsOK || batch[0].Args[1] != account[1].Args[credArgRowID] {
		t.Fatalf("login batch = %v, want the flags of the registered credential, the secret, the session, then its event",
			batch)
	}

	event := wantEventStatement(t, batch[3], store.EventSessionCreate, false)
	if event[eventArgTarget] != batch[1].Args[secretArgID] {
		t.Errorf("login event names %v, want the new session %v", event[eventArgTarget], batch[1].Args[secretArgID])
	}

	// What the platform reported of the connection travelled from the Worker's adapter to the stored event.
	if event[eventArgCountry] != edgeCountry {
		t.Errorf("login event country = %v, want %s from the platform", event[eventArgCountry], edgeCountry)
	}

	// The fingerprint is kept with the rest of the connection's facts, and the one the platform left unreported is not.
	if event[eventArgClient] != `{"ja4":"`+edgeJA4+`"}` {
		t.Errorf("login event client = %v, want only the reported fingerprint", event[eventArgClient])
	}

	return batch
}

func checkLogin(
	t *testing.T, h *harness, rec *httptest.ResponseRecorder, pk passkey, account []store.Statement,
) loggedIn {
	t.Helper()

	if rec.Code != http.StatusOK {
		t.Fatalf("login finish = %d %s", rec.Code, rec.Body)
	}

	calls := h.exec.calls
	if got := asBlob(calls[len(calls)-2][0].Args[0]); !slices.Equal(got, pk.credID) {
		t.Errorf("credential lookup by %x, want the registered credential id %x", got, pk.credID)
	}

	cookie := sessionCookieOf(t, rec)

	batch := checkLoginBatch(t, h, account)

	login := loggedIn{
		cookie: requestCookie(auth.CookieName, cookie.Value), secret: batch[1].Args, session: batch[2].Args,
	}

	err := json.Unmarshal(rec.Body.Bytes(), &login)
	if err != nil {
		t.Fatalf("login body %q: %v", rec.Body, err)
	}

	wantUser, wantExpiry := account[0].Args[userArgID], login.secret[secretArgExpires]
	if login.UserID != wantUser || login.Role != "admin" || login.ExpiresAt != wantExpiry {
		t.Errorf("login = %+v, want the registered user, admin, expiring as written", login)
	}

	return login
}

// TestLoginAndSessionFollowRegistration is the whole life of an account across
// the features: registration, login, the boundary accepting the session from
// what login wrote, logout, and a replay of the login as the one 401.
func TestLoginAndSessionFollowRegistration(t *testing.T) {
	t.Parallel()

	pk := newPasskey(t)
	h := newHarness(t, fullEnv())

	status, body, account := register(t, h, &pk, registeredName, accepted())
	if status != http.StatusCreated {
		t.Fatalf("register finish = %d %s", status, body)
	}

	lookup := step{match: readCredential, results: rows(credentialRowOf(account)), err: nil}
	session := step{match: writeSession, results: batchOf(sessionBatchLen), err: nil}

	rec, challenge := logIn(t, h, pk, lookup, session)
	login := checkLogin(t, h, rec, pk, account)

	checkSessionRow(t, login, account, challenge)

	// The boundary accepts the session from exactly what login wrote, typed as D1 returns it.
	sessionRow := []any{login.secret[secretArgID], login.UserID, "admin", login.secret[secretArgExpires], "", int64(0)}
	stored := step{match: readSession, results: rows(sessionRow), err: nil}

	h.expect(stored, profileStep())

	rec = h.do(request{
		method: http.MethodGet, path: pathUserInfo, cookies: []*http.Cookie{login.cookie}, noContentType: true,
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sub":"`+login.UserID+`"`) {
		t.Fatalf("userinfo = %d %s, want the registered user", rec.Code, rec.Body)
	}

	// The lookup is by the hash of the token the cookie carries; the profile read
	// follows it, so the session lookup is the second last call.
	read := h.exec.calls[len(h.exec.calls)-2][0].Args
	if !slices.Equal(asBlob(read[0]), asBlob(login.secret[secretArgHash])) || read[1] != store.KindSession {
		t.Errorf("lookup args = %v, want the hash login stored (%x) as a session", read, login.secret[secretArgHash])
	}

	// Logout ends exactly that session.
	h.expect(stored, step{match: revokeToken, results: logoutResults(1), err: nil})

	rec = h.do(request{method: http.MethodPost, path: pathLogout, cookies: []*http.Cookie{login.cookie}})
	if rec.Code != http.StatusNoContent || !clearsSession(rec.Result().Cookies()) {
		t.Errorf("logout = %d %v, want 204 clearing the cookie", rec.Code, rec.Result().Cookies())
	}

	// The write binds the time, the secret's id and the account, and no kind: it
	// ends whichever credential was presented, and only if it is the user's.
	checkRevokeArgs(t, h.lastCall()[0].Args, login.secret[secretArgID], login.UserID)
}

// checkRevokeArgs holds the arguments of the logout write.
func checkRevokeArgs(t *testing.T, args []any, id, owner any) {
	t.Helper()

	if len(args) != 3 || args[1] != id || args[2] != owner {
		t.Errorf("revoke args = %v, want the time, the presented secret's id %v and its owner %v", args, id, owner)
	}
}

// TestLoginReplayIsTheOne401: a replayed login meets the database's refusal of
// the repeated grant and is answered as any failed login, with no cookie.
func TestLoginReplayIsTheOne401(t *testing.T) {
	t.Parallel()

	pk := newPasskey(t)
	h := newHarness(t, fullEnv())

	status, body, account := register(t, h, &pk, registeredName, accepted())
	if status != http.StatusCreated {
		t.Fatalf("register finish = %d %s", status, body)
	}

	rec, _ := logIn(t, h, pk, step{match: readCredential, results: rows(credentialRowOf(account)), err: nil},
		step{match: writeSession, results: nil, err: store.Classify(errD1Unique)})

	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"code":"invalid_login"`) ||
		len(rec.Result().Cookies()) != 0 {
		t.Errorf("replayed login = %d %s %v, want the one 401 and no cookie", rec.Code, rec.Body, rec.Result().Cookies())
	}
}

// checkSessionRow checks the arguments of the secret and session inserts of a login.
func checkSessionRow(t *testing.T, login loggedIn, account []store.Statement, challenge string) {
	t.Helper()

	checkSessionSecret(t, login)

	secretArgs, sessionArgs := login.secret, login.session

	if sessionArgs[sessionArgCredentialSub] != account[1].Args[credArgRowID] ||
		sessionArgs[sessionArgCredentialRow] != sessionArgs[sessionArgCredentialSub] {
		t.Errorf("credential row ids = %v and %v, want the registered passkey twice",
			sessionArgs[sessionArgCredentialSub], sessionArgs[sessionArgCredentialRow])
	}

	grant := sha256.Sum256(unb64(t, challenge))
	if !slices.Equal(asBlob(sessionArgs[sessionArgGrant]), grant[:]) {
		t.Errorf("granted_from = %v, want the SHA-256 of the login challenge", sessionArgs[sessionArgGrant])
	}

	checkFits(t, []fit{
		{"secret id", `length\(id\) = (\d+)`, secretArgs[secretArgID], true},
		{"hash", `length\(hash\) = (\d+)`, secretArgs[secretArgHash], true},
		{"kind", `length\(kind\) BETWEEN 1 AND (\d+)`, secretArgs[secretArgKind], false},
		{"granted_from", `length\(granted_from\) = (\d+)`, sessionArgs[sessionArgGrant], true},
	})
}

// checkSessionSecret checks that the session's secret holds the hash of the cookie's token.
func checkSessionSecret(t *testing.T, login loggedIn) {
	t.Helper()

	secretArgs, sessionArgs := login.secret, login.session

	token, err := input.ParseSessionToken(login.cookie.Value)
	if err != nil {
		t.Fatalf("the session cookie %q is not a session token: %v", login.cookie.Value, err)
	}

	if !slices.Equal(asBlob(secretArgs[secretArgHash]), token.Hash()) || secretArgs[secretArgKind] != store.KindSession ||
		sessionArgs[sessionArgKind] != store.KindSession {
		t.Errorf("hash, kinds = %x, %v, %v, want the token's hash and %s twice",
			secretArgs[secretArgHash], secretArgs[secretArgKind], sessionArgs[sessionArgKind], store.KindSession)
	}

	if secretArgs[secretArgID] != sessionArgs[sessionArgID] || !uuidV7.MatchString(asText(secretArgs[secretArgID])) {
		t.Errorf("ids = %v and %v, want one UUIDv7 for the secret and its session",
			secretArgs[secretArgID], sessionArgs[sessionArgID])
	}

	times := map[string]any{"expires_at": secretArgs[secretArgExpires], "created_at": secretArgs[secretArgCreated]}
	for name, arg := range times {
		if _, isInt := arg.(int64); !isInt {
			t.Errorf("%s = %#v, want an int64", name, arg)
		}
	}
}

// TestLoginFinishOutcomes crosses the credential lookup's answers, as D1 could
// give them, to what login tells the client.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestLoginFinishOutcomes(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		lookup     func(account []store.Statement) step
		wantStatus int
		wantBody   string
		wantLogged []string
	}{
		"no such passkey, or its account is revoked": {
			lookup:     func([]store.Statement) step { return step{match: readCredential, results: rows(), err: nil} },
			wantStatus: http.StatusUnauthorized, wantBody: `"code":"invalid_login"`, wantLogged: []string{"invalid_login"},
		},
		"flags as a float": {
			lookup: func(account []store.Statement) step {
				row := credentialRowOf(account)
				row[3] = float64(5)

				return step{match: readCredential, results: rows(row), err: nil}
			},
			wantStatus: http.StatusInternalServerError, wantBody: bodyInternal,
			wantLogged: []string{store.CodeCredentialLookupRejected},
		},
		"public key as text": {
			lookup: func(account []store.Statement) step {
				row := credentialRowOf(account)
				row[2] = "not a blob"

				return step{match: readCredential, results: rows(row), err: nil}
			},
			wantStatus: http.StatusInternalServerError, wantBody: bodyInternal,
			wantLogged: []string{store.CodeCredentialLookupRejected},
		},
		"user handle as text": {
			lookup: func(account []store.Statement) step {
				row := credentialRowOf(account)
				row[4] = "not a blob"

				return step{match: readCredential, results: rows(row), err: nil}
			},
			wantStatus: http.StatusInternalServerError, wantBody: bodyInternal,
			wantLogged: []string{store.CodeCredentialLookupRejected},
		},
		"a user handle that is not the account's": {
			lookup: func(account []store.Statement) step {
				row := credentialRowOf(account)
				row[4] = []byte("someone else's handle")

				return step{match: readCredential, results: rows(row), err: nil}
			},
			wantStatus: http.StatusUnauthorized, wantBody: `"code":"invalid_login"`, wantLogged: []string{"invalid_login"},
		},
		"the database is down": {
			lookup:     func([]store.Statement) step { return step{match: readCredential, results: nil, err: errDB} },
			wantStatus: http.StatusServiceUnavailable, wantBody: `"code":"` + store.CodeCredentialLookupFailed + `"`,
			wantLogged: []string{store.CodeCredentialLookupFailed},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pk := newPasskey(t)
			h := newHarness(t, fullEnv())

			status, body, account := register(t, h, &pk, registeredName, accepted())
			if status != http.StatusCreated {
				t.Fatalf("register finish = %d %s", status, body)
			}

			challenge := loginBegin(t, h)

			h.expect(tt.lookup(account))

			rec := h.do(request{method: http.MethodPost, path: pathLoginFinish, body: pk.assertionBody(t, challenge)})

			if rec.Code != tt.wantStatus || !strings.Contains(rec.Body.String(), tt.wantBody) {
				t.Errorf("= %d %s, want %d containing %q", rec.Code, rec.Body, tt.wantStatus, tt.wantBody)
			}

			if len(rec.Result().Cookies()) != 0 {
				t.Errorf("a refused login set cookies: %v", rec.Result().Cookies())
			}

			// The refusal never wrote: only the lookup follows registration's two calls.
			if got := h.exec.callCount(); got != 4 {
				t.Errorf("Exec calls = %d, want 4 (begin read, finish read, account write, lookup)", got)
			}

			if got := h.loggedCodes(); !slices.Equal(got, tt.wantLogged) {
				t.Errorf("logged codes = %v, want %v", got, tt.wantLogged)
			}

			if strings.Contains(rec.Body.String(), errDB.Error()) {
				t.Errorf("body leaks the cause: %s", rec.Body)
			}
		})
	}
}

// TestRegisteredProfileIsServedAsJSON crosses registration's profile column to
// the users routes: the stored name, escaped by the JSON encoder, must come back
// as the name the registrant gave.
func TestRegisteredProfileIsServedAsJSON(t *testing.T) {
	t.Parallel()

	names := map[string]string{
		"plain":                         registeredName,
		"markup characters":             `<Ali&ce>`,
		"a quote and a backslash":       `Al"ice\`,
		"line and paragraph breaks":     "Alice\u2028\u2029",
		"four-byte characters":          "Alice \U0001f600",
		"the longest name, all escaped": strings.Repeat("<", 128),
	}

	for name, registered := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			pk := newPasskey(t)
			h := newHarness(t, fullEnv())

			status, body, account := register(t, h, &pk, registered, accepted())
			if status != http.StatusCreated {
				t.Fatalf("register finish = %d %s", status, body)
			}

			nameVal := account[0].Args[userArgName]
			emailVal := account[0].Args[userArgEmail]
			signedIn := newSession(t, adminID)
			row := []any{memberID, roleMember, nameVal, emailVal, "", nil, int64(1_700_000_000)}

			h.expect(signedIn.activeSessionStep(roleAdmin), step{match: "FROM users", results: rows(row), err: nil})

			rec := h.do(request{method: http.MethodGet, path: "/api/user", cookies: []*http.Cookie{signedIn.cookie}})
			if rec.Code != http.StatusOK {
				t.Fatalf("list users = %d %s", rec.Code, rec.Body)
			}

			var listed struct {
				Users []struct {
					Name  string `json:"name"`
					Email string `json:"email"`
				} `json:"users"`
			}

			err := json.Unmarshal(rec.Body.Bytes(), &listed)
			if err != nil || len(listed.Users) != 1 {
				t.Fatalf("body %q: %v", rec.Body, err)
			}

			if got := listed.Users[0].Name; got != registered {
				t.Errorf("name = %q, want %q", got, registered)
			}

			if got := listed.Users[0].Email; got != registeredEmail {
				t.Errorf("email = %q, want %q", got, registeredEmail)
			}
		})
	}
}

// checkAgentBatch checks the batch of an agent create: the agent, its key's secret and the key's own row.
func checkAgentBatch(t *testing.T, batch []store.Statement, created string, expires int64) {
	t.Helper()

	if len(batch) != 4 {
		t.Fatalf("batch has %d statements, want the agent, its event, its key's secret and its key", len(batch))
	}

	// The event follows the agent insert directly, the write that defines the create.
	wantEventStatement(t, batch[1], store.EventAgentCreate, false)

	agentStatement, secretStatement, keyStatement := agentBatchParts(batch)
	agent, secretArgs, key := agentStatement.Args, secretStatement.Args, keyStatement.Args

	if agent[agentArgOwner] != memberID || key[keyArgKind] != store.KindAPIKey || key[keyArgAgent] != agent[agentArgID] ||
		secretArgs[secretArgKind] != store.KindAPIKey || key[keyArgID] != secretArgs[secretArgID] {
		t.Errorf("agent args = %v, secret args = %v, key args = %v, want the signed-in owner and an api_key of the new agent",
			agent, secretArgs, key)
	}

	checkKeySecret(t, secretArgs, created, expires)

	for _, id := range []any{agent[agentArgID], secretArgs[secretArgID]} {
		_, err := input.ParseID(asText(id))
		if !uuidV7.MatchString(asText(id)) || err != nil {
			t.Errorf("id = %v, want a canonical UUIDv7 that the routes accept back: %v", id, err)
		}
	}

	checkFits(t, []fit{
		{"hash", `length\(hash\) = (\d+)`, secretArgs[secretArgHash], true},
		{"kind", `length\(kind\) BETWEEN 1 AND (\d+)`, key[keyArgKind], false},
		{"scope", `length\(cast\(scope AS BLOB\)\) BETWEEN 1 AND (\d+)`, key[keyArgScopes], false},
		{"scopes", `length\(cast\(scopes AS BLOB\)\) BETWEEN 1 AND (\d+)`, agent[agentArgScopes], false},
	})
}

// checkKeySecret checks that the key's secret stores the hash of the returned token and its expiry.
func checkKeySecret(t *testing.T, secretArgs []any, created string, expires int64) {
	t.Helper()

	token, err := input.ParseAPIKeyToken(created)
	if err != nil {
		t.Fatalf("the token %q is not an API key token: %v", created, err)
	}

	if !slices.Equal(asBlob(secretArgs[secretArgHash]), token.Hash()) || secretArgs[secretArgExpires] != expires {
		t.Errorf("hash and expiry = %x, %v, want the token's hash and %d", secretArgs[secretArgHash],
			secretArgs[secretArgExpires], expires)
	}
}

// TestAgentCreateWritesWhatTheSchemaAccepts crosses the agent create's batch
// with the real key issuing; the returned token is not accepted as a session.
func TestAgentCreateWritesWhatTheSchemaAccepts(t *testing.T) {
	t.Parallel()

	signedIn := newSession(t, memberID)
	h := newHarness(t, fullEnv(), signedIn.activeSessionStep(roleMember),
		step{match: "INSERT INTO agents", results: createdAgentBatch(`["default:agent"]`), err: nil})

	pair := newClientKeyPair(t)
	rec := h.do(request{
		method: http.MethodPost, path: "/api/agent", body: `{"name":"assistant"}`, cookies: []*http.Cookie{signedIn.cookie},
		publicKey: pair.public,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent = %d %s", rec.Code, rec.Body)
	}

	var created struct {
		Key struct {
			Sealed    string `json:"sealed"`
			ExpiresAt int64  `json:"expiresAt"`
		} `json:"key"`
	}

	err := json.Unmarshal(rec.Body.Bytes(), &created)
	if err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}

	token := pair.open(t, created.Key.Sealed)

	checkAgentBatch(t, h.lastCall(), token, created.Key.ExpiresAt)

	// The agent's token is not a session: the cookie parser refuses it, so there is no read.
	calls := h.exec.callCount()

	rec = h.do(request{
		method: http.MethodGet, path: pathUserInfo, noContentType: true,
		cookies: []*http.Cookie{requestCookie(auth.CookieName, token)},
	})
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != bodyInvalidToken || h.exec.callCount() != calls {
		t.Errorf("an api key as a session = %d %s after %d calls, want the one 401 with no read",
			rec.Code, rec.Body, h.exec.callCount()-calls)
	}

	// And the session's own token is not an API key.
	rec = h.do(request{method: http.MethodGet, path: "/api/agent", headers: bearer(signedIn.issued.Token)})
	if rec.Code != http.StatusUnauthorized || rec.Body.String() != bodyUnauthenticated || h.exec.callCount() != calls {
		t.Errorf("a session as an api key = %d %s after %d calls, want the one 401 with no read",
			rec.Code, rec.Body, h.exec.callCount()-calls)
	}
}

// bearerCreated is what the app returned for an agent create, as far as the bearer test reads it.
type bearerCreated struct {
	Agent struct {
		Scopes []string `json:"scopes"`
	} `json:"agent"`
	Key struct {
		Sealed string   `json:"sealed"`
		Scopes []string `json:"scopes"`

		// Token is Sealed as the client opens it; it is not a member of the response.
		Token string `json:"-"`
	} `json:"key"`
}

// createAgentForBearer creates an agent as the signed-in member and returns the response and the batch's statements.
func createAgentForBearer(t *testing.T) (*harness, bearerCreated, []store.Statement) {
	t.Helper()

	signedIn := newSession(t, memberID)
	h := newHarness(t, fullEnv(), signedIn.activeSessionStep(roleMember),
		step{match: "INSERT INTO agents", results: createdAgentBatch(`["default:agent"]`), err: nil})

	pair := newClientKeyPair(t)
	rec := h.do(request{
		method: http.MethodPost, path: "/api/agent", body: `{"name":"assistant"}`, cookies: []*http.Cookie{signedIn.cookie},
		publicKey: pair.public,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent = %d %s", rec.Code, rec.Body)
	}

	var created bearerCreated

	err := json.Unmarshal(rec.Body.Bytes(), &created)
	if err != nil {
		t.Fatalf("body %q: %v", rec.Body, err)
	}

	created.Key.Token = pair.open(t, created.Key.Sealed)

	return h, created, h.lastCall()
}

// agentBatchParts are the statements of an agent create that are not its event: the agent, then the secret and
// the row of its key. The event follows the agent insert directly, so the key's two come after it.
func agentBatchParts(batch []store.Statement) (store.Statement, store.Statement, store.Statement) {
	return batch[0], batch[2], batch[3]
}

// agentKeyRow is what D1 returns for the lookup of the key a create wrote.
func agentKeyRow(batch []store.Statement) []any {
	agentStatement, secretStatement, keyStatement := agentBatchParts(batch)
	agent, secretArgs, key := agentStatement.Args, secretStatement.Args, keyStatement.Args

	return []any{
		secretArgs[secretArgID], memberID, roleMember, secretArgs[secretArgExpires],
		agent[agentArgID], agent[agentArgScopes], key[keyArgScopes], "", "", int64(0),
	}
}

// TestAgentKeyIsAcceptedAsABearerWithTheScopesItWasGiven: the agent's key,
// created by a create, is presented as a bearer and may do what its stored
// scopes say (it reads agents and cannot create them).
func TestAgentKeyIsAcceptedAsABearerWithTheScopesItWasGiven(t *testing.T) {
	t.Parallel()

	h, created, batch := createAgentForBearer(t)
	agent, secretArgs, key := agentBatchParts(batch)

	// The columns hold the JSON text of the lists that were returned.
	if agent.Args[agentArgScopes] != `["default:agent"]` || key.Args[keyArgScopes] != `["default:agent"]` {
		t.Errorf("stored scopes = %v and %v, want the default agent bundle as JSON",
			agent.Args[agentArgScopes], key.Args[keyArgScopes])
	}

	if !slices.Equal(created.Agent.Scopes, []string{"default:agent"}) ||
		!slices.Equal(created.Key.Scopes, []string{"default:agent"}) {
		t.Errorf("returned scopes = %v and %v", created.Agent.Scopes, created.Key.Scopes)
	}

	row := agentKeyRow(batch)
	headers := bearer(created.Key.Token)

	// Reading agents: the key is looked up as an api_key, then the list runs.
	h.expect(step{match: readAPIKey, results: rows(row), err: nil}, step{match: "FROM agents", results: rows(), err: nil})
	wantBearer(t, h, request{method: http.MethodGet, path: "/api/agent", headers: headers}, http.StatusOK, "")

	// The lookup is by the hash the create stored.
	read := h.exec.calls[len(h.exec.calls)-2][0].Args
	if !slices.Equal(asBlob(read[0]), asBlob(secretArgs.Args[secretArgHash])) {
		t.Errorf("lookup args = %v, want the hash the create stored", read)
	}

	// Creating and renaming need scopes the default agent bundle lacks: refused
	// at the boundary, so the only database call is the key's own lookup.
	h.expect(step{match: readAPIKey, results: rows(row), err: nil})
	wantBearer(t, h, request{method: http.MethodPost, path: "/api/agent", body: `{"name":"child"}`, headers: headers},
		http.StatusForbidden, "insufficient_scope")

	h.expect(step{match: readAPIKey, results: rows(row), err: nil})
	rename := "/api/agent/" + asText(agent.Args[agentArgID])
	wantBearer(t, h, request{method: http.MethodPatch, path: rename, body: `{"name":"x"}`, headers: headers},
		http.StatusForbidden, "insufficient_scope")

	if got := apiKeyReads(h); got != 3 {
		t.Errorf("api_key reads = %d, want 3 (list, create, rename): the bearer is never read as a session", got)
	}
}

// TestAnAPIKeyEndsItself: logout is key:revoke_self, so the presented API key can
// end itself with no scope at all, through the real SQL.
func TestAnAPIKeyEndsItself(t *testing.T) {
	t.Parallel()

	h, created, batch := createAgentForBearer(t)

	headers := bearer(created.Key.Token)

	h.expect(step{match: readAPIKey, results: rows(agentKeyRow(batch)), err: nil},
		step{match: revokeToken, results: logoutResults(1), err: nil})

	rec := h.do(request{method: http.MethodPost, path: pathLogout, headers: headers})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("an API key logging out = %d %s, want 204", rec.Code, rec.Body)
	}

	revoke := h.lastCall()[0]
	if len(revoke.Args) != 3 || revoke.Args[1] != batch[2].Args[secretArgID] || revoke.Args[2] != memberID ||
		strings.Contains(revoke.Query, "kind") {
		t.Errorf("revoke = %q %v, want the key's own id and its owner, and no kind", revoke.Query, revoke.Args)
	}
}

// wantBearer sends req and checks its status and, when given, that the body carries code.
func wantBearer(t *testing.T, h *harness, req request, status int, code string) {
	t.Helper()

	rec := h.do(req)
	if rec.Code != status || !strings.Contains(rec.Body.String(), code) {
		t.Errorf("%s %s = %d %s, want %d containing %q", req.method, req.path, rec.Code, rec.Body, status, code)
	}
}

// apiKeyReads counts the reads of an api_key the app has made.
func apiKeyReads(h *harness) int {
	h.exec.mu.Lock()
	defer h.exec.mu.Unlock()

	reads := 0

	for _, call := range h.exec.calls {
		if strings.Contains(call[0].Query, readAPIKey) && call[0].Args[1] == store.KindAPIKey {
			reads++
		}
	}

	return reads
}
