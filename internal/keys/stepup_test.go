//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package keys_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/keys"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/seal"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// errSealFailed is why a seal fails in the tests that program one.
var errSealFailed = errors.New("cannot seal")

// gatedKeyRoute is a key route that needs the owner's approval, with the target it names.
type gatedKeyRoute struct {
	name, method, target, body string
	// kind and id are the target the approval is for.
	kind, id string
}

func gatedKeyRoutes() []gatedKeyRoute {
	return []gatedKeyRoute{
		{name: routeCreate, method: http.MethodPost, target: collection, body: bodyCI, kind: "none"},
		{name: routePatch, method: http.MethodPatch, target: itemPrefix + keyA1, body: bodyRenamed, kind: "key",
			id: keyA1},
		{name: routeRevoke, method: http.MethodDelete, target: itemPrefix + keyA1, kind: "key", id: keyA1},
	}
}

// presenter is a credential that asks.
type presenter struct {
	name string
	// present signs the rig in as the credential and returns the request to send.
	present func(*rig) request
}

func presenters() []presenter {
	return []presenter{
		{name: "a user key", present: func(rg *rig) request {
			header, _ := rg.signInKey(keySpec{owner: userA, role: roleMember, scope: everyScope()})

			return request{authorization: header}
		}},
		{name: "an agent's key", present: func(rg *rig) request {
			header, _ := rg.signInKey(keySpec{
				owner: userA, role: roleMember, scope: everyScope(), agent: agentA1, agentScopes: everyScope().JSON(),
			})

			return request{authorization: header}
		}},
		{name: "an OAuth token", present: func(rg *rig) request {
			return request{authorization: rg.signInGrant(grantSpec{
				scope: "key:create key:update key:revoke", agentScopes: everyScope().JSON(),
			})}
		}},
	}
}

// requestBody is the body the route sends: a create names the public key every create needs.
func (route gatedKeyRoute) requestBody() string {
	return sealed(route.method, route.target, route.body)
}

// TestEveryWriteNeedsTheOwnersApproval: without an approval a key route stores one at the user level, naming the one
// key it is about, and nothing is written, whoever asks: a session, a key, an agent or an OAuth token.
func TestEveryWriteNeedsTheOwnersApproval(t *testing.T) {
	t.Parallel()

	for _, route := range gatedKeyRoutes() {
		for _, who := range presenters() {
			t.Run(route.name+"/"+who.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.seed(userA, stored(keyA1, nameCI, 1, nil))
				rg.approvals.none()

				req := who.present(rg)
				req.method, req.target, req.body = route.method, route.target, route.requestBody()

				rec := rg.serve(req)

				wantApprovalNeeded(t, rec)

				if rg.writes() != 0 || len(rg.issueCalls) != 0 {
					t.Errorf("a request without an approval wrote %d times and issued %d keys", rg.writes(), len(rg.issueCalls))
				}

				if len(rg.approvals.created) != 1 {
					t.Fatalf("approvals created = %d, want one", len(rg.approvals.created))
				}

				made := rg.approvals.created[0]
				if made.Level.String() != input.ApprovalLevelUser || made.Target.Kind() != route.kind ||
					made.Target.ID() != route.id || made.UserID != userA {
					t.Errorf("approval = level %q target {%q %q} for %q, want %s {%q %q} for %q", made.Level.String(),
						made.Target.Kind(), made.Target.ID(), made.UserID, input.ApprovalLevelUser, route.kind, route.id, userA)
				}
			})
		}
	}
}

// TestASessionIsNotAskedForAnApproval: the person at a session creates, renames and revokes their own keys with no
// approval, so nothing is asked, spent or recorded as authorising it, and the write is made.
func TestASessionIsNotAskedForAnApproval(t *testing.T) {
	t.Parallel()

	for _, route := range gatedKeyRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, stored(keyA1, nameCI, 1, nil))
			rg.approvals.none()

			rec := rg.as(rg.signIn(userA, roleMember), route.method, route.target, route.body)

			if rec.Code >= http.StatusBadRequest {
				t.Fatalf("response = %d %s, want the write to be made", rec.Code, rec.Body)
			}

			a := rg.approvals
			if len(a.created) != 0 || len(a.matched) != 0 || len(a.redeemed) != 0 || rg.writes() != 1 {
				t.Errorf("created %d, matched %d, used %d approvals and wrote %d times, want no approval touched and 1 write",
					len(a.created), len(a.matched), len(a.redeemed), rg.writes())
			}
		})
	}
}

// wantApprovalNeeded asserts the 403 that tells the caller to ask the owner.
func wantApprovalNeeded(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()

	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"approval_needed"`) {
		t.Fatalf("response = %d %s, want 403 approval_needed", rec.Code, rec.Body)
	}
}

// stateRow is a gated write on the owner's key in one state, and what it answers without and with the approval.
type stateRow struct {
	route, state string
	key          store.Key
	// approvedStatus and approvedCode are the answer once the approval is spent: the write decides.
	approvedStatus int
	approvedCode   string
}

func stateRows() []stateRow {
	expired := stored(keyA1, nameCI, 1, nil)
	expired.ExpiresAt = 10

	active, revoked := stored(keyA1, nameCI, 1, nil), stored(keyA1, nameCI, 1, new(int64(5)))
	ok, conflict := http.StatusOK, http.StatusConflict

	const (
		activeKey  = string(keys.StatusActive)
		revokedKey = string(keys.StatusRevoked)
		expiredKey = string(keys.StatusExpired)
	)

	return []stateRow{
		{routePatch, activeKey, active, ok, ""},
		{routePatch, revokedKey, revoked, conflict, keys.CodeInactive},
		{routePatch, expiredKey, expired, conflict, keys.CodeInactive},
		{routeRevoke, activeKey, active, ok, ""},
		{routeRevoke, revokedKey, revoked, ok, ""},
		{routeRevoke, expiredKey, expired, ok, ""},
	}
}

// TestAnApprovalIsAskedForAnyKeyOfTheOwner: whether the owner's key is active, revoked or expired, a write on it
// without an approval is answered with the same approval_needed over that key, so the ask reveals nothing of the
// key's state. With the approval spent, the write decides: a revoke is the idempotent 200, and a rename of a key no
// longer active is 409.
//
//nolint:cyclop // each check is one assertion about one request
func TestAnApprovalIsAskedForAnyKeyOfTheOwner(t *testing.T) {
	t.Parallel()

	routes := map[string]gatedKeyRoute{}
	for _, route := range gatedKeyRoutes() {
		routes[route.name] = route
	}

	for _, row := range stateRows() {
		route := routes[row.route]

		t.Run(row.route+"/"+row.state+"/without an approval", func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, row.key)
			rg.approvals.none()

			wantApprovalNeeded(t, rg.asAsker(route.method, route.target, route.body))

			if len(rg.approvals.created) != 1 || rg.approvals.created[0].Target.ID() != keyA1 || rg.writes() != 0 {
				t.Errorf("created %d approvals, %d writes; want one over %s and none", len(rg.approvals.created),
					rg.writes(), keyA1)
			}
		})

		t.Run(row.route+"/"+row.state+"/with the approval", func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, row.key)

			rec := rg.asAsker(route.method, route.target, route.body)

			if rec.Code != row.approvedStatus {
				t.Fatalf("response = %d %s, want %d", rec.Code, rec.Body, row.approvedStatus)
			}

			if row.approvedCode != "" && (len(rg.logged) != 1 || rg.logged[0].Code != row.approvedCode) {
				t.Errorf("logged %v, want one %q", rg.logged, row.approvedCode)
			}

			if len(rg.approvals.redeemed) != 1 {
				t.Errorf("redeemed %d approvals, want the one used up before the write decided", len(rg.approvals.redeemed))
			}
		})
	}
}

// TestAKeyThatIsNotTheOwnersIsNotFoundWhateverTheApproval: another user's key and an unknown id are answered by the
// same 404 as the route gives a key it does not show, and nothing is written or spent, whichever refusal the store
// gives for opening an approval over a target the owner cannot act on.
func TestAKeyThatIsNotTheOwnersIsNotFoundWhateverTheApproval(t *testing.T) {
	t.Parallel()

	targets := []struct{ name, id string }{{"another user's key", keyB1}, {"an unknown id", nobody}}
	refusals := []struct {
		name string
		err  error
	}{{"standing", store.ErrApprovalStanding}, {"target hidden", store.ErrApprovalTargetHidden}}

	for _, route := range gatedKeyRoutes() {
		if route.id == "" {
			continue
		}

		for _, target := range targets {
			for _, refusal := range refusals {
				t.Run(route.name+"/"+target.name+"/"+refusal.name, func(t *testing.T) {
					t.Parallel()

					rg := newRig(t)
					rg.seed(userA, stored(keyA1, nameCI, 1, nil))
					rg.seed(userB, stored(keyB1, "bravo", 2, nil))
					rg.approvals.none()
					rg.approvals.createErr = refusal.err

					rec := rg.asAsker(route.method, itemPrefix+target.id, route.body)

					wantFailure(t, rg, rec, http.StatusNotFound, bodyNotFound, keys.CodeNotFound)

					if rg.writes() != 0 || len(rg.approvals.redeemed) != 0 {
						t.Errorf("wrote %d times and redeemed %d approvals", rg.writes(), len(rg.approvals.redeemed))
					}
				})
			}
		}
	}
}

// otherKey is a public key other than the one withPublicKey sends.
func otherKey() string {
	return base64.RawURLEncoding.EncodeToString(
		append([]byte{seal.SuiteX25519}, bytes.Repeat([]byte{0x2b}, seal.KeyLen)...))
}

// hashRow is a request, and whether its approval hash must equal the base request's or differ from it.
type hashRow struct {
	// name is the field the row changes.
	name, method, target, body string
	same                       bool
}

// hashGroup is a base request and the requests compared with it.
type hashGroup struct {
	name string
	base hashRow
	rows []hashRow
}

func hashGroups() []hashGroup {
	return []hashGroup{
		{
			name: "issue",
			base: hashRow{
				"base", http.MethodPost, collection, `{"name":"ci","scopes":["key:read"],"lifetimeDays":30}`, true,
			},
			rows: []hashRow{
				{"the same request again", http.MethodPost, collection,
					`{"name":"ci","scopes":["key:read"],"lifetimeDays":30}`, true},
				{"member order in the body", http.MethodPost, collection,
					`{"lifetimeDays":30,"scopes":["key:read"],"name":"ci"}`, true},
				{"name", http.MethodPost, collection, `{"name":"cd","scopes":["key:read"],"lifetimeDays":30}`, false},
				{"scopes, another", http.MethodPost, collection,
					`{"name":"ci","scopes":["key:revoke"],"lifetimeDays":30}`, false},
				{"scopes, more", http.MethodPost, collection,
					`{"name":"ci","scopes":["key:read","key:revoke"],"lifetimeDays":30}`, false},
				{"scopes, the default", http.MethodPost, collection, `{"name":"ci","lifetimeDays":30}`, false},
				{"lifetime", http.MethodPost, collection, `{"name":"ci","scopes":["key:read"],"lifetimeDays":31}`, false},
				{"public key, another", http.MethodPost, collection,
					`{"publicKey":"` + otherKey() + `","name":"ci","scopes":["key:read"],"lifetimeDays":30}`, false},
			},
		},
		{
			name: "rename",
			base: hashRow{"base", http.MethodPatch, itemPrefix + keyA1, `{"name":"a"}`, true},
			rows: []hashRow{
				{"the same request again", http.MethodPatch, itemPrefix + keyA1, `{"name":"a"}`, true},
				{"name", http.MethodPatch, itemPrefix + keyA1, `{"name":"b"}`, false},
				{"key id", http.MethodPatch, itemPrefix + keyA2, `{"name":"a"}`, false},
				{"action, revoke instead of rename", http.MethodDelete, itemPrefix + keyA1, "", false},
			},
		},
		{
			name: "revoke",
			base: hashRow{"base", http.MethodDelete, itemPrefix + keyA1, "", true},
			rows: []hashRow{
				{"the same request again", http.MethodDelete, itemPrefix + keyA1, "", true},
				{"key id", http.MethodDelete, itemPrefix + keyA2, "", false},
			},
		},
	}
}

// TestAnApprovalCoversExactlyTheRequestAsked: what the key may do, how long it lives, what it is called, the key the
// token is sealed to and which key a write is about are all part of the request, so an approval of one request is never
// one of a request that differs in any of them, and the same request always has the same hash.
func TestAnApprovalCoversExactlyTheRequestAsked(t *testing.T) {
	t.Parallel()

	ask := func(t *testing.T, method, target, body string) string {
		t.Helper()

		rg := newRig(t)
		rg.seed(userA, stored(keyA1, nameCI, 1, nil))
		rg.approvals.none()
		rg.asAsker(method, target, body)

		if len(rg.approvals.matched) != 1 {
			t.Fatalf("matched = %d approvals for %s %s %s, want one", len(rg.approvals.matched), method, target, body)
		}

		return string(rg.approvals.matched[0])
	}

	groups := hashGroups()

	for _, group := range groups {
		for _, row := range group.rows {
			t.Run(group.name+"/"+row.name, func(t *testing.T) {
				t.Parallel()

				base := ask(t, group.base.method, group.base.target, group.base.body)
				got := ask(t, row.method, row.target, row.body)

				if (got == base) != row.same {
					t.Errorf("hash equal to the base = %t, want %t", got == base, row.same)
				}
			})
		}
	}
}

// TestAnApprovedWriteIsRecordedUnderItsApproval: with the approval the write runs once, names the approval in its
// event, and uses the approval up.
func TestAnApprovedWriteIsRecordedUnderItsApproval(t *testing.T) {
	t.Parallel()

	for _, route := range gatedKeyRoutes() {
		t.Run(route.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, stored(keyA1, nameCI, 1, nil))

			rec := rg.asAsker(route.method, route.target, route.body)
			if rec.Code >= http.StatusBadRequest {
				t.Fatalf("response = %d %s", rec.Code, rec.Body)
			}

			if len(rg.approvals.redeemed) != 1 || rg.approvals.redeemed[0].ID != approvalID {
				t.Errorf("redeemed = %+v, want %s used once", rg.approvals.redeemed, approvalID)
			}

			if rg.writes() != 1 {
				t.Fatalf("writes = %d, want one", rg.writes())
			}

			if got := writtenEvent(rg).ApprovalID; got != approvalID {
				t.Errorf("the write's event names approval %q, want %q", got, approvalID)
			}
		})
	}
}

// writtenEvent is the audit event the one write of rg carries.
func writtenEvent(rg *rig) store.Audit {
	for _, call := range rg.store.calls {
		switch call.method {
		case methodCreate:
			return call.key.Audit
		case methodRename, methodRevoke:
			return call.audit
		}
	}

	rg.t.Fatal("the request made no write")

	return store.Audit{}
}

// TestAnOAuthTokenReachesTheKeyRoutes: an access token holding the scope reads and, with the approval, writes the
// user's own keys; one without the scope is refused before anything is asked.
func TestAnOAuthTokenReachesTheKeyRoutes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		spec   grantSpec
		method string
		target string
		body   string
		status int
	}{
		{"a token with key:read lists", grantSpec{scope: "key:read", noAgent: true}, http.MethodGet, collection, "",
			http.StatusOK},
		{"a token with key:create issues, approved", grantSpec{scope: "key:create", noAgent: true}, http.MethodPost,
			collection, withPublicKey(bodyCI), http.StatusCreated},
		{"a token with key:update renames, approved", grantSpec{scope: "key:update", noAgent: true},
			http.MethodPatch, itemPrefix + keyA1, bodyRenamed, http.StatusOK},
		{"a token with key:revoke revokes, approved", grantSpec{scope: "key:revoke", noAgent: true},
			http.MethodDelete, itemPrefix + keyA1, "", http.StatusOK},
		{"a token without key:create is refused", grantSpec{scope: "key:read", noAgent: true}, http.MethodPost,
			collection, bodyCI, http.StatusForbidden},
		{"an agent's token narrowed away from the scope is refused",
			grantSpec{scope: "key:revoke", agentScopes: `["key:read"]`}, http.MethodDelete, itemPrefix + keyA1, "",
			http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userA, stored(keyA1, nameCI, 1, nil))

			rec := rg.serve(request{
				method: tt.method, target: tt.target, body: tt.body, authorization: rg.signInGrant(tt.spec),
			})

			if rec.Code != tt.status {
				t.Errorf("response = %d %s, want %d", rec.Code, rec.Body, tt.status)
			}

			if tt.status == http.StatusForbidden && (rg.writes() != 0 || len(rg.approvals.matched) != 0) {
				t.Errorf("a refused token reached the store or the approvals")
			}
		})
	}
}

// TestAKeyIsSentSealedToTheCallersKeyAndNeverInTheClear: every credential names a key, and the token is sealed to it
// and the response carries no plaintext. A create without a usable key is refused before an approval is asked.
func TestAKeyIsSentSealedToTheCallersKeyAndNeverInTheClear(t *testing.T) {
	t.Parallel()

	const (
		noKey      = "public_key_required"
		unsealable = "invalid_public_key"
	)

	cases := []struct {
		name string
		body string
		// sealErr is why the sealer fails, when it does.
		sealErr error
		// code is the refusal's code, "" for a created key. A %KEY% in body is the client's public key.
		code string
	}{
		{"a key is sealed to", `{"publicKey":"%KEY%","name":"ci"}`, nil, ""},
		{"no key is refused", bodyCI, nil, noKey},
		{"a null key is refused", `{"name":"ci","publicKey":null}`, nil, noKey},
		{"a key that is not one is refused", `{"name":"ci","publicKey":"x"}`, nil, unsealable},
		{"a key that cannot be sealed to creates nothing", `{"publicKey":"%KEY%","name":"ci"}`, errSealFailed, unsealable},
	}

	for _, who := range presenters() {
		for _, tc := range cases {
			t.Run(who.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.sealErr = tc.sealErr

				pair := newClientPair(t)

				req := who.present(rg)
				req.method, req.target = http.MethodPost, collection
				req.body = strings.ReplaceAll(tc.body, "%KEY%", pair.public)
				rec := rg.serve(req)

				if tc.code == "" {
					wantSealedKey(t, rg, rec, pair)

					return
				}

				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.code) || rg.writes() != 0 {
					t.Errorf("response = %d %s, created %d keys, want 400 %s and none", rec.Code, rec.Body, rg.writes(), tc.code)
				}
			})
		}
	}
}

// wantSealedKey asserts that a create answered with the issued token sealed to pair's key and nowhere else.
func wantSealedKey(t *testing.T, rg *rig, rec *httptest.ResponseRecorder, pair clientPair) {
	t.Helper()

	token := rg.issueCalls[0].issued.Token
	body := rec.Body.String()

	if rec.Code != http.StatusCreated || strings.Contains(body, token) || strings.Contains(body, `"token"`) {
		t.Fatalf("response = %d %s, want 201 with no plaintext token", rec.Code, body)
	}

	if opened := pair.open(t, created(t, rec.Body.Bytes()).Sealed); opened != token {
		t.Errorf("opened %q, want the issued token %q", opened, token)
	}

	if len(rg.sealCalls) != 1 || rg.writes() != 1 {
		t.Errorf("sealed %d times, created %d keys, want one of each", len(rg.sealCalls), rg.writes())
	}
}

// issuerKind is a credential that may call POST /api/key, holding the lists given.
type issuerKind struct {
	name string
	// present signs the rig in as the credential and returns the request to send.
	present func(*rig) request
	// key is the credential's own list and agent the acting agent's, "" when none acts; they are the bound.
	key, agent scope.List
	acting     bool
}

func issuerKinds() []issuerKind {
	narrow := scope.List{"key:create", "key:read"}
	agent := scope.List{"key:create", "org:read"}

	return []issuerKind{
		{name: aSession, key: auth.SessionScope(), present: func(rg *rig) request {
			return request{cookies: []*http.Cookie{rg.signIn(userA, roleMember)}}
		}},
		{name: "a narrow user key", key: narrow, present: func(rg *rig) request {
			header, _ := rg.signInKey(keySpec{owner: userA, role: roleMember, scope: narrow})

			return request{authorization: header}
		}},
		{name: "an agent's key whose list differs from its agent's", key: narrow, agent: agent, acting: true,
			present: func(rg *rig) request {
				header, _ := rg.signInKey(keySpec{
					owner: userA, role: roleMember, scope: narrow, agent: agentA1, agentScopes: agent.JSON(),
				})

				return request{authorization: header}
			}},
		{name: "an OAuth token whose list differs from its agent's", key: narrow, agent: agent, acting: true,
			present: func(rg *rig) request {
				return request{authorization: rg.signInGrant(grantSpec{
					scope: "key:create key:read", agentScopes: agent.JSON(),
				})}
			}},
	}
}

// askedList is a requested scopes member and what a credential bounded by key and agent may be issued for it.
type askedList struct {
	name string
	// body is the scopes member of the JSON body, "" for an absent one.
	body string
	// within reports whether the bound allows it, given the credential's own list and its agent's.
	within func(key, agent scope.List, acting bool) bool
}

func subsetOf(names ...string) func(key, agent scope.List, acting bool) bool {
	return func(key, agent scope.List, acting bool) bool {
		for _, name := range names {
			if !slices.Contains(key, name) || acting && !slices.Contains(agent, name) {
				return false
			}
		}

		return true
	}
}

func askedLists() []askedList {
	always := func(scope.List, scope.List, bool) bool { return true }

	return []askedList{
		{"omitted", "", always},
		{"null", `"scopes":null,`, always},
		{"empty", `"scopes":[],`, always},
		{"exactly the credential's list", `"scopes":["key:create","key:read"],`, subsetOf("key:create", "key:read")},
		{"a strict subset held by both", `"scopes":["key:create"],`, subsetOf("key:create")},
		{"held only by the credential", `"scopes":["key:read"],`, subsetOf("key:read")},
		{"held only by the agent", `"scopes":["org:read"],`, subsetOf("org:read")},
		{"one beyond both", `"scopes":["key:create","agent:read"],`, subsetOf("key:create", "agent:read")},
		{"the user bundle", `"scopes":["default:user"],`, subsetOf("default:user")},
		{"the session bundle", `"scopes":["default:session"],`, subsetOf("default:session")},
		{"the admin bundle", `"scopes":["default:admin"],`, subsetOf("default:admin")},
		{"an admin scope", `"scopes":["user:read"],`, subsetOf("user:read")},
	}
}

// TestIssuingAKeyIsBoundedByTheCaller is the invariant of docs/permissions_design.md for POST /api/key: whoever asks,
// and whether or not the owner has approved, a key is never issued for more than the credential that asks holds, and
// narrowed by its agent when one acts. A person at a session is the one credential that chooses freely. A request
// beyond the bound is refused 403 before an approval is asked for, so it is never stored and never shown to the
// owner, and nothing is issued or written.
func TestIssuingAKeyIsBoundedByTheCaller(t *testing.T) {
	t.Parallel()

	for _, who := range issuerKinds() {
		for _, asked := range askedLists() {
			for _, approved := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/approved=%t", who.name, asked.name, approved), func(t *testing.T) {
					t.Parallel()

					rg := newRig(t)
					if !approved {
						rg.approvals.none()
					}

					req := who.present(rg)
					req.method, req.target = http.MethodPost, collection
					req.body = withPublicKey(`{` + asked.body + `"name":"ci"}`)

					rec := rg.serve(req)

					if who.name == aSession || asked.within(who.key, who.agent, who.acting) {
						checkIssuable(t, rg, rec, approved, who, asked)

						return
					}

					checkRefusedBeforeAnyApproval(t, rg, rec)
				})
			}
		}
	}
}

// checkIssuable checks a request within the bound: without an approval one is asked for and nothing is written, and
// with one the key is written within the bound.
func checkIssuable(
	t *testing.T, rg *rig, rec *httptest.ResponseRecorder, approved bool, who issuerKind, asked askedList,
) {
	t.Helper()

	// A session is not asked for an approval, so it creates whether or not one is held.
	want := http.StatusForbidden
	if approved || who.name == aSession {
		want = http.StatusCreated
	}

	if rec.Code != want {
		t.Fatalf("response = %d %s, want %d", rec.Code, rec.Body, want)
	}

	if approved || who.name == aSession {
		checkIssuedWithin(t, rg, who, asked)

		if who.name == aSession && len(rg.approvals.created) != 0 {
			t.Errorf("a session asked for %d approvals, want none", len(rg.approvals.created))
		}

		return
	}

	if len(rg.approvals.created) != 1 || rg.writes() != 0 {
		t.Errorf("created %d approvals and %d writes, want one approval and no write", len(rg.approvals.created), rg.writes())
	}
}

// checkRefusedBeforeAnyApproval checks a request beyond the bound: 403 under the key's own code, no approval asked,
// matched or spent, and nothing issued, sealed or written.
func checkRefusedBeforeAnyApproval(t *testing.T, rg *rig, rec *httptest.ResponseRecorder) {
	t.Helper()

	wantCode(t, rg, rec, http.StatusForbidden, keys.CodeScopesExceeded)

	approvals := rg.approvals

	if len(approvals.created) != 0 || len(approvals.matched) != 0 || len(approvals.redeemed) != 0 {
		t.Errorf("a refused request touched approvals: %d created, %d matched, %d redeemed",
			len(approvals.created), len(approvals.matched), len(approvals.redeemed))
	}

	if rg.writes() != 0 || len(rg.issueCalls) != 0 || len(rg.sealCalls) != 0 {
		t.Errorf("a refused request wrote %d times, issued %d keys and sealed %d", rg.writes(), len(rg.issueCalls),
			len(rg.sealCalls))
	}
}

// expectedList is the list a key must have when the request names none: the route's default for a person, else the
// widest list the credential's own list and its agent's allow.
func expectedList(who issuerKind) scope.List {
	switch {
	case who.name == aSession:
		return scope.List{scope.DefaultUser}
	case who.acting:
		return scope.List{"key:create"}
	default:
		return who.key
	}
}

// checkIssuedWithin checks the key that was written: its list is the default when none was asked for, and, for
// anyone but a session, expands to nothing the caller could not itself use.
func checkIssuedWithin(t *testing.T, rg *rig, who issuerKind, asked askedList) {
	t.Helper()

	if rg.writes() != 1 {
		t.Fatalf("writes = %d, want one", rg.writes())
	}

	written := scope.Read(rg.store.calls[0].key.Scope.JSON())

	if (asked.body == "" || asked.name == "null") && !slices.Equal(written, expectedList(who)) {
		t.Errorf("a key asked for no list got %v, want %v", written, expectedList(who))
	}

	if who.name == aSession {
		return
	}

	ceiling := who.key.Expand()
	if who.acting {
		ceiling = ceiling.Intersect(who.agent.Expand())
	}

	for _, s := range written.Expand().Sorted() {
		if !ceiling.Has(s) {
			t.Errorf("the key holds %s, which its issuer does not", s)
		}
	}
}

// TestADuplicateOrUnknownScopeIsBadRequestBeforeTheBound: a list that is not a list of known, distinct names is a 400
// for every credential, and asks for no approval.
func TestADuplicateOrUnknownScopeIsBadRequestBeforeTheBound(t *testing.T) {
	t.Parallel()

	for _, who := range issuerKinds() {
		for name, list := range map[string]string{
			"a duplicate": `["key:create","key:create"]`, "an unknown name": `["nope:read"]`,
			"an unknown bundle": `["default:nope"]`,
		} {
			t.Run(who.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				rg := newRig(t)
				rg.approvals.none()

				req := who.present(rg)
				req.method, req.target = http.MethodPost, collection
				req.body = withPublicKey(`{"scopes":` + list + `,"name":"ci"}`)

				wantBadRequest(t, rg, rg.serve(req), "invalid_scope")

				if len(rg.approvals.created) != 0 || rg.writes() != 0 {
					t.Errorf("created %d approvals and %d writes", len(rg.approvals.created), rg.writes())
				}
			})
		}
	}
}

// TestTheBoundIsReadFromTheLiveCredentialWhenTheApprovalIsUsed: the approval covers the list asked for, and the bound
// is judged again from the credential's rows on the request that spends it, so narrowing an agent after the owner
// approved leaves its request refused and nothing issued.
func TestTheBoundIsReadFromTheLiveCredentialWhenTheApprovalIsUsed(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.approvals.none()

	header, _ := rg.signInKey(keySpec{
		owner: userA, role: roleMember, scope: scope.List{"key:create"}, agent: agentA1, agentScopes: `["key:create"]`,
	})
	body := withPublicKey(`{"scopes":["key:create"],"name":"ci"}`)

	if rec := rg.withKey(header, http.MethodPost, collection, body); rec.Code != http.StatusForbidden ||
		len(rg.approvals.created) != 1 {
		t.Fatalf("first request = %d %s, want an approval asked for", rec.Code, rec.Body)
	}

	// The owner approves, and the agent is then narrowed to nothing.
	rg.approvals.found, rg.approvals.match = true, store.ApprovalMatch{ID: approvalID, Approved: true}

	rg.logged = nil

	for hash, row := range rg.creds.keys {
		row.AgentScopes = "[]"
		rg.creds.keys[hash] = row
	}

	rec := rg.withKey(header, http.MethodPost, collection, body)
	if rec.Code != http.StatusForbidden || rg.writes() != 0 || len(rg.approvals.redeemed) != 0 {
		t.Errorf("after narrowing = %d %s with %d writes and %d redeemed, want a refusal and none",
			rec.Code, rec.Body, rg.writes(), len(rg.approvals.redeemed))
	}
}
