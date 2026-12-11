//go:build e2e

package e2e_test

// This file is the owner's half of an approval, for the routes that need one: send plays the person at the approval
// page. A request that is told approval_needed has its owner approve it with the real passkey ceremony, and is sent
// again, so every test of a gated route exercises the real flow. request.noApprove shows the
// refusal itself. See docs/approval_design.md.

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const codeApprovalNeeded = "approval_needed"

// passkeys are the passkeys the run has logged in with, by account, so a request can be approved by its owner.
var passkeys sync.Map //nolint:gochecknoglobals // a table of the run's logins, written by login and read by send

// signedIn is the account each session token was made for.
var signedIn sync.Map //nolint:gochecknoglobals // see passkeys

// forgetLogins drops what the run knows of its logins and approvers. A test starts from a fresh deployment, whose
// accounts reuse the ids of the last one's but hold other passkeys, so a remembered one would be the wrong key.
func forgetLogins() {
	for _, table := range []*sync.Map{&passkeys, &signedIn, &approvers} {
		table.Clear()
	}
}

// remember records a login.
func remember(token string, pk passkey) {
	signedIn.Store(token, pk.userID)
	passkeys.Store(pk.userID, pk)
}

// approvers are the sessions the approval page was visited with, by account: one is enough for a whole test, and a
// login of its own for every approval would change what a test counts.
var approvers sync.Map //nolint:gochecknoglobals // see passkeys

// approverSession is the administrator's own browser session at the approval page. It is the session the request was
// made with when there is one, and else a login made once and kept.
func approverSession(t *testing.T, r request, pk passkey) string {
	t.Helper()

	if r.token != "" {
		return r.token
	}

	if kept, ok := approvers.Load(pk.userID); ok {
		if token, _ := kept.(string); scalar(t, "SELECT count(*) FROM secrets WHERE hash = ? AND revoked_at IS NULL",
			tokenHash(token)) == "1" {
			return token
		}
	}

	token := login(t, pk)
	approvers.Store(pk.userID, token)

	return token
}

// maxAttempts is how often a request is approved and sent again. A request that lost the race for an approval is told
// so again and tries again.
const maxAttempts = 40

// approvedAs answers a gated request that was told approval_needed by approving it as its administrator and sending
// it again, until it is answered by anything else. The approver is found only once an approval is needed, so a
// request that is refused leaves the database as it was.
func approvedAs(t *testing.T, r request, got reply) reply {
	t.Helper()

	for range maxAttempts {
		if !gatedRequest(r) || !strings.Contains(got.body, `\"code\":\"`+codeApprovalNeeded) &&
			got.errorCode() != codeApprovalNeeded {
			return got
		}

		who, ok := approverFor(t, r)
		if !ok {
			return got
		}

		approveNeeded(t, r, who, got)

		got = sendRaw(t, r)
	}

	return got
}

// approver is who decides a request's approvals: the passkey of the account whose credential made it, and the
// session the approval page is visited with.
type approver struct {
	pk      passkey
	session string
}

// approverFor is the approver of a request, or false for one with no account to approve it. It may write the
// database (enrolling a passkey, logging in), which the Worker's connection does not wait on, so requests that race
// are given their approvers by prepareApprovers before they are released.
func approverFor(t *testing.T, r request) (approver, bool) {
	t.Helper()

	pk, ok := approverOf(t, r)
	if !ok {
		return approver{}, false
	}

	return approver{pk: pk, session: approverSession(t, r, pk)}, true
}

// prepareApprovers gives each account its passkey and its approval session now, while the Worker is idle, so that
// requests sent together only make requests. Otherwise the first of them to be told approval_needed finds its
// approver on its own goroutine while the others are in flight, and enrolling a passkey or logging in writes the
// database, which the Worker's connection does not wait on.
func prepareApprovers(t *testing.T, users ...string) {
	t.Helper()

	for _, user := range users {
		approverSession(t, request{}, passkeyOf(t, user))
	}
}

// gatedRequest reports whether the request is for a route whose changes need its owner's approval: an MCP tool call
// may be, so it is judged by its answer.
func gatedRequest(r request) bool { return gatedRoute(r) || r.path == pathMCP }

// gatedPrefixes are the collections of the routes whose item routes are all gated, under the plain and the platform
// copy: each needs an approval for a change, and none for a read, which is told by the method.
var gatedPrefixes = []string{ //nolint:gochecknoglobals // the table of gated collections, read by every request
	pathInvitation, pathUser, pathKey, pathAgent, pathMember, pathOrg, "/api/admin/member", "/api/admin/org",
}

// gatedRoute reports whether the request is one of the routes whose changes need an approval.
func gatedRoute(r request) bool {
	if r.method == http.MethodPost && strings.HasPrefix(r.path, pathUser+"/") && strings.HasSuffix(r.path, "/recovery") {
		return true
	}

	if r.method == http.MethodPost {
		return r.path == pathInvitation || r.path == pathKey || r.path == pathAgent || r.path == pathAddPasskeyFinish
	}

	return changesAnItem(r)
}

// changesAnItem reports whether the request changes, ends or uploads to an item of a gated collection. An upload
// is a PUT, which only an agent's picture has.
func changesAnItem(r request) bool {
	if r.method != http.MethodPatch && r.method != http.MethodDelete && r.method != http.MethodPut {
		return false
	}

	return slices.ContainsFunc(gatedPrefixes, func(prefix string) bool { return strings.HasPrefix(r.path, prefix+"/") })
}

// approverOf is the passkey of the account whose credential made the request: its session, its key or its access
// token. The approval page takes only the administrator's own session, so the approval is made with the passkey.
func approverOf(t *testing.T, r request) (passkey, bool) {
	t.Helper()

	user := ownerOf(t, r)
	if user == "" {
		return passkey{}, false
	}

	return passkeyOf(t, user), true
}

// passkeyOf is the passkey the test holds for the account. An account that was seeded and not logged in has none, so
// one is installed for it, as a person who enrolled one would hold it.
func passkeyOf(t *testing.T, user string) passkey {
	t.Helper()

	if holder, ok := passkeys.Load(user); ok {
		pk, _ := holder.(passkey)

		return pk
	}

	pk := enrol(t, user)
	passkeys.Store(user, pk)

	return pk
}

// ownerOf is the account whose credential the request presents, or "" for none.
func ownerOf(t *testing.T, r request) string {
	t.Helper()

	switch {
	case r.token != "":
		if owner, ok := signedIn.Load(r.token); ok {
			user, _ := owner.(string)

			return user
		}

		return scalar(t, "SELECT user_id FROM sessions WHERE id = (SELECT id FROM secrets WHERE hash = ?)",
			tokenHash(r.token))
	case r.bearer != "":
		return scalar(t, "SELECT o.user_id FROM secrets s JOIN (SELECT id, user_id FROM api_keys "+
			"UNION ALL SELECT t.id, g.user_id FROM oauth_access_tokens_v3 t JOIN oauth_grants_v3 g ON g.id = t.grant_id) o "+
			"ON o.id = s.id WHERE s.hash = ?", tokenHash(r.bearer))
	}

	return ""
}

// enrolled numbers the passkeys enrol makes, so each credential row has an id of its own.
var enrolled atomic.Int64 //nolint:gochecknoglobals // a counter of the run's enrolments, shared by every test

// enrol gives the account a passkey the test holds, as the account's own enrolment would.
func enrol(t *testing.T, user string) passkey {
	t.Helper()

	key := newKey(t)
	handle := []byte(scalarBlob(t, "SELECT hex(user_handle) FROM users WHERE id = ?", user))
	credID := randomBytes(32)
	cose := coseES256(t, key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32)))

	seed(t, "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) "+
		"VALUES (?, ?, ?, ?, 5, '{}', strftime('%s','now'))", idN("0c70", int(enrolled.Add(1))), credID, user, cose)

	return passkey{priv: key, credID: credID, handle: handle, userID: user}
}

// deciding keeps one approval being decided at a time. Requests sent together find the same pending approval, since
// they are the same request, and each would approve it: one does, and the rest are told it is decided. Taking turns
// makes the first approve it and the rest find it approved, which is the approval they need, instead of each running
// a passkey ceremony against the same approval.
var deciding sync.Mutex //nolint:gochecknoglobals // serialises the run's approvals, which share one approval row

// approveNeeded approves the approval an approval_needed answer names, as the administrator whose passkey it is.
//
// Requests made together are the same request, so they share one approval, and another may use it up, or revoke
// its administrator, before this one has asked to begin: begin then answers that the approval is gone or that the
// session no longer stands. Neither is this request's failure, and neither can be a test failure either, since this
// runs on the goroutine of a racing request. The request is sent again, which is how it learns the answer that
// matters: a new approval to decide, the success of another's, or the refusal of an administrator who is gone.
func approveNeeded(t *testing.T, _ request, who approver, needed reply) {
	t.Helper()

	deciding.Lock()
	defer deciding.Unlock()

	id := approvalNamed(t, needed.body)
	pk, session := who.pk, who.session

	begun := post(t, pathApproval+id+"/begin", []byte(`{}`), session)
	if begun.status != http.StatusOK {
		requireGone(t, "begin", id, begun)

		return
	}

	var options requestOptions

	err := json.Unmarshal([]byte(begun.body), &options)
	if err != nil {
		t.Errorf("parse begin: %v\n%s", err, begun.body)

		return
	}

	got := patch(t, pathApproval+id, apApproveBody(t, pk, options), session)
	if got.status != http.StatusOK {
		requireGone(t, "approve", id, got)
	}
}

// requireGone fails unless the answer is one of those a racing request meets: the approval was used up or never was
// (404), it was decided by another (409), or the administrator's session ended (401).
func requireGone(t *testing.T, step, id string, got reply) {
	t.Helper()

	switch {
	case got.status == http.StatusNotFound && got.errorCode() == apCodeNotFound:
	case got.status == http.StatusConflict && got.errorCode() == apCodeDecided:
	case got.status == http.StatusUnauthorized && got.errorCode() == codeUnauthenticated:
	default:
		t.Errorf("%s %s = %d %s, want 200, or the approval gone or the session ended", step, id, got.status, got.body)
	}
}

// approvalIDs finds the id an approval_needed answer names, whether it is the route's own body or the text of an MCP
// tool result, where the same JSON is a string.
var approvalIDs = regexp.MustCompile(`approvalId\\?":\\?"([0-9a-f-]{36})`)

func approvalNamed(t *testing.T, body string) string {
	t.Helper()

	found := approvalIDs.FindStringSubmatch(body)
	if found == nil {
		t.Fatalf("approval_needed names no approval: %s", body)
	}

	return found[1]
}
