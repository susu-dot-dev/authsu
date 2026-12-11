//go:build e2e

//nolint:funlen,lll // a test that walks one scenario step by step reads best as one function
package e2e_test

// Drives /api/approval against the real Worker and D1: routing of the id and the /begin suffix under TinyGo's
// ServeMux, the passkey ceremony end to end, and the atomic decision against real SQLite. See
// docs/approval_design.md.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	pathApproval = "/api/approval/"

	apCodeNotFound = "approval_not_found"
	apCodeDecided  = "approval_decided"
	apCodeProof    = "invalid_approval_proof"

	apDetails = `{"action":"revoke a user","user":"someone"}`

	apCodeOAuth = "oauth_not_accepted"

	apAdminScope = "default:admin"
)

// apSeed inserts a pending approval of owner that expires in ten minutes, bound to the request hash of seed, at the
// platform level over the platform: the approval of an administrator's own action.
func apSeed(t *testing.T, id, owner string, seedByte byte) {
	t.Helper()

	apSeedAt(t, id, owner, seedByte, "platform_admin", "platform", "")
}

// apSeedAt is apSeed at another level and over another target: targetID is "" for a kind that names nothing.
func apSeedAt(t *testing.T, id, owner string, seedByte byte, level, kind, targetID string) {
	t.Helper()

	now := time.Now().Unix()

	var target any
	if targetID != "" {
		target = targetID
	}

	seed(t, `INSERT INTO approvals (id, user_id, route, request_hash, details, requester_kind, requester_secret_id,
	                                requester_ip, created_at, expires_at, level, target_kind, target_id)
	         VALUES (?, ?, 'DELETE /api/user/{id}', ?, ?, 'api_key', ?, '203.0.113.7', ?, ?, ?, ?, ?)`,
		id, owner, randomBytesOf(seedByte), apDetails, idN("0a00", 9), now, now+int64(10*time.Minute.Seconds()),
		level, kind, target)
}

func randomBytesOf(b byte) []byte { return []byte(strings.Repeat(string([]byte{b}), 32)) }

// apBegin runs the begin step and returns the options.
func apBegin(t *testing.T, id, token string) requestOptions {
	t.Helper()

	got := post(t, pathApproval+id+"/begin", []byte(`{}`), token)
	if got.status != http.StatusOK {
		t.Fatalf("begin = %d %s, want 200", got.status, got.body)
	}

	var options requestOptions

	err := json.Unmarshal([]byte(got.body), &options)
	if err != nil {
		t.Fatalf("parse begin: %v\n%s", err, got.body)
	}

	return options
}

// apApproveBody is the PATCH body that approves, answering options with the passkey.
func apApproveBody(t *testing.T, pk passkey, options requestOptions) []byte {
	t.Helper()

	credential := pk.assertion().sign(t, options, nil).body(t, map[string]any{"clientExtensionResults": map[string]any{}})

	return mustJSON(t, map[string]any{"approved": true, "credential": json.RawMessage(credential)})
}

// TestApprovalCeremony: the whole path from a stored approval to an approved one, through a real passkey assertion,
// then the refusals that a stored proof makes: no second approval, no replay, no other account.
//
//nolint:paralleltest // shares one database
func TestApprovalCeremony(t *testing.T) {
	world := agNewPair(t, roleMember)
	one, two, three := idN("0a00", 1), idN("0a00", 2), idN("0a00", 3)

	apSeed(t, one, world.a.userID, 1)
	apSeed(t, two, world.a.userID, 2)
	apSeed(t, three, world.b.userID, 3)

	// Reads: only the owner's own approval, as one answer for everything else.
	got := get(t, pathApproval+one, world.tokenA)
	got.expect(t, "the owner reads it", http.StatusOK, "")

	if !strings.Contains(got.body, `"status":"pending"`) || !strings.Contains(got.body, `"details":`+apDetails) ||
		strings.Contains(got.body, "requestHash") {
		t.Errorf("body = %s, want a pending approval with its stored details and no hash", got.body)
	}

	get(t, pathApproval+one, "").expect(t, "signed out", http.StatusUnauthorized, codeUnauthenticated)
	get(t, pathApproval+one, world.tokenB).expect(t, "a member, for an approval that is not theirs", http.StatusNotFound,
		apCodeNotFound)
	get(t, pathApproval+idN("0a00", 77), world.tokenA).expect(t, "an unknown id", http.StatusNotFound, apCodeNotFound)
	get(t, pathApproval+three, world.tokenA).expect(t, "another account's", http.StatusNotFound, apCodeNotFound)
	get(t, pathApproval+"nope", world.tokenA).expect(t, "a malformed id", http.StatusBadRequest, "invalid_id")

	// A challenge begun for one approval does not approve another.
	options := apBegin(t, one, world.tokenA)
	patch(t, pathApproval+two, apApproveBody(t, world.a, options), world.tokenA).
		expect(t, "a challenge of another approval", http.StatusForbidden, apCodeProof)
	expectCount(t, "approvals WHERE approved_at IS NOT NULL", "0")

	// A passkey that is not the signer's own is refused, whatever the challenge.
	other := world.b
	patch(t, pathApproval+one, apApproveBody(t, other, options), world.tokenA).
		expect(t, "another account's passkey", http.StatusForbidden, apCodeProof)

	// A missing user verification flag is refused.
	weak := world.a.assertion()
	weak.flags = flagUP

	credential := weak.sign(t, options, nil).body(t, nil)
	patch(t, pathApproval+one, mustJSON(t, map[string]any{"approved": true, "credential": json.RawMessage(credential)}), world.tokenA).
		expect(t, "no user verification", http.StatusForbidden, apCodeProof)
	expectCount(t, "approvals WHERE approved_at IS NOT NULL", "0")

	// The right answer approves, once.
	body := apApproveBody(t, world.a, options)
	approved := patch(t, pathApproval+one, body, world.tokenA)
	approved.expect(t, "the owner approves", http.StatusOK, "")

	if !strings.Contains(approved.body, `"status":"approved"`) || !strings.Contains(approved.body, `"approvedAt":`) {
		t.Errorf("body = %s, want an approved approval", approved.body)
	}

	expectCount(t, "approvals WHERE approved_at IS NOT NULL AND proof_challenge IS NOT NULL AND proof_credential_id IS NOT NULL", "1")
	expectCount(t, "audit_events WHERE type = 'approval.approve' AND target_id = ?", "1", one)

	// Valid for five minutes from the approval.
	window := scalar(t, "SELECT expires_at - approved_at FROM approvals WHERE id = ?", one)
	if window != "300" {
		t.Errorf("approved window = %ss, want 300", window)
	}

	patch(t, pathApproval+one, body, world.tokenA).expect(t, "a replay", http.StatusConflict, apCodeDecided)
	patch(t, pathApproval+one, []byte(`{"approved":false}`), world.tokenA).
		expect(t, "a rejection of an approved one", http.StatusConflict, apCodeDecided)
	post(t, pathApproval+one+"/begin", []byte(`{}`), world.tokenA).
		expect(t, "begin on an approved one", http.StatusConflict, apCodeDecided)

	// Rejecting a pending approval deletes it.
	patch(t, pathApproval+two, []byte(`{"approved":false}`), world.tokenA).expect(t, "a rejection", http.StatusOK, "")
	expectCount(t, "approvals WHERE id = ?", "0", two)
	get(t, pathApproval+two, world.tokenA).expect(t, "after a rejection", http.StatusNotFound, apCodeNotFound)
	expectCount(t, "audit_events WHERE type = 'approval.reject' AND target_id = ?", "1", two)

	// Another account's approval is untouched by all of it.
	expectCount(t, "approvals WHERE id = ? AND approved_at IS NULL", "1", three)
}

// TestApprovalExpiry: an expired approval is not found and cannot be approved or begun, with the real clock.
//
//nolint:paralleltest // shares one database
func TestApprovalExpiry(t *testing.T) {
	world := agNewPair(t, roleMember)
	expired := idN("0a00", 5)

	seed(t, `INSERT INTO approvals (id, user_id, route, request_hash, details, requester_kind, requester_secret_id,
	                                created_at, expires_at, level, target_kind)
	         VALUES (?, ?, 'GET /x', ?, '{}', 'session', ?, strftime('%s','now') - 600, strftime('%s','now') - 1,
	                 'user', 'none')`,
		expired, world.a.userID, randomBytesOf(5), idN("0a00", 9))

	get(t, pathApproval+expired, world.tokenA).expect(t, "an expired read", http.StatusNotFound, apCodeNotFound)
	post(t, pathApproval+expired+"/begin", []byte(`{}`), world.tokenA).
		expect(t, "an expired begin", http.StatusNotFound, apCodeNotFound)
	patch(t, pathApproval+expired, []byte(`{"approved":false}`), world.tokenA).
		expect(t, "an expired rejection", http.StatusNotFound, apCodeNotFound)
	expectCount(t, "approvals WHERE approved_at IS NOT NULL", "0")
}

// TestApprovalRacesHaveOneWinner: concurrent approvals of one approval, each with a challenge of its own, apply once.
//
//nolint:paralleltest // shares one database
func TestApprovalRacesHaveOneWinner(t *testing.T) {
	world := agNewPair(t, roleMember)
	id := idN("0a00", 6)

	apSeed(t, id, world.a.userID, 6)

	const racers = 6

	bodies := make([][]byte, racers)
	for i := range bodies {
		bodies[i] = apApproveBody(t, world.a, apBegin(t, id, world.tokenA))
	}

	replies := agRelease(racers, func(i int) reply { return patch(t, pathApproval+id, bodies[i], world.tokenA) })

	won, decided := 0, 0

	for _, got := range replies {
		switch got.status {
		case http.StatusOK:
			won++
		case http.StatusConflict:
			decided++
		default:
			t.Errorf("a racer got %d %s", got.status, got.body)
		}
	}

	if won != 1 || decided != racers-1 {
		t.Errorf("won = %d, decided = %d, want one winner and %d decided", won, decided, racers-1)
	}

	expectCount(t, "audit_events WHERE type = 'approval.approve'", "1")
}

// TestApprovalIsOnlyForAnAdministratorsOwnSession: every other kind of credential, however privileged, is refused on
// all three routes before the approval is looked up, so what it is told does not depend on the id, and nothing is
// read or written. The administrator's own API key, an agent's key, and an OAuth access token held by the
// administrator or by an agent are each tried against an id that exists, one that is another account's and one that
// is unknown.
//
//nolint:paralleltest // shares one database
func TestApprovalIsOnlyForAnAdministratorsOwnSession(t *testing.T) {
	world := agNewPair(t, roleMember)
	mine, theirs, unknown := idN("0a00", 1), idN("0a00", 2), idN("0a00", 77)

	apSeed(t, mine, world.a.userID, 1)
	apSeed(t, theirs, world.b.userID, 2)

	seedAgent(t, idAgentA, world.a.userID, "agent")

	userKey := seedAPIKey(t, idN("0c00", 1), world.a.userID, "")
	agentKey := seedAPIKey(t, idN("0c00", 2), world.a.userID, idAgentA)
	held, _ := agentHeldToken(t, world.tokenA, []string{apAdminScope})

	credentials := []struct {
		name   string
		bearer string
		code   string
	}{
		{"the administrator's own API key", userKey, codeForbidden},
		{"an agent's API key", agentKey, codeForbidden},
		{"an OAuth access token held by an agent", held, apCodeOAuth},
	}

	routes := []struct {
		name, method, suffix string
		body                 []byte
	}{
		{"read", http.MethodGet, "", nil},
		{"decide", http.MethodPatch, "", []byte(`{"approved":false}`)},
		{"begin", http.MethodPost, "/begin", []byte(`{}`)},
	}

	for _, credential := range credentials {
		for _, route := range routes {
			var first string

			for _, id := range []string{mine, theirs, unknown} {
				got := send(t, request{
					method: route.method, path: pathApproval + id + route.suffix, body: route.body, bearer: credential.bearer,
				})
				got.expect(t, credential.name+" "+route.name+" of "+id, http.StatusForbidden, credential.code)

				if first == "" {
					first = got.body
				}

				if got.body != first {
					t.Errorf("%s %s: the answer depends on the id: %q vs %q", credential.name, route.name, got.body, first)
				}
			}
		}
	}

	expectCount(t, "approvals WHERE approved_at IS NOT NULL", "0")
	expectCount(t, "approvals", "2")
	expectCount(t, "audit_events WHERE type LIKE 'approval.%'", "0")
}

// TestApprovalDoesNotSurviveAChangeAfterBegin: whatever stopped being true between the challenge and the decision
// refuses the valid assertion, and nothing is approved. Each row begins a ceremony and signs the challenge, then
// changes one thing in the database as another request would, then sends the decision. The rows that depend on the
// SQL's own guards (a clock before the approval, an approval taken by another challenge) are the ones a handler test
// over a fake store cannot show. In every statement ?1 is the administrator, ?2 the other account and ?3 the
// approval.
//
//nolint:paralleltest // shares one database
func TestApprovalDoesNotSurviveAChangeAfterBegin(t *testing.T) {
	const (
		now         = "strftime('%s','now')"
		approveByIt = "UPDATE approvals SET approved_at = " + now + ", proof_challenge = ?4, " +
			"proof_credential_id = (SELECT id FROM credentials WHERE user_id = ?1 LIMIT 1) WHERE id = ?3"
	)

	tests := []struct {
		name   string
		change string
		extra  []any
		status int
		code   string
	}{
		{"the administrator is demoted, so the approval is no longer theirs to decide",
			"UPDATE users SET role = 'e2e_member' WHERE id = ?1", nil, http.StatusNotFound, apCodeNotFound},
		{"the administrator's account is revoked", "UPDATE users SET revoked_at = " + now + " WHERE id = ?1", nil,
			http.StatusUnauthorized, codeUnauthenticated},
		{"the request the approval covers is replaced", "UPDATE approvals SET request_hash = ?4 WHERE id = ?3",
			[]any{randomBytesOf(99)}, http.StatusForbidden, apCodeProof},
		{"the approval is approved by another challenge first", approveByIt, []any{randomBytesOf(98)},
			http.StatusConflict, apCodeDecided},
		{"the approval expires",
			"UPDATE approvals SET created_at = created_at - 3600, expires_at = " + now + " - 1 WHERE id = ?3", nil,
			http.StatusNotFound, apCodeNotFound},
		{"the approval is deleted", "DELETE FROM approvals WHERE id = ?3", nil, http.StatusNotFound, apCodeNotFound},
		{"the approval belongs to another account", "UPDATE approvals SET user_id = ?2 WHERE id = ?3", nil,
			http.StatusNotFound, apCodeNotFound},
		{"the clock of the approving request reads before the approval was created",
			"UPDATE approvals SET created_at = " + now + " + 3600, expires_at = " + now + " + 7200 WHERE id = ?3", nil,
			http.StatusForbidden, apCodeProof},
		{"the passkey is deleted, which ends the session it started",
			"DELETE FROM credentials WHERE user_id = ?1", nil, http.StatusUnauthorized, codeUnauthenticated},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			world := agNewPair(t, roleMember)
			id := idN("0a00", 1)

			apSeed(t, id, world.a.userID, 1)

			body := apApproveBody(t, world.a, apBegin(t, id, world.tokenA))

			seed(t, tt.change, append([]any{world.a.userID, world.b.userID, id}, tt.extra...)...)

			patch(t, pathApproval+id, body, world.tokenA).expect(t, tt.name, tt.status, tt.code)

			// Only the row the "approved first" case seeds by hand may be approved, and by its own proof, never ours.
			expectCount(t, "approvals WHERE proof_challenge IS NOT NULL AND proof_challenge <> ?", "0", randomBytesOf(98))
			expectCount(t, "audit_events WHERE type = 'approval.approve'", "0")
		})
	}
}

// TestApprovalAndRejectionRaceHaveOneWinner: an approval and a rejection released together against the real
// database cannot both apply: the approval is either approved and kept, or rejected and gone.
//
//nolint:paralleltest // shares one database
func TestApprovalAndRejectionRaceHaveOneWinner(t *testing.T) {
	world := agNewPair(t, roleMember)

	for round := range 8 {
		id := idN("0a00", 100+round)

		apSeed(t, id, world.a.userID, byte(round+1))

		body := apApproveBody(t, world.a, apBegin(t, id, world.tokenA))

		replies := agRelease(2, func(i int) reply {
			if i == 0 {
				return patch(t, pathApproval+id, body, world.tokenA)
			}

			return patch(t, pathApproval+id, []byte(`{"approved":false}`), world.tokenA)
		})

		approved, rejected := replies[0].status == http.StatusOK, replies[1].status == http.StatusOK
		if approved == rejected {
			t.Fatalf("round %d: approve = %d %s, reject = %d %s: exactly one must apply", round,
				replies[0].status, replies[0].body, replies[1].status, replies[1].body)
		}

		if approved {
			replies[1].expect(t, "the losing rejection", http.StatusConflict, apCodeDecided)
			expectCount(t, "approvals WHERE id = ? AND approved_at IS NOT NULL", "1", id)
		} else {
			replies[0].expect(t, "the losing approval", http.StatusNotFound, apCodeNotFound)
			expectCount(t, "approvals WHERE id = ?", "0", id)
		}
	}
}

// TestAMemberDecidesTheirOwnApproval: an approval belongs to its owner whoever the owner is, at the level it was asked
// at. A member reads and approves their own at the user level with their own passkey, and cannot touch an
// administrator's, and an administrator is not asked to approve a member's.
//
//nolint:paralleltest // shares one database
func TestAMemberDecidesTheirOwnApproval(t *testing.T) {
	world := agNewPair(t, roleMember)
	mine, theirs := idN("0a00", 31), idN("0a00", 32)

	apSeedAt(t, mine, world.b.userID, 31, "user", "none", "")
	apSeed(t, theirs, world.a.userID, 32)

	got := get(t, pathApproval+mine, world.tokenB)
	got.expect(t, "the member reads their own", http.StatusOK, "")

	if !strings.Contains(got.body, `"level":"user"`) || !strings.Contains(got.body, `"target":{"kind":"none"}`) {
		t.Errorf("body = %s, want the level and the target the approval was asked at", got.body)
	}

	get(t, pathApproval+theirs, world.tokenB).expect(t, "an administrator's", http.StatusNotFound, apCodeNotFound)
	get(t, pathApproval+mine, world.tokenA).expect(t, "a member's, by an administrator", http.StatusNotFound,
		apCodeNotFound)

	options := apBegin(t, mine, world.tokenB)
	patch(t, pathApproval+mine, apApproveBody(t, world.b, options), world.tokenB).
		expect(t, "the member approves their own", http.StatusOK, "")
	expectCount(t, "approvals WHERE id = ? AND approved_at IS NOT NULL", "1", mine)
}

// TestAnApprovalIsHeldToItsLevel: an owner who lost the standing an approval was asked at, however they lost it,
// can neither read it nor decide it, and it is the stored level that is checked, not anything the approver sends.
//
//nolint:paralleltest // shares one database
func TestAnApprovalIsHeldToItsLevel(t *testing.T) {
	world := agNewPair(t, roleMember)
	approval := idN("0a00", 41)

	apSeed(t, approval, world.a.userID, 41)
	get(t, pathApproval+approval, world.tokenA).expect(t, "the administrator reads it", http.StatusOK, "")

	setRole(t, world.a.userID, roleMember)

	get(t, pathApproval+approval, world.tokenA).
		expect(t, "after losing the role", http.StatusNotFound, apCodeNotFound)
	post(t, pathApproval+approval+"/begin", []byte(`{}`), world.tokenA).
		expect(t, "begin after losing the role", http.StatusNotFound, apCodeNotFound)
}
