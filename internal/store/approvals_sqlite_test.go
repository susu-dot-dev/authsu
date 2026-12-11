//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the approval writes against the migrations on real SQLite. The properties that matter are the
// database's: a decision is one conditional write whose guards cannot be raced, a challenge approves once, and
// an expired or foreign approval is indistinguishable from an unknown one.

const (
	apInvitation = "01900000-0000-7000-8000-000000000c01"
	apOrg        = "01900000-0000-7000-8000-000000000c02"
	apAdmin      = "01900000-0000-7000-8000-000000000c11"
	apAdmin2     = "01900000-0000-7000-8000-000000000c12"
	apMember     = "01900000-0000-7000-8000-000000000c13"
	apCred       = "01900000-0000-7000-8000-000000000c21"
	apCred2      = "01900000-0000-7000-8000-000000000c22"
	apCredMember = "01900000-0000-7000-8000-000000000c23"
	apRequester  = "01900000-0000-7000-8000-000000000c41"
	apAgent      = "01900000-0000-7000-8000-000000000c42"

	approvalDetails = `{"action":"revoke a user","user":"someone"}`
	approvalRoute   = "DELETE /api/user/{id}"
)

// apID is the id of the numbered approval.
func apID(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-%012d", 5000+n) }

// reqHash is the request hash of the numbered approval, and challengeHash the digest of the challenge its
// approval is made with.
func reqHash(n int) []byte { return sha256Of("request " + strconv.Itoa(n)) }

func challengeHash(n int) []byte { return sha256Of("challenge " + strconv.Itoa(n)) }

func mustApprovalID(tb testing.TB, n int) input.ID {
	tb.Helper()

	id, err := input.ParseID(apID(n))
	if err != nil {
		tb.Fatal(err)
	}

	return id
}

func mustRequestHash(tb testing.TB, raw []byte) input.RequestHash {
	tb.Helper()

	hash, err := input.ParseRequestHash(raw)
	if err != nil {
		tb.Fatal(err)
	}

	return hash
}

func mustApprovalDetails(tb testing.TB, raw string) input.ApprovalDetails {
	tb.Helper()

	details, err := input.ParseApprovalDetails(raw)
	if err != nil {
		tb.Fatal(err)
	}

	return details
}

func mustApprovalRoute(tb testing.TB, raw string) input.ApprovalRoute {
	tb.Helper()

	route, err := input.ParseApprovalRoute(raw)
	if err != nil {
		tb.Fatal(err)
	}

	return route
}

func mustLevel(tb testing.TB, raw string) input.ApprovalLevel {
	tb.Helper()

	level, err := input.ParseApprovalLevel(raw)
	if err != nil {
		tb.Fatal(err)
	}

	return level
}

func mustTarget(tb testing.TB, kind, id string) input.ApprovalTarget {
	tb.Helper()

	target, err := input.ParseApprovalTarget(kind, id)
	if err != nil {
		tb.Fatal(err)
	}

	return target
}

func mustSealingKey(tb testing.TB) input.PublicKey {
	tb.Helper()

	key, err := input.ParsePublicKey("AQ" + strings.Repeat("A", 42))
	if err != nil {
		tb.Fatal(err)
	}

	return key
}

// asRequester names the credential and agent that made the request.
func asRequester(e *store.Audit) {
	e.CredentialKind, e.SecretID, e.ActorAgentID = store.KindAPIKey, apRequester, apAgent
}

// anApproval is the numbered approval of apAdmin, created at now by an API key of an agent.
func anApproval(tb testing.TB, n int, with ...func(*store.NewApproval)) store.NewApproval {
	tb.Helper()

	approval := store.NewApproval{
		ID: apID(n), UserID: apAdmin, Route: mustApprovalRoute(tb, approvalRoute),
		RequestHash: mustRequestHash(tb, reqHash(n)), Details: mustApprovalDetails(tb, approvalDetails),
		Level:  mustLevel(tb, input.ApprovalLevelPlatformAdmin),
		Target: mustTarget(tb, input.ApprovalTargetPlatform, ""), SealingKey: input.PublicKey{}, CreatedAt: now,
		Audit: anEvent(store.EventApprovalCreate, forUser(apAdmin), asRequester),
	}

	for _, change := range with {
		change(&approval)
	}

	return approval
}

// asApprover is what the connection of an approval showed.
func asApprover(e *store.Audit) {
	e.Client = input.ParseClient(input.ClientFacts{IP: "198.51.100.9", UserAgent: "browser/2", Country: "DE"})
}

// anApprove is an approval of the numbered approval by apCred, made at now plus after.
func anApprove(tb testing.TB, n int, after time.Duration, with ...func(*store.Approve)) store.Approve {
	tb.Helper()

	in := store.Approve{
		UserID: apAdmin, ID: mustApprovalID(tb, n), RequestHash: mustRequestHash(tb, reqHash(n)),
		ChallengeHash: challengeHash(n), CredentialRowID: apCred, At: now.Add(after),
		Audit: anEvent(store.EventApprovalApprove, forUser(apAdmin), asApprover),
	}

	for _, change := range with {
		change(&in)
	}

	return in
}

// seedApprovals seeds three accounts, two administrators and a member, each with one passkey.
func (d testDB) seedApprovals() {
	d.t.Helper()

	insertUser := func(id, role string, seed byte) store.Statement {
		return store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id) VALUES (?, ?, ?, ?, ?, ?)",
			Args:  []any{id, hashOf(seed), role, apInvitation, now.Unix(), apOrg},
		}
	}

	insertCredential := func(id, user string, seed byte) store.Statement {
		return store.Statement{
			Query: "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) " +
				"VALUES (?, ?, ?, ?, 0, '{}', ?)",
			Args: []any{id, hashOf(seed), user, hashOf(seed + 1), now.Unix()},
		}
	}

	d.seedAll(
		store.Statement{
			Query: "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, ?, ?)",
			Args:  []any{apInvitation, hashOf(90), farFuture.Unix(), now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO invitations (id, kind, type) VALUES (?, 'invitation', 'admin')", Args: []any{apInvitation},
		},
		insertUser(apAdmin, "admin", 91), insertUser(apAdmin2, "admin", 93), insertUser(apMember, "member", 95),
		store.Statement{
			Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, ?)",
			Args:  []any{apOrg, apAdmin, now.Unix()},
		},
		insertCredential(apCred, apAdmin, 100), insertCredential(apCred2, apAdmin2, 102),
		insertCredential(apCredMember, apMember, 104),
	)
}

func approvalWorld(t *testing.T) testDB {
	t.Helper()

	db := openDB(t, "")
	db.seedApprovals()

	return db
}

// mustCreate creates the numbered approval.
func (d testDB) mustCreate(n int, with ...func(*store.NewApproval)) {
	d.t.Helper()

	err := d.store().CreateApproval(d.t.Context(), anApproval(d.t, n, with...))
	if err != nil {
		d.t.Fatalf("create approval %d: %v", n, err)
	}
}

// mustApprove approves the numbered approval with its own challenge, after the clock.
func (d testDB) mustApprove(n int, after time.Duration) {
	d.t.Helper()

	_, err := d.store().ApproveApproval(d.t.Context(), anApprove(d.t, n, after))
	if err != nil {
		d.t.Fatalf("approve %d: %v", n, err)
	}
}

func (d testDB) approvalCount() int { return d.count("SELECT count(*) FROM approvals") }

// approvedCount is how many approvals are approved.
func (d testDB) approvedCount() int {
	return d.count("SELECT count(*) FROM approvals WHERE approved_at IS NOT NULL")
}

// approvalColumns are the stored columns a test reads back, in the order of the read.
func approvalColumns() []string {
	return []string{
		"user_id", "route", "details", "request_hash", "sealing_key", "proof_challenge", "proof_credential_id",
		"requester_kind", "requester_secret_id", "requester_agent_id", "requester_ip", "requester_user_agent",
		"requester_country", "approver_ip", "approver_user_agent", "approver_country", "created_at", "expires_at",
		"approved_at", "level", "target_kind", "target_id",
	}
}

// firstApproval returns the stored columns of the first approval by name.
func (d testDB) firstApproval() map[string]any {
	d.t.Helper()

	names := approvalColumns()
	cells := d.cells("SELECT "+strings.Join(names, ", ")+" FROM approvals WHERE id = ?", apID(1))

	row := make(map[string]any, len(names))
	for i, name := range names {
		row[name] = cells[i]
	}

	return row
}

// wantColumns fails for each named column that is not as wanted; the others are not looked at.
func wantColumns(t *testing.T, got, want map[string]any) {
	t.Helper()

	for _, name := range slices.Sorted(maps.Keys(want)) {
		if !reflect.DeepEqual(got[name], want[name]) {
			t.Errorf("column %s = %#v, want %#v", name, got[name], want[name])
		}
	}
}

// pendingColumns is what the numbered approval of apAdmin stores when it is created by anApproval.
func pendingColumns(n int) map[string]any {
	return map[string]any{
		"user_id": apAdmin, "route": approvalRoute, "details": approvalDetails, "request_hash": reqHash(n),
		"requester_kind": store.KindAPIKey, "requester_secret_id": apRequester, "requester_agent_id": apAgent,
		"requester_ip": "203.0.113.7", "requester_user_agent": "agent/1", "requester_country": "NL",
		"created_at": now.Unix(), "expires_at": now.Add(store.ApprovalPendingTTL).Unix(),
		"approved_at": nil, "proof_challenge": nil, "proof_credential_id": nil, "approver_ip": nil,
		"approver_user_agent": nil, "approver_country": nil, "sealing_key": nil,
		"level": input.ApprovalLevelPlatformAdmin, "target_kind": input.ApprovalTargetPlatform, "target_id": nil,
	}
}

// wantEvents fails unless the events of the type are exactly the wanted ones, each as its target and its history.
func wantEvents(t *testing.T, got []auditRow, kind string, targets ...string) {
	t.Helper()

	have := make([]string, 0, len(got))

	for _, event := range got {
		if event.typ != kind || event.user != apAdmin {
			t.Errorf("event = %+v, want a %s in the administrator's history", event, kind)
		}

		have = append(have, event.target)
	}

	sort.Strings(have)

	if !slices.Equal(have, targets) {
		t.Errorf("%s events name %v, want %v", kind, have, targets)
	}
}

func TestCreateApprovalStoresWhatItWasGiven(t *testing.T) {
	t.Parallel()

	db := approvalWorld(t)
	db.mustCreate(1, func(a *store.NewApproval) { a.SealingKey = mustSealingKey(t) })

	want := pendingColumns(1)
	want["sealing_key"] = mustSealingKey(t).Recipient()

	wantColumns(t, db.firstApproval(), want)

	events := db.events(store.EventApprovalCreate)
	wantEvents(t, events, store.EventApprovalCreate, apID(1))

	if events[0].kind != store.KindAPIKey || events[0].secretID != apRequester || events[0].agent != apAgent {
		t.Errorf("event = %+v, want it to name the requester's credential and agent", events[0])
	}
}

func TestCreateApprovalWithoutOptionalValuesStoresNull(t *testing.T) {
	t.Parallel()

	db := approvalWorld(t)
	db.mustCreate(1, func(a *store.NewApproval) {
		a.Audit = anEvent(store.EventApprovalCreate, forUser(apAdmin), func(e *store.Audit) {
			e.CredentialKind, e.SecretID = store.KindSession, apRequester
			e.Client = input.Client{}
		})
	})

	want := map[string]any{
		"sealing_key": nil, "requester_agent_id": nil, "requester_ip": nil, "requester_user_agent": nil,
		"requester_country": nil, "requester_kind": store.KindSession,
	}

	wantColumns(t, db.firstApproval(), want)
}

type createRefusal struct {
	name  string
	setup func(testDB)
	with  func(*store.NewApproval)
	// want is the refusal the create gives, and each refusal gives a different one.
	want error
}

func createRefusals(t *testing.T) []createRefusal {
	t.Helper()

	return []createRefusal{
		{name: "a member asking at the platform level", with: func(a *store.NewApproval) { a.UserID = apMember },
			want: store.ErrApprovalStanding},
		{name: "an unknown account", with: func(a *store.NewApproval) { a.UserID = apCred },
			want: store.ErrAccountRevoked},
		{name: "a revoked administrator", setup: func(d testDB) {
			d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), apAdmin)
		}, want: store.ErrAccountRevoked},
		{name: "an administrator demoted since", setup: func(d testDB) {
			d.must("UPDATE users SET role = 'member' WHERE id = ?", apAdmin)
		}, want: store.ErrApprovalStanding},
		{
			name: "an id that is taken", setup: func(d testDB) { d.mustCreate(1) },
			with: func(a *store.NewApproval) { a.RequestHash = mustRequestHash(t, reqHash(77)) },
			want: store.ErrConflict,
		},
	}
}

func TestCreateApprovalRefusals(t *testing.T) {
	t.Parallel()

	for _, tt := range createRefusals(t) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := approvalWorld(t)
			if tt.setup != nil {
				tt.setup(db)
			}

			before := db.approvalCount()

			changes := []func(*store.NewApproval){}
			if tt.with != nil {
				changes = append(changes, tt.with)
			}

			err := db.store().CreateApproval(t.Context(), anApproval(t, 1, changes...))
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}

			if db.approvalCount() != before || len(db.events(store.EventApprovalCreate)) != before {
				t.Errorf("a refused create left rows (%d) or events (%d), want %d of each", db.approvalCount(),
					len(db.events(store.EventApprovalCreate)), before)
			}
		})
	}
}

// TestCreateApprovalIsRefusedAtTheLimit: the unexpired approvals of one administrator are counted in the write.
// Another administrator has a limit of their own, and expired approvals make room and are swept.
func TestCreateApprovalIsRefusedAtTheLimit(t *testing.T) {
	t.Parallel()

	db := approvalWorld(t)

	for n := 1; n <= store.MaxOpenApprovals; n++ {
		db.mustCreate(n)
	}

	err := db.store().CreateApproval(t.Context(), anApproval(t, 100))
	if !errors.Is(err, store.ErrApprovalLimit) {
		t.Fatalf("approval %d: %v, want ErrApprovalLimit", store.MaxOpenApprovals+1, err)
	}

	db.mustCreate(101, func(a *store.NewApproval) {
		a.UserID, a.Audit = apAdmin2, anEvent(store.EventApprovalCreate, forUser(apAdmin2), asRequester)
	})

	db.mustCreate(102, func(a *store.NewApproval) { a.CreatedAt = now.Add(store.ApprovalPendingTTL) })

	if got := db.approvalCount(); got != 1 {
		t.Errorf("approvals = %d, want only the new one after the sweep", got)
	}
}

// TestWritesSweepAFewExpiredRows: each write deletes at most a bounded number of expired approvals, oldest first,
// and never an unexpired one.
func TestWritesSweepAFewExpiredRows(t *testing.T) {
	t.Parallel()

	const (
		stale = 120
		swept = 50
	)

	db := approvalWorld(t)

	for n := 1; n <= stale; n++ {
		db.must(`INSERT INTO approvals (id, user_id, route, request_hash, details, requester_kind, requester_secret_id,
		                                created_at, expires_at, level, target_kind)
		         VALUES (?, ?, 'GET /x', ?, '{}', 'session', ?, ?, ?, 'platform_admin', 'platform')`,
			apID(1000+n), apAdmin2, reqHash(1000+n), apRequester, now.Add(-time.Hour).Unix(),
			now.Add(-time.Duration(stale-n+1)*time.Second).Unix())
	}

	db.mustCreate(1)

	if got := db.approvalCount(); got != stale+1-swept {
		t.Errorf("approvals after one write = %d, want %d: the sweep is bounded", got, stale+1-swept)
	}

	if got := db.count("SELECT count(*) FROM approvals WHERE id = ?", apID(1)); got != 1 {
		t.Error("the sweep deleted an unexpired approval")
	}

	if got := db.count("SELECT count(*) FROM approvals WHERE id = ?", apID(1001)); got != 0 {
		t.Error("the oldest expired approval survived the sweep")
	}
}

type getCase struct {
	name  string
	setup func(testDB)
	user  string
	id    int
	after time.Duration
	found bool
}

func getCases() []getCase {
	ttl := store.ApprovalPendingTTL

	return []getCase{
		{name: "the owner", user: apAdmin, id: 1, found: true},
		{name: "the owner a second before expiry", user: apAdmin, id: 1, after: ttl - time.Second, found: true},
		{name: "the owner at the exact expiry", user: apAdmin, id: 1, after: ttl},
		{name: "the owner after the expiry", user: apAdmin, id: 1, after: ttl + time.Hour},
		{name: "the owner before it was created", user: apAdmin, id: 1, after: -time.Hour, found: true},
		{name: "another administrator", user: apAdmin2, id: 1},
		{name: "a member", user: apMember, id: 1},
		{name: "an unknown id", user: apAdmin, id: 2},
		{name: "the owner demoted since", user: apAdmin, id: 1, setup: func(d testDB) {
			d.must("UPDATE users SET role = 'member' WHERE id = ?", apAdmin)
		}},
		{name: "the owner revoked since", user: apAdmin, id: 1, setup: func(d testDB) {
			d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), apAdmin)
		}},
	}
}

// TestGetApprovalIsOneAnswer: an approval of another account, an unknown id and an expired approval are all
// ErrNotFound, and the boundaries of the expiry are exact.
func TestGetApprovalIsOneAnswer(t *testing.T) {
	t.Parallel()

	for _, tt := range getCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := approvalWorld(t)
			db.mustCreate(1)

			if tt.setup != nil {
				tt.setup(db)
			}

			got, err := db.store().GetApproval(t.Context(), tt.user, mustApprovalID(t, tt.id), now.Add(tt.after))

			if !tt.found {
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("error = %v, want ErrNotFound", err)
				}

				return
			}

			want := store.Approval{
				ID: apID(1), UserID: apAdmin, Route: approvalRoute, RequestHash: reqHash(1), Details: approvalDetails,
				CreatedAt: now.Unix(), ExpiresAt: now.Add(store.ApprovalPendingTTL).Unix(), ApprovedAt: nil,
				RequesterKind: store.KindAPIKey, RequesterSecretID: apRequester, RequesterAgentID: apAgent,
				RequesterIP: "203.0.113.7", RequesterUserAgent: "agent/1", RequesterCountry: "NL",
				Level: input.ApprovalLevelPlatformAdmin, TargetKind: input.ApprovalTargetPlatform,
			}

			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("approval = %+v (%v), want %+v", got, err, want)
			}
		})
	}
}

// TestGetApprovalReturnsTheStoredSealingKey: the key written at create is read back exactly, and an approval without
// one reads back with none.
func TestGetApprovalReturnsTheStoredSealingKey(t *testing.T) {
	t.Parallel()

	db := approvalWorld(t)
	db.mustCreate(1, func(a *store.NewApproval) { a.SealingKey = mustSealingKey(t) })
	db.mustCreate(2)

	for n, want := range map[int][]byte{1: mustSealingKey(t).Recipient(), 2: nil} {
		got, err := db.store().GetApproval(t.Context(), apAdmin, mustApprovalID(t, n), now)
		if err != nil || !bytes.Equal(got.SealingKey, want) || (want == nil) != (got.SealingKey == nil) {
			t.Errorf("approval %d key = %x (%v), want %x", n, got.SealingKey, err, want)
		}
	}
}

func TestApproveApproval(t *testing.T) {
	t.Parallel()

	db := approvalWorld(t)
	db.mustCreate(1)

	at := 90 * time.Second
	approvedAt := now.Add(at).Unix()

	got, err := db.store().ApproveApproval(t.Context(), anApprove(t, 1, at))
	if err != nil {
		t.Fatal(err)
	}

	if got.ApprovedAt == nil || *got.ApprovedAt != approvedAt || got.ExpiresAt != approvedAt+300 ||
		got.ApproverIP != "198.51.100.9" || got.ApproverUserAgent != "browser/2" || got.ApproverCountry != "DE" {
		t.Errorf("approved = %+v", got)
	}

	want := pendingColumns(1)
	maps.Copy(want, map[string]any{
		"approved_at": approvedAt, "expires_at": approvedAt + 300, "proof_challenge": challengeHash(1),
		"proof_credential_id": apCred, "approver_ip": "198.51.100.9", "approver_user_agent": "browser/2",
		"approver_country": "DE",
	})

	wantColumns(t, db.firstApproval(), want)

	events := db.events(store.EventApprovalApprove)
	wantEvents(t, events, store.EventApprovalApprove, apID(1))

	if events[0].ip != "198.51.100.9" || events[0].at != approvedAt {
		t.Errorf("event = %+v, want the approver's connection at the approval", events[0])
	}
}

// TestApprovedApprovalExpiresFiveMinutesAfterApproval: the approved window is measured from the approval, not from
// the creation, and ends at the exact second, even for an approval made in the last second of the pending window.
func TestApprovedApprovalExpiresFiveMinutesAfterApproval(t *testing.T) {
	t.Parallel()

	valid := store.ApprovalValidFor
	tests := []struct {
		name       string
		approvedAt time.Duration
		checkedAt  time.Duration
		found      bool
	}{
		{"the moment of approval", 200 * time.Second, 200 * time.Second, true},
		{"a second before five minutes", 200 * time.Second, 200*time.Second + valid - time.Second, true},
		{"exactly five minutes", 200 * time.Second, 200*time.Second + valid, false},
		{"a second past five minutes", 200 * time.Second, 200*time.Second + valid + time.Second, false},
		{"approved late, at the pending expiry", store.ApprovalPendingTTL - time.Second, store.ApprovalPendingTTL, true},
		{
			"approved late, a second before five minutes", store.ApprovalPendingTTL - time.Second,
			store.ApprovalPendingTTL - time.Second + valid - time.Second, true,
		},
		{
			"approved late, exactly five minutes", store.ApprovalPendingTTL - time.Second,
			store.ApprovalPendingTTL - time.Second + valid, false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := approvalWorld(t)
			db.mustCreate(1)
			db.mustApprove(1, tt.approvedAt)

			_, err := db.store().GetApproval(t.Context(), apAdmin, mustApprovalID(t, 1), now.Add(tt.checkedAt))
			if (err == nil) != tt.found {
				t.Errorf("err = %v, want found = %v", err, tt.found)
			}
		})
	}
}

type approveRefusal struct {
	name  string
	setup func(testDB)
	after time.Duration
	with  func(*store.Approve)
	want  error
}

func approveRefusalsByAccount(t *testing.T) []approveRefusal {
	t.Helper()

	return []approveRefusal{
		{name: "another administrator's approval", want: store.ErrNotFound,
			with: func(a *store.Approve) { a.UserID, a.CredentialRowID = apAdmin2, apCred2 }},
		{name: "a member's request", want: store.ErrNotFound,
			with: func(a *store.Approve) { a.UserID, a.CredentialRowID = apMember, apCredMember }},
		{name: "an unknown approval", want: store.ErrNotFound,
			with: func(a *store.Approve) { a.ID = mustApprovalID(t, 9) }},
		{name: "an administrator demoted since", want: store.ErrNotFound, setup: func(d testDB) {
			d.must("UPDATE users SET role = 'member' WHERE id = ?", apAdmin)
		}},
		{name: "an administrator revoked since", want: store.ErrNotFound, setup: func(d testDB) {
			d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), apAdmin)
		}},
	}
}

func approveRefusalsByTime() []approveRefusal {
	ttl := store.ApprovalPendingTTL

	return []approveRefusal{
		{name: "the second the approval expires", after: ttl, want: store.ErrNotFound},
		{name: "after the approval expired", after: ttl + time.Hour, want: store.ErrNotFound},
		{name: "the last second", after: ttl - time.Second},
		{name: "a clock that reads before the approval was created", after: -time.Second, want: store.ErrConflict},
		{name: "the second the approval was created", after: 0},
	}
}

func approveRefusalsByProof(t *testing.T) []approveRefusal {
	t.Helper()

	return []approveRefusal{
		{name: "a passkey of another administrator", want: store.ErrConflict,
			with: func(a *store.Approve) { a.CredentialRowID = apCred2 }},
		{name: "a passkey of a member", want: store.ErrConflict,
			with: func(a *store.Approve) { a.CredentialRowID = apCredMember }},
		{name: "a passkey that does not exist", want: store.ErrConflict,
			with: func(a *store.Approve) { a.CredentialRowID = apAgent }},
		{name: "a request hash it was not bound to", want: store.ErrConflict,
			with: func(a *store.Approve) { a.RequestHash = mustRequestHash(t, reqHash(99)) }},
		{
			name: "a challenge already approved something else", want: store.ErrConflict,
			setup: func(d testDB) { d.mustCreate(2); d.mustApprove(2, 0) },
			with:  func(a *store.Approve) { a.ChallengeHash = challengeHash(2) },
		},
	}
}

func TestApproveRefusals(t *testing.T) {
	t.Parallel()

	cases := slices.Concat(approveRefusalsByAccount(t), approveRefusalsByTime(), approveRefusalsByProof(t))

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := approvalWorld(t)
			db.mustCreate(1)

			if tt.setup != nil {
				tt.setup(db)
			}

			changes := []func(*store.Approve){}
			if tt.with != nil {
				changes = append(changes, tt.with)
			}

			approvedBefore := db.approvedCount()

			_, err := db.store().ApproveApproval(t.Context(), anApprove(t, 1, tt.after, changes...))
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}

			refused := tt.want != nil
			if got := db.approvedCount() - approvedBefore; (got == 0) != refused {
				t.Errorf("approved %d rows, want a change only without a refusal", got)
			}

			if got := len(db.events(store.EventApprovalApprove)) - approvedBefore; (got == 0) != refused {
				t.Errorf("recorded %d events, want one only without a refusal", got)
			}
		})
	}
}

// TestApproveTwiceIsRefused: a second approval, with the same or another challenge, is decided and keeps the
// first approval's time, proof and approver.
func TestApproveTwiceIsRefused(t *testing.T) {
	t.Parallel()

	for name, with := range map[string]func(*store.Approve){
		"the same challenge replayed": nil,
		"a fresh challenge":           func(a *store.Approve) { a.ChallengeHash = challengeHash(50) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			db := approvalWorld(t)
			db.mustCreate(1)
			db.mustApprove(1, 10*time.Second)

			first := db.firstApproval()
			changes := []func(*store.Approve){}

			if with != nil {
				changes = append(changes, with)
			}

			_, err := db.store().ApproveApproval(t.Context(), anApprove(t, 1, 20*time.Second, changes...))
			if !errors.Is(err, store.ErrApprovalDecided) {
				t.Fatalf("error = %v, want ErrApprovalDecided", err)
			}

			wantColumns(t, db.firstApproval(), first)
			wantEvents(t, db.events(store.EventApprovalApprove), store.EventApprovalApprove, apID(1))
		})
	}
}

type rejectCase struct {
	name  string
	setup func(testDB)
	user  string
	after time.Duration
	want  error
}

func rejectCases() []rejectCase {
	ttl := store.ApprovalPendingTTL

	return []rejectCase{
		{name: "the owner", user: apAdmin},
		{name: "the owner at the last second", user: apAdmin, after: ttl - time.Second},
		{name: "the owner at the expiry", user: apAdmin, after: ttl, want: store.ErrNotFound},
		{name: "another administrator", user: apAdmin2, want: store.ErrNotFound},
		{name: "an approved approval", user: apAdmin, want: store.ErrApprovalDecided,
			setup: func(d testDB) { d.mustApprove(1, 0) }},
		{name: "an administrator demoted since", user: apAdmin, want: store.ErrNotFound, setup: func(d testDB) {
			d.must("UPDATE users SET role = 'member' WHERE id = ?", apAdmin)
		}},
	}
}

func TestRejectApproval(t *testing.T) {
	t.Parallel()

	for _, tt := range rejectCases() {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := approvalWorld(t)
			db.mustCreate(1)

			if tt.setup != nil {
				tt.setup(db)
			}

			err := db.store().RejectApproval(t.Context(), tt.user, mustApprovalID(t, 1), now.Add(tt.after),
				anEvent(store.EventApprovalReject, forUser(apAdmin)))
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}

			// A reject that applied deleted the row, and so did the sweep that every write runs first, for an
			// expired one.
			left := db.count("SELECT count(*) FROM approvals WHERE id = ?", apID(1))
			if (left == 0) != (tt.want == nil || tt.after >= store.ApprovalPendingTTL) {
				t.Errorf("rows left = %d after %v", left, err)
			}

			wantTargets := []string{}
			if tt.want == nil {
				wantTargets = append(wantTargets, apID(1))
			}

			wantEvents(t, db.events(store.EventApprovalReject), store.EventApprovalReject, wantTargets...)
		})
	}
}

// TestApprovalsGoWithTheirAccountAndPasskey: deleting the passkey that approved removes the approval it gave, and
// a pending approval does not depend on any passkey.
func TestApprovalsGoWithTheirAccountAndPasskey(t *testing.T) {
	t.Parallel()

	db := approvalWorld(t)
	db.mustCreate(1)
	db.mustCreate(2)
	db.mustApprove(1, 0)

	db.must("DELETE FROM credentials WHERE id = ?", apCred)

	if got := db.count("SELECT count(*) FROM approvals WHERE id = ?", apID(1)); got != 0 {
		t.Error("an approval outlived the passkey that gave it")
	}

	if got := db.count("SELECT count(*) FROM approvals WHERE id = ?", apID(2)); got != 1 {
		t.Error("a pending approval was deleted with a passkey")
	}

	db.foreignKeysAreClean()
}

// rowWith inserts an approval whose columns are a minimal pending row, changed by overrides.
func rowWith(overrides map[string]any) func(testDB) error {
	return func(d testDB) error {
		columns := map[string]any{
			"id": apID(1), "user_id": apAdmin, "route": "GET /x", "request_hash": reqHash(1), "details": "{}",
			"requester_kind": "session", "requester_secret_id": apRequester, "created_at": now.Unix(),
			"expires_at": now.Add(time.Hour).Unix(), "level": input.ApprovalLevelPlatformAdmin,
			"target_kind": input.ApprovalTargetPlatform,
		}

		maps.Copy(columns, overrides)

		names := slices.Sorted(maps.Keys(columns))
		args := make([]any, len(names))

		for i, name := range names {
			args[i] = columns[name]
		}

		return d.try("INSERT INTO approvals ("+strings.Join(names, ", ")+") VALUES (?"+
			strings.Repeat(", ?", len(names)-1)+")", args...)
	}
}

type schemaCase struct {
	name    string
	insert  func(testDB) error
	refused bool
}

// approved is the columns of an approval that is approved at the instant.
func approved(at int64) map[string]any {
	return map[string]any{"approved_at": at, "proof_challenge": challengeHash(5), "proof_credential_id": apCred}
}

func schemaStateCases() []schemaCase {
	without := func(column string) map[string]any {
		columns := approved(now.Unix())
		delete(columns, column)

		return columns
	}

	return []schemaCase{
		{"a minimal pending row", rowWith(nil), false},
		{"approved with its proof", rowWith(approved(now.Unix())), false},
		{"approved without a proof", rowWith(without("proof_challenge")), true},
		{"a proof without an approval time", rowWith(without("approved_at")), true},
		{"a challenge without a passkey", rowWith(without("proof_credential_id")), true},
		{"an approver on a pending row", rowWith(map[string]any{"approver_ip": "1.2.3.4"}), true},
		{"approved before it was created", rowWith(approved(now.Unix() - 1)), true},
		{"approved at its own expiry", rowWith(approved(now.Add(time.Hour).Unix())), true},
		{"expiring at creation", rowWith(map[string]any{"expires_at": now.Unix()}), true},
		{"a proof from a passkey that does not exist", rowWith(map[string]any{
			"approved_at": now.Unix(), "proof_challenge": challengeHash(5), "proof_credential_id": apAgent,
		}), true},
		{"an account that does not exist", rowWith(map[string]any{"user_id": apAgent}), true},
	}
}

func schemaValueCases() []schemaCase {
	return []schemaCase{
		{"a challenge of the wrong length", rowWith(map[string]any{
			"approved_at": now.Unix(), "proof_challenge": challengeHash(5)[:31], "proof_credential_id": apCred,
		}), true},
		{"a request hash of thirty-two zero bytes, which a digest can be", rowWith(map[string]any{
			"request_hash": make([]byte, 32),
		}), false},
		{"a request hash of the wrong type", rowWith(map[string]any{"request_hash": strings.Repeat("a", 32)}), true},
		{"a request hash of the wrong length", rowWith(map[string]any{"request_hash": reqHash(1)[:31]}), true},
		{"details that are an array", rowWith(map[string]any{"details": "[]"}), true},
		{"details that are not JSON", rowWith(map[string]any{"details": "{"}), true},
		{"details of exactly the bound", rowWith(map[string]any{"details": detailsOfSize(input.MaxApprovalDetailsBytes)}),
			false},
		{"details one byte over the bound", rowWith(map[string]any{
			"details": detailsOfSize(input.MaxApprovalDetailsBytes + 1),
		}), true},
		{"details of exactly the bound in four-byte runes", rowWith(map[string]any{
			"details": `{"k":"` + strings.Repeat("\U0001F600", (input.MaxApprovalDetailsBytes-len(`{"k":""}`))/4) + `"}`,
		}), false},
		{"details the old bound could not hold", rowWith(map[string]any{"details": detailsOfSize(4097)}), false},
		{"an empty route", rowWith(map[string]any{"route": ""}), true},
		{"a route with NUL", rowWith(map[string]any{"route": "GET /x\x00"}), true},
		{"a requester id that is not an id", rowWith(map[string]any{"requester_secret_id": "x"}), true},
		{"a requester id of upper case", rowWith(map[string]any{
			"requester_secret_id": strings.ToUpper(apRequester),
		}), true},
		{"a sealing key of the wrong length", rowWith(map[string]any{"sealing_key": reqHash(1)}), true},
		{"a sealing key of the right length", rowWith(map[string]any{"sealing_key": make([]byte, 33)}), false},
	}
}

// detailsOfSize is a JSON object of exactly n bytes.
func detailsOfSize(n int) string {
	return `{"k":"` + strings.Repeat("a", n-len(`{"k":""}`)) + `"}`
}

// scopeCases are the level, the target kind and the target id of a row: each bound and each shape the schema holds
// them to, which the parsers in internal/input promise to respect.
func scopeCases() []schemaCase {
	const id = "01900000-0000-7000-8000-000000000001"

	scope := func(level, kind string, target any) func(testDB) error {
		return rowWith(map[string]any{"level": level, "target_kind": kind, "target_id": target})
	}

	long := strings.Repeat("a", input.MaxApprovalLevelBytes)

	return []schemaCase{
		{"the user level over nothing", scope("user", "none", nil), false},
		{"the user level over a key", scope("user", "key", id), false},
		{"the platform level over an organization", scope("platform_admin", "org", id), false},
		{"an organization administrator over an account", scope("org_admin", "account", id), false},
		{"an organization administrator over an organization", scope("org_admin", "org", id), false},
		{"an organization administrator over nothing", scope("org_admin", "none", nil), true},
		{"an organization administrator over the platform", scope("org_admin", "platform", nil), true},
		{"an organization administrator over a key", scope("org_admin", "key", id), true},
		{"an organization administrator over an agent", scope("org_admin", "agent", id), true},
		{"a level of exactly the bound", scope(long, "none", nil), false},
		{"a level one byte over the bound", scope(long+"a", "none", nil), true},
		{"an empty level", scope("", "none", nil), true},
		{"a level with NUL", scope("user\x00", "none", nil), true},
		{"a level of the wrong type", scope("user", "none", nil), false},
		{"a level that is a blob", scope(string([]byte{0xff}), "none", nil), false},
		{"a kind of exactly the bound", scope("user", long, id), false},
		{"a kind one byte over the bound", scope("user", long+"a", id), true},
		{"an empty kind", scope("user", "", nil), true},
		{"a kind with NUL", scope("user", "none\x00", nil), true},
		{"a multibyte level that is over the bound in bytes", scope(strings.Repeat("\u00e9", 17), "none", nil), true},
		{"a multibyte kind that is over the bound in bytes", scope("user", strings.Repeat("\u00e9", 17), id), true},
		{"nothing named by a kind that names nothing", scope("user", "platform", nil), false},
		{"an id on a kind that names nothing", scope("user", "none", id), true},
		{"an id on the platform", scope("platform_admin", "platform", id), true},
		{"no id on a kind that names one", scope("user", "key", nil), true},
		{"no id on an organization", scope("platform_admin", "org", nil), true},
		{"an id of 35 characters", scope("user", "key", id[:35]), true},
		{"an id of 37 characters", scope("user", "key", id+"0"), true},
		{"an id in upper case", scope("user", "key", "0190000A-0000-7000-8000-00000000000B"), true},
		{"an id of dashes only", scope("user", "key", strings.Repeat("-", 36)), true},
		{"an id of dashes in the wrong places", scope("user", "key", strings.Repeat("-0", 18)), true},
		{"an id of hex only", scope("user", "key", strings.Repeat("a", 36)), true},
		{"an id with a dash moved", scope("user", "key", "0190000-00000-7000-8000-000000000001"), true},
		{"an id with a NUL", scope("user", "key", id[:35]+"\x00"), true},
		{"an id of the wrong type", scope("user", "key", []byte(id)), true},
		{"an empty id", scope("user", "key", ""), true},
	}
}

// TestApprovalSchemaRefusesImpossibleRows: a row cannot be half approved, or carry values the
// parsers would never send, whatever Go does.
func TestApprovalSchemaRefusesImpossibleRows(t *testing.T) {
	t.Parallel()

	for _, tt := range slices.Concat(schemaStateCases(), schemaValueCases(), scopeCases()) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.insert(approvalWorld(t))
			if (err != nil) != tt.refused {
				t.Errorf("error = %v, want refused = %v", err, tt.refused)
			}
		})
	}
}

// TestOneChallengeApprovesOneRow: the unique proof is the second line of defence behind the challenge's own
// binding to its approval.
func TestOneChallengeApprovesOneRow(t *testing.T) {
	t.Parallel()

	db := approvalWorld(t)
	db.mustCreate(1)
	db.mustCreate(2)

	shared := sha256Of("shared")

	using := func(a *store.Approve) { a.ChallengeHash = shared }

	_, err := db.store().ApproveApproval(t.Context(), anApprove(t, 1, 0, using))
	if err != nil {
		t.Fatal(err)
	}

	_, err = db.store().ApproveApproval(t.Context(), anApprove(t, 2, 0, using))
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a challenge approved two approvals: %v", err)
	}
}
