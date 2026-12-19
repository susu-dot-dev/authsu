//go:build e2e

//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test
package e2e_test

// The pending markers against the real Worker and D1. Every change to a profile-bearing subject (an account, an
// agent, an organization) leaves one marker for that subject, in the same transaction, whatever route or cascade made
// it; the Worker then sends the subject's identity to the queue and clears the marker it sent. A marker is only
// identity (kind and id) and a number that rises with each change: there is no profile, version or history in it,
// so nothing here looks for names, pictures or versions. The markers are read through the database side channel,
// because no route serves them.
//
// Two ways of looking, because delivery is asynchronous (a notification after the write that changed a subject, and
// the cron for markers left by a cascade):
//
//   - What the triggers write is read after a raw seed (seedRaw). Outbox settling reduces, but cannot exclude, a
//     delayed background pass racing the read.
//   - What a request did is read from the marker sequence, which survives a marker being cleared: it rises when a
//     subject was marked and not otherwise; and a marker the Worker could not send is left pending, which the next
//     settle (awaitDelivery) would fail the test for.
//
// What this file cannot see: the queue message itself, and a failing queue. The production Worker declares no
// consumer and a failing queue would be a build that exists only under test, so a message's signature and claims, a
// failed send leaving its marker pending without changing the request's answer, and the conditional clear of a
// marker that a newer change replaced mid-send are pinned by the host tests of the sender and the store, not here.
// A cleared marker means the local producer binding returned success, not that a message was stored or delivered.

import (
	"net/http"
	"strings"
	"testing"
)

const syncFam = "5c00"

// syncMarker is one row of profile_pending.
type syncMarker struct {
	Marker int64
	Kind   string
	ID     string
}

func syncExpectMarker(t *testing.T, marker syncMarker, kind, id string) {
	t.Helper()

	if marker.Kind != kind || marker.ID != id {
		t.Fatalf("marker = %+v, want %s %s", marker, kind, id)
	}
}

// syncMarkers reads the pending markers in marker order, optionally of one subject ("" for any kind or id). An
// account's personal organization has the account's id, so an id can name two subjects, told apart by kind.
func syncMarkers(t *testing.T, kind, subject string) []syncMarker {
	t.Helper()

	query := "SELECT marker, subject_kind, subject_id FROM profile_pending"
	args := []any{}
	where := []string{}

	if kind != "" {
		where, args = append(where, "subject_kind = ?"), append(args, kind)
	}

	if subject != "" {
		where, args = append(where, "subject_id = ?"), append(args, subject)
	}

	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}

	rows, err := database(t).QueryContext(t.Context(), query+" ORDER BY marker", args...)
	if err != nil {
		t.Fatalf("read the markers: %v", err)
	}

	defer func() { _ = rows.Close() }()

	var out []syncMarker

	for rows.Next() {
		var marker syncMarker

		err = rows.Scan(&marker.Marker, &marker.Kind, &marker.ID)
		if err != nil {
			t.Fatalf("scan the markers: %v", err)
		}

		out = append(out, marker)
	}

	err = rows.Err()
	if err != nil {
		t.Fatalf("read the markers: %v", err)
	}

	return out
}

// syncSequence is the highest marker number ever issued; it does not identify the subject that was marked.
func syncSequence(t *testing.T) int64 {
	t.Helper()

	return parseInt(t, scalar(t, "SELECT ifnull((SELECT seq FROM sqlite_sequence WHERE name = 'profile_pending'), 0)"))
}

// syncSubjects is "kind|id" of every pending marker, sorted, so two states compare as text.
func syncSubjects(t *testing.T) string {
	t.Helper()

	return strings.Join(rowsOf(t, "SELECT subject_kind||'|'||subject_id FROM profile_pending ORDER BY subject_kind, subject_id"), "\n")
}

// syncNoSecrets fails when the marker table could hold anything but identity: it has no column for an email address,
// a credential or a token, and every kind it names is one of the three subjects.
func syncNoSecrets(t *testing.T) {
	t.Helper()

	columns := rowsOf(t, "SELECT name FROM pragma_table_info('profile_pending') ORDER BY name")
	if got := strings.Join(columns, ","); got != "marker,subject_id,subject_kind" {
		t.Errorf("profile_pending has columns %s, want only marker, subject_id and subject_kind", got)
	}

	for _, kind := range rowsOf(t, "SELECT DISTINCT subject_kind FROM profile_pending ORDER BY 1") {
		if kind != "user" && kind != "agent" && kind != "org" {
			t.Errorf("a marker names the subject kind %q", kind)
		}
	}
}

// syncRaise makes a raw write, which does not itself start a delivery pass.
func syncRaise(t *testing.T, query string, args ...any) []syncMarker {
	t.Helper()

	awaitDelivery(t)

	seedRaw(t, query, args...)

	return syncMarkers(t, "", "")
}

// syncClear removes pending markers as a fixture; a delayed Worker pass may still be running.
func syncClear(t *testing.T) {
	t.Helper()

	awaitDelivery(t)

	seedRaw(t, "DELETE FROM profile_pending")
}

// TestSyncTriggersMarkEverySubjectChange is the capture table against the real D1: each raw write (the database's
// own triggers, with no Worker in the way) leaves exactly the markers listed, one per subject however many rows of it
// changed, and none for the subjects it did not touch.
//
//nolint:paralleltest // shares one database
func TestSyncTriggersMarkEverySubjectChange(t *testing.T) {
	world := orgNewWorld(t)

	agent := idN(syncFam, 1)
	seedAgent(t, agent, world.member, "marked")

	sandbox := idN(syncFam, 2)
	sbSeedSandbox(t, sandbox, world.admin, sbWeek)

	boxed := idN(syncFam, 3)
	sbSeedAgent(t, boxed, world.admin, "boxed", sandbox)
	newSandbox, newBoxed := idN(syncFam, 4), idN(syncFam, 5)

	cases := []struct {
		name  string
		query string
		args  []any
		// want is "kind|id" of the subjects marked, sorted.
		want []string
	}{
		{"a user's name", "UPDATE users SET name = 'Ada' WHERE id = ?", []any{world.member}, []string{"user|" + world.member}},
		{"a user's picture", "UPDATE users SET picture = 'sprite:courier' WHERE id = ?", []any{world.member}, []string{"user|" + world.member}},
		{"a user's revocation", "UPDATE users SET revoked_at = 1 WHERE id = ?", []any{world.member}, []string{"user|" + world.member}},
		{"an agent's name", "UPDATE agents SET name = 'renamed' WHERE id = ?", []any{agent}, []string{"agent|" + agent}},
		{"an agent's revocation", "UPDATE agents SET revoked_at = 1 WHERE id = ?", []any{agent}, []string{"agent|" + agent}},
		{"an organization's name", "UPDATE orgs SET name = 'Acme Two' WHERE id = ?", []any{world.org}, []string{"org|" + world.org}},
		{"a sandbox's creation", "INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 'new', ?, strftime('%s','now') + 60, strftime('%s','now'))", []any{newSandbox, world.admin}, nil},
		{"a sandbox's name", "UPDATE orgs SET name = 'renamed' WHERE id = ?", []any{sandbox}, nil},
		{"a sandbox's expiry", "UPDATE orgs SET expires_at = expires_at + 60 WHERE id = ?", []any{sandbox}, nil},
		{"a sandboxed agent's creation", "INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id) VALUES (?, ?, 'new', ?, strftime('%s','now'), ?)", []any{newBoxed, world.admin, sbAgentScope, newSandbox}, []string{"agent|" + newBoxed}},
		{"a sandboxed agent's name", "UPDATE agents SET name = 'renamed' WHERE id = ?", []any{boxed}, []string{"agent|" + boxed}},
		{"a sandboxed agent's deletion", "DELETE FROM agents WHERE id = ?", []any{newBoxed}, []string{"agent|" + newBoxed}},
		{"an empty sandbox's deletion", "DELETE FROM orgs WHERE id = ?", []any{newSandbox}, nil},
		{"an agent's deletion", "DELETE FROM agents WHERE id = ?", []any{agent}, []string{"agent|" + agent}},
		{"a sandbox deleted with its agent", "DELETE FROM orgs WHERE id = ?", []any{sandbox}, []string{"agent|" + boxed}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			syncClear(t)

			syncRaise(t, tc.query, tc.args...)

			if got, want := syncSubjects(t), strings.Join(tc.want, "\n"); got != want {
				t.Errorf("%s marked:\n%s\nwant:\n%s", tc.name, got, want)
			}
		})
	}
}

// TestSyncMarkersCoalesce: any number of changes to one subject is one row, whose number rises every time, and the
// changes of one subject never disturb another's row.
//
//nolint:paralleltest // shares one database
func TestSyncMarkersCoalesce(t *testing.T) {
	world := orgNewWorld(t)

	syncClear(t)

	var last int64

	for i, name := range []string{"one", "two", "three", "four"} {
		syncRaise(t, "UPDATE users SET name = ? WHERE id = ?", name, world.member)

		own := syncMarkers(t, "user", world.member)
		if len(own) != 1 {
			t.Fatalf("after %d changes the account has %d markers %+v, want exactly one", i+1, len(own), own)
		}

		if own[0].Marker <= last {
			t.Errorf("after change %d the marker is %d, want it above %d: a clear that raced this change would remove it",
				i+1, own[0].Marker, last)
		}

		last = own[0].Marker
	}

	// A different subject marked in between gets its own row and leaves the first's number alone.
	other := syncRaise(t, "UPDATE users SET name = 'other' WHERE id = ?", world.second)

	if len(other) != 2 {
		t.Fatalf("two subjects changed but %d markers are pending: %+v", len(other), other)
	}

	if own := syncMarkers(t, "user", world.member); len(own) != 1 || own[0].Marker != last {
		t.Errorf("another subject's change moved the account's marker: %+v, want %d", own, last)
	}

	// A write that changes nothing marks nothing.
	before := syncSequence(t)

	syncRaise(t, "UPDATE users SET name = 'other' WHERE id = ?", world.second)

	if got := syncSequence(t); got != before {
		t.Errorf("an update that changed no value raised the marker sequence from %d to %d", before, got)
	}
}

// TestSyncUnrelatedChangesDoNotMark: a write to a column or a table that no profile carries leaves every marker as
// it was, in number as well as in count. (A key is seeded through its fixture, which is a raw write of two tables.)
//
//nolint:paralleltest // shares one database
func TestSyncUnrelatedChangesDoNotMark(t *testing.T) {
	world := orgNewWorld(t)

	agent := idN(syncFam, 4)
	seedAgent(t, agent, world.member, "quiet")

	syncClear(t)

	before := syncSequence(t)

	for _, tc := range []struct {
		name  string
		write func()
	}{
		{"a session's expiry", func() { syncRaise(t, "UPDATE secrets SET expires_at = expires_at + 1 WHERE kind = 'session'") }},
		{"a new agent key", func() { sbSeedKey(t, idN(syncFam, 5), world.member, agent, agentScope) }},
		{"an invitation", func() { syncRaise(t, "UPDATE invitations SET num_invites = num_invites + 1") }},
		{"a user with the same name", func() {
			syncRaise(t, "UPDATE users SET name = name, revoked_at = revoked_at WHERE id = ?", world.member)
		}},
	} {
		tc.write()

		if got := syncSequence(t); got != before {
			t.Errorf("%s raised the marker sequence from %d to %d", tc.name, before, got)
		}

		if left := syncMarkers(t, "", ""); len(left) != 0 {
			t.Errorf("%s left markers %+v", tc.name, left)
		}
	}
}

// TestSyncRegistrationMarksTheAccountAndItsOrganization checks the registration marker sequence and pending markers,
// then checks the subjects marked by separate updates to the account and its organization.
//
//nolint:paralleltest // shares one database
func TestSyncRegistrationMarksTheAccountAndItsOrganization(t *testing.T) {
	reset(t)

	before := syncSequence(t)

	admin := newAdmin(t)
	org := scalar(t, "SELECT org_id FROM users WHERE id = ?", admin.userID)

	if got := syncSequence(t); got < before+2 {
		t.Errorf("registering raised the marker sequence from %d to %d, want at least two new markers (account and organization)", before, got)
	}

	awaitDelivery(t)

	if left := syncMarkers(t, "", ""); len(left) != 0 {
		t.Errorf("registration left markers %+v after the Worker settled, want them sent and cleared", left)
	}

	// Separate updates leave markers for the account and its organization.
	syncRaise(t, "UPDATE users SET name = 'Admin Again' WHERE id = ?", admin.userID)
	syncRaise(t, "UPDATE orgs SET name = 'Admin Org' WHERE id = ?", org)

	if got, want := syncSubjects(t), "org|"+org+"\nuser|"+admin.userID; got != want {
		t.Errorf("the account and its organization are marked as:\n%s\nwant:\n%s", got, want)
	}
}

// TestSyncRequestsMarkAndTheWorkerSendsThem checks marker sequence changes and eventual delivery for API writes.
// The sequence alone does not identify which subject was marked.
//
//nolint:paralleltest // shares one database
func TestSyncRequestsMarkAndTheWorkerSendsThem(t *testing.T) {
	world := agNewPair(t, roleMember)

	cases := []struct {
		name  string
		write func() reply
		// marks is whether the write changes a subject: a refused one must not.
		marks  bool
		status int
		code   string
	}{
		{"a rename", func() reply { return patch(t, pathProfile, []byte(`{"name":"Ada"}`), world.tokenB) }, true, http.StatusOK, ""},
		{"the same rename again", func() reply { return patch(t, pathProfile, []byte(`{"name":"Ada"}`), world.tokenB) }, false, http.StatusOK, ""},
		{"a picture", func() reply { return patch(t, pathProfile, []byte(`{"picture":"sprite:courier"}`), world.tokenB) }, true, http.StatusOK, ""},
		{"a cleared picture", func() reply { return patch(t, pathProfile, []byte(`{"picture":null}`), world.tokenB) }, true, http.StatusOK, ""},
		{"an invalid name", func() reply { return patch(t, pathProfile, []byte(`{"name":""}`), world.tokenB) }, false, http.StatusBadRequest, ""},
		{"an invalid agent", func() reply { return post(t, pathAgent, []byte(`{"name":""}`), world.tokenB) }, false, http.StatusBadRequest, ""},
		{"an agent", func() reply { return post(t, pathAgent, []byte(`{"name":"assistant"}`), world.tokenB) }, true, http.StatusCreated, ""},
		{"a read", func() reply { return get(t, pathProfile, world.tokenB) }, false, http.StatusOK, ""},
		{"a signed-out write", func() reply { return patch(t, pathProfile, []byte(`{"name":"Eve"}`), "") }, false, http.StatusUnauthorized, codeUnauthenticated},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			awaitDelivery(t)

			before := syncSequence(t)

			tc.write().expect(t, tc.name, tc.status, tc.code)

			// The Worker sends what the request marked (its own subject at once, a cascade's others by the schedule
			// the wait runs); the wait fails the test if a marker stays pending because the Queues binding refused it.
			awaitDelivery(t)

			if left := syncMarkers(t, "", ""); len(left) != 0 {
				t.Errorf("%s left markers %+v pending after the Worker settled", tc.name, left)
			}

			got := syncSequence(t)
			if tc.marks && got <= before {
				t.Errorf("%s marked nothing: the sequence stayed at %d", tc.name, before)
			}

			if !tc.marks && got != before {
				t.Errorf("%s marked a subject: the sequence went from %d to %d", tc.name, before, got)
			}
		})
	}

	syncNoSecrets(t)
}

// TestSyncAWriteNotifiesItsOwnSubjectWithoutTheSchedule: a successful profile write is sent and cleared by the Worker
// right after its response, with no help from the cron. The wait never runs the schedule (awaitCleared), so a missing
// notification fails here instead of being drained by the fallback every other test settles with.
//
//nolint:paralleltest // shares one database
func TestSyncAWriteNotifiesItsOwnSubjectWithoutTheSchedule(t *testing.T) {
	world := agNewPair(t, roleMember)

	awaitDelivery(t)
	syncClear(t)

	pending := syncRaise(t, "UPDATE users SET name = 'pending' WHERE id = ?", world.b.userID)
	if len(pending) != 1 {
		t.Fatalf("priming the target left markers %+v", pending)
	}
	syncExpectMarker(t, pending[0], "user", world.b.userID)

	before := syncSequence(t)

	patch(t, pathProfile, []byte(`{"name":"Ada"}`), world.tokenB).expect(t, "rename", http.StatusOK, "")

	if got := syncSequence(t); got != before+1 {
		t.Fatalf("the rename moved the sequence from %d to %d, want exactly one marker", before, got)
	}

	awaitCleared(t, "user", world.b.userID)
	if left := syncMarkers(t, "", ""); len(left) != 0 {
		t.Errorf("the rename left unexpected markers %+v", left)
	}
}

// TestSyncAnUnrelatedRequestLeavesAnotherSubjectsMarkerPending: a request that changes one subject neither sends nor
// clears the marker of a different subject that is deliberately left pending, and marks nothing but its own subject.
// The administrator's marker is raised by a raw write, which starts no pass; the only thing that can send it is a
// request that (wrongly) drains everything, or the schedule, which this test never runs.
//
//nolint:paralleltest // shares one database
func TestSyncAnUnrelatedRequestLeavesAnotherSubjectsMarkerPending(t *testing.T) {
	world := agNewPair(t, roleMember)

	awaitDelivery(t)
	syncClear(t)

	pending := syncRaise(t, "UPDATE users SET name = 'pending' WHERE id = ?", world.a.userID)
	if len(pending) != 1 {
		t.Fatalf("raising one marker left %d pending: %+v", len(pending), pending)
	}

	primed := syncRaise(t, "UPDATE users SET name = 'pending' WHERE id = ?", world.b.userID)
	if len(primed) != 2 {
		t.Fatalf("priming the target left markers %+v", primed)
	}
	syncExpectMarker(t, primed[0], "user", world.a.userID)
	syncExpectMarker(t, primed[1], "user", world.b.userID)

	before := syncSequence(t)
	patch(t, pathProfile, []byte(`{"name":"Bea"}`), world.tokenB).expect(t, "rename", http.StatusOK, "")

	// The target had a marker before the request, so absence cannot pass merely because it was never marked.
	awaitCleared(t, "user", world.b.userID)

	// A read and a refused write start no send of anything, so they cannot clear it either.
	get(t, pathProfile, world.tokenB).expect(t, "a read", http.StatusOK, "")
	patch(t, pathProfile, []byte(`{"name":""}`), world.tokenB).expect(t, "a refused write", http.StatusBadRequest, "")

	own := syncMarkers(t, "user", world.a.userID)
	if len(own) != 1 || own[0].Marker != pending[0].Marker {
		t.Errorf("the administrator's marker is %+v after unrelated requests, want it untouched at %d", own, pending[0].Marker)
	}

	// Exactly one marker number was issued for the request (the other account) and none for the administrator.
	if got, want := syncSequence(t), before+1; got != want {
		t.Errorf("the sequence is %d after one rename of another account, want %d: the request marked more than its subject", got, want)
	}

	if got, want := syncSubjects(t), "user|"+world.a.userID; got != want {
		t.Errorf("markers after unrelated requests = %q, want %q", got, want)
	}
}

// TestSyncTheScheduleSendsWhatIsLeftPending observes a pending marker clear after a scheduled invocation,
// with no marker sequence advance after that invocation or a subsequent one.
//
//nolint:paralleltest // shares one database
func TestSyncTheScheduleSendsWhatIsLeftPending(t *testing.T) {
	world := agNewPair(t, roleMember)

	awaitDelivery(t)
	syncClear(t)

	pending := syncRaise(t, "UPDATE users SET name = 'pending' WHERE id = ?", world.a.userID)
	if len(pending) != 1 {
		t.Fatalf("raising one marker left %d pending: %+v", len(pending), pending)
	}

	before := syncSequence(t)

	runSchedule(t)
	awaitCleared(t, "user", world.a.userID)

	if got := syncSequence(t); got != before {
		t.Errorf("the schedule raised the marker sequence from %d to %d, want sending to mark nothing", before, got)
	}

	// A subsequent invocation does not advance the marker sequence.
	runSchedule(t)
	awaitDelivery(t)

	if got := syncSequence(t); got != before {
		t.Errorf("an idle schedule raised the marker sequence from %d to %d", before, got)
	}
}

// One scheduled invocation handles a bounded page, leaving the rest for the next invocation.
//
//nolint:paralleltest // shares one database
func TestSyncScheduleIsBounded(t *testing.T) {
	reset(t)
	syncClear(t)

	seedRaw(t, "WITH RECURSIVE n(i) AS (VALUES (1) UNION ALL SELECT i+1 FROM n WHERE i < 101) "+
		"INSERT INTO profile_pending (subject_kind, subject_id) "+
		"SELECT 'agent', printf('00000000-0000-7000-8000-%012x', i) FROM n")

	runSchedule(t)
	remaining := parseInt(t, count(t, "profile_pending"))
	if remaining != 81 {
		t.Fatalf("one schedule left %d of 101 markers, want 81 (at most 20 sent)", remaining)
	}

	for remaining > 0 {
		runSchedule(t)
		next := parseInt(t, count(t, "profile_pending"))
		if want := max(remaining-20, 0); next != want {
			t.Fatalf("a schedule left %d of %d markers, want %d", next, remaining, want)
		}

		remaining = next
	}
}

// A sandbox is not synchronized, but deleting it must mark each agent removed by the cascade.
//
//nolint:paralleltest // shares one database
func TestSyncSandboxCascadeMarksEverySubject(t *testing.T) {
	world := orgNewWorld(t)

	sandbox := idN(syncFam, 10)
	sbSeedSandbox(t, sandbox, world.admin, sbWeek)

	agents := []string{idN(syncFam, 11), idN(syncFam, 12)}
	for i, id := range agents {
		sbSeedAgent(t, id, world.admin, "boxed", sandbox)
		sbSeedKey(t, idN(syncFam, 20+i), world.admin, id, agentScope)
	}

	awaitDelivery(t)

	before := syncSequence(t)

	del(t, orgItem(sandbox), world.adminToken).expect(t, "delete the sandbox", http.StatusOK, "")

	awaitDelivery(t)

	expectCount(t, "agents WHERE sandbox_id = ?", "0", sandbox)

	if got := syncSequence(t); got != before+int64(len(agents)) {
		t.Errorf("the sequence rose from %d to %d, want exactly one marker per deleted agent", before, got)
	}

	if left := syncMarkers(t, "", ""); len(left) != 0 {
		t.Errorf("the cascade left markers %+v after the Worker settled, want every one sent", left)
	}
}

// TestSyncRefusedWritesMarkNothing: a request the API refuses rolls its transaction back, markers included. This is
// the byte-for-byte comparison of the pending table (marker numbers too), not just the count.
//
//nolint:paralleltest // shares one database
func TestSyncRefusedWritesMarkNothing(t *testing.T) {
	world := agNewPair(t, roleMember)

	// A marker left pending on purpose, so the comparison has something to see move.
	syncClear(t)
	syncRaise(t, "UPDATE users SET name = 'pending' WHERE id = ?", world.a.userID)

	// Read without settling: the wait would run the schedule for the marker left pending on purpose and send it.
	before := bndFeedRead(t)

	cases := []struct {
		name  string
		reply func() reply
	}{
		{"an invalid name", func() reply { return patch(t, pathProfile, []byte(`{"name":""}`), world.tokenB) }},
		{"an invalid picture", func() reply { return patch(t, pathProfile, []byte(`{"picture":"upload:nope"}`), world.tokenB) }},
		{"an invalid agent", func() reply { return post(t, pathAgent, []byte(`{"name":""}`), world.tokenB) }},
		{"a member revoking an account", func() reply { return del(t, "/api/user/"+world.a.userID, world.tokenB) }},
		{"a member renaming an organization", func() reply { return patch(t, orgItem(idN(syncFam, 99)), []byte(`{"name":"x"}`), world.tokenB) }},
	}

	for _, tc := range cases {
		got := tc.reply()
		if got.status < 400 || got.status >= 500 {
			t.Errorf("%s = %d %s, want a refusal", tc.name, got.status, got.body)
		}
	}

	if after := bndFeedRead(t); after != before {
		t.Errorf("refused writes changed the pending markers:\n before %s\n after  %s", before, after)
	}
}

// TestSyncMarkersArePrivate: no route serves the markers, so the table is reachable only by the operator's database.
//
//nolint:paralleltest // shares one database
func TestSyncMarkersArePrivate(t *testing.T) {
	world := agNewPair(t, roleMember)

	for _, path := range []string{"/api/sync", "/api/profile-pending", "/api/profile-changes", "/api/admin/sync", "/api/admin/profile_pending"} {
		for _, token := range []string{world.tokenA, world.tokenB, ""} {
			got := get(t, path, token)
			if got.status != http.StatusNotFound && got.status != http.StatusUnauthorized {
				t.Errorf("GET %s = %d %s, want it not to exist", path, got.status, got.body)
			}
		}
	}
}

// Expiry alone does not announce the sandbox or its agents; deletion still announces the agents.
//
//nolint:paralleltest // shares one database
func TestSyncExpiredSandboxStaysReadable(t *testing.T) {
	world := orgNewWorld(t)

	sandbox := idN(syncFam, 30)
	sbSeedSandbox(t, sandbox, world.admin, -60)
	sbSeedAgent(t, idN(syncFam, 31), world.admin, "boxed", sandbox)

	awaitDelivery(t)
	syncClear(t)

	// Nothing marks an expiry by itself: no write has touched the sandbox since it was seeded.
	before := syncSequence(t)

	runSchedule(t)
	awaitDelivery(t)

	if marked := syncSequence(t); marked != before {
		t.Errorf("the schedule marked an expiry: sequence changed from %d to %d", before, marked)
	}

	runSchedule(t)
	awaitDelivery(t)

	if again := syncSequence(t); again != before {
		t.Errorf("a second schedule marked an expiry: sequence changed from %d to %d", before, again)
	}

	view := orgDecode[orgView](t, get(t, orgItem(sandbox), world.adminToken))
	if view.Status != "expired" {
		t.Errorf("an expired sandbox reads as %q after the schedule, want expired", view.Status)
	}

	expectCount(t, "orgs WHERE id = ?", "1", sandbox)
	expectCount(t, "agents WHERE id = ?", "1", idN(syncFam, 31))

	del(t, orgItem(sandbox), world.adminToken).expect(t, "delete expired", http.StatusOK, "")
	awaitDelivery(t)

	if got := syncSequence(t); got != before+1 {
		t.Errorf("deleting the expired sandbox changed the sequence from %d to %d, want one agent marker", before, got)
	}
}

// The marker capture leaves existing route responses and refused writes unchanged.
//
//nolint:paralleltest // shares one database
func TestSyncExistingRoutesAreUnchanged(t *testing.T) {
	world := agNewPair(t, roleMember)

	get(t, "/healthz", "").expect(t, "healthz", http.StatusOK, "")
	get(t, pathUser, world.tokenA).expect(t, "list users", http.StatusOK, "")
	get(t, pathUser, world.tokenB).expect(t, "a member lists users", http.StatusForbidden, codeForbidden)
	get(t, pathProfile, world.tokenB).expect(t, "profile", http.StatusOK, "")
	get(t, pathOrg, world.tokenB).expect(t, "list orgs", http.StatusOK, "")
	get(t, pathAgent, world.tokenB).expect(t, "list agents", http.StatusOK, "")
	get(t, pathKey, world.tokenB).expect(t, "list keys", http.StatusOK, "")
	get(t, "/.well-known/jwks.json", "").expect(t, "jwks", http.StatusOK, "")
	get(t, "/api/does-not-exist", world.tokenA).expect(t, "an unknown route", http.StatusNotFound, "not_found")

	before := bndFeedSnapshot(t)

	patch(t, pathProfile, []byte(`{"name":""}`), world.tokenB).expect(t, "an invalid name", http.StatusBadRequest, "")
	post(t, pathAgent, []byte(`{"name":""}`), world.tokenB).expect(t, "an invalid agent", http.StatusBadRequest, "")

	if after := bndFeedSnapshot(t); after != before {
		t.Errorf("refused writes changed the pending markers")
	}
}
