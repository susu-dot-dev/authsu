//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package app_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/app"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// errQueueDown is what the queue answers when it refuses a message.
var errQueueDown = errors.New("queue is down")

// Fragments that tell the statements of the sender apart from a request's own.
const (
	cleanupQuery = "DELETE FROM orgs\nWHERE id IN"
	//nolint:gosec // SQL naming the secrets table, not a credential
	secretsCleanupQuery = "DELETE FROM secrets\nWHERE id IN"
	pendingQuery        = "WHERE marker > ?1"
	oneQuery            = "WHERE subject_kind = ?1 AND subject_id = ?2"
	clearQuery          = "DELETE FROM profile_pending"
)

const orgID = "22222222-2222-4222-8222-222222222222"

// pendingRow is one row of the pending marks: marker, kind, id.
func pendingRow(marker int64, kind, id string) []any { return []any{marker, kind, id} }

// scheduledHarness is the app over a scripted database, with the queue it sends to and the scheduled pass.
func scheduledHarness(t *testing.T, script ...step) (*harness, *fakeQueue, func(context.Context) error) {
	t.Helper()

	queue := &fakeQueue{}
	steps := make([]step, 0, 2+len(script))
	steps = append(steps,
		step{match: cleanupQuery, results: rows()},
		step{match: secretsCleanupQuery, results: rows()},
	)
	steps = append(steps, script...)
	h := &harness{t: t, exec: &fakeExec{t: t, script: steps}}

	handlers := app.New(platformFor(h, queue))
	h.handler = handlers.HTTP

	return h, queue, handlers.Scheduled
}

// TestScheduledDeliversWhatIsPending clears exactly what the queue accepted.
func TestScheduledDeliversWhatIsPending(t *testing.T) {
	t.Parallel()

	h, queue, tick := scheduledHarness(t,
		step{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
		step{match: clearQuery, results: []store.Result{{Changes: 1}}},
	)

	err := tick(context.Background())
	if err != nil {
		t.Fatalf("tick: %v", err)
	}

	if len(queue.bodies) != 1 || strings.Count(queue.bodies[0], ".") != 2 {
		t.Fatalf("bodies = %v", queue.bodies)
	}
	assertSyncIdentity(t, queue.bodies[0], apiOrigin, audience.ProductionApp)

	if h.exec.callCount() != 4 || len(h.logged) != 0 {
		t.Errorf("Exec calls = %d, logged %v", h.exec.callCount(), h.logged)
	}
	removal := h.exec.calls[3][0]
	if len(removal.Args) != 3 || removal.Args[0] != "org" || removal.Args[1] != orgID || removal.Args[2] != int64(5) {
		t.Errorf("cleared %v, want exactly the marker that was sent", removal.Args)
	}
}

func TestScheduledUsesBoundedRead(t *testing.T) {
	t.Parallel()

	h, _, tick := scheduledHarness(t, step{match: pendingQuery, results: rows()})
	err := tick(context.Background())
	if err != nil {
		t.Fatalf("tick: %v", err)
	}
	if got := h.exec.calls[0][0].Args[0]; got != store.OrgKindSandbox {
		t.Errorf("cleanup kind = %v, want %q", got, store.OrgKindSandbox)
	}
	if got := h.exec.calls[0][0].Args[2]; got != int64(20) {
		t.Errorf("cleanup limit = %v, want 20", got)
	}
	if got := h.exec.calls[1][0].Args[1]; got != int64(50) {
		t.Errorf("secret cleanup limit = %v, want 50", got)
	}
	if got := h.exec.calls[2][0].Args[1]; got != int64(400) {
		t.Errorf("pending limit = %v, want 400", got)
	}
	if len(h.info) != 0 {
		t.Errorf("info = %v, want nothing logged when zero sandboxes deleted", h.info)
	}
}

func TestScheduledUsesDevelopmentSyncAudience(t *testing.T) {
	t.Parallel()

	queue := &fakeQueue{}
	h := &harness{t: t, exec: &fakeExec{t: t, script: []step{
		{match: cleanupQuery, results: rows()},
		{match: secretsCleanupQuery, results: rows()},
		{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
		{match: clearQuery, results: []store.Result{{Changes: 1}}},
	}}}
	env := fullEnv()
	env[config.VarAPIOrigin] = "http://localhost:8787"
	platform := platformFor(h, queue)
	platform.Getenv = getenv(env)

	err := app.New(platform).Scheduled(context.Background())
	if err != nil {
		t.Fatalf("tick: %v", err)
	}
	if len(queue.bodies) != 1 {
		t.Fatalf("bodies = %d, want one", len(queue.bodies))
	}

	assertSyncIdentity(t, queue.bodies[0], "http://localhost:8787", audience.DevelopmentApp)
}

func assertSyncIdentity(t *testing.T, body, issuer, audience string) {
	t.Helper()

	claims := syncClaims(t, body)
	if claims["iss"] != issuer || claims["aud"] != audience {
		t.Errorf("sync claims iss %v aud %v", claims["iss"], claims["aud"])
	}
}

func syncClaims(t *testing.T, body string) map[string]any {
	t.Helper()

	parts := strings.Split(body, ".")
	if len(parts) != 3 {
		t.Fatalf("body has %d JWS parts", len(parts))
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode claims: %v", err)
	}

	var claims map[string]any
	err = json.Unmarshal(payload, &claims)
	if err != nil {
		t.Fatalf("parse claims: %v", err)
	}

	return claims
}

// TestScheduledReportsFailuresAndKeepsMarkersPending: a queue that refuses is an error of the tick, which records
// it, and nothing is cleared: nothing was written after the failed send.
func TestScheduledReportsFailuresAndKeepsMarkersPending(t *testing.T) {
	t.Parallel()

	h, queue, tick := scheduledHarness(t,
		step{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
	)
	queue.err = errQueueDown

	err := tick(context.Background())
	if !errors.Is(err, app.ErrSyncFailed) {
		t.Fatalf("tick = %v, want ErrSyncFailed", err)
	}

	if cleared(h.exec) {
		t.Error("a marker was cleared")
	}

	if len(h.logged) != 1 || h.logged[0].Code != app.CodeSyncFailed {
		t.Errorf("logged = %v", h.logged)
	}
}

// TestScheduledWithoutTheSigningKey: nothing is sent or cleared when there is no key to sign with, and the tick says
// so.
func TestScheduledWithoutTheSigningKey(t *testing.T) {
	t.Parallel()

	queue := &fakeQueue{}
	h := &harness{t: t, exec: &fakeExec{t: t, script: []step{
		{match: cleanupQuery, results: rows()},
		{match: secretsCleanupQuery, results: rows()},
		{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
	}}}

	platform := platformFor(h, queue)
	env := fullEnv()
	delete(env, config.SecretOAuthSigningKey)
	platform.Getenv = getenv(env)

	err := app.New(platform).Scheduled(context.Background())
	if !errors.Is(err, app.ErrSyncFailed) || len(queue.bodies) != 0 || cleared(h.exec) {
		t.Errorf("tick = %v, bodies %d", err, len(queue.bodies))
	}
}

func TestScheduledWithoutAPIOriginLeavesMarkerPending(t *testing.T) {
	t.Parallel()

	queue := &fakeQueue{}
	h := &harness{t: t, exec: &fakeExec{t: t, script: []step{
		{match: cleanupQuery, results: rows()},
		{match: secretsCleanupQuery, results: rows()},
		{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
	}}}
	env := fullEnv()
	delete(env, config.VarAPIOrigin)
	platform := platformFor(h, queue)
	platform.Getenv = getenv(env)

	err := app.New(platform).Scheduled(context.Background())
	if !errors.Is(err, app.ErrSyncFailed) || len(queue.bodies) != 0 || cleared(h.exec) {
		t.Errorf("tick = %v, bodies %d, cleared %v", err, len(queue.bodies), cleared(h.exec))
	}
}

func TestScheduledCleanupFailureStillDrainsPendingMarkers(t *testing.T) {
	t.Parallel()

	queue := &fakeQueue{}
	h := &harness{t: t, exec: &fakeExec{t: t, script: []step{
		{match: cleanupQuery, err: errDB},
		{match: secretsCleanupQuery, results: rows()},
		{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
		{match: clearQuery, results: []store.Result{{Changes: 1}}},
	}}}

	err := app.New(platformFor(h, queue)).Scheduled(context.Background())
	if !errors.Is(err, app.ErrSandboxCleanupFailed) || errors.Is(err, app.ErrSyncFailed) {
		t.Fatalf("tick = %v, want only ErrSandboxCleanupFailed", err)
	}
	if len(queue.bodies) != 1 || len(h.logged) != 1 || h.logged[0].Code != app.CodeSandboxCleanupFailed {
		t.Errorf("bodies = %d, logged = %v", len(queue.bodies), h.logged)
	}
	if len(h.info) != 0 {
		t.Errorf("info = %v, want nothing logged on cleanup failure", h.info)
	}
}

func TestScheduledSecretCleanupFailureStillDrainsPendingMarkers(t *testing.T) {
	t.Parallel()

	queue := &fakeQueue{}
	h := &harness{t: t, exec: &fakeExec{t: t, script: []step{
		{match: cleanupQuery, results: rows()},
		{match: secretsCleanupQuery, err: errDB},
		{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
		{match: clearQuery, results: []store.Result{{Changes: 1}}},
	}}}

	err := app.New(platformFor(h, queue)).Scheduled(context.Background())
	if !errors.Is(err, app.ErrSecretCleanupFailed) || errors.Is(err, app.ErrSyncFailed) {
		t.Fatalf("tick = %v, want only ErrSecretCleanupFailed", err)
	}
	if len(queue.bodies) != 1 || len(h.logged) != 1 || h.logged[0].Code != app.CodeSecretCleanupFailed {
		t.Errorf("bodies = %d, logged = %v", len(queue.bodies), h.logged)
	}
	if len(h.info) != 0 {
		t.Errorf("info = %v, want nothing logged on cleanup failure", h.info)
	}
}

func TestScheduledLogsDeletedExpiredSandboxes(t *testing.T) {
	t.Parallel()

	queue := &fakeQueue{}
	h := &harness{t: t, exec: &fakeExec{t: t, script: []step{
		{match: cleanupQuery, results: []store.Result{{
			Changes: 2,
			Rows:    [][]any{{orgID}, {someID}},
		}}},
		{match: secretsCleanupQuery, results: []store.Result{{
			Changes: 1,
			Rows:    [][]any{{someID}},
		}}},
		{match: pendingQuery, results: rows()},
	}}}

	err := app.New(platformFor(h, queue)).Scheduled(context.Background())
	if err != nil {
		t.Fatalf("tick = %v, want nil", err)
	}
	if len(h.info) != 2 ||
		h.info[0].Code() != app.CodeExpiredSandboxesDeleted || h.info[0].Count() != 2 ||
		h.info[1].Code() != app.CodeExpiredSecretsDeleted || h.info[1].Count() != 1 {
		t.Errorf("info = %+v, want sandboxes=2 and secrets=1", h.info)
	}
}

// TestScheduledReportsAFailedRead: a tick whose read of the pending marks fails is a failed tick, which the
// schedule records; nothing is sent or cleared.
func TestScheduledReportsAFailedRead(t *testing.T) {
	t.Parallel()

	h, queue, tick := scheduledHarness(t,
		step{match: pendingQuery, err: errDB},
	)

	err := tick(context.Background())
	if !errors.Is(err, app.ErrSyncFailed) || len(queue.bodies) != 0 || cleared(h.exec) {
		t.Errorf("tick = %v, bodies %d", err, len(queue.bodies))
	}

	if len(h.logged) != 1 || h.logged[0].Code != app.CodeSyncFailed {
		t.Errorf("logged = %v", h.logged)
	}
}

// TestScheduledReadsForwardPastAMarkerItCannotSend leaves an invalid marker and sends valid markers in the batch.
func TestScheduledReadsForwardPastAMarkerItCannotSend(t *testing.T) {
	t.Parallel()

	h, queue, tick := scheduledHarness(t,
		step{match: pendingQuery, results: rows(pendingRow(5, "thing", orgID), pendingRow(6, "org", orgID))},
		step{match: clearQuery, results: []store.Result{{Changes: 1}}},
	)

	err := tick(context.Background())
	if !errors.Is(err, app.ErrSyncFailed) || len(queue.bodies) != 1 {
		t.Fatalf("tick = %v, bodies %d", err, len(queue.bodies))
	}

	if got := h.exec.callCount(); got != 4 {
		t.Errorf("database calls = %d, want two cleanups, one read and one clear", got)
	}
}

// TestScheduledReportsAFailedClear: a message the queue took whose mark could not be cleared is a failed tick, not a
// success: the mark stays and the next tick sends it again.
func TestScheduledReportsAFailedClear(t *testing.T) {
	t.Parallel()

	h, queue, tick := scheduledHarness(t,
		step{match: pendingQuery, results: rows(pendingRow(5, "org", orgID))},
		step{match: clearQuery, err: errDB},
	)

	err := tick(context.Background())
	if !errors.Is(err, app.ErrSyncFailed) || len(queue.bodies) != 1 {
		t.Errorf("tick = %v, bodies %d, want the failure reported after the one send", err, len(queue.bodies))
	}

	if len(h.logged) != 1 || h.logged[0].Code != app.CodeSyncFailed {
		t.Errorf("logged = %v", h.logged)
	}
}

// cleared is whether the database was asked to remove a pending mark.
func cleared(exec *fakeExec) bool {
	for _, call := range exec.calls {
		if strings.Contains(call[0].Query, clearQuery) {
			return true
		}
	}

	return false
}

// TestNoRequestRunsAPassOfItsOwn: a request that changes no profile asks the platform for nothing, whatever its
// method: the pass is the business of the handler that changed a profile, and of the schedule. A request refused
// before or by the write asks for nothing either.
func TestNoRequestRunsAPassOfItsOwn(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		method, path string
	}{
		"a post that changes nothing":       {http.MethodPost, "/api/logout"},
		"a patch refused for want of login": {http.MethodPatch, "/api/profile"},
		"a delete refused for want of login": {
			http.MethodDelete, "/api/user/" + someID,
		},
		"a post to a route that does not exist": {http.MethodPost, "/api/nothing"},
		"a read":                                {http.MethodGet, "/healthz"},
		"a head":                                {http.MethodHead, "/healthz"},
		"a preflight":                           {http.MethodOptions, "/api/profile"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, fullEnv())
			h.do(request{method: tt.method, path: tt.path, body: "{}"})

			if got := len(h.wait.take()); got != 0 {
				t.Errorf("tasks = %d, want 0", got)
			}
		})
	}
}

// sendCase is what the platform's task of a created agent finds and does.
type sendCase struct {
	queueErr    error
	script      func(agentID string) []step
	wantBodies  int
	wantCleared bool
}

func sendCases() map[string]sendCase {
	return map[string]sendCase{
		"the queue takes it": {
			script: func(agentID string) []step {
				return []step{
					{match: oneQuery, results: rows(pendingRow(7, "agent", agentID))},
					{match: clearQuery, results: []store.Result{{Changes: 1}}},
				}
			},
			wantBodies: 1, wantCleared: true,
		},
		"the queue is down": {
			queueErr: errQueueDown,
			script: func(agentID string) []step {
				return []step{{match: oneQuery, results: rows(pendingRow(7, "agent", agentID))}}
			},
		},
		"the mark was already sent": {
			script: func(string) []step { return []step{{match: oneQuery, results: rows()}} },
		},
		"the database fails": {
			script: func(string) []step { return []step{{match: oneQuery, err: errDB}} },
		},
	}
}

// createdAgent creates an agent and returns the task held by the fake platform.
func createdAgent(t *testing.T, queueErr error) (*harness, *fakeQueue, func()) {
	t.Helper()

	signedIn := newSession(t, memberID)
	queue := &fakeQueue{err: queueErr}
	h := &harness{t: t, exec: &fakeExec{t: t}}

	h.exec.script = []step{
		signedIn.activeSessionStep(roleMember),
		{match: "INSERT INTO agents", results: createdAgentBatch(`["agent:read"]`)},
	}

	h.handler = app.New(platformFor(h, queue)).HTTP

	rec := h.do(request{
		method: http.MethodPost, path: "/api/agent", body: `{"name":"assistant"}`,
		cookies: []*http.Cookie{signedIn.cookie}, publicKey: newClientKeyPair(t).public,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent = %d %s", rec.Code, rec.Body)
	}

	tasks := h.wait.take()
	if len(tasks) != 1 || len(queue.bodies) != 0 || h.exec.callCount() != 2 {
		t.Fatalf("tasks = %d, bodies = %d, calls = %d before the response is given, want 1, 0 and 2",
			len(tasks), len(queue.bodies), h.exec.callCount())
	}

	return h, queue, tasks[0]
}

// TestACreatedAgentIsSentAfterTheResponse runs the held task and checks the response is independent of delivery.
func TestACreatedAgentIsSentAfterTheResponse(t *testing.T) {
	t.Parallel()

	for name, tt := range sendCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h, queue, task := createdAgent(t, tt.queueErr)

			agentID := asText(h.exec.calls[1][0].Args[agentArgID])
			h.exec.script = append(h.exec.script, tt.script(agentID)...)

			task()

			if len(queue.bodies) != tt.wantBodies || cleared(h.exec) != tt.wantCleared ||
				h.exec.callCount() != len(h.exec.script) {
				t.Errorf("bodies %d, cleared %v, calls %d of %d scripted, want %d, %v and all",
					len(queue.bodies), cleared(h.exec), h.exec.callCount(), len(h.exec.script),
					tt.wantBodies, tt.wantCleared)
			}
		})
	}
}

func TestSandboxDeletionSchedulesBoundedCascade(t *testing.T) {
	t.Parallel()

	signedIn := newSession(t, memberID)
	queue := &fakeQueue{}
	h := &harness{t: t, exec: &fakeExec{t: t, script: []step{
		signedIn.activeSessionStep(roleMember),
		{match: sandboxDeletion, results: []store.Result{
			{Changes: 1, Rows: [][]any{{someID, "sandbox", "Box", memberID, int64(4_102_444_800), int64(1_700_000_000)}}},
			{Changes: 1}, {}, {},
		}},
	}}}
	h.handler = app.New(platformFor(h, queue)).HTTP

	rec := h.do(request{method: http.MethodDelete, path: "/api/org/" + someID, cookies: []*http.Cookie{signedIn.cookie}})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body)
	}
	tasks := h.wait.take()
	if len(tasks) != 1 {
		t.Fatalf("tasks = %d, want one sequential notify-and-drain task", len(tasks))
	}
	h.expect(
		step{match: oneQuery, results: rows(pendingRow(6, "org", someID))},
		step{match: clearQuery, results: []store.Result{{Changes: 1}}},
		step{match: pendingQuery, results: rows(pendingRow(7, "agent", agentRowID))},
		step{match: clearQuery, results: []store.Result{{Changes: 1}}},
	)
	tasks[0]()
	if len(queue.bodies) != 2 || h.exec.callCount() != 6 {
		t.Fatalf("bodies = %d, calls = %d, want two sends and both clears", len(queue.bodies), h.exec.callCount())
	}

	wantOrder := []struct {
		query string
		args  []any
	}{
		{oneQuery, []any{"org", someID}},
		{clearQuery, []any{"org", someID, int64(6)}},
		{pendingQuery, []any{int64(0), int64(400)}},
		{clearQuery, []any{"agent", agentRowID, int64(7)}},
	}
	for i, want := range wantOrder {
		call := h.exec.calls[2+i][0]
		if !strings.Contains(call.Query, want.query) {
			t.Errorf("call %d query = %q, want fragment %q", i, call.Query, want.query)
		}
		if len(call.Args) != len(want.args) {
			t.Errorf("call %d args = %v, want %v", i, call.Args, want.args)

			continue
		}
		for j := range want.args {
			if call.Args[j] != want.args[j] {
				t.Errorf("call %d arg[%d] = %v, want %v", i, j, call.Args[j], want.args[j])
			}
		}
	}
}

// TestARefusedAgentCreateSendsNothing: the store refusing the create is an error of the request, and the platform
// is asked for nothing.
func TestARefusedAgentCreateSendsNothing(t *testing.T) {
	t.Parallel()

	signedIn := newSession(t, memberID)
	h := newHarness(t, fullEnv(), signedIn.activeSessionStep(roleMember),
		step{match: "INSERT INTO agents", err: store.ErrConflict})

	rec := h.do(request{
		method: http.MethodPost, path: "/api/agent", body: `{"name":"assistant"}`,
		cookies: []*http.Cookie{signedIn.cookie}, publicKey: newClientKeyPair(t).public,
	})
	if rec.Code == http.StatusCreated {
		t.Fatalf("create agent = %d %s, want a refusal", rec.Code, rec.Body)
	}

	if got := len(h.wait.take()); got != 0 {
		t.Errorf("tasks = %d, want 0 for a write the store refused", got)
	}
}
