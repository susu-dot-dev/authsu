package syncout_test

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// heldTasks is the platform's after-response hook: it keeps what it was asked to run, so a test decides when.
type heldTasks struct{ tasks []func() }

func (h *heldTasks) add(task func()) { h.tasks = append(h.tasks, task) }

type ctxKey struct{}

// TestNotifierSendsTheNamedSubjectsAfterTheResponse: nothing runs until the platform runs the task, and then each
// named subject with a pending marker is sent and cleared, and nothing else is. A subject with no marker, which is
// what a change that touched no profile leaves, costs a read and no message.
func TestNotifierSendsTheNamedSubjectsAfterTheResponse(t *testing.T) {
	t.Parallel()

	other := syncout.Marker{Kind: syncout.KindAgent, ID: "33333333-3333-4333-8333-333333333333", Seq: 9}

	tests := []struct {
		name     string
		subjects []syncout.Subject
		markers  []syncout.Marker
		wantSent int
		wantLeft int
	}{
		{name: "no subject asks for no task"},
		{
			name: "one subject", subjects: []syncout.Subject{syncout.User(userID)},
			markers: []syncout.Marker{userMarker(1)}, wantSent: 1,
		},
		{
			name:     "two subjects",
			subjects: []syncout.Subject{syncout.User(userID), syncout.Org(orgID)},
			markers: []syncout.Marker{
				userMarker(1), {Kind: syncout.KindOrg, ID: orgID, Seq: 2},
			},
			wantSent: 2,
		},
		{
			name: "a pending subject nobody named stays pending", subjects: []syncout.Subject{syncout.User(userID)},
			markers: []syncout.Marker{userMarker(1), other}, wantSent: 1, wantLeft: 1,
		},
		{
			name: "a named subject with nothing pending", subjects: []syncout.Subject{syncout.User(userID)},
			markers: []syncout.Marker{other}, wantLeft: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, newOutbox(tt.markers...), nil)
			held := &heldTasks{}

			h.d.Notify(held.add)(context.Background(), tt.subjects...)

			// One task for each subject, so one that is slow or fails does not hold the others.
			wantTasks := len(tt.subjects)
			if len(held.tasks) != wantTasks || h.queue.calls != 0 {
				t.Fatalf("tasks = %d, sends = %d before the response, want %d and 0", len(held.tasks), h.queue.calls, wantTasks)
			}

			for _, task := range held.tasks {
				task()
			}

			if len(h.queue.bodies) != tt.wantSent || h.outbox.size() != tt.wantLeft {
				t.Errorf("sent %d, left pending %d, want %d and %d", len(h.queue.bodies), h.outbox.size(), tt.wantSent, tt.wantLeft)
			}
		})
	}
}

// TestNotifierKeepsTheWorkAliveAfterTheRequestEnds: the task runs after the response, when the request's context is
// done, so it must not inherit the cancellation, and it keeps the request's values.
func TestNotifierKeepsTheWorkAliveAfterTheRequestEnds(t *testing.T) {
	t.Parallel()

	outbox := newOutbox(userMarker(1))
	seen := &contextRecorder{outbox: outbox}
	h := newHarness(t, outbox, func(deps *syncout.Deps) {
		deps.Outbox = seen
		deps.Queue = seen
	})
	held := &heldTasks{}

	ctx, end := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, keptCtxValue))

	h.d.Notify(held.add)(ctx, syncout.User(userID))
	end()

	for _, task := range held.tasks {
		task()
	}

	if seen.sends != 1 || outbox.size() != 0 {
		t.Errorf("sent %d, left %d: a request that has ended must not stop its notification", seen.sends, outbox.size())
	}

	if seen.cancelled || seen.value != keptCtxValue {
		t.Errorf("the work saw cancelled=%v value=%v, want a live context that keeps the request's values",
			seen.cancelled, seen.value)
	}
}

// contextRecorder is an outbox and a queue that refuse a cancelled context, as the real ones do, and remember what
// context the work ran with.
type contextRecorder struct {
	outbox    *fakeOutbox
	sends     int
	cancelled bool
	value     any
}

func (c *contextRecorder) Pending(ctx context.Context, afterSeq int64, limit int) ([]syncout.Marker, error) {
	c.note(ctx)

	return c.outbox.Pending(ctx, afterSeq, limit)
}

func (c *contextRecorder) Get(ctx context.Context, kind, id string) (syncout.Marker, bool, error) {
	c.note(ctx)

	return c.outbox.Get(ctx, kind, id)
}

func (c *contextRecorder) Clear(ctx context.Context, marker syncout.Marker) (bool, error) {
	return c.outbox.Clear(ctx, marker)
}

func (c *contextRecorder) Send(ctx context.Context, _ string) error {
	c.note(ctx)

	if ctx.Err() != nil {
		return fmt.Errorf("send: %w", ctx.Err())
	}

	c.sends++

	return nil
}

func (c *contextRecorder) note(ctx context.Context) {
	c.cancelled = c.cancelled || ctx.Err() != nil
	c.value = ctx.Value(ctxKey{})
}

// TestNotifierFailureLeavesTheMarkerForTheScheduledPass: a queue that refuses is logged, nothing is cleared, and the
// scheduled pass delivers it later. The notifier itself returns nothing, so no caller can turn it into a failed
// request.
func TestNotifierFailureLeavesTheMarkerForTheScheduledPass(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1)), nil)
	held := &heldTasks{}

	h.queue.fail = func(string) error { return errBoom }

	h.d.Notify(held.add)(context.Background(), syncout.User(userID))

	for _, task := range held.tasks {
		task()
	}

	if h.outbox.size() != 1 || len(h.log.errs) != 1 {
		t.Fatalf("pending %d, logged %d, want the marker kept and one failure logged", h.outbox.size(), len(h.log.errs))
	}

	h.queue.fail = nil

	stats := h.d.Drain(context.Background())
	if stats.Sent != 1 || h.outbox.size() != 0 {
		t.Errorf("the scheduled pass sent %d and left %d, want 1 and 0", stats.Sent, h.outbox.size())
	}
}

func TestNotifyDrainSchedulesOneDetachedBoundedPass(t *testing.T) {
	t.Parallel()

	outbox := newOutbox(markers(3)...)
	seen := &contextRecorder{outbox: outbox}
	h := newHarness(t, outbox, func(deps *syncout.Deps) {
		deps.Outbox = seen
		deps.Queue = seen
		deps.Batch = 2
	})
	held := &heldTasks{}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, keptCtxValue))
	h.d.NotifyDrain(held.add)(ctx)
	cancel()

	if len(held.tasks) != 1 || seen.sends != 0 {
		t.Fatalf("tasks %d, sends %d", len(held.tasks), seen.sends)
	}
	held.tasks[0]()

	if seen.sends != 2 || outbox.size() != 1 || seen.cancelled || seen.value != keptCtxValue {
		t.Errorf("sends %d, pending %d, cancelled %v, value %v", seen.sends, outbox.size(), seen.cancelled, seen.value)
	}
}

const keptCtxValue = "kept"

func TestNotifyAndDrainSendsBeforeDrainingInOneTask(t *testing.T) {
	t.Parallel()

	outbox := newOutbox(syncout.Marker{Kind: syncout.KindOrg, ID: "org-1", Seq: 1}, userMarker(2))
	seen := &contextRecorder{outbox: outbox}
	h := newHarness(t, outbox, func(deps *syncout.Deps) {
		deps.Outbox = seen
		deps.Queue = seen
		deps.Batch = 2
	})
	held := &heldTasks{}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, keptCtxValue))
	h.d.NotifyAndDrain(held.add)(ctx, syncout.Org("org-1"))
	cancel()

	if len(held.tasks) != 1 || seen.sends != 0 {
		t.Fatalf("tasks %d, sends %d, want 1 task and 0 sends before running", len(held.tasks), seen.sends)
	}
	held.tasks[0]()

	if seen.sends != 2 || outbox.size() != 0 || seen.cancelled || seen.value != keptCtxValue {
		t.Errorf("sends %d, pending %d, cancelled %v, value %v", seen.sends, outbox.size(), seen.cancelled, seen.value)
	}
	if len(h.log.errs) != 0 {
		t.Errorf("logged errors = %v, want none", h.log.errs)
	}
}

// TestSubjectConstructorsNameTheKinds pins the kind each constructor names, which is the message's "kind" claim.
func TestSubjectConstructorsNameTheKinds(t *testing.T) {
	t.Parallel()

	got := []syncout.Subject{syncout.User("a"), syncout.Agent("b"), syncout.Org("c")}
	want := []syncout.Subject{{Kind: "user", ID: "a"}, {Kind: "agent", ID: "b"}, {Kind: "org", ID: "c"}}

	if !slices.Equal(got, want) {
		t.Errorf("subjects = %v, want %v", got, want)
	}
}
