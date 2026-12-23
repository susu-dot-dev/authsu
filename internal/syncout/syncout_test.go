package syncout_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/syncout"
)

func ctx() context.Context { return context.Background() }

// claimsOf verifies a body against the published key and returns its claims.
func claimsOf(t *testing.T, body string) map[string]any {
	t.Helper()

	key := testSigningKey(t)

	return verify(t, key.JWK(), body).Claims
}

func TestSendDeliversTheSubjectsMarkerAndClearsIt(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(7)), nil)

	stats := h.d.Send(ctx(), syncout.KindUser, userID)

	if stats != (syncout.Stats{Sent: 1}) {
		t.Fatalf("stats %+v", stats)
	}

	if h.outbox.size() != 0 {
		t.Error("the marker must be cleared once the queue accepted the message")
	}

	if len(h.queue.bodies) != 1 {
		t.Fatalf("sent %d messages", len(h.queue.bodies))
	}

	claims := claimsOf(t, h.queue.bodies[0])
	want := map[string]any{
		"typ": syncout.Type, "v": 1.0, "iss": testIssuer, "aud": testAudience,
		"kind": syncout.KindUser, "id": userID,
	}

	if len(claims) != len(want) {
		t.Errorf("claims %v, want exactly %v", claims, want)
	}

	for name, value := range want {
		if claims[name] != value {
			t.Errorf("claim %s = %v, want %v", name, claims[name], value)
		}
	}
}

// The Seq only guards the clear. It must never reach the queue, nor anything about the subject's state.
func TestMessageCarriesNoMarkerAndNoState(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(424242)), nil)
	h.d.Send(ctx(), syncout.KindUser, userID)

	claims := claimsOf(t, h.queue.bodies[0])

	if strings.Contains(fmt.Sprint(claims), "424242") {
		t.Errorf("the marker reached the queue: %v", claims)
	}

	for _, name := range []string{
		"version", "profile", "name", "picture", "revoked", "deleted", "ownerId", "orgId", "seq", "marker", "sentAt",
		"sub", "exp", "iat", "nonce", "email", "role", "secret", "created_at",
	} {
		if _, found := claims[name]; found {
			t.Errorf("claim %q must never be sent", name)
		}
	}
}

func TestMessageIsSignedWithThePublishedKey(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1)), nil)
	h.d.Send(ctx(), syncout.KindUser, userID)

	key := testSigningKey(t)
	got := verify(t, key.JWK(), h.queue.bodies[0])

	if got.Header["alg"] != "RS256" || got.Header["kid"] != key.JWK().Kid {
		t.Errorf("header %v", got.Header)
	}
}

func TestEveryKindIsSent(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{syncout.KindUser, syncout.KindAgent, syncout.KindOrg} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, newOutbox(syncout.Marker{Kind: kind, ID: "x", Seq: 1}), nil)
			h.d.Send(ctx(), kind, "x")

			claims := claimsOf(t, h.queue.bodies[0])
			if claims["kind"] != kind || claims["id"] != "x" {
				t.Errorf("claims %v", claims)
			}
		})
	}
}

func TestSendOfASubjectWithoutAMarkerSendsNothing(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1)), nil)

	stats := h.d.Send(ctx(), syncout.KindOrg, orgID)

	if stats != (syncout.Stats{}) || h.queue.calls != 0 {
		t.Errorf("stats %+v, %d sends", stats, h.queue.calls)
	}

	if h.outbox.seq(syncout.KindUser, userID) != 1 {
		t.Error("another subject's marker must stay")
	}
}

func TestSendIsScopedToItsSubject(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1), syncout.Marker{Kind: syncout.KindOrg, ID: orgID, Seq: 2}), nil)
	h.d.Send(ctx(), syncout.KindUser, userID)

	if h.queue.calls != 1 || h.outbox.seq(syncout.KindOrg, orgID) != 2 {
		t.Errorf("%d sends; org marker %d", h.queue.calls, h.outbox.seq(syncout.KindOrg, orgID))
	}
}

func TestFailuresLeaveTheMarkerPendingAndAreLogged(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		outbox func(*fakeOutbox)
		queue  func(*fakeQueue)
		deps   func(*syncout.Deps)
		cause  error
	}{
		"queue rejects": {
			queue: func(q *fakeQueue) { q.fail = func(string) error { return errBoom } }, cause: errBoom,
		},
		"clear fails": {outbox: func(o *fakeOutbox) { o.clearErr = errBoom }, cause: errBoom},
		"signer fails to load": {deps: func(d *syncout.Deps) {
			d.Sign = func() (syncout.Signer, error) { return nil, errBoom }
		}, cause: errBoom},
		"issuer and audience fail to load": {deps: func(d *syncout.Deps) {
			d.IssuerAudience = func() (string, string, error) { return "", "", errBoom }
		}, cause: errBoom},
		"issuer and audience are empty": {deps: func(d *syncout.Deps) {
			d.IssuerAudience = func() (string, string, error) { return "", "", nil }
		}},
		"signing fails": {deps: func(d *syncout.Deps) {
			d.Sign = signerOf(func(any) (string, error) { return "", errBoom })
		}, cause: errBoom},
	}

	for name, arrange := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, newOutbox(userMarker(1)), arrange.deps)

			if arrange.outbox != nil {
				arrange.outbox(h.outbox)
			}

			if arrange.queue != nil {
				arrange.queue(h.queue)
			}

			stats := h.d.Send(ctx(), syncout.KindUser, userID)

			if stats != (syncout.Stats{Failed: 1}) {
				t.Errorf("stats %+v", stats)
			}

			if h.outbox.seq(syncout.KindUser, userID) != 1 {
				t.Error("a failed marker must stay pending")
			}

			if len(h.log.errs) != 1 || (arrange.cause != nil && !errors.Is(h.log.errs[0], arrange.cause)) {
				t.Errorf("logged %v", h.log.errs)
			}
		})
	}
}

func TestSendLogsAFailedReadAndSendsNothing(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1)), nil)
	h.outbox.getErr = errBoom

	stats := h.d.Send(ctx(), syncout.KindUser, userID)

	if stats != (syncout.Stats{Failed: 1}) || h.queue.calls != 0 || !errors.Is(h.log.errs[0], errBoom) {
		t.Errorf("stats %+v, %d sends, log %v", stats, h.queue.calls, h.log.errs)
	}
}

func TestInvalidMarkersAreRefusedAndStayPending(t *testing.T) {
	t.Parallel()

	for name, marker := range map[string]syncout.Marker{
		"unknown kind": {Kind: "robot", ID: "x", Seq: 1},
		"no id":        {Kind: syncout.KindUser, ID: "", Seq: 1},
		"no seq":       {Kind: syncout.KindUser, ID: "x", Seq: 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, newOutbox(marker), nil)

			stats := h.d.Send(ctx(), marker.Kind, marker.ID)

			if stats != (syncout.Stats{Failed: 1}) || h.queue.calls != 0 {
				t.Errorf("stats %+v, %d sends", stats, h.queue.calls)
			}

			if len(h.log.errs) != 1 || !errors.Is(h.log.errs[0], syncout.ErrMarker) {
				t.Errorf("logged %v", h.log.errs)
			}

			if h.outbox.size() != 1 {
				t.Error("a refused marker must stay pending")
			}
		})
	}
}

// The subject changes again between the send and the clear. The clear is by Seq, so the newer marker survives and
// the next pass sends it.
func TestAChangeDuringTheSendIsNotCleared(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1)), nil)
	h.outbox.beforeClear = func(m syncout.Marker) { h.outbox.change(m.Kind, m.ID) }

	stats := h.d.Send(ctx(), syncout.KindUser, userID)

	if stats != (syncout.Stats{Superseded: 1}) {
		t.Fatalf("stats %+v", stats)
	}

	if h.outbox.seq(syncout.KindUser, userID) != 2 {
		t.Fatal("the newer marker must survive the stale clear")
	}

	h.outbox.beforeClear = nil

	stats = h.d.Drain(ctx())
	if stats != (syncout.Stats{Sent: 1}) || h.outbox.size() != 0 || h.queue.calls != 2 {
		t.Errorf("stats %+v, %d markers, %d sends", stats, h.outbox.size(), h.queue.calls)
	}
}

// ABA proper: the marker is cleared and recreated while a slower sender still holds the first one. Seqs are never
// reused, so the slower sender's clear misses the recreated marker.
func TestAStaleSenderCannotClearARecreatedMarker(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1)), nil)
	h.outbox.beforeClear = func(m syncout.Marker) {
		h.outbox.beforeClear = nil

		cleared, err := h.outbox.rivalClear(ctx(), m)
		if err != nil || !cleared {
			t.Errorf("rival clear: %v %v", cleared, err)
		}

		h.outbox.change(m.Kind, m.ID)
	}

	stats := h.d.Send(ctx(), syncout.KindUser, userID)

	if stats != (syncout.Stats{Superseded: 1}) || h.outbox.seq(syncout.KindUser, userID) != 2 {
		t.Errorf("stats %+v, marker %d", stats, h.outbox.seq(syncout.KindUser, userID))
	}
}

func TestAConcurrentSenderThatClearedFirstIsADuplicate(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(userMarker(1)), nil)
	h.outbox.beforeClear = func(m syncout.Marker) {
		h.outbox.beforeClear = nil

		_, _ = h.outbox.rivalClear(ctx(), m)
	}

	stats := h.d.Send(ctx(), syncout.KindUser, userID)

	if stats != (syncout.Stats{Superseded: 1}) {
		t.Errorf("stats %+v", stats)
	}
}

func markers(n int) []syncout.Marker {
	out := make([]syncout.Marker, n)

	for i := range out {
		out[i] = syncout.Marker{Kind: syncout.KindUser, ID: fmt.Sprintf("user-%03d", i), Seq: int64(i + 1)}
	}

	return out
}

func TestDrainBoundsEachPageAndStartsAtTheOldest(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(25)...), func(d *syncout.Deps) { d.Batch = 10 })

	for i, want := range []int{10, 10, 5} {
		stats := h.d.Drain(ctx())
		if stats != (syncout.Stats{Sent: want}) {
			t.Fatalf("drain %d: stats %+v, want %d sent", i, stats, want)
		}
	}

	if h.outbox.size() != 0 || len(h.queue.bodies) != 25 {
		t.Fatalf("%d markers left, %d sent", h.outbox.size(), len(h.queue.bodies))
	}

	if fmt.Sprint(h.outbox.afters) != "[0 0 0]" {
		t.Errorf("cursors %v", h.outbox.afters)
	}

	for _, limit := range h.outbox.limits {
		if limit != 10 {
			t.Errorf("limit %d, want the batch size", limit)
		}
	}
}

// A subject that changes during a drain stays pending for a later drain.
func TestDrainReachesASubjectThatChangedMidScan(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(4)...), func(d *syncout.Deps) { d.Batch = 2 })
	h.outbox.beforeClear = func(m syncout.Marker) {
		if m.ID == "user-000" {
			h.outbox.beforeClear = nil

			h.outbox.change(m.Kind, m.ID)
		}
	}

	for _, want := range []syncout.Stats{{Sent: 1, Superseded: 1}, {Sent: 2}, {Sent: 1}} {
		if stats := h.d.Drain(ctx()); stats != want {
			t.Errorf("stats %+v, want %+v", stats, want)
		}
	}
	if h.outbox.size() != 0 {
		t.Errorf("%d markers left", h.outbox.size())
	}
}

func TestDrainOnAnEmptyOutboxDoesNotLoadTheSigner(t *testing.T) {
	t.Parallel()

	loads := 0
	h := newHarness(t, newOutbox(), func(d *syncout.Deps) {
		d.Sign = func() (syncout.Signer, error) {
			loads++

			return nil, errBoom
		}
	})

	if stats := h.d.Drain(ctx()); stats != (syncout.Stats{}) || loads != 0 {
		t.Errorf("stats %+v, %d loads", stats, loads)
	}
}

func TestTheSignerIsLoadedOncePerPass(t *testing.T) {
	t.Parallel()

	loads := 0
	h := newHarness(t, newOutbox(markers(5)...), func(d *syncout.Deps) {
		signer := d.Sign
		d.Sign = func() (syncout.Signer, error) {
			loads++

			return signer()
		}
	})

	h.d.Drain(ctx())

	if loads != 1 {
		t.Errorf("%d loads", loads)
	}
}

// A marker that is bad in itself must not hold up the markers behind it, nor be mistaken for an outage: with a
// failure limit of one, four bad markers in a row still let the four good ones through.
func TestABadMarkerDoesNotBlockTheOnesBehindIt(t *testing.T) {
	t.Parallel()

	all := markers(8)
	for i := range 4 {
		all[i].Kind = "robot"
	}

	h := newHarness(t, newOutbox(all...), func(d *syncout.Deps) { d.Batch = 8; d.MaxIOFailures = 1 })

	if stats := h.d.Drain(ctx()); stats != (syncout.Stats{Failed: 4, Sent: 4}) {
		t.Errorf("stats %+v", stats)
	}
	if h.outbox.size() != 4 {
		t.Errorf("%d markers left", h.outbox.size())
	}
}

func TestDrainStopsWhenTheQueueIsDown(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(20)...), func(d *syncout.Deps) { d.Batch = 5 })
	h.queue.fail = func(string) error { return errBoom }

	stats := h.d.Drain(ctx())

	if stats != (syncout.Stats{Failed: 3}) || h.queue.calls != 3 || h.outbox.size() != 20 {
		t.Errorf("stats %+v, %d sends, %d markers", stats, h.queue.calls, h.outbox.size())
	}
}

func TestDrainRetriesOldestFailuresBeforeLaterSubjects(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(7)...), func(d *syncout.Deps) {
		d.Batch = 4
		d.MaxIOFailures = 2
	})
	h.queue.fail = func(body string) error {
		id, _ := claimsOf(t, body)["id"].(string)
		if id == "user-000" || id == "user-001" {
			return errBoom
		}
		return nil
	}

	for i := range 3 {
		if got := h.d.Drain(ctx()); got != (syncout.Stats{Failed: 2}) {
			t.Errorf("drain %d: got %+v", i, got)
		}
	}
	if h.outbox.size() != 7 || fmt.Sprint(h.outbox.afters) != "[0 0 0]" {
		t.Errorf("pending %d, cursors %v", h.outbox.size(), h.outbox.afters)
	}

	h.queue.fail = nil
	for _, want := range []syncout.Stats{{Sent: 4}, {Sent: 3}} {
		if got := h.d.Drain(ctx()); got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
	if h.outbox.size() != 0 {
		t.Errorf("pending %d", h.outbox.size())
	}
}

func TestDrainStopsWhenAPageEndsOnTheFailureLimit(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(6)...), func(d *syncout.Deps) { d.Batch = 3 })
	h.queue.fail = func(string) error { return errBoom }

	stats := h.d.Drain(ctx())

	if stats != (syncout.Stats{Failed: 3}) || h.queue.calls != 3 {
		t.Errorf("stats %+v, %d sends", stats, h.queue.calls)
	}
}

func TestAnIntermittentFailureDoesNotEndThePass(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(10)...), func(d *syncout.Deps) { d.MaxIOFailures = 2 })

	var calls int

	h.queue.fail = func(string) error {
		calls++
		if calls%2 == 1 {
			return errBoom
		}

		return nil
	}

	stats := h.d.Drain(ctx())

	if stats != (syncout.Stats{Sent: 5, Failed: 5}) || h.outbox.size() != 5 {
		t.Errorf("stats %+v, %d left", stats, h.outbox.size())
	}
}

func TestDrainReportsAFailedListAndKeepsWhatItSent(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(4)...), func(d *syncout.Deps) { d.Batch = 2 })

	pages := 0
	h.outbox.beforeClear = func(syncout.Marker) {
		pages++
		if pages == 2 {
			h.outbox.pendingErr = errBoom
		}
	}

	first := h.d.Drain(ctx())
	stats := h.d.Drain(ctx())

	if first != (syncout.Stats{Sent: 2}) || stats != (syncout.Stats{Failed: 1}) ||
		h.outbox.size() != 2 || !errors.Is(h.log.errs[0], errBoom) {
		t.Errorf("stats %+v then %+v, %d left, log %v", first, stats, h.outbox.size(), h.log.errs)
	}
}

// A queue that accepted a message is up, even when the marker changed before it could be cleared, so that resets the
// run of failures. Sends alternate between refused and accepted-but-superseded: with a limit of two, the pass must not
// stop until it has read every marker once.
func TestASupersededMarkerResetsTheFailureRun(t *testing.T) {
	t.Parallel()

	h := newHarness(t, newOutbox(markers(6)...), func(d *syncout.Deps) { d.MaxIOFailures = 2 })

	var calls int

	h.queue.fail = func(string) error {
		calls++
		if calls%2 == 1 {
			return errBoom
		}

		return nil
	}

	// Only the first accepted send of a subject is overtaken by a change; a later one clears.
	changed := map[string]bool{}
	h.outbox.beforeClear = func(m syncout.Marker) {
		if !changed[m.ID] {
			changed[m.ID] = true

			h.outbox.change(m.Kind, m.ID)
		}
	}

	h.d.Drain(ctx())

	// The six original markers were all read: three refused, three accepted and overtaken.
	if len(h.queue.bodies) < 3 || calls < 6 {
		t.Errorf("pass stopped early: %d sends", calls)
	}
}

// Concurrent sends and drains leave no markers; messages retain their kind and ID prefix.
func TestConcurrentSendersAreSafe(t *testing.T) {
	t.Parallel()

	const subjects = 30

	h := newHarness(t, newOutbox(markers(subjects)...), func(d *syncout.Deps) { d.Batch = 7 })

	var wg sync.WaitGroup

	for worker := range 8 {
		wg.Go(func() {
			for round := range 5 {
				if worker%2 == 0 {
					h.d.Drain(ctx())

					continue
				}

				id := fmt.Sprintf("user-%03d", round)

				h.outbox.change(syncout.KindUser, id)
				h.d.Send(ctx(), syncout.KindUser, id)
			}
		})
	}

	wg.Wait()
	for range subjects + 2 {
		h.d.Drain(ctx())
	}

	if h.outbox.size() != 0 {
		t.Errorf("%d markers left after a final pass", h.outbox.size())
	}

	if len(h.queue.bodies) < subjects {
		t.Errorf("%d messages for %d subjects", len(h.queue.bodies), subjects)
	}

	for _, body := range h.queue.bodies {
		claims := claimsOf(t, body)

		id, _ := claims["id"].(string)
		if claims["kind"] != syncout.KindUser || !strings.HasPrefix(id, "user-") {
			t.Errorf("message names %v", claims)
		}
	}
}

func TestNewDispatcherRefusesMissingDependencies(t *testing.T) {
	t.Parallel()

	good := func() syncout.Deps {
		return syncout.Deps{
			Outbox: newOutbox(), Queue: &fakeQueue{}, Sign: signerOf(func(any) (string, error) { return "", nil }),
			IssuerAudience: func() (string, string, error) { return testIssuer, testAudience, nil },
			Log:            func(error) {}, Batch: 1, MaxIOFailures: 1,
		}
	}

	cases := map[string]func(*syncout.Deps){
		"Outbox":         func(d *syncout.Deps) { d.Outbox = nil },
		"Queue":          func(d *syncout.Deps) { d.Queue = nil },
		"Sign":           func(d *syncout.Deps) { d.Sign = nil },
		"IssuerAudience": func(d *syncout.Deps) { d.IssuerAudience = nil },
		"Log":            func(d *syncout.Deps) { d.Log = nil },
		"Batch":          func(d *syncout.Deps) { d.Batch = 0 },
		"MaxIOFailures":  func(d *syncout.Deps) { d.MaxIOFailures = 0 },
	}

	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			deps := good()
			breakIt(&deps)

			defer func() {
				message, _ := recover().(string)
				if !strings.Contains(message, name) {
					t.Errorf("panic %q does not name %s", message, name)
				}
			}()

			syncout.NewDispatcher(deps)
		})
	}

	syncout.NewDispatcher(good())
}
