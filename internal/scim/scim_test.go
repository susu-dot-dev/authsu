package scim_test

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/susu-dot-dev/authsu/internal/scim"
	"github.com/susu-dot-dev/authsu/internal/scimwire"
	"github.com/susu-dot-dev/authsu/internal/store"
)

var _ scim.Store = (*store.Store)(nil)

const (
	callUser  = "user"
	opCreate  = "create"
	opReplace = "replace"
	opFind    = "find"
	opDelete  = "delete"

	logSkipped = "skipped"
	nameAnn    = "Ann"
	remoteA    = "remote-a"
	annEmail   = "ann@example.com"
)

func TestNewRequiresEveryDependency(t *testing.T) {
	t.Parallel()

	complete := newHarness(t).deps()

	tests := map[string]func(*scim.Deps){
		"Store":   func(d *scim.Deps) { d.Store = nil },
		"Client":  func(d *scim.Deps) { d.Client = nil },
		"Now":     func(d *scim.Deps) { d.Now = nil },
		"Signer":  func(d *scim.Deps) { d.Signer = nil },
		"Entropy": func(d *scim.Deps) { d.Entropy = nil },
		"Log":     func(d *scim.Deps) { d.Log = nil },
		"Jitter":  func(d *scim.Deps) { d.Jitter = nil },
	}

	for field, without := range tests {
		t.Run(field, func(t *testing.T) {
			t.Parallel()

			deps := complete
			without(&deps)

			defer func() {
				got := recover()
				if got == nil || !strings.Contains(got.(string), "Deps."+field) { //nolint:forcetypeassert // our own panic text
					t.Errorf("panic = %v, want one naming Deps.%s", got, field)
				}
			}()

			scim.New(deps)
		})
	}
}

func TestReconcile(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	err := h.jobs.Reconcile(t.Context())
	if err != nil || h.store.reconciled != 1 {
		t.Errorf("Reconcile = %v after %d reconciles, want one and no error", err, h.store.reconciled)
	}

	h.store.fail["reconcile"] = true

	err = h.jobs.Reconcile(t.Context())
	if !errors.Is(err, errStore) {
		t.Errorf("Reconcile = %v, want the store's error", err)
	}
}

// TestDrainFailsAReceiverAlone: a row that does not parse, a secret that is not set, and a receiver whose outbox
// fails each fail that receiver only, are logged, and leave the others served.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestDrainFailsAReceiverAlone(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		edit    func(*harness)
		wantErr bool
		logged  string
	}{
		"a base URL that does not parse": {
			edit:    func(h *harness) { h.store.receivers[0].BaseURL = "ftp://nope" },
			wantErr: true, logged: logSkipped,
		},
		"an empty base URL": {
			edit:    func(h *harness) { h.store.receivers[0].BaseURL = "" },
			wantErr: true, logged: logSkipped,
		},
		"a token that cannot be signed": {
			edit: func(h *harness) {
				h.signer.Sign = func(any) (string, error) { return "", errReason }
			},
			wantErr: true, logged: logSkipped,
		},
		"a token id that cannot be drawn": {
			edit:    func(h *harness) { h.entropy = failingReader{} },
			wantErr: true, logged: logSkipped,
		},
		"an outbox that cannot be claimed": {
			edit:    func(h *harness) { h.store.fail["claim"] = true },
			wantErr: true, logged: "failed",
		},
		"nothing wrong": {edit: func(*harness) {}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.store.receivers = append([]store.SCIMReceiver{
				{ID: otherID, Description: "bad", BaseURL: "nope"},
			}, h.store.receivers...)

			tt.edit(h)

			// The first receiver is always bad: the one under test must still be served.
			h.store.claims[receiverID] = []store.SCIMClaim{claimOf(store.SCIMUser, userA)}
			h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: nameAnn, Email: annEmail}

			err := h.jobs.Drain(t.Context())
			if !errors.Is(err, scim.ErrReceiverFailed) {
				t.Errorf("Drain = %v, want ErrReceiverFailed for the bad receiver", err)
			}

			if h.store.claimedAt.IsZero() && tt.logged != logSkipped && tt.logged != "failed" {
				t.Errorf("the receiver was not claimed")
			}

			if tt.wantErr && !strings.Contains(h.logText(), tt.logged) {
				t.Errorf("log = %q, want %q", h.logText(), tt.logged)
			}

			if strings.Contains(h.logText(), signedPrefix) {
				t.Errorf("a token was logged: %q", h.logText())
			}
		})
	}
}

// TestAConflictOnAReplaceIsRetried: a receiver that answers a replace with a conflict is failed and retried, not
// adopted, since the resource is already the one being replaced.
func TestAConflictOnAReplaceIsRetried(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: nameAnn}
	h.client.on(opReplace, outcome(scimwire.Conflict, 409))
	h.claim(store.SCIMClaim{Kind: store.SCIMUser, EntityID: userA, RemoteID: "r", DirtyAt: 7})

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if len(h.store.failed) != 1 || h.store.failed[0].status != 409 {
		t.Errorf("failed = %v, want the conflict recorded", h.store.failed)
	}
}

// TestDrainStopsWhenTheSigningKeyIsUnavailable: with no key no receiver can be sent to, so the drain fails whole,
// before anything is claimed or sent, and says why.
func TestDrainStopsWhenTheSigningKeyIsUnavailable(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.signerErr = errReason
	h.claim(claimOf(store.SCIMUser, userA))

	err := h.jobs.Drain(t.Context())
	if !errors.Is(err, errReason) {
		t.Errorf("Drain = %v, want the signer's error", err)
	}

	if len(h.client.requests) != 0 || h.store.claimLimit != 0 {
		t.Errorf("requests = %d, claimed = %d, want nothing sent or claimed", len(h.client.requests), h.store.claimLimit)
	}
}

// TestDrainDoesNotLoadTheKeyWithoutReceivers: loading the key is expensive, and a deployment with no receivers
// pays for it every minute otherwise.
func TestDrainDoesNotLoadTheKeyWithoutReceivers(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.receivers = nil

	err := h.jobs.Drain(t.Context())
	if err != nil || h.signerCalls != 0 {
		t.Errorf("Drain = %v after %d key loads, want success with none", err, h.signerCalls)
	}
}

// TestTheKeyIsLoadedOnceForAllReceivers: the signer is asked for once per drain however many receivers there are.
func TestTheKeyIsLoadedOnceForAllReceivers(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.receivers = append(h.store.receivers, store.SCIMReceiver{ID: otherID, Description: "o", BaseURL: otherBase})

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if h.signerCalls != 1 || len(h.signed) != 2 {
		t.Errorf("key loads = %d, tokens = %d, want one load and a token for each receiver", h.signerCalls, len(h.signed))
	}
}

// TestTheTokenIsMadeForOneReceiver: the token names who made it, is addressed to the receiver's origin alone (so
// it is of no use at another receiver), lives briefly, and is never the same twice.
func TestTheTokenIsMadeForOneReceiver(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.receivers = append(h.store.receivers, store.SCIMReceiver{ID: otherID, Description: "o", BaseURL: otherBase})

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if len(h.signed) != 2 {
		t.Fatalf("tokens = %d, want one for each receiver", len(h.signed))
	}

	issued, expires := float64(at().Unix()), float64(at().Add(scim.AssertionLifetime).Unix())

	want := []map[string]any{
		{"iss": issuer, "aud": audience, "iat": issued, "exp": expires},
		{"iss": issuer, "aud": otherAudience, "iat": issued, "exp": expires},
	}

	ids := map[any]bool{}

	for i, claims := range h.signed {
		ids[claims["jti"]] = true

		delete(claims, "jti")

		if !maps.Equal(claims, want[i]) {
			t.Errorf("token %d claims = %v, want %v", i, claims, want[i])
		}
	}

	if len(ids) != 2 || ids[nil] || ids[""] {
		t.Errorf("token ids = %v, want two distinct, non-empty ids", ids)
	}
}

// TestTheLifetimeOfATokenOutlastsADrain: a drain stops starting sends at DrainBudget, so a token must still be
// valid for the last of them.
func TestTheLifetimeOfATokenOutlastsADrain(t *testing.T) {
	t.Parallel()

	if scim.AssertionLifetime <= scim.DrainBudget {
		t.Errorf("AssertionLifetime = %v, want longer than the drain budget %v", scim.AssertionLifetime,
			scim.DrainBudget)
	}
}

func TestDrainStopsOnAReceiverListFailure(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.fail["receivers"] = true

	err := h.jobs.Drain(t.Context())
	if !errors.Is(err, errStore) {
		t.Errorf("Drain = %v, want the store's error", err)
	}
}

func TestDrainWithNoReceiversIsQuiet(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.receivers = nil

	err := h.jobs.Drain(t.Context())
	if err != nil || len(h.logs) != 0 {
		t.Errorf("Drain = %v with %d logs, want neither", err, len(h.logs))
	}
}

func TestDrainClaimsWithTheLeaseAndBatch(t *testing.T) {
	t.Parallel()

	h := newHarness(t)

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if h.store.claimLease != scim.Lease || h.store.claimLimit != scim.BatchSize || !h.store.claimedAt.Equal(at()) {
		t.Errorf("claimed at %v for %v, limit %d, want %v, %v and %d", h.store.claimedAt, h.store.claimLease,
			h.store.claimLimit, at(), scim.Lease, scim.BatchSize)
	}

	// Rows are sent in the order the store returns them, and the lease outlasts a drain of a whole batch.
	if scim.Lease < time.Minute {
		t.Errorf("lease = %v, want longer than a batch takes", scim.Lease)
	}
}

// TestDrainStopsStartingSendsAfterItsBudget: a drain that has used its budget leaves the rest of its claim to the
// lease, so it ends before the rows are claimable again and the next drain does not send them twice.
func TestDrainStopsStartingSendsAfterItsBudget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// each send moves the clock by step
		step      time.Duration
		wantSends int
	}{
		{name: "fast sends all go out", step: time.Second, wantSends: 3},
		{name: "a slow receiver stops the drain", step: scim.DrainBudget / 2, wantSends: 2},
		{name: "one send that uses the whole budget", step: scim.DrainBudget, wantSends: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.client.afterEach = func() { h.now = h.now.Add(tt.step / 2) }

			for _, id := range []string{userA, userB, userC} {
				h.store.users[id] = store.SCIMUserRow{ID: id, Name: nameAnn, Email: annEmail}
				h.claim(claimOf(store.SCIMUser, id))
			}

			h.client.on(opFind, accepted(200, "")).on(opCreate, created(remoteA))

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if got := len(h.store.completed); got != tt.wantSends {
				t.Errorf("%d rows sent, want %d", got, tt.wantSends)
			}
		})
	}

	if scim.DrainBudget >= scim.Lease {
		t.Errorf("budget %v must be inside the lease %v", scim.DrainBudget, scim.Lease)
	}
}

// TestUserIsCreated: the first send looks the user up by external id and creates it, keeping the remote id.
//
//nolint:cyclop // each condition is a field of what was sent, which is the point of the test
func TestUserIsCreated(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: nameAnn, Email: annEmail}
	h.client.on(opFind, accepted(200, "")).on(opCreate, created(remoteA))
	h.claim(claimOf(store.SCIMUser, userA))

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if got := h.client.ops(); !slices.Equal(got, []string{opFind, opCreate}) {
		t.Fatalf("operations = %v, want a lookup and then a create", got)
	}

	sent, isUser := h.client.requests[1].resource.(scimwire.User)
	if !isUser || sent.ExternalID != userA || sent.UserName != userA || sent.DisplayName != nameAnn ||
		!sent.Active || len(sent.Emails) != 1 || !sent.Emails[0].Primary {
		t.Errorf("sent %+v, want the user as stored, named by id, active, with a primary email", sent)
	}

	if req := h.client.requests[0]; !strings.Contains(req.bearer, `"aud":"`+audience+`"`) || req.base != baseURL ||
		req.external != userA || req.kind != scimwire.Users {
		t.Errorf("lookup = %+v, want the receiver's base, token and the user's id", req)
	}

	if want := []completion{{receiverID, store.SCIMUser, userA, remoteA, 201}}; !slices.Equal(h.store.completed, want) {
		t.Errorf("completed = %v, want %v", h.store.completed, want)
	}
}

// TestAUserIsSentByIDWithItsContactDataBesideIt: userName is always the user's id, which is never empty and never
// changes, and what a person is called and how to reach them are separate fields, each left out when the user has none.
func TestAUserIsSentByIDWithItsContactDataBesideIt(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		row         store.SCIMUserRow
		wantDisplay string
		wantEmails  []scimwire.Email
	}{
		{
			name: "a name and an email", row: store.SCIMUserRow{ID: userA, Name: nameAnn, Email: annEmail},
			wantDisplay: nameAnn, wantEmails: []scimwire.Email{{Value: annEmail, Primary: true}},
		},
		{name: "no email", row: store.SCIMUserRow{ID: userA, Name: nameAnn}, wantDisplay: nameAnn},
		{
			name: "no name", row: store.SCIMUserRow{ID: userA, Email: annEmail},
			wantEmails: []scimwire.Email{{Value: annEmail, Primary: true}},
		},
		{name: "neither", row: store.SCIMUserRow{ID: userA}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.store.users[userA] = tt.row
			h.claim(claimOf(store.SCIMUser, userA))

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			sent, isUser := h.client.requests[len(h.client.requests)-1].resource.(scimwire.User)
			if !isUser || sent.UserName != userA || sent.ExternalID != userA || sent.DisplayName != tt.wantDisplay ||
				!slices.Equal(sent.Emails, tt.wantEmails) {
				t.Errorf("sent %+v, want userName and externalId %s, display %q and emails %v", sent, userA,
					tt.wantDisplay, tt.wantEmails)
			}
		})
	}
}

// TestUserIsReplaced: once the row has the remote id the send is one replace, which keeps the id. A revoked user is
// sent inactive and never deleted.
func TestUserIsReplaced(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: nameAnn, Email: "", Revoked: true}
	h.client.on(opReplace, accepted(200, ""))
	h.claim(store.SCIMClaim{Kind: store.SCIMUser, EntityID: userA, RemoteID: remoteA, DirtyAt: 7})

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if got := h.client.ops(); !slices.Equal(got, []string{opReplace}) || h.client.requests[0].id != remoteA {
		t.Fatalf("operations = %v for %+v, want one replace of remote-a", got, h.client.requests)
	}

	replaced, _ := h.client.requests[0].resource.(scimwire.User)
	if replaced.UserName != userA || replaced.Active || len(replaced.Emails) != 0 {
		t.Errorf("replaced %+v, want the id as userName, inactive, no emails", replaced)
	}

	if len(h.store.completed) != 1 || h.store.completed[0].remote != remoteA {
		t.Errorf("completed = %v, want it kept as remote-a", h.store.completed)
	}
}

// TestACreateIsAdoptedWhenTheReceiverAlreadyHasIt covers every way a create finds the resource already there.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestACreateIsAdoptedWhenTheReceiverAlreadyHasIt(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		script     func(*fakeClient)
		wantOps    []string
		wantRemote string
		wantFailed bool
		wantStatus int
	}{
		"the lookup finds it": {
			script:  func(c *fakeClient) { c.on(opFind, accepted(200, "found-1")).on(opReplace, accepted(200, "")) },
			wantOps: []string{opFind, opReplace}, wantRemote: "found-1", wantStatus: 200,
		},
		"the create conflicts and the lookup then finds it": {
			script: func(c *fakeClient) {
				c.on(opFind, accepted(200, ""), accepted(200, "found-2")).on(opCreate, outcome(scimwire.Conflict, 409)).
					on(opReplace, accepted(200, ""))
			},
			wantOps: []string{opFind, opCreate, opFind, opReplace}, wantRemote: "found-2", wantStatus: 200,
		},
		"the create conflicts and the lookup finds nothing": {
			script: func(c *fakeClient) {
				c.on(opFind, accepted(200, "")).on(opCreate, outcome(scimwire.Conflict, 409))
			},
			wantOps: []string{opFind, opCreate, opFind}, wantFailed: true, wantStatus: 200,
		},
		"the create conflicts and the lookup fails": {
			script: func(c *fakeClient) {
				c.on(opFind, accepted(200, ""), outcome(scimwire.Retry, 503)).on(opCreate, outcome(scimwire.Conflict, 409))
			},
			wantOps: []string{opFind, opCreate, opFind}, wantFailed: true, wantStatus: 503,
		},
		"the create succeeds without saying the id and the lookup finds it": {
			script: func(c *fakeClient) {
				c.on(opFind, accepted(200, ""), accepted(200, "found-3")).on(opCreate, created(""))
			},
			wantOps: []string{opFind, opCreate, opFind}, wantRemote: "found-3", wantStatus: 201,
		},
		"the create succeeds without saying the id and the lookup finds nothing": {
			script: func(c *fakeClient) {
				c.on(opFind, accepted(200, "")).on(opCreate, created(""))
			},
			wantOps: []string{opFind, opCreate, opFind}, wantFailed: true, wantStatus: 201,
		},
		"the create succeeds without saying the id and the lookup fails": {
			script: func(c *fakeClient) {
				c.on(opFind, accepted(200, ""), outcome(scimwire.Retry, 502)).on(opCreate, created(""))
			},
			wantOps: []string{opFind, opCreate, opFind}, wantFailed: true, wantStatus: 201,
		},
		"the first lookup fails": {
			script:  func(c *fakeClient) { c.on(opFind, outcome(scimwire.Retry, 500)) },
			wantOps: []string{opFind}, wantFailed: true, wantStatus: 500,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: nameAnn, Email: annEmail}
			tt.script(h.client)
			h.claim(claimOf(store.SCIMUser, userA))

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if got := h.client.ops(); !slices.Equal(got, tt.wantOps) {
				t.Errorf("operations = %v, want %v", got, tt.wantOps)
			}

			switch {
			case tt.wantFailed:
				if len(h.store.failed) != 1 || len(h.store.completed) != 0 {
					t.Errorf("failed = %v, completed = %v, want a single failure", h.store.failed, h.store.completed)
				} else if h.store.failed[0].status != tt.wantStatus {
					t.Errorf("recorded status %d, want %d", h.store.failed[0].status, tt.wantStatus)
				}
			case len(h.store.completed) != 1 || h.store.completed[0].remote != tt.wantRemote:
				t.Errorf("completed = %v, want remote %q", h.store.completed, tt.wantRemote)
			}
		})
	}
}

// TestAGoneAnswerIsHandledAsLost: a 404 on a replace clears the remote id and creates the resource again; when even
// the create is answered "gone", the row forgets its remote id and is tried again later, rather than looping or
// failing for good.
func TestAGoneAnswerIsHandledAsLost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		claim         store.SCIMClaim
		script        func(*fakeClient)
		wantOps       []string
		wantRemote    string
		wantForgotten bool
	}{
		{
			name:  "a replace of a lost resource creates it again",
			claim: store.SCIMClaim{Kind: store.SCIMUser, EntityID: userA, RemoteID: "remote-old", DirtyAt: 7},
			script: func(c *fakeClient) {
				c.on(opReplace, outcome(scimwire.Gone, 404)).on(opFind, accepted(200, "")).on(opCreate, created("remote-new"))
			},
			wantOps: []string{opReplace, opFind, opCreate}, wantRemote: "remote-new",
		},
		{
			name:  "a create answered gone forgets the id",
			claim: claimOf(store.SCIMUser, userA),
			script: func(c *fakeClient) {
				c.on(opFind, accepted(200, "")).on(opCreate, outcome(scimwire.Gone, 404))
			},
			wantOps: []string{opFind, opCreate}, wantForgotten: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: nameAnn, Email: annEmail}
			tt.script(h.client)
			h.claim(tt.claim)

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if got := h.client.ops(); !slices.Equal(got, tt.wantOps) {
				t.Errorf("operations = %v, want %v", got, tt.wantOps)
			}

			if tt.wantForgotten {
				if len(h.store.forgotten) != 1 || len(h.store.completed) != 0 || len(h.store.failed) != 0 {
					t.Errorf("forgotten %v, completed %v, failed %v, want only the id forgotten", h.store.forgotten,
						h.store.completed, h.store.failed)
				}

				return
			}

			if len(h.store.completed) != 1 || h.store.completed[0].remote != tt.wantRemote {
				t.Errorf("completed = %v, want remote %q", h.store.completed, tt.wantRemote)
			}
		})
	}
}

// TestGroupIsSentWithItsMembers: a group names its members by the receiver's ids, with its administrators among
// them, and carries a sandbox's expiry.
//
//nolint:cyclop // each condition is a field of what was sent, which is the point of the test
func TestGroupIsSentWithItsMembers(t *testing.T) {
	t.Parallel()

	expires := at().Add(24 * time.Hour).Unix()

	h := newHarness(t)
	h.store.groups[orgA] = store.SCIMGroupRow{
		ID: orgA, Kind: store.OrgKindSandbox, Name: "Box", Expires: &expires, Members: []store.SCIMMember{
			{UserID: userA, RemoteID: "ra", Name: nameAnn, Admin: true}, {UserID: userB, RemoteID: "rb", Name: "Bob"},
		},
	}
	h.client.on(opFind, accepted(200, "")).on(opCreate, created("rg"))
	h.claim(claimOf(store.SCIMGroup, orgA))

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	group, isGroup := h.client.requests[1].resource.(scimwire.Group)
	if !isGroup || group.ExternalID != orgA || group.DisplayName != "Box" || len(group.Members) != 2 ||
		group.Members[0].Value != "ra" || group.Members[1].Value != "rb" {
		t.Fatalf("sent %+v, want the group naming its members by the receiver's ids", group)
	}

	if ext := group.Extension; ext.Kind != scimwire.KindSandbox || !slices.Equal(ext.Admins, []string{"ra"}) ||
		ext.ExpiresAt != time.Unix(expires, 0).UTC().Format(time.RFC3339) {
		t.Errorf("extension = %+v, want a sandbox administered by ra that expires", ext)
	}

	if len(h.store.completed) != 1 || h.store.completed[0].remote != "rg" {
		t.Errorf("completed = %v", h.store.completed)
	}
}

func TestAnEmptyStandardGroupIsSentWithNoMembers(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.groups[orgA] = store.SCIMGroupRow{ID: orgA, Kind: store.OrgKindStandard, Name: "Acme"}
	h.client.on(opFind, accepted(200, "")).on(opCreate, created("rg"))
	h.claim(claimOf(store.SCIMGroup, orgA))

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	group, _ := h.client.requests[1].resource.(scimwire.Group)
	if group.Extension.Kind != scimwire.KindStandard || group.Extension.ExpiresAt != "" || len(group.Members) != 0 {
		t.Errorf("sent %+v, want a standard group with no members and no expiry", group)
	}
}

// TestARowWaitsForWhatItNames: a group is not sent until every member has a remote id, nor an agent until its owner
// has one; the row waits, naming what it needs, and the wait is not counted as a failure.
func TestARowWaitsForWhatItNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		seed  func(*harness)
		claim store.SCIMClaim
		named string
	}{
		{
			name: "a group whose member has no remote id",
			seed: func(h *harness) {
				members := []store.SCIMMember{
					{UserID: userA, RemoteID: "ra", Name: nameAnn, Admin: true}, {UserID: userB, RemoteID: "", Name: "Bob"},
				}
				h.store.groups[orgA] = store.SCIMGroupRow{ID: orgA, Kind: store.OrgKindStandard, Name: "Acme", Members: members}
			},
			claim: claimOf(store.SCIMGroup, orgA), named: "member " + userB,
		},
		{
			name: "an agent whose owner has no remote id",
			seed: func(h *harness) {
				h.store.agents[agentA] = store.SCIMAgentRow{ID: agentA, Name: "bot", Owner: userA, OwnerRemoteID: ""}
			},
			claim: claimOf(store.SCIMAgent, agentA), named: "owner " + userA,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			tt.seed(h)
			h.claim(tt.claim)

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			waited := len(h.store.deferred) == 1 && strings.Contains(h.store.deferred[0], tt.named)
			if len(h.client.requests) != 0 || !waited {
				t.Errorf("requests %v, deferred %v, want nothing sent and one wait naming %q", h.client.requests,
					h.store.deferred, tt.named)
			}

			if len(h.store.failed) != 0 {
				t.Errorf("a wait was counted as a failure: %v", h.store.failed)
			}
		})
	}
}

// TestAgentIsSentWithItsOwner: an agent names its owner by the receiver's id and carries its labels; revoked, it is
// sent inactive and never deleted.
func TestAgentIsSentWithItsOwner(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.agents[agentA] = store.SCIMAgentRow{
		ID: agentA, Name: "bot", Owner: userA, OwnerRemoteID: "ra", Labels: []string{"a", "b"}, Revoked: true,
	}
	h.client.on(opFind, accepted(200, "")).on(opCreate, created("rag"))
	h.claim(claimOf(store.SCIMAgent, agentA))

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	agent, _ := h.client.requests[1].resource.(scimwire.Agent)
	labelled := slices.Equal(agent.Labels, []string{"a", "b"})
	if agent.Owner != "ra" || agent.Active || !labelled || agent.ExternalID != agentA {
		t.Errorf("sent %+v, want the owner's remote id, labels, and inactive", agent)
	}

	if slices.Contains(h.client.ops(), opDelete) {
		t.Error("a revoked agent was deleted")
	}
}

// TestDeletedRowsAreDeleted: a deleted row is deleted on the receiver, and a 404 there is success; one the receiver
// never had is simply dropped; a failure is recorded and the row kept.
//
//nolint:funlen,cyclop // the case table is the test; splitting it would only scatter the cases
func TestDeletedRowsAreDeleted(t *testing.T) {
	t.Parallel()

	deleted := func(kind, id, remote string) store.SCIMClaim {
		return store.SCIMClaim{Kind: kind, EntityID: id, RemoteID: remote, Deleted: true, DirtyAt: 7}
	}

	tests := map[string]struct {
		claim        store.SCIMClaim
		answer       scimwire.Response
		storeFails   string
		wantKind     scimwire.Kind
		wantDelete   bool
		wantFinished bool
		wantDropped  bool
		wantFailed   bool
		wantErr      bool
	}{
		"a group the receiver has": {
			claim: deleted(store.SCIMGroup, orgA, "rg"), answer: accepted(204, ""), wantKind: scimwire.Groups,
			wantDelete: true, wantFinished: true,
		},
		"an agent the receiver has": {
			claim: deleted(store.SCIMAgent, agentA, "ra"), answer: accepted(204, ""), wantKind: scimwire.Agents,
			wantDelete: true, wantFinished: true,
		},
		"a user the receiver has": {
			claim: deleted(store.SCIMUser, userA, "ru"), answer: accepted(204, ""), wantKind: scimwire.Users,
			wantDelete: true, wantFinished: true,
		},
		"a resource the receiver has already lost": {
			claim: deleted(store.SCIMGroup, orgA, "rg"), answer: outcome(scimwire.Gone, 404), wantKind: scimwire.Groups,
			wantDelete: true, wantFinished: true,
		},
		"a resource the receiver never had": {
			claim: deleted(store.SCIMGroup, orgA, ""), wantDropped: true,
		},
		"a receiver that is down": {
			claim: deleted(store.SCIMGroup, orgA, "rg"), answer: outcome(scimwire.Retry, 503), wantKind: scimwire.Groups,
			wantDelete: true, wantFailed: true,
		},
		"a receiver that refuses": {
			claim: deleted(store.SCIMGroup, orgA, "rg"), answer: outcome(scimwire.Permanent, 403), wantKind: scimwire.Groups,
			wantDelete: true, wantFailed: true,
		},
		"an outbox that cannot finish the row": {
			claim: deleted(store.SCIMGroup, orgA, "rg"), answer: accepted(204, ""), storeFails: "finish",
			wantKind: scimwire.Groups, wantDelete: true, wantFinished: true, wantErr: true,
		},
		"an outbox that cannot drop the row": {
			claim: deleted(store.SCIMGroup, orgA, ""), storeFails: "drop", wantDropped: true, wantErr: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.client.on(opDelete, tt.answer)
			h.store.fail[tt.storeFails] = tt.storeFails != ""
			h.claim(tt.claim)

			err := h.jobs.Drain(t.Context())
			if (err != nil) != tt.wantErr {
				t.Errorf("Drain = %v, want error = %v", err, tt.wantErr)
			}

			if deleted := slices.Contains(h.client.ops(), opDelete); deleted != tt.wantDelete {
				t.Errorf("operations = %v, want a delete = %v", h.client.ops(), tt.wantDelete)
			}

			if tt.wantDelete && (h.client.requests[0].kind != tt.wantKind || h.client.requests[0].id != tt.claim.RemoteID) {
				t.Errorf("delete = %+v, want %s %s", h.client.requests[0], tt.wantKind, tt.claim.RemoteID)
			}

			if finished := len(h.store.finished) == 1; finished != tt.wantFinished {
				t.Errorf("finished = %v, want %v", h.store.finished, tt.wantFinished)
			}

			if dropped := len(h.store.dropped) == 1; dropped != tt.wantDropped {
				t.Errorf("dropped = %v, want %v", h.store.dropped, tt.wantDropped)
			}

			if failed := len(h.store.failed) == 1; failed != tt.wantFailed {
				t.Errorf("failed = %v, want %v", h.store.failed, tt.wantFailed)
			}

			// A deleted row never reads the entity: it is already gone.
			readsAnEntity := func(c string) bool { return c == callUser || c == "group" || c == "agent" }
			if slices.ContainsFunc(h.store.calls, readsAnEntity) {
				t.Errorf("a deleted row read an entity: %v", h.store.calls)
			}
		})
	}
}

// TestFailuresAreBackedOff: a retry waits the longer of the receiver's ask and the row's backoff, which doubles per
// attempt with jitter and is capped; a permanent refusal and a row out of attempts are parked; and no failure
// logs the token.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestFailuresAreBackedOff(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		response scimwire.Response
		attempts int64
		jitter   float64
		wantWait time.Duration
		parked   bool
	}{
		"the first failure": {
			response: outcome(scimwire.Retry, 500), attempts: 0, wantWait: scim.BaseBackoff,
		},
		"the second failure waits twice as long": {
			response: outcome(scimwire.Retry, 500), attempts: 1, wantWait: scim.BaseBackoff * 2,
		},
		"jitter lengthens the wait by up to a quarter": {
			response: outcome(scimwire.Retry, 500), attempts: 0, jitter: 0.5,
			wantWait: scim.BaseBackoff + scim.BaseBackoff/8,
		},
		"the wait is capped": {
			response: outcome(scimwire.Retry, 500), attempts: scim.MaxAttempts - 2, wantWait: scim.MaxBackoff,
		},
		"a receiver that asks for longer is obeyed": {
			response: scimwire.Response{
				Outcome: scimwire.Retry, Status: 429, RetryAfter: time.Hour, Err: errReason,
			}, attempts: 0, wantWait: time.Hour,
		},
		"a receiver that asks for less than the backoff is not": {
			response: scimwire.Response{
				Outcome: scimwire.Retry, Status: 429, RetryAfter: time.Second, Err: errReason,
			}, attempts: 1, wantWait: scim.BaseBackoff * 2,
		},
		"a transport failure has no status": {
			response: scimwire.Response{Outcome: scimwire.Retry, Err: errWire}, attempts: 0,
			wantWait: scim.BaseBackoff,
		},
		"a refusal is parked": {
			response: outcome(scimwire.Permanent, 400), attempts: 0, parked: true,
		},
		"the last attempt is parked": {
			response: outcome(scimwire.Retry, 500), attempts: scim.MaxAttempts - 1, parked: true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.jitter = tt.jitter
			h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: nameAnn}
			h.client.on(opFind, tt.response)
			claim := claimOf(store.SCIMUser, userA)
			claim.Attempts = tt.attempts
			h.claim(claim)

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if len(h.store.failed) != 1 {
				t.Fatalf("failed = %v, want one failure recorded", h.store.failed)
			}

			got := h.store.failed[0]
			if got.status != tt.response.Status {
				t.Errorf("status = %d, want %d", got.status, tt.response.Status)
			}

			if tt.parked {
				if got.next.Sub(at()) != scim.Parked {
					t.Errorf("next attempt in %v, want parked for %v", got.next.Sub(at()), scim.Parked)
				}
			} else if got.next.Sub(at()) != tt.wantWait {
				t.Errorf("next attempt in %v, want %v", got.next.Sub(at()), tt.wantWait)
			}

			if !strings.Contains(h.logText(), "receiver "+receiverID) || strings.Contains(h.logText(), signedPrefix) {
				t.Errorf("log = %q, want it to name the receiver and never the token", h.logText())
			}
		})
	}
}

// TestTheFailureTextRecorded: a failure whose response carries no error records no text, and a long one is cut on a
// character boundary within the bound the column holds.
func TestTheFailureTextRecorded(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		response scimwire.Response
		check    func(string) bool
	}{
		{
			name:     "no error records no text",
			response: scimwire.Response{Outcome: scimwire.Retry, Status: 502},
			check:    func(message string) bool { return message == "" },
		},
		{
			// One ASCII byte first, so the cut falls inside a two-byte character.
			name: "a long error is cut on a character boundary",
			response: scimwire.Response{
				Outcome: scimwire.Retry, Status: 500, Err: fmt.Errorf("x%s: %w", strings.Repeat("é", 400), errReason),
			},
			check: func(message string) bool {
				return len(message) <= store.MaxSCIMErrorBytes-1 && utf8.ValidString(message) && strings.HasSuffix(message, "é")
			},
		},
		{
			name:     "a short error is kept whole",
			response: scimwire.Response{Outcome: scimwire.Retry, Status: 500, Err: errReason},
			check:    func(message string) bool { return message == errReason.Error() },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.store.users[userA] = store.SCIMUserRow{ID: userA}
			h.client.on(opFind, tt.response)
			h.claim(claimOf(store.SCIMUser, userA))

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if len(h.store.failed) != 1 || !tt.check(h.store.failed[0].message) {
				t.Errorf("failed = %v, want one whose text passes the check", h.store.failed)
			}
		})
	}
}

// TestRowsAreSentInTheOrderTheStoreGivesThem and a failing row does not stop the rest of the batch.
func TestAFailedRowDoesNotStopTheBatch(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.users[userA] = store.SCIMUserRow{ID: userA, Name: "A"}
	h.store.users[userB] = store.SCIMUserRow{ID: userB, Name: "B"}
	h.client.on(opFind, outcome(scimwire.Permanent, 400), accepted(200, "")).on(opCreate, created("rb"))
	h.claim(claimOf(store.SCIMUser, userA), claimOf(store.SCIMUser, userB))

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if len(h.store.failed) != 1 || len(h.store.completed) != 1 || h.store.completed[0].entity != userB {
		t.Errorf("failed %v, completed %v, want the first parked and the second sent", h.store.failed, h.store.completed)
	}
}

// TestAnEntityThatIsGoneIsDone: a row whose entity the database no longer holds has nothing to say, and is
// completed without a request.
func TestAnEntityThatIsGoneIsDone(t *testing.T) {
	t.Parallel()

	for _, kind := range []string{store.SCIMUser, store.SCIMGroup, store.SCIMAgent} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.claim(claimOf(kind, userA))

			err := h.jobs.Drain(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			if len(h.client.requests) != 0 || len(h.store.completed) != 1 {
				t.Errorf("requests %v, completed %v, want the row completed with nothing sent", h.client.requests,
					h.store.completed)
			}
		})
	}
}

// TestTheOutboxFailingStopsTheReceiver: a store error while reading an entity or writing the outcome fails the
// receiver, which is logged; the next drain retries what was leased.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestTheOutboxFailingStopsTheReceiver(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		claim store.SCIMClaim
		fail  string
		setup func(*harness)
	}{
		"reading a user":   {claim: claimOf(store.SCIMUser, userA), fail: "user"},
		"reading a group":  {claim: claimOf(store.SCIMGroup, orgA), fail: "group"},
		"reading an agent": {claim: claimOf(store.SCIMAgent, agentA), fail: "agent"},
		"completing a row": {
			claim: claimOf(store.SCIMUser, userA), fail: "complete",
			setup: func(h *harness) {
				h.store.users[userA] = store.SCIMUserRow{ID: userA}
				h.client.on(opFind, accepted(200, "")).on(opCreate, created("r"))
			},
		},
		"failing a row": {
			claim: claimOf(store.SCIMUser, userA), fail: "fail",
			setup: func(h *harness) {
				h.store.users[userA] = store.SCIMUserRow{ID: userA}
				h.client.on(opFind, outcome(scimwire.Retry, 500))
			},
		},
		"forgetting a row": {
			claim: claimOf(store.SCIMUser, userA), fail: "forget",
			setup: func(h *harness) {
				h.store.users[userA] = store.SCIMUserRow{ID: userA}
				h.client.on(opFind, accepted(200, "")).on(opCreate, outcome(scimwire.Gone, 404))
			},
		},
		"deferring a row": {
			claim: claimOf(store.SCIMAgent, agentA), fail: "defer",
			setup: func(h *harness) { h.store.agents[agentA] = store.SCIMAgentRow{ID: agentA, Owner: userA} },
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t)
			h.store.fail[tt.fail] = true

			if tt.setup != nil {
				tt.setup(h)
			}

			h.claim(tt.claim, claimOf(store.SCIMUser, userB))

			err := h.jobs.Drain(t.Context())
			if !errors.Is(err, scim.ErrReceiverFailed) {
				t.Errorf("Drain = %v, want ErrReceiverFailed", err)
			}

			if !strings.Contains(h.logText(), errStore.Error()) {
				t.Errorf("log = %q, want the cause", h.logText())
			}

			if slices.Contains(h.store.calls[len(h.store.calls)-1:], "user") && tt.fail != "user" {
				t.Errorf("the batch went on after the outbox failed: %v", h.store.calls)
			}
		})
	}
}

// TestEveryRequestCarriesTheReceiversBaseAndToken: every request carries the receiver's base and a token made for it.
func TestEveryRequestCarriesTheReceiversBaseAndToken(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.store.users[userA] = store.SCIMUserRow{ID: userA}
	h.client.on(opFind, accepted(200, "")).on(opCreate, created("r"))
	h.claim(claimOf(store.SCIMUser, userA),
		store.SCIMClaim{Kind: store.SCIMGroup, EntityID: orgA, RemoteID: "rg", Deleted: true, DirtyAt: 1})

	err := h.jobs.Drain(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if len(h.client.requests) < 3 {
		t.Fatalf("requests = %v", h.client.requests)
	}

	for _, req := range h.client.requests {
		if req.base != baseURL || !strings.HasPrefix(req.bearer, signedPrefix) ||
			!strings.Contains(req.bearer, `"aud":"`+audience+`"`) {
			t.Errorf("%s went to %q with %q", req.op, req.base, req.bearer)
		}
	}
}
