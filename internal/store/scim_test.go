package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	agentKeyID          = "key-1"
	markStatementPrefix = "INSERT INTO scim_sync"
	scimDescription     = "outbound provisioning is temporarily unavailable"
)

// The operations that change a user, an organization or an agent: every one carries the statement that tells the
// outbox. A new one is added to mutationCalls or the outbox silently misses it, and only a reconcile repairs that.
const (
	opCreateAccount    = "CreateAccount"
	opUpdateProfile    = "UpdateProfile"
	opRevokeUser       = "RevokeUser"
	opRevokeMember     = "RevokeMember"
	opSetMemberAdmin   = "SetMemberAdmin"
	opCreateSandbox    = "CreateSandbox"
	opRenameOrg        = "RenameOrg"
	opDeleteSandbox    = "DeleteSandbox"
	opCreateAgent      = "CreateAgent"
	opCreateAgentGrant = "CreateAgentGrant"
	opPatchAgent       = "PatchAgent"
	opRevokeAgent      = "RevokeAgent"
)

func mutationCalls(t *testing.T) map[string]func(*store.Store) {
	t.Helper()

	ctx := context.Background()
	id := mustUserID(t, orgTestID)
	name := mustAgentName(t, "bot")
	profile := mustName(t, "Ann")

	return map[string]func(*store.Store){
		opCreateAccount: func(s *store.Store) { _ = s.CreateAccount(ctx, newAccount(t, nil)) },
		opUpdateProfile: func(s *store.Store) {
			_, _ = s.UpdateProfile(ctx, userID1, store.ProfilePatch{Name: &profile}, now, anEvent(store.EventProfileUpdate))
		},
		opRevokeUser: func(s *store.Store) {
			_, _ = s.RevokeUser(ctx, mustUserID(t, userID2), callerReaching(userID1, true), now, userRevokeEvent)
		},
		opRevokeMember: func(s *store.Store) {
			_, _ = s.RevokeMember(ctx, mustUserID(t, targetID), sessionActor, now, anEvent(store.EventUserRevoke))
		},
		opSetMemberAdmin: func(s *store.Store) {
			_, _ = s.SetMemberAdmin(ctx, mustUserID(t, targetID), true, sessionActor, now, anEvent(store.EventMemberUpdate))
		},
		opCreateSandbox: func(s *store.Store) { _, _ = createCall(t)(s) },
		opRenameOrg: func(s *store.Store) {
			_, _ = s.RenameOrg(ctx, id, orgNameOf(t, "New"), sessionActor, now)
		},
		opDeleteSandbox: func(s *store.Store) {
			_, _ = s.DeleteSandbox(ctx, id, sessionActor, now, anEvent(store.EventOrgDelete))
		},
		opCreateAgent: func(s *store.Store) {
			_, _ = s.CreateAgent(ctx, store.NewAgent{
				ID: agentTarget, Owner: agentOwner, Name: name, Scopes: issuedOf(), KeyScope: issuedOf(), MaxActive: 25,
				KeyID: agentKeyID, KeyHash: hashOf(1), KeyExpiresAt: now, CreatedAt: now, Audit: agentCreateEvent,
			})
		},
		opCreateAgentGrant: func(s *store.Store) { _ = s.CreateAgentGrant(ctx, agentGrantCases(t)[1].grant) },
		opPatchAgent: func(s *store.Store) {
			_, _ = s.PatchAgent(ctx, agentOwner, mustAgentID(t), store.AgentPatch{
				Name: &name, Labels: mustAgentLabelPatch(t, nil, nil), MaxLabels: input.MaxLabelsPerAgent,
			}, now, anEvent(store.EventAgentUpdate))
		},
		opRevokeAgent: func(s *store.Store) {
			_, _ = s.RevokeAgent(ctx, agentOwner, mustAgentID(t), now, agentRevokeEvent)
		},
	}
}

// TestEveryMutationMarksTheOutbox: each write that changes a user, an organization or an agent carries exactly one
// statement that tells the outbox, so a receiver hears of it.
func TestEveryMutationMarksTheOutbox(t *testing.T) {
	t.Parallel()

	for operation, call := range mutationCalls(t) {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()

			fake := newFake(failing(errStopRecording))
			call(fake.store())

			if len(fake.calls) != 1 {
				t.Fatalf("exec called %d times, want one batch", len(fake.calls))
			}

			marks := 0

			for _, statement := range fake.calls[0] {
				if strings.HasPrefix(strings.TrimSpace(statement.Query), markStatementPrefix) {
					marks++
				}
			}

			if marks != 1 {
				t.Errorf("the batch has %d statements that tell the outbox, want one", marks)
			}
		})
	}
}

func TestSCIMReadFailures(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	reads := map[string]struct {
		statements int
		call       func(*store.Store) error
	}{
		"the receivers": {1, func(s *store.Store) error { return lastErr(s.SCIMReceivers(ctx)) }},
		"a user":        {1, func(s *store.Store) error { return lastErr2(s.SCIMUser(ctx, userID1)) }},
		"an agent":      {1, func(s *store.Store) error { return lastErr2(s.SCIMAgent(ctx, userID1, userID2)) }},
		"a group":       {2, func(s *store.Store) error { return lastErr2(s.SCIMGroup(ctx, userID1, userID2)) }},
	}

	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			runFailures(t, read.statements, store.CodeSCIMReadFailed, store.CodeSCIMReadRejected, scimDescription,
				read.call)
		})
	}
}

func TestSCIMWriteFailures(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	claim := store.SCIMClaim{Kind: store.SCIMUser, EntityID: userID1, RemoteID: "r", DirtyAt: 1}

	writes := map[string]func(*store.Store) error{
		"claim":     func(s *store.Store) error { return lastErr(s.ClaimSCIM(ctx, userID1, now, time.Minute, 1)) },
		"complete":  func(s *store.Store) error { return lastErr(s.CompleteSCIM(ctx, userID2, claim, "r", 200, now)) },
		"fail":      func(s *store.Store) error { return passErr(s.FailSCIM(ctx, userID2, claim, now, 500, "x")) },
		"defer":     func(s *store.Store) error { return passErr(s.DeferSCIM(ctx, userID2, claim, now, "x")) },
		"forget":    func(s *store.Store) error { return passErr(s.ForgetRemoteSCIM(ctx, userID2, claim)) },
		opDrop:      func(s *store.Store) error { return lastErr(s.DropSCIM(ctx, userID2, claim)) },
		opFinish:    func(s *store.Store) error { return lastErr(s.FinishDeletedSCIM(ctx, userID2, claim)) },
		"reconcile": func(s *store.Store) error { return lastErr(s.ReconcileSCIM(ctx, now)) },
	}

	for name, call := range writes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			runFailures(t, 1, store.CodeSCIMWriteFailed, store.CodeSCIMWriteRejected, scimDescription, call)
		})
	}
}

// TestSCIMDecodingDefects: a row of the wrong shape is a defect, never an absent thing.

func TestSCIMDecodingDefects(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	user := row("u", "n", "e", int64(0))
	group := row("g", "standard", "n", nil)

	tests := map[string]struct {
		results []store.Result
		call    func(*store.Store) error
	}{
		"a receiver with a column too few": {
			results: []store.Result{{Rows: [][]any{row("id")}}},
			call:    func(s *store.Store) error { return lastErr(s.SCIMReceivers(ctx)) },
		},
		"a claim with a column too few": {
			results: []store.Result{{Rows: [][]any{row("user")}}},
			call:    func(s *store.Store) error { return lastErr(s.ClaimSCIM(ctx, userID1, now, time.Minute, 1)) },
		},
		"a user with the wrong type": {
			results: []store.Result{{Rows: [][]any{row(int64(1), "n", "e", int64(0))}}},
			call:    func(s *store.Store) error { return lastErr2(s.SCIMUser(ctx, userID1)) },
		},
		"two users": {
			results: []store.Result{{Rows: [][]any{user, user}}},
			call:    func(s *store.Store) error { return lastErr2(s.SCIMUser(ctx, userID1)) },
		},
		"a group with the wrong type": {
			results: []store.Result{{Rows: [][]any{row(int64(1), "standard", "n", nil)}}, {}},
			call:    func(s *store.Store) error { return lastErr2(s.SCIMGroup(ctx, userID1, userID2)) },
		},
		"a member with a column too few": {
			results: []store.Result{{Rows: [][]any{group}}, {Rows: [][]any{row("u")}}},
			call:    func(s *store.Store) error { return lastErr2(s.SCIMGroup(ctx, userID1, userID2)) },
		},
		"an agent with broken labels": {
			results: []store.Result{{Rows: [][]any{row("a", "n", int64(0), "not json", "o", "")}}},
			call:    func(s *store.Store) error { return lastErr2(s.SCIMAgent(ctx, userID1, userID2)) },
		},
		"a write that changed two rows of one": {
			results: []store.Result{{Changes: 2}},
			call: func(s *store.Store) error {
				return lastErr(s.DropSCIM(ctx, userID2, store.SCIMClaim{Kind: store.SCIMUser, EntityID: userID1}))
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(outcome{results: test.results, err: nil})

			err := test.call(fake.store())
			if err == nil {
				t.Fatal("a defective result was accepted")
			}
		})
	}
}
