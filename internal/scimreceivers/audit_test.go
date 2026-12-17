package scimreceivers_test

import (
	"net/http"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// TestEveryWriteIsAudited: the event a write hands the store is of the route's own type, is in the administrator's
// own history, names the receiver it acted on, the credential it was made with and the approval that authorised it,
// so "what did this administrator do to whom the platform tells" is answerable from the log.
func TestEveryWriteIsAudited(t *testing.T) {
	t.Parallel()

	create := jsonBody(memberDescription, memberBaseURL)

	tests := []struct {
		name         string
		method       string
		target       string
		body         string
		wantType     string
		wantTargetID string
	}{
		{opCreate, http.MethodPost, collection, create, store.EventSCIMReceiverAdd, newReceiverID},
		{opRemove, http.MethodDelete, itemPath, "", store.EventSCIMReceiverRemove, receiverID},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			programmed(rg)

			rec := rg.as(rg.signIn(adminID, roleAdmin), tt.method, tt.target, tt.body)
			if rec.Code >= http.StatusBadRequest {
				t.Fatalf("response = %d %s", rec.Code, rec.Body.String())
			}

			calls := rg.store.callsOf()
			if len(calls) != 1 {
				t.Fatalf("store calls = %d, want 1", len(calls))
			}

			wantEventOf(t, rg, calls[0].audit, tt.wantType, tt.wantTargetID)
		})
	}
}

// wantEventOf holds the audit event a write was given: of the route's own type, in the administrator's own history,
// naming the receiver, the credential it was made with (a session, whose id is the secret's and never a token) and
// the approval that was used up for exactly this request.
func wantEventOf(t *testing.T, rg *rig, got store.Audit, wantType, wantTarget string) {
	t.Helper()

	// The credential is the session the request was made with, and its id is the secret's, never a token.
	want := store.Audit{
		Type: wantType, UserID: adminID, TargetID: wantTarget, CredentialKind: auth.KindSession,
		SecretID: got.SecretID, ApprovalID: approvalID, Client: got.Client,
	}

	if got != want || got.SecretID == "" {
		t.Errorf("event = %+v, want %+v", got, want)
	}

	if len(rg.approvals.redeemed) != 1 || rg.approvals.redeemed[0].ID != approvalID {
		t.Errorf("redeemed = %+v, want the approval %s used once", rg.approvals.redeemed, approvalID)
	}
}

// TestReadsAreNotAudited: the log grows with what administrators change, not with what they look at.
func TestReadsAreNotAudited(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ name, target string }{{opList, collection}, {opGet, itemPath}} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			programmed(rg)

			rec := rg.as(rg.signIn(adminID, roleAdmin), http.MethodGet, tt.target, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("response = %d %s", rec.Code, rec.Body.String())
			}

			wantNoApprovals(t, rg)
		})
	}
}
