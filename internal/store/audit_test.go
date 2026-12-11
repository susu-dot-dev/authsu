package store_test

import (
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// TestEventTypesFitTheirColumn: the schema has no CHECK on the set of event types, so Go owns the set;
// each type must be a plain, distinct, non-empty name that fits the column.
func TestEventTypesFitTheirColumn(t *testing.T) {
	t.Parallel()

	types := []string{
		store.EventSessionCreate, store.EventSessionRevoke, store.EventAccountRegister, store.EventPasskeyAdd,
		store.EventGrantCreate, store.EventCodeExchange, store.EventGrantRevoke, store.EventTokenRevoke,
		store.EventKeyCreate, store.EventKeyRevoke, store.EventAgentCreate, store.EventAgentRevoke,
		store.EventInvitationAdd, store.EventInvitationEdit, store.EventInvitationEnd, store.EventUserRevoke,
		store.EventApprovalCreate, store.EventApprovalApprove, store.EventApprovalReject, store.EventApprovalUse,
		store.EventMemberUpdate, store.EventOrgDelete, store.EventKeyUpdate, store.EventAgentUpdate,
		store.EventRecoveryCreate, store.EventAccountRecover,
	}

	seen := map[string]bool{}

	for _, kind := range types {
		if kind == "" || len(kind) > input.MaxEventTypeBytes || strings.ContainsAny(kind, " \x00\n") {
			t.Errorf("event type %q is empty, too long or not a plain name", kind)
		}

		if seen[kind] {
			t.Errorf("event type %q is declared twice", kind)
		}

		seen[kind] = true
	}
}

// TestAuditSettersChangeOnlyWhatTheyName: each setter returns a changed copy and leaves the original alone, and
// For records the caller as the actor only when the event moves to someone else's history.
func TestAuditSettersChangeOnlyWhatTheyName(t *testing.T) {
	t.Parallel()

	const caller, other, target = "caller-1", "other-1", "target-1"

	base := store.Audit{Type: store.EventKeyRevoke, UserID: caller}

	tests := []struct {
		name   string
		change func(store.Audit) store.Audit
		want   store.Audit
	}{
		{"Target names what was acted on", func(a store.Audit) store.Audit { return a.Target(target) },
			store.Audit{Type: store.EventKeyRevoke, UserID: caller, TargetID: target}},
		{"For another account moves the history and keeps the caller as actor",
			func(a store.Audit) store.Audit { return a.For(other) },
			store.Audit{Type: store.EventKeyRevoke, UserID: other, ActorUserID: caller}},
		{"For the caller themself adds no separate actor", func(a store.Audit) store.Audit { return a.For(caller) },
			store.Audit{Type: store.EventKeyRevoke, UserID: caller}},
		{"ForUser names the account of a route with no caller", func(a store.Audit) store.Audit { return a.ForUser(other) },
			store.Audit{Type: store.EventKeyRevoke, UserID: other}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.change(base); got != test.want {
				t.Errorf("event = %+v, want %+v", got, test.want)
			}

			if base.TargetID != "" || base.ActorUserID != "" || base.UserID != caller {
				t.Errorf("the original event was changed: %+v", base)
			}
		})
	}
}
