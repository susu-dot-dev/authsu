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
