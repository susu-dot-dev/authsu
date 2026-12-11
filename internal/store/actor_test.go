package store_test

import (
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// TestCaller: a Caller names the account and how far it reaches, and nothing else; the zero Caller is
// no account and reaches only its own organizations, so a forgotten caller can never reach further
// than nobody.
func TestCaller(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		caller store.Caller
		id     string
		any    bool
	}{
		{"an account reaching every organization", store.CallerFor("a", store.AnyOrg()), "a", true},
		{"an account reaching its own", store.CallerFor("b", store.OwnOrgs()), "b", false},
		{"the zero caller", store.Caller{}, "", false},
		{"the zero reach", store.CallerFor("c", store.Reach{}), "c", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if test.caller.ID() != test.id || test.caller.Reach().Any() != test.any {
				t.Errorf("caller = {%q any %t}, want {%q any %t}",
					test.caller.ID(), test.caller.Reach().Any(), test.id, test.any)
			}
		})
	}
}
