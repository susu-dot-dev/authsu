package store_test

import (
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// TestActor: an Actor names the account and whether it overrides, and nothing else; the zero Actor
// is no account and has no override, so a forgotten actor can never reach further than nobody.
func TestActor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		actor store.Actor
		id    string
		over  bool
	}{
		{"an account with the override", store.ActorFor("a", true), "a", true},
		{"an account without it", store.ActorFor("b", false), "b", false},
		{"the zero actor", store.Actor{}, "", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if test.actor.ID() != test.id || test.actor.Overrides() != test.over {
				t.Errorf("actor = {%q overrides %t}, want {%q overrides %t}",
					test.actor.ID(), test.actor.Overrides(), test.id, test.over)
			}
		})
	}
}
