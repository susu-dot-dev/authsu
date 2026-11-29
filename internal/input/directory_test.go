package input_test

import (
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
)

func TestDirectoryLookup(t *testing.T) {
	t.Parallel()
	const id = "018fa3bb-0000-7000-8000-000000000001"
	for _, tc := range []struct {
		query, id string
		ok        bool
	}{
		{"Ab", "", true}, {"Åé", "", true}, {"_%", "", true}, {strings.Repeat("a", input.MaxAccountNameBytes), "", true},
		{"", id, true}, {"", "", false}, {"Ab", id, false}, {"", "wrong", false}, {"é", "", false}, {"  ", "", false},
		{"a\x00", "", false}, {strings.Repeat("x", input.MaxAccountNameBytes+1), "", false},
	} {
		t.Run(tc.query+"/"+tc.id, func(t *testing.T) {
			t.Parallel()
			got, err := input.ParseDirectoryLookup(tc.query, tc.id)
			if (err == nil) != tc.ok || (tc.ok && (got.Query() != tc.query || got.MemberID() != tc.id)) {
				t.Errorf("parsed query %q member %q error %v", got.Query(), got.MemberID(), err)
			}
		})
	}
}
