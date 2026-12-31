package store_test

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file covers the invitation bounds with no regular row in schema_test.go: a lower-limit
// CHECK, a column with no CHECK, and a constant Go writes.

type invitationBound struct {
	name    string
	pattern string
	check   func(t *testing.T, limits []int64) string
}

func invitationBounds() []invitationBound {
	return []invitationBound{numInvitesLowerBound(), numInvitesUpperBound(), expiresAtBound(), typeBound()}
}

func numInvitesLowerBound() invitationBound {
	return invitationBound{
		name:    "num_invites has a lower limit below Go's smallest",
		pattern: `num_invites INTEGER NOT NULL DEFAULT 1 CHECK \(num_invites >= (\d+)\)`,
		check: func(t *testing.T, limits []int64) string {
			t.Helper()

			if smallest := invNum(t, 1).Int64(); smallest < limits[0] {
				return "Go sends " + strconv.FormatInt(smallest, 10) + "; the schema requires at least " +
					strconv.FormatInt(limits[0], 10)
			}

			_, err := input.ParseNumInvites(limits[0] - 1)
			if err == nil {
				return "Go accepts " + strconv.FormatInt(limits[0]-1, 10) + ", which the schema refuses"
			}

			return ""
		},
	}
}

// numInvitesUpperBound: D1 moves integers through JavaScript as float64, so the cap must
// stay exactly representable.
func numInvitesUpperBound() invitationBound {
	return invitationBound{
		name:    "num_invites is an integer column and Go's largest is JavaScript-safe",
		pattern: `num_invites INTEGER NOT NULL`,
		check: func(t *testing.T, _ []int64) string {
			t.Helper()

			if largest := invNum(t, input.MaxNumInvites).Int64(); largest > input.MaxSafeInteger {
				return "the largest cap " + strconv.FormatInt(largest, 10) + " is not JavaScript-safe"
			}

			_, err := input.ParseNumInvites(input.MaxNumInvites + 1)
			if err == nil {
				return "Go accepts a cap above its own maximum"
			}

			return ""
		},
	}
}

// expiresAtBound: secrets.expires_at has no CHECK, so Go's bound is the only one.
func expiresAtBound() invitationBound {
	return invitationBound{
		name:    "expires_at is an unconstrained integer and Go's largest is JavaScript-safe",
		pattern: `expires_at INTEGER NOT NULL,`,
		check: func(t *testing.T, _ []int64) string {
			t.Helper()

			latest := time.Unix(input.MaxSafeInteger-1, 0)

			largest := invExpiry(t, input.MaxSafeInteger, latest).Unix()
			if largest > input.MaxSafeInteger {
				return "the largest expiry " + strconv.FormatInt(largest, 10) + " is not JavaScript-safe"
			}

			_, err := input.ParseExpiry(input.MaxSafeInteger+1, latest)
			if err == nil {
				return "Go accepts an expiry above the JavaScript-safe range"
			}

			farthest := invExpiry(t, now.Add(input.ExpiryHorizon).Unix(), now).Unix()
			if farthest > input.MaxSafeInteger {
				return "the farthest expiry is not JavaScript-safe"
			}

			return ""
		},
	}
}

func typeBound() invitationBound {
	return invitationBound{
		name: "the first-run and recovery types fit the type column",
		pattern: `CREATE TABLE invitations \(.*? type TEXT NOT NULL CHECK \(instr\(type, char\(0\)\) = 0 ` +
			`AND length\(cast\(type AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`,
		check: func(_ *testing.T, limits []int64) string {
			if limits[1] != store.MaxInvitationTypeLen {
				return "MaxInvitationTypeLen is " + strconv.Itoa(store.MaxInvitationTypeLen) +
					"; the schema allows " + strconv.FormatInt(limits[1], 10)
			}

			for _, kind := range []string{store.InvitationFirstRun, store.InvitationRecovery} {
				length := int64(len(kind))
				if length < limits[0] || length > limits[1] {
					return "the " + kind + " type is " + strconv.FormatInt(length, 10) +
						" characters; the schema allows " + strconv.FormatInt(limits[0], 10) + " to " +
						strconv.FormatInt(limits[1], 10)
				}
			}

			return ""
		},
	}
}

func TestInvitationBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, bound := range invitationBounds() {
		t.Run(bound.name, func(t *testing.T) {
			t.Parallel()

			matches := regexp.MustCompile(bound.pattern).FindAllStringSubmatch(text, -1)
			if len(matches) == 0 {
				t.Fatalf("no declaration matches %s; was the migration text changed?", bound.pattern)
			}

			for _, match := range matches {
				limits := make([]int64, 0, len(match)-1)

				for _, limit := range match[1:] {
					number, err := strconv.ParseInt(limit, 10, 64)
					if err != nil {
						t.Fatalf("limit %q is not a number: %v", limit, err)
					}

					limits = append(limits, number)
				}

				if problem := bound.check(t, limits); problem != "" {
					t.Error(problem)
				}
			}
		})
	}
}

func TestInvitationStoreSendsNothingLargerThanItsBounds(t *testing.T) {
	t.Parallel()

	fake := newFake(readLast(3)(invitationRow()))

	invitation := newInvitation(t)
	invitation.Audit = anEvent(store.EventInvitationAdd)
	invitation.NumInvites = invNum(t, input.MaxNumInvites)
	invitation.Label = invLabel(t, strings.Repeat("x", input.MaxInvitationLabelRunes))
	invitation.ExpiresAt = invExpiry(t, now.Add(input.ExpiryHorizon).Unix(), now)

	_, err := fake.store().CreateInvitation(t.Context(), invitation)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	secretArgs, invitationArgs := fake.calls[0][0].Args, fake.calls[0][1].Args

	if got, _ := invitationArgs[5].(int64); got != input.MaxNumInvites || got > input.MaxSafeInteger {
		t.Errorf("num_invites = %v", invitationArgs[5])
	}

	if got, _ := invitationArgs[4].(string); len(got) != input.MaxInvitationLabelRunes {
		t.Errorf("label has %d bytes, want %d", len(got), input.MaxInvitationLabelRunes)
	}

	if got, _ := secretArgs[3].(int64); got != now.Add(input.ExpiryHorizon).Unix() || got > input.MaxSafeInteger {
		t.Errorf("expires_at = %v", secretArgs[3])
	}

	if !reflect.DeepEqual(fake.calls[0][2].Args, eventArgs(invitation.Audit, firstEventID, invitation.CreatedAt)) {
		t.Errorf("event args = %#v, want the invitation's event", fake.calls[0][2].Args)
	}
}
