package auth_test

import (
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// TestAdminOnly pins that Admin() judges the role alone, so a route that needs no scope can still be an
// administrator's, and that it is judged before the session and agent checks.
func TestAdminOnly(t *testing.T) {
	t.Parallel()

	const (
		refusal      = "administrator access is required"
		needsSession = "a signed-in session is required"
		noAgents     = "an agent may not do this"
	)

	tests := []struct {
		name     string
		who      auth.Principal
		access   auth.Access
		wantText string
	}{
		{"an administrator's session", auth.Principal{Role: auth.RoleAdmin, Kind: auth.KindSession},
			auth.Open().Admin().Sessions(), ""},
		{"a member's session", auth.Principal{Role: roleMember, Kind: auth.KindSession},
			auth.Open().Admin().Sessions(), refusal},
		{"a role of no name", auth.Principal{Role: "", Kind: auth.KindSession}, auth.Open().Admin().Sessions(), refusal},
		{"the role is case sensitive", auth.Principal{Role: "Admin", Kind: auth.KindSession},
			auth.Open().Admin().Sessions(), refusal},
		{"a member's key is told about the role before the session", auth.Principal{Role: roleMember, Kind: auth.KindAPIKey},
			auth.Open().Admin().Sessions(), refusal},
		{"an administrator's key is told about the session", auth.Principal{Role: auth.RoleAdmin, Kind: auth.KindAPIKey},
			auth.Open().Admin().Sessions(), needsSession},
		{"a member's agent is told about the role before the agent", auth.Principal{
			Role: roleMember, Kind: auth.KindSession, AgentID: agentOne,
		}, auth.Open().Admin().WithoutAgents(), refusal},
		{"an administrator's agent is told about the agent", auth.Principal{
			Role: auth.RoleAdmin, Kind: auth.KindSession, AgentID: agentOne,
		}, auth.Open().Admin().WithoutAgents(), noAgents},
		{"without Admin a member passes", auth.Principal{Role: roleMember, Kind: auth.KindSession}, auth.Open(), ""},
		{"a scope's own refusal is unchanged", auth.Principal{Role: roleMember, Kind: auth.KindSession},
			auth.Needs(scope.UserRead).Admin(), refusal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := auth.CheckAccess(tt.access, tt.who)

			if tt.wantText == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}

				return
			}

			failure := apierr.As(err)

			if failure == nil || failure.Kind != apierr.Forbidden || failure.Code != auth.CodeForbidden ||
				failure.Description != tt.wantText {
				t.Errorf("refusal = %+v, want 403 forbidden %q", failure, tt.wantText)
			}
		})
	}
}
