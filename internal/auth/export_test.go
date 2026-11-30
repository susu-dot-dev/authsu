package auth

import "github.com/susu-dot-dev/authsu/internal/scope"

// This file exposes unexported seams to the external test package. It is
// compiled only into tests.

// CheckAccess exposes Access.check, so the order of the checks can be pinned on
// a Principal built by hand. Every other access test goes through the boundary.
func CheckAccess(a Access, who Principal) error { return a.check(who) }

// Held is what a test says a principal holds. It names the private fields of
// Principal, which a test outside this package cannot set, and it is the only
// way a Principal is built by hand: production builds one only from stored rows,
// in credential.go, so a test is not given a shape production cannot produce by
// any other route.
type Held struct {
	// Kind is the credential's kind (KindSession, KindAPIKey or KindGrant).
	Kind string
	// AgentID is the agent behind the credential: the acting agent for a key, the
	// first-party agent for a grant, or the agent named when Impersonating.
	AgentID string
	// SandboxID is the sandbox that agent is in.
	SandboxID string
	// Scope is the credential's own list, and AgentScope the agent's.
	Scope, AgentScope scope.List
	// Role is the account's role.
	Role string
	// Impersonating is whether the request names an agent to act as.
	Impersonating bool
}

// PrincipalOf builds the principal that held describes.
func PrincipalOf(held Held) Principal {
	return Principal{
		Role: held.Role, kind: held.Kind, agentID: held.AgentID, sandboxID: held.SandboxID,
		scope: held.Scope, agentScope: held.AgentScope, impersonating: held.Impersonating,
	}
}

// Presented is the kind of credential a principal presented, which production
// code outside this package cannot read. A test reads it to check that the
// resolver records the credential and not who is acting.
func Presented(p Principal) string { return p.kind }

// Impersonates is whether the principal is a credential acting as an agent.
func Impersonates(p Principal) bool { return p.impersonating }

// RawAgentID is the agent id behind the credential, without Actor's reading of
// it: for a grant it is the first-party agent, which Principal.AgentID hides.
func RawAgentID(p Principal) string { return p.agentID }

// RawSandboxID is the sandbox id behind the credential, without Actor's reading.
func RawSandboxID(p Principal) string { return p.sandboxID }

// RawAgentScope is the agent's list behind the credential, without Actor's
// reading of it: for a grant it is the first-party agent's.
func RawAgentScope(p Principal) scope.List { return p.agentScope }
