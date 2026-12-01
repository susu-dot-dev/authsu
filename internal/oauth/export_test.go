package oauth

import (
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// This file exposes the unexported helpers to the external test package. It is
// compiled only into tests.

// AgentList exposes agentList.
func AgentList(chosen scope.List, approved input.OAuthScopes) scope.List {
	return agentList(chosen, approved)
}

// ResourceNames exposes resourceNames.
func ResourceNames(approved input.OAuthScopes) scope.List { return resourceNames(approved) }
