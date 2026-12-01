package oauth

import (
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file exposes the unexported helpers to the external test package. It is
// compiled only into tests.

// EffectiveScope exposes effectiveScope.
func EffectiveScope(live store.ActiveAccessToken, resource input.ResourceID) string {
	return effectiveScope(live, resource)
}
