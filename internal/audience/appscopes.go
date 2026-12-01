package audience

import (
	"encoding/json"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// MaxAppScopeListJSONBytes is the most the stored form of an AppScopes, the JSON
// array of its names, may be. It is the schema CHECK
// `length(cast(app_scopes AS BLOB)) BETWEEN 2 AND 512` on agents.app_scopes
// (migration 0006), which counts bytes. The empty list, "[]", is two bytes, so
// it satisfies the lower bound.
//
// The longest list there is names every app scope once, and it is far below the
// bound (TestAppScopeBoundFitsTheSchema holds it under an eighth), so a scope
// added to the App resource is noticed long before it could overflow.
const MaxAppScopeListJSONBytes = 512

// AppScopes is a list of scopes the App resource owns (pages:*, mcp:*): what an
// agent is allowed to do at the Pages application. It is held apart from an
// agent's authsu scopes (scope.List), which never name these.
//
// Every AppScopes is made of names the App resource owns, each once, in the
// order of the App resource's table (OwnOf(KindApp)): its constructors drop
// anything else, so a value of this type cannot name an authsu scope, an OpenID
// Connect scope, a bundle or a name no resource knows. The zero value is the
// empty list, which grants nothing.
type AppScopes struct{ names []scope.Scope }

// NoAppScopes is the empty list: what an agent has unless it was given some.
func NoAppScopes() AppScopes { return AppScopes{names: nil} }

// AllAppScopes is every scope the App resource owns, in its table's order. It
// is what every agent that existed before agents had app scopes was given
// (migration 0006).
func AllAppScopes() AppScopes { return AppScopes{names: OwnOf(KindApp)} }

// ReadAppScopes reads an AppScopes from its stored JSON. It never fails and
// never widens: text that is not a JSON array of strings is the empty list, and
// a name the App resource does not own, or one that repeats, is dropped, so a
// damaged, hand-edited or out-of-date value grants no more than what it validly
// names, and a scope removed from the code only ever removes access. The result
// is in the table's order whatever the stored order was.
func ReadAppScopes(stored string) AppScopes {
	var written []string

	err := json.Unmarshal([]byte(stored), &written)
	if err != nil {
		return NoAppScopes()
	}

	var kept []scope.Scope

	for _, owned := range OwnOf(KindApp) {
		if slices.Contains(written, string(owned)) {
			kept = append(kept, owned)
		}
	}

	return AppScopes{names: kept}
}

// JSON is the stored form: a JSON array of strings. The empty list is "[]",
// never "" and never "null".
func (a AppScopes) JSON() string {
	names := a.Claim()

	encoded, err := json.Marshal(names)
	// coverage:ignore: encoding a slice of strings cannot fail
	if err != nil {
		return "[]"
	}

	return string(encoded)
}

// Claim is the list as a []string for a JSON response. It is never nil, so the
// empty list encodes as "[]" and never "null", and it is a copy.
func (a AppScopes) Claim() []string {
	out := make([]string, len(a.names))
	for i, name := range a.names {
		out[i] = string(name)
	}

	return out
}

// Scopes returns the scopes of the list. It is a copy, and never nil.
func (a AppScopes) Scopes() []scope.Scope {
	return append([]scope.Scope{}, a.names...)
}

// Has reports whether the list names s.
func (a AppScopes) Has(s scope.Scope) bool { return slices.Contains(a.names, s) }
