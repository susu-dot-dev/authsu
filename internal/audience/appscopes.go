package audience

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// MaxAppScopeListJSONBytes is the most the stored form of an AppScopes, the JSON
// array of its names, may be. It is the schema CHECK
// `length(cast(app_scopes AS BLOB)) BETWEEN 2 AND 512` on agents.app_scopes
// (migration 0006), which counts bytes. The empty list, "[]", is two bytes, so
// it satisfies the lower bound.
//
// The longest list there is names every app scope once, and it is far below the
// bound (TestAppScopeBoundFitsTheSchema holds it under a quarter), so a scope
// added to the App resource is noticed long before it could overflow.
const MaxAppScopeListJSONBytes = 512

// AppScopes is a list of scopes the App resource owns (pages:*, mcp:*): what an
// agent is allowed to do at the Pages application. It is held apart from an
// agent's authsu scopes (scope.List), which never name these.
//
// Every AppScopes is made of names the App resource owns, each once: its
// constructors refuse (NewAppScopes, for what a client wrote) or drop
// (ReadAppScopes, for stored text, which also puts them in the order of the App
// resource's table, OwnOf(KindApp)) anything else, so a value of this type
// cannot name an authsu scope, an OpenID Connect scope, a bundle or a name no
// resource knows. The zero value is the empty list, which grants nothing.
type AppScopes struct{ names []scope.Scope }

// NoAppScopes is the empty list: what an agent has unless it was given some.
func NoAppScopes() AppScopes { return AppScopes{names: nil} }

// AllAppScopes is every scope the App resource owns, in its table's order. It
// is what every agent that existed before agents had app scopes was given
// (migration 0006).
func AllAppScopes() AppScopes { return AppScopes{names: OwnOf(KindApp)} }

// ErrNotAppScopes is why NewAppScopes refused a list: a name is not a scope the
// App resource owns, or repeats. It never carries the name, which is whatever a
// client sent.
var ErrNotAppScopes = errors.New("not a list of distinct scopes the App resource owns")

// NewAppScopes makes an AppScopes from names a client wrote, strictly: every
// name must be exactly a scope the App resource owns and each may appear once,
// or the whole list is refused with ErrNotAppScopes. Nothing is dropped,
// trimmed, case-folded or reordered, so what is accepted is exactly what was
// written, in the order written (ReadAppScopes, the lenient reader of stored
// text, is the one that drops and reorders). The empty list and a nil one are
// the empty list. The result is a copy.
func NewAppScopes(names []string) result.Result[AppScopes] {
	owned := OwnOf(KindApp)

	// The empty list is the zero AppScopes (a nil slice), as NoAppScopes and
	// ReadAppScopes make it, so two empty lists are equal however they were made.
	var kept []scope.Scope

	for _, name := range names {
		named := scope.Scope(name)

		if !slices.Contains(owned, named) || slices.Contains(kept, named) {
			return result.Fail[AppScopes](ErrNotAppScopes)
		}

		kept = append(kept, named)
	}

	return result.Ok(AppScopes{names: kept})
}

// SubsetOf reports whether every name of a is a name of of. Both lists are made
// only of the App resource's own scope names, so a literal comparison is the
// whole rule: there are no bundles here to expand.
func (a AppScopes) SubsetOf(of AppScopes) bool {
	for _, name := range a.names {
		if !slices.Contains(of.names, name) {
			return false
		}
	}

	return true
}

// ReadAppScopes reads an AppScopes from its stored JSON. It never fails and
// never widens: it decodes as scope.Read does (text that is not a JSON array of
// strings is the empty list), and a name the App resource does not own, or one
// that repeats, is dropped, so a damaged, hand-edited or out-of-date value
// grants no more than what it validly names, and a scope removed from the code
// only ever removes access. The result is in the table's order whatever the
// stored order was.
func ReadAppScopes(stored string) AppScopes {
	written := scope.Read(stored).Claim()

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
