package audience

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// MaxAppScopeListJSONBytes is the most the stored JSON form of an AppScopes may
// be, in bytes: the schema CHECK on agents.app_scopes (migration 0006).
const MaxAppScopeListJSONBytes = 512

// AppScopes is a list of distinct scopes the App resource owns: what an agent
// may do at the Pages application. Its constructors refuse or drop anything
// else; the zero value is the empty list, which grants nothing.
type AppScopes struct{ names []scope.Scope }

// NoAppScopes is the empty list.
func NoAppScopes() AppScopes { return AppScopes{names: nil} }

// AllAppScopes is every scope the App resource owns, in its table's order.
func AllAppScopes() AppScopes { return AppScopes{names: OwnOf(KindApp)} }

// ErrNotAppScopes is why NewAppScopes refused a list. It never carries the name,
// which is whatever a client sent.
var ErrNotAppScopes = errors.New("not a list of distinct scopes the App resource owns")

// NewAppScopes makes an AppScopes from names a client wrote: each must be a
// scope the App resource owns, once, or the whole list is refused with
// ErrNotAppScopes. Nothing is dropped or reordered.
func NewAppScopes(names []string) result.Result[AppScopes] {
	owned := OwnOf(KindApp)

	// A nil slice, so two empty lists are equal however they were made.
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

// SubsetOf reports whether every name of a is a name of of.
func (a AppScopes) SubsetOf(of AppScopes) bool {
	for _, name := range a.names {
		if !slices.Contains(of.names, name) {
			return false
		}
	}

	return true
}

// ReadAppScopes reads an AppScopes from its stored JSON. It never fails and never
// widens: anything that is not a name the App resource owns, once, is dropped.
// The result is in the table's order.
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

// JSON is the stored form: a JSON array of strings, "[]" when empty.
func (a AppScopes) JSON() string {
	names := a.Claim()

	encoded, err := json.Marshal(names)
	// coverage:ignore: encoding a slice of strings cannot fail
	if err != nil {
		return "[]"
	}

	return string(encoded)
}

// Claim is the list as a []string for a JSON response. It is never nil.
func (a AppScopes) Claim() []string {
	out := make([]string, len(a.names))
	for i, name := range a.names {
		out[i] = string(name)
	}

	return out
}
