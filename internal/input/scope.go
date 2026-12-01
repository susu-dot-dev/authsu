package input

import (
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

const (
	// MaxScopeEntries bounds the number of names in a ScopeList; no schema CHECK applies.
	MaxScopeEntries = 32

	// MaxScopeListJSONBytes is the most a stored ScopeList may be. Must fit within
	// `length(cast(scopes AS BLOB)) BETWEEN 1 AND 1024` on agents.scopes and the
	// same on api_keys.scope (migration 0001). The parser does not test it:
	// TestLongestAcceptedListFitsItsBound pins that no accepted list nears it.
	MaxScopeListJSONBytes = 1024
)

// CodeInvalidScopes is the error code of ParseScopeList.
const CodeInvalidScopes = "invalid_scopes"

const descInvalidScopes = "scopes must be a list of at most 32 distinct, known scope or bundle names"

// ScopeList is the scope and bundle names a client asks a new agent or key to have.
type ScopeList struct{ v scope.List }

// ParseScopeList accepts at most MaxScopeEntries distinct known names, in order.
// The empty list is accepted. Whether the user may hold the scopes is not asked
// here.
func ParseScopeList(names []string) (ScopeList, error) {
	parsed := result.Ok(names).
		Check(withinBound).
		Check(distinct).
		Then(func(names []string) (scope.List, error) { return scope.Names(names).Get() }).
		MapErr(func(error) error { return refuse(CodeInvalidScopes, descInvalidScopes) }).
		Map(func(list scope.List) ScopeList { return ScopeList{v: list} })

	return parsed.Get() //nolint:wrapcheck // every error in the chain is already the classified client error
}

func withinBound(names []string) error {
	if len(names) > MaxScopeEntries {
		return refuse(CodeInvalidScopes, descInvalidScopes)
	}

	return nil
}

func distinct(names []string) error {
	if hasDuplicate(names) {
		return refuse(CodeInvalidScopes, descInvalidScopes)
	}

	return nil
}

func hasDuplicate(names []string) bool {
	seen := make(map[string]struct{}, len(names))

	for _, name := range names {
		if _, again := seen[name]; again {
			return true
		}

		seen[name] = struct{}{}
	}

	return false
}

// List returns a copy of the scopes as parsed, never nil.
func (l ScopeList) List() scope.List {
	return append(scope.List{}, l.v...)
}
