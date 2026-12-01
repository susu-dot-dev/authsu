package input

import (
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/result"
)

const (
	// MaxAppScopeEntries bounds the number of names in an AppScopeList; no schema CHECK applies.
	MaxAppScopeEntries = 16

	// MaxAppScopeListJSONBytes is the most a stored AppScopeList may be. Must fit
	// within `length(cast(app_scopes AS BLOB)) BETWEEN 2 AND 512` on
	// agents.app_scopes (migration 0006). The parser does not test it:
	// TestAppScopeListBoundsFitTheSchema pins that no accepted list nears it.
	MaxAppScopeListJSONBytes = audience.MaxAppScopeListJSONBytes
)

// CodeInvalidAppScopes is the error code of ParseAppScopeList.
const CodeInvalidAppScopes = "invalid_app_scopes"

const descInvalidAppScopes = "appScopes must be a list of at most 16 distinct names of the app's own scopes"

// AppScopeList is the names of the App resource's scopes (pages:*, mcp:*) a
// client asks an agent to have. It is never merged with ScopeList.
type AppScopeList struct{ v audience.AppScopes }

// ParseAppScopeList accepts at most MaxAppScopeEntries distinct names of scopes
// the App resource owns, in order. The empty list is accepted.
func ParseAppScopeList(names []string) (AppScopeList, error) {
	parsed := result.Ok(names).
		Check(withinAppScopeBound).
		Then(func(names []string) (audience.AppScopes, error) { return audience.NewAppScopes(names).Get() }).
		MapErr(func(error) error { return refuse(CodeInvalidAppScopes, descInvalidAppScopes) }).
		Map(func(list audience.AppScopes) AppScopeList { return AppScopeList{v: list} })

	return parsed.Get() //nolint:wrapcheck // every error in the chain is already the classified client error
}

func withinAppScopeBound(names []string) error {
	if len(names) > MaxAppScopeEntries {
		return refuse(CodeInvalidAppScopes, descInvalidAppScopes)
	}

	return nil
}

// AppScopes returns the list as parsed.
func (l AppScopeList) AppScopes() audience.AppScopes { return l.v }
