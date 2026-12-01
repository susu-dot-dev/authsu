package input

import (
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Bounds of AppScopeList.
const (
	// MaxAppScopeEntries bounds the number of names in an AppScopeList. The App
	// resource owns a handful of scopes and duplicates are refused, so a
	// legitimate list is never near it: the bound only keeps the work and the
	// stored text small, and it is refused before any name is looked at.
	MaxAppScopeEntries = 16

	// MaxAppScopeListJSONBytes is the most the stored form of an AppScopeList,
	// the JSON array of its names, may be: audience.MaxAppScopeListJSONBytes,
	// which is the schema CHECK `length(cast(app_scopes AS BLOB)) BETWEEN 2 AND
	// 512` on agents.app_scopes (migration 0006) and counts bytes.
	//
	// The parser does not test it, because it cannot be reached: a list is
	// distinct names the App resource owns, and the longest list is every one of
	// them once. TestAppScopeListBoundsFitTheSchema holds that list far below the
	// bound, so a scope added to the App resource that would push it towards the
	// bound is noticed when it is added.
	MaxAppScopeListJSONBytes = audience.MaxAppScopeListJSONBytes
)

// CodeInvalidAppScopes is the error code of ParseAppScopeList.
const CodeInvalidAppScopes = "invalid_app_scopes"

const descInvalidAppScopes = "appScopes must be a list of at most 16 distinct names of the app's own scopes"

// AppScopeList is the app scopes a client asks a new agent to have, or an
// existing agent's list to become: a list of names of scopes the App resource
// owns (pages:*, mcp:*), exactly as written. It is apart from ScopeList, which
// holds authsu's own scopes and bundles and never these, and the two are never
// merged.
type AppScopeList struct{ v audience.AppScopes }

// ParseAppScopeList accepts a list of at most MaxAppScopeEntries distinct names,
// each exactly a scope the App resource owns. The empty list is accepted: it is
// an agent with no app scopes, which is also what an absent list means (the
// caller decides that, by not calling this). A nil slice is the empty list. A
// name that is not exactly an app scope is refused whole: no trimming, no case
// folding, no "all", and neither an authsu scope, a bundle, an OpenID Connect
// word nor a name no resource knows. A repeated name is refused rather than
// collapsed, so one stored list has exactly one spelling. The order is kept.
//
// Whether the user may hold the scopes named is not asked here: the app decides
// what an app scope grants, and an agent that creates an agent is bounded by its
// own list in the write (store.CreateAgent).
func ParseAppScopeList(names []string) (AppScopeList, error) {
	parsed := result.Ok(names).
		Check(withinAppScopeBound).
		Then(func(names []string) (audience.AppScopes, error) { return audience.NewAppScopes(names).Get() }).
		MapErr(func(error) error { return refuse(CodeInvalidAppScopes, descInvalidAppScopes) }).
		Map(func(list audience.AppScopes) AppScopeList { return AppScopeList{v: list} })

	return parsed.Get() //nolint:wrapcheck // every error in the chain is already the classified client error
}

// withinAppScopeBound refuses a list with more than MaxAppScopeEntries names.
func withinAppScopeBound(names []string) error {
	if len(names) > MaxAppScopeEntries {
		return refuse(CodeInvalidAppScopes, descInvalidAppScopes)
	}

	return nil
}

// AppScopes returns the list exactly as parsed. The zero AppScopeList is the
// empty list.
func (l AppScopeList) AppScopes() audience.AppScopes { return l.v }
