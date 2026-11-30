package audience_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

func TestIdentifiers(t *testing.T) {
	t.Parallel()

	if got := audience.Auth().String(); got != authID {
		t.Errorf("Auth = %q", got)
	}

	if got := audience.App().String(); got != appID {
		t.Errorf("App = %q", got)
	}

	if (audience.Resource{}).String() != "" {
		t.Error("the zero Resource has an identifier")
	}

	if audience.Auth() == audience.App() || audience.Auth() == (audience.Resource{}) {
		t.Error("the resources are not distinct")
	}

	all := audience.Resources()
	if len(all) != 2 || all[0] != audience.Auth() || all[1] != audience.App() {
		t.Errorf("Resources = %v, want Auth then App", all)
	}

	all[0] = audience.App()

	if audience.Resources()[0] != audience.Auth() {
		t.Error("Resources returned the shared slice")
	}
}

func TestParseResource(t *testing.T) {
	t.Parallel()

	for name, tt := range parseResourceCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := audience.ParseResource(tt.in)

			if tt.want == "" {
				if !errors.Is(err, audience.ErrUnknownResource) || got != (audience.Resource{}) {
					t.Errorf("ParseResource(%q) = %v, %v; want a refusal and the zero Resource", tt.in, got, err)
				}

				return
			}

			if err != nil || got.String() != tt.want || got != mustResource(t, tt.want) {
				t.Errorf("ParseResource(%q) = %v, %v; want %q", tt.in, got, err, tt.want)
			}
		})
	}
}

// mustResource is the one of the two package resources with identifier host.
func mustResource(t *testing.T, host string) audience.Resource {
	t.Helper()

	for _, r := range audience.Resources() {
		if r.String() == host {
			return r
		}
	}

	t.Fatalf("no resource %q", host)

	return audience.Resource{}
}

// TestParseResourceRoundTrips: what a Resource prints is what ParseResource
// reads back, to the same Resource.
func TestParseResourceRoundTrips(t *testing.T) {
	t.Parallel()

	for _, r := range audience.Resources() {
		got, err := audience.ParseResource(r.String())
		if err != nil || got != r {
			t.Errorf("ParseResource(%q) = %v, %v; want %v", r.String(), got, err, r)
		}
	}
}

// TestAllowedIsTheDocumentedTable pins each resource's scopes, in order.
func TestAllowedIsTheDocumentedTable(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		resource audience.Resource
		want     []string
	}{
		authID:     {audience.Auth(), wantAuth()},
		appID:      {audience.App(), wantApp()},
		"the zero": {audience.Resource{}, []string{}},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := audience.Allowed(tt.resource)

			names := make([]string, len(got))
			for i, s := range got {
				names[i] = string(s)
			}

			if !slices.Equal(names, tt.want) || got == nil {
				t.Errorf("Allowed = %v (nil: %v), want %v", names, got == nil, tt.want)
			}
		})
	}
}

// TestAllowedReturnsCopies: changing what Allowed returns changes nothing.
func TestAllowedReturnsCopies(t *testing.T) {
	t.Parallel()

	for _, r := range audience.Resources() {
		first := audience.Allowed(r)
		first[0] = "tampered:read"

		if audience.Allowed(r)[0] == "tampered:read" || audience.Has(r, "tampered:read") {
			t.Errorf("%s: Allowed returned the shared slice", r)
		}
	}
}

// TestScopeSetsAreDisjoint: no scope is allowed at both resources, and none is
// listed twice at one.
func TestScopeSetsAreDisjoint(t *testing.T) {
	t.Parallel()

	owners := map[scope.Scope]audience.Resource{}

	for _, r := range audience.Resources() {
		seen := map[scope.Scope]bool{}

		for _, s := range audience.Allowed(r) {
			if seen[s] {
				t.Errorf("%s lists %q twice", r, s)
			}

			seen[s] = true

			if other, taken := owners[s]; taken {
				t.Errorf("%q is allowed at both %s and %s", s, other, r)
			}

			owners[s] = r
		}
	}
}

// TestEveryConstantBelongsToExactlyOneResource: each scope constant of
// internal/scope that a resource defines is in the table, at exactly one
// resource, and Owner says which.
func TestEveryConstantBelongsToExactlyOneResource(t *testing.T) {
	t.Parallel()

	for _, s := range everyConstant() {
		t.Run(string(s), func(t *testing.T) {
			t.Parallel()

			var owners []audience.Resource

			for _, r := range audience.Resources() {
				if audience.Has(r, s) {
					owners = append(owners, r)
				}
			}

			if len(owners) != 1 {
				t.Fatalf("%q is allowed at %d resources, want 1", s, len(owners))
			}

			if got, found := audience.Owner(s); !found || got != owners[0] {
				t.Errorf("Owner(%q) = %v, %v; want %v", s, got, found, owners[0])
			}
		})
	}
}

// TestTheTablesHoldNothingButConstants: the other half of completeness: every
// entry of a table is a scope constant of internal/scope, so the tables and the
// constants are the same set.
func TestTheTablesHoldNothingButConstants(t *testing.T) {
	t.Parallel()

	constants := everyConstant()
	listed := 0

	for _, r := range audience.Resources() {
		for _, s := range audience.Allowed(r) {
			listed++

			if !slices.Contains(constants, s) {
				t.Errorf("%s allows %q, which is no scope constant", r, s)
			}
		}
	}

	if listed != len(constants) {
		t.Errorf("the tables list %d scopes and there are %d constants", listed, len(constants))
	}
}

// TestProtocolWordsBelongToNoResource: openid and offline_access are protocol
// words, in no resource's set, and no bundle name is a scope of either.
func TestProtocolWordsBelongToNoResource(t *testing.T) {
	t.Parallel()

	for _, word := range []string{scope.OpenID, scope.OfflineAccess} {
		if _, found := audience.Owner(scope.Scope(word)); found {
			t.Errorf("%q is a protocol word and must belong to no resource", word)
		}
	}

	for _, r := range audience.Resources() {
		for _, s := range audience.Allowed(r) {
			if strings.HasPrefix(string(s), "default:") {
				t.Errorf("%s allows %q, which looks like a bundle", r, s)
			}
		}
	}
}

func TestOwnerOfAnUnknownName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"", "org:delete", "default:user", "openid", "Org:read", "pages:read "} {
		if got, found := audience.Owner(scope.Scope(name)); found || got != (audience.Resource{}) {
			t.Errorf("Owner(%q) = %v, %v", name, got, found)
		}
	}
}

func TestHas(t *testing.T) {
	t.Parallel()

	auth, app := audience.Auth(), audience.App()

	tests := []struct {
		name     string
		resource audience.Resource
		scope    scope.Scope
		want     bool
	}{
		{"auth has its own", auth, scope.OrgRead, true},
		{"auth has profile", auth, scope.Profile, true},
		{"auth lacks pages", auth, scope.PagesRead, false},
		{"auth lacks mcp", auth, scope.MCPRead, false},
		{"app has its own", app, scope.PagesShare, true},
		{"app has mcp", app, scope.MCPWrite, true},
		{"app lacks auth's", app, scope.OrgRead, false},
		{"app lacks profile", app, scope.Profile, false},
		{"empty", app, "", false},
		{"case", app, "Pages:read", false},
		{"the zero resource has nothing", audience.Resource{}, scope.PagesRead, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := audience.Has(tt.resource, tt.scope); got != tt.want {
				t.Errorf("Has(%v, %q) = %v, want %v", tt.resource, tt.scope, got, tt.want)
			}
		})
	}
}

// TestCheck: a set is accepted whole or refused at its first bad scope, and a
// refusal says where and why without repeating the scope.
func TestCheck(t *testing.T) {
	t.Parallel()

	for name, tt := range checkCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before := slices.Clone(tt.requested)
			err := audience.Check(tt.resource, tt.requested)

			if !slices.Equal(tt.requested, before) {
				t.Errorf("Check changed its argument: %v, was %v", tt.requested, before)
			}

			requireSameAsNames(t, tt, err)

			if tt.ok {
				if err != nil {
					t.Errorf("Check = %v, want nil", err)
				}

				return
			}

			requireRefusal(t, tt, err)
		})
	}
}

// requireSameAsNames fails unless CheckNames answers as Check did.
func requireSameAsNames(t *testing.T, tt checkCase, err error) {
	t.Helper()

	names := make([]string, len(tt.requested))
	for i, s := range tt.requested {
		names[i] = string(s)
	}

	named := audience.CheckNames(tt.resource, names)

	if (err == nil) != (named == nil) || (err != nil && err.Error() != named.Error()) {
		t.Errorf("Check = %v but CheckNames = %v", err, named)
	}
}

// requireRefusal fails unless err is the ScopeError tt expects, and does not
// repeat the refused scope.
func requireRefusal(t *testing.T, tt checkCase, err error) {
	t.Helper()

	var refusal audience.ScopeError
	if !errors.As(err, &refusal) || refusal.Index != tt.index || refusal.Repeated != tt.repeated {
		t.Fatalf("Check = %#v, want ScopeError{Index: %d, Repeated: %v}", err, tt.index, tt.repeated)
	}

	if bad := string(tt.requested[tt.index]); bad != "" && strings.Contains(err.Error(), bad) {
		t.Errorf("the error %q repeats the scope %q", err, bad)
	}
}

// TestCheckAcceptsEverySingleScopeAtItsOwnResourceOnly: for every scope and
// every resource, a one-scope request is accepted exactly at the owner. It is
// the cross-resource guarantee stated as a property of the whole table.
func TestCheckAcceptsEverySingleScopeAtItsOwnResourceOnly(t *testing.T) {
	t.Parallel()

	for _, s := range everyConstant() {
		owner, _ := audience.Owner(s)

		for _, r := range audience.Resources() {
			err := audience.Check(r, []scope.Scope{s})

			if accepted := err == nil; accepted != (r == owner) {
				t.Errorf("Check(%s, %q) = %v, but the owner is %s", r, s, err, owner)
			}
		}
	}
}

func TestErrMessages(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  audience.ScopeError
		want string
	}{
		"not defined": {audience.ScopeError{Index: 3, Repeated: false}, "scope 3 is not defined by the resource"},
		"repeated":    {audience.ScopeError{Index: 0, Repeated: true}, "scope 0 repeats an earlier scope"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}
