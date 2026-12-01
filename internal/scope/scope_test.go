//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package scope_test

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// namePattern is the grammar of a scope or bundle name: "a:b", both halves
// lower-case words joined by underscores.
var namePattern = regexp.MustCompile(`^[a-z]+(_[a-z]+)*:[a-z]+(_[a-z]+)*$`)

// actions are the verbs a scope may end in. A new one needs a reason.
func actions() []string { return []string{"read", "create", "update", "revoke"} }

func TestEveryNameHasTheScopeGrammar(t *testing.T) {
	t.Parallel()

	names := make([]string, 0, len(scope.Scopes())+4)

	for _, s := range scope.Scopes() {
		names = append(names, string(s))
	}

	names = append(names, scope.DefaultSession, scope.DefaultAdmin, scope.DefaultUser, scope.DefaultAgent)

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if !namePattern.MatchString(name) {
				t.Errorf("%q does not match %s", name, namePattern)
			}

			if len(name) > scope.MaxNameBytes {
				t.Errorf("%q is %d bytes, above MaxNameBytes %d", name, len(name), scope.MaxNameBytes)
			}
		})
	}
}

func TestScopesUseTheFixedActionsAndAreNotDefault(t *testing.T) {
	t.Parallel()

	for _, s := range scope.Scopes() {
		resource, action, _ := strings.Cut(string(s), ":")

		if resource == "default" {
			t.Errorf("%s uses the reserved resource default", s)
		}

		if !slices.Contains(actions(), action) {
			t.Errorf("%s ends in %q, which is not one of %v", s, action, actions())
		}
	}
}

func TestScopesAreUniqueAndBundlesDoNotShareTheirNames(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}

	for _, s := range scope.Scopes() {
		if seen[string(s)] {
			t.Errorf("%s is defined twice", s)
		}

		seen[string(s)] = true
	}

	for _, name := range []string{scope.DefaultSession, scope.DefaultAdmin, scope.DefaultUser, scope.DefaultAgent} {
		if seen[name] {
			t.Errorf("bundle %s is also a scope", name)
		}

		if _, ok := scope.Bundle(name); !ok {
			t.Errorf("%s is not a bundle", name)
		}

		if !strings.HasPrefix(name, "default:") {
			t.Errorf("bundle %s is not named default:<name>", name)
		}
	}
}

// TestBundlesAreComplete is the guard that a newly added scope cannot be left
// out of the bundles that must hold it.
func TestBundlesAreComplete(t *testing.T) {
	t.Parallel()

	all := scope.Scopes()

	// nonAdmin is what default:user holds: every scope that is not an admin scope,
	// except the one that revokes other people's accounts, which a key must be
	// given by naming it (default:session and default:admin hold it).
	var nonAdmin []scope.Scope

	for _, s := range all {
		if !scope.IsAdmin(s) && s != scope.MemberRevoke {
			nonAdmin = append(nonAdmin, s)
		}
	}

	tests := []struct {
		bundle string
		want   []scope.Scope
	}{
		{scope.DefaultSession, all},
		{scope.DefaultAdmin, all},
		{scope.DefaultUser, nonAdmin},
	}

	for _, test := range tests {
		t.Run(test.bundle, func(t *testing.T) {
			t.Parallel()

			got, ok := scope.Bundle(test.bundle)
			if !ok {
				t.Fatalf("%s is not a bundle", test.bundle)
			}

			sortScopes(got)

			want := slices.Clone(test.want)
			sortScopes(want)

			if !slices.Equal(got, want) {
				t.Errorf("%s = %v, want %v", test.bundle, got, want)
			}
		})
	}
}

func TestDefaultAgentGrantsNoAdminScope(t *testing.T) {
	t.Parallel()

	members, _ := scope.Bundle(scope.DefaultAgent)

	for _, s := range members {
		if scope.IsAdmin(s) {
			t.Errorf("default:agent holds the admin scope %s", s)
		}
	}
}

// TestGrantScopesAreForPeopleNotAgents: an agent never holds the scopes that
// read or end OAuth grants, whatever default:agent grows to hold, and a login
// session and a user's own keys do.
func TestGrantScopesAreForPeopleNotAgents(t *testing.T) {
	t.Parallel()

	for _, grant := range []scope.Scope{scope.GrantRead, scope.GrantRevoke} {
		for bundle, want := range map[string]bool{
			scope.DefaultSession: true,
			scope.DefaultAdmin:   true,
			scope.DefaultUser:    true,
			scope.DefaultAgent:   false,
		} {
			members, _ := scope.Bundle(bundle)

			if got := slices.Contains(members, grant); got != want {
				t.Errorf("%s holds %s = %v, want %v", bundle, grant, got, want)
			}
		}
	}
}

// TestOrganizationScopes: each organization scope exists, is not an admin scope
// (who may look after an organization is decided in the store's write, with the
// platform administrator's override), and is held by a login session, never by
// default:agent, whatever it grows to hold, and by a user's own keys except for
// member:revoke, which revokes other people's accounts and so must be named.
func TestOrganizationScopes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// user is whether default:user holds it.
		user bool
	}{
		{"org:read", true},
		{"org:update", true},
		{"sandbox:create", true},
		{"sandbox:revoke", true},
		{"member:read", true},
		{"member:update", true},
		{"member:revoke", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if !scope.Known(tt.name) || !slices.Contains(scope.Scopes(), scope.Scope(tt.name)) {
				t.Fatalf("%s is not a scope", tt.name)
			}

			if scope.IsAdmin(scope.Scope(tt.name)) {
				t.Errorf("%s is an admin scope", tt.name)
			}

			for bundle, want := range map[string]bool{
				scope.DefaultSession: true, scope.DefaultAdmin: true, scope.DefaultUser: tt.user, scope.DefaultAgent: false,
			} {
				members, _ := scope.Bundle(bundle)

				if got := slices.Contains(members, scope.Scope(tt.name)); got != want {
					t.Errorf("%s holds %s = %v, want %v", bundle, tt.name, got, want)
				}
			}
		})
	}
}

// TestRevokingOtherAccountsNeedsNaming: the scopes that end other people's
// accounts or hand out places for new ones (user:revoke, member:revoke,
// invitation:create) are held by a login session alone: a user's default key does
// not hold member:revoke (and no admin scope at all), and an agent holds none.
func TestRevokingOtherAccountsNeedsNaming(t *testing.T) {
	t.Parallel()

	tests := []struct {
		scope                 scope.Scope
		session, user, agents bool
	}{
		{scope.UserRevoke, true, false, false},
		{scope.MemberRevoke, true, false, false},
		{scope.InvitationCreate, true, false, false},
		{scope.UserRead, true, false, false},
		{scope.MemberUpdate, true, true, false},
		{scope.SandboxRevoke, true, true, false},
	}

	for _, tt := range tests {
		t.Run(string(tt.scope), func(t *testing.T) {
			t.Parallel()

			for bundle, want := range map[string]bool{
				scope.DefaultSession: tt.session, scope.DefaultAdmin: tt.session, scope.DefaultUser: tt.user,
				scope.DefaultAgent: tt.agents,
			} {
				members, _ := scope.Bundle(bundle)

				if got := slices.Contains(members, tt.scope); got != want {
					t.Errorf("%s holds %s = %v, want %v", bundle, tt.scope, got, want)
				}
			}

			// Naming the scope grants it: a key that lists it holds it, and
			// the default bundle alone does not.
			if !(scope.List{string(tt.scope)}).Expand().Has(tt.scope) {
				t.Errorf("a key naming %s does not hold it", tt.scope)
			}

			if got := (scope.List{scope.DefaultUser}).Expand().Has(tt.scope); got != tt.user {
				t.Errorf("a default:user key holds %s = %v, want %v", tt.scope, got, tt.user)
			}
		})
	}
}

func TestBundlesDoNotContainBundles(t *testing.T) {
	t.Parallel()

	for _, name := range []string{scope.DefaultSession, scope.DefaultAdmin, scope.DefaultUser, scope.DefaultAgent} {
		members, _ := scope.Bundle(name)

		for _, s := range members {
			if _, bundle := scope.Bundle(string(s)); bundle {
				t.Errorf("%s contains the bundle %s", name, s)
			}
		}
	}
}

func TestIsAdmin(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		scope scope.Scope
		want  bool
	}{
		{"invitation create", scope.InvitationCreate, true},
		{"user read", scope.UserRead, true},
		{"user revoke", scope.UserRevoke, true},
		{"agent create", scope.AgentCreate, false},
		{"key revoke", scope.KeyRevoke, false},
		{"grant read", scope.GrantRead, false},
		{"grant revoke", scope.GrantRevoke, false},
		{"org read", scope.OrgRead, false},
		{"sandbox create", scope.SandboxCreate, false},
		{"org update", scope.OrgUpdate, false},
		{"sandbox revoke", scope.SandboxRevoke, false},
		{"member read", scope.MemberRead, false},
		{"member update", scope.MemberUpdate, false},
		{"member revoke", scope.MemberRevoke, false},
		{"unknown scope", "nope:read", false},
		{"a bundle is not an admin scope", scope.DefaultSession, false},
		{"empty", "", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := scope.IsAdmin(test.scope); got != test.want {
				t.Errorf("IsAdmin(%q) = %v, want %v", test.scope, got, test.want)
			}
		})
	}
}

func TestKnown(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		want bool
	}{
		{"agent:read", true},
		{"user:revoke", true},
		{"grant:read", true},
		{"grant:revoke", true},
		{"org:read", true},
		{"sandbox:create", true},
		{"org:update", true},
		{"sandbox:revoke", true},
		{"member:read", true},
		{"member:update", true},
		{"member:revoke", true},
		{"org:create", false},
		{"org:revoke", false},
		{"org:delete", false},
		{"sandbox:delete", false},
		{"member:create", false},
		{"orgs:read", false},
		{"default:user", true},
		{"default:session", true},
		{"default:admin", true},
		{"default:agent", true},
		{"", false},
		{"all", false},
		{"agent", false},
		{"agent:", false},
		{":read", false},
		{"Agent:read", false},
		{"agent:read ", false},
		{" agent:read", false},
		{"agent:delete", false},
		{"default:administrator", false},
		{"default:Admin", false},
		{"default:admin ", false},
		{"default:nope", false},
		{"agent:read\x00", false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := scope.Known(test.name); got != test.want {
				t.Errorf("Known(%q) = %v, want %v", test.name, got, test.want)
			}
		})
	}
}

func TestScopesAndBundleReturnCopies(t *testing.T) {
	t.Parallel()

	first := scope.Scopes()
	first[0] = "tampered:read"

	if scope.Scopes()[0] == "tampered:read" {
		t.Error("Scopes returned the shared slice")
	}

	members, _ := scope.Bundle(scope.DefaultAgent)
	members[0] = "tampered:read"

	again, _ := scope.Bundle(scope.DefaultAgent)
	if again[0] == "tampered:read" {
		t.Error("Bundle returned the shared slice")
	}

	if _, ok := scope.Bundle("agent:read"); ok {
		t.Error("a scope is not a bundle")
	}
}

func TestNames(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		in        []string
		wantOK    bool
		wantIndex int
	}{
		{"empty", []string{}, true, -1},
		{"nil", nil, true, -1},
		{"scope", []string{"agent:read"}, true, -1},
		{"bundle and scope", []string{"default:agent", "agent:create"}, true, -1},
		{"unknown first", []string{"nope:read", "agent:read"}, false, 0},
		{"unknown last", []string{"agent:read", "agent:reed"}, false, 1},
		{"empty name", []string{"agent:read", ""}, false, 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			list, err := scope.Names(test.in).Get()
			if test.wantOK {
				checkNamesAccepted(t, test.in, list, err)

				return
			}

			checkNamesRefused(t, test.in, err, test.wantIndex)
		})
	}
}

// checkNamesAccepted holds that an accepted list is the input, unchanged.
func checkNamesAccepted(t *testing.T, in []string, list scope.List, err error) {
	t.Helper()

	if err != nil {
		t.Fatalf("Names(%v) error = %v, want none", in, err)
	}

	if !slices.Equal([]string(list), in) && len(in) > 0 {
		t.Errorf("Names changed the list: %v -> %v", in, list)
	}
}

// checkNamesRefused holds that a refusal says which entry was refused, and never
// repeats what the client wrote.
func checkNamesRefused(t *testing.T, in []string, err error, wantIndex int) {
	t.Helper()

	unknown, isUnknown := errors.AsType[scope.UnknownNameError](err)
	if !isUnknown || unknown.Index != wantIndex {
		t.Fatalf("Names(%v) error = %#v, want an UnknownNameError at index %d", in, err, wantIndex)
	}

	for _, name := range in {
		if name != "" && strings.Contains(err.Error(), name) {
			t.Errorf("error %q repeats the client's entry %q", err, name)
		}
	}
}

func TestNamesCopiesItsInput(t *testing.T) {
	t.Parallel()

	in := []string{"agent:read"}
	list, _ := scope.Names(in).Get()
	in[0] = "user:read"

	if list[0] != "agent:read" {
		t.Error("List shares the caller's slice")
	}
}

func TestListJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		list scope.List
		want string
	}{
		{"nil is the empty array", nil, "[]"},
		{"empty", scope.List{}, "[]"},
		{"one", scope.List{"agent:read"}, `["agent:read"]`},
		{
			"order and duplicates kept",
			scope.List{"user:read", "agent:read", "user:read"}, `["user:read","agent:read","user:read"]`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.list.JSON(); got != test.want {
				t.Errorf("JSON() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestReadFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		stored string
		want   []string
	}{
		{"array", `["agent:read","default:agent"]`, []string{"agent:read", "default:agent"}},
		{"empty array", `[]`, []string{}},
		{"null", `null`, []string{}},
		{"empty text", ``, []string{}},
		{"old placeholder text", `default:agent`, []string{}},
		{"object", `{"a":1}`, []string{}},
		{"string", `"agent:read"`, []string{}},
		{"mixed types", `["agent:read", 1]`, []string{}},
		{"truncated", `["agent:read"`, []string{}},
		{"unknown names are kept for Expand to ignore", `["nope:read"]`, []string{"nope:read"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := scope.Read(test.stored)
			if got == nil || !slices.Equal([]string(got), test.want) {
				t.Errorf("Read(%q) = %#v, want %#v", test.stored, got, test.want)
			}
		})
	}
}

func TestReadRoundTripsJSON(t *testing.T) {
	t.Parallel()

	for _, list := range []scope.List{{}, {"agent:read"}, {"default:user", "agent:read"}, {"a\"b", "c\\d", "é"}} {
		if got := scope.Read(list.JSON()); !slices.Equal([]string(got), []string(list)) {
			t.Errorf("Read(JSON(%v)) = %v", list, got)
		}
	}
}

func TestClaim(t *testing.T) {
	t.Parallel()

	if got := scope.List(nil).Claim(); got == nil || len(got) != 0 {
		t.Errorf("nil list claim = %#v, want an empty non-nil slice", got)
	}

	list := scope.List{"agent:read"}
	claim := list.Claim()
	claim[0] = "tampered"

	if list[0] != "agent:read" {
		t.Error("Claim shares the list's storage")
	}
}

func TestExpand(t *testing.T) {
	t.Parallel()

	agentBundle, _ := scope.Bundle(scope.DefaultAgent)

	tests := []struct {
		name string
		list scope.List
		want []scope.Scope
	}{
		{"empty grants nothing", scope.List{}, nil},
		{"nil grants nothing", nil, nil},
		{"one scope", scope.List{"agent:create"}, []scope.Scope{scope.AgentCreate}},
		{"bundle", scope.List{scope.DefaultAgent}, agentBundle},
		{
			"bundle and scope",
			scope.List{scope.DefaultAgent, "agent:create"}, append(slices.Clone(agentBundle), scope.AgentCreate),
		},
		{"duplicates collapse", scope.List{"agent:create", "agent:create"}, []scope.Scope{scope.AgentCreate}},
		{"unknown name grants nothing", scope.List{"nope:read", "default:nope", "", "all"}, nil},
		{"unknown beside known", scope.List{"nope:read", "key:read"}, []scope.Scope{scope.KeyRead}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := test.list.Expand().Sorted()
			want := slices.Clone(test.want)
			sortScopes(want)

			if !slices.Equal(got, want) && (len(got) != 0 || len(want) != 0) {
				t.Errorf("Expand(%v) = %v, want %v", test.list, got, want)
			}
		})
	}
}

func TestSessionBundleExpandsToEveryScope(t *testing.T) {
	t.Parallel()

	set := scope.List{scope.DefaultSession}.Expand()

	for _, s := range scope.Scopes() {
		if !set.Has(s) {
			t.Errorf("default:session does not grant %s", s)
		}
	}

	if set.Len() != len(scope.Scopes()) {
		t.Errorf("default:session grants %d scopes, there are %d", set.Len(), len(scope.Scopes()))
	}
}

// TestAdminBundleExpandsToEveryScope: default:admin covers everything a platform
// administrator may do. Today that is every scope, admin scopes included.
func TestAdminBundleExpandsToEveryScope(t *testing.T) {
	t.Parallel()

	set := scope.List{scope.DefaultAdmin}.Expand()

	for _, s := range scope.Scopes() {
		if !set.Has(s) {
			t.Errorf("default:admin does not grant %s", s)
		}
	}

	if set.Len() != len(scope.Scopes()) {
		t.Errorf("default:admin grants %d scopes, there are %d", set.Len(), len(scope.Scopes()))
	}
}

// TestAdminBundleIsItsOwnName: default:admin is an alias of default:session's
// scopes today and not the same bundle. Each is a distinct, separately stored
// list, so changing one later never changes the other, and a list written with
// one is not read as the other.
func TestAdminBundleIsItsOwnName(t *testing.T) {
	t.Parallel()

	admin, ok := scope.Bundle(scope.DefaultAdmin)
	if !ok {
		t.Fatal("default:admin is not a bundle")
	}

	session, _ := scope.Bundle(scope.DefaultSession)

	sortScopes(admin)
	sortScopes(session)

	if !slices.Equal(admin, session) {
		t.Errorf("default:admin = %v, want the same scopes as default:session %v", admin, session)
	}

	if scope.DefaultAdmin == scope.DefaultSession {
		t.Error("default:admin and default:session are the same name")
	}

	// Mutating one returned bundle reaches neither the other nor a later call.
	admin[0] = "tampered:read"
	again, _ := scope.Bundle(scope.DefaultAdmin)
	other, _ := scope.Bundle(scope.DefaultSession)

	if slices.Contains(again, "tampered:read") || slices.Contains(other, "tampered:read") {
		t.Error("default:admin shares storage with another bundle")
	}

	// A list is compared as written, so the two names are not interchangeable
	// when one credential creates another.
	if (scope.List{scope.DefaultAdmin}).SubsetOf(scope.List{scope.DefaultSession}) ||
		(scope.List{scope.DefaultSession}).SubsetOf(scope.List{scope.DefaultAdmin}) {
		t.Error("default:admin and default:session are subsets of one another as written")
	}
}

// TestAdminBundleHoldsTheAdminScopes: default:admin holds every admin scope, so
// it is what an administrator's key names to use them. It is still not an admin
// scope itself: the role gate refuses the scopes it holds to anyone else.
func TestAdminBundleHoldsTheAdminScopes(t *testing.T) {
	t.Parallel()

	members, _ := scope.Bundle(scope.DefaultAdmin)

	for _, s := range scope.Scopes() {
		if scope.IsAdmin(s) && !slices.Contains(members, s) {
			t.Errorf("default:admin does not hold the admin scope %s", s)
		}
	}

	if scope.IsAdmin(scope.DefaultAdmin) {
		t.Error("the bundle default:admin is an admin scope")
	}
}

func TestSetIntersect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a, b scope.List
		want []scope.Scope
	}{
		{"both empty", scope.List{}, scope.List{}, nil},
		{"one empty", scope.List{scope.DefaultUser}, scope.List{}, nil},
		{"disjoint", scope.List{"agent:read"}, scope.List{"key:read"}, nil},
		{"overlap", scope.List{"agent:read", "key:read"}, scope.List{"key:read", "key:create"}, []scope.Scope{scope.KeyRead}},
		{"identical", scope.List{"key:read"}, scope.List{"key:read"}, []scope.Scope{scope.KeyRead}},
		{
			"bundle narrowed by scope",
			scope.List{scope.DefaultSession}, scope.List{"user:read"}, []scope.Scope{scope.UserRead},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			a, b := test.a.Expand(), test.b.Expand()
			got := a.Intersect(b).Sorted()
			reverse := b.Intersect(a).Sorted()

			if !slices.Equal(got, reverse) {
				t.Errorf("intersection is not symmetric: %v vs %v", got, reverse)
			}

			if len(got) != len(test.want) {
				t.Fatalf("got %v, want %v", got, test.want)
			}

			for _, s := range got {
				if !a.Has(s) || !b.Has(s) {
					t.Errorf("%s is not in both inputs", s)
				}
			}
		})
	}
}

func TestZeroSetIsEmpty(t *testing.T) {
	t.Parallel()

	var zero scope.Set

	if zero.Has(scope.AgentRead) || zero.Len() != 0 || len(zero.Sorted()) != 0 {
		t.Error("the zero Set is not empty")
	}

	if got := zero.Intersect(scope.List{scope.DefaultSession}.Expand()); got.Len() != 0 {
		t.Errorf("zero intersect = %v", got.Sorted())
	}
}

func TestSubsetOf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		sub, of scope.List
		want    bool
	}{
		{"empty in empty", scope.List{}, scope.List{}, true},
		{"empty in anything", scope.List{}, scope.List{"agent:read"}, true},
		{"nil in nil", nil, nil, true},
		{"equal", scope.List{"default:agent"}, scope.List{"default:agent"}, true},
		{"one of two", scope.List{"agent:create"}, scope.List{"default:agent", "agent:create"}, true},
		{"both of two", scope.List{"agent:create", "default:agent"}, scope.List{"default:agent", "agent:create"}, true},
		{"order does not matter", scope.List{"b:x", "a:x"}, scope.List{"a:x", "b:x"}, true},
		{"not contained", scope.List{"key:read"}, scope.List{"default:agent"}, false},
		{"bundle member is not the bundle", scope.List{"agent:read"}, scope.List{"default:agent"}, false},
		{"bundle is not its members", scope.List{"default:agent"}, scope.List{"agent:read"}, false},
		{"nonempty in empty", scope.List{"agent:read"}, scope.List{}, false},
		{"one missing of two", scope.List{"agent:read", "key:read"}, scope.List{"agent:read"}, false},
		{"case sensitive", scope.List{"Agent:read"}, scope.List{"agent:read"}, false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.sub.SubsetOf(test.of); got != test.want {
				t.Errorf("%v.SubsetOf(%v) = %v, want %v", test.sub, test.of, got, test.want)
			}
		})
	}
}

// TestSubsetImpliesExpansionSubset is the property the agent-creates-agent rule
// rests on: a list contained in another, as written, expands to a subset of the
// other's expansion.
func TestSubsetImpliesExpansionSubset(t *testing.T) {
	t.Parallel()

	pool := []string{
		"default:agent", "default:user", "default:session", "default:admin", "agent:read", "key:read", "user:read",
		"nope:read",
	}

	for mask := range 1 << len(pool) {
		var parent scope.List

		for i, name := range pool {
			if mask&(1<<i) != 0 {
				parent = append(parent, name)
			}
		}

		for childMask := range 1 << len(pool) {
			var child scope.List

			for i, name := range pool {
				if childMask&(1<<i) != 0 {
					child = append(child, name)
				}
			}

			if !child.SubsetOf(parent) {
				continue
			}

			if got := child.Expand().Intersect(parent.Expand()); got.Len() != child.Expand().Len() {
				t.Fatalf("%v is a subset of %v but expands outside it", child, parent)
			}
		}
	}
}

func sortScopes(s []scope.Scope) { slices.Sort(s) }

// TestAListIsASetInEveryWayItIsUsed holds that the order of a list is never
// significant to what it grants or what may be issued from it: Expand, SubsetOf
// and the intersection of two lists are the same for every ordering of the same
// names. It is why the order a stored list happens to be written in (the
// first-party agent's list, set by a statement that does not promise one, see
// store.grantScopesExpr) carries no authority.
func TestAListIsASetInEveryWayItIsUsed(t *testing.T) {
	t.Parallel()

	orders := []scope.List{
		{"sandbox:create", "org:read", "agent:read"},
		{"agent:read", "org:read", "sandbox:create"},
		{"org:read", "agent:read", "sandbox:create"},
		{"org:read", scope.DefaultAgent, "agent:read", "sandbox:create"},
		{scope.DefaultAgent, "sandbox:create", "agent:read", "org:read"},
	}

	for i, a := range orders {
		for j, b := range orders {
			same := slices.Equal(sortedCopy(a), sortedCopy(b))

			if same && !equalSets(a.Expand(), b.Expand()) {
				t.Errorf("orders %d and %d hold the same names and expand differently", i, j)
			}

			if same && (!a.SubsetOf(b) || !b.SubsetOf(a)) {
				t.Errorf("orders %d and %d hold the same names and are not subsets of each other", i, j)
			}

			if !equalSets(a.Expand().Intersect(b.Expand()), b.Expand().Intersect(a.Expand())) {
				t.Errorf("the intersection of %d and %d depends on the order of the operands", i, j)
			}
		}
	}
}

// sortedCopy is the names of a list in sorted order.
func sortedCopy(l scope.List) []string {
	names := slices.Clone([]string(l))
	slices.Sort(names)

	return names
}

// equalSets reports whether two sets hold the same scopes.
func equalSets(a, b scope.Set) bool { return slices.Equal(a.Sorted(), b.Sorted()) }

// TestTheVocabulary pins every scope constant to its spelling, so a rename of a
// name a client or a stored list uses is a change to this test too. The groups
// are the package's: authsu's internal scopes (which Scopes lists, in order),
// the OpenID Connect scopes, the Pages application's, and the protocol words.
func TestTheVocabulary(t *testing.T) {
	t.Parallel()

	internal := []scope.Scope{
		scope.AgentRead, scope.AgentCreate, scope.AgentUpdate, scope.AgentRevoke,
		scope.KeyRead, scope.KeyCreate, scope.KeyUpdate, scope.KeyRevoke,
		scope.GrantRead, scope.GrantRevoke,
		scope.OrgRead, scope.SandboxCreate, scope.OrgUpdate, scope.SandboxRevoke,
		scope.DirectoryRead, scope.MemberRead, scope.MemberUpdate, scope.MemberRevoke,
		scope.InvitationRead, scope.InvitationCreate, scope.InvitationUpdate, scope.InvitationRevoke,
		scope.UserRead, scope.UserRevoke,
	}
	wantInternal := []string{
		"agent:read", "agent:create", "agent:update", "agent:revoke",
		"key:read", "key:create", "key:update", "key:revoke",
		"grant:read", "grant:revoke",
		"org:read", "sandbox:create", "org:update", "sandbox:revoke",
		"directory:read", "member:read", "member:update", "member:revoke",
		"invitation:read", "invitation:create", "invitation:update", "invitation:revoke",
		"user:read", "user:revoke",
	}

	if !slices.Equal(internal, scope.Scopes()) {
		t.Errorf("Scopes() = %v, want the internal scopes %v", scope.Scopes(), internal)
	}

	for i, s := range internal {
		if string(s) != wantInternal[i] {
			t.Errorf("internal scope %d is %q, want %q", i, s, wantInternal[i])
		}
	}

	others := map[scope.Scope]string{
		scope.Profile: "profile", scope.Email: "email",
		scope.PagesRead: "pages:read", scope.PagesWrite: "pages:write", scope.PagesShare: "pages:share",
		scope.MCPRead: "mcp:read", scope.MCPWrite: "mcp:write",
	}

	for s, want := range others {
		if string(s) != want {
			t.Errorf("%q, want %q", s, want)
		}
	}

	if scope.OpenID != "openid" || scope.OfflineAccess != "offline_access" {
		t.Errorf("protocol words are %q and %q", scope.OpenID, scope.OfflineAccess)
	}
}

// namePatternOther is the shape of a scope name that is not authsu's own: a
// single OpenID Connect word, or "resource:action" of lower-case words joined by
// underscores.
var namePatternOther = regexp.MustCompile(`^[a-z]+(_[a-z]+)*(:[a-z]+(_[a-z]+)*)?$`)

// outsideNames are the names of the vocabulary that are not authsu's internal
// scopes: the OpenID Connect scopes, the Pages application's, and the protocol
// words.
func outsideNames() []string {
	return []string{
		string(scope.Profile), string(scope.Email),
		string(scope.PagesRead), string(scope.PagesWrite), string(scope.PagesShare),
		string(scope.MCPRead), string(scope.MCPWrite),
		scope.OpenID, scope.OfflineAccess,
	}
}

// TestVocabularyNamesAreWellFormedAndUnique: every name of the vocabulary has
// the shape of a scope name, none is listed twice, and none looks like a bundle.
func TestVocabularyNamesAreWellFormedAndUnique(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}

	for _, s := range scope.Scopes() {
		seen[string(s)] = true
	}

	for _, name := range outsideNames() {
		if seen[name] {
			t.Errorf("%q is defined twice", name)
		}

		seen[name] = true

		if !namePatternOther.MatchString(name) || len(name) > scope.MaxNameBytes || strings.HasPrefix(name, "default:") {
			t.Errorf("%q is not the shape of a scope name", name)
		}
	}
}

// TestOutsideNamesGrantNothing: the OpenID Connect, Pages and protocol names are
// neither known as an authsu scope or bundle, nor admin scopes, nor held by a
// bundle, so a list cannot name them (Names refuses them, Expand ignores them).
func TestOutsideNamesGrantNothing(t *testing.T) {
	t.Parallel()

	for _, name := range outsideNames() {
		if scope.Known(name) {
			t.Errorf("%q is Known, which is authsu's internal scopes and bundles", name)
		}

		if scope.IsAdmin(scope.Scope(name)) {
			t.Errorf("%q is an admin scope", name)
		}

		if (scope.List{name}).Expand().Len() != 0 {
			t.Errorf("a list naming %q grants something", name)
		}
	}

	for _, bundle := range []string{scope.DefaultSession, scope.DefaultAdmin, scope.DefaultUser, scope.DefaultAgent} {
		members, _ := scope.Bundle(bundle)

		for _, s := range members {
			if slices.Contains(outsideNames(), string(s)) {
				t.Errorf("%s holds %q, which is not an internal scope", bundle, s)
			}
		}
	}
}

// TestHolds: a list holds a scope when it names it as written, or, for the authsu
// scopes, when a bundle it names expands to it (Expand). A scope of another
// resource (the Pages scopes, the claims) is held only by being named: no bundle
// contains one, and a name that is a near miss (another case, a space, a prefix) is
// held by nothing. A damaged list (Read) is empty and holds nothing.
func TestHolds(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		list scope.List
		held scope.Scope
		want bool
	}{
		{"an authsu scope, named", scope.List{"agent:read"}, scope.AgentRead, true},
		{"an authsu scope, in a bundle", scope.List{scope.DefaultAgent}, scope.AgentRead, true},
		{"an authsu scope, in no bundle named", scope.List{scope.DefaultAgent}, scope.KeyRead, false},
		{"a pages scope, named", scope.List{"pages:read"}, scope.PagesRead, true},
		{"a pages scope beside others", scope.List{"agent:read", "pages:write", "mcp:read"}, scope.PagesWrite, true},
		{"a pages scope is in no bundle", scope.List{scope.DefaultSession, scope.DefaultAdmin}, scope.PagesRead, false},
		{"a claim, named", scope.List{"profile"}, scope.Profile, true},
		{"a claim, not named", scope.List{"email"}, scope.Profile, false},
		{"a pages scope, another one named", scope.List{"pages:read"}, scope.PagesWrite, false},
		{"another case", scope.List{"Pages:Read"}, scope.PagesRead, false},
		{"a trailing space", scope.List{"pages:read "}, scope.PagesRead, false},
		{"a prefix", scope.List{"pages:"}, scope.PagesRead, false},
		{"the empty list", scope.List{}, scope.PagesRead, false},
		{"the nil list", nil, scope.AgentRead, false},
		{"a damaged list reads as empty", scope.Read("not json"), scope.PagesRead, false},
		{"a list that is not an array reads as empty", scope.Read(`{"pages:read":true}`), scope.PagesRead, false},
		{"a list of numbers reads as empty", scope.Read(`[1]`), scope.PagesRead, false},
		{"a stored list names it", scope.Read(`["pages:read"]`), scope.PagesRead, true},
		{"the empty name is no scope", scope.List{""}, scope.Scope(""), false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.list.Holds(test.held); got != test.want {
				t.Errorf("%v.Holds(%q) = %t, want %t", test.list, test.held, got, test.want)
			}
		})
	}
}
