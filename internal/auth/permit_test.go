//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package auth_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// permitCase is the inputs of one request and what each question about them must answer.
type permitCase struct {
	name string
	// who is the Authority: a credential's list, the agent's, and the role.
	who auth.Authority
	// needed is the route's scope, and want what Permits answers for it.
	needed scope.Scope
	want   auth.Verdict
}

// sessionAuthority is a session of a user with role: default:session, no agent.
func asSession(role string) auth.Authority {
	return auth.Authority{Credential: auth.SessionScope(), Agent: nil, AgentActing: false, Role: role}
}

// keyAuthority is a user's own API key (no agent) of a user with role.
func asKey(role string, held ...string) auth.Authority {
	return auth.Authority{Credential: list(held...), Agent: nil, AgentActing: false, Role: role}
}

// asAgent is an agent's API key: the key's list, narrowed by the agent's.
func asAgent(role string, key, agent scope.List) auth.Authority {
	return auth.Authority{Credential: key, Agent: agent, AgentActing: true, Role: role}
}

// permitCases is the table behind Permits, Effective and Principal.Authority.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func permitCases() []permitCase {
	const (
		admin  = auth.RoleAdmin
		member = roleMember
	)

	return []permitCase{
		// A requirement of none is met by anything, even nothing.
		{"no scope needed: a session", asSession(member), "", auth.Permitted},
		{"no scope needed: an empty key", asKey(member), "", auth.Permitted},
		{
			"no scope needed: an agent with empty lists",
			asAgent(member, list(), list()), "", auth.Permitted,
		},
		{"no scope needed: the zero authority", auth.Authority{}, "", auth.Permitted},

		// Sessions are default:session, limited only by the role.
		{"session: a member's own scope", asSession(member), scope.AgentRead, auth.Permitted},
		{
			"session: a member's non-admin scope that is not in default:user",
			asSession(member), scope.MemberRevoke, auth.Permitted,
		},
		{"session: a member and an admin scope", asSession(member), scope.UserRead, auth.NeedsAdmin},
		{"session: an admin and an admin scope", asSession(admin), scope.UserRead, auth.Permitted},
		{"session: an admin and an ordinary scope", asSession(admin), scope.KeyCreate, auth.Permitted},
		{"session: an unrecognised role is not an admin", asSession("root"), scope.UserRead, auth.NeedsAdmin},
		{"session: the role is case sensitive", asSession("Admin"), scope.UserRead, auth.NeedsAdmin},
		{"session: no role at all is not an admin", asSession(""), scope.UserRead, auth.NeedsAdmin},

		// A user's own key: its list only.
		{"user key: a listed scope", asKey(member, "agent:read"), scope.AgentRead, auth.Permitted},
		{"user key: an unlisted scope", asKey(member, "agent:read"), scope.AgentCreate, auth.LacksScope},
		{"user key: an empty list holds nothing", asKey(member), scope.AgentRead, auth.LacksScope},
		{
			"user key: default:user holds a non-admin scope",
			asKey(member, scope.DefaultUser), scope.AgentCreate, auth.Permitted,
		},
		{
			"user key: default:user leaves out member:revoke",
			asKey(member, scope.DefaultUser), scope.MemberRevoke, auth.LacksScope,
		},
		{
			"user key: member:revoke can be named",
			asKey(member, scope.DefaultUser, "member:revoke"), scope.MemberRevoke, auth.Permitted,
		},
		{
			"user key: default:agent is a small bundle",
			asKey(member, scope.DefaultAgent), scope.AgentRead, auth.Permitted,
		},
		{
			"user key: default:agent does not hold agent:create",
			asKey(member, scope.DefaultAgent), scope.AgentCreate, auth.LacksScope,
		},
		{
			"user key: default:session holds every scope",
			asKey(member, scope.DefaultSession), scope.SandboxRevoke, auth.Permitted,
		},

		// The role is judged before the list: a member is told about the role,
		// an admin about the scope.
		{"admin scope: a member whose key names it", asKey(member, "user:read"), scope.UserRead, auth.NeedsAdmin},
		{
			"admin scope: a member whose key names every scope",
			asKey(member, scope.DefaultSession), scope.UserRead, auth.NeedsAdmin,
		},
		{"admin scope: a member whose key names none", asKey(member), scope.UserRead, auth.NeedsAdmin},
		{"admin scope: an admin whose key names it", asKey(admin, "user:read"), scope.UserRead, auth.Permitted},
		{"admin scope: an admin whose key lacks it", asKey(admin, "agent:read"), scope.UserRead, auth.LacksScope},
		{
			"admin scope: an admin on default:user, which has none",
			asKey(admin, scope.DefaultUser), scope.UserRead, auth.LacksScope,
		},
		{
			"admin scope: an admin on default:session",
			asKey(admin, scope.DefaultSession), scope.InvitationCreate, auth.Permitted,
		},
		{
			"admin scope: an admin on default:admin",
			asKey(admin, scope.DefaultAdmin), scope.InvitationCreate, auth.Permitted,
		},
		{
			"admin scope: a member on default:admin is still not an admin",
			asKey(member, scope.DefaultAdmin), scope.UserRevoke, auth.NeedsAdmin,
		},
		{
			"user key: default:admin holds every non-admin scope too",
			asKey(member, scope.DefaultAdmin), scope.SandboxRevoke, auth.Permitted,
		},

		// An agent: the key's list narrowed by the agent's.
		{
			"agent key: in both lists",
			asAgent(member, list("agent:read"), list("agent:read")), scope.AgentRead, auth.Permitted,
		},
		{
			"agent key: in the key, not in the agent",
			asAgent(member, list("agent:read", "agent:create"), list("agent:read")), scope.AgentCreate, auth.LacksScope,
		},
		{
			"agent key: in the agent, not in the key",
			asAgent(member, list("agent:read"), list("agent:read", "agent:create")), scope.AgentCreate, auth.LacksScope,
		},
		{
			"agent key: an empty agent list narrows everything away",
			asAgent(member, list(scope.DefaultSession), list()), scope.AgentRead, auth.LacksScope,
		},
		{
			"agent key: an empty key list holds nothing whatever the agent holds",
			asAgent(member, list(), list(scope.DefaultSession)), scope.AgentRead, auth.LacksScope,
		},
		{
			"agent key: an agent that is not acting is not consulted",
			auth.Authority{Credential: list("agent:read"), Agent: list(), AgentActing: false, Role: member},
			scope.AgentRead, auth.Permitted,
		},
		{
			"agent key: the key is narrower than the agent",
			asAgent(member, list("key:read"), list(scope.DefaultUser)), scope.KeyCreate, auth.LacksScope,
		},
		{
			"agent key: the agent is narrower than the key",
			asAgent(member, list(scope.DefaultUser), list(scope.DefaultAgent)), scope.KeyCreate, auth.LacksScope,
		},
		{
			"agent key: the agent is narrower than the key, and the scope is the agent's",
			asAgent(member, list(scope.DefaultUser), list(scope.DefaultAgent)), scope.AgentRead, auth.Permitted,
		},
		{
			"agent key: bundles on both sides expand and intersect",
			asAgent(member, list(scope.DefaultUser), list(scope.DefaultUser)), scope.KeyCreate, auth.Permitted,
		},
		{
			"agent key: a bundle on one side and the scope named on the other",
			asAgent(member, list(scope.DefaultUser), list("key:create")), scope.KeyCreate, auth.Permitted,
		},
		{
			"agent key: a member's agent cannot reach an admin scope on every scope",
			asAgent(member, list(scope.DefaultSession), list(scope.DefaultSession)), scope.UserRead, auth.NeedsAdmin,
		},
		{
			"agent key: an admin's agent with both lists naming the admin scope",
			asAgent(admin, list("user:read"), list("user:read")), scope.UserRead, auth.Permitted,
		},
		{
			"agent key: an admin's agent whose agent list lacks the admin scope",
			asAgent(admin, list(scope.DefaultSession), list(scope.DefaultUser)), scope.UserRead, auth.LacksScope,
		},

		// Names the code does not know grant nothing, even in both lists.
		{
			"unknown names: only unknown names",
			asKey(member, "nope:read", "default:nothing"), scope.AgentRead, auth.LacksScope,
		},
		{
			"unknown names: beside a known one",
			asKey(member, "nope:read", "agent:read"), scope.AgentRead, auth.Permitted,
		},
		{
			"unknown names: the same unknown name in the key and the agent",
			asAgent(member, list("nope:read"), list("nope:read")), scope.AgentRead, auth.LacksScope,
		},
		{
			"unknown names: an unknown name beside a known one on each side",
			asAgent(member, list("nope:read", "agent:read"), list("agent:read", "also:gone")), scope.AgentRead, auth.Permitted,
		},
		{
			"unknown names: a scope spelled as another case",
			asKey(member, "Agent:Read"), scope.AgentRead, auth.LacksScope,
		},
		{"unknown names: a scope with whitespace", asKey(member, " agent:read"), scope.AgentRead, auth.LacksScope},
		{"unknown names: the empty name", asKey(member, ""), scope.AgentRead, auth.LacksScope},
		{
			"unknown required scope is not granted by a bundle",
			asKey(member, scope.DefaultSession), "nope:read", auth.LacksScope,
		},
		{"unknown required scope is not an admin scope", asSession(member), "nope:read", auth.LacksScope},
	}
}

// TestPermits is the one function that combines the role, the credential's list and the agent's.
func TestPermits(t *testing.T) {
	t.Parallel()

	for _, test := range permitCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := test.who.Permits(test.needed); got != test.want {
				t.Errorf("Permits(%q) = %v, want %v", test.needed, got, test.want)
			}
		})
	}
}

// TestPermitsAgreesWithEffective: outside the role gate, Permits is exactly
// membership in Effective, so the two cannot drift apart.
func TestPermitsAgreesWithEffective(t *testing.T) {
	t.Parallel()

	for _, test := range permitCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			effective := test.who.Effective()

			asAdmin := test.who
			asAdmin.Role = auth.RoleAdmin

			if !slices.Equal(effective.Sorted(), asAdmin.Effective().Sorted()) {
				t.Errorf("Effective depends on the role: %v vs %v", effective.Sorted(), asAdmin.Effective().Sorted())
			}

			if test.needed == "" {
				return
			}

			// As an administrator no role gate remains.
			wantAdmin := auth.LacksScope
			if effective.Has(test.needed) {
				wantAdmin = auth.Permitted
			}

			if got := asAdmin.Permits(test.needed); got != wantAdmin {
				t.Errorf("as an admin Permits(%q) = %v, want %v from Effective %v",
					test.needed, got, wantAdmin, effective.Sorted())
			}

			// A member never gets more than an administrator with the same lists.
			if member := test.who.Permits(test.needed); member == auth.Permitted && wantAdmin != auth.Permitted {
				t.Errorf("Permits(%q) = Permitted for a role that is not weaker than an admin", test.needed)
			}
		})
	}
}

// TestPrincipalAuthority: Authority reads the Principal's stored lists, role and
// agent flag as they are, and nothing else.
func TestPrincipalAuthority(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		who  auth.Principal
		want auth.Authority
	}{
		{
			"a session",
			auth.Principal{Role: roleMember, Kind: auth.KindSession, Scope: auth.SessionScope(), AgentScope: list()},
			auth.Authority{Credential: auth.SessionScope(), Agent: list(), AgentActing: false, Role: roleMember},
		},
		{
			"a user's key",
			auth.Principal{Role: auth.RoleAdmin, Kind: auth.KindAPIKey, Scope: list("key:read"), AgentScope: list()},
			auth.Authority{Credential: list("key:read"), Agent: list(), AgentActing: false, Role: auth.RoleAdmin},
		},
		{
			"an agent's key",
			auth.Principal{
				Role: roleMember, Kind: auth.KindAPIKey, AgentID: agentOne,
				Scope: list("key:read"), AgentScope: list("agent:read"),
			},
			auth.Authority{Credential: list("key:read"), Agent: list("agent:read"), AgentActing: true, Role: roleMember},
		},
		{
			"an agent with an empty list is still an agent",
			auth.Principal{
				Role: roleMember, Kind: auth.KindAPIKey, AgentID: agentOne, Scope: list("key:read"), AgentScope: list(),
			},
			auth.Authority{Credential: list("key:read"), Agent: list(), AgentActing: true, Role: roleMember},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := test.who.Authority()
			if got.Role != test.want.Role || got.AgentActing != test.want.AgentActing ||
				!slices.Equal(got.Credential, test.want.Credential) || !slices.Equal(got.Agent, test.want.Agent) {
				t.Errorf("Authority() = %+v, want %+v", got, test.want)
			}
		})
	}
}

// refusalOf is the code and description Access answers for each verdict, which
// clients match on. Permitted has none.
func refusalOf(v auth.Verdict, needed scope.Scope) (string, string) {
	switch v {
	case auth.NeedsAdmin:
		return auth.CodeForbidden, "administrator access is required"
	case auth.LacksScope:
		return auth.CodeInsufficientScope, "this credential lacks the scope " + string(needed)
	case auth.Permitted:
		return auth.CodeForbidden, "a signed-in session is required"
	}

	return "", ""
}

// TestAccessUsesPermits drives each verdict into the refusal a caller sees. The
// route also requires a session, so a Permitted scope is refused by that alone.
func TestAccessUsesPermits(t *testing.T) {
	t.Parallel()

	for _, test := range permitCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			who := auth.Principal{
				Role: test.who.Role, Kind: auth.KindAPIKey, AgentID: "",
				Scope: test.who.Credential, AgentScope: test.who.Agent,
			}
			if test.who.AgentActing {
				who.AgentID = agentOne
			}

			failure := apierr.As(auth.CheckAccess(auth.Access{Scope: test.needed}.Sessions().WithoutAgents().InSandbox(), who))
			if failure == nil {
				t.Fatal("the key was not refused")
			}

			wantCode, wantText := refusalOf(test.want, test.needed)
			if failure.Kind != apierr.Forbidden || failure.Code != wantCode || failure.Description != wantText {
				t.Errorf("refusal = %v %s %q, want 403 %s %q", failure.Kind, failure.Code, failure.Description, wantCode, wantText)
			}
		})
	}
}

// issuer is a principal of kind that holds the lists given: the credential's own, and the acting agent's when agent is
// set.
func issuer(kind string, key scope.List, agent *scope.List) auth.Principal {
	who := auth.Principal{Role: roleMember, Kind: kind, Scope: key}

	if agent != nil {
		who.AgentID, who.AgentScope = agentOne, *agent
	}

	return who
}

func listPtr(names ...string) *scope.List {
	held := list(names...)

	return &held
}

// issuanceCase is one request for a list by an issuer, and what must come of it.
type issuanceCase struct {
	name      string
	who       auth.Principal
	rule      auth.Rule
	requested *scope.List
	// want is the list issued, and refused the expected refusal instead.
	want    []string
	refused bool
}

//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func issuanceCases() []issuanceCase {
	const strict, user = auth.Strict, auth.UserChooses

	userKey := issuer(auth.KindAPIKey, list("key:create", "key:read"), nil)
	agentKey := issuer(auth.KindAPIKey, list("key:create", "key:read"), listPtr("key:create", "org:read"))
	token := issuer(auth.KindOAuthAccess, list("key:create", "key:read"), listPtr("key:create", "org:read"))
	userToken := issuer(auth.KindOAuthAccess, list("key:create"), nil)
	session := issuer(auth.KindSession, auth.SessionScope(), nil)

	return []issuanceCase{
		// A session is the person: it chooses freely under every rule, and defaults to what the route says.
		{"session: nothing asked is the default", session, strict, nil, []string{"default:user"}, false},
		{
			"session: anything asked", session, strict, listPtr("default:admin", "user:read"),
			[]string{"default:admin", "user:read"}, false,
		},
		{"session: empty", session, user, listPtr(), []string{}, false},

		// A user's own key is bounded as written under Strict, and chooses freely under UserChooses.
		{
			"user key, strict: nothing asked is its own list", userKey, strict, nil,
			[]string{"key:create", "key:read"}, false,
		},
		{
			"user key, strict: equal", userKey, strict, listPtr("key:create", "key:read"),
			[]string{"key:create", "key:read"}, false,
		},
		{
			"user key, strict: another order", userKey, strict, listPtr("key:read", "key:create"),
			[]string{"key:read", "key:create"}, false,
		},
		{"user key, strict: a subset", userKey, strict, listPtr("key:read"), []string{"key:read"}, false},
		{"user key, strict: empty", userKey, strict, listPtr(), []string{}, false},
		{"user key, strict: one beyond", userKey, strict, listPtr("key:read", "agent:read"), nil, true},
		{"user key, strict: a bundle", userKey, strict, listPtr("default:user"), nil, true},
		{"user key, strict: the session bundle", userKey, strict, listPtr("default:session"), nil, true},
		{"user key, strict: an unknown name it also holds", issuer(auth.KindAPIKey, list("nope:read"), nil), strict,
			listPtr("nope:read"), []string{"nope:read"}, false},
		{"user key, user: nothing asked is the default", userKey, user, nil, []string{"default:user"}, false},
		{"user key, user: beyond itself", userKey, user, listPtr("default:session"), []string{"default:session"}, false},

		// An agent's key is bounded by the key's list and the agent's, whichever the rule.
		{"agent key: nothing asked is the common entries", agentKey, strict, nil, []string{"key:create"}, false},
		{"agent key: nothing asked, rule user", agentKey, user, nil, []string{"key:create"}, false},
		{"agent key: the common entry", agentKey, strict, listPtr("key:create"), []string{"key:create"}, false},
		{"agent key: empty", agentKey, strict, listPtr(), []string{}, false},
		{"agent key: held only by the key", agentKey, strict, listPtr("key:read"), nil, true},
		{"agent key: held only by the agent", agentKey, strict, listPtr("org:read"), nil, true},
		{"agent key: held only by the agent, rule user", agentKey, user, listPtr("org:read"), nil, true},
		{"agent key: common and beyond", agentKey, strict, listPtr("key:create", "key:read"), nil, true},
		{"agent key: a bundle", agentKey, strict, listPtr("default:agent"), nil, true},
		{"agent with nothing: nothing asked is empty", issuer(auth.KindAPIKey, list("key:create"), listPtr()), strict, nil,
			[]string{}, false},
		{"agent with nothing: anything asked", issuer(auth.KindAPIKey, list("key:create"), listPtr()), strict,
			listPtr("key:create"), nil, true},

		// An OAuth token is bounded by the token's list and its agent's, and never chooses freely.
		{"token: nothing asked is the common entries", token, strict, nil, []string{"key:create"}, false},
		{"token: nothing asked, rule user", token, user, nil, []string{"key:create"}, false},
		{"token: the common entry", token, strict, listPtr("key:create"), []string{"key:create"}, false},
		{"token: held only by the token", token, strict, listPtr("key:read"), nil, true},
		{"token: held only by the agent", token, strict, listPtr("org:read"), nil, true},
		{"token: beyond itself, rule user", token, user, listPtr("default:user"), nil, true},
		{"a user's token: its own list", userToken, strict, nil, []string{"key:create"}, false},
		{"a user's token: beyond itself, rule user", userToken, user, listPtr("key:read"), nil, true},
	}
}

// TestIssueBoundsEveryKind: every credential kind against every relation of the requested list to what it holds.
// Whatever is issued is within the issuer's own list and the acting agent's, except for the person at a session,
// who is the one named exception, and a user's own key under the rule that says a user chooses freely.
func TestIssueBoundsEveryKind(t *testing.T) {
	t.Parallel()

	for _, test := range issuanceCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := test.who.Issue(test.rule, test.requested, list("default:user")).Get()

			if test.refused {
				if !errors.Is(err, scope.ErrExceedsIssuer) {
					t.Fatalf("Issue = %v, %v, want the refusal", got.List(), err)
				}

				if len(got.List()) != 0 {
					t.Errorf("a refusal returned the list %v", got.List())
				}

				return
			}

			if err != nil || !slices.Equal(got.List(), scope.List(test.want)) || got.JSON() != scope.List(test.want).JSON() {
				t.Errorf("Issue = %v, %v, want %v", got.List(), err, test.want)
			}
		})
	}
}

// powerset is every list of names, in every combination.
func powerset(names []string) []scope.List {
	lists := make([]scope.List, 0, 1<<len(names))

	for mask := range 1 << len(names) {
		held := scope.List{}

		for i, name := range names {
			if mask&(1<<i) != 0 {
				held = append(held, name)
			}
		}

		lists = append(lists, held)
	}

	return lists
}

// withinEffective reports a scope that wanted, issued under the strict rule, holds beyond who's effective scopes.
func withinEffective(who auth.Principal, wanted scope.List) (scope.Scope, bool) {
	issued, err := who.Issue(auth.Strict, &wanted, nil).Get()
	if err != nil {
		return "", true
	}

	effective := who.Authority().Effective()

	for _, s := range issued.List().Expand().Sorted() {
		if !effective.Has(s) {
			return s, false
		}
	}

	return "", true
}

// TestIssuedNeverExceedsTheEffectiveScopes: for every request, what is issued to a delegate under the strict rule
// expands to nothing its own credential, narrowed by its agent, may not use. Only the person at a session is
// exempt, and only a user's own key under the rule that lets a user choose.
func TestIssuedNeverExceedsTheEffectiveScopes(t *testing.T) {
	t.Parallel()

	lists := powerset([]string{
		scope.DefaultAgent, scope.DefaultUser, "agent:read", "agent:create", "org:read", "sandbox:create",
	})

	for _, kind := range []string{auth.KindAPIKey, auth.KindOAuthAccess} {
		for _, key := range lists {
			for step := 0; step < len(lists); step += 5 {
				for _, acting := range []*scope.List{nil, &lists[step]} {
					for _, wanted := range lists {
						if s, ok := withinEffective(issuer(kind, key, acting), wanted); !ok {
							t.Fatalf("%s %v agent %v issued %v, which holds %s beyond the effective scopes", kind, key, acting, wanted, s)
						}
					}
				}
			}
		}
	}
}

// TestIssueKeyOnlyIgnoresTheAgent: the bound of a create that pins the new agent to the acting one is the
// credential's own list, whatever the agent holds.
func TestIssueKeyOnlyIgnoresTheAgent(t *testing.T) {
	t.Parallel()

	who := issuer(auth.KindAPIKey, list("key:read", "org:read"), listPtr("key:read"))

	allowed, err := who.IssueKeyOnly(listPtr("org:read")).Get()
	if err != nil || !slices.Equal(allowed.List(), list("org:read")) {
		t.Errorf("IssueKeyOnly(org:read) = %v, %v, want it allowed: the agent's list is not this bound", allowed.List(), err)
	}

	_, err = who.IssueKeyOnly(listPtr("agent:read")).Get()
	if !errors.Is(err, scope.ErrExceedsIssuer) {
		t.Errorf("IssueKeyOnly(agent:read) = %v, want the refusal", err)
	}

	widest, err := who.IssueKeyOnly(nil).Get()
	if err != nil || !slices.Equal(widest.List(), list("key:read", "org:read")) {
		t.Errorf("IssueKeyOnly(nil) = %v, %v, want the credential's own list", widest.List(), err)
	}
}
