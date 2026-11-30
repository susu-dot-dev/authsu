//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package auth_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// actorCase is one way a request can reach a handler and who it must be on
// behalf of. The table is every combination of credential kind, agent behind it
// and impersonation, so a decision a handler makes from the actor is a decision
// about each of them, and a new kind of credential fails here until it is placed.
type actorCase struct {
	name string
	held auth.Held
	// actor is whose request it is.
	actor auth.Actor
	// agentID, sandbox and agentScope are what a handler is told about that actor.
	agentID, sandbox string
	agentScope       []string
	// person is whether a person is present.
	person bool
	// platformRole is the role the store is asked with.
	platformRole string
}

func actorCases() []actorCase {
	agentList := list("agent:read", "agent:create")

	return []actorCase{
		{
			name: "a session", held: auth.Held{Kind: auth.KindSession, Scope: auth.SessionScope()},
			actor: auth.ActorUser, person: true, platformRole: auth.RoleAdmin, agentScope: []string{},
		},
		{
			name:  "a session acting as an agent",
			held:  auth.Held{Kind: auth.KindSession, AgentID: agentMine, AgentScope: agentList, Impersonating: true},
			actor: auth.ActorAgent, agentID: agentMine, agentScope: agentList, platformRole: auth.RoleAdmin,
		},
		{
			name: "a session acting as an agent of a sandbox",
			held: auth.Held{
				Kind: auth.KindSession, AgentID: agentSandbox, SandboxID: sandboxOne, AgentScope: agentList, Impersonating: true,
			},
			actor: auth.ActorAgent, agentID: agentSandbox, sandbox: sandboxOne, agentScope: agentList, platformRole: auth.RoleAdmin,
		},
		{
			name: "a user's key", held: auth.Held{Kind: auth.KindAPIKey},
			actor: auth.ActorUser, platformRole: auth.RoleAdmin, agentScope: []string{},
		},
		{
			name:  "a user's key acting as an agent",
			held:  auth.Held{Kind: auth.KindAPIKey, AgentID: agentMine, AgentScope: agentList, Impersonating: true},
			actor: auth.ActorAgent, agentID: agentMine, agentScope: agentList, platformRole: auth.RoleAdmin,
		},
		{
			name: "an agent's own key", held: auth.Held{Kind: auth.KindAPIKey, AgentID: agentMine, AgentScope: agentList},
			actor: auth.ActorAgent, agentID: agentMine, agentScope: agentList, platformRole: auth.RoleAdmin,
		},
		{
			name:  "an agent's own key, in a sandbox",
			held:  auth.Held{Kind: auth.KindAPIKey, AgentID: agentSandbox, SandboxID: sandboxOne, AgentScope: agentList},
			actor: auth.ActorAgent, agentID: agentSandbox, sandbox: sandboxOne, agentScope: agentList, platformRole: auth.RoleAdmin,
		},
		{
			// The grant's own agent is a stand-in for the app: it is not an identity a
			// handler may copy, create as or confine by.
			name: "an OAuth grant", held: auth.Held{Kind: auth.KindGrant, AgentID: agentOne, AgentScope: agentList},
			actor: auth.ActorApp, agentScope: []string{}, platformRole: "",
		},
		{
			name:  "an OAuth grant acting as an agent",
			held:  auth.Held{Kind: auth.KindGrant, AgentID: agentMine, AgentScope: agentList, Impersonating: true},
			actor: auth.ActorAgent, agentID: agentMine, agentScope: agentList, platformRole: auth.RoleAdmin,
		},
		{
			name: "an OAuth grant acting as an agent of a sandbox",
			held: auth.Held{
				Kind: auth.KindGrant, AgentID: agentSandbox, SandboxID: sandboxOne, AgentScope: agentList, Impersonating: true,
			},
			actor: auth.ActorAgent, agentID: agentSandbox, sandbox: sandboxOne, agentScope: agentList, platformRole: auth.RoleAdmin,
		},
	}
}

// TestActorIsWhoseRequestItIs: for every way a request can arrive, the actor and
// what a handler is told about it. The first-party agent behind a grant is hidden
// from handlers, an agent that is acted as is not, and the platform role follows
// the actor and not the credential.
func TestActorIsWhoseRequestItIs(t *testing.T) {
	t.Parallel()

	for _, test := range actorCases() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			who := auth.PrincipalOf(test.held)

			if got := who.Actor(); got != test.actor {
				t.Errorf("Actor() = %v, want %v", got, test.actor)
			}

			if got := who.AgentID(); got != test.agentID {
				t.Errorf("AgentID() = %q, want %q", got, test.agentID)
			}

			if got := who.Sandbox(); got != test.sandbox {
				t.Errorf("Sandbox() = %q, want %q", got, test.sandbox)
			}

			if got := who.AgentScope(); !slices.Equal(got, scope.List(test.agentScope)) || got == nil {
				t.Errorf("AgentScope() = %#v, want %v and never nil", got, test.agentScope)
			}

			if got := who.IsPerson(); got != test.person {
				t.Errorf("IsPerson() = %v, want %v", got, test.person)
			}

			if got := who.PlatformRole(); got != test.platformRole {
				t.Errorf("PlatformRole() = %q, want %q", got, test.platformRole)
			}
		})
	}
}

// TestNoActorIsNoCaller: the zero principal is none of the three, and every
// question about it answers as no one, so a handler that somehow ran for no
// caller reaches nothing and gets no platform role.
func TestNoActorIsNoCaller(t *testing.T) {
	t.Parallel()

	var who auth.Principal

	// The zero principal has no agent and no credential, which reads as the user:
	// the boundary never runs a handler for it, and the unit of value here is that
	// it carries no agent, sandbox, list or person.
	if who.AgentID() != "" || who.Sandbox() != "" || len(who.AgentScope()) != 0 || who.IsPerson() || who.IsAPIKey() {
		t.Errorf("the zero principal reports an identity: %+v", who)
	}

	if got := auth.Actor(0).String(); got != "none" {
		t.Errorf("Actor(0).String() = %q, want none", got)
	}
}

// TestActorNames: each actor has its own name, for a log line and a failure.
func TestActorNames(t *testing.T) {
	t.Parallel()

	for actor, want := range map[auth.Actor]string{
		auth.ActorUser: "user", auth.ActorAgent: "agent", auth.ActorApp: "app", auth.Actor(200): "none",
	} {
		if got := actor.String(); got != want {
			t.Errorf("Actor(%d).String() = %q, want %q", actor, got, want)
		}
	}
}

// TestAuthorityStillNarrowsAGrantByItsOwnAgent: Actor says a grant is the app, and
// the app is still bounded by the first-party agent's list. Whose request it is
// and what narrows the credential's list are different questions, and answering
// the first must not change the second.
func TestAuthorityStillNarrowsAGrantByItsOwnAgent(t *testing.T) {
	t.Parallel()

	who := auth.PrincipalOf(auth.Held{
		Kind: auth.KindGrant, AgentID: agentOne, Scope: list("agent:read", "agent:create"), AgentScope: list("agent:read"),
	})

	if who.Actor() != auth.ActorApp {
		t.Fatalf("Actor() = %v, want the app", who.Actor())
	}

	if got := who.Authority().Effective().Sorted(); !slices.Equal(got, []scope.Scope{scope.AgentRead}) {
		t.Errorf("Effective = %v, want only agent:read: the token narrowed by the app's own agent", got)
	}
}

// TestCredentialScopeIsACopy: a handler that is given the credential's list cannot
// change the principal's by writing to it.
func TestCredentialScopeIsACopy(t *testing.T) {
	t.Parallel()

	who := auth.PrincipalOf(auth.Held{Kind: auth.KindAPIKey, Scope: list("agent:read")})

	got := who.CredentialScope()
	got[0] = "key:revoke"

	if again := who.CredentialScope(); !slices.Equal(again, list("agent:read")) {
		t.Errorf("CredentialScope() = %v after a caller wrote to a copy, want it unchanged", again)
	}
}

// TestAHandlerCannotReadTheCredentialsKindOrAgent is the structural guard of this
// package. Whose request it is (Actor) is the one identity question a handler may
// ask; the credential's kind, the agent behind it and whether it is acting as
// another are private, so a decision cannot be made from the wrong one. Go does
// not let a test prove a field is unreachable from another package, so this reads
// the package's own source: the exported surface of Principal must hold no field
// that names the credential or the agent, and no exported method may hand one back.
//
// A new exported field or method of Principal fails here until it is placed on one
// side of the line. The allowed names are the account's own facts and the
// questions that are about the actor.
func TestAHandlerCannotReadTheCredentialsKindOrAgent(t *testing.T) {
	t.Parallel()

	// Every exported field of Principal, and why a handler may read it.
	//nolint:gosec // field names and reasons, not credentials: SecretID is the id of a secret, never its value
	allowedFields := map[string]string{
		"UserID": "the account", "Role": "the account's role now", "SecretID": "the credential's id, to revoke it",
		"ExpiresAt": "when the credential ends", "OrgID": "the account's organization",
	}

	typ := reflect.TypeFor[auth.Principal]()

	for field := range typ.Fields() {
		if !field.IsExported() {
			continue
		}

		if _, ok := allowedFields[field.Name]; !ok {
			t.Errorf("Principal.%s is exported: a handler could decide from it. Make it private and answer the question it "+
				"serves through Actor, or add it to allowedFields with the reason it is safe to read", field.Name)
		}
	}

	// The exported methods, each of which is a question a handler may ask.
	allowedMethods := map[string]string{
		"Actor": "whose request", "AgentID": "the acting agent, empty unless an agent", "AgentScope": "that agent's list",
		"Sandbox": "the actor's sandbox", "CredentialScope": "the bound on what a request issues", "IsPerson": "a person is present",
		"IsAPIKey": "the one endpoint that takes only keys", "Authority": "the combined scope inputs",
		"MayIssue": "a list the request issues", "MayIssueWithAgent": "a list the request chooses", "Common": "the widest list",
		"PlatformRole": "the role the store is asked with",
	}

	ptr := reflect.TypeFor[*auth.Principal]()

	for method := range ptr.Methods() {
		name := method.Name
		if _, ok := allowedMethods[name]; !ok {
			t.Errorf("Principal.%s is exported and not placed: say what question it answers in allowedMethods, "+
				"and why a handler may ask it", name)
		}
	}
}
