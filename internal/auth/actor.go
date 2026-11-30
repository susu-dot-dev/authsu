package auth

import (
	"slices"

	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Actor is whose request this is, which is not the same as which credential
// carried it. It is the one thing a handler may ask about the caller's identity:
// every decision about what a request reaches, where it creates and how it is
// asked of the store is a decision about the actor.
//
// The credential's kind is deliberately not available to handlers. A request
// that names an agent to act as (docs/permissions_design.md) keeps its credential
// and changes its actor, so a decision read from the credential answers for a
// caller who is no longer there. Reading the kind was the mistake that let a
// grant acting as a sandboxed agent see every sandbox, and a grant acting as an
// agent create as the first-party app does. With the kind private, a handler
// that needs to treat three callers differently has to switch on Actor, and the
// exhaustive linter makes a new case a compile-time-visible gap in every switch.
//
// The zero Actor is not one of the three. Principal.Actor never returns it, and a
// decision that is somehow made for an actor it does not place is made as the
// narrowest of the three, the agent, so being unknown never widens anything.
type Actor uint8

// The callers a request can be on behalf of.
const (
	_ Actor = iota

	// ActorUser is the user themselves: a session, or one of their own keys. It
	// reaches everything the user owns, as far as its scope list allows.
	ActorUser

	// ActorAgent is one of the user's agents: its own key, or any credential of
	// the user that names it. It is confined to its sandbox, or to ordinary agents
	// when it has none, and it can never create more than it is.
	ActorAgent

	// ActorApp is the first-party app signed in on the user's behalf: an OAuth
	// grant that is not acting as another agent. It manages the user's sandboxes
	// and is trusted with neither the user's whole inventory nor the platform
	// administrator's override.
	ActorApp
)

// Choices is what a decision does for each of the three actors. It is how a handler
// decides from the actor: there is no switch to leave a case out of and no default
// to fall into, because ByActor needs one value for each, and a value for an actor
// added later is a field every caller's literal must then fill.
type Choices[T any] struct {
	User, Agent, App T
}

// ByActor is the choice for whose request this is. The values are all computed
// before the choice is made, so they must be cheap and free of effects: they are
// descriptions of what to do, like a store reach or a refusal, and not the doing.
func ByActor[T any](who Principal, choices Choices[T]) T {
	switch who.Actor() {
	case ActorApp:
		return choices.App
	case ActorAgent:
		return choices.Agent
	case ActorUser:
		return choices.User
	}

	// Actor returns only the three values above, so this is not reached. If it ever
	// returned another, the exhaustive linter reports it at the switch, and until
	// then an unplaced actor is given the agent's choice: the narrowest, because the
	// agent is the one actor that is confined and may create nothing more than itself.
	// coverage:ignore: Actor returns only the three values above
	return choices.Agent
}

// String names the actor for a log or a test failure.
func (a Actor) String() string {
	switch a {
	case ActorUser:
		return "user"
	case ActorAgent:
		return "agent"
	case ActorApp:
		return "app"
	default:
		return "none"
	}
}

// Actor is whose request this is. It is computed from every part of the
// principal that bears on it, here and nowhere else:
//
//   - A grant is the app, unless it names an agent to act as, and then it is that
//     agent. The grant's own first-party agent is a stand-in for the app and does
//     not make the request an agent's.
//   - Any other credential with an agent is that agent: its own key, or a session
//     or key that names it.
//   - Anything left is the user.
func (p Principal) Actor() Actor {
	switch {
	case p.kind == KindGrant && !p.impersonating:
		return ActorApp
	case p.agentID != "":
		return ActorAgent
	default:
		return ActorUser
	}
}

// AgentID is the agent whose request this is, and "" unless the actor is an
// agent. For the app it is "": the first-party agent a grant is held by is a
// stand-in and no one's identity, so a decision that would read it (who created
// this, whose list to copy) gets nothing to confuse it with an agent.
func (p Principal) AgentID() string {
	if p.Actor() != ActorAgent {
		return ""
	}

	return p.agentID
}

// AgentScope is the acting agent's own list, and empty unless the actor is an
// agent.
func (p Principal) AgentScope() scope.List {
	if p.Actor() != ActorAgent {
		return scope.List{}
	}

	return p.agentScope
}

// Sandbox is the sandbox the actor is confined to, and "" for a user, the app and
// an agent that has none. Only an agent is ever confined, so a decision about
// confinement cannot be made from a credential that is not acting as one.
func (p Principal) Sandbox() string {
	if p.Actor() != ActorAgent {
		return ""
	}

	return p.sandboxID
}

// confined is whether the stored row behind the credential puts it in a sandbox,
// whoever the request is on behalf of. The boundary refuses on this and not on
// Sandbox: confinement is a fact about the credential's rows and it must fail
// closed. An OAuth grant is held by an agent the store admits only outside a
// sandbox, so the app is never confined today; if that statement were ever
// relaxed, a grant whose row carried a sandbox would otherwise read as the app
// (Sandbox is "" for it) and walk past every route that has not opted in. Handlers
// get Sandbox, which is the actor's, and never this.
func (p Principal) confined() bool { return p.sandboxID != "" }

// CredentialScope is the credential's own list, as stored: what the credential
// may do before the actor narrows it. It is the bound on a credential the request
// issues (MayIssue), not a statement about the actor.
func (p Principal) CredentialScope() scope.List { return slices.Clone(p.scope) }

// IsPerson is whether a person is present: a passkey session that is not acting
// as an agent. It is what a route that needs a passkey ceremony, and a response
// that may carry a secret in plaintext, ask. A session that names an agent is a
// model's request in a person's cookie, so it is not a person.
func (p Principal) IsPerson() bool { return p.kind == KindSession && !p.impersonating }

// IsAPIKey is whether the credential presented is an API key, of the user or of
// an agent. It is about the credential, which is all the one endpoint that asks
// (the MCP endpoint, which takes only keys) cares about.
func (p Principal) IsAPIKey() bool { return p.kind == KindAPIKey }
