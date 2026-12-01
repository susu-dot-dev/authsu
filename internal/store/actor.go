package store

// ProtectedRole is the role of a platform administrator. The store, not its caller, decides that
// holders of it are protected from revocation and are the account whose removal must leave another;
// no operation takes it as a parameter. See docs/permissions_design.md.
const ProtectedRole = "admin"

// Actor is who an operation acts for: an unrevoked account and whether it has the platform
// administrator's override, which lets it reach every organization and account. The fields are
// unexported and ActorFor is the only way to make one, so a feature cannot name a role, or pass an
// empty one that reads as "no override" by accident: only internal/auth decides the override, from the
// credential presented (TestOnlyAuthMakesAnActor).
type Actor struct {
	id       string
	override bool
}

// ActorFor is the Actor of the account id, with the override when overrides. It is for internal/auth.
func ActorFor(id string, overrides bool) Actor { return Actor{id: id, override: overrides} }

// ID is the account the actor acts for.
func (a Actor) ID() string { return a.id }

// Overrides reports whether the actor has the platform administrator's override.
func (a Actor) Overrides() bool { return a.override }

// overrideArg is the actor's override as the 0 or 1 a statement binds.
func (a Actor) overrideArg() int64 {
	if a.override {
		return 1
	}

	return 0
}

// actorArgs are the arguments every statement built on the caller conditions (orgs.go) starts with,
// in the order of their placeholders: ?1 the subject, ?2 the actor, ?3 whether it overrides and ?4
// the protected role. Only this builds them, so no statement can be handed a role by a caller.
func (a Actor) actorArgs(subject string) []any {
	return []any{subject, a.id, a.overrideArg(), ProtectedRole}
}
