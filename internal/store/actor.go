package store

// ProtectedRole is the role of a platform administrator. The store, not its caller, decides that
// holders of it are protected from revocation and are the account whose removal must leave another;
// no operation takes it as a parameter. See docs/permissions_design.md.
const ProtectedRole = "admin"

// Reach is how far a caller's authority extends over other people's organizations and accounts. It is
// a closed set with unexported values, so a feature cannot name one: only internal/auth makes them
// (TestOnlyAuthMakesACaller), from what the route declared.
type Reach struct{ any bool }

// OwnOrgs is the reach of a caller who acts only on what their own standing in an organization allows.
// The zero Reach is this one, so a forgotten reach can never reach further than the caller's own.
func OwnOrgs() Reach { return Reach{any: false} }

// AnyOrg is the reach of a platform administrator on a route that is declared platform-wide. It only
// has effect while the account is a platform administrator, which the write checks.
func AnyOrg() Reach { return Reach{any: true} }

// Any reports whether the reach covers every organization.
func (r Reach) Any() bool { return r.any }

// Caller is who an operation acts for: an unrevoked account and how far its authority reaches. The
// fields are unexported and CallerFor is the only way to make one, so a feature cannot name a role,
// or pass an empty one that reads as "no reach" by accident: only internal/auth decides the reach,
// from what the route declared (TestOnlyAuthMakesACaller).
type Caller struct {
	id    string
	reach Reach
}

// CallerFor is the Caller of the account id with the given reach. It is for internal/auth.
func CallerFor(id string, reach Reach) Caller { return Caller{id: id, reach: reach} }

// ID is the account the caller acts for.
func (c Caller) ID() string { return c.id }

// Reach is how far the caller's authority extends.
func (c Caller) Reach() Reach { return c.reach }

// reachArg is the caller's reach as the 0 or 1 a statement binds.
func (c Caller) reachArg() int64 {
	if c.reach.any {
		return 1
	}

	return 0
}

// callerArgs are the arguments every statement built on the caller conditions (orgs.go) starts with,
// in the order of their placeholders: ?1 the subject, ?2 the caller, ?3 whether its reach is any
// organization and ?4 the protected role. Only this builds them, so no statement can be handed a role
// by a caller.
func (c Caller) callerArgs(subject string) []any {
	return []any{subject, c.id, c.reachArg(), ProtectedRole}
}
