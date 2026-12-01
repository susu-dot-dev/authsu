package auth

import (
	"github.com/susu-dot-dev/authsu/internal/store"
)

// RoleAdmin is the role of an administrator. A role is the account's, read from
// the database on every request. It is the role the store protects (store.ProtectedRole),
// so the two cannot disagree.
const RoleAdmin = store.ProtectedRole

// RoleMember is the role of an ordinary account.
const RoleMember = "member"

// Invitation types an admin may create. The type is the role the registering
// account gets.
const (
	// InvitationMember grants RoleMember.
	InvitationMember = "member"
	// InvitationAdmin grants RoleAdmin.
	InvitationAdmin = "admin"
)

// roles maps each invitation type to the role it grants. The first-run type is
// here but is not creatable (see CreatableInvitationType).
func roles() map[string]string {
	return map[string]string{
		store.InvitationFirstRun: RoleAdmin,
		InvitationMember:         RoleMember,
		InvitationAdmin:          RoleAdmin,
	}
}

// RoleForInvitation is the role an account gets when it registers with an
// invitation of the given type. It reports false for a type that grants none.
func RoleForInvitation(invitationType string) (string, bool) {
	role, known := roles()[invitationType]

	return role, known
}

// CreatableInvitationType reports whether an admin may create an invitation of
// the given type: every type with a role but first run.
func CreatableInvitationType(invitationType string) bool {
	_, known := RoleForInvitation(invitationType)

	return known && invitationType != store.InvitationFirstRun
}

// Actor is who the store acts for on this request: the principal's account, with the platform
// administrator's override only for the kinds of credential that carry it, a session and an API key.
// An OAuth access token never has it however much it names and whatever the account is, and a kind
// this does not know has none either, so a new kind of credential starts without the override and is
// given it here on purpose. It is the only way a feature obtains an Actor, so the override is decided
// here, from the credential, and not by a feature passing a role. See docs/orgs_design.md.
func (p Principal) Actor() store.Actor {
	return store.ActorFor(p.UserID, p.Kind == KindSession || p.Kind == KindAPIKey)
}
