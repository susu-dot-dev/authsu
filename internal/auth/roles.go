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

// Caller is who the store acts for on a route that serves a person's own standing: the principal's
// account, reaching only the organizations it belongs to or administers. It is what every route that is
// not declared platform-wide uses, whatever the credential and whatever the account is.
func (p Principal) Caller() store.Caller {
	return store.CallerFor(p.UserID, store.OwnOrgs())
}

// PlatformCaller is who the store acts for on a route declared platform-wide (an /api/admin route): the
// principal's account, reaching every organization while it is a platform administrator, which the write
// checks. The route is what declares it, never the credential: the declaration requires the administrator
// role, and a gated write also needs an approval at the platform level. See docs/orgs_design.md.
func (p Principal) PlatformCaller() store.Caller {
	return store.CallerFor(p.UserID, store.AnyOrg())
}
