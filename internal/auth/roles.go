package auth

import (
	"github.com/susu-dot-dev/authsu/internal/store"
)

// RoleAdmin is the role of an administrator. A role is the account's, read from
// the database on every request.
const RoleAdmin = "admin"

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

// PlatformRole is the role the store compares the caller's own role with to
// grant the platform administrator's override: RoleAdmin, except for an OAuth
// access token, for which it is the empty role no account has, so the override
// never applies to it. See docs/orgs_design.md.
func (p Principal) PlatformRole() string {
	if p.Kind == KindOAuthAccess {
		return ""
	}

	return RoleAdmin
}
