package input

import "github.com/susu-dot-dev/authsu/internal/result"

// The organization kinds and invitation roles: a closed set Go owns, since
// orgs.kind and invitation_orgs.role have only a size CHECK
// `length(kind) BETWEEN 1 AND 64` / `length(role) BETWEEN 1 AND 64` (migration
// 0001). See docs/orgs_design.md.
const (
	// OrgKindStandard is a group of users with administrators.
	OrgKindStandard = "standard"
	// OrgKindSandbox is a temporary organization that holds and confines agents.
	OrgKindSandbox = "sandbox"

	// OrgRoleMember is the role of an account that joins as a member.
	OrgRoleMember = "member"
	// OrgRoleAdmin is the role of an account that joins as an administrator.
	OrgRoleAdmin = "admin"
)

// Error codes, stable for clients.
const (
	CodeInvalidOrgRole = "invalid_org_role"

	CodeMissingOrgID = "missing_org_id"

	CodeMissingOrgRole = "missing_org_role"

	CodeMissingAdmin = "missing_admin"
)

const (
	descInvalidOrgRole = `role must be "member" or "admin"`
	descMissingOrgID   = "orgId is required with orgRole"
	descMissingOrgRole = "orgRole is required with orgId"
	descMissingAdmin   = "admin is required"
)

// OrgRoles returns a fresh slice of the roles an invitation may give.
func OrgRoles() []string { return []string{OrgRoleMember, OrgRoleAdmin} }

// OrgRole is the role an invitation gives in the organization it names.
type OrgRole struct{ v string }

// ParseOrgRole accepts exactly "member" or "admin".
func ParseOrgRole(raw string) (OrgRole, error) {
	if raw != OrgRoleMember && raw != OrgRoleAdmin {
		return OrgRole{}, refuse(CodeInvalidOrgRole, descInvalidOrgRole)
	}

	return OrgRole{v: raw}, nil
}

// String returns the role as parsed; the zero OrgRole is empty.
func (r OrgRole) String() string { return r.v }

// Admin reports whether the role is OrgRoleAdmin.
func (r OrgRole) Admin() bool { return r.v == OrgRoleAdmin }

// InvitationOrg is the optional organization an invitation names, with the role
// the registrant gets in it. The zero value names none.
type InvitationOrg struct {
	id   ID
	role OrgRole
	some bool
}

// ParseInvitationOrg parses the organization id and role, each nil when absent.
// Neither is none; one without the other is refused, because a role is never
// assumed. Whether the organization exists is not known here.
func ParseInvitationOrg(id, role *string) (InvitationOrg, error) {
	switch {
	case id == nil && role == nil:
		return InvitationOrg{}, nil
	case id == nil:
		return InvitationOrg{}, refuse(CodeMissingOrgID, descMissingOrgID)
	case role == nil:
		return InvitationOrg{}, refuse(CodeMissingOrgRole, descMissingOrgRole)
	}

	//nolint:wrapcheck // the parsers' errors are already the classified client errors
	return result.Of(ParseID(*id)).
		Then(func(orgID ID) (InvitationOrg, error) {
			return result.Of(ParseOrgRole(*role)).
				Map(func(orgRole OrgRole) InvitationOrg { return InvitationOrg{id: orgID, role: orgRole, some: true} }).
				Get()
		}).
		Get()
}

// Named reports whether an organization is named; if not, OrgID and Role are zero.
func (o InvitationOrg) Named() bool { return o.some }

// OrgID is the organization named.
func (o InvitationOrg) OrgID() ID { return o.id }

// Role is the role in it.
func (o InvitationOrg) Role() OrgRole { return o.role }

// OrgAdmin is whether a member is to administer their organization.
type OrgAdmin struct{ v bool }

// ParseOrgAdmin refuses an absent flag, so that leaving it out is never read as
// a demotion.
func ParseOrgAdmin(raw *bool) (OrgAdmin, error) {
	if raw == nil {
		return OrgAdmin{}, refuse(CodeMissingAdmin, descMissingAdmin)
	}

	return OrgAdmin{v: *raw}, nil
}

// Admin reports whether the role is OrgRoleAdmin.
func (a OrgAdmin) Admin() bool { return a.v }
