package store

import "github.com/susu-dot-dev/authsu/internal/input"

// Organization kinds and invitation roles, bound by name so queries never spell them as literals.
// See docs/orgs_design.md.
const (
	// OrgKindStandard is a group of users with administrators.
	OrgKindStandard = input.OrgKindStandard
	// OrgKindSandbox is a temporary organization that holds and confines agents.
	OrgKindSandbox = input.OrgKindSandbox

	// OrgRoleMember is the role of an account that joins as a member.
	OrgRoleMember = input.OrgRoleMember
	// OrgRoleAdmin is the role of an account that joins as a member and administrator.
	OrgRoleAdmin = input.OrgRoleAdmin
)
