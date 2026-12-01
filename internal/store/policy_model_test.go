package store_test

import "slices"

// This file states, in plain Go and without any SQL, who may see an organization, who may look
// after it and who may revoke whom (docs/orgs_design.md, docs/users_design.md). policy_matrix_test.go
// runs every combination through the real store on a real SQLite and requires the database to agree
// with it, so a condition that the statements get subtly wrong (a role compared to an empty string, a
// parameter used for two things) fails here whatever the hand-picked cases thought of.
//
// The model is written to be read, not to be fast or to mirror the statements: it must not be
// derived from them.

// pmAccount is one account of a modelled world.
type pmAccount struct {
	// platform is whether the account holds the platform administrator's role.
	platform bool
	// revoked is whether the account is revoked.
	revoked bool
	// org is the standard organization the account belongs to.
	org int
	// administers is the organizations the account looks after.
	administers []int
}

// pmWorld is the accounts of a modelled world, by number, and the organizations that exist.
type pmWorld struct {
	accounts map[int]pmAccount
}

// administersOrg reports whether the account looks after the organization.
func (a pmAccount) administersOrg(org int) bool { return slices.Contains(a.administers, org) }

// overrides reports whether the account may act on every organization and account: it has the
// override on this request and is a platform administrator who is not revoked.
func (a pmAccount) overrides(has bool) bool { return has && a.platform && !a.revoked }

// seesOrg is whether the actor may see the organization: it belongs to it, looks after it, or
// overrides. A revoked actor sees nothing.
func (w pmWorld) seesOrg(actor int, overrides bool, org int) bool {
	who := w.accounts[actor]

	if who.revoked {
		return false
	}

	return who.overrides(overrides) || who.org == org || who.administersOrg(org)
}

// administersOrg is whether the actor may look after the organization: it does, or overrides.
func (w pmWorld) administersOrg(actor int, overrides bool, org int) bool {
	who := w.accounts[actor]

	if who.revoked {
		return false
	}

	return who.overrides(overrides) || who.administersOrg(org)
}

// pmRefusal is why a revocation was refused, in the order the policy reads.
type pmRefusal string

const (
	pmAllowed pmRefusal = ""

	// pmNotFound: the actor may not see the target's organization, or the actor is revoked, which the
	// store answers as an unknown account or a revoked caller (both are not-found here, see pmRevoked).
	pmNotFound pmRefusal = "not found"

	// pmNotAdmin: the actor sees the target's organization and does not look after it.
	pmNotAdmin pmRefusal = "not an administrator"

	// pmProtected: only a platform administrator, with the override, may revoke a platform administrator.
	pmProtected pmRefusal = "platform administrator is protected"

	// pmSelf: an organization administrator may not revoke themself.
	pmSelf pmRefusal = "may not revoke themself"

	// pmLast: the last unrevoked platform administrator cannot be revoked.
	pmLast pmRefusal = "last platform administrator"
)

// otherPlatformAdminRemains is whether some platform administrator other than the target is not revoked.
func (w pmWorld) otherPlatformAdminRemains(target int) bool {
	for n, account := range w.accounts {
		if n != target && account.platform && !account.revoked {
			return true
		}
	}

	return false
}

// mayRevoke is the policy for revoking the target on behalf of the actor, given whether the actor's
// credential carries the platform administrator's override.
//
//  1. Someone who may not see the target's organization is told it does not exist.
//  2. Someone who sees it and does not look after it (and has no override) is refused.
//  3. A platform administrator is protected: only one with the override may revoke one, and not
//     themself unless another remains; the last cannot be revoked by anyone.
//  4. An organization administrator without the override may not revoke themself.
//  5. Otherwise it is allowed, and revoking an already revoked account is a no-op that succeeds.
func (w pmWorld) mayRevoke(actor int, overrides bool, target int) pmRefusal {
	victim := w.accounts[target]

	switch {
	case !w.seesOrg(actor, overrides, victim.org):
		return pmNotFound
	case !w.administersOrg(actor, overrides, victim.org):
		return pmNotAdmin
	case victim.platform:
		return w.mayRevokePlatformAdmin(actor, overrides, target)
	case actor == target && !w.accounts[actor].overrides(overrides):
		return pmSelf
	default:
		return pmAllowed
	}
}

// mayRevokePlatformAdmin is the policy for a target who is a platform administrator, by an actor who
// looks after the target's organization: only one with the override may, and not the last one.
func (w pmWorld) mayRevokePlatformAdmin(actor int, overrides bool, target int) pmRefusal {
	switch {
	case !w.accounts[actor].overrides(overrides):
		return pmProtected
	case !w.accounts[target].revoked && !w.otherPlatformAdminRemains(target):
		return pmLast
	default:
		return pmAllowed
	}
}

// exists is whether the organization is in the world: an organization exists when some account
// belongs to it, which is how a world is written.
func (w pmWorld) exists(org int) bool {
	for _, account := range w.accounts {
		if account.org == org {
			return true
		}
	}

	return false
}

// visibleOrgs is the organizations the actor may see, which is what listing them returns: the same
// answer seesOrg gives for each organization that exists, so a list can never show what a lookup
// refuses.
func (w pmWorld) visibleOrgs(actor int, overrides bool) []int {
	var visible []int

	for org := 1; org <= pmOrgs; org++ {
		if w.exists(org) && w.seesOrg(actor, overrides, org) {
			visible = append(visible, org)
		}
	}

	return visible
}

// pmOrgs is how many organizations a modelled world has, numbered from 1.
const pmOrgs = 2

// pmOrgOutcome is what an operation on an organization is told.
type pmOrgOutcome string

const (
	pmOrgDone     pmOrgOutcome = ""
	pmOrgNotFound pmOrgOutcome = "not found"
	pmOrgNotAdmin pmOrgOutcome = "not an administrator"
)

// orgRead is what looking an organization up is told: it is shown to those who may see it, and
// to nobody else, the same as when it does not exist.
func (w pmWorld) orgRead(actor int, overrides bool, org int) pmOrgOutcome {
	if w.exists(org) && w.seesOrg(actor, overrides, org) {
		return pmOrgDone
	}

	return pmOrgNotFound
}

// orgWrite is what changing an organization is told: whoever may not see it is told it does not
// exist, whoever sees it and does not look after it is refused, and the rest may.
func (w pmWorld) orgWrite(actor int, overrides bool, org int) pmOrgOutcome {
	switch {
	case !w.exists(org) || !w.seesOrg(actor, overrides, org):
		return pmOrgNotFound
	case !w.administersOrg(actor, overrides, org):
		return pmOrgNotAdmin
	default:
		return pmOrgDone
	}
}

// memberWrite is what promoting or demoting a member is told: it is an organization write on the
// organization the member belongs to.
func (w pmWorld) memberWrite(actor int, overrides bool, member int) pmOrgOutcome {
	return w.orgWrite(actor, overrides, w.accounts[member].org)
}
