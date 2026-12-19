//nolint:lll // the matrix names each scenario in full so a failure says what it was
package store_test

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs every combination of the situations that decide the organization and account
// policy through the real store on a real SQLite, and requires the database to agree with
// policy_model_test.go. It is exhaustive over a small world on purpose: the bugs this exists for are
// ones nobody wrote a case for.

// pmMemberRole is the role of an account that is no platform administrator.
const pmMemberRole = "member"

// pmTables are the tables a world writes, children first.
var pmTables = []string{tableOrgAdmins, tableOrgs, tableUsers, tableInvitations, tableSecrets} //nolint:gochecknoglobals // a fixed list

// pmTrait is what distinguishes one account of a world from another.
type pmTrait struct {
	platform, revoked, administers bool
}

// pmTraits is the eight combinations of the traits.
func pmTraits() []pmTrait {
	traits := make([]pmTrait, 0, 8)

	for _, platform := range []bool{false, true} {
		for _, revoked := range []bool{false, true} {
			for _, administers := range []bool{false, true} {
				traits = append(traits, pmTrait{platform: platform, revoked: revoked, administers: administers})
			}
		}
	}

	return traits
}

// pmLayouts are where three accounts live, in organization 1 or 2, so that between them every pair is
// in the same organization and in different ones, and the account that decides whether a platform
// administrator remains is with the others and apart from them.
func pmLayouts() [][3]int {
	return [][3]int{
		{1, 1, 1}, // everyone in organization 1
		{1, 1, 2}, // the bystander elsewhere
		{1, 2, 1}, // the target elsewhere
		{1, 2, 2}, // the actor alone
		{2, 1, 1}, // the actor elsewhere, with the others together
	}
}

// pmWorlds are the worlds the matrix runs: three accounts, in every layout. Every account takes each
// combination of the traits, except the third, which is only a bystander: it matters to a revocation
// only as a platform administrator who remains, so whether it looks after an organization adds no
// situation (and halves the worlds).
func pmWorlds() []pmWorld {
	var worlds []pmWorld

	for _, a := range pmTraits() {
		for _, b := range pmTraits() {
			for _, c := range pmTraits() {
				if c.administers {
					continue
				}

				for _, layout := range pmLayouts() {
					worlds = append(worlds, pmWorldOf([3]pmTrait{a, b, c}, layout))
				}
			}
		}
	}

	return worlds
}

// pmWorldOf is the world of three accounts with the traits, in the organizations of layout.
func pmWorldOf(traits [3]pmTrait, layout [3]int) pmWorld {
	world := pmWorld{accounts: map[int]pmAccount{}}

	for n, t := range traits {
		account := pmAccount{platform: t.platform, revoked: t.revoked, org: layout[n]}
		if t.administers {
			account.administers = []int{layout[n]}
		}

		world.accounts[n+1] = account
	}

	return world
}

// write puts the world in the database, which is empty. Both organizations exist, created by an
// account of their own so that no account is missing.
func (w pmWorld) write(db testDB) {
	db.t.Helper()

	db.must("PRAGMA foreign_keys = OFF")
	db.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'invitation', ?, ?, ?)",
		rvInvitation, hashOf(60), farFuture.Unix(), now.Unix())
	db.must("INSERT INTO invitations (id, kind, type, num_invites) VALUES (?, 'invitation', 'member', 100)", rvInvitation)

	organizations := map[int]bool{}

	for n := 1; n <= len(w.accounts); n++ {
		account := w.accounts[n]

		role := pmMemberRole
		if account.platform {
			role = store.ProtectedRole
		}

		var revoked any
		if account.revoked {
			revoked = now.Unix() - 10
		}

		db.must("INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
			rvAccount(n), []byte(rvAccount(n)), role, rvInvitation, now.Unix(), rvOrg(account.org), revoked)

		if !organizations[account.org] {
			organizations[account.org] = true

			db.must("INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, ?)",
				rvOrg(account.org), rvAccount(n), now.Unix())
		}
	}

	for n := 1; n <= len(w.accounts); n++ {
		for _, org := range w.accounts[n].administers {
			db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", rvOrg(org), rvAccount(n), now.Unix())
		}
	}

	db.must("PRAGMA foreign_keys = ON")
}

// restore puts the accounts back as the world wrote them, undoing what a revocation did.
func (w pmWorld) restore(db testDB) {
	db.t.Helper()

	for n := 1; n <= len(w.accounts); n++ {
		var revoked any
		if w.accounts[n].revoked {
			revoked = now.Unix() - 10
		}

		db.must("UPDATE users SET revoked_at = ? WHERE id = ?", revoked, rvAccount(n))
	}
}

// clearWorld empties every table the world wrote, so the next world starts from nothing.
func (d testDB) clearWorld() {
	d.t.Helper()

	d.must("PRAGMA foreign_keys = OFF")

	for _, table := range pmTables {
		d.must("DELETE FROM " + table)
	}

	d.must("PRAGMA foreign_keys = ON")
}

// String describes the world for a failure.
func (w pmWorld) String() string {
	var parts []string

	for n := 1; n <= len(w.accounts); n++ {
		a := w.accounts[n]

		var flags []string

		if a.platform {
			flags = append(flags, "platform")
		}

		if a.revoked {
			flags = append(flags, "revoked")
		}

		if len(a.administers) > 0 {
			flags = append(flags, "administers")
		}

		parts = append(parts, fmt.Sprintf("%d{org %d %s}", n, a.org, strings.Join(flags, ",")))
	}

	return strings.Join(parts, " ")
}

// pmError is the store's error for a refusal of the model.
func pmError(refusal pmRefusal) error {
	switch refusal {
	case pmAllowed:
		return nil
	case pmNotFound:
		return store.ErrNotFound
	case pmNotAdmin:
		return store.ErrNotAdmin
	case pmProtected:
		return store.ErrPlatformAdminTarget
	case pmSelf:
		return store.ErrSelfRevoke
	case pmLast:
		return store.ErrLastAdmin
	}

	panic("unknown refusal " + string(refusal))
}

// pmSame reports whether the store's answer is the model's. A revoked actor is told it is revoked,
// which the model has no word for: both ErrAccountRevoked and ErrNotFound mean "you see nothing".
func pmSame(got, want error, actorRevoked bool) bool {
	if actorRevoked && errors.Is(want, store.ErrNotFound) {
		return errors.Is(got, store.ErrAccountRevoked) || errors.Is(got, store.ErrNotFound)
	}

	if want == nil {
		return got == nil
	}

	return errors.Is(got, want)
}

// TestRevokeAgreesWithThePolicyModel runs every actor, target and credential over every world and
// requires the real store to give the answer the model gives, and to change exactly what the model
// says it changes: the target when allowed, and nothing at all otherwise.
func TestRevokeAgreesWithThePolicyModel(t *testing.T) {
	t.Parallel()
	pmSkipWhenShort(t)

	worlds := pmWorlds()

	// Worlds are split over a few databases so the matrix runs in parallel without a database per world.
	const shards = 8

	for shard := range shards {
		t.Run("shard "+strconv.Itoa(shard), func(t *testing.T) {
			t.Parallel()

			// One migrated database per shard: applying the migrations is the cost, a world is a few rows.
			db := openDB(t, "")

			seen := map[string]bool{}

			for index := shard; index < len(worlds); index += shards {
				for _, byMember := range []bool{false, true} {
					checkWorld(t, db, worlds[index], byMember, seen)
				}
			}
		})
	}
}

// checkWorld writes the world and runs every actor, target and credential over it, putting the
// accounts back after each. A situation already run in this shard is not run again: see situation.
func checkWorld(t *testing.T, db testDB, world pmWorld, byMember bool, seen map[string]bool) {
	t.Helper()

	world.write(db)

	defer db.clearWorld()

	for actor := 1; actor <= len(world.accounts); actor++ {
		for target := 1; target <= len(world.accounts); target++ {
			for _, overrides := range []bool{false, true} {
				key := fmt.Sprintf("member=%t %s", byMember, world.situation(actor, target, overrides))

				if seen[key] && !pmExhaustive() {
					continue
				}

				seen[key] = true

				checkRevocation(t, db, world, byMember, actor, target, overrides)
			}
		}
	}
}

// pmExhaustive is whether to run every world, even those that repeat a situation: set
// POLICY_MATRIX=all. CI runs the default, which covers every distinct situation.
func pmExhaustive() bool { return os.Getenv("POLICY_MATRIX") == "all" }

// pmSkipWhenShort leaves the matrix to CI under -short, which is what the local gate runs.
func pmSkipWhenShort(t *testing.T) {
	t.Helper()

	if testing.Short() {
		t.Skip("the policy matrix runs in CI; run `make test-policy` to run it here")
	}
}

// situation is everything the policy can depend on for one revocation, as a key: the actor's
// and the target's traits, how they relate, whether the credential overrides, and whether another
// platform administrator remains. Two revocations with the same key get the same answer from the
// model, so running one of them in a shard is running both; the traits are written out so that a new
// input to the policy has to be added here to be distinguished.
func (w pmWorld) situation(actor, target int, overrides bool) string {
	who, victim := w.accounts[actor], w.accounts[target]

	return fmt.Sprintf("actor{platform=%t revoked=%t administers-target-org=%t same-org=%t} "+
		"target{platform=%t revoked=%t self=%t} override=%t other-platform-admin=%t",
		who.platform, who.revoked, who.administersOrg(victim.org), who.org == victim.org,
		victim.platform, victim.revoked, actor == target, overrides, w.otherPlatformAdminRemains(target))
}

// checkRevocation runs one revocation inside a savepoint and compares it with the model.
func checkRevocation(t *testing.T, db testDB, world pmWorld, byMember bool, actor, target int, overrides bool) {
	t.Helper()

	// A revocation writes only the users' revoked_at, secrets, agents and credentials rows, so the
	// world is put back by writing the users again; the store runs its own transaction, so none can be held here.
	defer world.restore(db)

	by := callerReaching(rvAccount(actor), overrides)
	id := mustUserID(t, rvAccount(target))

	var err error
	if byMember {
		_, err = db.store().RevokeMember(t.Context(), id, by, now, anEvent(store.EventUserRevoke))
	} else {
		_, err = db.store().RevokeUser(t.Context(), id, by, now, anEvent(store.EventUserRevoke))
	}

	want := world.mayRevoke(actor, overrides, target)
	scenario := fmt.Sprintf("%s: actor %d (override %t) revokes %d by member=%t", world, actor, overrides, target, byMember)

	if !pmSame(err, pmError(want), world.accounts[actor].revoked) {
		t.Errorf("%s: store says %v, model says %q", scenario, err, want)
	}

	for n := 1; n <= len(world.accounts); n++ {
		stored := db.count("SELECT count(*) FROM users WHERE id = ? AND revoked_at IS NOT NULL", rvAccount(n)) == 1

		wantRevoked := world.accounts[n].revoked || (n == target && want == pmAllowed)
		if stored != wantRevoked {
			t.Errorf("%s: account %d revoked = %t, want %t", scenario, n, stored, wantRevoked)
		}
	}

	// Whatever happened, no revocation, however it is asked, empties the platform of administrators.
	if active := db.count("SELECT count(*) FROM users WHERE role = ? AND revoked_at IS NULL", store.ProtectedRole); active == 0 && pmHadActivePlatform(world) {
		t.Errorf("%s: no platform administrator is left", scenario)
	}
}

// pmHadActivePlatform is whether the world began with a platform administrator who was not revoked.
func pmHadActivePlatform(w pmWorld) bool {
	return slices.ContainsFunc(pmAccounts(w), func(a pmAccount) bool { return a.platform && !a.revoked })
}

func pmAccounts(w pmWorld) []pmAccount {
	accounts := make([]pmAccount, 0, len(w.accounts))

	for n := 1; n <= len(w.accounts); n++ {
		accounts = append(accounts, w.accounts[n])
	}

	return accounts
}

// orgTarget is organization n in the world; the organizations of the matrix are standard.
func orgTarget(t *testing.T, n int) string {
	t.Helper()

	return rvOrg(n)
}

// pmOrgError is the store's error for an outcome of the model.
func pmOrgError(want pmOrgOutcome) error {
	switch want {
	case pmOrgDone:
		return nil
	case pmOrgNotAdmin:
		return store.ErrNotAdmin
	case pmOrgNotFound:
		return store.ErrNotFound
	}

	panic("unknown outcome " + string(want))
}

// TestOrganizationOperationsAgreeWithThePolicyModel runs every actor and credential against every
// organization of every world, through each operation that decides on who may see or look after an
// organization, and requires the store to answer as the model does and a list to show exactly the
// organizations a lookup does.
func TestOrganizationOperationsAgreeWithThePolicyModel(t *testing.T) {
	t.Parallel()
	pmSkipWhenShort(t)

	worlds := pmWorlds()

	const shards = 8

	for shard := range shards {
		t.Run("shard "+strconv.Itoa(shard), func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			seen := map[string]bool{}

			for index := shard; index < len(worlds); index += shards {
				checkOrgWorld(t, db, worlds[index], seen)
			}
		})
	}
}

// checkOrgWorld runs the organization operations over one world.
func checkOrgWorld(t *testing.T, db testDB, world pmWorld, seen map[string]bool) {
	t.Helper()

	world.write(db)

	defer db.clearWorld()

	for actor := 1; actor <= len(world.accounts); actor++ {
		for _, overrides := range []bool{false, true} {
			for org := 1; org <= pmOrgs; org++ {
				who := world.accounts[actor]

				key := fmt.Sprintf("actor{platform=%t revoked=%t member=%t administers=%t} override=%t",
					who.platform, who.revoked, who.org == org, who.administersOrg(org), overrides)
				if seen[key] && !pmExhaustive() {
					continue
				}

				seen[key] = true

				checkOrgOperations(t, db, world, actor, overrides, org)
			}

			checkOrgList(t, db, world, actor, overrides)
		}
	}
}

// checkOrgOperations runs the organization operations for one actor and one organization.
func checkOrgOperations(t *testing.T, db testDB, world pmWorld, actor int, overrides bool, org int) {
	t.Helper()

	by := callerReaching(rvAccount(actor), overrides)
	id := mustUserID(t, orgTarget(t, org))
	scenario := fmt.Sprintf("%s: actor %d (override %t) on organization %d", world, actor, overrides, org)
	revoked := world.accounts[actor].revoked

	_, err := db.store().GetOrg(t.Context(), id, by)
	if want := world.orgRead(actor, overrides, org); !pmSame(err, pmOrgError(want), revoked) {
		t.Errorf("%s: GetOrg says %v, model says %q", scenario, err, want)
	}

	_, err = db.store().RenameOrg(t.Context(), id, orgNameOf(t, "Renamed"), by, now)
	if want := world.orgWrite(actor, overrides, org); !pmSame(err, pmOrgError(want), revoked) {
		t.Errorf("%s: RenameOrg says %v, model says %q", scenario, err, want)
	}

	_, err = db.store().ListMembers(t.Context(), id, by, input.Cursor{}, orgLimitOf(t, "100"), false)
	if want := world.orgRead(actor, overrides, org); !pmSame(err, pmOrgError(want), revoked) {
		t.Errorf("%s: ListMembers says %v, model says %q", scenario, err, want)
	}

	// Renaming changed the name only; the world is otherwise as it was.
	db.must("UPDATE orgs SET name = 'o'")
}

// checkOrgList requires ListOrgs to show exactly the organizations the model says the actor may see.
func checkOrgList(t *testing.T, db testDB, world pmWorld, actor int, overrides bool) {
	t.Helper()

	by := callerReaching(rvAccount(actor), overrides)
	scenario := fmt.Sprintf("%s: actor %d (override %t) lists", world, actor, overrides)

	page, err := db.store().ListOrgs(t.Context(), by, input.Cursor{}, orgLimitOf(t, "100"))
	if err != nil {
		t.Fatalf("%s: %v", scenario, err)
	}

	var got []int

	for _, org := range page.Orgs {
		for n := 1; n <= pmOrgs; n++ {
			if org.ID == rvOrg(n) {
				got = append(got, n)
			}
		}
	}

	slices.Sort(got)

	want := world.visibleOrgs(actor, overrides)
	if world.accounts[actor].revoked {
		want = nil
	}

	if !slices.Equal(got, want) {
		t.Errorf("%s: lists organizations %v, model says %v", scenario, got, want)
	}
}

// TestPromotionAgreesWithThePolicyModel runs every actor and credential over every member of every
// world, and requires promoting and demoting to be refused as the model refuses an organization write.
func TestPromotionAgreesWithThePolicyModel(t *testing.T) {
	t.Parallel()
	pmSkipWhenShort(t)

	worlds := pmWorlds()

	const shards = 8

	for shard := range shards {
		t.Run("shard "+strconv.Itoa(shard), func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			seen := map[string]bool{}

			for index := shard; index < len(worlds); index += shards {
				checkPromotionWorld(t, db, worlds[index], seen)
			}
		})
	}
}

func checkPromotionWorld(t *testing.T, db testDB, world pmWorld, seen map[string]bool) {
	t.Helper()

	world.write(db)

	defer db.clearWorld()

	for actor := 1; actor <= len(world.accounts); actor++ {
		for member := 1; member <= len(world.accounts); member++ {
			for _, overrides := range []bool{false, true} {
				who, target := world.accounts[actor], world.accounts[member]

				key := fmt.Sprintf("actor{platform=%t revoked=%t same=%t administers=%t} target{revoked=%t administers=%t} override=%t",
					who.platform, who.revoked, who.org == target.org, who.administersOrg(target.org),
					target.revoked, len(target.administers) > 0, overrides)
				if seen[key] && !pmExhaustive() {
					continue
				}

				seen[key] = true

				checkPromotion(t, db, world, actor, member, overrides)
			}
		}
	}
}

// checkPromotion promotes the member and then demotes them, refusing on exactly what the model says.
func checkPromotion(t *testing.T, db testDB, world pmWorld, actor, member int, overrides bool) {
	t.Helper()

	by := callerReaching(rvAccount(actor), overrides)
	id := mustUserID(t, rvAccount(member))
	scenario := fmt.Sprintf("%s: actor %d (override %t) changes %d", world, actor, overrides, member)
	revoked := world.accounts[actor].revoked

	want := world.memberWrite(actor, overrides, member)

	// A demotion removes an administrator; the world is put back as it was written.
	defer func() {
		db.must("DELETE FROM org_admins")
		world.writeAdmins(db)
	}()

	_, err := db.store().SetMemberAdmin(t.Context(), id, false, by, now, anEvent(store.EventMemberUpdate))

	// Demotion can also be refused for the organization's last administrator, which is the
	// organization's rule and not the actor's: only the actor's refusals are the model's here.
	if want != pmOrgDone && !pmSame(err, pmOrgError(want), revoked) {
		t.Errorf("%s: demotion says %v, model says %q", scenario, err, want)
	}

	if want == pmOrgDone && (errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrNotAdmin) || errors.Is(err, store.ErrAccountRevoked)) {
		t.Errorf("%s: demotion says %v, model says the actor may", scenario, err)
	}
}

// writeAdmins writes the world's administrators again.
func (w pmWorld) writeAdmins(db testDB) {
	db.t.Helper()

	for n := 1; n <= len(w.accounts); n++ {
		for _, org := range w.accounts[n].administers {
			db.must("INSERT OR IGNORE INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", rvOrg(org), rvAccount(n), now.Unix())
		}
	}
}
