//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the levels and targets of an approval against the migrations on real SQLite. What matters is the
// database's: an owner can open an approval only for what is theirs and only at a level they hold, and an approval is
// decided and used only while its owner still holds the standing it was asked at.

const (
	lvOtherOrg    = "01900000-0000-7000-8000-000000000d01"
	lvSandbox     = "01900000-0000-7000-8000-000000000d02"
	lvOutsider    = "01900000-0000-7000-8000-000000000d11"
	lvOwnKey      = "01900000-0000-7000-8000-000000000d21"
	lvOthersKey   = "01900000-0000-7000-8000-000000000d22"
	lvAgentsKey   = "01900000-0000-7000-8000-000000000d23"
	lvOwnAgent    = "01900000-0000-7000-8000-000000000d31"
	lvOthersAgent = "01900000-0000-7000-8000-000000000d32"
	lvNobody      = "01900000-0000-7000-8000-000000000d99"
)

// levelWorld is the approval world with more in it to ask about. The organization apOrg is administered by apAdmin
// and has apAdmin2 and apMember as members; lvOtherOrg is administered by apAdmin2 and has lvOutsider in it, and
// lvSandbox is a sandbox apMember administers. apMember has a key and an agent, and so has apAdmin2; apMember also has
// a key that belongs to an agent.
func levelWorld(t *testing.T) testDB {
	t.Helper()

	db := approvalWorld(t)

	db.seedAll(
		store.Statement{
			Query: "INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)",
			Args:  []any{apOrg, apAdmin, now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'other', ?, ?)",
			Args:  []any{lvOtherOrg, apAdmin2, now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id) " +
				"VALUES (?, ?, 'member', ?, ?, ?)",
			Args: []any{lvOutsider, hashOf(97), apInvitation, now.Unix(), lvOtherOrg},
		},
		store.Statement{
			Query: "INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)",
			Args:  []any{lvOtherOrg, apAdmin2, now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) " +
				"VALUES (?, 'sandbox', 's', ?, ?, ?)",
			Args: []any{lvSandbox, apMember, farFuture.Unix(), now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)",
			Args:  []any{lvSandbox, apMember, now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'mine', '[]', ?)",
			Args:  []any{lvOwnAgent, apMember, now.Unix()},
		},
		store.Statement{
			Query: "INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'theirs', '[]', ?)",
			Args:  []any{lvOthersAgent, apAdmin2, now.Unix()},
		},
	)

	for i, key := range []struct{ id, owner, agent string }{
		{lvOwnKey, apMember, ""}, {lvOthersKey, apAdmin2, ""}, {lvAgentsKey, apMember, lvOwnAgent},
	} {
		db.must("INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'api_key', ?, ?, ?)",
			key.id, hashOf(byte(120+i)), farFuture.Unix(), now.Unix())

		var agent any
		if key.agent != "" {
			agent = key.agent
		}

		db.must("INSERT INTO api_keys (id, kind, user_id, agent_id, name, scope) VALUES (?, 'api_key', ?, ?, 'k', '[]')",
			key.id, key.owner, agent)
	}

	return db
}

// levelAsk is an approval of the numbered request, asked by owner at level over the target.
func levelAsk(t *testing.T, owner, level, kind, id string) func(*store.NewApproval) {
	t.Helper()

	return func(a *store.NewApproval) {
		a.UserID = owner
		a.Level = mustLevel(t, level)
		a.Target = mustTarget(t, kind, id)
		a.Audit = anEvent(store.EventApprovalCreate, forUser(owner), asRequester)
	}
}

// errScope stands in a case's want for the refusal of a level and a target that no request can mean, which is a
// defect of the caller and not an error value the store exports.
var errScope = errors.New("a level and target that no request can mean")

// requireScopeDefect fails unless err is the caller's defect that input.CheckApprovalScope reports.
func requireScopeDefect(t *testing.T, err error) {
	t.Helper()

	var got *apierr.Error
	if !errors.As(err, &got) || got.Kind != apierr.Internal ||
		!strings.Contains(err.Error(), input.CodeInvalidApprovalScope) {
		t.Fatalf("CreateApproval = %v, want an internal defect for %s", err, input.CodeInvalidApprovalScope)
	}
}

// TestCreateApprovalStandingByLevelAndTarget is the readable subset of the cross product
// TestTheCreateReadAgreesWithThePolicy runs in full: an approval can be opened only by an owner who holds the level
// and whose the target is, and the refusal is the same whether what they asked about is someone else's, unknown or
// revoked, so asking reveals nothing.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestCreateApprovalStandingByLevelAndTarget(t *testing.T) {
	t.Parallel()

	const (
		user, orgAdmin, platform = input.ApprovalLevelUser, input.ApprovalLevelOrgAdmin, input.ApprovalLevelPlatformAdmin
		none, key, agent         = input.ApprovalTargetNone, input.ApprovalTargetKey, input.ApprovalTargetAgent
		member, org, onPlatform  = input.ApprovalTargetMember, input.ApprovalTargetOrg, input.ApprovalTargetPlatform
	)

	tests := []struct {
		name         string
		owner, level string
		kind, id     string
		setup        func(testDB)
		want         error
		wantOK       bool
	}{
		{name: "a member at the user level over nothing", owner: apMember, level: user, kind: none, wantOK: true},
		{name: "a member over their own key", owner: apMember, level: user, kind: key, id: lvOwnKey, wantOK: true},
		{name: "a member over another's key", owner: apMember, level: user, kind: key, id: lvOthersKey,
			want: store.ErrApprovalStanding},
		{name: "a member over a key of their agent, which is not their own key", owner: apMember, level: user,
			kind: key, id: lvAgentsKey, want: store.ErrApprovalStanding},
		{name: "a member over a key that does not exist", owner: apMember, level: user, kind: key, id: lvNobody,
			want: store.ErrApprovalStanding},
		{name: "a member over a key they revoked, which the write the approval gates decides", owner: apMember,
			level: user, kind: key, id: lvOwnKey,
			setup: func(d testDB) {
				d.must("UPDATE secrets SET revoked_at = ? WHERE id = ?", now.Unix(), lvOwnKey)
			}, wantOK: true},
		{name: "a member over a key that expired, which is asked about as any other", owner: apMember, level: user,
			kind: key, id: lvOwnKey,
			setup: func(d testDB) {
				d.must("UPDATE secrets SET expires_at = ? WHERE id = ?", now.Unix()-1, lvOwnKey)
			}, wantOK: true},
		{name: "a member over another's key that is revoked, which is as hidden as one that is not", owner: apMember,
			level: user, kind: key, id: lvOthersKey,
			setup: func(d testDB) {
				d.must("UPDATE secrets SET revoked_at = ? WHERE id = ?", now.Unix(), lvOthersKey)
			}, want: store.ErrApprovalStanding},
		{name: "a member over their own agent", owner: apMember, level: user, kind: agent, id: lvOwnAgent, wantOK: true},
		{name: "a member over another's agent", owner: apMember, level: user, kind: agent, id: lvOthersAgent,
			want: store.ErrApprovalStanding},
		{name: "a member over an agent that does not exist", owner: apMember, level: user, kind: agent, id: lvNobody,
			want: store.ErrApprovalStanding},
		{name: "a sandbox's administrator over it at the user level", owner: apMember, level: user, kind: org,
			id: lvSandbox, wantOK: true},
		{name: "a member over a sandbox they do not see", owner: apAdmin, level: user, kind: org,
			id: lvSandbox, want: store.ErrApprovalTargetHidden},
		{name: "an organization's administrator over one of its members", owner: apAdmin, level: orgAdmin,
			kind: member, id: apMember, wantOK: true},
		{name: "an organization's administrator over nothing, which no request can mean", owner: apAdmin,
			level: orgAdmin, kind: none, want: errScope},
		{name: "an organization's administrator over the platform, which no request can mean", owner: apAdmin,
			level: orgAdmin, kind: onPlatform, want: errScope},
		{name: "an organization's administrator over a key, which no request can mean", owner: apMember,
			level: orgAdmin, kind: key, id: lvOwnKey, want: errScope},
		{name: "an organization's administrator over an agent, which no request can mean", owner: apMember,
			level: orgAdmin, kind: agent, id: lvOwnAgent, want: errScope},
		{name: "an organization's administrator over an account of another organization", owner: apAdmin,
			level: orgAdmin, kind: member, id: lvOutsider, want: store.ErrApprovalTargetHidden},
		{name: "an organization's administrator over an account that does not exist", owner: apAdmin,
			level: orgAdmin, kind: member, id: lvNobody, want: store.ErrApprovalTargetHidden},
		{name: "a member over a member of their organization", owner: apMember, level: orgAdmin, kind: member,
			id: apAdmin2, want: store.ErrApprovalStanding},
		{name: "an organization's administrator over their own organization", owner: apAdmin, level: orgAdmin,
			kind: org, id: apOrg, wantOK: true},
		{name: "an organization's administrator over another organization they do not see", owner: apAdmin,
			level: orgAdmin, kind: org, id: lvOtherOrg, want: store.ErrApprovalTargetHidden},
		{name: "a member over their own organization, which they see and do not administer", owner: apMember,
			level: orgAdmin, kind: org, id: apOrg, want: store.ErrApprovalStanding},
		{name: "a platform administrator over any organization, at the platform level", owner: apAdmin,
			level: platform, kind: org, id: lvOtherOrg, wantOK: true},
		{name: "a platform administrator over any account, at the platform level", owner: apAdmin,
			level: platform, kind: member, id: lvOutsider, wantOK: true},
		{name: "a platform administrator who does not administer the organization, by the platform role",
			owner: apAdmin2, level: orgAdmin, kind: member, id: apMember, want: store.ErrApprovalStanding},
		{name: "a platform administrator at the platform level", owner: apAdmin, level: platform,
			kind: onPlatform, wantOK: true},
		{name: "a member at the platform level", owner: apMember, level: platform, kind: onPlatform,
			want: store.ErrApprovalStanding},
		{name: "a revoked account at the user level", owner: apMember, level: user, kind: none,
			setup: func(d testDB) {
				d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), apMember)
			}, want: store.ErrAccountRevoked},
		{name: "an administrator over a member who was revoked since, which is still theirs to ask about",
			owner: apAdmin, level: orgAdmin, kind: member, id: apMember,
			setup: func(d testDB) {
				d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), apMember)
			}, wantOK: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := levelWorld(t)
			if tt.setup != nil {
				tt.setup(db)
			}

			before := db.approvalCount()

			err := db.store().CreateApproval(t.Context(), anApproval(t, 1, levelAsk(t, tt.owner, tt.level, tt.kind, tt.id)))

			if tt.wantOK {
				if err != nil {
					t.Fatalf("CreateApproval = %v, want it stored", err)
				}

				wantColumns(t, db.firstApproval(), levelColumns(tt.level, tt.kind, tt.id))

				return
			}

			if errors.Is(tt.want, errScope) {
				requireScopeDefect(t, err)
			} else if !errors.Is(err, tt.want) {
				t.Fatalf("CreateApproval = %v, want %v", err, tt.want)
			}

			if db.approvalCount() != before || len(db.events(store.EventApprovalCreate)) != 0 {
				t.Errorf("a refused create left %d approvals (had %d) and %d events", db.approvalCount(), before,
					len(db.events(store.EventApprovalCreate)))
			}
		})
	}
}

// levelColumns are the stored level and target of an approval that was created.
func levelColumns(level, kind, id string) map[string]any {
	var target any
	if id != "" {
		target = id
	}

	return map[string]any{"level": level, "target_kind": kind, "target_id": target}
}

// heldCase is a row of TestAnApprovalIsHeldToItsLevelWhereverItIsUsed.
type heldCase struct {
	name         string
	owner, level string
	kind, id     string
	// approved is whether the approval was approved before the owner's standing changed.
	approved bool
	// lost is what happens to the owner or the target after the approval was asked, and held is whether the
	// approval is then still the owner's to read, decide and use.
	lost func(testDB)
	held bool
}

// once is the case as it runs when the approval was approved before the standing changed.
func (c heldCase) once() heldCase {
	c.name += ", once approved"
	c.approved = true

	return c
}

// TestAnApprovalIsHeldToItsLevelWhereverItIsUsed: an approval is read, decided, rejected, found and used up only
// while its owner still holds the standing it was asked at, however it came to lose it, and a standing that was never
// the approval's does not stand in for it. Each row runs once pending, and once approved before the standing changed.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestAnApprovalIsHeldToItsLevelWhereverItIsUsed(t *testing.T) {
	t.Parallel()

	const (
		user, orgAdmin, platform = input.ApprovalLevelUser, input.ApprovalLevelOrgAdmin, input.ApprovalLevelPlatformAdmin
		none, member, onPlatform = input.ApprovalTargetNone, input.ApprovalTargetMember, input.ApprovalTargetPlatform
	)

	revoke := func(who string) func(testDB) {
		return func(d testDB) { d.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), who) }
	}
	demote := func(who string) func(testDB) {
		return func(d testDB) { d.must("UPDATE users SET role = 'member' WHERE id = ?", who) }
	}
	removeAdmin := func(org, who string) func(testDB) {
		return func(d testDB) { d.must("DELETE FROM org_admins WHERE org_id = ? AND user_id = ?", org, who) }
	}
	moveMember := func(d testDB) {
		d.must("UPDATE users SET org_id = ? WHERE id = ?", lvOtherOrg, apMember)
	}

	tests := []heldCase{
		{name: "a user, unchanged", owner: apMember, level: user, kind: none, held: true},
		{name: "a user who was revoked", owner: apMember, level: user, kind: none, lost: revoke(apMember)},
		{name: "a user who was demoted, which a user level does not care about",
			owner: apAdmin, level: user, kind: none, lost: demote(apAdmin), held: true},
		{name: "a platform administrator, unchanged", owner: apAdmin, level: platform, kind: onPlatform, held: true},
		{name: "a platform administrator who was demoted",
			owner: apAdmin, level: platform, kind: onPlatform, lost: demote(apAdmin)},
		{name: "a platform administrator who was revoked",
			owner: apAdmin, level: platform, kind: onPlatform, lost: revoke(apAdmin)},
		{name: "an organization's administrator, unchanged",
			owner: apAdmin, level: orgAdmin, kind: member, id: apMember, held: true},
		{name: "an organization's administrator who stopped administering",
			owner: apAdmin, level: orgAdmin, kind: member, id: apMember, lost: removeAdmin(apOrg, apAdmin)},
		{name: "an organization's administrator who was revoked",
			owner: apAdmin, level: orgAdmin, kind: member, id: apMember, lost: revoke(apAdmin)},
		{name: "an organization's administrator who was demoted from the platform, which this level does not use",
			owner: apAdmin, level: orgAdmin, kind: member, id: apMember, lost: demote(apAdmin), held: true},
		{name: "an organization's administrator whose target moved to another organization",
			owner: apAdmin, level: orgAdmin, kind: member, id: apMember, lost: moveMember},
	}

	// Each row runs twice: as asked, and approved before the standing changed.
	cases := make([]heldCase, 0, 2*len(tests))

	for _, tt := range tests {
		cases = append(cases, tt, tt.once())
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			db := levelWorld(t)
			db.mustCreate(1, levelAsk(t, tt.owner, tt.level, tt.kind, tt.id))

			if tt.approved {
				_, err := db.store().ApproveApproval(t.Context(), levelApprove(t, tt.owner))
				if err != nil {
					t.Fatalf("approving while the owner held the standing: %v", err)
				}
			}

			if tt.lost != nil {
				tt.lost(db)
			}

			if tt.approved {
				wantRedemptionStanding(t, db, tt.owner, tt.held)

				return
			}

			wantOwnerStanding(t, db, tt.owner, tt.held)
		})
	}
}

// wantOwnerStanding checks that an approval of the numbered request is read, found, rejected and approved exactly
// when held says its owner still has the standing, each in a world of its own.
func wantOwnerStanding(t *testing.T, db testDB, owner string, held bool) {
	t.Helper()

	id := mustApprovalID(t, 1)

	_, err := db.store().GetApproval(t.Context(), owner, id, now)
	if got := err == nil; got != held {
		t.Errorf("GetApproval found it = %t (%v), want %t", got, err, held)
	}

	_, found, err := db.store().MatchApproval(t.Context(), owner, mustRequestHash(t, reqHash(1)), now)
	if err != nil || found != held {
		t.Errorf("MatchApproval found it = %t (%v), want %t", found, err, held)
	}

	_, err = db.store().ApproveApproval(t.Context(), levelApprove(t, owner))
	if got := err == nil; got != held {
		t.Errorf("ApproveApproval = %v, want it to succeed = %t", err, held)
	}

	if !held {
		err = db.store().RejectApproval(t.Context(), owner, id, now, anEvent(store.EventApprovalReject, forUser(owner)))
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("RejectApproval = %v, want ErrNotFound", err)
		}
	}
}

// levelApprove is the approval of the numbered request by the owner's own passkey, a second after now.
func levelApprove(t *testing.T, owner string) store.Approve {
	t.Helper()

	return store.Approve{
		UserID: owner, ID: mustApprovalID(t, 1), RequestHash: mustRequestHash(t, reqHash(1)),
		ChallengeHash: challengeHash(1), CredentialRowID: credentialOf(owner), At: now.Add(time.Second),
		Audit: anEvent(store.EventApprovalApprove, forUser(owner), asApprover),
	}
}

// wantRedemptionStanding checks that an approval that was approved while its owner held the standing is used up
// exactly when held says its owner still has it: the standing is checked again at the use, not only at the decision.
func wantRedemptionStanding(t *testing.T, db testDB, owner string, held bool) {
	t.Helper()

	spent, err := db.store().RedeemApproval(t.Context(), store.Redeem{
		ID: apID(1), UserID: owner, RequestHash: mustRequestHash(t, reqHash(1)), At: now.Add(2 * time.Second),
		Audit: anEvent(store.EventApprovalUse, forUser(owner), asRequester),
	})
	if err != nil || spent != held {
		t.Errorf("RedeemApproval = %t (%v), want %t", spent, err, held)
	}

	if events := len(db.events(store.EventApprovalUse)); (events == 1) != held {
		t.Errorf("%d approval.use events, want one only for a use that happened", events)
	}
}

// credentialOf is a passkey of the account.
func credentialOf(owner string) string {
	switch owner {
	case apAdmin2:
		return apCred2
	case apMember:
		return apCredMember
	default:
		return apCred
	}
}

// TestALevelIsNotSatisfiedByAnotherApproval: an approval asked at one level is not found by a request at another,
// even of the same account, route and subject, because the level is in the hash.
func TestALevelIsNotSatisfiedByAnotherApproval(t *testing.T) {
	t.Parallel()

	db := levelWorld(t)

	// Two requests that differ only in the level their hashes were made with are two requests.
	db.mustCreate(1, levelAsk(t, apAdmin, input.ApprovalLevelPlatformAdmin, input.ApprovalTargetPlatform, ""))
	db.mustCreate(2, levelAsk(t, apAdmin, input.ApprovalLevelUser, input.ApprovalTargetNone, ""))

	for n, want := range map[int]string{1: apID(1), 2: apID(2)} {
		got, found, err := db.store().MatchApproval(t.Context(), apAdmin, mustRequestHash(t, reqHash(n)), now)
		if err != nil || !found || got.ID != want {
			t.Errorf("MatchApproval(%d) = %+v, %t, %v, want %s", n, got, found, err, want)
		}
	}
}

// The facts of the world levelWorld makes, for the policy below to be written from apart from the SQL.
//
//nolint:gochecknoglobals // fixed tables shared by the policy functions
var (
	levelOrgOf = map[string]string{apAdmin: apOrg, apAdmin2: apOrg, apMember: apOrg, lvOutsider: lvOtherOrg}

	levelAdministers = map[string][]string{apAdmin: {apOrg}, apAdmin2: {lvOtherOrg}, apMember: {lvSandbox}}
	levelKeysOf      = map[string][]string{apMember: {lvOwnKey}, apAdmin2: {lvOthersKey}}
	levelAgentsOf    = map[string][]string{apMember: {lvOwnAgent}, apAdmin2: {lvOthersAgent}}
)

// levelPolicy is who may ask for an approval, written in plain Go apart from the SQL, for the world levelWorld
// makes: apAdmin is a platform administrator who administers apOrg, apAdmin2 a platform administrator who administers
// lvOtherOrg, apMember a member who administers the sandbox lvSandbox, and lvOutsider a member of lvOtherOrg. It
// returns errScope for a level and a target that no request can mean, which is refused before any write.
func levelPolicy(owner, level, kind, id string) error {
	if level == input.ApprovalLevelOrgAdmin && !levelReaches(kind) {
		return errScope
	}

	_, known := levelOrgOf[owner]
	platform := level == input.ApprovalLevelPlatformAdmin

	switch {
	case !known:
		return store.ErrAccountRevoked
	case platform && !levelPlatformAdmin(owner):
		return store.ErrApprovalStanding
	case levelOwns(owner, kind, id), platform && levelReaches(kind):
		return nil
	case !levelSees(owner, kind, id):
		return store.ErrApprovalTargetHidden
	default:
		return store.ErrApprovalStanding
	}
}

// levelReaches is whether the target is an organization or an account of one: what an organization administrator's
// approval is over, and what a platform administrator reaches by the route that is declared for it.
func levelReaches(kind string) bool {
	return kind == input.ApprovalTargetOrg || kind == input.ApprovalTargetMember
}

func levelPlatformAdmin(owner string) bool { return owner == apAdmin || owner == apAdmin2 }

// levelSees is whether the owner may see the organization or account the target names: its members and its
// administrators do. A key or an agent is only ever the owner's own, so is never merely seen.
func levelSees(owner, kind, id string) bool {
	var org string

	switch kind {
	case input.ApprovalTargetOrg:
		org = id
	case input.ApprovalTargetMember:
		org = levelOrgOf[id]
	default:
		return true
	}

	return org != "" && (levelOrgOf[owner] == org || slices.Contains(levelAdministers[owner], org))
}

// levelOwns is whether the target is the owner's to ask about. Whether a key has been revoked or has expired is not
// part of it: that is for the write the approval gates.
func levelOwns(owner, kind, id string) bool {
	switch kind {
	case input.ApprovalTargetKey:
		return slices.Contains(levelKeysOf[owner], id)
	case input.ApprovalTargetAgent:
		return slices.Contains(levelAgentsOf[owner], id)
	case input.ApprovalTargetOrg:
		return slices.Contains(levelAdministers[owner], id)
	case input.ApprovalTargetMember:
		org, found := levelOrgOf[id]

		return found && slices.Contains(levelAdministers[owner], org)
	default:
		return true
	}
}

// TestTheCreateReadAgreesWithThePolicy: for every owner, level and target of the world, the create stores a row
// exactly when the policy, stated apart from the SQL, says the owner may ask, and otherwise refuses for the reason the
// policy gives. The insert and the read that explains its refusal are spelled out separately, because they number
// their placeholders differently, so this is also what holds the two to one meaning.
//
// Each key is also asked about revoked, which must change nothing: its revocation is for the write the approval gates.
func TestTheCreateReadAgreesWithThePolicy(t *testing.T) {
	t.Parallel()

	levels := []string{input.ApprovalLevelUser, input.ApprovalLevelOrgAdmin, input.ApprovalLevelPlatformAdmin}
	targets := []struct{ kind, id string }{
		{input.ApprovalTargetNone, ""}, {input.ApprovalTargetPlatform, ""},
		{input.ApprovalTargetKey, lvOwnKey}, {input.ApprovalTargetKey, lvOthersKey}, {input.ApprovalTargetKey, lvAgentsKey},
		{input.ApprovalTargetKey, lvNobody}, {input.ApprovalTargetAgent, lvOwnAgent},
		{input.ApprovalTargetAgent, lvOthersAgent}, {input.ApprovalTargetAgent, lvNobody},
		{input.ApprovalTargetMember, apMember}, {input.ApprovalTargetMember, apAdmin2},
		{input.ApprovalTargetMember, lvOutsider}, {input.ApprovalTargetMember, lvNobody},
		{input.ApprovalTargetOrg, apOrg}, {input.ApprovalTargetOrg, lvOtherOrg}, {input.ApprovalTargetOrg, lvSandbox},
		{input.ApprovalTargetOrg, lvNobody},
	}

	for _, revokedKeys := range []bool{false, true} {
		for _, owner := range []string{apAdmin, apAdmin2, apMember, lvOutsider, lvNobody} {
			name := owner[len(owner)-3:]
			if revokedKeys {
				name += " with every key revoked"
			}

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				db := levelWorld(t)

				if revokedKeys {
					db.must("UPDATE secrets SET revoked_at = ? WHERE kind = 'api_key'", now.Unix())
				}

				for _, level := range levels {
					for _, target := range targets {
						wantPolicy(t, db, owner, level, target.kind, target.id)
					}
				}
			})
		}
	}
}

// wantPolicy asks for the approval and checks the outcome against the policy, leaving the world as it was.
func wantPolicy(t *testing.T, db testDB, owner, level, kind, id string) {
	t.Helper()

	want := levelPolicy(owner, level, kind, id)
	name := level + " " + kind + " " + id[max(0, len(id)-3):]

	err := db.store().CreateApproval(t.Context(), anApproval(t, 1, levelAsk(t, owner, level, kind, id)))

	switch {
	case errors.Is(want, errScope):
		requireScopeDefect(t, err)
	case want == nil && err != nil, want != nil && !errors.Is(err, want):
		t.Errorf("%s: CreateApproval = %v, want %v", name, err, want)
	}

	if stored := db.approvalCount(); (stored == 1) != (want == nil) {
		t.Errorf("%s: %d approvals stored, want one only when the policy allows", name, stored)
	}

	db.must("DELETE FROM approvals")
	db.must("DELETE FROM audit_events")
}

// TestAnApprovalCannotBeSpentOnTheWrongOrganization: an organization administrator's approval is for the one account
// or organization it was asked over. It cannot be created over another organization's, it is not found by a request
// for another target, and it is not used up by the same request once its owner administers only the other
// organization, whatever the target is.
//
// apAdmin administers apOrg, where apMember is, and lvOtherOrg is where lvOutsider is. The request for the right
// target is numbered 1 and the one for the wrong target 2.
func TestAnApprovalCannotBeSpentOnTheWrongOrganization(t *testing.T) {
	t.Parallel()

	kinds := []struct{ name, kind, right, wrong string }{
		{name: "an account of an organization", kind: input.ApprovalTargetMember, right: apMember, wrong: lvOutsider},
		{name: "an organization", kind: input.ApprovalTargetOrg, right: apOrg, wrong: lvOtherOrg},
	}

	scenarios := []struct {
		name string
		run  func(*testing.T, testDB, string, string, string)
	}{
		{"created for the wrong one", wantWrongTargetNotCreated},
		{"asked for by the request for the wrong one", wantWrongRequestSpendsNothing},
		{"after the owner came to administer the other organization", wantSwitchedOwnerSpendsNothing},
	}

	for _, k := range kinds {
		for _, sc := range scenarios {
			t.Run(k.name+", "+sc.name, func(t *testing.T) {
				t.Parallel()

				sc.run(t, levelWorld(t), k.kind, k.right, k.wrong)
			})
		}
	}
}

func wantWrongTargetNotCreated(t *testing.T, db testDB, kind, _, wrong string) {
	t.Helper()

	err := db.store().CreateApproval(t.Context(), anApproval(t, 1,
		levelAsk(t, apAdmin, input.ApprovalLevelOrgAdmin, kind, wrong)))
	if !errors.Is(err, store.ErrApprovalTargetHidden) {
		t.Errorf("CreateApproval over the other organization's target = %v, want ErrApprovalTargetHidden", err)
	}

	if db.approvalCount() != 0 {
		t.Error("an approval was stored over a target the owner does not administer")
	}
}

func wantWrongRequestSpendsNothing(t *testing.T, db testDB, kind, right, _ string) {
	t.Helper()

	db.mustCreate(1, levelAsk(t, apAdmin, input.ApprovalLevelOrgAdmin, kind, right))
	db.mustApprove(1, time.Second)

	// The request for the wrong target hashes to another value, so it finds and uses nothing.
	_, found, err := db.store().MatchApproval(t.Context(), apAdmin, mustRequestHash(t, reqHash(2)), now)
	if err != nil || found {
		t.Errorf("MatchApproval for the other request = %t, %v, want nothing", found, err)
	}

	spent, err := db.store().RedeemApproval(t.Context(), levelRedeem(t, 1, reqHash(2)))
	if err != nil || spent {
		t.Errorf("RedeemApproval for the other request = %t, %v, want nothing used", spent, err)
	}

	if db.approvalCount() != 1 {
		t.Error("the approval was used by a request that is not the one it covers")
	}
}

func wantSwitchedOwnerSpendsNothing(t *testing.T, db testDB, kind, right, _ string) {
	t.Helper()

	db.mustCreate(1, levelAsk(t, apAdmin, input.ApprovalLevelOrgAdmin, kind, right))
	db.mustApprove(1, time.Second)

	// The control: before the switch the same approval is found.
	_, found, err := db.store().MatchApproval(t.Context(), apAdmin, mustRequestHash(t, reqHash(1)), now)
	if err != nil || !found {
		t.Fatalf("MatchApproval before the switch = %t, %v, want it found", found, err)
	}

	db.must("DELETE FROM org_admins WHERE org_id = ? AND user_id = ?", apOrg, apAdmin)
	db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", lvOtherOrg, apAdmin, now.Unix())

	// The approval is still the owner's, who now administers an organization, but not the one it names.
	_, found, err = db.store().MatchApproval(t.Context(), apAdmin, mustRequestHash(t, reqHash(1)), now)
	if err != nil || found {
		t.Errorf("MatchApproval = %t, %v, want nothing for an owner who no longer administers its target", found, err)
	}

	spent, err := db.store().RedeemApproval(t.Context(), levelRedeem(t, 1, reqHash(1)))
	if err != nil || spent {
		t.Errorf("RedeemApproval = %t, %v, want nothing used", spent, err)
	}

	if len(db.events(store.EventApprovalUse)) != 0 {
		t.Error("a use was recorded for an approval that was not used")
	}
}

// levelRedeem is the use of the numbered approval of apAdmin by a request with the hash, a second after approval.
func levelRedeem(t *testing.T, n int, hash []byte) store.Redeem {
	t.Helper()

	return store.Redeem{
		ID: apID(n), UserID: apAdmin, RequestHash: mustRequestHash(t, hash), At: now.Add(2 * time.Second),
		Audit: anEvent(store.EventApprovalUse, forUser(apAdmin), asRequester),
	}
}
