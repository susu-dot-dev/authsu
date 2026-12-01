//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs every refusal of an agent create against a real SQLite with all
// the migrations. A create no longer has statements that exist only to fail: the
// sandbox's condition is the value of agents.sandbox_kind and the app scopes' bound
// the value of agents.app_scopes, both NOT NULL, so a condition that does not hold
// fails the insert on the column that names it, and the owner's being active and the
// limit are conditions of the WHERE, which match no row and are reported by the key
// insert (api_keys.user_id). What each says, which of them wins when several fail at
// once, and that nothing is left behind, only a real database can answer.

// Ids and instants of the world these tests add to the seeded one.
const (
	crSandbox      = "01900000-0000-7000-8000-00000000dd01"
	crOtherSandbox = "01900000-0000-7000-8000-00000000dd02"
	crStandardOrg  = "01900000-0000-7000-8000-00000000dd03"
)

// crWorld seeds the account and its agent (appCreator, holding the app scopes
// held) and the organizations an agent can be created in: a sandbox the owner
// administers (crSandbox), one that has expired, one someone else administers
// (crOtherSandbox) and a standard organization the owner administers.
func crWorld(t *testing.T, held string) testDB {
	t.Helper()

	db := openDB(t, "")
	db.seedWorld()
	db.setCreatorAppScopes(held)

	db.must("INSERT INTO users (id, user_handle, role, invitation_id, created_at, org_id) "+
		"VALUES (?, ?, 'member', ?, ?, ?)", sqOther, hashOf(77), sqInvitation, now.Unix(), sqOrg)

	sandbox := func(id, creator string, expires time.Time, admin string) {
		db.must("INSERT INTO orgs (id, kind, name, created_by, expires_at, created_at) VALUES (?, 'sandbox', 's', ?, ?, ?)",
			id, creator, expires.Unix(), now.Unix())
		db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", id, admin, now.Unix())
	}

	sandbox(crSandbox, sqOwner, farFuture, sqOwner)
	sandbox(crOtherSandbox, sqOther, farFuture, sqOther)

	db.must("INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 's', ?, ?)",
		crStandardOrg, sqOwner, now.Unix())
	db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", crStandardOrg, sqOwner, now.Unix())

	return db
}

// crCreate is a create through the real store: a user's (an OAuth token's, when
// bound is set, whose grant an agent holds) into sandbox with the app scopes asked.
func (d testDB) crCreate(
	t *testing.T, sandbox, bound string, asked []string, edit func(*store.NewAgent),
) (store.CreatedAgent, error) {
	t.Helper()

	agent := d.byAgent(t, asked...)
	agent.CreatedBy, agent.Scopes, agent.AppScopesBoundBy = "", `["agent:read"]`, bound

	if sandbox != "" {
		agent.Sandbox = mustAgentSandboxID(t, sandbox)
	}

	if edit != nil {
		edit(&agent)
	}

	stored, err := d.store().CreateAgent(t.Context(), agent)
	if err != nil {
		return stored, errors.Join(err)
	}

	return stored, nil
}

// refusalKind is what a create's failure must be: nothing, or one of the three
// answers the store gives.
type refusalKind int

const (
	created       refusalKind = iota // the create succeeded
	sandboxRefuse                    // ErrSandboxUnavailable, a conflict
	appScopesRef                     // ErrAppScopesExceeded, a conflict
	plainConflict                    // ErrConflict and neither of the above: the limit's kind
)

// holds checks err against the kind: the sentinels each kind carries and the ones
// it must not, and always the conflict for any refusal.
func (k refusalKind) holds(err error) bool {
	if k == created {
		return err == nil
	}

	// What each refusal is, by sentinel: the conflict always, and at most one of the
	// two named ones.
	wantSandbox, wantApps := k == sandboxRefuse, k == appScopesRef

	return errors.Is(err, store.ErrConflict) &&
		errors.Is(err, store.ErrSandboxUnavailable) == wantSandbox &&
		errors.Is(err, store.ErrAppScopesExceeded) == wantApps
}

// TestCreateAgentRefusalsOnTheRealSchema is every attribution of a refusal, for the
// create of a user and the create through an OAuth token whose grant an agent holds
// (the bound set, the creating agent not copied) and for an agent's own: what is
// refused names why, each refusal leaves nothing (no agent, no key, no secret), and a
// create that succeeds writes the agent, its key and its secret once, with the
// sandbox and the app scopes asked for.
//
//nolint:funlen,cyclop // the case table is the test; splitting it would only scatter the cases
func TestCreateAgentRefusalsOnTheRealSchema(t *testing.T) {
	t.Parallel()

	const (
		wide   = `["pages:read","pages:write","mcp:read"]`
		narrow = `["pages:read"]`
	)

	tests := []struct {
		name      string
		held      string // the app_scopes of the agent that bounds the list
		sandbox   string
		bound     string
		asked     []string
		prepare   func(db testDB)
		viaAgent  bool // the agent's own create (insertAgentByAgentQuery)
		maxActive int  // the limit of active agents; 0 is the default of the create
		want      refusalKind
	}{
		// A user's create, no bound: only the sandbox can refuse.
		{name: "a user, no sandbox, no bound", held: wide, asked: []string{"pages:read", "mcp:read"}, want: created},
		{name: "a user, an own sandbox", held: wide, sandbox: crSandbox, asked: []string{"pages:read"}, want: created},
		{name: "a user, another user's sandbox", held: wide, sandbox: crOtherSandbox, want: sandboxRefuse},
		{name: "a user, a sandbox that does not exist", held: wide, sandbox: "01900000-0000-7000-8000-00000000dd99", want: sandboxRefuse},
		{name: "a user, a standard organization", held: wide, sandbox: crStandardOrg, want: sandboxRefuse},
		{name: "a user, an expired sandbox", held: wide, sandbox: crSandbox, want: sandboxRefuse,
			prepare: func(db testDB) {
				db.must("UPDATE orgs SET expires_at = ? WHERE id = ?", now.Unix()+1, crSandbox)
				db.must("UPDATE orgs SET expires_at = ? WHERE id = ?", now.Unix(), crSandbox)
			}},
		{name: "a user, a sandbox that expires after this second", held: wide, sandbox: crSandbox, want: created,
			prepare: func(db testDB) { db.must("UPDATE orgs SET expires_at = ? WHERE id = ?", now.Unix()+1, crSandbox) }},
		{name: "a user, a sandbox the user no longer administers", held: wide, sandbox: crSandbox, want: sandboxRefuse,
			prepare: func(db testDB) { db.must("DELETE FROM org_admins WHERE org_id = ?", crSandbox) }},
		{name: "a user, a sandbox only another administers", held: wide, sandbox: crSandbox, want: sandboxRefuse,
			prepare: func(db testDB) {
				db.must("DELETE FROM org_admins WHERE org_id = ?", crSandbox)
				db.must("INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, ?)", crSandbox, sqOther, now.Unix())
			}},

		// Through an OAuth token whose grant an agent holds: the bound is the agent's.
		{name: "a grant's agent bounds the list: within", held: wide, bound: appCreator, asked: []string{"pages:read", "mcp:read"}, want: created},
		{name: "a grant's agent bounds the list: none asked", held: narrow, bound: appCreator, want: created},
		{name: "a grant's agent bounds the list: outside", held: narrow, bound: appCreator, asked: []string{"pages:write"}, want: appScopesRef},
		{name: "a grant's agent bounds the list: one outside among those inside", held: wide, bound: appCreator,
			asked: []string{"pages:read", "pages:share"}, want: appScopesRef},
		{name: "a grant's agent holds none: any asked", held: `[]`, bound: appCreator, asked: []string{"mcp:read"}, want: appScopesRef},
		{name: "a grant's agent, a sandbox, within", held: wide, bound: appCreator, sandbox: crSandbox, asked: []string{"pages:read"}, want: created},
		{name: "a grant's agent, a sandbox, outside the list", held: narrow, bound: appCreator, sandbox: crSandbox,
			asked: []string{"mcp:write"}, want: appScopesRef},
		{name: "a grant's agent, another's sandbox, within", held: wide, bound: appCreator, sandbox: crOtherSandbox,
			asked: []string{"pages:read"}, want: sandboxRefuse},

		// More than one condition failing: the earlier column is the one named.
		// sandbox_kind is declared before app_scopes.
		{name: "an unavailable sandbox and a list outside the bound: the sandbox", held: narrow, bound: appCreator,
			sandbox: crOtherSandbox, asked: []string{"mcp:write"}, want: sandboxRefuse},
		{name: "a standard organization and a list outside the bound: the sandbox", held: `[]`, bound: appCreator,
			sandbox: crStandardOrg, asked: []string{"pages:read"}, want: sandboxRefuse},
		{name: "an expired sandbox and a list outside the bound: the sandbox", held: narrow, bound: appCreator, sandbox: crSandbox,
			asked: []string{"mcp:write"}, want: sandboxRefuse,
			prepare: func(db testDB) { db.must("UPDATE orgs SET expires_at = ? WHERE id = ?", now.Unix(), crSandbox) }},

		// What the WHERE refuses is never attributed to a column: the key insert's
		// conflict, whatever else was wrong with the create.
		{name: "the owner is revoked", held: wide, asked: []string{"pages:read"}, want: plainConflict,
			prepare: func(db testDB) { db.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), sqOwner) }},
		{name: "the owner is revoked, and the sandbox and the list are wrong", held: narrow, bound: appCreator,
			sandbox: crOtherSandbox, asked: []string{"mcp:write"}, want: plainConflict,
			prepare: func(db testDB) { db.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), sqOwner) }},
		{name: "the owner is at the limit", held: wide, asked: []string{"pages:read"}, want: plainConflict, maxActive: 1},
		{name: "the owner is at the limit, and the sandbox and the list are wrong", held: narrow, bound: appCreator,
			sandbox: crOtherSandbox, asked: []string{"mcp:write"}, want: plainConflict, maxActive: 1},
		{name: "the owner is one under the limit", held: wide, asked: []string{"pages:read"}, want: created, maxActive: 2},

		// A bound by an agent that cannot bound anything: not within a row that is not
		// there, so the app scopes' column names it, for the grant's agent.
		{name: "the bounding agent is revoked", held: wide, bound: appCreator, asked: []string{"pages:read"}, want: appScopesRef,
			prepare: func(db testDB) { db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator) }},
		{name: "the bounding agent is another user's", held: wide, bound: appCreator, asked: []string{"pages:read"}, want: appScopesRef,
			prepare: func(db testDB) { db.must("UPDATE agents SET user_id = ? WHERE id = ?", sqOther, appCreator) }},
		{name: "the bounding agent does not exist", held: wide, bound: "01900000-0000-7000-8000-00000000dd98",
			asked: []string{"pages:read"}, want: appScopesRef},
		// An empty list names nothing, so it is within any bound, a row that is not there
		// included: such a create is the limit's kind of refusal only if something else is.
		{name: "the bounding agent is revoked, none asked", held: wide, bound: appCreator, want: created,
			prepare: func(db testDB) { db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator) }},

		// An agent's own create: the creating agent is joined in the WHERE (revoked, or
		// not the owner's, is no row and the limit's kind of refusal); the list is the
		// column's.
		{name: "an agent creates, within", held: wide, viaAgent: true, bound: appCreator, asked: []string{"pages:read"}, want: created},
		{name: "an agent creates, outside", held: narrow, viaAgent: true, bound: appCreator, asked: []string{"mcp:read"}, want: appScopesRef},
		{name: "an agent creates, none asked of none", held: `[]`, viaAgent: true, bound: appCreator, want: created},
		{name: "an agent creates, revoked", held: wide, viaAgent: true, bound: appCreator, asked: []string{"pages:read"}, want: plainConflict,
			prepare: func(db testDB) { db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator) }},
		{name: "an agent creates, not the owner's", held: wide, viaAgent: true, bound: appCreator, asked: []string{"pages:read"}, want: plainConflict,
			prepare: func(db testDB) { db.must("UPDATE agents SET user_id = ? WHERE id = ?", sqOther, appCreator) }},
		{name: "an agent creates, revoked, and the list is outside", held: narrow, viaAgent: true, bound: appCreator,
			asked: []string{"mcp:write"}, want: plainConflict,
			prepare: func(db testDB) { db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator) }},
		{name: "an agent creates in its expired sandbox", held: wide, viaAgent: true, bound: appCreator, asked: []string{"pages:read"},
			want: plainConflict, prepare: func(db testDB) {
				db.must("UPDATE agents SET sandbox_id = ? WHERE id = ?", crSandbox, appCreator)
				db.must("UPDATE orgs SET expires_at = ? WHERE id = ?", now.Unix(), crSandbox)
			}},
		{name: "an agent creates in its own sandbox", held: wide, viaAgent: true, bound: appCreator, asked: []string{"pages:read"},
			want: created, prepare: func(db testDB) {
				db.must("UPDATE agents SET sandbox_id = ? WHERE id = ?", crSandbox, appCreator)
			}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := crWorld(t, test.held)

			if test.prepare != nil {
				test.prepare(db)
			}

			var err error

			if test.viaAgent {
				_, err = db.createdBy(t, test.asked...)
			} else {
				_, err = db.crCreate(t, test.sandbox, test.bound, test.asked, func(a *store.NewAgent) {
					// The world holds one active agent (the bounding one), so a limit of
					// one is a user at it.
					if test.maxActive != 0 {
						a.MaxActive = test.maxActive
					}
				})
			}

			if !test.want.holds(err) {
				t.Fatalf("error = %v, want kind %d", err, test.want)
			}

			agents, keys, secrets := db.childRows()

			if test.want == created {
				if agents != 1 || keys != 1 || secrets != 1 {
					t.Errorf("a create left %d agents, %d keys, %d secrets, want one each", agents, keys, secrets)
				}

				return
			}

			if agents+keys+secrets != 0 {
				t.Errorf("a refused create left %d agents, %d keys, %d secrets, want none", agents, keys, secrets)
			}

			db.foreignKeysAreClean()
		})
	}
}

// TestCreatedAgentIsWhereAndAsAsked: a create that succeeds writes the sandbox
// asked for and exactly the list asked for, the composite key to the sandbox holds
// with the kind the condition found, and an ordinary agent has no sandbox, for the
// user's create and the consent's alike.
func TestCreatedAgentIsWhereAndAsAsked(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sandbox     string
		asked       []string
		wantSandbox string
	}{
		{"an ordinary agent", "", []string{"pages:read"}, ""},
		{"an agent in a sandbox", crSandbox, []string{"pages:read", "mcp:write"}, crSandbox},
		{"an agent in a sandbox, no app scopes", crSandbox, nil, crSandbox},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := crWorld(t, `["pages:read","mcp:write"]`)

			stored, err := db.crCreate(t, test.sandbox, appCreator, test.asked, nil)
			if err != nil {
				t.Fatalf("CreateAgent: %v", err)
			}

			if stored.SandboxID != test.wantSandbox || stored.AppScopes.JSON() != appScopesNamed(test.asked...).JSON() {
				t.Errorf("created %+v, want sandbox %q and app scopes %v", stored, test.wantSandbox, test.asked)
			}

			var kind string

			err = db.db.QueryRowContext(t.Context(), "SELECT sandbox_kind FROM agents WHERE id = ?", appChild).Scan(&kind)
			if err != nil || kind != store.OrgKindSandbox {
				t.Errorf("sandbox_kind = %q (%v), want %q, the kind the foreign key reads", kind, err, store.OrgKindSandbox)
			}

			db.foreignKeysAreClean()
		})
	}
}

// TestCreateAgentRefusalOrderIsTheColumnOrder pins the order in which several failed
// conditions are attributed, and why: SQLite checks NOT NULL in the order of the
// table's columns, so the refusal is the earliest column that is NULL. The columns
// are read from the schema itself, so a migration that moves one is noticed, and
// the order is the one agentInsertShape and CreateAgent document: the sandbox
// (sandbox_kind) before the app scopes (app_scopes), and neither before the WHERE,
// whose refusal is no row at all.
func TestCreateAgentRefusalOrderIsTheColumnOrder(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")

	position := func(column string) int {
		return db.count("SELECT cid FROM pragma_table_info('agents') WHERE name = ?", column)
	}

	if position("sandbox_kind") >= position("app_scopes") {
		t.Errorf("sandbox_kind (%d) is not before app_scopes (%d): the attribution order changed",
			position("sandbox_kind"), position("app_scopes"))
	}

	// Both are NOT NULL, which is what makes their conditions fail the insert and
	// name themselves; and no other statement of a create writes either.
	for _, column := range []string{"sandbox_kind", "app_scopes"} {
		if db.count("SELECT \"notnull\" FROM pragma_table_info('agents') WHERE name = ?", column) != 1 {
			t.Errorf("agents.%s is not NOT NULL, so its condition would not fail the insert", column)
		}
	}
}

// TestCreateAgentRefusalRace: the bounding agent is narrowed between the plan and
// the write of a create through an OAuth token's agent, with a sandbox named, and
// the create that loses is refused by the row as it stands when the batch runs,
// attributed to the app scopes when the sandbox is usable, and to the sandbox when
// it is not. Nothing is left behind.
func TestCreateAgentRefusalRace(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		sandbox string
		narrows bool
		want    refusalKind
	}{
		{"nothing changes", crSandbox, false, created},
		{"the agent is narrowed first, in a usable sandbox", crSandbox, true, appScopesRef},
		{"the agent is narrowed first, in an unusable sandbox", crOtherSandbox, true, sandboxRefuse},
		{"the agent is narrowed first, in no sandbox", "", true, appScopesRef},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := crWorld(t, `["pages:read","pages:write"]`)

			plan := db.byAgent(t, "pages:read")
			plan.CreatedBy, plan.Scopes = "", `["agent:read"]`

			if test.sandbox != "" {
				plan.Sandbox = mustAgentSandboxID(t, test.sandbox)
			}

			racing := store.New(func(ctx context.Context, statements ...store.Statement) ([]store.Result, error) {
				if test.narrows {
					_, err := db.db.ExecContext(ctx, "UPDATE agents SET app_scopes = ? WHERE id = ?", `["pages:write"]`, appCreator)
					if err != nil {
						t.Fatalf("narrow: %v", err)
					}
				}

				return db.exec(ctx, statements...)
			})

			_, err := racing.CreateAgent(t.Context(), plan)

			if !test.want.holds(err) {
				t.Fatalf("error = %v, want kind %d", err, test.want)
			}

			agents, keys, secrets := db.childRows()
			if test.want != created && agents+keys+secrets != 0 {
				t.Errorf("the create that lost the race left %d agents, %d keys, %d secrets", agents, keys, secrets)
			}
		})
	}
}
