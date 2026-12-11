//nolint:goconst,lll // table-driven tests repeat case names and inputs on purpose, and the case table is the test; a constant or a line break per row would hide it
package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs every refusal of an agent create against a real SQLite. A failed sandbox or
// app scopes condition fails the insert on the column that names it; the owner and limit
// conditions match no row and the key insert reports them (api_keys.user_id).

const (
	crSandbox      = "01900000-0000-7000-8000-00000000dd01"
	crOtherSandbox = "01900000-0000-7000-8000-00000000dd02"
	crStandardOrg  = "01900000-0000-7000-8000-00000000dd03"
)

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

func (d testDB) crCreate(
	t *testing.T, sandbox, bound string, asked []string, edit func(*store.NewAgent),
) (store.CreatedAgent, error) {
	t.Helper()

	agent := d.byAgent(t, asked...)
	agent.CreatedBy, agent.Scopes, agent.AppScopesBoundBy = "", issuedOf("agent:read"), bound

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

type refusalKind int

const (
	created       refusalKind = iota // the create succeeded
	sandboxRefuse                    // ErrSandboxUnavailable, a conflict
	appScopesRef                     // ErrAppScopesExceeded, a conflict
	plainConflict                    // ErrConflict and neither of the above: the limit's kind
)

func (k refusalKind) holds(err error) bool {
	if k == created {
		return err == nil
	}

	wantSandbox, wantApps := k == sandboxRefuse, k == appScopesRef

	return errors.Is(err, store.ErrConflict) &&
		errors.Is(err, store.ErrSandboxUnavailable) == wantSandbox &&
		errors.Is(err, store.ErrAppScopesExceeded) == wantApps
}

// Each refusal names why and leaves nothing behind; a successful create writes the agent, its
// key and its secret once.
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

		// More than one condition failing: the earlier column is named (sandbox_kind precedes app_scopes).
		{name: "an unavailable sandbox and a list outside the bound: the sandbox", held: narrow, bound: appCreator,
			sandbox: crOtherSandbox, asked: []string{"mcp:write"}, want: sandboxRefuse},
		{name: "a standard organization and a list outside the bound: the sandbox", held: `[]`, bound: appCreator,
			sandbox: crStandardOrg, asked: []string{"pages:read"}, want: sandboxRefuse},
		{name: "an expired sandbox and a list outside the bound: the sandbox", held: narrow, bound: appCreator, sandbox: crSandbox,
			asked: []string{"mcp:write"}, want: sandboxRefuse,
			prepare: func(db testDB) { db.must("UPDATE orgs SET expires_at = ? WHERE id = ?", now.Unix(), crSandbox) }},

		// What the WHERE refuses is never attributed to a column, whatever else was wrong.
		{name: "the owner is revoked", held: wide, asked: []string{"pages:read"}, want: plainConflict,
			prepare: func(db testDB) { db.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), sqOwner) }},
		{name: "the owner is revoked, and the sandbox and the list are wrong", held: narrow, bound: appCreator,
			sandbox: crOtherSandbox, asked: []string{"mcp:write"}, want: plainConflict,
			prepare: func(db testDB) { db.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), sqOwner) }},
		{name: "the owner is at the limit", held: wide, asked: []string{"pages:read"}, want: plainConflict, maxActive: 1},
		{name: "the owner is at the limit, and the sandbox and the list are wrong", held: narrow, bound: appCreator,
			sandbox: crOtherSandbox, asked: []string{"mcp:write"}, want: plainConflict, maxActive: 1},
		{name: "the owner is one under the limit", held: wide, asked: []string{"pages:read"}, want: created, maxActive: 2},

		// A bounding agent that is revoked, foreign or missing bounds nothing: the app scopes' column names it.
		{name: "the bounding agent is revoked", held: wide, bound: appCreator, asked: []string{"pages:read"}, want: appScopesRef,
			prepare: func(db testDB) { db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator) }},
		{name: "the bounding agent is another user's", held: wide, bound: appCreator, asked: []string{"pages:read"}, want: appScopesRef,
			prepare: func(db testDB) { db.must("UPDATE agents SET user_id = ? WHERE id = ?", sqOther, appCreator) }},
		{name: "the bounding agent does not exist", held: wide, bound: "01900000-0000-7000-8000-00000000dd98",
			asked: []string{"pages:read"}, want: appScopesRef},
		// An empty list is within any bound, a missing row included.
		{name: "the bounding agent is revoked, none asked", held: wide, bound: appCreator, want: created,
			prepare: func(db testDB) { db.must("UPDATE agents SET revoked_at = ? WHERE id = ?", now.Unix(), appCreator) }},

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

// SQLite checks NOT NULL in column order, so the earliest NULL column is the refusal; the order
// is read from the schema so a migration that moves a column is noticed.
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

	for _, column := range []string{"sandbox_kind", "app_scopes"} {
		if db.count("SELECT \"notnull\" FROM pragma_table_info('agents') WHERE name = ?", column) != 1 {
			t.Errorf("agents.%s is not NOT NULL, so its condition would not fail the insert", column)
		}
	}
}

// The create that loses is refused by the row as it stands when the batch runs.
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
			plan.CreatedBy, plan.Scopes = "", issuedOf("agent:read")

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
			}, eventIDs())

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
