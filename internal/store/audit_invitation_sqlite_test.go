//nolint:goconst // table-driven tests repeat literals on purpose so each case reads standalone
package store_test

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file pins invitation and recovery provenance in audit_events for new writes and the 0017
// backfill migration, so account origin and invitation creation history survive invitation deletion.

var uuidv7Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestCreateAccountRecordsInvitationAudit(t *testing.T) {
	t.Parallel()

	const (
		invID     = "01900000-0000-7000-8000-0000000a1001"
		userID    = "01900000-0000-7000-8000-0000000a2001"
		orgID     = "01900000-0000-7000-8000-0000000a3001"
		credRowID = "01900000-0000-7000-8000-0000000a4001"
	)

	tests := []struct {
		name     string
		firstRun bool
		invType  string
	}{
		{name: "regular invitation", firstRun: false, invType: "member"},
		{name: "first-run invitation", firstRun: true, invType: store.InvitationFirstRun},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := openDB(t, "")
			token := mustInvitationToken(t, 42)

			account := newAccount(t, func(a *store.NewAccount) {
				a.UserID, a.OrgID, a.CredentialRowID = userID, orgID, credRowID
				a.Role, a.Token, a.InvitationType = "member", token, test.invType
				a.Audit = store.Audit{Type: store.EventAccountRegister}.ForUser(userID).Target(userID)
				if test.firstRun {
					a.Role = "admin"
					created, err := db.store().CreateFirstRunInvitation(t.Context(), store.NewFirstRunInvitation{
						ID: invID, Token: token, Label: "First run: initial administrator",
						CreatedAt: now, ExpiresAt: farFuture,
					})
					checkErr(t, err, nil)
					if !created {
						t.Fatal("expected first-run invitation to be created")
					}
				} else {
					db.must(insertInvitationSecret, invID, token.Hash(), farFuture.Unix(), now.Unix())
					db.must("INSERT INTO invitations (id, kind, type, num_invites) VALUES (?, 'invitation', 'member', 1)", invID)
				}
			})

			checkErr(t, db.store().CreateAccount(t.Context(), account), nil)
			checkSingleInvitationEvent(t, db, store.EventAccountRegister, userID, invID, userID, now.Unix())
		})
	}
}

func TestCreateAccountRefusalWritesNoAudit(t *testing.T) {
	t.Parallel()

	const (
		userID    = "01900000-0000-7000-8000-0000000a2002"
		orgID     = "01900000-0000-7000-8000-0000000a3002"
		credRowID = "01900000-0000-7000-8000-0000000a4002"
	)

	db := openDB(t, "")
	account := newAccount(t, func(a *store.NewAccount) {
		a.UserID, a.OrgID, a.CredentialRowID = userID, orgID, credRowID
		a.Token, a.InvitationType = mustInvitationToken(t, 99), "member"
		a.Audit = store.Audit{Type: store.EventAccountRegister}.ForUser(userID).Target(userID)
	})

	err := db.store().CreateAccount(t.Context(), account)
	if !errors.Is(err, store.ErrConflict) {
		t.Errorf("CreateAccount = %v, want ErrConflict", err)
	}

	if got := db.events(store.EventAccountRegister); len(got) != 0 {
		t.Errorf("events = %+v, want none for refused registration", got)
	}
}

func TestRecoverAccountRecordsInvitationAudit(t *testing.T) {
	t.Parallel()

	r := rcReady(t)
	r.key.Audit = store.Audit{Type: store.EventAccountRecover}.ForUser(rcAda).Target(r.key.CredentialRowID)

	checkErr(t, r.db.store().RecoverAccount(t.Context(), r.key), nil)

	got := r.db.events(store.EventAccountRecover)
	if len(got) != 1 {
		t.Fatalf("events = %+v, want 1 %s event", got, store.EventAccountRecover)
	}

	if got[0].user != rcAda || got[0].actor != "" || got[0].kind != store.KindRecovery ||
		got[0].secretID != rcInv(1) || got[0].target != r.key.CredentialRowID || got[0].at != r.key.At.Unix() {
		t.Errorf("%s event = %+v, want user=%s actor=NULL kind=%s secret_id=%s target=%s at=%d",
			store.EventAccountRecover, got[0], rcAda, store.KindRecovery, rcInv(1), r.key.CredentialRowID, r.key.At.Unix())
	}
}

func checkSingleInvitationEvent(t *testing.T, db testDB, typ, userID, secretID, targetID string, at int64) {
	t.Helper()

	got := db.events(typ)
	if len(got) != 1 {
		t.Fatalf("events = %+v, want 1 %s event", got, typ)
	}

	e := got[0]
	if e.user != userID || e.actor != "" || e.kind != store.KindInvitation ||
		e.secretID != secretID || e.target != targetID || e.at != at {
		t.Errorf("%s event = %+v, want user=%s actor=NULL kind=invitation secret_id=%s target=%s at=%d",
			typ, e, userID, secretID, targetID, at)
	}

	if db.count("SELECT count(*) FROM audit_events WHERE type = ? AND actor_user_id IS NULL", typ) != 1 {
		t.Errorf("%s actor_user_id was not NULL", typ)
	}
}

const (
	bfOrg = "01900000-0000-7000-8000-0000000b0001"

	bfInvFirstRun  = "01900000-0000-7000-8000-0000000b1001"
	bfInvPre0007   = "01900000-0000-7000-8000-0000000b1002"
	bfInvPost0007  = "01900000-0000-7000-8000-0000000b1003"
	bfInvAlready   = "01900000-0000-7000-8000-0000000b1004"
	bfInvRecRedeem = "01900000-0000-7000-8000-0000000b1005"
	bfInvRecDone   = "01900000-0000-7000-8000-0000000b1006"
	bfInvRecOpen   = "01900000-0000-7000-8000-0000000b1007"
	bfInvRecSelf   = "01900000-0000-7000-8000-0000000b1008"
	bfInvRecAud    = "01900000-0000-7000-8000-0000000b1009"
	bfSentinelInv  = "01900000-0000-7000-8000-0000000bffff"

	bfUserFirstRun  = "01900000-0000-7000-8000-0000000b2001"
	bfUserPre0007   = "01900000-0000-7000-8000-0000000b2002"
	bfUserPost0007  = "01900000-0000-7000-8000-0000000b2003"
	bfUserAlready   = "01900000-0000-7000-8000-0000000b2004"
	bfUserNegTime   = "01900000-0000-7000-8000-0000000b2005"
	bfUserOtherTime = "01900000-0000-7000-8000-0000000b2006"
	bfUserOrphan    = "01900000-0000-7000-8000-0000000b2099"

	bfEvPostReg       = "01900000-0000-7000-8000-0000000b3001"
	bfEvAlreadyReg    = "01900000-0000-7000-8000-0000000b3002"
	bfEvPostRec       = "01900000-0000-7000-8000-0000000b3003"
	bfEvAlreadyRec    = "01900000-0000-7000-8000-0000000b3004"
	bfEvUnmatchRec    = "01900000-0000-7000-8000-0000000b3005"
	bfEvAudInv        = "01900000-0000-7000-8000-0000000b3006"
	bfEvAudRec        = "01900000-0000-7000-8000-0000000b3007"
	bfEvAudInvAlready = "01900000-0000-7000-8000-0000000b3008"
	bfEvSentinel      = "01900000-0000-7000-8000-0000000b3009"
	bfEvOrphanReg     = "01900000-0000-7000-8000-0000000b300a"
	bfCredTarget      = "01900000-0000-7000-8000-0000000b4001"

	bfTFirstRun  int64 = 1700000000
	bfTPre0007   int64 = 1700000100
	bfTPost0007  int64 = 1700000200
	bfTAlready   int64 = 1700000300
	bfTRecCreate int64 = 1700000400
	bfTRecRedeem int64 = 1700000500
	bfTRecDone   int64 = 1700000600
	bfTRecOpen   int64 = 1700000700
	bfTRecSelf   int64 = 1700000800
	bfTRecAud    int64 = 1700000900
	bfTNeg       int64 = -5
)

func seedMigration0017(db testDB) map[string]bool {
	seedInv := func(id, typ string, createdBy, target, redeemed any, createdAt int64, seed byte) []store.Statement {
		return []store.Statement{
			{Query: insertInvitationSecret, Args: []any{id, hashOf(seed), farFuture.Unix(), createdAt}},
			{Query: "INSERT INTO invitations (id, kind, type, num_invites, created_by, target_user_id, redeemed_at) " +
				"VALUES (?, 'invitation', ?, 1, ?, ?, ?)", Args: []any{id, typ, createdBy, target, redeemed}},
		}
	}

	seedUser := func(id, role, invID string, revoked any, createdAt int64, seed byte) store.Statement {
		return store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, name, email, revoked_at, created_at, org_id) " +
				"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
			Args: []any{
				id, hashOf(seed), role, invID, "User " + id[len(id)-4:], id + "@example.test", revoked, createdAt, bfOrg,
			},
		}
	}

	stmts := make([]store.Statement, 0, 35)
	stmts = append(stmts, seedInv(bfInvFirstRun, store.InvitationFirstRun, nil, nil, nil, bfTFirstRun, 1)...)
	stmts = append(stmts, seedUser(bfUserFirstRun, "admin", bfInvFirstRun, nil, bfTFirstRun, 11))
	stmts = append(stmts, store.Statement{
		Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, ?)",
		Args:  []any{bfOrg, bfUserFirstRun, bfTFirstRun},
	})

	// Pre-0007 registration invitation (created by bfUserFirstRun) and revoked pre-0007 user (no audit event).
	stmts = append(stmts, seedInv(bfInvPre0007, "member", bfUserFirstRun, nil, nil, bfTPre0007, 2)...)
	stmts = append(stmts, seedUser(bfUserPre0007, "member", bfInvPre0007, bfTPre0007+10, bfTPre0007, 12))

	// Post-0007 registration invitation with existing invitation.create audit, and user with secret_id IS NULL.
	stmts = append(stmts, seedInv(bfInvPost0007, "member", bfUserFirstRun, nil, nil, bfTPost0007, 3)...)
	stmts = append(stmts, seedUser(bfUserPost0007, "member", bfInvPost0007, nil, bfTPost0007, 13))

	// Already-complete registration invitation + user with pre-existing secret_id (must stay untouched).
	stmts = append(stmts, seedInv(bfInvAlready, "member", bfUserFirstRun, nil, nil, bfTAlready, 4)...)
	stmts = append(stmts, seedUser(bfUserAlready, "member", bfInvAlready, nil, bfTAlready, 14))

	// User with negative created_at to verify timestamp clamping in synthetic UUIDv7, plus sentinel-secret user.
	stmts = append(stmts, seedUser(bfUserNegTime, "member", bfInvPre0007, nil, bfTNeg, 15))
	stmts = append(stmts, seedUser(bfUserOtherTime, "member", bfInvPre0007, nil, bfTAlready+5, 16))

	stmts = append(stmts,
		seedInv(bfInvRecRedeem, store.InvitationRecovery, bfUserFirstRun, bfUserPre0007, bfTRecRedeem, bfTRecCreate, 5)...)
	stmts = append(stmts,
		seedInv(bfInvRecDone, store.InvitationRecovery, bfUserFirstRun, bfUserPost0007, bfTRecDone, bfTRecDone-10, 6)...)
	stmts = append(stmts,
		seedInv(bfInvRecOpen, store.InvitationRecovery, bfUserFirstRun, bfUserPre0007, nil, bfTRecOpen, 7)...)
	stmts = append(stmts,
		seedInv(bfInvRecSelf, store.InvitationRecovery, bfUserPre0007, bfUserPre0007, nil, bfTRecSelf, 8)...)
	stmts = append(stmts,
		seedInv(bfInvRecAud, store.InvitationRecovery, bfUserFirstRun, bfUserPost0007, nil, bfTRecAud, 9)...)

	stmts = append(stmts, seedMigration0017Events()...)
	db.seedAll(stmts...)

	return map[string]bool{
		bfEvPostReg: true, bfEvAlreadyReg: true, bfEvPostRec: true, bfEvAlreadyRec: true,
		bfEvUnmatchRec: true, bfEvAudInv: true, bfEvAudRec: true, bfEvAudInvAlready: true,
		bfEvSentinel: true, bfEvOrphanReg: true,
	}
}

func seedMigration0017Events() []store.Statement {
	return []store.Statement{
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, target_id) VALUES (?, ?, 'account.register', ?, ?)",
			Args:  []any{bfEvPostReg, bfTPost0007, bfUserPost0007, bfUserPost0007},
		},
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, credential_kind, secret_id, target_id) " +
				"VALUES (?, ?, 'account.register', ?, 'invitation', ?, ?)",
			Args: []any{bfEvAlreadyReg, bfTAlready, bfUserAlready, bfInvAlready, bfUserAlready},
		},
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, target_id) VALUES (?, ?, 'account.recover', ?, ?)",
			Args:  []any{bfEvPostRec, bfTRecRedeem, bfUserPre0007, bfCredTarget},
		},
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, credential_kind, secret_id, target_id) " +
				"VALUES (?, ?, 'account.recover', ?, 'invitation', ?, ?)",
			Args: []any{bfEvAlreadyRec, bfTRecDone, bfUserPost0007, bfInvRecDone, bfCredTarget},
		},
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, target_id) VALUES (?, ?, 'account.recover', ?, ?)",
			Args:  []any{bfEvUnmatchRec, bfTRecRedeem + 999, bfUserPre0007, bfCredTarget},
		},
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, target_id) VALUES (?, ?, 'invitation.create', ?, ?)",
			Args:  []any{bfEvAudInv, bfTPost0007, bfUserFirstRun, bfInvPost0007},
		},
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, target_id) VALUES (?, ?, 'invitation.create', ?, ?)",
			Args:  []any{bfEvAudInvAlready, bfTAlready, bfUserFirstRun, bfInvAlready},
		},
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, actor_user_id, target_id) " +
				"VALUES (?, ?, 'recovery.create', ?, ?, ?)",
			Args: []any{bfEvAudRec, bfTRecAud, bfUserPost0007, bfUserFirstRun, bfInvRecAud},
		},
		// Pre-existing row with a distinct sentinel secret_id to prove populated rows are untouched.
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, credential_kind, secret_id, target_id) " +
				"VALUES (?, ?, 'account.register', ?, 'custom', ?, ?)",
			Args: []any{bfEvSentinel, bfTAlready + 5, bfUserOtherTime, bfSentinelInv, bfUserOtherTime},
		},
		// Orphaned registration event whose user_id is absent from users must keep NULL credential_kind and secret_id.
		{
			Query: "INSERT INTO audit_events (id, at, type, user_id, target_id) VALUES (?, ?, 'account.register', ?, ?)",
			Args:  []any{bfEvOrphanReg, bfTAlready + 6, bfUserOrphan, bfUserOrphan},
		},
	}
}

func TestMigration0017Backfill(t *testing.T) {
	t.Parallel()

	db := openDB(t, "0016_sandbox_profile_changes.sql")
	preExistingIDs := seedMigration0017(db)

	db.apply("../../migrations/0017_audit_invitation_backfill.sql")

	checkAuditSummary(t, db, store.EventAccountRegister, []string{
		fmt.Sprintf("%d|%s||invitation|%s|%s", bfTFirstRun, bfUserFirstRun, bfInvFirstRun, bfUserFirstRun),
		fmt.Sprintf("%d|%s||invitation|%s|%s", bfTPre0007, bfUserPre0007, bfInvPre0007, bfUserPre0007),
		fmt.Sprintf("%d|%s||invitation|%s|%s", bfTPost0007, bfUserPost0007, bfInvPost0007, bfUserPost0007),
		fmt.Sprintf("%d|%s||invitation|%s|%s", bfTAlready, bfUserAlready, bfInvAlready, bfUserAlready),
		fmt.Sprintf("%d|%s||invitation|%s|%s", bfTNeg, bfUserNegTime, bfInvPre0007, bfUserNegTime),
		fmt.Sprintf("%d|%s||custom|%s|%s", bfTAlready+5, bfUserOtherTime, bfSentinelInv, bfUserOtherTime),
		fmt.Sprintf("%d|%s||||%s", bfTAlready+6, bfUserOrphan, bfUserOrphan),
	})

	checkAuditSummary(t, db, store.EventAccountRecover, []string{
		fmt.Sprintf("%d|%s||invitation|%s|%s", bfTRecRedeem, bfUserPre0007, bfInvRecRedeem, bfCredTarget),
		fmt.Sprintf("%d|%s||invitation|%s|%s", bfTRecDone, bfUserPost0007, bfInvRecDone, bfCredTarget),
		fmt.Sprintf("%d|%s||||%s", bfTRecRedeem+999, bfUserPre0007, bfCredTarget),
	})

	checkAuditSummary(t, db, store.EventInvitationAdd, []string{
		fmt.Sprintf("%d|%s||||%s", bfTPre0007, bfUserFirstRun, bfInvPre0007),
		fmt.Sprintf("%d|%s||||%s", bfTPost0007, bfUserFirstRun, bfInvPost0007),
		fmt.Sprintf("%d|%s||||%s", bfTAlready, bfUserFirstRun, bfInvAlready),
	})

	checkAuditSummary(t, db, store.EventRecoveryCreate, []string{
		fmt.Sprintf("%d|%s|%s|||%s", bfTRecCreate, bfUserPre0007, bfUserFirstRun, bfInvRecRedeem),
		fmt.Sprintf("%d|%s|%s|||%s", bfTRecDone-10, bfUserPost0007, bfUserFirstRun, bfInvRecDone),
		fmt.Sprintf("%d|%s|%s|||%s", bfTRecOpen, bfUserPre0007, bfUserFirstRun, bfInvRecOpen),
		fmt.Sprintf("%d|%s||||%s", bfTRecSelf, bfUserPre0007, bfInvRecSelf),
		fmt.Sprintf("%d|%s|%s|||%s", bfTRecAud, bfUserPost0007, bfUserFirstRun, bfInvRecAud),
	})

	checkBackfillNullGuards(t, db)

	// 3 missing account.register + 1 missing invitation.create + 4 missing recovery.create = 8 synthetic rows.
	checkSyntheticIDs(t, db, preExistingIDs, 8)
}

func checkBackfillNullGuards(t *testing.T, db testDB) {
	t.Helper()

	if db.count("SELECT count(*) FROM audit_events WHERE id = ? AND credential_kind IS NULL AND secret_id IS NULL",
		bfEvOrphanReg) != 1 {
		t.Error("orphaned account.register did not keep NULL credential_kind and secret_id")
	}

	if db.count("SELECT count(*) FROM audit_events WHERE id = ? AND credential_kind IS NULL AND secret_id IS NULL",
		bfEvUnmatchRec) != 1 {
		t.Error("unmatched account.recover did not keep NULL credential_kind and secret_id")
	}

	if db.count("SELECT count(*) FROM audit_events WHERE type = 'recovery.create' "+
		"AND target_id = ? AND actor_user_id IS NULL", bfInvRecSelf) != 1 {
		t.Error("self-created recovery.create did not keep NULL actor_user_id")
	}
}

func checkAuditSummary(t *testing.T, db testDB, eventType string, want []string) {
	t.Helper()

	slices.Sort(want)

	got := auditSummary(t, db, eventType)
	if !slices.Equal(got, want) {
		t.Errorf("%s rows:\n got  %v\n want %v", eventType, got, want)
	}
}

func checkSyntheticIDs(t *testing.T, db testDB, preExisting map[string]bool, wantCount int) {
	t.Helper()

	rows, err := db.db.QueryContext(t.Context(), "SELECT id, at FROM audit_events")
	if err != nil {
		t.Fatalf("query audit ids: %v", err)
	}
	defer func() { _ = rows.Close() }()

	syntheticCount := 0

	for rows.Next() {
		var id string
		var at int64

		err = rows.Scan(&id, &at)
		if err != nil {
			t.Fatalf("scan id: %v", err)
		}

		if preExisting[id] {
			continue
		}

		syntheticCount++

		if !uuidv7Pattern.MatchString(id) {
			t.Errorf("synthetic id %q does not match canonical lowercase UUIDv7", id)
		}

		wantPrefix := fmt.Sprintf("%012x", max(at, 0)*1000)
		gotPrefix := strings.ReplaceAll(id[:13], "-", "")
		if gotPrefix != wantPrefix {
			t.Errorf("synthetic id %q timestamp prefix = %q, want %q for at=%d", id, gotPrefix, wantPrefix, at)
		}
	}

	err = rows.Err()
	if err != nil {
		t.Fatalf("iterate audit ids: %v", err)
	}

	if syntheticCount != wantCount {
		t.Errorf("synthetic rows = %d, want %d", syntheticCount, wantCount)
	}
}

func auditSummary(t *testing.T, db testDB, eventType string) []string {
	t.Helper()

	events := db.events(eventType)
	out := make([]string, len(events))

	for i, e := range events {
		out[i] = fmt.Sprintf("%d|%s|%s|%s|%s|%s", e.at, e.user, e.actor, e.kind, e.secretID, e.target)
	}

	slices.Sort(out)

	return out
}

func TestMigration0017SyntheticIDTimestampEdge(t *testing.T) {
	t.Parallel()

	// Ensure time.Unix(0, 0) also produces a valid UUIDv7 with all-zero timestamp bits.
	const (
		orgID  = "01900000-0000-7000-8000-0000000b9001"
		invID  = "01900000-0000-7000-8000-0000000b9002"
		userID = "01900000-0000-7000-8000-0000000b9003"
	)

	db := openDB(t, "0016_sandbox_profile_changes.sql")
	db.seedAll(
		store.Statement{
			Query: insertInvitationSecret,
			Args:  []any{invID, hashOf(99), farFuture.Unix(), time.Unix(0, 0).Unix()},
		},
		store.Statement{
			Query: "INSERT INTO invitations (id, kind, type, num_invites) " +
				"VALUES (?, 'invitation', 'first_run', 1)",
			Args: []any{invID},
		},
		store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, name, email, created_at, org_id) " +
				"VALUES (?, ?, 'admin', ?, 'Zero', 'zero@example.test', 0, ?)",
			Args: []any{userID, hashOf(98), invID, orgID},
		},
		store.Statement{
			Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, 0)",
			Args:  []any{orgID, userID},
		},
	)

	db.apply("../../migrations/0017_audit_invitation_backfill.sql")

	var id string

	err := db.db.QueryRowContext(t.Context(), "SELECT id FROM audit_events WHERE type = 'account.register'").Scan(&id)
	if err != nil {
		t.Fatal(err)
	}

	if !uuidv7Pattern.MatchString(id) || !strings.HasPrefix(id, "00000000-0000-7") {
		t.Errorf("zero-timestamp synthetic id = %q, want canonical UUIDv7 starting with 00000000-0000-7", id)
	}
}
