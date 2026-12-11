//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the recovery writes against a real SQLite with every migration applied, to hold what the
// statements decide: who may be recovered, what a recovery takes away, and that a refusal changes nothing.

const (
	rcOrg        = "01900000-0000-7000-8000-0000000c0001"
	rcRegistered = "01900000-0000-7000-8000-0000000c0002"
	rcCreator    = "01900000-0000-7000-8000-0000000c1001"
	rcAda        = "01900000-0000-7000-8000-0000000c1002"
	rcBob        = "01900000-0000-7000-8000-0000000c1003"
	rcRoot       = "01900000-0000-7000-8000-0000000c1004"
	rcGone       = "01900000-0000-7000-8000-0000000c1005"
	rcUnknown    = "01900000-0000-7000-8000-0000000c1fff"

	rcAdaEmail = "ada@example.test"
)

const insertInvitationSecret = "INSERT INTO secrets (id, kind, hash, expires_at, created_at) " +
	"VALUES (?, 'invitation', ?, ?, ?)"

// rcInv is the id of the n-th recovery invitation.
func rcInv(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-0000000c20%02d", n) }

// rcRow is the id of the n-th credential or session row.
func rcRow(prefix, n int) string {
	return fmt.Sprintf("01900000-0000-7000-8000-0000000c%d0%02d", prefix, n)
}

const (
	rcCredentials = 3
	rcSessions    = 4
)

// rcSeed holds an organization, a registration invitation, five accounts (a creator who is a platform
// administrator, Ada and Bob who are members, a platform administrator and a revoked member), two passkeys and two
// sessions of Ada's and one of each of Bob's.
func rcSeed(db testDB) {
	db.t.Helper()

	user := func(id, role, email string, revoked any, seed byte) store.Statement {
		profile := fmt.Sprintf(`{"name":"N %s","email":%q}`, id[len(id)-4:], email)

		return store.Statement{
			Query: "INSERT INTO users (id, user_handle, role, invitation_id, profile, revoked_at, created_at, org_id) " +
				"VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
			Args: []any{id, hashOf(seed), role, rcRegistered, profile, revoked, now.Unix(), rcOrg},
		}
	}

	initial := []store.Statement{
		{Query: insertInvitationSecret,
			Args: []any{rcRegistered, hashOf(1), farFuture.Unix(), now.Unix()}},
		{Query: "INSERT INTO invitations (id, kind, type, num_invites) VALUES (?, 'invitation', 'member', 10)",
			Args: []any{rcRegistered}},
		user(rcCreator, "admin", "creator@example.test", nil, 2),
		{Query: "INSERT INTO orgs (id, kind, name, created_by, created_at) VALUES (?, 'standard', 'o', ?, ?)",
			Args: []any{rcOrg, rcCreator, now.Unix()}},
		user(rcAda, "member", rcAdaEmail, nil, 3),
		user(rcBob, "member", "bob@example.test", nil, 4),
		user(rcRoot, "admin", "root@example.test", nil, 5),
		user(rcGone, "member", "gone@example.test", now.Unix()-1, 6),
	}

	statements := make([]store.Statement, 0, 17)
	statements = append(statements, initial...)

	// Credential and session n belong to the owner, and session n was started by credential n.
	for n, owner := range map[byte]string{1: rcAda, 2: rcAda, 3: rcBob} {
		id := rcRow(rcSessions, int(n))

		statements = append(statements,
			store.Statement{
				Query: "INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at) " +
					"VALUES (?, ?, ?, ?, 0, '{}', ?)",
				Args: []any{rcRow(rcCredentials, int(n)), hashOf(20 + n), owner, hashOf(30 + n), now.Unix()},
			},
			store.Statement{
				Query: "INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, 'session', ?, ?, ?)",
				Args:  []any{id, hashOf(40 + n), farFuture.Unix(), now.Unix()},
			},
			store.Statement{
				Query: "INSERT INTO sessions (id, kind, user_id, credential_id, granted_from) " +
					"VALUES (?, 'session', ?, ?, ?)",
				Args: []any{id, owner, rcRow(rcCredentials, int(n)), hashOf(50 + n)},
			})
	}

	db.seedAll(statements...)
}

func rcDB(t *testing.T) testDB {
	t.Helper()

	db := openDB(t, "")
	rcSeed(db)

	return db
}

func rcNewRecovery(t *testing.T, n int, target string, seed byte) store.NewRecovery {
	t.Helper()

	return store.NewRecovery{
		ID: rcInv(n), TokenHash: mustInvitationToken(t, seed).Hash(), TargetUserID: mustUserID(t, target),
		ExpiresAt: invExpiry(t, now.Unix()+3600, now), CreatedBy: rcCreator, CreatedAt: now,
		Audit: anEvent(store.EventRecoveryCreate),
	}
}

// rcState is every count a refused write must leave alone.
func rcState(db testDB) string {
	db.t.Helper()

	return fmt.Sprintf("secrets=%d revoked=%d invitations=%d redeemed=%d credentials=%d sessions=%d users=%d events=%d",
		db.count("SELECT count(*) FROM secrets"), db.count("SELECT count(*) FROM secrets WHERE revoked_at IS NOT NULL"),
		db.count("SELECT count(*) FROM invitations"),
		db.count("SELECT count(*) FROM invitations WHERE redeemed_at IS NOT NULL"),
		db.count("SELECT count(*) FROM credentials"), db.count("SELECT count(*) FROM sessions"),
		db.count("SELECT count(*) FROM users"), db.count("SELECT count(*) FROM audit_events"))
}

func TestCreateRecoveryForAMember(t *testing.T) {
	t.Parallel()

	db := rcDB(t)

	got, err := db.store().CreateRecoveryInvitation(t.Context(), rcNewRecovery(t, 1, rcAda, 90))
	checkErr(t, err, nil)

	want := store.Invitation{
		ID: rcInv(1), Type: store.InvitationRecovery, Label: "", NumInvites: 1, Uses: 0,
		ExpiresAt: now.Unix() + 3600, RevokedAt: nil, CreatedBy: new(rcCreator), CreatedAt: now.Unix(),
		OrgID: nil, OrgRole: nil, TargetUserID: new(rcAda),
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("invitation = %+v, want %+v", got, want)
	}

	if events := db.events(store.EventRecoveryCreate); len(events) != 1 {
		t.Errorf("recorded %d create events, want 1", len(events))
	}

	listed, err := db.store().ListInvitations(t.Context())
	checkErr(t, err, nil)

	if len(listed) != 2 {
		t.Errorf("listed %d invitations, want the registration one and the recovery", len(listed))
	}
}

// rcRefusal is a recovery the write refuses, with what changed since an earlier recovery of Ada's was created.
type rcRefusal struct {
	name    string
	target  string
	creator string
	spoil   string
}

func rcRefusals() []rcRefusal {
	revoke := func(id string) string { return "UPDATE users SET revoked_at = 1 WHERE id = '" + id + "'" }

	return []rcRefusal{
		{name: "a platform administrator", target: rcRoot, creator: rcCreator},
		{name: "an account revoked since the earlier recovery", target: rcAda, creator: rcCreator, spoil: revoke(rcAda)},
		{name: "an account promoted since the earlier recovery", target: rcAda, creator: rcCreator,
			spoil: "UPDATE users SET role = 'admin' WHERE id = '" + rcAda + "'"},
		{name: "an account that was revoked from the start", target: rcGone, creator: rcCreator},
		{name: "an account that does not exist", target: rcUnknown, creator: rcCreator},
		{name: "a creator that does not exist", target: rcAda, creator: rcUnknown},
		{name: "a creator revoked since", target: rcAda, creator: rcCreator, spoil: revoke(rcCreator)},
	}
}

// A refusal changes nothing: the earlier open recovery stays, no secret is left, no event is recorded.
func TestCreateRecoveryRefusals(t *testing.T) {
	t.Parallel()

	for _, test := range rcRefusals() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			db := rcDB(t)

			_, err := db.store().CreateRecoveryInvitation(t.Context(), rcNewRecovery(t, 1, rcAda, 90))
			checkErr(t, err, nil)

			if test.spoil != "" {
				db.must(test.spoil)
			}

			if test.target == rcRoot || test.target == rcGone {
				// The earlier recovery of an account that is no longer eligible is seeded directly.
				db.must(insertInvitationSecret, rcInv(7), hashOf(77), farFuture.Unix(), now.Unix())
				db.must("INSERT INTO invitations (id, kind, type, label, num_invites, created_by, target_user_id) "+
					"VALUES (?, 'invitation', 'recovery', '', 1, ?, ?)", rcInv(7), rcCreator, test.target)
			}

			request := rcNewRecovery(t, 2, test.target, 91)
			request.CreatedBy = test.creator

			rcHoldsRefusal(t, db, request)
		})
	}
}

func rcHoldsRefusal(t *testing.T, db testDB, request store.NewRecovery) {
	t.Helper()

	before := rcState(db)

	got, err := db.store().CreateRecoveryInvitation(t.Context(), request)
	if !errors.Is(err, store.ErrRecoveryTargetUnavailable) {
		t.Fatalf("error = %v, want ErrRecoveryTargetUnavailable", err)
	}

	if errors.Is(err, store.ErrConflict) {
		t.Errorf("error %v is a conflict", err)
	}

	if got.ID != "" {
		t.Errorf("a refused create returned %+v", got)
	}

	if after := rcState(db); after != before {
		t.Errorf("a refused create changed the database:\n before %s\n after  %s", before, after)
	}

	if open := db.count("SELECT count(*) FROM secrets WHERE id IN (?, ?) AND revoked_at IS NOT NULL",
		rcInv(1), rcInv(7)); open != 0 {
		t.Errorf("a refused create revoked %d earlier recoveries", open)
	}

	if db.count("SELECT count(*) FROM secrets WHERE id = ?", request.ID) != 0 {
		t.Error("a refused create left its secret behind")
	}
}

func TestCreatingARecoveryReplacesTheOpenOne(t *testing.T) {
	t.Parallel()

	db := rcDB(t)

	create := func(n int, target string, seed byte) {
		t.Helper()

		_, err := db.store().CreateRecoveryInvitation(t.Context(), rcNewRecovery(t, n, target, seed))
		checkErr(t, err, nil)
	}

	revokedAt := func(n int) int {
		t.Helper()

		return db.count("SELECT coalesce(revoked_at, 0) FROM secrets WHERE id = ?", rcInv(n))
	}

	create(1, rcAda, 90)
	create(5, rcBob, 95)

	// Ada redeems the first; a later recovery must not revoke what was redeemed.
	db.must("UPDATE invitations SET redeemed_at = ? WHERE id = ?", now.Unix(), rcInv(1))

	create(2, rcAda, 91)

	if revokedAt(1) != 0 {
		t.Error("a new recovery revoked a redeemed one")
	}

	create(3, rcAda, 92)

	if revokedAt(2) != int(now.Unix()) || revokedAt(3) != 0 {
		t.Errorf("after a third recovery: second revoked at %d, third at %d", revokedAt(2), revokedAt(3))
	}

	if revokedAt(5) != 0 {
		t.Error("a recovery of Ada revoked Bob's")
	}

	// An already revoked recovery keeps its earlier revocation time.
	db.must("UPDATE secrets SET revoked_at = 5 WHERE id = ?", rcInv(3))
	create(4, rcAda, 93)

	if revokedAt(3) != 5 {
		t.Error("a revoked recovery's time was moved")
	}
}

// A recovery token is not a registration token, whatever route offers it.
func TestARecoveryIsNotARegistrationInvitation(t *testing.T) {
	t.Parallel()

	db := rcDB(t)
	ctx := t.Context()

	_, err := db.store().CreateRecoveryInvitation(ctx, rcNewRecovery(t, 1, rcAda, 90))
	checkErr(t, err, nil)

	token := mustInvitationToken(t, 90)
	before := rcState(db)

	kind, ok, err := db.store().RedeemableInvitationType(ctx, token, nil, now)
	if err != nil || ok || kind != "" {
		t.Errorf("RedeemableInvitationType = %q, %v, %v; want nothing", kind, ok, err)
	}

	offer, ok, err := db.store().InvitationOffer(ctx, token, nil, now)
	if err != nil || ok || offer != (store.InvitationOffer{}) {
		t.Errorf("InvitationOffer = %+v, %v, %v; want nothing", offer, ok, err)
	}

	err = db.store().CreateAccount(ctx, rcRegistration(t, token, store.InvitationRecovery))
	if !errors.Is(err, store.ErrConflict) {
		t.Errorf("CreateAccount with a recovery token = %v, want ErrConflict", err)
	}

	if after := rcState(db); after != before {
		t.Errorf("registering with a recovery token changed the database:\n before %s\n after  %s", before, after)
	}

	// The same registration with an ordinary invitation's code succeeds, so the refusal above is the recovery's.
	ordinary := mustInvitationToken(t, 89)
	db.must("UPDATE secrets SET hash = ? WHERE id = ?", ordinary.Hash(), rcRegistered)

	checkErr(t, db.store().CreateAccount(ctx, rcRegistration(t, ordinary, "member")), nil)
}

func rcRegistration(t *testing.T, token input.InvitationToken, kind string) store.NewAccount {
	t.Helper()

	return newAccount(t, func(a *store.NewAccount) {
		a.UserID, a.OrgID, a.Role = rcUnknown, rcOrg[:len(rcOrg)-1]+"9", "member"
		a.UserHandle, a.Token, a.InvitationType = hashOf(80), token, kind
		a.CredentialRowID, a.CredentialID, a.PublicKey = rcRow(rcCredentials, 9), hashOf(81), hashOf(82)
		a.Audit = anEvent(store.EventAccountRegister)
	})
}

func TestACapCannotBeSetOnARecovery(t *testing.T) {
	t.Parallel()

	db := rcDB(t)

	_, err := db.store().CreateRecoveryInvitation(t.Context(), rcNewRecovery(t, 1, rcAda, 90))
	checkErr(t, err, nil)

	before := rcState(db)

	num, err := input.ParseNumInvites(5)
	if err != nil {
		t.Fatal(err)
	}

	got, ok, err := db.store().UpdateNumInvites(
		t.Context(), mustIDOf(t, rcInv(1)), num, now, anEvent(store.EventInvitationEdit))
	checkErr(t, err, nil)

	if ok {
		t.Error("the cap of a recovery was changed")
	}

	if got.NumInvites != 1 || got.Type != store.InvitationRecovery {
		t.Errorf("invitation = %+v, want the recovery as it was", got)
	}

	if after := rcState(db); after != before {
		t.Errorf("a refused edit changed the database:\n before %s\n after  %s", before, after)
	}

	if len(db.events(store.EventInvitationEdit)) != 0 {
		t.Error("a refused edit recorded an event")
	}
}

// rcRecovery is a recovery of Ada's created in the database and the passkey that redeems it.
type rcRecovery struct {
	t   *testing.T
	db  testDB
	key store.NewRecoveredPasskey
}

func rcReady(t *testing.T) rcRecovery {
	t.Helper()

	db := rcDB(t)

	_, err := db.store().CreateRecoveryInvitation(t.Context(), rcNewRecovery(t, 1, rcAda, 90))
	checkErr(t, err, nil)

	return rcRecovery{t: t, db: db, key: store.NewRecoveredPasskey{
		Token: mustInvitationToken(t, 90), Email: mustEmail(t, rcAdaEmail), UserID: rcAda,
		CredentialRowID: rcRow(rcCredentials, 9), CredentialID: hashOf(90), PublicKey: hashOf(91), Flags: 5,
		AAGUID: aaguid, Transports: []string{"usb"}, At: now.Add(time.Minute),
		Audit: anEvent(store.EventAccountRecover),
	}}
}

func TestRecoverAccount(t *testing.T) {
	t.Parallel()

	r := rcReady(t)
	db := r.db

	checkErr(t, db.store().RecoverAccount(t.Context(), r.key), nil)

	rcHoldsRecovered(t, r)

	got, err := db.store().GetInvitation(t.Context(), mustIDOf(t, rcInv(1)))
	checkErr(t, err, nil)

	if got.Uses != 1 || got.NumInvites != 1 {
		t.Errorf("redeemed recovery has uses %d of %d, want 1 of 1", got.Uses, got.NumInvites)
	}

	// The same code does nothing a second time.
	second := r.key
	second.CredentialRowID, second.CredentialID, second.PublicKey = rcRow(rcCredentials, 8), hashOf(92), hashOf(93)
	before := rcState(db)

	err = db.store().RecoverAccount(t.Context(), second)
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second redeem = %v, want ErrConflict", err)
	}

	if after := rcState(db); after != before {
		t.Errorf("a refused redeem changed the database:\n before %s\n after  %s", before, after)
	}
}

func rcHoldsRecovered(t *testing.T, r rcRecovery) {
	t.Helper()

	db := r.db

	if db.count("SELECT count(*) FROM users WHERE id = ? AND user_handle = ?", rcAda, hashOf(3)) != 1 {
		t.Error("the account's user handle changed")
	}

	if db.count("SELECT count(*) FROM credentials WHERE user_id = ?", rcAda) != 1 ||
		db.count("SELECT count(*) FROM credentials WHERE id = ? AND user_id = ? AND flags = 5",
			r.key.CredentialRowID, rcAda) != 1 {
		t.Error("Ada does not hold exactly the new passkey")
	}

	rcHoldsOthersAlone(t, db)

	if db.count("SELECT count(*) FROM invitations WHERE id = ? AND redeemed_at = ?", rcInv(1), r.key.At.Unix()) != 1 {
		t.Error("the recovery was not marked redeemed at the instant of the write")
	}

	if events := db.events(store.EventAccountRecover); len(events) != 1 {
		t.Errorf("recorded %d recovery events, want 1", len(events))
	}
}

// rcHoldsOthersAlone checks that Ada's old passkeys, their sessions and the secrets of those are gone, and that
// Bob's are not.
func rcHoldsOthersAlone(t *testing.T, db testDB) {
	t.Helper()

	for _, gone := range []int{1, 2} {
		if db.count("SELECT count(*) FROM credentials WHERE id = ?", rcRow(rcCredentials, gone)) != 0 ||
			db.count("SELECT count(*) FROM sessions WHERE id = ?", rcRow(rcSessions, gone)) != 0 ||
			db.count("SELECT count(*) FROM secrets WHERE id = ?", rcRow(rcSessions, gone)) != 0 {
			t.Errorf("an old passkey %d, its session or its secret remains", gone)
		}
	}

	if db.count("SELECT count(*) FROM credentials WHERE id = ?", rcRow(rcCredentials, 3)) != 1 ||
		db.count("SELECT count(*) FROM sessions WHERE id = ? AND user_id = ?", rcRow(rcSessions, 3), rcBob) != 1 ||
		db.count("SELECT count(*) FROM secrets WHERE id = ? AND revoked_at IS NULL", rcRow(rcSessions, 3)) != 1 {
		t.Error("another account's passkey or session was touched")
	}
}

// rcChange spoils a recovery that was ready to redeem.
type rcChange struct {
	name   string
	change func(r *rcRecovery)
}

func rcCodeRefusals() []rcChange {
	return []rcChange{
		{"another email", func(r *rcRecovery) { r.key.Email = mustEmail(r.t, "bob@example.test") }},
		{"an email that differs only in case", func(r *rcRecovery) { r.key.Email = mustEmail(r.t, "Ada@example.test") }},
		{"another account's id", func(r *rcRecovery) { r.key.UserID = rcBob }},
		{"an unknown code", func(r *rcRecovery) { r.key.Token = mustInvitationToken(r.t, 99) }},
		{"a code at its expiry", func(r *rcRecovery) { r.key.At = now.Add(time.Hour) }},
		{"a code past its expiry", func(r *rcRecovery) { r.key.At = now.Add(2 * time.Hour) }},
		{"a revoked code", func(r *rcRecovery) {
			r.db.must("UPDATE secrets SET revoked_at = ? WHERE id = ?", now.Unix(), rcInv(1))
		}},
		{"a redeemed code", func(r *rcRecovery) {
			r.db.must("UPDATE invitations SET redeemed_at = ? WHERE id = ?", now.Unix(), rcInv(1))
		}},
	}
}

func rcAccountRefusals() []rcChange {
	return []rcChange{
		{"an account revoked meanwhile", func(r *rcRecovery) {
			r.db.must("UPDATE users SET revoked_at = ? WHERE id = ?", now.Unix(), rcAda)
		}},
		{"an account promoted meanwhile", func(r *rcRecovery) {
			r.db.must("UPDATE users SET role = 'admin' WHERE id = ?", rcAda)
		}},
		{"an account whose email changed", func(r *rcRecovery) {
			r.db.must(`UPDATE users SET profile = '{"name":"Ada","email":"new@example.test"}' WHERE id = ?`, rcAda)
		}},
		{"a credential id that another account holds", func(r *rcRecovery) { r.key.CredentialID = hashOf(23) }},
		{"a credential id the account itself holds", func(r *rcRecovery) { r.key.CredentialID = hashOf(21) }},
		{"a public key that is already held", func(r *rcRecovery) { r.key.PublicKey = hashOf(33) }},
		{"a row id that is already taken", func(r *rcRecovery) { r.key.CredentialRowID = rcRow(rcCredentials, 3) }},
	}
}

// A refused redeem changes nothing at all: the old passkeys and sessions stay, and the recovery stays unredeemed.
func TestRecoverAccountRefusals(t *testing.T) {
	t.Parallel()

	for _, test := range append(rcCodeRefusals(), rcAccountRefusals()...) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			r := rcReady(t)
			test.change(&r)

			before := rcState(r.db)

			err := r.db.store().RecoverAccount(t.Context(), r.key)
			if !errors.Is(err, store.ErrConflict) {
				t.Fatalf("RecoverAccount = %v, want ErrConflict", err)
			}

			if after := rcState(r.db); after != before {
				t.Errorf("a refused redeem changed the database:\n before %s\n after  %s", before, after)
			}

			if r.db.count("SELECT count(*) FROM credentials WHERE user_id = ? AND id IN (?, ?)",
				rcAda, rcRow(rcCredentials, 1), rcRow(rcCredentials, 2)) != 2 ||
				r.db.count("SELECT count(*) FROM sessions WHERE user_id = ?", rcAda) != 2 {
				t.Error("a refused redeem took Ada's old passkeys or sessions")
			}

			if len(r.db.events(store.EventAccountRecover)) != 0 {
				t.Error("a refused redeem recorded an event")
			}
		})
	}
}

func rcLookupRefusals() []rcChange {
	// The lookup takes no account id, and everything else a code can be refused for it refuses too.
	var refusals []rcChange

	for _, c := range rcCodeRefusals() {
		if c.name != "another account's id" {
			refusals = append(refusals, c)
		}
	}

	return append(refusals,
		rcChange{"an email that is a prefix", func(r *rcRecovery) { r.key.Email = mustEmail(r.t, "ada@example.tes") }},
		rcChange{"an account that is revoked", func(r *rcRecovery) {
			r.db.must("UPDATE users SET revoked_at = 1 WHERE id = ?", rcAda)
		}},
		rcChange{"an account that is now a platform administrator", func(r *rcRecovery) {
			r.db.must("UPDATE users SET role = 'admin' WHERE id = ?", rcAda)
		}},
		rcChange{"a registration invitation's code", func(r *rcRecovery) {
			r.key.Token = mustInvitationToken(r.t, 98)
			r.db.must("UPDATE secrets SET hash = ? WHERE id = ?", r.key.Token.Hash(), rcRegistered)
		}},
	)
}

func TestFindRecoveryAccountOnARealDatabase(t *testing.T) {
	t.Parallel()

	for _, test := range rcLookupRefusals() {
		t.Run("refuses "+test.name, func(t *testing.T) {
			t.Parallel()

			r := rcReady(t)
			r.key.At = now
			test.change(&r)

			account, ok, err := r.db.store().FindRecoveryAccount(t.Context(), r.key.Token, r.key.Email, r.key.At)
			checkErr(t, err, nil)

			if ok || account.UserID != "" {
				t.Errorf("a refused lookup returned %+v, %v", account, ok)
			}
		})
	}

	for _, at := range []time.Time{now, now.Add(time.Hour - time.Second)} {
		t.Run("finds Ada at "+at.Format(time.TimeOnly), func(t *testing.T) {
			t.Parallel()

			r := rcReady(t)

			account, ok, err := r.db.store().FindRecoveryAccount(t.Context(), r.key.Token, r.key.Email, at)
			checkErr(t, err, nil)

			if !ok || account.UserID != rcAda || !bytes.Equal(account.UserHandle, hashOf(3)) || account.Name != "N 1002" {
				t.Errorf("account = %+v, %v; want Ada's", account, ok)
			}
		})
	}
}

// The recovery of an account without a name in its profile still finds the account, with an empty name.
func TestFindRecoveryAccountWithoutAName(t *testing.T) {
	t.Parallel()

	r := rcReady(t)
	r.db.must(`UPDATE users SET profile = '{"email":"ada@example.test"}' WHERE id = ?`, rcAda)

	account, ok, err := r.db.store().FindRecoveryAccount(t.Context(), r.key.Token, r.key.Email, now)
	checkErr(t, err, nil)

	if !ok || account.Name != "" {
		t.Errorf("account = %+v, %v; want Ada with an empty name", account, ok)
	}
}
