//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	registrationDescription = "registration is temporarily unavailable"
	aaguid                  = "00000000-0000-0000-0000-000000000000"
)

func TestRedeemableInvitationType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		rows  [][]any
		want  string
		found bool
	}{
		{name: "a member invitation", rows: [][]any{row("member")}, want: "member", found: true},
		{name: "the first-run invitation", rows: [][]any{row(store.InvitationFirstRun)}, want: "first_run", found: true},
		{name: "unknown, spent, revoked or expired", rows: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().RedeemableInvitationType(context.Background(), mustInvitationToken(t, 1), nil, now)

			checkErr(t, err, nil)

			if got != test.want || found != test.found {
				t.Errorf("got %q, %v; want %q, %v", got, found, test.want, test.found)
			}
		})
	}
}

func TestRedeemableInvitationTypeDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rows [][]any
	}{
		{name: "two rows", rows: [][]any{row("a"), row("b")}},
		{name: "type is NULL", rows: [][]any{row(nil)}},
		{name: "type is an integer", rows: [][]any{row(int64(1))}},
		{name: "type is a blob", rows: [][]any{row([]byte("member"))}},
		{name: "a column too many", rows: [][]any{row("member", "extra")}},
		{name: "an empty row", rows: [][]any{row()}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().RedeemableInvitationType(context.Background(), mustInvitationToken(t, 1), nil, now)

			checkErr(t, err, defectOf(store.CodeInvitationCheckRejected))

			if got != "" || found {
				t.Errorf("a defective row returned %q, %v", got, found)
			}
		})
	}
}

func redeemFragments() []string {
	return []string{
		"SELECT type FROM (",
		"SELECT i.type AS type FROM secrets s",
		"JOIN invitations i ON i.id = s.id AND i.kind = s.kind",
		"WHERE s.hash = ?",
		"AND s.kind = ?",
		"AND " + activeFragment,
		"AND i.uses < i.num_invites",
		"AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))",
		"UNION ALL SELECT ? AS type WHERE ? = ?",
		"AND NOT EXISTS (SELECT 1 FROM invitations) AND NOT EXISTS (SELECT 1 FROM users)",
	}
}

// TestRedeemableInvitationTypeStatement: with no first-run secret the configured hash is
// NULL, which equals nothing, so only a stored invitation is found.
func TestRedeemableInvitationTypeStatement(t *testing.T) {
	t.Parallel()

	lookup := func(s *store.Store, token input.InvitationToken, first *input.InvitationToken) error {
		return lastErr2(s.RedeemableInvitationType(context.Background(), token, first, now))
	}

	runLookupStatement(t, redeemFragments(), lookup)
}

func TestInvitationOfferStatement(t *testing.T) {
	t.Parallel()

	lookup := func(s *store.Store, token input.InvitationToken, first *input.InvitationToken) error {
		return lastErr2(s.InvitationOffer(context.Background(), token, first, now))
	}

	runLookupStatement(t, offerFragments(), lookup)
}

type lookupFunc func(*store.Store, input.InvitationToken, *input.InvitationToken) error

func runLookupStatement(t *testing.T, fragments []string, lookup lookupFunc) {
	t.Helper()

	token := mustInvitationToken(t, 1)
	configured := mustInvitationToken(t, 2)

	tests := []struct {
		name     string
		firstRun *input.InvitationToken
		want     any
	}{
		{name: "no first-run secret is configured", firstRun: nil, want: nil},
		{name: "a first-run secret is configured", firstRun: &configured, want: configured.Hash()},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning())

			checkErr(t, lookup(fake.store(), token, test.firstRun), nil)

			checkStatements(t, fake, wantStatement{
				fragments: fragments,
				args: []any{
					token.Hash(), store.KindInvitation, now.Unix(), now.Unix(), store.InvitationFirstRun,
					store.InvitationFirstRun, token.Hash(), test.want,
				},
			})
		})
	}
}

func TestRedeemableInvitationTypeFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeInvitationCheckFailed, store.CodeInvitationCheckRejected, registrationDescription,
		func(s *store.Store) error {
			return lastErr2(s.RedeemableInvitationType(context.Background(), mustInvitationToken(t, 1), nil, now))
		})
}

func TestInvitationOffer(t *testing.T) {
	t.Parallel()

	acme, member := "Acme", "member"

	tests := []struct {
		name  string
		rows  [][]any
		want  store.InvitationOffer
		found bool
	}{
		{name: "an invitation that names an organization", rows: [][]any{row("member", acme, member)},
			want: store.InvitationOffer{Type: "member", OrgName: &acme, OrgRole: &member}, found: true},
		{name: "an invitation that names none", rows: [][]any{row("admin", nil, nil)},
			want: store.InvitationOffer{Type: "admin", OrgName: nil, OrgRole: nil}, found: true},
		{name: "the first-run invitation", rows: [][]any{row(store.InvitationFirstRun, nil, nil)},
			want: store.InvitationOffer{Type: store.InvitationFirstRun, OrgName: nil, OrgRole: nil}, found: true},
		{name: "unknown, spent, revoked or expired", rows: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().InvitationOffer(context.Background(), mustInvitationToken(t, 1), nil, now)

			checkErr(t, err, nil)

			if !reflect.DeepEqual(got, test.want) || found != test.found {
				t.Errorf("got %+v, %v; want %+v, %v", got, found, test.want, test.found)
			}
		})
	}
}

func TestInvitationOfferDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rows [][]any
	}{
		{name: "two rows", rows: [][]any{row("a", nil, nil), row("b", nil, nil)}},
		{name: "type is NULL", rows: [][]any{row(nil, nil, nil)}},
		{name: "type is a blob", rows: [][]any{row([]byte("member"), nil, nil)}},
		{name: "organization name is an integer", rows: [][]any{row("member", int64(1), "member")}},
		{name: "role is a blob", rows: [][]any{row("member", "Acme", []byte("member"))}},
		{name: "a column too few", rows: [][]any{row("member", "Acme")}},
		{name: "a column too many", rows: [][]any{row("member", "Acme", "member", "extra")}},
		{name: "an empty row", rows: [][]any{row()}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().InvitationOffer(context.Background(), mustInvitationToken(t, 1), nil, now)

			checkErr(t, err, defectOf(store.CodeInvitationCheckRejected))

			if !reflect.DeepEqual(got, store.InvitationOffer{}) || found {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

func offerFragments() []string {
	return []string{
		"SELECT type, org_name, org_role FROM (",
		"SELECT i.type AS type, g.name AS org_name, o.role AS org_role FROM secrets s",
		"JOIN invitations i ON i.id = s.id AND i.kind = s.kind",
		"LEFT JOIN invitation_orgs o ON o.invitation_id = i.id",
		"LEFT JOIN orgs g ON g.id = o.org_id AND g.kind = o.kind",
		"WHERE s.hash = ?",
		"AND s.kind = ?",
		"AND " + activeFragment,
		"AND i.uses < i.num_invites",
		"AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))",
		"UNION ALL SELECT ? AS type, NULL AS org_name, NULL AS org_role WHERE ? = ?",
		"AND NOT EXISTS (SELECT 1 FROM invitations) AND NOT EXISTS (SELECT 1 FROM users)",
	}
}

func TestInvitationOfferFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeInvitationCheckFailed, store.CodeInvitationCheckRejected, registrationDescription,
		func(s *store.Store) error {
			return lastErr2(s.InvitationOffer(context.Background(), mustInvitationToken(t, 1), nil, now))
		})
}

// accountRegisterEvent is the event the registration tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var accountRegisterEvent = anEvent(store.EventAccountRegister)

func newAccount(t *testing.T, edit func(*store.NewAccount)) store.NewAccount {
	t.Helper()

	account := store.NewAccount{
		UserID: "user-1", UserHandle: []byte{1, 2, 3}, Role: "admin",
		OrgID: "org-1", OrgName: mustOrgName(t, "Ann"), Name: mustName(t, "Ann"), Email: mustEmail(t, "ann@example.com"),
		Token: mustInvitationToken(t, 1), InvitationType: "member",
		CredentialRowID: "cred-row-1", CredentialID: []byte{4, 5}, PublicKey: []byte{6, 7, 8}, Flags: 0x45,
		AAGUID: aaguid, Transports: []string{"usb"}, CreatedAt: now,
		FirstRunID: "first-run-1", FirstRunLabel: "First run", FirstRunExpiresAt: farFuture,
		Audit: accountRegisterEvent,
	}

	if edit != nil {
		edit(&account)
	}

	return account
}

func metadataOf(transports string) string {
	return `{"fmt":"none","aaguid":"` + aaguid + `","transports":` + transports + `}`
}

// TestCreateAccountStatements: the credential insert must fail the batch when the user insert
// matched nothing.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestCreateAccountStatements(t *testing.T) {
	t.Parallel()

	orgFragments := []string{
		"INSERT INTO orgs (id, kind, name, created_by, created_at) SELECT ?, ?, ?, ?, ? FROM secrets s",
		"JOIN invitations i ON i.id = s.id AND i.kind = s.kind",
		"WHERE s.hash = ?",
		"AND s.kind = ?",
		"AND i.type = ?",
		"AND " + activeFragment,
		"AND i.uses < i.num_invites",
		"AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))",
		"AND NOT EXISTS (SELECT 1 FROM invitation_orgs o WHERE o.invitation_id = i.id)",
	}
	userFragments := []string{
		"INSERT INTO users (id, user_handle, role, name, email, picture, created_at, org_id)",
		"SELECT ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT o.org_id FROM invitation_orgs o " +
			"WHERE o.invitation_id = i.id), ?) FROM secrets s",
		"JOIN invitations i ON i.id = s.id AND i.kind = s.kind",
		"WHERE s.hash = ?",
		"AND s.kind = ?",
		"AND i.type = ?",
		"AND " + activeFragment,
		"AND i.uses < i.num_invites",
		"AND (i.type <> ? OR NOT EXISTS (SELECT 1 FROM users))",
	}
	redeemFragments := []string{
		"UPDATE invitations SET uses = uses + 1",
		"WHERE id = (SELECT s.id FROM secrets s WHERE s.hash = ? AND s.kind = ?)",
		"AND uses < num_invites",
		"AND EXISTS (SELECT 1 FROM users u WHERE u.id = ?)",
	}
	adminFragments := []string{
		"INSERT INTO org_admins (org_id, user_id, created_at) SELECT u.org_id, u.id, ? FROM users u",
		"WHERE u.id = ?",
		"AND (EXISTS (SELECT 1 FROM orgs g WHERE g.id = u.org_id AND g.created_by = u.id)",
		"OR EXISTS (SELECT 1 FROM secrets s JOIN invitation_orgs o ON o.invitation_id = s.id " +
			"WHERE s.hash = ? AND s.kind = ? AND o.org_id = u.org_id AND o.role = ?))",
	}
	credentialFragments := []string{
		"INSERT INTO credentials (id, credential_id, user_id, public_key, flags, metadata, created_at)",
		"(SELECT id FROM users WHERE user_handle = ?)",
	}
	firstRunSecretFragments := []string{
		"INSERT INTO secrets (id, kind, hash, expires_at, created_at) SELECT ?, ?, ?, ?, ?",
		"WHERE ? = ?",
		"AND NOT EXISTS (SELECT 1 FROM invitations)",
		"AND NOT EXISTS (SELECT 1 FROM users)",
	}
	firstRunInvitationFragments := []string{
		"INSERT INTO invitations (id, kind, type, label, num_invites) SELECT ?, ?, ?, ?, 1",
		"WHERE EXISTS (SELECT 1 FROM secrets WHERE id = ? AND kind = ?)",
	}

	configured := mustInvitationToken(t, 1)

	tests := []struct {
		name     string
		edit     func(*store.NewAccount)
		accName  string
		accEmail string
		picture  string
		metadata string

		orgName string

		configuredHash any
	}{
		{name: "a member with one transport", metadata: metadataOf(`["usb"]`)},
		{name: "with a default monogram picture",
			edit:     func(a *store.NewAccount) { a.Picture = input.DefaultPictureOf(a.Name) },
			picture:  "monogram:vermilion:AN",
			metadata: metadataOf(`["usb"]`)},
		{name: "a library picture descriptor is not written to the built-in picture column",
			edit: func(a *store.NewAccount) {
				pic, err := input.ParsePicture(input.LibraryPrefix + "01234567-89ab-cdef-0123-456789abcdef")
				if err != nil {
					t.Fatal(err)
				}
				a.Picture = pic
			},
			metadata: metadataOf(`["usb"]`)},
		{name: "the presented token is the configured first-run secret",
			edit:           func(a *store.NewAccount) { a.FirstRun = &configured },
			metadata:       metadataOf(`["usb"]`),
			configuredHash: configured.Hash()},
		{name: "no transports reported is an empty array",
			edit:     func(a *store.NewAccount) { a.Transports = nil },
			metadata: metadataOf(`[]`)},
		{name: "an empty transport list is an empty array",
			edit:     func(a *store.NewAccount) { a.Transports = []string{} },
			metadata: metadataOf(`[]`)},
		{name: "several transports keep their order",
			edit:     func(a *store.NewAccount) { a.Transports = []string{"nfc", "ble", "usb"} },
			metadata: metadataOf(`["nfc","ble","usb"]`)},
		{name: "the name with quotes and angles is kept verbatim",
			edit:     func(a *store.NewAccount) { a.Name = mustName(t, `Ann "<&>" \ O'Neil`) },
			accName:  `Ann "<&>" \ O'Neil`,
			metadata: metadataOf(`["usb"]`)},
		{name: "a non-ASCII name is kept",
			edit:     func(a *store.NewAccount) { a.Name = mustName(t, "Zoë Ångström") },
			accName:  "Zoë Ångström",
			metadata: metadataOf(`["usb"]`)},
		{name: "the email is kept as given, in its own case",
			edit:     func(a *store.NewAccount) { a.Email = mustEmail(t, "Ann.O'Neil+Tag@Example.COM") },
			accEmail: "Ann.O'Neil+Tag@Example.COM",
			metadata: metadataOf(`["usb"]`)},
		{name: "the organization is written with the name it was given, not the account's",
			edit:     func(a *store.NewAccount) { a.OrgName = mustOrgName(t, "Acme Corp") },
			metadata: metadataOf(`["usb"]`), orgName: "Acme Corp"},
		{name: "the first-run type is bound apart from the redeemed type",
			edit:     func(a *store.NewAccount) { a.InvitationType = store.InvitationFirstRun },
			metadata: metadataOf(`["usb"]`)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			account := newAccount(t, test.edit)
			fake := newFake(applied(8))

			checkErr(t, fake.store().CreateAccount(context.Background(), account), nil)

			created := now.Unix()

			accName := cmp.Or(test.accName, "Ann")
			accEmail := cmp.Or(test.accEmail, "ann@example.com")
			orgName := cmp.Or(test.orgName, "Ann")

			checkBatch(t, fake,
				wantStatement{
					fragments: firstRunSecretFragments,
					args: []any{
						"first-run-1", store.KindInvitation, account.Token.Hash(), farFuture.Unix(), created,
						account.Token.Hash(), test.configuredHash,
					},
				},
				wantStatement{
					fragments: firstRunInvitationFragments,
					args: []any{
						"first-run-1", store.KindInvitation, store.InvitationFirstRun, "First run",
						"first-run-1", store.KindInvitation,
					},
				},
				wantStatement{
					fragments: orgFragments,
					args: []any{
						"org-1", store.OrgKindStandard, orgName, "user-1", created,
						account.Token.Hash(), store.KindInvitation, account.InvitationType, created, created,
						store.InvitationFirstRun,
					},
				},
				wantStatement{
					fragments: userFragments,
					args: []any{
						"user-1", []byte{1, 2, 3}, "admin", accName, accEmail, test.picture, created, "org-1",
						account.Token.Hash(), store.KindInvitation, account.InvitationType, created, created,
						store.InvitationFirstRun,
					},
				},
				wantStatement{
					fragments: redeemFragments,
					args:      []any{account.Token.Hash(), store.KindInvitation, "user-1"},
				},
				wantStatement{
					fragments: adminFragments,
					args:      []any{created, "user-1", account.Token.Hash(), store.KindInvitation, store.OrgRoleAdmin},
				},
				wantStatement{
					fragments: credentialFragments,
					args: []any{
						"cred-row-1", []byte{4, 5}, []byte{1, 2, 3}, []byte{6, 7, 8},
						int64(0x45), test.metadata, created,
					},
				},
				wantStatement{
					fragments: []string{"INSERT INTO audit_events (id, at, type, user_id", secretSubselect},
					args:      eventSecretArgs(accountRegisterEvent, firstEventID, now, store.KindInvitation, account.Token.Hash()),
				},
			)
		})
	}
}

var errEncoder = errors.New("encoder is broken")

func TestCreateAccountEncodingFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		failAt int
	}{
		{name: "the credential metadata", failAt: 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(applied(7))
			calls := 0

			s := store.NewWithMarshal(fake.exec, func(_ any) ([]byte, error) {
				calls++
				if calls == test.failAt {
					return nil, errEncoder
				}

				return []byte("{}"), nil
			})

			err := s.CreateAccount(context.Background(), newAccount(t, nil))

			checkErr(t, err, defectOf(store.CodeRegistrationAcceptRejected))

			if !errors.Is(err, errEncoder) {
				t.Errorf("error %v lost its cause", err)
			}

			if len(fake.calls) != 0 {
				t.Errorf("exec called %d times after an encoding failure", len(fake.calls))
			}
		})
	}
}

func TestCreateAccountFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 8, store.CodeRegistrationAcceptFailed, store.CodeRegistrationAcceptRejected, registrationDescription,
		func(s *store.Store) error { return passErr(s.CreateAccount(context.Background(), newAccount(t, nil))) })
}

func credentialRow() []any {
	return row("cred-row-1", "user-1", []byte{1, 2, 3}, int64(0x45), []byte{9, 9}, "member")
}

func TestCredentialByID(t *testing.T) {
	t.Parallel()

	full := store.Credential{
		ID: "cred-row-1", UserID: "user-1", PublicKey: []byte{1, 2, 3}, Flags: 0x45, UserHandle: []byte{9, 9}, Role: "member",
	}
	flagged := func(flags uint8) store.Credential {
		c := full
		c.Flags = flags

		return c
	}

	tests := []struct {
		name  string
		rows  [][]any
		want  store.Credential
		found bool
	}{
		{name: "a passkey", rows: [][]any{credentialRow()}, want: full, found: true},
		{name: "flags none", rows: [][]any{with(credentialRow(), 3, int64(0))}, want: flagged(0), found: true},
		{name: "flags all", rows: [][]any{with(credentialRow(), 3, int64(255))}, want: flagged(255), found: true},
		{name: "unknown, or its account is revoked", rows: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().CredentialByID(context.Background(), []byte{4, 5, 6})

			checkErr(t, err, nil)

			if found != test.found || !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %+v, %v; want %+v, %v", got, found, test.want, test.found)
			}
		})
	}
}

func TestCredentialByIDDefects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rows [][]any
	}{
		{name: "two rows", rows: [][]any{credentialRow(), credentialRow()}},
		{name: "flags above a byte", rows: [][]any{with(credentialRow(), 3, int64(256))}},
		{name: "flags negative", rows: [][]any{with(credentialRow(), 3, int64(-1))}},
		{name: "flags a float", rows: [][]any{with(credentialRow(), 3, float64(5))}},
		{name: "id is NULL", rows: [][]any{with(credentialRow(), 0, nil)}},
		{name: "user id is a blob", rows: [][]any{with(credentialRow(), 1, []byte("u"))}},
		{name: "public key is text", rows: [][]any{with(credentialRow(), 2, "key")}},
		{name: "public key is NULL", rows: [][]any{with(credentialRow(), 2, nil)}},
		{name: "user handle is text", rows: [][]any{with(credentialRow(), 4, "handle")}},
		{name: "user handle is NULL", rows: [][]any{with(credentialRow(), 4, nil)}},
		{name: "role is an integer", rows: [][]any{with(credentialRow(), 5, int64(1))}},
		{name: "a column too few", rows: [][]any{credentialRow()[:5]}},
		{name: "a column too many", rows: [][]any{append(credentialRow(), "x")}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(test.rows...))

			got, found, err := fake.store().CredentialByID(context.Background(), []byte{4, 5, 6})

			checkErr(t, err, defectOf(store.CodeCredentialLookupRejected))

			if found || got.ID != "" {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

func TestCredentialByIDStatement(t *testing.T) {
	t.Parallel()

	fake := newFake(returning())

	_, _, err := fake.store().CredentialByID(context.Background(), []byte{4, 5, 6})
	checkErr(t, err, nil)

	checkStatements(t, fake, wantStatement{
		fragments: []string{
			"FROM credentials c JOIN users u ON u.id = c.user_id",
			"WHERE c.credential_id = ?",
			"AND u.revoked_at IS NULL",
			"c.id AS id", "c.user_id AS user_id", "u.user_handle AS user_handle", "u.role AS role",
		},
		args: []any{[]byte{4, 5, 6}},
	})
}

func TestCredentialByIDFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeCredentialLookupFailed, store.CodeCredentialLookupRejected, loginDescription,
		func(s *store.Store) error { return lastErr2(s.CredentialByID(context.Background(), []byte{1})) })
}

func TestAccountCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeInvitationCheckFailed, "registration_invitation_check_failed"},
		{store.CodeInvitationCheckRejected, "registration_invitation_check_rejected"},
		{store.CodeRegistrationAcceptFailed, "registration_accept_failed"},
		{store.CodeRegistrationAcceptRejected, "registration_accept_rejected"},
		{store.CodeCredentialLookupFailed, "login_credential_lookup_failed"},
		{store.CodeCredentialLookupRejected, "login_credential_lookup_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}
