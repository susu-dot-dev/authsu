//go:build e2e

//nolint:goconst,funlen,lll // table-driven tests repeat case names and inputs on purpose and the case table is the test; a constant or a line break per row would hide it
package e2e_test

// invitation_orgs_test.go holds what the organization of an account does against the
// real Worker and D1: invitations that name an organization, and registrations that
// join it or create one, atomically with the account. See docs/orgs_design.md and
// docs/invitations_design.md.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// Families of ids of this file's tests.
const (
	famInvOrg = "0fc0"

	invOrgCodeNotFound  = "org_not_found"
	invOrgCodeNoID      = "missing_org_id"
	invOrgCodeNoRole    = "missing_org_role"
	invOrgCodeInvalidID = "invalid_id"
	invOrgCodeRole      = "invalid_org_role"

	invOrgRaceTrigger = "e2e_inv_org_race"
)

// invOrgView is an invitation as served, with the organization it names if any.
type invOrgView struct {
	invView

	OrgID   *string `json:"orgId"`
	OrgRole *string `json:"orgRole"`
}

type invOrgCreated struct {
	invOrgView

	Code string `json:"code"`
}

// invOrgWorld is a fresh deployment with its first administrator, a second account
// (idUserB, who creates the organizations), and the administrator's session token.
func invOrgWorld(t *testing.T) string {
	t.Helper()

	token := login(t, newAdmin(t))

	seedUser(t, idUserB, roleMember)

	return token
}

// invOrgBody is a create body, with the organization fields when they are not "".
func invOrgBody(t *testing.T, invitationType string, numInvites int, org, role string) []byte {
	t.Helper()

	body := map[string]any{"type": invitationType, "numInvites": numInvites}

	if org != "" {
		body["orgId"] = org
	}

	if role != "" {
		body["orgRole"] = role
	}

	return mustJSON(t, body)
}

func invOrgCreate(t *testing.T, token, invitationType string, numInvites int, org, role string) invOrgCreated {
	t.Helper()

	got := post(t, pathInvitation, invOrgBody(t, invitationType, numInvites, org, role), token)
	got.expect(t, "create naming an organization", http.StatusCreated, "")

	var created invOrgCreated

	invDecode(t, got.body, &created)

	return created
}

func invOrgList(t *testing.T, token string) []invOrgView {
	t.Helper()

	got := get(t, pathInvitation, token)
	got.expect(t, "list", http.StatusOK, "")

	var out struct {
		Invitations []invOrgView `json:"invitations"`
	}

	invDecode(t, got.body, &out)

	return out.Invitations
}

func invOrgFind(t *testing.T, token, id string) invOrgView {
	t.Helper()

	for _, view := range invOrgList(t, token) {
		if view.ID == id {
			return view
		}
	}

	t.Fatalf("invitation %s is not listed", id)

	return invOrgView{}
}

// expectOrg fails unless the invitation shows exactly this organization and role, or none when org is "".
func (v invOrgView) expectOrg(t *testing.T, what, org, role string) {
	t.Helper()

	switch {
	case org == "":
		if v.OrgID != nil || v.OrgRole != nil {
			t.Errorf("%s shows the organization %v %v, want none", what, v.OrgID, v.OrgRole)
		}
	case v.OrgID == nil || *v.OrgID != org || v.OrgRole == nil || *v.OrgRole != role:
		t.Errorf("%s shows the organization %v %v, want %s %s", what, v.OrgID, v.OrgRole, org, role)
	}
}

// invOrgExpectConsistent holds what no registration may break: administrators belong to
// their organization, and a creator who belongs to its organization administers it.
func invOrgExpectConsistent(t *testing.T) {
	t.Helper()

	expectCount(t, "org_admins WHERE user_id NOT IN (SELECT id FROM users WHERE org_id = org_admins.org_id)", "0")
	expectCount(t, "orgs WHERE kind = 'standard' AND id <> created_by "+
		"AND created_by IN (SELECT id FROM users WHERE org_id = orgs.id) "+
		"AND NOT EXISTS (SELECT 1 FROM org_admins a WHERE a.org_id = orgs.id AND a.user_id = orgs.created_by)", "0")
	expectNoOrphanSecrets(t)
}

func invOrgMember(t *testing.T, user string) string {
	t.Helper()

	return scalar(t, "SELECT org_id FROM users WHERE id = ?", user)
}

// ---- creating an invitation that names an organization ------------------------

// TestInvitationOrgIsStoredAndShown: the organization is written with the invitation and
// shown by every response that shows it; an invitation naming none shows neither field.
//
//nolint:paralleltest // shares one database
func TestInvitationOrgIsStoredAndShown(t *testing.T) {
	for _, role := range []string{"member", "admin"} {
		t.Run(role, func(t *testing.T) {
			token := invOrgWorld(t)
			org := idN(famInvOrg, 1)

			seedOrg(t, org)

			plain := invOrgCreate(t, token, "member", 2, "", "")
			created := invOrgCreate(t, token, "member", 2, org, role)

			created.expectOrg(t, "create", org, role)
			plain.expectOrg(t, "create naming none", "", "")

			expectCount(t, "invitation_orgs", "1")
			expectCount(t, "invitation_orgs WHERE invitation_id = ? AND org_id = ? AND role = ? AND kind = 'standard'",
				"1", created.ID, org, role)
			expectCount(t, "invitations", "3") // the first run's, and these two

			invOrgFind(t, token, created.ID).expectOrg(t, "list", org, role)
			invOrgFind(t, token, plain.ID).expectOrg(t, "list of one naming none", "", "")

			upd := patch(t, invItem(created.ID), []byte(`{"numInvites":5}`), token)
			upd.expect(t, "update", http.StatusOK, "")

			var updated invOrgView

			invDecode(t, upd.body, &updated)
			updated.expectOrg(t, "update", org, role)

			rev := del(t, invItem(created.ID), token)
			rev.expect(t, "revoke", http.StatusOK, "")

			var revoked invOrgView

			invDecode(t, rev.body, &revoked)
			revoked.expectOrg(t, "revoke", org, role)

			invOrgFind(t, token, created.ID).expectOrg(t, "list after the revoke", org, role)
			expectCount(t, "invitation_orgs", "1")
		})
	}
}

// TestInvitationOrgTwoInvitationsOneOrg: several invitations may name the same organization.
//
//nolint:paralleltest // shares one database
func TestInvitationOrgTwoInvitationsOneOrg(t *testing.T) {
	token := invOrgWorld(t)
	org := idN(famInvOrg, 1)

	seedOrg(t, org)

	first := invOrgCreate(t, token, "member", 1, org, "member")
	second := invOrgCreate(t, token, "member", 1, org, "admin")

	expectCount(t, "invitation_orgs WHERE org_id = ?", "2", org)

	invOrgFind(t, token, first.ID).expectOrg(t, "first", org, "member")
	invOrgFind(t, token, second.ID).expectOrg(t, "second", org, "admin")
}

// TestInvitationOrgRefusals: every refusal writes nothing. An organization that cannot
// be named is a 404 that rolls the invitation's secret back with the batch.
//
//nolint:paralleltest // shares one database
func TestInvitationOrgRefusals(t *testing.T) {
	token := invOrgWorld(t)

	active, sandbox := idN(famInvOrg, 1), idN(famInvOrg, 4)

	seedOrg(t, active)
	seedSandbox(t, sandbox, idUserB)

	named := func(org, role string) string {
		return `{"type":"member","numInvites":1,"orgId":` + org + `,"orgRole":` + role + `}`
	}

	tests := []struct {
		name   string
		body   string
		status int
		code   string
	}{
		{"an organization that does not exist", named(`"`+idMissing+`"`, `"member"`), http.StatusNotFound, invOrgCodeNotFound},
		{"an organization that does not exist, as an admin", named(`"`+idMissing+`"`, `"admin"`), http.StatusNotFound, invOrgCodeNotFound},
		{"a sandbox", named(`"`+sandbox+`"`, `"member"`), http.StatusNotFound, invOrgCodeNotFound},
		{"a sandbox, as an admin", named(`"`+sandbox+`"`, `"admin"`), http.StatusNotFound, invOrgCodeNotFound},

		{"a role with no organization", `{"type":"member","numInvites":1,"orgRole":"member"}`, http.StatusBadRequest, invOrgCodeNoID},
		{"a role with a null organization", named(`null`, `"member"`), http.StatusBadRequest, invOrgCodeNoID},
		{"an organization with no role", `{"type":"member","numInvites":1,"orgId":"` + active + `"}`, http.StatusBadRequest, invOrgCodeNoRole},
		{"an organization with a null role", named(`"`+active+`"`, `null`), http.StatusBadRequest, invOrgCodeNoRole},

		{"an empty organization", named(`""`, `"member"`), http.StatusBadRequest, invOrgCodeInvalidID},
		{"an id in upper case", named(`"`+strings.ToUpper(active)+`"`, `"member"`), http.StatusBadRequest, invOrgCodeInvalidID},
		{"an id with a trailing space", named(`"`+active+` "`, `"member"`), http.StatusBadRequest, invOrgCodeInvalidID},
		{"an id of 35 characters", named(`"`+active[1:]+`"`, `"member"`), http.StatusBadRequest, invOrgCodeInvalidID},
		{"an id of 37 characters", named(`"`+active+`0"`, `"member"`), http.StatusBadRequest, invOrgCodeInvalidID},
		{"an id with a NUL", named(`"`+active[:35]+`\u0000"`, `"member"`), http.StatusBadRequest, invOrgCodeInvalidID},
		{"an id of 3000 characters", named(`"`+strings.Repeat("a", 3000)+`"`, `"member"`), http.StatusBadRequest, invOrgCodeInvalidID},
		{"an id that is a number", named(`1`, `"member"`), http.StatusBadRequest, "invalid_field_type"},
		{"an id that is an object", named(`{"id":"`+active+`"}`, `"member"`), http.StatusBadRequest, "invalid_field_type"},

		{"an empty role", named(`"`+active+`"`, `""`), http.StatusBadRequest, invOrgCodeRole},
		{"a role in another case", named(`"`+active+`"`, `"Admin"`), http.StatusBadRequest, invOrgCodeRole},
		{"a role with a trailing space", named(`"`+active+`"`, `"admin "`), http.StatusBadRequest, invOrgCodeRole},
		{"a role with a NUL", named(`"`+active+`"`, `"admin\u0000"`), http.StatusBadRequest, invOrgCodeRole},
		{"a role nobody has", named(`"`+active+`"`, `"owner"`), http.StatusBadRequest, invOrgCodeRole},
		{"a role of 3000 characters", named(`"`+active+`"`, `"`+strings.Repeat("a", 3000)+`"`), http.StatusBadRequest, invOrgCodeRole},
		{"a role that is a number", named(`"`+active+`"`, `1`), http.StatusBadRequest, "invalid_field_type"},

		{"the organization as an object", `{"type":"member","numInvites":1,"org":{"id":"` + active + `","role":"member"}}`, http.StatusBadRequest, codeUnknownField},
		{"the organization twice", `{"type":"member","numInvites":1,"orgId":"` + active + `","orgId":"` + active + `","orgRole":"member"}`, http.StatusBadRequest, "duplicate_field"},

		{"an organization over the body limit", named(`"`+strings.Repeat("a", 5000)+`"`, `"member"`), http.StatusRequestEntityTooLarge, codeBodyTooLarge},
		{"a role over the body limit", named(`"`+active+`"`, `"`+strings.Repeat("a", 5000)+`"`), http.StatusRequestEntityTooLarge, codeBodyTooLarge},
	}

	invitations, secrets := count(t, "invitations"), count(t, "secrets")

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := post(t, pathInvitation, []byte(tt.body), token)
			got.expect(t, "create", tt.status, tt.code)

			if strings.Contains(got.body, "susu_inv_") {
				t.Errorf("a refused create shows a code: %s", got.body)
			}

			expectCount(t, "invitations", invitations)
			expectCount(t, "secrets", secrets)
			expectCount(t, "invitation_orgs", "0")
		})
	}

	t.Run("the 404 is the same body for every cause", func(t *testing.T) {
		var first string

		for _, org := range []string{idMissing, sandbox} {
			got := post(t, pathInvitation, invOrgBody(t, "member", 1, org, "member"), token)
			got.expect(t, "create", http.StatusNotFound, invOrgCodeNotFound)

			if first == "" {
				first = got.body
			}

			if got.body != first {
				t.Errorf("the refusal differs by cause: %s vs %s", got.body, first)
			}
		}
	})

	t.Run("a control: the standard organization is named", func(t *testing.T) {
		invOrgCreate(t, token, "member", 1, active, "member").expectOrg(t, "create", active, "member")
		expectCount(t, "invitation_orgs", "1")
		expectCount(t, "invitations", strconv.FormatInt(parseInt(t, invitations)+1, 10))
	})
}

// TestInvitationOrgPermissions: only a platform administrator names an organization,
// not even its own administrator, and a refused caller learns nothing about it.
// See docs/orgs_design.md.
//
//nolint:paralleltest // shares one database
func TestInvitationOrgPermissions(t *testing.T) {
	adminToken := invOrgWorld(t)
	org := idN(famInvOrg, 1)

	seedOrg(t, org)
	seed(t, "INSERT INTO org_admins (org_id, user_id, created_at) VALUES (?, ?, strftime('%s','now'))", org, idUserB)
	seed(t, "UPDATE users SET org_id = ? WHERE id = ?", org, idUserB)

	orgAdminToken := seedSession(t, idN(famInvOrg, 90), idUserB)

	seedUser(t, idUserC, roleMember)

	memberToken := seedSession(t, idN(famInvOrg, 91), idUserC)

	bodies := map[string][]byte{
		"an organization that exists":         invOrgBody(t, "member", 1, org, "admin"),
		"an organization that does not exist": invOrgBody(t, "member", 1, idMissing, "admin"),
		"a body that would be refused":        []byte(`{"orgId":1`),
	}

	tokens := []struct {
		name   string
		token  string
		status int
		code   string
	}{
		{"no session", "", http.StatusUnauthorized, codeUnauthenticated},
		{"a member", memberToken, http.StatusForbidden, codeForbidden},
		{"an administrator of the organization", orgAdminToken, http.StatusForbidden, codeForbidden},
	}

	rows := count(t, "invitations")

	for _, who := range tokens {
		for what, body := range bodies {
			t.Run(who.name+"/"+what, func(t *testing.T) {
				post(t, pathInvitation, body, who.token).expect(t, "create", who.status, who.code)

				expectCount(t, "invitations", rows)
				expectCount(t, "invitation_orgs", "0")
			})
		}
	}

	t.Run("the platform administrator may", func(t *testing.T) {
		invOrgCreate(t, adminToken, "member", 1, org, "admin").expectOrg(t, "create", org, "admin")
	})
}

// ---- registering ---------------------------------------------------------------

func invOrgRegisterAll(t *testing.T, code string, n int) []passkey {
	t.Helper()

	users := make([]passkey, 0, n)

	for i := range n {
		users = append(users, registerWithCode(t, code, fmt.Sprintf("Invited %d", i)))
	}

	return users
}

// TestRegistrationJoinsTheNamedOrg: an account created through an invitation naming an
// organization joins it, as administrator when the role says so, and no organization
// is created for it. The account's own role is independent of it.
//
//nolint:paralleltest // shares one database
func TestRegistrationJoinsTheNamedOrg(t *testing.T) {
	tests := []struct {
		invitationType string
		role           string
	}{
		{"member", "member"}, {"member", "admin"}, {"admin", "member"}, {"admin", "admin"},
	}

	for _, tt := range tests {
		t.Run("an account of type "+tt.invitationType+" joining as "+tt.role, func(t *testing.T) {
			token := invOrgWorld(t)
			org, other := idN(famInvOrg, 1), idN(famInvOrg, 2)

			seedOrg(t, org)
			seedOrg(t, other)

			orgs := count(t, "orgs")

			created := invOrgCreate(t, token, tt.invitationType, 3, org, tt.role)

			users := invOrgRegisterAll(t, created.Code, 3)

			wantAdmins := map[string]int{"member": 0, "admin": 3}[tt.role]

			for i, user := range users {
				if got := invOrgMember(t, user.userID); got != org {
					t.Errorf("registrant %d belongs to %q, want %q", i, got, org)
				}

				expectCount(t, "org_admins WHERE org_id = ? AND user_id = ?", strconv.Itoa(wantAdmins/3), org, user.userID)

				if role := scalar(t, "SELECT role FROM users WHERE id = ?", user.userID); role != tt.invitationType {
					t.Errorf("registrant %d has the role %q, want %q: the organization is not the account's role", i, role, tt.invitationType)
				}
			}

			expectCount(t, "users WHERE org_id = ?", "3", org)
			expectCount(t, "users WHERE org_id = ?", "0", other)
			expectCount(t, "orgs", orgs)
			expectCount(t, "org_admins WHERE org_id = ?", strconv.Itoa(wantAdmins), org)

			expectCount(t, "invitation_orgs WHERE invitation_id = ?", "1", created.ID)

			view := invOrgFind(t, token, created.ID)
			view.expectOrg(t, "the exhausted invitation", org, tt.role)

			if view.Status != invStatusExhausted || view.Uses != 3 {
				t.Errorf("invitation = %s with %d uses, want exhausted with 3", view.Status, view.Uses)
			}

			beginRegistration(t, created.Code, "Too many").expect(t, "begin after exhaustion", http.StatusForbidden, invCodeInvalidReg)
			expectCount(t, "users WHERE org_id = ?", "3", org)
			invOrgExpectConsistent(t)
		})
	}
}

// TestRegistrationNamedOrgIsTheInvitationsOwn: an account joins only the organization
// its own invitation names.
//
//nolint:paralleltest // shares one database
func TestRegistrationNamedOrgIsTheInvitationsOwn(t *testing.T) {
	token := invOrgWorld(t)
	left, right := idN(famInvOrg, 1), idN(famInvOrg, 2)

	seedOrg(t, left)
	seedOrg(t, right)

	toLeft := invOrgCreate(t, token, "member", 1, left, "admin")
	toRight := invOrgCreate(t, token, "member", 1, right, "member")

	r := registerWithCode(t, toRight.Code, "Right")
	l := registerWithCode(t, toLeft.Code, "Left")

	if got := invOrgMember(t, l.userID); got != left {
		t.Errorf("left belongs to %q, want %q", got, left)
	}

	if got := invOrgMember(t, r.userID); got != right {
		t.Errorf("right belongs to %q, want %q", got, right)
	}

	expectCount(t, "org_admins WHERE org_id = ? AND user_id = ?", "1", left, l.userID)
	expectCount(t, "org_admins WHERE org_id = ? AND user_id = ?", "0", right, r.userID)
	invOrgExpectConsistent(t)
}

// TestRegistrationWithoutAnOrgCreatesOne: an account created through an invitation that
// names none, or through first run, gets its own organization, which it administers.
//
//nolint:paralleltest // shares one database
func TestRegistrationWithoutAnOrgCreatesOne(t *testing.T) {
	for _, invitationType := range []string{"member", "admin"} {
		t.Run(invitationType, func(t *testing.T) {
			token := invOrgWorld(t)

			first := scalar(t, "SELECT id FROM users WHERE role = 'admin'")
			expectCount(t, "orgs WHERE created_by = ? AND kind = 'standard' AND name = 'Admin''s org' AND expires_at IS NULL", "1", first)
			expectCount(t, "users WHERE id = ? AND org_id = (SELECT id FROM orgs WHERE created_by = ?)", "1", first, first)
			expectCount(t, "org_admins WHERE user_id = ? AND org_id = (SELECT org_id FROM users WHERE id = ?)", "1", first, first)

			created := invOrgCreate(t, token, invitationType, 2, "", "")
			users := invOrgRegisterAll(t, created.Code, 2)

			seen := map[string]bool{}

			for i, user := range users {
				org := invOrgMember(t, user.userID)
				if org == "" || seen[org] {
					t.Fatalf("registrant %d belongs to %q, want an organization of its own (seen %v)", i, org, seen)
				}

				seen[org] = true

				name := fmt.Sprintf("Invited %d's org", i)

				expectCount(t, "orgs WHERE id = ? AND kind = 'standard' AND name = ? AND created_by = ? "+
					"AND created_at = (SELECT created_at FROM users WHERE id = ?) AND expires_at IS NULL",
					"1", org, name, user.userID, user.userID)
				expectCount(t, "org_admins WHERE org_id = ?", "1", org)
				expectCount(t, "org_admins WHERE org_id = ? AND user_id = ?", "1", org, user.userID)
				expectCount(t, "users WHERE org_id = ?", "1", org)
			}

			expectCount(t, "orgs", "4")
			expectCount(t, "invitation_orgs", "0")
			invOrgExpectConsistent(t)
		})
	}
}

// TestRegistrationNamesTheOrgAsChosen: the optional orgName names the organization
// created for the account, exactly as sent, and is unused when the invitation names
// one to join. A name that begin and finish disagree on, or that is not a name,
// creates nothing.
//
//nolint:paralleltest // shares one database
func TestRegistrationNamesTheOrgAsChosen(t *testing.T) {
	token := invOrgWorld(t)
	created := invOrgCreate(t, token, "member", 3, "", "")

	chosen := registerWithOrgName(t, created.Code, "Ann", "  Acme \u65e5\U0001F600 <&>  ")
	expectCount(t, "orgs WHERE id = ? AND name = ? AND created_by = ? AND kind = 'standard'",
		"1", invOrgMember(t, chosen.userID), "  Acme \u65e5\U0001F600 <&>  ", chosen.userID)

	unnamed := registerWithOrgName(t, created.Code, "Bea", "")
	expectCount(t, "orgs WHERE id = ? AND name = 'Bea''s org' AND created_by = ?",
		"1", invOrgMember(t, unnamed.userID), unnamed.userID)

	options := mustBeginRegistrationForOrg(t, created.Code, "Cy", testEmail, "Begun")
	post(t, pathRegisterEnd, newAuthenticator().finishBodyForOrg(t, options, created.Code, "Cy", testEmail, "Finished"), "").
		expect(t, "finish with another organization name", http.StatusBadRequest, "invalid_challenge")

	beginRegistrationForOrg(t, created.Code, "Cy", testEmail, strings.Repeat("o", 257)).
		expect(t, "begin with a name too long", http.StatusBadRequest, "invalid_org_name")
	beginRegistrationForOrg(t, created.Code, "Cy", testEmail, " ").
		expect(t, "begin with a blank name", http.StatusBadRequest, "invalid_org_name")

	expectCount(t, "invitations WHERE id = ? AND uses = 2", "1", created.ID)

	org := idN(famInvOrg, 3)
	seedOrg(t, org)

	named := invOrgCreate(t, token, "member", 1, org, "member")
	joined := registerWithOrgName(t, named.Code, "Di", "Ignored")

	if got := invOrgMember(t, joined.userID); got != org {
		t.Errorf("account joined %q, want the named organization %q", got, org)
	}

	expectCount(t, "orgs WHERE name = 'Ignored' OR created_by = ?", "0", joined.userID)
	invOrgExpectConsistent(t)
}

// TestPreRegisterTellsWhatTheInvitationOffers: the route answers the organization an
// invitation names by name and role, never by id, and writes nothing.
//
//nolint:paralleltest // shares one database
func TestPreRegisterTellsWhatTheInvitationOffers(t *testing.T) {
	token := invOrgWorld(t)
	org := idN(famInvOrg, 4)

	seedOrg(t, org)

	orgName := scalar(t, "SELECT name FROM orgs WHERE id = ?", org)

	named := invOrgCreate(t, token, "member", 1, org, "admin")
	none := invOrgCreate(t, token, "member", 1, "", "")
	revoked := invOrgCreate(t, token, "member", 1, org, "member")

	del(t, pathInvitation+"/"+revoked.ID, token).expect(t, "revoke", http.StatusOK, "")

	ask := func(code string) reply {
		return post(t, pathPreRegister, mustJSON(t, map[string]string{memberInvitationCode: code}), "")
	}

	users, orgs := count(t, "users"), count(t, "orgs")

	got := ask(named.Code)
	got.expect(t, "pre-register naming an organization", http.StatusOK, "")

	if want := fmt.Sprintf(`{"org":{"name":%q,"role":"admin"}}`, orgName) + "\n"; !bodyMatches(got.body, want) {
		t.Errorf("pre-register naming an organization = %q, want %q", got.body, want)
	}

	if strings.Contains(got.body, org) {
		t.Errorf("pre-register shows the organization's id: %s", got.body)
	}

	got = ask(none.Code)
	got.expect(t, "pre-register naming none", http.StatusOK, "")

	if !bodyMatches(got.body, `{"org":null}`+"\n") {
		t.Errorf("pre-register naming none = %q, want null", got.body)
	}

	unknown := "susu_inv_" + strings.Repeat("A", 43)
	for what, code := range map[string]string{"revoked": revoked.Code, "unknown": unknown} {
		ask(code).expect(t, "pre-register of an invitation that is "+what, http.StatusForbidden, "invalid_invitation")
	}

	ask("not a token").expect(t, "pre-register of a malformed token", http.StatusBadRequest, "invalid_invitation")

	if count(t, "users") != users || count(t, "orgs") != orgs {
		t.Errorf("pre-register changed the database: %s users and %s organizations, want %s and %s",
			count(t, "users"), count(t, "orgs"), users, orgs)
	}

	joined := registerWithOrgName(t, named.Code, "Eve", "Ignored")
	if got := invOrgMember(t, joined.userID); got != org {
		t.Errorf("account joined %q, want the organization pre-register named, %q", got, org)
	}

	ask(named.Code).expect(t, "pre-register of a used-up invitation", http.StatusForbidden, "invalid_invitation")
	invOrgExpectConsistent(t)
}

// TestRegistrationFailureRollsBackEverything: a trigger refusing the insert of any one
// table leaves no account, organization, administrator row or passkey, and the same
// finish succeeds once it is gone.
//
// The trigger is installed while the Worker is idle and dropped right after the one
// request, not in a Cleanup, so a failing assertion cannot leave it behind.
//
//nolint:paralleltest // shares one database
func TestRegistrationFailureRollsBackEverything(t *testing.T) {
	tests := []struct {
		name  string
		role  string // the role of the named organization, "" to name none
		table string // the table whose insert fails
	}{
		{"the account, with an organization of its own", "", "users"},
		{"the organization of its own", "", "orgs"},
		{"the administrator of its own organization", "", "org_admins"},
		{"the passkey, with an organization of its own", "", "credentials"},
		{"the account, joining as a member", "member", "users"},
		{"the passkey, joining as a member", "member", "credentials"},
		{"the account, joining as an administrator", "admin", "users"},
		{"the administrator of the organization joined", "admin", "org_admins"},
		{"the passkey, joining as an administrator", "admin", "credentials"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := invOrgWorld(t)
			org := idN(famInvOrg, 1)

			seedOrg(t, org)

			named, role := "", ""
			if tt.role != "" {
				named, role = org, tt.role
			}

			created := invOrgCreate(t, token, "member", 1, named, role)

			// Begin writes nothing, so the trigger fires only for finish's batch.
			options := mustBeginRegistration(t, created.Code, "Racer")
			auth := newAuthenticator()
			auth.priv = newKey(t)
			finish := auth.finishBody(t, options, created.Code, "Racer")

			users, orgs, admins, credentials := count(t, "users"), count(t, "orgs"), count(t, "org_admins"), count(t, "credentials")

			seed(t, "CREATE TRIGGER "+invOrgRaceTrigger+" AFTER INSERT ON "+tt.table+
				" BEGIN SELECT RAISE(ABORT, 'e2e: refused'); END")

			got := post(t, pathRegisterEnd, finish, "")

			seed(t, "DROP TRIGGER "+invOrgRaceTrigger)

			if got.status/100 == 2 {
				t.Fatalf("register finish = %d %s, want a failure", got.status, got.body)
			}

			expectCount(t, "users", users)
			expectCount(t, "orgs", orgs)
			expectCount(t, "org_admins", admins)
			expectCount(t, "credentials", credentials)
			expectCount(t, "invitations WHERE id = ? AND uses = 0", "1", created.ID)
			invOrgExpectConsistent(t)

			post(t, pathRegisterEnd, finish, "").expect(t, "register finish again", http.StatusCreated, "")
			expectCount(t, "invitations WHERE id = ? AND uses = 1", "1", created.ID)
			invOrgExpectConsistent(t)
		})
	}
}

// TestRegistrationsRacingEachOther: registrations finished together through a multi-use
// invitation succeed exactly as often as it allows, each with its organization, and
// losers leave no organization behind.
//
//nolint:paralleltest // shares one database
func TestRegistrationsRacingEachOther(t *testing.T) {
	const allowed = 4

	// For each role ("" names no organization): accounts that joined the seeded
	// organization, how many administer it, and how many organizations exist.
	tests := []struct {
		role                      string
		joined, administrators, n int
	}{
		{"admin", allowed, allowed, 3},
		{"member", allowed, 0, 3},
		{"", 0, 0, allowed + 3},
	}

	for _, tt := range tests {
		for round := range 3 {
			org := idN(famInvOrg, 1)
			created := invOrgRaceRound(t, org, tt.role, allowed, round)

			expectCount(t, "invitations WHERE id = ? AND uses = ?", "1", created.ID, allowed)
			expectCount(t, "audit_events WHERE type = 'account.register' AND secret_id = ?", strconv.Itoa(allowed), created.ID)
			expectCount(t, "users WHERE org_id = ?", strconv.Itoa(tt.joined), org)
			expectCount(t, "org_admins WHERE org_id = ?", strconv.Itoa(tt.administrators), org)
			expectCount(t, "orgs", strconv.Itoa(tt.n))
			expectCount(t, "invitation_orgs", strconv.Itoa(min(len(tt.role), 1)))
			invOrgExpectConsistent(t)
		}
	}
}

// invOrgRaceRound runs one round of the race in a fresh world, with more finishes than
// the invitation allows, and holds that exactly allowed of them succeed.
func invOrgRaceRound(t *testing.T, org, role string, allowed, round int) invOrgCreated {
	t.Helper()

	const attempts = 7

	token := invOrgWorld(t)

	seedOrg(t, org)

	named := ""
	if role != "" {
		named = org
	}

	created := invOrgCreate(t, token, "member", allowed, named, role)
	bodies := invFirstRunFinishes(t, created.Code, attempts)

	replies := invRace(len(bodies), func(i int) reply { return post(t, pathRegisterEnd, bodies[i], "") })

	t.Logf("role %q round %d: %v", role, round, invStatuses(replies))

	won := 0

	for _, r := range replies {
		switch {
		case r.status == http.StatusCreated:
			won++
		case r.status == http.StatusForbidden && r.errorCode() == invCodeInvalidReg:
		case r.status == http.StatusConflict && r.errorCode() == "registration_accept_failed":
		default:
			t.Errorf("finish = %d %s, want 201, 403 invalid_invitation or 409 registration_accept_failed", r.status, r.body)
		}
	}

	if won != allowed {
		t.Fatalf("role %q round %d: %d accounts created, want exactly %d", role, round, won, allowed)
	}

	return created
}
