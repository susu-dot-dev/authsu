package invitations_test

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/invitations"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	namedOrg = "00000000-0000-7000-8000-0000000000f1"

	codeInvalidID      = "invalid_id"
	codeInvalidOrgRole = "invalid_org_role"
)

func orgBody(orgID, orgRole string) string {
	body := `{"type":"member","numInvites":1`

	if orgID != "" {
		body += `,"orgId":` + orgID
	}

	if orgRole != "" {
		body += `,"orgRole":` + orgRole
	}

	return body + "}"
}

// TestCreateRefusesInvalidOrgs: both fields are needed together; nothing is assumed for a missing
// one.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestCreateRefusesInvalidOrgs(t *testing.T) {
	t.Parallel()

	tests := []invalidCase{
		// One without the other.
		{"a role with no organization", orgBody("", text("member")), input.CodeMissingOrgID},
		{"a role with a null organization", orgBody("null", text("member")), input.CodeMissingOrgID},
		{"an organization with no role", orgBody(text(namedOrg), ""), input.CodeMissingOrgRole},
		{"an organization with a null role", orgBody(text(namedOrg), "null"), input.CodeMissingOrgRole},

		// The organization: a canonical id.
		{"an empty organization", orgBody(`""`, text("member")), codeInvalidID},
		{"an organization that is not an id", orgBody(text("acme"), text("member")), codeInvalidID},
		{"an organization id in upper case", orgBody(text(strings.ToUpper(namedOrg)), text("member")), codeInvalidID},
		{"an organization id with a space", orgBody(text(namedOrg+" "), text("member")), codeInvalidID},
		{"an organization id too short", orgBody(text(namedOrg[1:]), text("member")), codeInvalidID},
		{"an organization id too long", orgBody(text(namedOrg+"0"), text("member")), codeInvalidID},
		{"an organization id with a NUL", orgBody(text(namedOrg[:35]+`\u0000`), text("member")), codeInvalidID},
		{"an organization id of 3000 characters", orgBody(text(strings.Repeat("a", 3000)), text("member")), codeInvalidID},
		{"an organization that is a number", orgBody("1", text("member")), codeInvalidFieldType},
		{"an organization that is an object", orgBody(`{"id":"`+namedOrg+`"}`, text("member")), codeInvalidFieldType},
		{"an organization that is a list", orgBody(`["`+namedOrg+`"]`, text("member")), codeInvalidFieldType},

		// The role: exactly member or admin.
		{"an empty role", orgBody(text(namedOrg), `""`), codeInvalidOrgRole},
		{"a role in another case", orgBody(text(namedOrg), text("Admin")), codeInvalidOrgRole},
		{"a role with a space", orgBody(text(namedOrg), text("admin ")), codeInvalidOrgRole},
		{"a role with a NUL", orgBody(text(namedOrg), text(`admin\u0000`)), codeInvalidOrgRole},
		{"a role the code does not know", orgBody(text(namedOrg), text("owner")), codeInvalidOrgRole},
		{"the platform's own role", orgBody(text(namedOrg), text("e2e_member")), codeInvalidOrgRole},
		{"a prefix of a role", orgBody(text(namedOrg), text("adm")), codeInvalidOrgRole},
		{"a role of 3000 characters", orgBody(text(namedOrg), text(strings.Repeat("a", 3000))), codeInvalidOrgRole},
		{"a role that is a number", orgBody(text(namedOrg), "1"), codeInvalidFieldType},
		{"a role that is a boolean", orgBody(text(namedOrg), "true"), codeInvalidFieldType},

		// The id is reported before the role, and the invitation's values before the organization.
		{"the organization before the role", orgBody(text("acme"), text("owner")), codeInvalidID},
		{"the invitation's expiry before the organization",
			`{"type":"member","numInvites":1,"expiresAt":0,"orgId":"acme","orgRole":"owner"}`, input.CodeInvalidExpiresAt},
		{"the invitation's type before the organization",
			`{"type":"nonsense","numInvites":1,"orgId":"acme","orgRole":"owner"}`, invitations.CodeInvalidType},

		// Names that are not the fields.
		{"the organization under another name",
			`{"type":"member","numInvites":1,"org":"` + namedOrg + `","orgRole":"member"}`, codeUnknownField},
		{"the role under another name", `{"type":"member","numInvites":1,"orgId":"` + namedOrg + `","role":"member"}`,
			codeUnknownField},
		{"the fields in another case", `{"type":"member","numInvites":1,"OrgID":"` + namedOrg + `","OrgRole":"member"}`,
			codeUnknownField},
		{"the organization twice",
			`{"type":"member","numInvites":1,"orgId":"` + namedOrg + `","orgId":"` + namedOrg + `","orgRole":"member"}`,
			codeDuplicateField},
		{"the organization as an object",
			`{"type":"member","numInvites":1,"org":{"id":"` + namedOrg + `","role":"member"}}`, codeUnknownField},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)

			rec := harn.asAdmin(http.MethodPost, collectionPath, tt.body)

			wantError(t, harn, rec, http.StatusBadRequest, tt.code, tt.code)

			if len(harn.store.calls) != 0 || harn.entropy.taken != 0 || harn.idCalls != 0 {
				t.Errorf("a refused request did work: store %v, entropy %d bytes, %d ids",
					harn.opsCalled(), harn.entropy.taken, harn.idCalls)
			}
		})
	}
}

// TestCreateRefusesAnOversizedOrg: refused by the boundary before any parser, id or store call.
func TestCreateRefusesAnOversizedOrg(t *testing.T) {
	t.Parallel()

	huge := text(strings.Repeat("a", invitations.MaxBody))

	for name, body := range map[string]string{
		"the organization": orgBody(huge, text("member")),
		"the role":         orgBody(text(namedOrg), huge),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)

			rec := harn.asAdmin(http.MethodPost, collectionPath, body)

			wantError(t, harn, rec, http.StatusRequestEntityTooLarge, "body_too_large", "body_too_large")

			if len(harn.store.calls) != 0 || harn.entropy.taken != 0 || harn.idCalls != 0 {
				t.Errorf("a refused request did work: store %v", harn.opsCalled())
			}
		})
	}
}

func TestCreateNamesAnOrganization(t *testing.T) {
	t.Parallel()

	for _, role := range input.OrgRoles() {
		t.Run(role, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)

			rec := harn.asAdmin(http.MethodPost, collectionPath, orgBody(text(namedOrg), text(role)))
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}

			if len(harn.store.calls) != 1 || harn.store.calls[0].op != opCreate {
				t.Fatalf("store calls = %v, want one create", harn.opsCalled())
			}

			expectOrgWritten(t, harn, role)

			got := decode[wireCreated](t, rec)
			if got.OrgID == nil || *got.OrgID != namedOrg || got.OrgRole == nil || *got.OrgRole != role {
				t.Errorf("response organization = %v %v, want %s %s", got.OrgID, got.OrgRole, namedOrg, role)
			}

			if harn.clock.calls != 1 {
				t.Errorf("the clock was read %d times, want once", harn.clock.calls)
			}
		})
	}
}

func expectOrgWritten(t *testing.T, harn *harness, role string) {
	t.Helper()

	created := harn.store.calls[0].created

	if want := wantOrg(t, role); !reflect.DeepEqual(created.Org, want) {
		t.Errorf("organization = %+v, want %+v", created.Org, want)
	}

	if created.ID != newInvID || harn.idCalls != 2 {
		t.Errorf("invitation id %q after %d ids, want %q after 2 (the invitation's, then its event's)",
			created.ID, harn.idCalls, newInvID)
	}

	if created.CreatedBy != adminID || !created.CreatedAt.Equal(fixedNow()) {
		t.Errorf("invitation is made by %q at %v, want the creator and time of the request",
			created.CreatedBy, created.CreatedAt)
	}
}

func wantOrg(t *testing.T, role string) *store.NewInvitationOrg {
	t.Helper()

	orgID, err := input.ParseID(namedOrg)
	if err != nil {
		t.Fatal(err)
	}

	parsedRole, err := input.ParseOrgRole(role)
	if err != nil {
		t.Fatal(err)
	}

	return &store.NewInvitationOrg{OrgID: orgID, Role: parsedRole}
}

func TestCreateWithoutAnOrgSendsNone(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"neither field": orgBody("", ""),
		"both null":     orgBody("null", "null"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)

			rec := harn.asAdmin(http.MethodPost, collectionPath, body)
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
			}

			if harn.store.calls[0].created.Org != nil || harn.idCalls != 2 {
				t.Errorf("organization %+v after %d ids, want none after 2", harn.store.calls[0].created.Org, harn.idCalls)
			}

			if strings.Contains(rec.Body.String(), "org") {
				t.Errorf("an invitation with no organization shows one: %s", rec.Body.String())
			}
		})
	}
}

func TestCreateResponseShowsTheOrg(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	now := fixedNow().Unix()

	rec := harn.asAdmin(http.MethodPost, collectionPath,
		`{"type":"member","numInvites":3,"expiresAt":`+secs(now+3600)+`,"orgId":"`+namedOrg+`","orgRole":"admin"}`)

	want := `{"id":"` + newInvID + `","type":"member","label":"","numInvites":3,"uses":0,` +
		`"status":"active","expiresAt":` + secs(now+3600) + `,"createdBy":"` + adminID + `","createdAt":` + secs(now) + `,` +
		`"orgId":"` + namedOrg + `","orgRole":"admin",` +
		`"code":"` + codeOf(sequence(0, secret.BodyBytes)) + `"}` + "\n"

	if rec.Code != http.StatusCreated || rec.Body.String() != want {
		t.Errorf("response = %d\n%s\nwant\n%s", rec.Code, rec.Body.String(), want)
	}
}

func TestCreateResponseIsTheStoredOrg(t *testing.T) {
	t.Parallel()

	stored := storedRow(func(r *store.Invitation) { r.OrgID, r.OrgRole = new("from-the-db"), new("member") })

	harn := newHarness(t)
	harn.store.created = &stored

	rec := harn.asAdmin(http.MethodPost, collectionPath, orgBody(text(namedOrg), text("admin")))

	got := decode[wireCreated](t, rec)
	if got.OrgID == nil || *got.OrgID != "from-the-db" || got.OrgRole == nil || *got.OrgRole != roleMember {
		t.Errorf("response organization = %v %v, want what the database stored", got.OrgID, got.OrgRole)
	}
}

// TestCreateRefusesAnOrganizationThatCannotBeNamed: the cause is only in the log, and no token is
// shown.
func TestCreateRefusesAnOrganizationThatCannotBeNamed(t *testing.T) {
	t.Parallel()

	causes := map[string]error{
		"the bare sentinel":           store.ErrInvitationOrgUnavailable,
		"with the database's text":    errors.Join(store.ErrInvitationOrgUnavailable, errDB),
		"wrapped by another function": wrapped(store.ErrInvitationOrgUnavailable),
	}

	for name, cause := range causes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.store.err = cause

			rec := harn.asAdmin(http.MethodPost, collectionPath, orgBody(text(namedOrg), text("member")))

			wantError(t, harn, rec, http.StatusNotFound, invitations.CodeOrgNotFound, invitations.CodeOrgNotFound)

			if code := codeOf(sequence(0, secret.BodyBytes)); strings.Contains(rec.Body.String(), code) {
				t.Errorf("a refused create returned its token: %s", rec.Body.String())
			}

			if strings.Contains(rec.Body.String(), namedOrg) {
				t.Errorf("the refusal echoes the organization: %s", rec.Body.String())
			}
		})
	}
}

// TestCreateMapsTheStoresRefusals: a revoked creator is a 401; an unnameable organization is a 404.
func TestCreateMapsTheStoresRefusals(t *testing.T) {
	t.Parallel()

	bodies := map[string]string{
		"without an organization": `{"type":"member","numInvites":1}`,
		"naming an organization":  orgBody(text(namedOrg), text("member")),
	}

	causes := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"a revoked creator", store.ErrAccountRevoked, http.StatusUnauthorized, auth.CodeUnauthenticated},
		{"a revoked creator, with the database's text", errors.Join(store.ErrAccountRevoked, errDB),
			http.StatusUnauthorized, auth.CodeUnauthenticated},
		{"a revoked creator, wrapped by another function", wrapped(store.ErrAccountRevoked),
			http.StatusUnauthorized, auth.CodeUnauthenticated},
		{"an organization that cannot be named", store.ErrInvitationOrgUnavailable,
			http.StatusNotFound, invitations.CodeOrgNotFound},
		{"an organization that cannot be named, with the database's text",
			errors.Join(store.ErrInvitationOrgUnavailable, errDB), http.StatusNotFound, invitations.CodeOrgNotFound},
	}

	for bodyName, body := range bodies {
		for _, cause := range causes {
			t.Run(bodyName+"/"+cause.name, func(t *testing.T) {
				t.Parallel()

				harn := newHarness(t)
				harn.store.err = cause.err

				rec := harn.asAdmin(http.MethodPost, collectionPath, body)

				wantError(t, harn, rec, cause.status, cause.code, cause.code)

				if code := codeOf(sequence(0, secret.BodyBytes)); strings.Contains(rec.Body.String(), code) {
					t.Errorf("a refused create returned its token: %s", rec.Body.String())
				}

				if len(harn.store.calls) != 1 {
					t.Errorf("store calls = %d, want 1", len(harn.store.calls))
				}
			})
		}
	}
}

func wrapped(err error) error { return errors.Join(errWrapper, err) }

var errWrapper = errors.New("create invitation")

func TestCreateWithAnOrgFailsWhenTheStoreDoes(t *testing.T) {
	t.Parallel()

	failures := append(storeFailures(store.CodeInvitationCreateFailed, store.CodeInvitationCreateRejected),
		storeFailure{
			"an unclassified conflict", store.ErrConflict, http.StatusInternalServerError, codeInternal, codeInternal,
		})

	for _, tt := range failures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			harn := newHarness(t)
			harn.store.err = tt.err

			rec := harn.asAdmin(http.MethodPost, collectionPath, orgBody(text(namedOrg), text("member")))

			wantError(t, harn, rec, tt.status, tt.wireCode, tt.logCode)
		})
	}
}

func namedRow() store.Invitation {
	return storedRow(func(r *store.Invitation) { r.OrgID, r.OrgRole = new(namedOrg), new("admin") })
}

func expectOrg(t *testing.T, what string, got wireInvitation) {
	t.Helper()

	if got.OrgID == nil || *got.OrgID != namedOrg || got.OrgRole == nil || *got.OrgRole != "admin" {
		t.Errorf("%s shows %v %v, want the organization", what, got.OrgID, got.OrgRole)
	}
}

func TestListShowsTheOrgs(t *testing.T) {
	t.Parallel()

	harn := newHarness(t)
	harn.store.list = []store.Invitation{namedRow(), storedRow(nil)}

	rec := harn.asAdmin(http.MethodGet, collectionPath, "")
	body := rec.Body.String()

	got := decode[wireList](t, rec).Invitations
	if len(got) != 2 {
		t.Fatalf("listed %d invitations, want 2", len(got))
	}

	expectOrg(t, "first", got[0])

	if got[1].OrgID != nil || got[1].OrgRole != nil {
		t.Errorf("second = %v %v, want none", got[1].OrgID, got[1].OrgRole)
	}

	if strings.Count(body, "orgId") != 1 || strings.Count(body, "orgRole") != 1 {
		t.Errorf("the body shows an organization that does not exist: %s", body)
	}
}

func TestUpdateAndRevokeShowTheOrg(t *testing.T) {
	t.Parallel()

	t.Run("update", func(t *testing.T) {
		t.Parallel()

		harn := newHarness(t)
		harn.store.updated, harn.store.applied = namedRow(), true

		expectOrg(t, "update", decode[wireInvitation](t, harn.asAdmin(http.MethodPatch, itemPath, `{"numInvites":9}`)))
	})

	t.Run("update that did not apply", func(t *testing.T) {
		t.Parallel()

		harn := newHarness(t)
		harn.store.updated, harn.store.applied = namedRow(), false

		rec := harn.asAdmin(http.MethodPatch, itemPath, `{"numInvites":9}`)

		if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), namedOrg) {
			t.Errorf("response = %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("revoke", func(t *testing.T) {
		t.Parallel()

		harn := newHarness(t)
		harn.store.revoked = namedRow()

		expectOrg(t, "revoke", decode[wireInvitation](t, harn.asAdmin(http.MethodDelete, itemPath, "")))
	})
}
