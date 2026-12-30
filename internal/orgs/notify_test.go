package orgs_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// notifyCase is one request to the organization routes and who the notifier must have been told of.
type notifyCase struct {
	name    string
	method  string
	target  string
	body    string
	program func(*fakeStore)
	status  int
	want    []syncout.Subject
	drains  int
}

const (
	pathOrgs        = "/api/org"
	bodyOrgName     = `{"name":"Acme"}`
	bodySandboxName = `{"name":"Scratch"}`
	bodyNoName      = `{"name":""}`
	bodyMakeAdmin   = `{"admin":true}`
)

func orgCases() []notifyCase {
	return []notifyCase{
		{
			name: "a sandbox is created", method: http.MethodPost, target: pathOrgs, body: bodySandboxName,
			program: func(s *fakeStore) { s.create.value = storedSandbox(newID, inAWeek) },
			status:  http.StatusCreated, want: []syncout.Subject{syncout.Org(newID)},
		},
		{
			name: "a sandbox the store refuses", method: http.MethodPost, target: pathOrgs, body: bodySandboxName,
			program: func(s *fakeStore) { s.create.err = store.ErrSandboxLimit }, status: http.StatusConflict,
		},
		{
			name: "a sandbox with no name", method: http.MethodPost, target: pathOrgs, body: bodyNoName,
			status: http.StatusBadRequest,
		},
		{
			name: "an organization is renamed", method: http.MethodPatch, target: pathOrgs + "/" + orgID, body: bodyOrgName,
			program: func(s *fakeStore) { s.rename.value = storedOrg(orgID) },
			status:  http.StatusOK, want: []syncout.Subject{syncout.Org(orgID)},
		},
		{
			name: "an organization is renamed by an administrator", method: http.MethodPatch,
			target: "/api/admin/org/" + orgID, body: bodyOrgName,
			program: func(s *fakeStore) { s.rename.value = storedOrg(orgID) },
			status:  http.StatusOK, want: []syncout.Subject{syncout.Org(orgID)},
		},
		{
			name: "a sandbox is renamed", method: http.MethodPatch, target: pathOrgs + "/" + sandboxID,
			body: bodyOrgName, program: func(s *fakeStore) { s.rename.value = storedSandbox(sandboxID, inAWeek) },
			status: http.StatusOK, want: []syncout.Subject{syncout.Org(sandboxID)},
		},
		{
			name: "a rename the store refuses", method: http.MethodPatch, target: pathOrgs + "/" + orgID, body: bodyOrgName,
			program: func(s *fakeStore) { s.rename.err = store.ErrNotAdmin }, status: http.StatusForbidden,
		},
		{
			name: "a rename of an expired sandbox", method: http.MethodPatch, target: pathOrgs + "/" + sandboxID,
			body: bodyOrgName, program: func(s *fakeStore) { s.rename.err = store.ErrExpired }, status: http.StatusConflict,
		},
	}
}

func sandboxCases() []notifyCase {
	return []notifyCase{
		{
			name: "a sandbox is deleted", method: http.MethodDelete, target: pathOrgs + "/" + sandboxID,
			program: func(s *fakeStore) { s.remove.value = storedSandbox(sandboxID, inAWeek) },
			status:  http.StatusOK, want: []syncout.Subject{syncout.Org(sandboxID)}, drains: 1,
		},
		{
			name: "a sandbox is deleted by an administrator", method: http.MethodDelete,
			target:  "/api/admin/org/" + sandboxID,
			program: func(s *fakeStore) { s.remove.value = storedSandbox(sandboxID, inAWeek) },
			status:  http.StatusOK, want: []syncout.Subject{syncout.Org(sandboxID)}, drains: 1,
		},
		{
			name: "a deletion the store refuses", method: http.MethodDelete, target: pathOrgs + "/" + sandboxID,
			program: func(s *fakeStore) { s.remove.err = store.ErrNotSandbox }, status: http.StatusConflict,
		},
	}
}

func memberCases() []notifyCase {
	return []notifyCase{
		{
			name: "a member is revoked", method: http.MethodDelete, target: "/api/member/" + otherID,
			program: func(s *fakeStore) { s.revokeMember.value = storedMember(otherID, false) },
			status:  http.StatusOK, want: []syncout.Subject{syncout.User(otherID)}, drains: 1,
		},
		{
			name: "a member is revoked by an administrator", method: http.MethodDelete,
			target:  "/api/admin/member/" + otherID,
			program: func(s *fakeStore) { s.revokeMember.value = storedMember(otherID, false) },
			status:  http.StatusOK, want: []syncout.Subject{syncout.User(otherID)}, drains: 1,
		},
		{
			name: "a revocation the store refuses", method: http.MethodDelete, target: "/api/member/" + otherID,
			program: func(s *fakeStore) { s.revokeMember.err = store.ErrLastAdmin }, status: http.StatusConflict,
		},
		{
			// Who administers an organization is no part of anyone's profile.
			name: "a member is made an administrator", method: http.MethodPatch, target: "/api/member/" + otherID,
			body:    bodyMakeAdmin,
			program: func(s *fakeStore) { s.setAdmin.value = storedMember(otherID, true) },
			status:  http.StatusOK,
		},
		{
			name: "an organization is read", method: http.MethodGet, target: pathOrgs + "/" + orgID,
			program: func(s *fakeStore) { s.get.value = storedOrg(orgID) }, status: http.StatusOK,
		},
		{name: "the organizations are listed", method: http.MethodGet, target: pathOrgs, status: http.StatusOK},
	}
}

// TestOnlyAWriteTheStoreAcceptedTellsTheNotifier covers direct subjects and cascades on both route copies.
func TestOnlyAWriteTheStoreAcceptedTellsTheNotifier(t *testing.T) {
	t.Parallel()

	for _, tt := range slices.Concat(orgCases(), sandboxCases(), memberCases()) {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			if tt.program != nil {
				tt.program(rg.store)
			}

			rec := rg.asOwner(tt.method, tt.target, tt.body)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.status, rec.Body.String())
			}

			if !slices.Equal(rg.told, tt.want) {
				t.Errorf("told %v, want %v", rg.told, tt.want)
			}
			if rg.drains != tt.drains {
				t.Errorf("drains = %d, want %d", rg.drains, tt.drains)
			}
		})
	}
}
