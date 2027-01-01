package registration_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/registration"
	"github.com/susu-dot-dev/authsu/internal/store"
)

//nolint:gosec // a throwaway token that only the tests know
const firstRunSecretOf = "susu_inv_k3Jx9Qp-Zr2_LmN8vB5tYcD1fGhWaXeUoIiS7dTqA0E"

// TestRegistrationIgnoresFirstRunSecret proves pre-register, begin and finish treat
// first-run invitations like any other invitation and never consult FIRST_RUN_SECRET.
func TestRegistrationIgnoresFirstRunSecret(t *testing.T) {
	t.Parallel()

	r := newRig(t).with(map[string]string{config.SecretFirstRun: firstRunSecretOf})

	pre := r.post(registration.PathPreRegister, preRegisterJSON(firstRunSecretOf))
	if pre.Code != http.StatusForbidden {
		t.Errorf("pre-register with unpromoted secret = %d %s, want 403", pre.Code, pre.Body)
	}

	beg := r.post(registration.PathBegin, beginJSON(firstRunSecretOf, testName))
	if beg.Code != http.StatusForbidden {
		t.Errorf("begin with unpromoted secret = %d %s, want 403", beg.Code, beg.Body)
	}

	options := r.beginOK()
	fin := r.finish(newAuthenticator(t).respond(t, options))
	if fin.Code != http.StatusCreated {
		t.Fatalf("finish = %d %s, want 201", fin.Code, fin.Body)
	}

	secretBody := strings.TrimPrefix(firstRunSecretOf, "susu_inv_")
	for _, body := range []string{pre.Body.String(), beg.Body.String(), fin.Body.String()} {
		if strings.Contains(body, firstRunSecretOf) || strings.Contains(body, secretBody) {
			t.Errorf("a response contains the first-run secret: %s", body)
		}
	}
}

// TestFirstRunTypeHasTheAdminRole ties the store's first-run type to the admin role from the outside.
func TestFirstRunTypeHasTheAdminRole(t *testing.T) {
	t.Parallel()

	r := newRig(t)
	r.store.invitations = map[string]string{testCode: store.InvitationFirstRun}

	options := r.beginOK()

	rec := r.finish(newAuthenticator(t).respond(t, options))
	if rec.Code != http.StatusCreated {
		t.Fatalf("finish = %d %s, want 201", rec.Code, rec.Body)
	}

	got := r.store.created[0]
	if got.InvitationType != store.InvitationFirstRun || got.Role != roleAdmin {
		t.Errorf("account written with type %q and role %q, want %q and admin",
			got.InvitationType, got.Role, store.InvitationFirstRun)
	}
}
