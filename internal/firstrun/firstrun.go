// Package firstrun implements GET /api/first-run, the read-only bootstrap status
// check. It is open to anyone and says one of three words, never the secret. See
// docs/first_run_design.md.
package firstrun

import (
	"context"
	"errors"
	"net/http"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Path is the path of GET /api/first-run.
const Path = "/api/first-run"

// CodeBlocked is the error code of a database in which first-run can never finish.
const CodeBlocked = "first_run_blocked"

// Status is the state of first-run setup.
type Status string

const (
	// StatusMissingSecret means no valid secret is configured.
	StatusMissingSecret Status = "missing_secret"
	// StatusInvitationPending means registering with the secret will work.
	StatusInvitationPending Status = "invitation_pending"
	// StatusInvitationAccepted means an account exists.
	StatusInvitationAccepted Status = "invitation_accepted"
)

// Store is the part of the database first-run reads. Failures must come back
// classified, as the store's do.
type Store interface {
	// FirstRunState reads whether any account, invitation or first-run invitation
	// exists, as one snapshot.
	FirstRunState(ctx context.Context) (store.FirstRunState, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store Store
}

// statusBody is the response body. It must never hold the token or the secret.
type statusBody struct {
	Status Status `json:"status"`
}

var errBlocked = errors.New("an invitation exists, but no first-run invitation and no account")

// Routes returns the first-run route. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	if deps.Store == nil {
		panic("firstrun: Deps.Store is required")
	}

	return []auth.Route{{
		Method: http.MethodGet, Path: Path, MaxBody: 0,
		Credential: auth.None, Handle: deps.status,
	}}
}

// status answers GET /api/first-run.
func (d Deps) status(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(d.Store.FirstRunState(call.Request.Context)).
		Map(func(state store.FirstRunState) Status { return statusOf(state, call.Getenv) }).
		Then(blockedOr).
		Map(func(status Status) httpapi.Response { return httpapi.JSON(http.StatusOK, statusBody{Status: status}) })
}

// statusOf is the status a snapshot and the configuration determine. Once an
// account exists the secret is not consulted at all.
func statusOf(state store.FirstRunState, getenv func(string) string) Status {
	switch {
	case state.HasUsers:
		return StatusInvitationAccepted
	case state.HasFirstRunInvitation:
		return StatusInvitationPending
	case state.HasInvitations:
		return statusBlocked
	case input.FirstRunSecret(getenv) != nil:
		return StatusInvitationPending
	default:
		return StatusMissingSecret
	}
}

// statusBlocked is internal and never sent: blockedOr turns it into CodeBlocked.
const statusBlocked Status = "blocked"

func blockedOr(status Status) (Status, error) {
	if status == statusBlocked {
		return "", apierr.Wrap(errBlocked, apierr.Conflict, CodeBlocked,
			"first-run setup cannot finish with this database: wipe it and redeploy")
	}

	return status, nil
}
