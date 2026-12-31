// Package firstrun implements POST /api/first-run, which promotes FIRST_RUN_SECRET
// into a single-use first-run admin invitation on an empty database and otherwise
// reports the bootstrap state. It is open to anyone and never returns the secret.
// See docs/first_run_design.md.
package firstrun

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Path is the path of POST /api/first-run.
const Path = "/api/first-run"

// Label is the label of the first-run invitation in invitation lists.
const Label = "First run: initial administrator"

// Error codes returned by POST /api/first-run.
const (
	// CodeBlocked is the error code of a database in which first-run can never finish.
	CodeBlocked = "first_run_blocked"
	// CodeAccepted is the error code when an account already exists and first-run is closed.
	CodeAccepted = "invitation_accepted"
	// CodeMissingSecret is the error code when the database is empty and FIRST_RUN_SECRET is missing or invalid.
	CodeMissingSecret = "missing_secret"
)

// Status is the state of first-run setup reported in a 2xx response.
type Status string

// StatusInvitationPending means a first-run invitation is ready to redeem.
const StatusInvitationPending Status = "invitation_pending"

// Store is the part of the database first-run reads and writes. Failures must come back
// classified, as the store's do.
type Store interface {
	// FirstRunState reads whether any account, invitation or first-run invitation
	// exists, as one snapshot.
	FirstRunState(ctx context.Context) (store.FirstRunState, error)

	// CreateFirstRunInvitation atomically creates the first-run invitation iff the
	// database holds no users and no invitations. It returns false when skipped.
	CreateFirstRunInvitation(ctx context.Context, inv store.NewFirstRunInvitation) (bool, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store Store
	Now   func() time.Time
	NewID func() string
}

// statusBody is the response body. It must never hold the token or the secret.
type statusBody struct {
	Status Status `json:"status"`
}

var (
	errBlocked       = errors.New("an invitation exists, but no first-run invitation and no account")
	errAccepted      = errors.New("at least one user account already exists")
	errMissingSecret = errors.New("database is empty and FIRST_RUN_SECRET is missing or malformed")
	errEmptyRetry    = errors.New("first-run promotion did not insert against an empty database")
)

const (
	msgBlocked       = "first-run setup cannot finish with this database: wipe it and redeploy"
	msgAccepted      = "first-run setup has already completed"
	msgMissingSecret = "FIRST_RUN_SECRET is missing or invalid"
	msgUnavailable   = "first-run status is temporarily unavailable"
)

// Routes returns the first-run route. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "NewID": deps.NewID == nil,
	} {
		if missing {
			panic("firstrun: Deps." + name + " is required")
		}
	}

	return []auth.Route{{
		Method: http.MethodPost, Path: Path, MaxBody: 0,
		Credential: auth.None, Handle: deps.bootstrap,
	}}
}

// bootstrap answers POST /api/first-run.
func (d Deps) bootstrap(call *auth.Call) result.Result[httpapi.Response] {
	return result.Of(d.Store.FirstRunState(call.Request.Context)).
		Then(func(state store.FirstRunState) (httpapi.Response, error) {
			return d.decide(call, state)
		})
}

func (d Deps) decide(call *auth.Call, state store.FirstRunState) (httpapi.Response, error) {
	if state.HasUsers || state.HasFirstRunInvitation || state.HasInvitations {
		return nonPromoteResponse(state)
	}

	token := input.FirstRunSecret(call.Getenv)
	if token == nil {
		return httpapi.Response{}, apierr.Wrap(errMissingSecret, apierr.Misconfigured, CodeMissingSecret, msgMissingSecret)
	}

	now := d.Now()
	created, err := d.Store.CreateFirstRunInvitation(call.Request.Context, store.NewFirstRunInvitation{
		ID:        d.NewID(),
		Token:     *token,
		Label:     Label,
		CreatedAt: now,
		ExpiresAt: now.Add(input.ExpiryHorizon),
	})
	if errors.Is(err, store.ErrConflict) {
		return httpapi.Response{}, apierr.Wrap(err, apierr.Conflict, CodeBlocked, msgBlocked)
	}

	if err != nil {
		return httpapi.Response{}, err //nolint:wrapcheck // the store classifies its own failures
	}

	if created {
		return httpapi.JSON(http.StatusCreated, statusBody{Status: StatusInvitationPending}), nil
	}

	latest, err := d.Store.FirstRunState(call.Request.Context)
	if err != nil {
		return httpapi.Response{}, err //nolint:wrapcheck // the store classifies its own failures
	}

	return nonPromoteResponse(latest)
}

func nonPromoteResponse(state store.FirstRunState) (httpapi.Response, error) {
	switch {
	case state.HasUsers:
		return httpapi.Response{}, apierr.Wrap(errAccepted, apierr.Conflict, CodeAccepted, msgAccepted)
	case state.HasFirstRunInvitation:
		return httpapi.JSON(http.StatusOK, statusBody{Status: StatusInvitationPending}), nil
	case state.HasInvitations:
		return httpapi.Response{}, apierr.Wrap(errBlocked, apierr.Conflict, CodeBlocked, msgBlocked)
	default:
		return httpapi.Response{}, apierr.Wrap(
			errEmptyRetry, apierr.Unavailable, store.CodeFirstRunCheckFailed, msgUnavailable)
	}
}
