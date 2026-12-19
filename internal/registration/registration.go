// Package registration implements passkey registration: turning an invitation
// token into an account and its first passkey (begin and finish), advisory
// pre-registration, adding a passkey to a signed-in account, and recovering an
// account with a recovery code. See
// docs/registration_design.md and docs/first_run_design.md.
package registration

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// The routes.
const (
	// PathBegin is the route that starts a registration.
	PathBegin = "/api/register/begin"
	// PathFinish is the route that completes one.
	PathFinish = "/api/register/finish"
)

const (
	// ChallengeTTL is how long a begin response stays valid, and the timeout sent
	// in the creation options.
	ChallengeTTL = 5 * time.Minute

	// FirstRunLabel is the label of the first-run invitation in invitation lists.
	FirstRunLabel = "First run: initial administrator"

	// MaxBeginBody caps the begin request body.
	MaxBeginBody = 16 << 10

	// MaxFinishBody caps the finish request body: the sum of what its members may
	// legally be, with room for JSON syntax and escaping.
	MaxFinishBody = 32 << 10
)

// Store is the part of the store registration uses. *store.Store satisfies it.
type Store interface {
	PasskeyEnrollment(ctx context.Context, userID, sessionID string, now time.Time) (store.EnrollmentAccount, bool, error)
	AddAccountPasskey(
		ctx context.Context, userID, sessionID string, key store.NewAccountPasskey, now time.Time,
	) (bool, error)

	// RedeemableInvitationType returns the type of the invitation the token names
	// when it is redeemable at now. It is advisory: CreateAccount decides.
	RedeemableInvitationType(
		ctx context.Context, token input.InvitationToken, firstRun *input.InvitationToken, now time.Time,
	) (string, bool, error)

	// CreateAccount creates the account and its first passkey. It reports
	// store.ErrConflict when the registration cannot stand.
	CreateAccount(ctx context.Context, account store.NewAccount) error

	// FindRecoveryAccount returns the account a redeemable recovery code and its email name. It is advisory:
	// RecoverAccount decides.
	FindRecoveryAccount(
		ctx context.Context, token input.InvitationToken, email input.Email, now time.Time,
	) (store.RecoveryAccount, bool, error)

	// RecoverAccount replaces the account's passkeys with the new one and uses the recovery up. It reports
	// store.ErrConflict when the recovery cannot stand.
	RecoverAccount(ctx context.Context, key store.NewRecoveredPasskey) error

	// InvitationOffer returns what a redeemable invitation offers (its
	// organization and role). It is advisory: CreateAccount decides.
	InvitationOffer(
		ctx context.Context, token input.InvitationToken, firstRun *input.InvitationToken, now time.Time,
	) (store.InvitationOffer, bool, error)
}

// Deps are the collaborators of the routes. All are required.
type Deps struct {
	// Store reads and writes the database.
	Store Store
	// Now is the clock.
	Now func() time.Time
	// Entropy is where the challenge's nonce, which is the user handle, comes from.
	Entropy io.Reader
	// NewID returns a fresh UUIDv7 in canonical text form.
	NewID func() string
	// Notify is told of the account, and the personal organization, a successful registration created.
	Notify syncout.Notifier
}

// handlers carries the dependencies the two handlers share.
type handlers struct {
	store   Store
	now     func() time.Time
	entropy io.Reader
	newID   func() string
	notify  syncout.Notifier
}

// Routes returns the registration routes. It panics when a dependency is
// missing: the wiring is fixed in code, so the mistake is found by the first
// test or start, never by a request.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "Entropy": deps.Entropy == nil, "NewID": deps.NewID == nil,
		"Notify": deps.Notify == nil,
	} {
		if missing {
			panic("registration: Deps." + name + " is required")
		}
	}

	handle := &handlers{store: deps.Store, now: deps.Now, entropy: deps.Entropy, newID: deps.NewID, notify: deps.Notify}

	return []auth.Route{
		{
			Method: http.MethodPost, Path: PathPreRegister, MaxBody: MaxPreRegisterBody,
			Credential: auth.None, Handle: handle.preRegister,
		},
		{
			Method: http.MethodPost, Path: PathBegin, MaxBody: MaxBeginBody,
			Credential: auth.None, Handle: handle.begin,
		},
		{
			Method: http.MethodPost, Path: PathFinish, MaxBody: MaxFinishBody,
			Credential: auth.None, Handle: handle.finish,
		},
		{
			Method: http.MethodPost, Path: PathRecoverBegin, MaxBody: MaxBeginBody,
			Credential: auth.None, Handle: handle.recoverBegin,
		},
		{
			Method: http.MethodPost, Path: PathRecoverFinish, MaxBody: MaxFinishBody,
			Credential: auth.None, Handle: handle.recoverFinish,
		},
		{
			Method: http.MethodPost, Path: PathEnrollBegin, MaxBody: MaxBeginBody,
			Credential: auth.Authenticated, Access: auth.Open().Sessions().WithoutAgents(), Handle: handle.enrollBegin,
		},
		{
			Method: http.MethodPost, Path: PathEnrollFinish, MaxBody: MaxFinishBody,
			Credential: auth.Authenticated, Access: auth.Open().Sessions().WithoutAgents(),
			Approved: auth.WithApproval(auth.LevelUser(), handle.parseEnrollFinish, refuseEnroll, handle.enrollFinish),
		},
	}
}
