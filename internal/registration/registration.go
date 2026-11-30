// Package registration implements POST /api/register/begin and
// POST /api/register/finish, the two steps of passkey registration described in
// docs/registration_design.md: turn an invitation token into an account and its
// first passkey, with no side effect until finish.
//
// Begin writes nothing. It checks the invitation as a courtesy (so a wrong token
// fails before the user's biometric prompt) and returns the WebAuthn creation
// options, with a challenge that is signed rather than stored: the invitation
// token, the account name, the email address and the optional organization name
// are bound into it, and its nonce is the user
// handle. Finish is the one point of acceptance: it verifies the passkey and
// the challenge, then creates the account and credential in one store
// operation whose conditions enforce the invitation.
//
// The first admin registers like anyone else, with the first-run secret as the
// invitation token (docs/first_run_design.md). That invitation is not stored
// beforehand: finish's write creates it in the same batch as the account, when
// the token is the configured FIRST_RUN_SECRET and the database has no
// invitation and no account, and begin accepts the token in the same case. Both
// are decided against the configuration read on that request.
//
// Every account belongs to one standard organization from the moment it is
// created (docs/orgs_design.md, principle 2). Finish decides nothing about it:
// the store's write that creates the account also settles the organization. When
// the invitation names one, the account joins it, as an administrator too when
// the invitation says so; when it names none, the write creates a new
// organization for the account, which administers it. It is named as the
// registrant chose (the optional orgName of begin and finish, bound into the
// challenge) and by default "<name>'s org" after the account (input.OrgNameOf).
// Finish only supplies the id and the name the second case needs; an orgName is
// parsed either way and unused when the invitation names an organization. The
// organization is never a condition of registration, so the response is the
// same either way, and the invitation's organization is not consumed: it
// applies to every account the invitation admits.
//
// POST /api/pre-register tells a client what an invitation offers before the
// person fills in the form: the name of the organization it names and the role in
// it, or null when it names none, in which case the client may offer the field
// for naming the organization that is created. It is a read and only advisory,
// as begin's check is: finish decides, and an orgName sent for an invitation that
// names an organization is ignored. It is a POST so the token is in the body and
// never in a URL, as in begin. It answers a token that cannot be redeemed as
// begin does, with one answer however it fails. Like begin, it needs rate
// limiting (docs/registration_design.md, open questions).
//
// All three routes are open (auth.None): the caller has no session yet.
//
// Signed-in accounts may add a credential through POST /api/account/passkeys/begin
// and /finish. Each challenge binds the immutable user handle, account, passkey
// session and enrollment purpose. The store checks the session's freshness
// again when it appends the credential.
package registration

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The routes.
const (
	// PathBegin is the route that starts a registration.
	PathBegin = "/api/register/begin"
	// PathFinish is the route that completes one.
	PathFinish = "/api/register/finish"
)

const (
	// ChallengeTTL is how long a begin response stays valid. It is also the
	// timeout sent in the creation options. WebAuthn recommends 5 to 10
	// minutes.
	ChallengeTTL = 5 * time.Minute

	// FirstRunLabel is the admin-facing label of the first-run invitation, so it
	// is recognisable in an invitation list.
	FirstRunLabel = "First run: initial administrator"

	// MaxBeginBody caps the begin request, which is four short strings (a real
	// one is about 150 bytes). Each is escaped in JSON, at worst six bytes per
	// byte, so this leaves room for the longest valid one, whose organization
	// name may be 1024 bytes (input.MaxOrgNameRunes runes of four bytes).
	MaxBeginBody = 16 << 10

	// MaxFinishBody caps the finish request, so the server never parses more
	// than a legitimate one could hold (a real one is under 1 KiB). It is the
	// sum of what the members may legally be, with room for JSON syntax and
	// escaping: id and rawId (1023 bytes each, base64url), clientDataJSON
	// (2048) and attestationObject (4096) as base64url, the name, email and
	// invitation token, the organization name, and the transports. Anything
	// larger fails a member's own bound anyway, so refusing it here costs no
	// honest client.
	MaxFinishBody = 32 << 10
)

// Store is the part of the store registration uses. *store.Store satisfies it.
type Store interface {
	PasskeyEnrollment(ctx context.Context, userID, sessionID string, now time.Time) (store.EnrollmentAccount, bool, error)
	AddAccountPasskey(
		ctx context.Context, userID, sessionID string, key store.NewAccountPasskey, now time.Time,
	) (bool, error)

	// RedeemableInvitationType returns the type of the invitation the token names
	// when it is redeemable at now, and false when it is not. firstRun is the
	// configured first-run token, or nil: a token equal to it is redeemable as
	// the first-run invitation while there is no invitation and no account, even
	// though none is stored yet. It is advisory: CreateAccount decides.
	RedeemableInvitationType(
		ctx context.Context, token input.InvitationToken, firstRun *input.InvitationToken, now time.Time,
	) (string, bool, error)

	// CreateAccount creates the account and its first passkey, creating the
	// first-run invitation in the same batch when the token is the configured
	// first-run secret and the database is empty. It reports store.ErrConflict
	// when the registration cannot stand.
	CreateAccount(ctx context.Context, account store.NewAccount) error

	// InvitationOffer returns what the invitation the token names offers (the
	// organization it names and the role in it), when it is redeemable at now by
	// the same conditions as RedeemableInvitationType, and false when it is not.
	// It is advisory: CreateAccount decides.
	InvitationOffer(
		ctx context.Context, token input.InvitationToken, firstRun *input.InvitationToken, now time.Time,
	) (store.InvitationOffer, bool, error)
}

// Deps are the collaborators of the routes. All are required. Time,
// randomness and identifiers are injected so every branch is reachable from a
// test.
type Deps struct {
	// Store reads and writes the database.
	Store Store
	// Now is the clock.
	Now func() time.Time
	// Entropy supplies random bytes (crypto/rand.Reader in production). It
	// is where the challenge's nonce, which is the user handle, comes from.
	Entropy io.Reader
	// NewID returns a fresh UUIDv7 in canonical text form, for the user, the
	// credential row and the first-run invitation, should this registration
	// create it.
	NewID func() string
}

// handlers carries the dependencies the two handlers share.
type handlers struct {
	store   Store
	now     func() time.Time
	entropy io.Reader
	newID   func() string
}

// Routes returns the registration routes. It panics when a dependency is
// missing: the wiring is fixed in code, so the mistake is found by the first
// test or start, never by a request.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "Entropy": deps.Entropy == nil, "NewID": deps.NewID == nil,
	} {
		if missing {
			panic("registration: Deps." + name + " is required")
		}
	}

	handle := &handlers{store: deps.Store, now: deps.Now, entropy: deps.Entropy, newID: deps.NewID}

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
			Method: http.MethodPost, Path: PathEnrollBegin, MaxBody: MaxBeginBody,
			Credential: auth.Authenticated, Access: auth.Open().Sessions().WithoutAgents(), Handle: handle.enrollBegin,
		},
		{
			Method: http.MethodPost, Path: PathEnrollFinish, MaxBody: MaxFinishBody,
			Credential: auth.Authenticated, Access: auth.Open().Sessions().WithoutAgents(), Handle: handle.enrollFinish,
		},
	}
}
