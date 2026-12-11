package registration

import (
	"cmp"
	"errors"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The recovery routes replace every passkey of an account with one, for a person holding a recovery code.
const (
	PathRecoverBegin  = "/api/recover/begin"
	PathRecoverFinish = "/api/recover/finish"
)

// Error codes of the recovery routes. They are stable: clients may match on them.
const (
	// CodeInvalidRecovery is a code and email that name no redeemable recovery (403).
	CodeInvalidRecovery = "invalid_recovery"
	// CodeRecoveryFailed is a recovery that was used up or expired between begin and finish (409).
	CodeRecoveryFailed = store.CodeRecoveryRedeemFailed
)

type recoverBeginBody struct {
	Code  string `json:"recoveryCode"`
	Email string `json:"email"`
}

type recoverFinishBody struct {
	Code       string         `json:"recoveryCode"`
	Email      string         `json:"email"`
	Credential credentialBody `json:"credential"`
}

// RecoverResponse is the body of a successful POST /api/recover/finish.
type RecoverResponse struct {
	UserID string `json:"userId"`
}

// recovery is what begin and finish both bind a challenge to.
type recovery struct {
	token input.InvitationToken
	email input.Email
}

func parseRecovery(rawCode, rawEmail string) (recovery, error) {
	token, err := input.ParseInvitationToken(rawCode)
	if err != nil {
		return recovery{}, err //nolint:wrapcheck // the parser's error is already the classified client error
	}

	email, err := input.ParseEmail(rawEmail)

	return recovery{token: token, email: email}, err //nolint:wrapcheck // the parser's error is classified
}

// data binds the challenge to this purpose, the code, the email and the account's handle. The code is mixed into
// the signature and never sent, as in registration.
func (r recovery) data(account store.RecoveryAccount) [][]byte {
	return [][]byte{
		[]byte("authsu/recover-account"), []byte(r.token.String()), []byte(r.email.String()), account.UserHandle,
	}
}

func errNotRecoverable() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeInvalidRecovery, "recovery code or email is not valid")
}

// recoveryAccount reads the account the code and email name. The read is advisory: RecoverAccount's write re-checks.
func (h *handlers) recoveryAccount(call *auth.Call, r recovery, now time.Time) (store.RecoveryAccount, error) {
	account, found, err := h.store.FindRecoveryAccount(call.Request.Context, r.token, r.email, now)
	if err == nil && !found {
		err = errNotRecoverable()
	}

	return account, err
}

// recoverBegin answers POST /api/recover/begin. It writes nothing.
func (h *handlers) recoverBegin(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	return httpapi.Decode[recoverBeginBody](call.Request).
		Then(func(body recoverBeginBody) (recovery, error) { return parseRecovery(body.Code, body.Email) }).
		Then(func(r recovery) (creationOptions, error) {
			account, err := h.recoveryAccount(call, r, now)
			if err != nil {
				return creationOptions{}, err
			}

			return result.Of(call.Config()).
				Then(func(cfg config.Config) (creationOptions, error) { return h.recoverOptions(cfg, r, account, now) }).
				Get()
		}).
		Map(func(options creationOptions) httpapi.Response { return httpapi.JSON(http.StatusOK, options) })
}

func (h *handlers) recoverOptions(
	cfg config.Config, r recovery, account store.RecoveryAccount, now time.Time,
) (creationOptions, error) {
	issued, _, err := challenge.Create(cfg.RegistrationKey, h.entropy, now.Add(ChallengeTTL), r.data(account)...)
	if err != nil {
		return creationOptions{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not start recovery")
	}

	// The new passkey carries the account's existing handle, which login checks against the account.
	return optionsFor(cfg, issued, account.UserHandle, r.email.String(), cmp.Or(account.Name, r.email.String())), nil
}

// recoverFinish answers POST /api/recover/finish. It replaces every passkey of the account with the new one and
// issues no session: signing in is login.
func (h *handlers) recoverFinish(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	return httpapi.Decode[recoverFinishBody](call.Request).
		Then(func(body recoverFinishBody) (RecoverResponse, error) {
			r, err := parseRecovery(body.Code, body.Email)
			if err != nil {
				return RecoverResponse{}, err
			}

			account, err := h.recoveryAccount(call, r, now)
			if err != nil {
				return RecoverResponse{}, err
			}

			return result.Of(call.Config()).
				Then(func(cfg config.Config) (verified, error) {
					return verifyCeremony(cfg, body.Credential, now, r.data(account)...)
				}).
				Then(func(ok verified) (RecoverResponse, error) { return h.recoverAccount(call, r, account, ok, now) }).
				Get()
		}).
		Map(func(out RecoverResponse) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func (h *handlers) recoverAccount(
	call *auth.Call, r recovery, account store.RecoveryAccount, ok verified, now time.Time,
) (RecoverResponse, error) {
	rowID := h.newID()

	err := h.store.RecoverAccount(call.Request.Context, store.NewRecoveredPasskey{
		Token: r.token, Email: r.email, UserID: account.UserID,
		CredentialRowID: rowID, CredentialID: ok.credential.ID, PublicKey: ok.credential.PublicKey,
		Flags: ok.credential.Flags.Stored(), AAGUID: formatAAGUID(ok.credential.AAGUID),
		Transports: ok.credential.Transports, At: now,
		// No caller is authenticated: the code is the credential, and the account is the one it named.
		Audit: auth.AuditNoCaller(store.EventAccountRecover, call.Request.Client).
			ForUser(account.UserID).Target(rowID),
	})
	if errors.Is(err, store.ErrConflict) {
		return RecoverResponse{}, apierr.Wrap(err, apierr.Conflict, CodeRecoveryFailed,
			"recovery could not be completed: the code was already used or has expired")
	}

	if err != nil {
		return RecoverResponse{}, err //nolint:wrapcheck // the store classifies its own failures
	}

	return RecoverResponse{UserID: account.UserID}, nil
}
