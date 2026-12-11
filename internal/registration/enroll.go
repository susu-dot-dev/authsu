package registration

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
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

// The enrollment routes add a passkey to the signed-in account.
const (
	PathEnrollBegin  = "/api/account/passkeys/begin"
	PathEnrollFinish = "/api/account/passkeys/finish"
)

type enrollBeginBody struct {
	ExpectedUserID string `json:"expectedUserId"`
}
type enrollFinishBody struct {
	Credential credentialBody `json:"credential"`
}
type enrollResult struct {
	Added bool `json:"added"`
}

// enrollmentData binds the challenge to this purpose, account and session.
func enrollmentData(call *auth.Call, account store.EnrollmentAccount) [][]byte {
	return [][]byte{
		[]byte("authsu/add-account-passkey"), []byte(call.Principal.UserID),
		[]byte(call.Principal.SecretID), account.UserHandle,
	}
}

func recentSignInRequired() *apierr.Error {
	return apierr.New(apierr.Forbidden, "recent_sign_in_required", "sign in again with an existing passkey")
}

func enrollmentStatus(live bool, err error) error {
	switch {
	case errors.Is(err, store.ErrPasskeyLimit):
		return apierr.Wrap(err, apierr.Conflict, "passkey_limit", "this account has reached its passkey limit")
	case errors.Is(err, store.ErrConflict):
		return apierr.Wrap(err, apierr.Conflict, "credential_conflict", "this passkey or registration was already used")
	case err != nil:
		return apierr.Wrap(err, apierr.Unavailable, CodeRegistrationFailed, "passkey enrollment is temporarily unavailable")
	case !live:
		return recentSignInRequired()
	default:
		return nil
	}
}

func (h *handlers) enrollmentAccount(call *auth.Call, now time.Time) (store.EnrollmentAccount, error) {
	account, live, err := h.store.PasskeyEnrollment(
		call.Request.Context, call.Principal.UserID, call.Principal.SecretID, now,
	)
	return account, enrollmentStatus(live, err)
}

func (h *handlers) enrollBegin(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()
	return httpapi.Decode[enrollBeginBody](call.Request).
		Then(func(body enrollBeginBody) (input.ID, error) { return input.ParseID(body.ExpectedUserID) }).
		Check(func(expected input.ID) error {
			if expected.String() != call.Principal.UserID {
				return apierr.New(apierr.Conflict, "account_changed", "the signed-in account changed")
			}
			return nil
		}).
		Then(func(input.ID) (store.EnrollmentAccount, error) { return h.enrollmentAccount(call, now) }).
		Then(func(account store.EnrollmentAccount) (creationOptions, error) {
			return result.Of(call.Config()).Then(func(cfg config.Config) (creationOptions, error) {
				return h.enrollOptions(call, cfg, account, now)
			}).Get()
		}).
		Map(func(options creationOptions) httpapi.Response { return httpapi.JSON(http.StatusOK, options) })
}

func (h *handlers) enrollOptions(
	call *auth.Call, cfg config.Config, account store.EnrollmentAccount, now time.Time,
) (creationOptions, error) {
	issued, _, err := challenge.Create(
		cfg.RegistrationKey, h.entropy, now.Add(ChallengeTTL), enrollmentData(call, account)...,
	)
	if err != nil {
		return creationOptions{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not start enrollment")
	}

	username := cmp.Or(account.Email, call.Principal.UserID)
	out := optionsFor(cfg, issued, account.UserHandle, username, cmp.Or(account.Name, username))
	for _, id := range account.CredentialIDs {
		out.PublicKey.ExcludeCredentials = append(out.PublicKey.ExcludeCredentials, credentialDescriptor{
			Type: publicKeyCredentialType, ID: b64(id),
		})
	}
	return out, nil
}

// enrollSubject is what an approval of adding a passkey covers: the new passkey, by a digest of the id its
// authenticator gave it, so an approval to add one passkey cannot be spent on another whatever the id's length.
type enrollSubject struct {
	Action     string `json:"action"`
	Credential string `json:"credentialSha256"`
}

// refuseEnroll is the answer to an owner the store says may not ask: the one a passkey add gives when the account no
// longer stands, which asks the person to sign in again.
func refuseEnroll(err error) error {
	return apierr.Wrap(err, apierr.Forbidden, "recent_sign_in_required", "sign in again with an existing passkey")
}

// enrollRequest is the finish route's parsed request: the ceremony's response, and what the approval covers.
type enrollRequest struct {
	body  enrollFinishBody
	asked auth.Asked
}

// parseEnrollFinish is the finish route's parse: the ceremony's response, and the new passkey's id as the subject.
// A session that no longer counts as a recent sign-in is refused here, before an approval is asked for, so a stale
// session cannot open one; the write that adds the passkey decides again.
func (h *handlers) parseEnrollFinish(call *auth.Call) (enrollFinishBody, auth.Asked, error) {
	parsed, err := httpapi.Decode[enrollFinishBody](call.Request).
		Check(func(enrollFinishBody) error {
			_, err := h.enrollmentAccount(call, h.now())

			return err
		}).
		Map(func(body enrollFinishBody) enrollRequest {
			digest := sha256.Sum256([]byte(body.Credential.RawID))

			return enrollRequest{body: body, asked: auth.Asked{
				Subject: enrollSubject{Action: "add a passkey to your account", Credential: hex.EncodeToString(digest[:])},
				Target:  auth.NoTarget(),
			}}
		}).
		Get()

	return parsed.body, parsed.asked, err //nolint:wrapcheck // every error in the chain is already classified
}

func (h *handlers) enrollFinish(call *auth.Call, body enrollFinishBody) result.Result[httpapi.Response] {
	now := h.now()

	return result.Of(h.enrollmentAccount(call, now)).Then(func(account store.EnrollmentAccount) (enrollResult, error) {
		return result.Of(call.Config()).Then(func(cfg config.Config) (verified, error) {
			return verifyCeremony(cfg, body.Credential, now, enrollmentData(call, account)...)
		}).Then(func(ok verified) (enrollResult, error) {
			return h.addPasskey(call, account, ok, now)
		}).Get()
	}).
		Map(func(out enrollResult) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func (h *handlers) addPasskey(
	call *auth.Call, account store.EnrollmentAccount, ok verified, now time.Time,
) (enrollResult, error) {
	hash := sha256.Sum256(ok.challenge)
	rowID := h.newID()
	key := store.NewAccountPasskey{
		UserHandle: account.UserHandle, ChallengeHash: hash[:], CredentialRowID: rowID,
		Audit:        call.Audit(store.EventPasskeyAdd).Target(rowID),
		CredentialID: ok.credential.ID, PublicKey: ok.credential.PublicKey, Flags: ok.credential.Flags.Stored(),
		AAGUID: formatAAGUID(ok.credential.AAGUID), Transports: ok.credential.Transports,
	}
	added, err := h.store.AddAccountPasskey(
		call.Request.Context, call.Principal.UserID, call.Principal.SecretID, key, now,
	)
	return enrollResult{Added: added}, enrollmentStatus(added, err)
}
