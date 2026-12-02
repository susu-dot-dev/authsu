package login

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/challenge"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/webauthn"
)

const publicKeyCredentialType = "public-key"

// finishBody is AuthenticationResponseJSON, as the browser produces it.
type finishBody struct {
	ID       string        `json:"id"`
	RawID    string        `json:"rawId"`
	Type     string        `json:"type"`
	Response assertionBody `json:"response"`
	// AuthenticatorAttachment is unverified and unused.
	AuthenticatorAttachment string `json:"authenticatorAttachment"`
	// ClientExtensionResults must be empty: no extensions are requested.
	ClientExtensionResults map[string]json.RawMessage `json:"clientExtensionResults"`
}

// assertionBody is AuthenticatorAssertionResponseJSON.
type assertionBody struct {
	ClientDataJSON    string `json:"clientDataJSON"` //nolint:tagliatelle // WebAuthn names this member clientDataJSON
	AuthenticatorData string `json:"authenticatorData"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"userHandle"`
}

// FinishResponse is the body of a successful POST /api/login/finish. The session
// itself is in the cookie.
type FinishResponse struct {
	UserID string `json:"userId"`
	Role   string `json:"role"`
	// ExpiresAt is when the session ends, in Unix seconds.
	ExpiresAt int64 `json:"expiresAt"`
}

// claimed is an assertion that passed every check that needs no stored credential.
type claimed struct {
	parsed webauthn.Parsed
}

type found struct {
	claimed

	credential store.Credential
}

type proved struct {
	found

	asserted webauthn.Asserted
}

type finished struct {
	userID  string
	role    string
	session auth.Issued
}

var (
	errCredentialType        = errors.New("credential type is not public-key")
	errUnsolicitedExtensions = errors.New("client extension results for extensions that were not requested")
	errUnknownCredential     = errors.New("no such credential")
)

// finish answers POST /api/login/finish. Whatever can be refused without the
// database is refused before the credential is read and anything is written.
func (h *handlers) finish(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()
	ctx := call.Request.Context

	return httpapi.Decode[finishBody](call.Request).
		Then(func(body finishBody) (finished, error) {
			return result.Of(call.Config()).
				Then(func(cfg config.Config) (claimed, error) { return claim(cfg, body, now) }).
				Then(func(in claimed) (found, error) { return h.lookup(ctx, in) }).
				Then(prove).
				Then(func(in proved) (finished, error) { return h.accept(call, in, now) }).
				Get()
		}).
		Map(present)
}

func claim(cfg config.Config, body finishBody, now time.Time) (claimed, error) {
	err := checkEnvelope(body)
	if err != nil {
		return claimed{}, invalid(err)
	}

	parsed, err := webauthn.ParseAssertion(webauthn.Assertion{
		ID:                body.ID,
		RawID:             body.RawID,
		ClientDataJSON:    body.Response.ClientDataJSON,
		AuthenticatorData: body.Response.AuthenticatorData,
		Signature:         body.Response.Signature,
		UserHandle:        body.Response.UserHandle,
	}, cfg.RP)
	if err != nil {
		return claimed{}, invalid(err)
	}

	_, err = challenge.Open(cfg.LoginKey, parsed.Challenge, now, ChallengeTTL)
	// coverage:ignore: config.Load derives every key at challenge.KeyLen, so this cannot happen
	if errors.Is(err, challenge.ErrKey) {
		return claimed{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not finish login")
	}

	if err != nil {
		return claimed{}, invalid(err)
	}

	return claimed{parsed: parsed}, nil
}

func checkEnvelope(body finishBody) error {
	if body.Type != publicKeyCredentialType {
		return fmt.Errorf("%w: %q", errCredentialType, body.Type)
	}

	if len(body.ClientExtensionResults) != 0 {
		return errUnsolicitedExtensions
	}

	return nil
}

// invalid is the one answer to every assertion that fails to verify; the cause
// stays in the log.
func invalid(cause error) error {
	return apierr.Wrap(cause, apierr.Unauthorized, CodeInvalidLogin, "the passkey login response is not valid")
}

// storedCredentialInvalid is a 500, not a 401, so a corrupt stored key is not
// mistaken for a bad signature.
func storedCredentialInvalid(cause error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeStoredCredentialInvalid, "internal error").
		WithCause(fmt.Errorf("stored credential: %w", cause))
}

func (h *handlers) lookup(ctx context.Context, in claimed) (found, error) {
	credential, exists, err := h.store.CredentialByID(ctx, in.parsed.CredentialID)
	if err != nil {
		return found{}, err //nolint:wrapcheck // the store classifies its own failures
	}

	if !exists {
		return found{}, invalid(errUnknownCredential)
	}

	return found{claimed: in, credential: credential}, nil
}

func prove(in found) (proved, error) {
	asserted, err := in.parsed.Verify(webauthn.Stored{
		PublicKey:  in.credential.PublicKey,
		Flags:      webauthn.Flags(in.credential.Flags),
		UserHandle: in.credential.UserHandle,
	})
	if errors.Is(err, webauthn.ErrPublicKey) {
		return proved{}, storedCredentialInvalid(err)
	}

	if err != nil {
		return proved{}, invalid(err)
	}

	return proved{found: in, asserted: asserted}, nil
}

// accept issues the session token and stores the session. A conflict (a replay)
// is reported as any other failed login.
func (h *handlers) accept(call *auth.Call, in proved, now time.Time) (finished, error) {
	ctx := call.Request.Context
	credential := in.credential

	issued, err := h.issueSession(h.entropy, h.newID, now)
	if err != nil {
		return finished{}, apierr.Wrap(err, apierr.Internal, CodeSessionCreateFailed, "internal error")
	}

	err = h.store.CreateSession(ctx, store.NewSession{
		ID:              issued.ID,
		Hash:            issued.Hash,
		CredentialRowID: credential.ID,
		GrantedFrom:     auth.LoginGrant(in.parsed.Challenge),
		Flags:           in.asserted.Flags.Stored(),
		ExpiresAt:       issued.ExpiresAt,
		CreatedAt:       now,
		// The login has no credential yet; the account is the passkey's owner, found by the write.
		Audit: auth.AuditFor(store.EventSessionCreate, h.newID(), now, credential.UserID, issued.ID, call.Request.Client),
	})
	if errors.Is(err, store.ErrConflict) {
		return finished{}, invalid(err)
	}

	if err != nil {
		return finished{}, err //nolint:wrapcheck // the store classifies its own failures
	}

	return finished{userID: credential.UserID, role: credential.Role, session: issued}, nil
}

func present(done finished) httpapi.Response {
	return httpapi.JSON(http.StatusOK, FinishResponse{
		UserID:    done.userID,
		Role:      done.role,
		ExpiresAt: done.session.ExpiresAt.Unix(),
	}).WithCookies(auth.SessionCookie(done.session))
}
