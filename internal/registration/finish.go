package registration

import (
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
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
	"github.com/susu-dot-dev/authsu/internal/webauthn"
)

// finishBody repeats begin's members because the challenge is bound to them.
type finishBody struct {
	InvitationToken string         `json:"invitationCode"`
	Name            string         `json:"name"`
	Email           string         `json:"email"`
	OrgName         string         `json:"orgName"`
	Credential      credentialBody `json:"credential"`
}

// credentialBody is RegistrationResponseJSON, as the browser produces it.
type credentialBody struct {
	ID       string          `json:"id"`
	RawID    string          `json:"rawId"`
	Type     string          `json:"type"`
	Response attestationBody `json:"response"`
	// AuthenticatorAttachment is unverified and unused.
	AuthenticatorAttachment string `json:"authenticatorAttachment"`
	// ClientExtensionResults must be empty: no extensions are requested.
	ClientExtensionResults map[string]json.RawMessage `json:"clientExtensionResults"`
}

// attestationBody is AuthenticatorAttestationResponseJSON. authenticatorData,
// publicKey and publicKeyAlgorithm are accepted and ignored: everything is read
// from attestationObject.
type attestationBody struct {
	ClientDataJSON    string `json:"clientDataJSON"` //nolint:tagliatelle // WebAuthn names this member clientDataJSON
	AttestationObject string `json:"attestationObject"`
	// The maxitems bound must equal webauthn.MaxTransports.
	Transports         []string `json:"transports"         maxitems:"100"`
	AuthenticatorData  string   `json:"authenticatorData"`
	PublicKey          string   `json:"publicKey"`
	PublicKeyAlgorithm int64    `json:"publicKeyAlgorithm"`
}

// FinishResponse is the body of a successful POST /api/register/finish.
type FinishResponse struct {
	UserID string `json:"userId"`
	Role   string `json:"role"`
}

type finishCommand struct {
	ceremony

	credential credentialBody
}

func parseFinish(body finishBody) (finishCommand, error) {
	c, err := parseCeremony(body.InvitationToken, body.Name, body.Email, body.OrgName)

	return finishCommand{ceremony: c, credential: body.Credential}, err
}

// verified is a registration whose passkey and challenge have been checked.
type verified struct {
	handle     []byte
	challenge  []byte
	credential webauthn.Credential
}

type authorized struct {
	verified

	invitationType string
	role           string
}

// descConflict is the one text for a used-up invitation and a replay.
const descConflict = "registration could not be completed: " +
	"the invitation was already used or this registration was already submitted"

var (
	errCredentialType        = errors.New("credential type is not public-key")
	errUnsolicitedExtensions = errors.New("client extension results for extensions that were not requested")
	errUnknownRole           = errors.New("invitation type has no role")
)

// finish answers POST /api/register/finish. Whatever can be refused without the
// database is refused before the invitation is read and anything is written.
func (h *handlers) finish(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	return httpapi.Decode[finishBody](call.Request).
		Then(parseFinish).
		Then(func(cmd finishCommand) (FinishResponse, error) {
			return result.Of(call.Config()).
				Then(func(cfg config.Config) (verified, error) {
					return verifyCeremony(cfg, cmd.credential, now, cmd.associatedData()...)
				}).
				Then(func(ok verified) (authorized, error) { return h.authorize(call, cmd, ok, now) }).
				Then(func(ok authorized) (FinishResponse, error) { return h.createAccount(call, cmd, ok, now) }).
				Get()
		}).
		Map(func(out FinishResponse) httpapi.Response { return httpapi.JSON(http.StatusCreated, out) })
}

func verifyCeremony(cfg config.Config, credential credentialBody, now time.Time, ad ...[]byte) (verified, error) {
	err := checkEnvelope(credential)
	if err != nil {
		return verified{}, invalidCredential(err)
	}

	passkey, err := webauthn.Verify(webauthn.Registration{
		ID:                credential.ID,
		RawID:             credential.RawID,
		ClientDataJSON:    credential.Response.ClientDataJSON,
		AttestationObject: credential.Response.AttestationObject,
		Transports:        credential.Response.Transports,
	}, cfg.RP)
	if err != nil {
		return verified{}, invalidCredential(err)
	}

	handle, err := challenge.Open(cfg.RegistrationKey, passkey.Challenge, now, ChallengeTTL, ad...)
	// coverage:ignore: config.Load derives every key at challenge.KeyLen, so this cannot happen
	if errors.Is(err, challenge.ErrKey) {
		return verified{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not finish registration")
	}

	if err != nil {
		return verified{}, apierr.Wrap(err, apierr.BadRequest, CodeInvalidChallenge,
			"the registration challenge is not valid or has expired")
	}

	return verified{handle: handle, challenge: passkey.Challenge, credential: passkey.Credential}, nil
}

func checkEnvelope(c credentialBody) error {
	if c.Type != publicKeyCredentialType {
		return fmt.Errorf("%w: %q", errCredentialType, c.Type)
	}

	if len(c.ClientExtensionResults) != 0 {
		return errUnsolicitedExtensions
	}

	return nil
}

func invalidCredential(cause error) error {
	return apierr.Wrap(cause, apierr.BadRequest, CodeInvalidCredential,
		"the passkey registration response is not valid")
}

// authorize reads the invitation and its role. The read is advisory:
// createAccount's write re-checks every condition.
func (h *handlers) authorize(call *auth.Call, cmd finishCommand, ok verified, now time.Time) (authorized, error) {
	invitationType, err := h.redeemableType(call, cmd.token, now)
	if err != nil {
		return authorized{}, err
	}

	role, known := auth.RoleForInvitation(invitationType)
	if !known {
		return authorized{}, apierr.Wrap(fmt.Errorf("%w: %q", errUnknownRole, invitationType),
			apierr.Internal, CodeRegistrationFailed, "internal error")
	}

	return authorized{verified: ok, invitationType: invitationType, role: role}, nil
}

// createAccount writes the account, its organization and its first passkey.
func (h *handlers) createAccount(
	call *auth.Call, cmd finishCommand, ok authorized, now time.Time,
) (FinishResponse, error) {
	userID := h.newID()

	account := store.NewAccount{
		UserID:         userID,
		UserHandle:     ok.handle,
		Role:           ok.role,
		OrgName:        cmd.orgName.OrNameOf(cmd.name),
		Name:           cmd.name,
		Email:          cmd.email,
		Picture:        input.DefaultPictureOf(cmd.name),
		Token:          cmd.token,
		InvitationType: ok.invitationType,
		// FirstRun* create the first-run invitation when the write finds the database empty.
		FirstRun:          input.FirstRunSecret(call.Getenv),
		CredentialRowID:   h.newID(),
		FirstRunID:        h.newID(),
		FirstRunLabel:     FirstRunLabel,
		FirstRunExpiresAt: now.Add(input.ExpiryHorizon),
		// OrgID is used only when the invitation names no organization.
		OrgID:        h.newID(),
		CredentialID: ok.credential.ID,
		PublicKey:    ok.credential.PublicKey,
		Flags:        ok.credential.Flags.Stored(),
		AAGUID:       formatAAGUID(ok.credential.AAGUID),
		Transports:   ok.credential.Transports,
		CreatedAt:    now,
		// No caller is authenticated yet: the new account is the one the event belongs to.
		Audit: auth.AuditNoCaller(store.EventAccountRegister, call.Request.Client).ForUser(userID).Target(userID),
	}

	err := h.store.CreateAccount(call.Request.Context, account)
	if errors.Is(err, store.ErrConflict) {
		return FinishResponse{}, apierr.Wrap(err, apierr.Conflict, CodeAcceptFailed, descConflict)
	}

	if err != nil {
		return FinishResponse{}, err //nolint:wrapcheck // the store classifies its own failures
	}

	// The organization is named too: it exists only when the invitation named none, and a subject with nothing
	// pending is no work.
	h.notify(call.Request.Context, syncout.User(userID), syncout.Org(account.OrgID))

	return FinishResponse{UserID: userID, Role: ok.role}, nil
}

const canonicalUUIDLen = 36

func formatAAGUID(id [16]byte) string {
	const hexDigits = "0123456789abcdef"

	out := make([]byte, 0, canonicalUUIDLen)

	for i, b := range id {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out = append(out, '-')
		}

		out = append(out, hexDigits[b>>4], hexDigits[b&0x0f])
	}

	return string(out)
}
