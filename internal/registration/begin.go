package registration

import (
	"encoding/base64"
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
)

// Error codes the handlers produce. They are stable: clients may match on them.
const (
	// CodeInvalidInvitation is shared with a malformed token (400); an
	// unredeemable one is 403.
	CodeInvalidInvitation  = input.CodeInvalidInvitation
	CodeChallengeFailed    = "registration_challenge_failed"
	CodeInvalidChallenge   = "invalid_challenge"
	CodeInvalidCredential  = "invalid_credential" //nolint:gosec // an error code, not a credential
	CodeRegistrationFailed = "registration_failed"
	CodeAcceptFailed       = store.CodeRegistrationAcceptFailed
)

type beginBody struct {
	InvitationToken string `json:"invitationCode"`
	// Name is the passkey's display name; its username is Email.
	Name string `json:"name"`
	// Email is the passkey's username.
	Email string `json:"email"`
	// OrgName is optional; empty means the default name.
	OrgName string `json:"orgName"`
}

// ceremony is what begin and finish both bind a challenge to.
type ceremony struct {
	token   input.InvitationToken
	name    input.AccountName
	email   input.Email
	orgName input.OrgNameChoice
}

func (c ceremony) associatedData() [][]byte {
	return [][]byte{
		[]byte(c.token.String()), []byte(c.name.String()), []byte(c.email.String()), []byte(c.orgName.String()),
	}
}

func parseCeremony(rawToken, rawName, rawEmail, rawOrgName string) (ceremony, error) {
	token, err := input.ParseInvitationToken(rawToken)
	if err != nil {
		return ceremony{}, err //nolint:wrapcheck // the parser's error is already the classified client error
	}

	name, err := input.ParseAccountName(rawName)
	if err != nil {
		return ceremony{}, err //nolint:wrapcheck // the parser's error is already the classified client error
	}

	email, err := input.ParseEmail(rawEmail)
	if err != nil {
		return ceremony{}, err //nolint:wrapcheck // the parser's error is already the classified client error
	}

	orgName, err := input.ParseOrgNameChoice(rawOrgName)

	//nolint:wrapcheck // the parser's error is already the classified client error
	return ceremony{token: token, name: name, email: email, orgName: orgName}, err
}

func parseBegin(body beginBody) (ceremony, error) {
	return parseCeremony(body.InvitationToken, body.Name, body.Email, body.OrgName)
}

// creationOptions is PublicKeyCredentialCreationOptionsJSON, trimmed to what the
// verifier accepts.
type creationOptions struct {
	PublicKey publicKeyOptions `json:"publicKey"`
}

type credentialDescriptor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type publicKeyOptions struct {
	ExcludeCredentials     []credentialDescriptor `json:"excludeCredentials,omitempty"`
	RP                     rpEntity               `json:"rp"`
	User                   userEntity             `json:"user"`
	Challenge              string                 `json:"challenge"`
	PubKeyCredParams       []credParam            `json:"pubKeyCredParams"`
	Timeout                int64                  `json:"timeout"`
	Attestation            string                 `json:"attestation"`
	AuthenticatorSelection authenticatorSelection `json:"authenticatorSelection"`
}

type rpEntity struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type userEntity struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
}

type credParam struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

type authenticatorSelection struct {
	ResidentKey      string `json:"residentKey"`
	UserVerification string `json:"userVerification"`
}

const publicKeyCredentialType = "public-key"

const algES256 = -7

// begin answers POST /api/register/begin. It writes nothing.
func (h *handlers) begin(call *auth.Call) result.Result[httpapi.Response] {
	now := h.now()

	return httpapi.Decode[beginBody](call.Request).
		Then(parseBegin).
		Then(func(cmd ceremony) (creationOptions, error) {
			return result.Of(call.Config()).
				Check(func(config.Config) error { return h.checkInvitation(call, cmd.token, now) }).
				Then(func(cfg config.Config) (creationOptions, error) { return h.options(cfg, cmd, now) }).
				Get()
		}).
		Map(func(options creationOptions) httpapi.Response { return httpapi.JSON(http.StatusOK, options) })
}

var errUnknownRole = errors.New("invitation type has no role")

func (h *handlers) checkInvitation(call *auth.Call, token input.InvitationToken, now time.Time) error {
	_, _, err := h.redeemableRole(call, token, now)

	return err
}

func (h *handlers) redeemableRole(
	call *auth.Call, token input.InvitationToken, now time.Time,
) (string, string, error) {
	invitationType, err := redeemable(h.store.RedeemableInvitationType(call.Request.Context, token, now))
	if err != nil {
		return "", "", err
	}

	role, err := roleForInvitation(invitationType)
	if err != nil {
		return "", "", err
	}

	return invitationType, role, nil
}

func roleForInvitation(invitationType string) (string, error) {
	role, known := auth.RoleForInvitation(invitationType)
	if !known {
		return "", apierr.Wrap(fmt.Errorf("%w: %q", errUnknownRole, invitationType),
			apierr.Internal, CodeRegistrationFailed, "internal error")
	}

	return role, nil
}

// redeemable gives begin, finish and pre-register one answer to a token that
// cannot be redeemed.
func redeemable[T any](value T, found bool, err error) (T, error) {
	if err == nil && !found {
		err = errNotRedeemable()
	}

	return value, err
}

func errNotRedeemable() *apierr.Error {
	return apierr.New(apierr.Forbidden, CodeInvalidInvitation, "invitation token is not valid")
}

func (h *handlers) options(cfg config.Config, cmd ceremony, now time.Time) (creationOptions, error) {
	issued, handle, err := challenge.Create(cfg.RegistrationKey, h.entropy, now.Add(ChallengeTTL), cmd.associatedData()...)
	if err != nil {
		return creationOptions{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not start registration")
	}

	return optionsFor(cfg, issued, handle, cmd.email.String(), cmd.name.String()), nil
}

func optionsFor(cfg config.Config, issued, handle []byte, username, displayName string) creationOptions {
	return creationOptions{PublicKey: publicKeyOptions{
		RP:        rpEntity{ID: cfg.RP.ID, Name: cfg.RPName},
		User:      userEntity{ID: b64(handle), Name: username, DisplayName: displayName},
		Challenge: b64(issued),
		// ES256 only.
		PubKeyCredParams: []credParam{{Type: publicKeyCredentialType, Alg: algES256}},
		Timeout:          ChallengeTTL.Milliseconds(),
		Attestation:      "none",
		AuthenticatorSelection: authenticatorSelection{
			ResidentKey:      "required",
			UserVerification: "required",
		},
	}}
}

func b64(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}
