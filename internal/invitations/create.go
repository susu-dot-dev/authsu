package invitations

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Error codes of the create route. They are stable: clients may match on them.
const (
	// CodeInvalidType is a type that cannot be created.
	CodeInvalidType = "invalid_invitation_type"
	// CodeOrgNotFound is a create naming an organization that does not exist or is
	// a sandbox.
	CodeOrgNotFound = "org_not_found"
	// CodeCodeFailed is a token that could not be generated.
	CodeCodeFailed = "invitation_code_failed"
)

func invalidType() *apierr.Error {
	return apierr.New(apierr.BadRequest, CodeInvalidType, "invitation type is not supported")
}

type createBody struct {
	// Type is the role of the account that registers: "member" or "admin".
	Type string `json:"type"`
	// NumInvites is how many accounts it may create.
	NumInvites int64 `json:"numInvites"`
	// Label is a note for admins. Optional.
	Label string `json:"label"`
	// ExpiresAt is in Unix seconds. Optional.
	ExpiresAt *int64 `json:"expiresAt"`
	// OrgID and OrgRole are the optional organization the invitation names; each
	// needs the other.
	OrgID   *string `json:"orgId"`
	OrgRole *string `json:"orgRole"`
	// PublicKey is the key the token is sealed to. Only a session may omit it.
	PublicKey *string `json:"publicKey"`
}

// Created is the body of a created invitation. The token is returned this once.
type Created struct {
	Invitation

	// Code is the invitation token; absent when Sealed is present.
	Code string `json:"code,omitempty"`

	// Sealed is the token sealed to the request's public key.
	Sealed string `json:"sealed,omitempty"`
}

type createCommand struct {
	invitationType string
	label          input.InvitationLabel
	numInvites     input.NumInvites
	expires        input.Expiry
	createdBy      string
	// org may be none.
	org input.InvitationOrg
	// recipient is the zero value when the token is returned unsealed.
	recipient input.PublicKey
	// now is the one clock reading the expiry was checked against.
	now time.Time
	// explicitExpiry is whether the client chose the expiry, as opposed to taking the default. An approval covers
	// the choice and not the instant: a default is the horizon from whenever the request is made, so the instant
	// would make a retry never match the approval it was given.
	explicitExpiry bool
}

// createSubject is what an approval of a create covers. The label is text a client chose, and is encoded, never
// joined into text.
type createSubject struct {
	Action           string `json:"action"`
	Type             string `json:"type"`
	NumInvites       int64  `json:"numInvites"`
	Label            string `json:"label"`
	Expires          string `json:"expires"`
	SealedToYourKey  bool   `json:"sealedToYourKey"`
	Organization     string `json:"organization,omitempty"`
	OrganizationRole string `json:"organizationRole,omitempty"`
	// SealedTo is the key the token is sealed to, so an approval cannot send the token to another key.
	SealedTo string `json:"sealedTo,omitempty"`
}

// parseCreateRequest is the create route's parse: the body into a command, and the subject the approval covers.
func (h *handlers) parseCreateRequest(call *auth.Call) (createCommand, auth.Asked, error) {
	cmd, err := httpapi.Decode[createBody](call.Request).
		Then(func(body createBody) (createCommand, error) { return h.parseCreate(call.Principal, body).Get() }).
		Get()
	if err != nil {
		return createCommand{}, auth.Asked{}, err //nolint:wrapcheck // every error in the chain is already classified
	}

	expires := "default"
	if cmd.explicitExpiry {
		expires = strconv.FormatInt(cmd.expires.Unix(), 10)
	}

	subject := createSubject{
		Action: "create an invitation", Type: cmd.invitationType, NumInvites: cmd.numInvites.Int64(),
		Label: cmd.label.String(), Expires: expires, SealedToYourKey: cmd.recipient.Present(),
		Organization: "", OrganizationRole: "", SealedTo: cmd.recipient.String(),
	}

	if cmd.org.Named() {
		subject.Organization, subject.OrganizationRole = cmd.org.OrgID().String(), cmd.org.Role().String()
	}

	return cmd, auth.Asked{Subject: subject, Target: auth.PlatformTarget()}, nil
}

// create answers POST /api/invitation. Only the token's hash is stored.
func (h *handlers) create(call *auth.Call, cmd createCommand) result.Result[httpapi.Response] {
	return h.createInvitation(call, cmd).
		Map(func(out Created) httpapi.Response { return httpapi.JSON(http.StatusCreated, out) })
}

// parseCreate refuses the first invalid value. A default expiry is parsed like a
// chosen one, so every expiry passes the same check.
func (h *handlers) parseCreate(principal auth.Principal, body createBody) result.Result[createCommand] {
	cmd := createCommand{
		invitationType: "", label: input.InvitationLabel{}, numInvites: input.NumInvites{}, expires: input.Expiry{},
		createdBy: principal.UserID, now: h.now(),
	}

	if !auth.CreatableInvitationType(body.Type) {
		return result.Fail[createCommand](invalidType())
	}

	cmd.invitationType = body.Type

	expiresAt := cmd.now.Add(input.ExpiryHorizon).Unix()
	if body.ExpiresAt != nil {
		expiresAt, cmd.explicitExpiry = *body.ExpiresAt, true
	}

	return result.Of(input.ParseNumInvites(body.NumInvites)).
		Map(func(numInvites input.NumInvites) createCommand { cmd.numInvites = numInvites; return cmd }).
		Then(func(cmd createCommand) (createCommand, error) {
			return result.Of(input.ParseInvitationLabel(body.Label)).
				Map(func(label input.InvitationLabel) createCommand { cmd.label = label; return cmd }).
				Get()
		}).
		Then(func(cmd createCommand) (createCommand, error) {
			return result.Of(input.ParseExpiry(expiresAt, cmd.now)).
				Map(func(expires input.Expiry) createCommand { cmd.expires = expires; return cmd }).
				Get()
		}).
		Then(func(cmd createCommand) (createCommand, error) {
			return result.Of(input.ParseInvitationOrg(body.OrgID, body.OrgRole)).
				Map(func(org input.InvitationOrg) createCommand { cmd.org = org; return cmd }).
				Get()
		}).
		Then(func(cmd createCommand) (createCommand, error) {
			return auth.Recipient(principal, body.PublicKey).
				Map(func(to input.PublicKey) createCommand { cmd.recipient = to; return cmd }).
				Get()
		})
}

func orgNotFound(cause error) error {
	return apierr.Wrap(cause, apierr.NotFound, CodeOrgNotFound, "no such organization")
}

// createInvitation generates the token, seals it before the write (so a key that
// cannot be sealed to creates nothing), and writes the invitation.
func (h *handlers) createInvitation(call *auth.Call, cmd createCommand) result.Result[Created] {
	return result.Of(h.newToken()).
		Then(func(token input.InvitationToken) (Created, error) {
			return auth.SealTo(h.seal, cmd.recipient, token.String()).
				Then(func(sealed string) (Created, error) { return h.write(call, cmd, token, sealed).Get() }).
				Get()
		})
}

func (h *handlers) write(
	call *auth.Call, cmd createCommand, token input.InvitationToken, sealed string,
) result.Result[Created] {
	return result.Of(h.store.CreateInvitation(call.Request.Context, h.newInvitation(call, cmd, token))).
		MapErr(createRefused).
		Map(func(row store.Invitation) Created {
			created := Created{Invitation: present(row, cmd.now), Code: token.String(), Sealed: ""}
			if sealed != "" {
				created.Code, created.Sealed = "", sealed
			}

			return created
		})
}

func (h *handlers) newInvitation(call *auth.Call, cmd createCommand, token input.InvitationToken) store.NewInvitation {
	id := h.newID()

	invitation := store.NewInvitation{
		ID: id, TokenHash: token.Hash(), Type: cmd.invitationType, Label: cmd.label,
		NumInvites: cmd.numInvites, ExpiresAt: cmd.expires, CreatedBy: cmd.createdBy, CreatedAt: cmd.now,
		Org: nil, Audit: call.Audit(store.EventInvitationAdd).Target(id),
	}

	if cmd.org.Named() {
		invitation.Org = &store.NewInvitationOrg{OrgID: cmd.org.OrgID(), Role: cmd.org.Role()}
	}

	return invitation
}

// createRefused maps the store's refusals of a create to client errors.
func createRefused(err error) error {
	switch {
	case errors.Is(err, store.ErrInvitationOrgUnavailable):
		return orgNotFound(err)
	case errors.Is(err, store.ErrAccountRevoked):
		return auth.Unauthenticated(err) //nolint:wrapcheck // the boundary's own classified 401, with err as its cause
	default:
		return fmt.Errorf("create invitation: %w", err)
	}
}

// newToken returns a fresh token, parsed like any a registration will present so
// the stored hash and the looked-up hash come from one place.
func (h *handlers) newToken() (input.InvitationToken, error) {
	raw, err := secret.Generate(h.entropy, secret.TagInvitation)
	if err != nil {
		return input.InvitationToken{}, tokenFailed(err)
	}

	token, err := input.ParseInvitationToken(raw)
	// coverage:ignore: Generate writes the prefix and 32 bytes as 43 canonical base64url characters, which always parse
	if err != nil {
		return input.InvitationToken{}, tokenFailed(err)
	}

	return token, nil
}

// tokenFailed uses New, not Wrap: a parser's classified 400 would blame the client.
func tokenFailed(cause error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeCodeFailed, "internal error").
		WithCause(fmt.Errorf("generate invitation token: %w", cause))
}
