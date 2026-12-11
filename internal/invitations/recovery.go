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
	"github.com/susu-dot-dev/authsu/internal/store"
)

// RecoveryPath is the route that creates a recovery invitation for the account in the path.
const RecoveryPath = "/api/user/{id}/recovery"

// CodeRecoveryUnavailable is a recovery asked for an account that does not exist, is revoked or is a platform
// administrator.
const CodeRecoveryUnavailable = "recovery_unavailable"

// recoveryTTL is how long a recovery invitation lasts when the request names no expiry: it is handed to one person
// out of band, so it is far shorter than an invitation's horizon.
const recoveryTTL = 72 * time.Hour

type recoveryBody struct {
	// ExpiresAt is in Unix seconds. Optional.
	ExpiresAt *int64 `json:"expiresAt"`
	// PublicKey is the key the code is sealed to. Only a session may omit it.
	PublicKey *string `json:"publicKey"`
}

type recoveryCommand struct {
	user      input.ID
	expires   input.Expiry
	createdBy string
	// recipient is the zero value when the code is returned unsealed.
	recipient input.PublicKey
	now       time.Time
	// explicitExpiry is whether the client chose the expiry. An approval covers the choice and not the instant,
	// as for a create.
	explicitExpiry bool
}

// recoverySubject is what an approval of a recovery covers.
type recoverySubject struct {
	Action          string `json:"action"`
	User            string `json:"user"`
	Expires         string `json:"expires"`
	SealedToYourKey bool   `json:"sealedToYourKey"`
	// SealedTo is the key the code is sealed to, so an approval cannot send the code to another key.
	SealedTo string `json:"sealedTo,omitempty"`
}

// parseRecoveryRequest is the recovery route's parse: the body into a command, and the subject the approval covers.
func (h *handlers) parseRecoveryRequest(call *auth.Call) (recoveryCommand, auth.Subject, error) {
	cmd, err := httpapi.Decode[recoveryBody](call.Request).
		Then(func(body recoveryBody) (recoveryCommand, error) {
			return h.parseRecovery(call.Principal, call.ID(), body).Get()
		}).
		Get()
	if err != nil {
		return recoveryCommand{}, nil, err //nolint:wrapcheck // every error in the chain is already classified
	}

	expires := "default"
	if cmd.explicitExpiry {
		expires = strconv.FormatInt(cmd.expires.Unix(), 10)
	}

	return cmd, recoverySubject{
		Action: "create a recovery code that replaces every passkey of an account", User: cmd.user.String(),
		Expires: expires, SealedToYourKey: cmd.recipient.Present(), SealedTo: cmd.recipient.String(),
	}, nil
}

func (h *handlers) parseRecovery(
	principal auth.Principal, user input.ID, body recoveryBody,
) result.Result[recoveryCommand] {
	cmd := recoveryCommand{
		user: user, expires: input.Expiry{}, createdBy: principal.UserID, recipient: input.PublicKey{}, now: h.now(),
		explicitExpiry: body.ExpiresAt != nil,
	}

	expiresAt := cmd.now.Add(recoveryTTL).Unix()
	if body.ExpiresAt != nil {
		expiresAt = *body.ExpiresAt
	}

	return result.Of(input.ParseExpiry(expiresAt, cmd.now)).
		Map(func(expires input.Expiry) recoveryCommand { cmd.expires = expires; return cmd }).
		Then(func(cmd recoveryCommand) (recoveryCommand, error) {
			return auth.Recipient(principal, body.PublicKey).
				Map(func(to input.PublicKey) recoveryCommand { cmd.recipient = to; return cmd }).
				Get()
		})
}

// createRecovery answers POST /api/user/{id}/recovery. Only the code's hash is stored.
func (h *handlers) createRecovery(call *auth.Call, cmd recoveryCommand) result.Result[httpapi.Response] {
	return result.Of(h.newToken()).
		Then(func(token input.InvitationToken) (Created, error) {
			return auth.SealTo(h.seal, cmd.recipient, token.String()).
				Then(func(sealed string) (Created, error) { return h.writeRecovery(call, cmd, token, sealed).Get() }).
				Get()
		}).
		Map(func(out Created) httpapi.Response { return httpapi.JSON(http.StatusCreated, out) })
}

func (h *handlers) writeRecovery(
	call *auth.Call, cmd recoveryCommand, token input.InvitationToken, sealed string,
) result.Result[Created] {
	id := h.newID()

	return result.Of(h.store.CreateRecoveryInvitation(call.Request.Context, store.NewRecovery{
		ID: id, TokenHash: token.Hash(), TargetUserID: cmd.user, ExpiresAt: cmd.expires,
		CreatedBy: cmd.createdBy, CreatedAt: cmd.now,
		Audit: call.Audit(store.EventRecoveryCreate).For(cmd.user.String()).Target(id),
	})).
		MapErr(recoveryRefused).
		Map(func(row store.Invitation) Created {
			created := Created{Invitation: present(row, cmd.now), Code: token.String(), Sealed: ""}
			if sealed != "" {
				created.Code, created.Sealed = "", sealed
			}

			return created
		})
}

// recoveryRefused maps the store's refusal of a recovery to a client error.
func recoveryRefused(err error) error {
	if errors.Is(err, store.ErrRecoveryTargetUnavailable) {
		return apierr.Wrap(err, apierr.Conflict, CodeRecoveryUnavailable,
			"the account does not exist, is revoked or is a platform administrator")
	}

	return fmt.Errorf("create recovery: %w", err)
}
