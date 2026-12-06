package stepup

import (
	"crypto/sha256"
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
	"github.com/susu-dot-dev/authsu/internal/webauthn"
)

const publicKeyCredentialType = "public-key"

// patchBody is a decision. A pointer tells a missing approved from false, and an absent credential from one.
type patchBody struct {
	Approved *bool `json:"approved"`
	// Credential is AuthenticationResponseJSON, as the browser produces it. It is required to approve and refused
	// with a rejection.
	Credential *credentialBody `json:"credential"`
}

type credentialBody struct {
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

// Rejected is the body of a successful rejection: the approval is deleted, so there is nothing else to say.
type Rejected struct {
	ID     string `json:"id"`
	Status Status `json:"status"`
}

var (
	errCredentialType        = errors.New("credential type is not public-key")
	errUnsolicitedExtensions = errors.New("client extension results for extensions that were not requested")
	errUnknownCredential     = errors.New("no such credential")
	errOtherAccount          = errors.New("the passkey belongs to another account")
	errNoLongerApprovable    = errors.New("the approval could not be written")
)

// patch answers PATCH /api/approval/{id}. Approving needs a passkey assertion over a challenge begin issued for
// this approval; rejecting needs none, since it only refuses.
func (h *handlers) patch(call *auth.Call) result.Result[httpapi.Response] {
	return httpapi.Decode[patchBody](call.Request).
		Then(parseDecision).
		Then(func(choice decision) (httpapi.Response, error) {
			if choice.credential == nil {
				return h.reject(call).Get()
			}

			return h.approve(call, *choice.credential).Get()
		})
}

// decision is a parsed body: a credential to approve with, or none to reject.
type decision struct {
	credential *credentialBody
}

func parseDecision(body patchBody) (decision, error) {
	switch {
	case body.Approved == nil:
		return decision{}, refusal(CodeMissingApproved, "approved is required")
	case *body.Approved && body.Credential == nil:
		return decision{}, refusal(CodeInvalidDecision, "approving needs the passkey assertion in credential")
	case !*body.Approved && body.Credential != nil:
		return decision{}, refusal(CodeInvalidDecision, "rejecting takes no credential")
	}

	return decision{credential: body.Credential}, nil
}

func refusal(code, description string) *apierr.Error {
	return apierr.New(apierr.BadRequest, code, description)
}

func (h *handlers) reject(call *auth.Call) result.Result[httpapi.Response] {
	err := h.store.RejectApproval(
		call.Request.Context, call.Principal.UserID, call.ID(), h.now(), call.Audit(store.EventApprovalReject))

	return result.Of(Rejected{ID: call.ID().String(), Status: StatusRejected}, decisionError(err)).
		Map(func(out Rejected) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

// decisionError classifies what a decision write reports: an approval that is not the caller's, expired or unknown
// is not found, and one already approved is decided. Anything else is the store's own classified failure.
func decisionError(err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return notFound(err)
	case errors.Is(err, store.ErrApprovalDecided):
		return decided(err)
	default:
		return err
	}
}

// claimed is an assertion that passed every check that needs no stored data.
type claimed struct {
	parsed webauthn.Parsed
}

// bound is a claimed assertion whose challenge is this session's, for this approval and the request it covers.
type bound struct {
	claimed

	approval store.Approval
	hash     input.RequestHash
}

// found is a bound assertion and the passkey it names.
type found struct {
	bound

	credential store.Credential
}

// approve verifies the assertion and approves in one write. Whatever can be refused without the database is refused
// first.
func (h *handlers) approve(call *auth.Call, body credentialBody) result.Result[httpapi.Response] {
	now := h.now()

	return result.Of(call.Config()).
		Then(func(cfg config.Config) (store.Approval, error) {
			return claim(cfg, body).
				Then(func(in claimed) (bound, error) { return h.bind(call, cfg, in, now).Get() }).
				Then(func(in bound) (found, error) { return h.lookup(call, in).Get() }).
				Then(prove).
				Then(func(in proved) (store.Approval, error) { return h.accept(call, in, now) }).
				Get()
		}).
		Then(present).
		Map(func(out Approval) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}

func claim(cfg config.Config, body credentialBody) result.Result[claimed] {
	err := checkEnvelope(body)
	if err != nil {
		return result.Fail[claimed](invalid(err))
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
		return result.Fail[claimed](invalid(err))
	}

	return result.Ok(claimed{parsed: parsed})
}

func checkEnvelope(body credentialBody) error {
	if body.Type != publicKeyCredentialType {
		return fmt.Errorf("%w: %q", errCredentialType, body.Type)
	}

	if len(body.ClientExtensionResults) != 0 {
		return errUnsolicitedExtensions
	}

	return nil
}

// invalid is the one answer to every assertion that does not approve this approval; the cause stays in the log.
func invalid(cause error) error {
	return apierr.Wrap(cause, apierr.Forbidden, CodeInvalidProof, "the passkey response does not approve this request")
}

// storedCredentialInvalid is a 500, not a 403, so a corrupt stored key is not mistaken for a bad signature.
func storedCredentialInvalid(cause error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeStoredCredentialInvalid, "internal error").
		WithCause(fmt.Errorf("stored credential: %w", cause))
}

// bind reads the approval and opens the challenge against what it binds: the approval's own id and request hash and
// the caller's session. An approval that is not the caller's is not found before anything about the proof is judged.
func (h *handlers) bind(call *auth.Call, cfg config.Config, in claimed, now time.Time) result.Result[bound] {
	return h.pending(call, now).
		Then(func(approval store.Approval) (bound, error) {
			hash, err := requestHash(approval)
			if err != nil {
				return bound{}, err
			}

			_, err = challenge.Open(
				cfg.ApprovalKey, in.parsed.Challenge, now, ChallengeTTL, challengeData(call.Principal, call.ID(), hash)...,
			)
			// coverage:ignore: config.Load derives every key at challenge.KeyLen, so this cannot happen
			if errors.Is(err, challenge.ErrKey) {
				return bound{}, apierr.Wrap(err, apierr.Internal, CodeChallengeFailed, "could not verify the approval")
			}

			if err != nil {
				return bound{}, invalid(err)
			}

			return bound{claimed: in, approval: approval, hash: hash}, nil
		})
}

func (h *handlers) lookup(call *auth.Call, in bound) result.Result[found] {
	credential, exists, err := h.store.CredentialByID(call.Request.Context, in.parsed.CredentialID)

	switch {
	case err != nil:
		return result.Fail[found](err)
	case !exists:
		return result.Fail[found](invalid(errUnknownCredential))
	case credential.UserID != call.Principal.UserID:
		return result.Fail[found](invalid(errOtherAccount))
	default:
		return result.Ok(found{bound: in, credential: credential})
	}
}

// proved is a found passkey's valid signature over the bound challenge.
type proved struct {
	found
}

func prove(in found) (proved, error) {
	_, err := in.parsed.Verify(webauthn.Stored{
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

	return proved{found: in}, nil
}

// accept writes the approval. A conflict is a write that could not stand though the approval was pending, which
// is a proof that no longer holds.
func (h *handlers) accept(call *auth.Call, in proved, now time.Time) (store.Approval, error) {
	hash := sha256.Sum256(in.parsed.Challenge)

	approved, err := h.store.ApproveApproval(call.Request.Context, store.Approve{
		UserID: call.Principal.UserID, ID: call.ID(), RequestHash: in.hash,
		ChallengeHash: hash[:], CredentialRowID: in.credential.ID, At: now,
		Audit: call.Audit(store.EventApprovalApprove),
	})
	if errors.Is(err, store.ErrConflict) {
		return store.Approval{}, invalid(fmt.Errorf("%w: %w", errNoLongerApprovable, err))
	}

	return approved, decisionError(err)
}
