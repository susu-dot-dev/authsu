// Package stepup implements the API an approval's owner uses to read an approval of their own and to decide it:
// approve it with a passkey, or reject it. An approval is created by the request that needs it, not here. See
// docs/approval_design.md.
package stepup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The routes.
const (
	// PathItem is an approval: read it, or decide it.
	PathItem = "/api/approval/{id}"
	// PathBegin starts the passkey ceremony that approves it.
	PathBegin = PathItem + "/begin"
)

const (
	// ChallengeTTL is how long a begin response stays valid, and the timeout sent in the request options.
	ChallengeTTL = 5 * time.Minute

	// MaxBeginBody caps the begin request body, which is not read.
	MaxBeginBody = 1 << 10

	// MaxItemBody caps the body of a decision: an assertion's members at their limits, with room for JSON syntax.
	MaxItemBody = 16 << 10
)

// Error codes of the approval routes. They are stable: clients may match on them.
const (
	// CodeNotFound is one answer to an approval that is unknown, expired, or not the caller's.
	CodeNotFound = "approval_not_found"
	// CodeDecided is an approval that is already approved, so it cannot be decided again.
	CodeDecided = "approval_decided"
	// CodeInvalidProof is one answer to every passkey assertion that does not approve this approval.
	CodeInvalidProof = "invalid_approval_proof"
	// CodeMissingApproved is a decision without approved.
	CodeMissingApproved = "missing_approved"
	// CodeInvalidDecision is an approve without a credential, or a reject with one.
	CodeInvalidDecision = "invalid_decision"
	// CodeChallengeFailed is a begin that could not read entropy.
	CodeChallengeFailed = "approval_challenge_failed"
	// CodeStoredCredentialInvalid is a stored passkey whose public key does not parse: the service's failure.
	CodeStoredCredentialInvalid = "stored_credential_invalid" //nolint:gosec // an error code, not a credential
	// CodeStoredApprovalInvalid is a stored approval whose details are not what the parsers accept.
	CodeStoredApprovalInvalid = "stored_approval_invalid"
)

// Status is where an approval stands. An expired approval is not found, so it has no status.
type Status string

// Statuses.
const (
	// StatusPending is waiting for its owner.
	StatusPending Status = "pending"
	// StatusApproved is approved and not yet expired.
	StatusApproved Status = "approved"
	// StatusRejected is the answer to a rejection, which leaves nothing to read.
	StatusRejected Status = "rejected"
)

// Store is the part of the store the approval routes use. *store.Store satisfies it.
type Store interface {
	// GetApproval returns the unexpired approval of the owner, or store.ErrNotFound.
	GetApproval(ctx context.Context, userID string, id input.ID, now time.Time) (store.Approval, error)

	// CredentialByID finds the passkey a credential id names, and reports false when there is none or its account
	// is revoked.
	CredentialByID(ctx context.Context, credentialID []byte) (store.Credential, bool, error)

	// ApproveApproval approves a pending approval in one write. It reports store.ErrNotFound, store.ErrApprovalDecided
	// and store.ErrConflict.
	ApproveApproval(ctx context.Context, in store.Approve) (store.Approval, error)

	// RejectApproval deletes a pending approval. It reports store.ErrNotFound and store.ErrApprovalDecided.
	RejectApproval(ctx context.Context, userID string, id input.ID, now time.Time, audit store.Audit) error
}

// Deps are the collaborators of the routes. All are required.
type Deps struct {
	// Store reads and writes the database.
	Store Store
	// Now is the clock.
	Now func() time.Time
	// Entropy is where a challenge's nonce comes from.
	Entropy io.Reader
}

type handlers struct {
	store   Store
	now     func() time.Time
	entropy io.Reader
}

// Routes returns the approval routes. Every route is for the owner's own passkey session, whoever the owner is:
// what an approval needs of its owner is stored on the approval, and the write that decides or uses it checks that
// the owner still holds it. It panics when a dependency is missing.
func Routes(deps Deps) []auth.Route {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Now": deps.Now == nil, "Entropy": deps.Entropy == nil,
	} {
		if missing {
			panic("approvals: Deps." + name + " is required")
		}
	}

	handle := &handlers{store: deps.Store, now: deps.Now, entropy: deps.Entropy}
	access := auth.Open().Sessions().WithoutAgents()

	return []auth.Route{
		{
			Method: http.MethodGet, Path: PathItem, MaxBody: MaxItemBody, Credential: auth.Authenticated, Access: access,
			Handle: handle.get,
		},
		{
			Method: http.MethodPatch, Path: PathItem, MaxBody: MaxItemBody, Credential: auth.Authenticated, Access: access,
			Handle: handle.patch,
		},
		{
			Method: http.MethodPost, Path: PathBegin, MaxBody: MaxBeginBody, Credential: auth.Authenticated, Access: access,
			Handle: handle.begin,
		},
	}
}

// Approval is an approval as its owner reads it: what the server stored of what it covers, and nothing the
// requester can influence beyond the stored description and the key it asked to be sealed to.
type Approval struct {
	ID     string `json:"id"`
	Route  string `json:"route"`
	Status Status `json:"status"`
	// Level is the standing the owner must hold for the request to be allowed, and Target what it acts on.
	Level  string `json:"level"`
	Target Target `json:"target"`
	// Details is the server's own description of the request, a JSON object.
	Details json.RawMessage `json:"details"`
	// Requester is the credential that asked and what the connection showed of it.
	Requester Requester `json:"requester"`
	// Approver is what the connection showed of the approval; absent while pending.
	Approver *Approver `json:"approver,omitempty"`
	// PublicKey is the recipient the requester asked a later secret to be sealed to, as the client sent it; absent
	// when the approval has none.
	PublicKey string `json:"publicKey,omitempty"`
	// CreatedAt, ExpiresAt and ApprovedAt are Unix seconds. ExpiresAt ends the current state.
	CreatedAt  int64  `json:"createdAt"`
	ExpiresAt  int64  `json:"expiresAt"`
	ApprovedAt *int64 `json:"approvedAt,omitempty"`
}

// Target is what a request acts on: a kind, and the id of the one thing when the kind names one.
type Target struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
}

// Requester is who asked for an approval.
type Requester struct {
	CredentialKind string `json:"credentialKind"`
	CredentialID   string `json:"credentialId"`
	AgentID        string `json:"agentId,omitempty"`
	IP             string `json:"ip,omitempty"`
	UserAgent      string `json:"userAgent,omitempty"`
	Country        string `json:"country,omitempty"`
}

// Approver is where an approval was made from.
type Approver struct {
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
	Country   string `json:"country,omitempty"`
}

// parsedFields are the stored values of an approval that are parsed again before they are shown.
type parsedFields struct {
	details input.ApprovalDetails
	key     string
	level   input.ApprovalLevel
	target  input.ApprovalTarget
}

// present is the client's view of a stored approval. What is stored is parsed again, because the database is not
// the code.
func present(stored store.Approval) (Approval, error) {
	fields, err := parseStored(stored)
	if err != nil {
		return Approval{}, err
	}

	out := Approval{
		ID: stored.ID, Route: stored.Route, Status: StatusPending, Level: fields.level.String(),
		Target:  Target{Kind: fields.target.Kind(), ID: fields.target.ID()},
		Details: json.RawMessage(fields.details.String()),
		Requester: Requester{
			CredentialKind: stored.RequesterKind, CredentialID: stored.RequesterSecretID, AgentID: stored.RequesterAgentID,
			IP: stored.RequesterIP, UserAgent: stored.RequesterUserAgent, Country: stored.RequesterCountry,
		},
		Approver:  nil,
		PublicKey: fields.key,
		CreatedAt: stored.CreatedAt, ExpiresAt: stored.ExpiresAt, ApprovedAt: stored.ApprovedAt,
	}

	if stored.ApprovedAt != nil {
		out.Status = StatusApproved
		out.Approver = &Approver{
			IP: stored.ApproverIP, UserAgent: stored.ApproverUserAgent, Country: stored.ApproverCountry,
		}
	}

	return out, nil
}

// parseStored parses the stored details, sealing key, level and target, which must be a valid pair, and gives any
// refusal as the service's own failure.
func parseStored(stored store.Approval) (parsedFields, error) {
	//nolint:wrapcheck // every error in the chain is classified as the service's own failure by MapErr
	return result.Of(input.ParseApprovalDetails(stored.Details)).
		Map(func(details input.ApprovalDetails) parsedFields { return parsedFields{details: details} }).
		Then(func(fields parsedFields) (parsedFields, error) {
			return result.Of(presentKey(stored.SealingKey)).
				Map(func(key string) parsedFields { fields.key = key; return fields }).
				Get()
		}).
		Then(func(fields parsedFields) (parsedFields, error) {
			return result.Of(input.ParseApprovalLevel(stored.Level)).
				Map(func(level input.ApprovalLevel) parsedFields { fields.level = level; return fields }).
				Get()
		}).
		Then(func(fields parsedFields) (parsedFields, error) {
			return result.Of(input.ParseApprovalTarget(stored.TargetKind, stored.TargetID)).
				Check(func(target input.ApprovalTarget) error { return input.CheckApprovalScope(fields.level, target) }).
				Map(func(target input.ApprovalTarget) parsedFields { fields.target = target; return fields }).
				Get()
		}).
		MapErr(func(cause error) error { return storedInvalid(cause) }).
		Get()
}

// presentKey is the stored sealing key as the client sent it, parsed again because the database is not the code;
// "" when there is none.
func presentKey(raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}

	key, err := input.ParsePublicKey(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		return "", err //nolint:wrapcheck // classified by the caller as the service's own failure
	}

	return key.String(), nil
}

// stored is the caller's own unexpired approval. An unknown id, an expired approval and another account's are one
// answer.
func (h *handlers) stored(call *auth.Call, now time.Time) result.Result[store.Approval] {
	approval, err := h.store.GetApproval(call.Request.Context, call.Principal.UserID, call.ID(), now)

	return result.Of(approval, notFound(err))
}

// requestHash parses the stored hash again, because the database is not the code.
func requestHash(approval store.Approval) (input.RequestHash, error) {
	hash, err := input.ParseRequestHash(approval.RequestHash)
	if err != nil {
		return input.RequestHash{}, storedInvalid(err)
	}

	return hash, nil
}

// storedInvalid is a stored approval that is not what the parsers accept: the service's failure, never sent.
func storedInvalid(cause error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeStoredApprovalInvalid, "internal error").WithCause(cause)
}

func notFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return noSuchApproval(err)
	}

	return err
}

func noSuchApproval(cause error) *apierr.Error {
	return apierr.New(apierr.NotFound, CodeNotFound, "no such approval").WithCause(cause)
}

// get answers GET /api/approval/{id}. It writes nothing.
func (h *handlers) get(call *auth.Call) result.Result[httpapi.Response] {
	return h.stored(call, h.now()).
		Then(present).
		Map(func(out Approval) httpapi.Response { return httpapi.JSON(http.StatusOK, out) })
}
