package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// CodeApprovalNeeded is a request that needs an administrator's approval it does not yet have. Its data carries
// the approval's id, which the administrator decides with the approval page.
const CodeApprovalNeeded = "approval_needed"

// CodeApprovalUnavailable is an approval that could not be asked for or used: the service's failure, never the
// caller's.
const CodeApprovalUnavailable = "approval_unavailable"

// codeApprovalMisdeclared is a route whose approval the service itself wrote wrongly.
const codeApprovalMisdeclared = "approval_misdeclared"

// Approvals is the part of the store the approval gate uses. *store.Store satisfies it.
type Approvals interface {
	// MatchApproval finds the administrator's unexpired approval of exactly the request hash.
	MatchApproval(
		ctx context.Context, userID string, hash input.RequestHash, now time.Time,
	) (store.ApprovalMatch, bool, error)

	// RedeemApproval uses an approved approval up and reports whether it was there to use.
	RedeemApproval(ctx context.Context, redeem store.Redeem) (bool, error)

	// CreateApproval stores a pending approval. It reports store.ErrConflict when the administrator may not have
	// another.
	CreateApproval(ctx context.Context, approval store.NewApproval) error
}

// StepUpDeps are what the approval gate needs. All are required.
type StepUpDeps struct {
	// Approvals finds, redeems and creates approvals.
	Approvals Approvals
	// NewID returns a fresh UUIDv7 in canonical text form, for a new approval.
	NewID func() string
}

// stepUps is what the router needs to gate a route.
type stepUps struct {
	approvals Approvals
	newID     func() string
	now       func() time.Time
}

// Subject is what an approval covers: a struct a route builds from what it parsed, holding the action, what it
// acts on and the new values. It is encoded once, so the bytes the consent page shows are the bytes that are hashed.
type Subject any

// Gate is a route's handler that runs only with an administrator's approval of exactly the request it parsed.
// Build it with WithApproval and declare it as the route's Approved; an ordinary Handle cannot be gated.
type Gate struct {
	run func(call *Call, pattern string, gate stepUps) result.Result[httpapi.Response]
}

// WithApproval builds a Gate. parse reads the request into the value handle needs and the Subject the approval
// covers; a refusal by parse is the client's and reveals nothing but syntax. After the credential and access
// checks and parse, the request's subject is matched to the administrator's approval, which is used up before
// handle runs with the parsed value; without an approval the caller is told which to ask for.
func WithApproval[T any](
	parse func(*Call) (T, Subject, error), handle func(*Call, T) result.Result[httpapi.Response],
) *Gate {
	return &Gate{run: func(call *Call, pattern string, gate stepUps) result.Result[httpapi.Response] {
		return result.Of(parseRequest(parse, call)).
			Check(func(p parsedRequest[T]) error { return gate.require(call, pattern, p.subject) }).
			Then(func(p parsedRequest[T]) (httpapi.Response, error) { return handle(call, p.value).Get() })
	}}
}

// parsedRequest is what a gated route's parse returned: the value its handler needs and the subject to approve.
type parsedRequest[T any] struct {
	value   T
	subject Subject
}

func parseRequest[T any](parse func(*Call) (T, Subject, error), call *Call) (parsedRequest[T], error) {
	value, subject, err := parse(call)

	return parsedRequest[T]{value: value, subject: subject}, err
}

// request is a gated request ready to be matched: the route and details as the approval stores them, and their hash.
type request struct {
	route   input.ApprovalRoute
	details input.ApprovalDetails
	hash    input.RequestHash
}

// prepare writes the request's route and details from the subject, once, and hashes exactly those bytes. A refusal
// is the service's defect, never the client's: the pattern is the route's declaration and the subject its own value.
func prepare(call *Call, pattern string, subject Subject) result.Result[request] {
	return result.Of(input.ParseApprovalRoute(pattern)).
		Then(func(route input.ApprovalRoute) (request, error) {
			return result.Of(encode(subject)).
				Then(input.ParseApprovalDetails).
				Map(func(details input.ApprovalDetails) request {
					return request{
						route: route, details: details, hash: input.HashRequest(call.Principal.UserID, route, details),
					}
				}).Get()
		}).
		MapErr(func(cause error) error { return approvalDefect(cause) })
}

// require returns nil once the approval of the subject has been used up, and else the failure to answer with.
func (g stepUps) require(call *Call, pattern string, subject Subject) error {
	req, err := prepare(call, pattern, subject).Get()
	if err != nil {
		return err //nolint:wrapcheck // classified by prepare as the service's defect
	}

	now := g.now()

	match, found, err := g.approvals.MatchApproval(call.Request.Context, call.Principal.UserID, req.hash, now)
	if err != nil {
		return unavailableApproval(err)
	}

	if found && match.Approved {
		found, err = g.redeem(call, match.ID, req.hash, now)
		if err != nil {
			return err
		}

		if found {
			return nil
		}

		// Used by another request, expired or demoted since the match: the same as having none.
		match.ID = ""
	}

	return g.needed(call, req, match.ID, now)
}

// redeem uses the approval up and records on the call which approval authorised it. It reports false when the
// approval was no longer there.
func (g stepUps) redeem(call *Call, id string, hash input.RequestHash, now time.Time) (bool, error) {
	spent, err := g.approvals.RedeemApproval(call.Request.Context, store.Redeem{
		ID: id, UserID: call.Principal.UserID, RequestHash: hash, At: now, Audit: call.Audit(store.EventApprovalUse),
	})
	if err != nil {
		return false, unavailableApproval(err)
	}

	if spent {
		call.approvalID = id
	}

	return spent, nil
}

// needed is the 403 that names the approval to decide: the pending one found, or a new one stored for the request.
func (g stepUps) needed(call *Call, req request, pending string, now time.Time) error {
	id := pending

	if id == "" {
		var err error

		id, err = g.ask(call, req, now)
		if err != nil {
			return err
		}
	}

	failure := apierr.New(apierr.Forbidden, CodeApprovalNeeded, "an administrator's approval is needed")

	return failure.WithData(map[string]string{"approvalId": id}) //nolint:wrapcheck // the classified refusal itself
}

// ask stores a pending approval of the request and returns its id. A pending approval of the same request is found
// by the match before this runs, so a retry before the decision makes no duplicate.
func (g stepUps) ask(call *Call, req request, now time.Time) (string, error) {
	id := g.newID()

	err := g.approvals.CreateApproval(call.Request.Context, store.NewApproval{
		ID: id, UserID: call.Principal.UserID, Route: req.route, RequestHash: req.hash, Details: req.details,
		SealingKey: input.PublicKey{}, CreatedAt: now, Audit: call.Audit(store.EventApprovalCreate).Target(id),
	})
	if err != nil {
		return "", unavailableApproval(err)
	}

	return id, nil
}

// encode is the canonical JSON of the subject: the one rendering that is shown and hashed.
func encode(subject Subject) (string, error) {
	var out bytes.Buffer

	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)

	err := encoder.Encode(subject)
	if err != nil {
		return "", err //nolint:wrapcheck // classified by the caller as the service's defect
	}

	return string(bytes.TrimSuffix(out.Bytes(), []byte("\n"))), nil
}

// approvalDefect classifies a refusal of a value the server wrote itself as the service's failure, not a 400.
func approvalDefect(cause error) *apierr.Error {
	return apierr.New(apierr.Internal, codeApprovalMisdeclared, "internal error").WithCause(cause)
}

// unavailableApproval is a failure to read or write approvals. The administrator did nothing wrong, so it is a
// 503, and a full table is one too: a stolen key filling it must not look like a refusal of the request.
func unavailableApproval(cause error) error {
	return apierr.Wrap(cause, apierr.Unavailable, CodeApprovalUnavailable, "approvals are temporarily unavailable")
}
