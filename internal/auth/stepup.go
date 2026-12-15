package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// CodeApprovalNeeded is a request that needs its owner's approval it does not yet have. Its data carries the
// approval's id, which the owner decides with the approval page.
const CodeApprovalNeeded = "approval_needed"

// CodeApprovalUnavailable is an approval that could not be asked for or used: the service's failure, never the
// caller's.
const CodeApprovalUnavailable = "approval_unavailable"

// codeApprovalMisdeclared is a route whose approval the service itself wrote wrongly.
const codeApprovalMisdeclared = "approval_misdeclared"

// Approvals is the part of the store the approval gate uses. *store.Store satisfies it.
type Approvals interface {
	// MatchApproval finds the account's unexpired approval of exactly the request hash.
	MatchApproval(
		ctx context.Context, userID string, hash input.RequestHash, now time.Time,
	) (store.ApprovalMatch, bool, error)

	// RedeemApproval uses an approved approval up and reports whether it was there to use.
	RedeemApproval(ctx context.Context, redeem store.Redeem) (bool, error)

	// CreateApproval stores a pending approval. It reports store.ErrAccountRevoked, store.ErrApprovalStanding
	// and store.ErrApprovalLimit.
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

// Level is the standing an approval's owner must hold, declared by the route that asks for it: the owner's own
// account, an administrator of the organization the request acts in, or a platform administrator. It is bound into
// the request, so an approval given at one level never covers a request at another.
type Level struct{ v input.ApprovalLevel }

// LevelUser is an unrevoked account acting on its own things.
func LevelUser() Level { return levelOf(input.ApprovalLevelUser) }

// LevelOrgAdmin is an account that administers the organization the request acts in, by that standing alone.
func LevelOrgAdmin() Level { return levelOf(input.ApprovalLevelOrgAdmin) }

// LevelPlatformAdmin is a platform administrator.
func LevelPlatformAdmin() Level { return levelOf(input.ApprovalLevelPlatformAdmin) }

func levelOf(name string) Level {
	level, err := input.ParseApprovalLevel(name)
	// coverage:ignore: the three callers pass the level names the parser accepts
	if err != nil {
		panic("auth: approval level: " + err.Error())
	}

	return Level{v: level}
}

// Target is what a gated request acts on, built by the route from what it parsed. The constructors are the only
// way to make one, so a route names its target by kind and cannot invent a kind.
type Target struct{ kind, id string }

// NoTarget is a request that acts only on the owner's own account and names nothing.
func NoTarget() Target { return Target{kind: input.ApprovalTargetNone, id: ""} }

// PlatformTarget is a request on the platform as a whole, naming nothing.
func PlatformTarget() Target { return Target{kind: input.ApprovalTargetPlatform, id: ""} }

// KeyTarget is one of the owner's own API keys.
func KeyTarget(id input.ID) Target { return Target{kind: input.ApprovalTargetKey, id: id.String()} }

// AgentTarget is one of the owner's own agents.
func AgentTarget(id input.ID) Target { return Target{kind: input.ApprovalTargetAgent, id: id.String()} }

// MemberTarget is an account that belongs to an organization the owner administers.
func MemberTarget(id input.ID) Target {
	return Target{kind: input.ApprovalTargetMember, id: id.String()}
}

// OrgTarget is an organization or sandbox the owner administers.
func OrgTarget(id input.ID) Target { return Target{kind: input.ApprovalTargetOrg, id: id.String()} }

// Subject is what an approval covers: a struct a route builds from what it parsed, holding the action, what it
// acts on and the new values. It is encoded once, so the bytes the consent page shows are the bytes that are hashed.
type Subject any

// Gate is a route's handler that runs only with the owner's approval of exactly the request it parsed. Build it
// with WithApproval and declare it as the route's Approved.
type Gate struct {
	level Level
	// exempt are the callers the route does not ask: it is the route's own declaration, so reading the route table
	// says who is confirmed and who is not.
	exempt []Exemption
	run    func(call *Call, pattern string, level Level, gate stepUps, skip bool) result.Result[httpapi.Response]
}

// Exemption is a kind of caller a gate does not ask for an approval. It never widens what the caller may do: the
// route's access and every bound on what a credential issues apply to an exempt caller as to any other.
type Exemption func(Principal) bool

// Sessions exempts the person at a passkey session, with no agent acting. A person needs no confirmation to act on
// their own things; the credentials they hand to software are the ones that are asked.
func Sessions(who Principal) bool { return who.Kind == KindSession && who.AgentID == "" }

// FirstParty exempts the trusted app acting for the person using it. Like Sessions it skips the confirmation and
// nothing else: the route's access and every bound on what a credential may issue still apply.
func FirstParty(who Principal) bool { return who.FirstParty }

// Except returns a copy of g that does not ask callers any of the exemptions admits. A gate with none asks everyone.
func (g *Gate) Except(exemptions ...Exemption) *Gate {
	copied := *g
	copied.exempt = append(slices.Clone(g.exempt), exemptions...)

	return &copied
}

// Level is the name of the standing the route's approval needs, for a test or a client that describes the route.
func (g *Gate) Level() string { return g.level.v.String() }

// SessionExempt is whether the gate does not ask the person at a passkey session, for a test that describes the route.
func (g *Gate) SessionExempt() bool { return g.exempts(Principal{Kind: KindSession, AgentID: ""}) }

// FirstPartyExempt is whether the gate does not ask the trusted app, for a test that describes the route.
func (g *Gate) FirstPartyExempt() bool {
	return g.exempts(Principal{Kind: KindOAuthAccess, AgentID: "", FirstParty: true})
}

// exempts reports whether the gate does not ask who.
func (g *Gate) exempts(who Principal) bool {
	return slices.ContainsFunc(g.exempt, func(exempt Exemption) bool { return exempt(who) })
}

// Asked is what a gated route's parse returns besides the value its handler needs: the subject the approval
// covers and the target the request acts on.
type Asked struct {
	Subject Subject
	Target  Target
}

// WithApproval builds a Gate at the level. parse reads the request into the value handle needs and what the
// approval covers; refuse gives the route's own refusal for an owner without standing over the target.
func WithApproval[T any](
	level Level,
	parse func(*Call) (T, Asked, error),
	refuse func(error) error,
	handle func(*Call, T) result.Result[httpapi.Response],
) *Gate {
	return &Gate{level: level, exempt: nil, run: func(
		call *Call, pattern string, level Level, gate stepUps, skip bool,
	) result.Result[httpapi.Response] {
		return result.Of(parseRequest(parse, call)).
			Check(func(p parsedRequest[T]) error {
				if skip {
					return nil
				}

				return gate.require(call, pattern, level, p.asked, refuse)
			}).
			Then(func(p parsedRequest[T]) (httpapi.Response, error) { return handle(call, p.value).Get() })
	}}
}

// parsedRequest is what a gated route's parse returned: the value its handler needs, and what to approve.
type parsedRequest[T any] struct {
	value T
	asked Asked
}

func parseRequest[T any](parse func(*Call) (T, Asked, error), call *Call) (parsedRequest[T], error) {
	value, asked, err := parse(call)

	return parsedRequest[T]{value: value, asked: asked}, err
}

// request is a gated request ready to be matched: the route, level, target and details as the approval stores
// them, and their hash.
type request struct {
	route   input.ApprovalRoute
	level   input.ApprovalLevel
	target  input.ApprovalTarget
	details input.ApprovalDetails
	hash    input.RequestHash
}

// prepare hashes the request's route, level, target and the subject's details, which are written once. A refusal
// is the service's defect, never the client's.
func prepare(call *Call, pattern string, level Level, asked Asked) result.Result[request] {
	return result.Of(input.ParseApprovalRoute(pattern)).
		Then(func(route input.ApprovalRoute) (request, error) {
			return result.Of(input.ParseApprovalTarget(asked.Target.kind, asked.Target.id)).
				Check(func(target input.ApprovalTarget) error { return input.CheckApprovalScope(level.v, target) }).
				Then(func(target input.ApprovalTarget) (request, error) {
					return result.Of(encode(asked.Subject)).
						Then(input.ParseApprovalDetails).
						Map(func(details input.ApprovalDetails) request {
							return request{
								route: route, level: level.v, target: target, details: details,
								hash: input.HashRequest(
									call.Principal.UserID, call.Principal.SecretID, level.v, target, route, details),
							}
						}).Get()
				}).Get()
		}).
		MapErr(func(cause error) error { return approvalDefect(cause) })
}

// require returns nil once the approval of the request has been used up, and else the failure to answer with.
func (g stepUps) require(
	call *Call, pattern string, level Level, asked Asked, refuse func(error) error,
) error {
	req, err := prepare(call, pattern, level, asked).Get()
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

	return g.needed(call, req, match.ID, now, refuse)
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
func (g stepUps) needed(call *Call, req request, pending string, now time.Time, refuse func(error) error) error {
	id := pending

	if id == "" {
		var err error

		id, err = g.ask(call, req, now, refuse)
		if err != nil {
			return err
		}
	}

	failure := apierr.New(apierr.Forbidden, CodeApprovalNeeded, "an approval is needed")

	return failure.WithData(map[string]string{"approvalId": id}) //nolint:wrapcheck // the classified refusal itself
}

// ask stores a pending approval of the request and returns its id. An owner without the level over the target is
// refused with the route's own answer and nothing is stored.
func (g stepUps) ask(call *Call, req request, now time.Time, refuse func(error) error) (string, error) {
	id := g.newID()

	err := g.approvals.CreateApproval(call.Request.Context, store.NewApproval{
		ID: id, UserID: call.Principal.UserID, Route: req.route, RequestHash: req.hash, Details: req.details,
		Level: req.level, Target: req.target, SealingKey: input.PublicKey{}, CreatedAt: now,
		Audit: call.Audit(store.EventApprovalCreate).Target(id),
	})

	switch {
	case err == nil:
		return id, nil
	case errors.Is(err, store.ErrAccountRevoked):
		return "", Unauthenticated(err)
	case errors.Is(err, store.ErrApprovalStanding), errors.Is(err, store.ErrApprovalTargetHidden):
		return "", refuse(err)
	default:
		return "", unavailableApproval(err)
	}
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

// unavailableApproval is a failure to read or write approvals. The caller did nothing wrong, so it is a 503, and a
// full table is one too: a stolen key filling it must not look like a refusal of the request.
func unavailableApproval(cause error) error {
	return apierr.Wrap(cause, apierr.Unavailable, CodeApprovalUnavailable, "approvals are temporarily unavailable")
}

// RefuseNotAdmin is the refusal of a platform-level route whose owner no longer holds the standing it asked at: the
// access check already judged the role, so what the store reports here is the role lost between the check and the
// ask, and it is answered as the access check answers it.
func RefuseNotAdmin(error) error { return forbidden("administrator access is required") }
