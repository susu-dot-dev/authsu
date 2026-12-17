package scim

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/susu-dot-dev/authsu/internal/scimwire"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	// backoffFactor is how many times longer each failure waits than the one before.
	backoffFactor = 2

	// maxDoublings stops the loop growing long for a row with many failures; the cap is reached far sooner.
	maxDoublings = 20

	// maxJitter is the most a wait is lengthened by, as a share of it.
	maxJitter = 0.25
)

// waitForDependencies is how long a row waits when what it needs is not on the receiver yet: it is not a failure
// and does not count as an attempt.
const waitForDependencies = 15 * time.Second

// step is what sending a row came to: the receiver's answer, the id it gave, or why the row must wait.
type step struct {
	response scimwire.Response
	remoteID string
	// waiting means a dependency is not on the receiver yet.
	waiting string
}

// send sends one claimed row and records the outcome. It returns an error only when the outbox itself fails: a
// receiver's refusal is recorded on the row.
func (j Jobs) send(ctx context.Context, to target, claim store.SCIMClaim) error {
	var (
		done step
		err  error
	)

	switch {
	case claim.Deleted:
		return j.sendDeletion(ctx, to, claim)
	case claim.Kind == store.SCIMUser:
		done, err = j.sendUser(ctx, to, claim)
	case claim.Kind == store.SCIMGroup:
		done, err = j.sendGroup(ctx, to, claim)
	default:
		done, err = j.sendAgent(ctx, to, claim)
	}

	if err != nil {
		return err
	}

	return j.settle(ctx, to, claim, done)
}

// sendUser sends the user as it is now. A user that no longer exists has nothing to send, and is done.
func (j Jobs) sendUser(ctx context.Context, to target, claim store.SCIMClaim) (step, error) {
	user, ok, err := j.deps.Store.SCIMUser(ctx, claim.EntityID)
	if err != nil || !ok {
		return nothingToSend(), wrapRead(err)
	}

	var emails []scimwire.Email
	if user.Email != "" {
		emails = []scimwire.Email{{Value: user.Email, Primary: true}}
	}

	return j.upsert(ctx, to, claim, scimwire.NewUser(user.ID, user.ID, user.Name, emails, !user.Revoked)), nil
}

// sendGroup sends the organization as it is now, once every member has been created on the receiver.
func (j Jobs) sendGroup(ctx context.Context, to target, claim store.SCIMClaim) (step, error) {
	group, ok, err := j.deps.Store.SCIMGroup(ctx, claim.EntityID, to.id)
	if err != nil || !ok {
		return nothingToSend(), wrapRead(err)
	}

	members := make([]scimwire.Member, 0, len(group.Members))
	admins := make([]string, 0, len(group.Members))

	for _, member := range group.Members {
		if member.RemoteID == "" {
			return step{waiting: "member " + member.UserID}, nil
		}

		members = append(members, scimwire.Member{Value: member.RemoteID, Type: "User", Display: member.Name})

		if member.Admin {
			admins = append(admins, member.RemoteID)
		}
	}

	extension := scimwire.GroupExtension{Kind: groupKind(group.Kind), Admins: admins}
	if group.Expires != nil {
		extension.ExpiresAt = time.Unix(*group.Expires, 0).UTC().Format(time.RFC3339)
	}

	return j.upsert(ctx, to, claim, scimwire.NewGroup(group.ID, group.Name, members, extension)), nil
}

func groupKind(kind string) string {
	if kind == store.OrgKindSandbox {
		return scimwire.KindSandbox
	}

	return scimwire.KindStandard
}

// sendAgent sends the agent as it is now, once its owner has been created on the receiver.
func (j Jobs) sendAgent(ctx context.Context, to target, claim store.SCIMClaim) (step, error) {
	agent, ok, err := j.deps.Store.SCIMAgent(ctx, claim.EntityID, to.id)
	if err != nil || !ok {
		return nothingToSend(), wrapRead(err)
	}

	if agent.OwnerRemoteID == "" {
		return step{waiting: "owner " + agent.Owner}, nil
	}

	return j.upsert(ctx, to, claim,
		scimwire.NewAgent(agent.ID, agent.Name, agent.OwnerRemoteID, agent.Labels, !agent.Revoked)), nil
}

// nothingToSend is the step for an entity the database no longer has: it is done, because there is nothing to say.
// A deleted entity is told by its own deleted row.
func nothingToSend() step {
	return step{response: scimwire.Response{Outcome: scimwire.OK}, remoteID: "", waiting: ""}
}

func wrapRead(err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("read scim entity: %w", err)
}

// upsert creates the resource on the receiver or replaces it. A resource the receiver does not know is looked up
// by its external id before it is created, so a create whose answer was lost is adopted and not repeated, and a
// replace of a resource the receiver has lost creates it again.
func (j Jobs) upsert(ctx context.Context, to target, claim store.SCIMClaim, resource scimwire.Resource) step {
	if claim.RemoteID != "" {
		response := j.deps.Client.Replace(ctx, to.base, to.bearer, claim.RemoteID, resource)
		if response.Outcome != scimwire.Gone {
			return step{response: response, remoteID: claim.RemoteID}
		}
	}

	return j.create(ctx, to, claim, resource)
}

// create finds the resource by its external id and adopts it, or creates it; a conflict on the create is adopted
// the same way.
func (j Jobs) create(ctx context.Context, to target, claim store.SCIMClaim, resource scimwire.Resource) step {
	found := j.deps.Client.FindByExternalID(ctx, to.base, to.bearer, resource.Kind(), claim.EntityID)
	if found.Outcome != scimwire.OK {
		return step{response: found}
	}

	if found.ID != "" {
		return j.adopt(ctx, to, resource, found.ID)
	}

	created := j.deps.Client.Create(ctx, to.base, to.bearer, resource)

	switch {
	case created.Outcome == scimwire.Conflict:
		return j.adoptConflict(ctx, to, claim, resource)
	case created.Outcome == scimwire.Created && created.ID == "":
		return j.adoptCreated(ctx, to, claim, resource, created)
	default:
		return step{response: created, remoteID: created.ID}
	}
}

// adopt replaces a resource the receiver already holds, so it is as the database has it.
func (j Jobs) adopt(ctx context.Context, to target, resource scimwire.Resource, id string) step {
	return step{response: j.deps.Client.Replace(ctx, to.base, to.bearer, id, resource), remoteID: id}
}

// adoptConflict finds the resource a create collided with and replaces it.
func (j Jobs) adoptConflict(ctx context.Context, to target, claim store.SCIMClaim, resource scimwire.Resource) step {
	found := j.deps.Client.FindByExternalID(ctx, to.base, to.bearer, resource.Kind(), claim.EntityID)

	switch {
	case found.Outcome != scimwire.OK:
		return step{response: found}
	case found.ID == "":
		return step{response: scimwire.Response{
			Outcome: scimwire.Retry, Status: found.Status, Err: errConflictNotFound,
		}}
	default:
		return j.adopt(ctx, to, resource, found.ID)
	}
}

// adoptCreated finds the id of a resource the receiver created without saying what it is.
func (j Jobs) adoptCreated(
	ctx context.Context, to target, claim store.SCIMClaim, resource scimwire.Resource, created scimwire.Response,
) step {
	found := j.deps.Client.FindByExternalID(ctx, to.base, to.bearer, resource.Kind(), claim.EntityID)

	switch {
	case found.Outcome != scimwire.OK:
		// The resource exists and cannot be found yet: try again, without creating it twice.
		return step{response: scimwire.Response{Outcome: scimwire.Retry, Status: created.Status, Err: found.Err}}
	case found.ID == "":
		return step{response: scimwire.Response{
			Outcome: scimwire.Retry, Status: created.Status, Err: errCreatedNotFound,
		}}
	default:
		return step{response: created, remoteID: found.ID}
	}
}

// sendDeletion tells the receiver to delete a resource. One the receiver never had is simply forgotten, and one it
// has already lost is deleted too.
func (j Jobs) sendDeletion(ctx context.Context, to target, claim store.SCIMClaim) error {
	if claim.RemoteID == "" {
		_, err := j.deps.Store.DropSCIM(ctx, to.id, claim)

		return wrapWrite(err)
	}

	response := j.deps.Client.Delete(ctx, to.base, to.bearer, kindOf(claim.Kind), claim.RemoteID)
	if response.Outcome != scimwire.OK && response.Outcome != scimwire.Gone {
		return j.fail(ctx, to, claim, response)
	}

	_, err := j.deps.Store.FinishDeletedSCIM(ctx, to.id, claim)

	return wrapWrite(err)
}

func kindOf(kind string) scimwire.Kind {
	switch kind {
	case store.SCIMUser:
		return scimwire.Users
	case store.SCIMGroup:
		return scimwire.Groups
	default:
		return scimwire.Agents
	}
}

func wrapWrite(err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("write scim outbox: %w", err)
}

// settle records what a send came to. Anything but success, a lost resource or a wait is a failure, whatever the
// receiver's reason.
func (j Jobs) settle(ctx context.Context, to target, claim store.SCIMClaim, done step) error {
	if done.waiting != "" {
		return j.wait(ctx, to, claim, done.waiting)
	}

	if done.response.Outcome == scimwire.OK || done.response.Outcome == scimwire.Created {
		_, err := j.deps.Store.CompleteSCIM(ctx, to.id, claim, done.remoteID, done.response.Status, j.deps.Now())

		return wrapWrite(err)
	}

	if done.response.Outcome == scimwire.Gone {
		// A replace found nothing and the create that followed was answered the same: forget the id, try again.
		return wrapWrite(j.deps.Store.ForgetRemoteSCIM(ctx, to.id, claim))
	}

	return j.fail(ctx, to, claim, done.response)
}

// wait releases the row until what it needs may be on the receiver. It is not a failure.
func (j Jobs) wait(ctx context.Context, to target, claim store.SCIMClaim, why string) error {
	return wrapWrite(j.deps.Store.DeferSCIM(ctx, to.id, claim, j.deps.Now().Add(waitForDependencies), "waiting for "+why))
}

// fail records a failed send. A retry waits as long as the receiver asked or the row's backoff, whichever is
// longer; a refusal that repeating cannot change, or a row out of attempts, is parked until it is marked again.
func (j Jobs) fail(ctx context.Context, to target, claim store.SCIMClaim, response scimwire.Response) error {
	next := j.deps.Now().Add(Parked)

	if response.Outcome == scimwire.Retry && claim.Attempts+1 < MaxAttempts {
		next = j.deps.Now().Add(max(response.RetryAfter, j.backoff(claim.Attempts)))
	}

	j.deps.Log("scim send failed: receiver "+to.id+" "+claim.Kind+" "+claim.EntityID+" status "+
		strconv.Itoa(response.Status), response.Err)

	return wrapWrite(j.deps.Store.FailSCIM(ctx, to.id, claim, next, response.Status, errorText(response.Err)))
}

// backoff is the wait before the next attempt of a row that has failed attempts times: it doubles, is capped, and
// is spread by up to a quarter so rows that failed together do not return together.
func (j Jobs) backoff(attempts int64) time.Duration {
	wait := BaseBackoff

	for range min(attempts, maxDoublings) {
		wait = min(wait*backoffFactor, MaxBackoff)
	}

	return wait + time.Duration(float64(wait)*maxJitter*j.deps.Jitter())
}

var (
	errConflictNotFound = errors.New("the receiver reported a conflict and has no resource with that external id")
	errCreatedNotFound  = errors.New("the receiver created the resource and has no resource with that external id")
)

// errorText is err as the bounded text kept on a row, cut on a character boundary. It never holds the bearer token:
// the client's errors name the status and the transport failure, not the request.
func errorText(err error) string {
	if err == nil {
		return ""
	}

	text := err.Error()
	if len(text) <= store.MaxSCIMErrorBytes {
		return text
	}

	cut := store.MaxSCIMErrorBytes
	for !utf8.RuneStart(text[cut]) {
		cut--
	}

	return text[:cut]
}
