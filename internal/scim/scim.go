// Package scim pushes users, organizations and agents to the SCIM receivers configured in the database: Drain
// sends what the outbox says is out of date, and Reconcile queues whatever a receiver is missing. It is
// level-triggered: a row says a thing may differ from what the receiver holds, and a send reads the thing as it is
// then. See docs/scim_design.md.
package scim

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scimwire"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The tuning of a drain. The lease is longer than a drain can run, so a row being sent is not claimed again, and a
// crashed drain's rows are retried when it ends. A drain stops starting sends at DrainBudget and leaves the rest of
// its claim to be claimable again when the lease ends.
const (
	// BatchSize is the most rows one receiver is sent per drain.
	BatchSize = 25

	// Lease is how long a claimed row is held.
	Lease = 2 * time.Minute

	// DrainBudget is how long one receiver's drain keeps starting sends. A row begun just before it ends can take
	// several requests more, so budget plus that must stay inside Lease: a drain is over before its rows are claimable
	// again, and the next one does not send them twice.
	DrainBudget = 60 * time.Second

	// MaxAttempts is how many sends of a row may fail before it is parked until it is marked again.
	MaxAttempts = 12

	// BaseBackoff is the wait after the first failure; it doubles for each failure after, up to MaxBackoff.
	BaseBackoff = 30 * time.Second
	MaxBackoff  = 6 * time.Hour

	// AssertionLifetime is how long a token made for a receiver is valid. It is made once per receiver per drain and
	// a drain is over inside DrainBudget plus a row's last requests, so it must outlast that, and no more: it is a
	// bearer credential until it expires.
	AssertionLifetime = 2 * time.Minute

	// Parked is when a row that will not be tried again is next claimable: far enough ahead to never be.
	Parked = 100 * 365 * 24 * time.Hour
)

// Outbox is the queue of what each receiver is to be told.
type Outbox interface {
	SCIMReceivers(ctx context.Context) ([]store.SCIMReceiver, error)
	ClaimSCIM(
		ctx context.Context, receiver string, now time.Time, lease time.Duration, limit int,
	) ([]store.SCIMClaim, error)
	CompleteSCIM(
		ctx context.Context, receiver string, claim store.SCIMClaim, remoteID string, status int, now time.Time,
	) (bool, error)
	FailSCIM(
		ctx context.Context, receiver string, claim store.SCIMClaim, next time.Time, status int, message string,
	) error
	DeferSCIM(ctx context.Context, receiver string, claim store.SCIMClaim, next time.Time, why string) error
	ForgetRemoteSCIM(ctx context.Context, receiver string, claim store.SCIMClaim) error
	DropSCIM(ctx context.Context, receiver string, claim store.SCIMClaim) (bool, error)
	FinishDeletedSCIM(ctx context.Context, receiver string, claim store.SCIMClaim) (bool, error)
	ReconcileSCIM(ctx context.Context, now time.Time) (int64, error)
}

// Entities reads the things the outbox describes, as they are now.
type Entities interface {
	SCIMUser(ctx context.Context, id string) (store.SCIMUserRow, bool, error)
	SCIMGroup(ctx context.Context, id, receiver string) (store.SCIMGroupRow, bool, error)
	SCIMAgent(ctx context.Context, id, receiver string) (store.SCIMAgentRow, bool, error)
}

// Store is the outbox and the entities it describes.
type Store interface {
	Outbox
	Entities
}

// Client sends one request to a receiver.
type Client interface {
	Create(ctx context.Context, base, bearer string, resource scimwire.Resource) scimwire.Response
	Replace(ctx context.Context, base, bearer, id string, resource scimwire.Resource) scimwire.Response
	Delete(ctx context.Context, base, bearer string, kind scimwire.Kind, id string) scimwire.Response
	FindByExternalID(ctx context.Context, base, bearer string, kind scimwire.Kind, externalID string) scimwire.Response
}

// Signer makes the tokens the receivers are sent.
type Signer struct {
	// Issuer is the origin authsu is served from.
	Issuer string
	// Sign signs claims as a token the key set can verify.
	Sign func(claims any) (string, error)
}

// Deps are what the jobs need. Every field is required.
type Deps struct {
	Store  Store
	Client Client
	Now    func() time.Time
	// Signer returns, once per drain, who the tokens say made them (the origin the key set is published at) and how to
	// sign with that key. Loading the key is expensive, so it is asked for once and the result is used for every
	// receiver; a key that is missing fails the whole drain, since no receiver can then be sent to.
	Signer func() (Signer, error)
	// Entropy supplies the random identifier of each token.
	Entropy io.Reader
	// Log records a failure. It is given text that never holds a token.
	Log func(message string, err error)
	// Jitter returns a number in [0, 1), which spreads the retries of rows that failed together.
	Jitter func() float64
}

// Jobs are the scheduled work of the package.
type Jobs struct {
	deps Deps
}

// New returns the jobs, panicking when a Deps field is missing: there is no degraded mode.
func New(deps Deps) Jobs {
	for name, missing := range map[string]bool{
		"Store": deps.Store == nil, "Client": deps.Client == nil, "Now": deps.Now == nil,
		"Signer": deps.Signer == nil, "Entropy": deps.Entropy == nil, "Log": deps.Log == nil,
		"Jitter": deps.Jitter == nil,
	} {
		if missing {
			panic("scim: Deps." + name + " is required")
		}
	}

	return Jobs{deps: deps}
}

// ErrReceiverFailed means one or more receivers could not be served; the others were.
var ErrReceiverFailed = errors.New("a scim receiver failed")

// Drain sends every receiver the rows that are due. A receiver that cannot be used, because its row does
// not parse or its secret is not set, fails alone and is logged.
func (j Jobs) Drain(ctx context.Context) error {
	receivers, err := j.deps.Store.SCIMReceivers(ctx)
	if err != nil {
		return fmt.Errorf("read scim receivers: %w", err)
	}

	if len(receivers) == 0 {
		return nil
	}

	signer, err := j.deps.Signer()
	if err != nil {
		return fmt.Errorf("load scim signer: %w", err)
	}

	failed := 0

	for _, receiver := range receivers {
		target, err := j.target(signer, receiver)
		if err != nil {
			j.deps.Log("scim receiver "+receiver.ID+" skipped", err)

			failed++

			continue
		}

		err = j.drainReceiver(ctx, target)
		if err != nil {
			j.deps.Log("scim receiver "+receiver.ID+" failed", err)

			failed++
		}
	}

	if failed > 0 {
		return fmt.Errorf("%w: %d of %d", ErrReceiverFailed, failed, len(receivers))
	}

	return nil
}

// Reconcile queues the rows every receiver is missing.
func (j Jobs) Reconcile(ctx context.Context) error {
	_, err := j.deps.Store.ReconcileSCIM(ctx, j.deps.Now())
	if err != nil {
		return fmt.Errorf("reconcile scim: %w", err)
	}

	return nil
}

// target is a receiver ready to be sent to: its base URL parsed and a token made for it alone.
type target struct {
	id     string
	base   string
	bearer string
}

// assertion is the claims of a token made for one receiver. The audience is that receiver's origin, so a receiver
// that is handed the token cannot present it to another.
type assertion struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	ID       string `json:"jti"`
}

func (j Jobs) target(signer Signer, receiver store.SCIMReceiver) (target, error) {
	base, err := input.ParseSCIMBaseURL(receiver.BaseURL)
	if err != nil {
		return target{}, fmt.Errorf("receiver %s base url: %w", receiver.ID, err)
	}

	id := make([]byte, jtiBytes)

	_, err = io.ReadFull(j.deps.Entropy, id)
	if err != nil {
		return target{}, fmt.Errorf("receiver %s token id: %w", receiver.ID, err)
	}

	now := j.deps.Now()

	token, err := signer.Sign(assertion{
		Issuer: signer.Issuer, Audience: base.Origin(), IssuedAt: now.Unix(), Expires: now.Add(AssertionLifetime).Unix(),
		ID: hex.EncodeToString(id),
	})
	if err != nil {
		return target{}, fmt.Errorf("receiver %s token: %w", receiver.ID, err)
	}

	return target{id: receiver.ID, base: base.String(), bearer: token}, nil
}

// jtiBytes is the size of a token's random identifier.
const jtiBytes = 16

// drainReceiver claims what is due for one receiver and sends it in order. A row that cannot be sent yet, because
// what it needs has not been created on the receiver, is left to a later drain.
func (j Jobs) drainReceiver(ctx context.Context, to target) error {
	started := j.deps.Now()

	claims, err := j.deps.Store.ClaimSCIM(ctx, to.id, started, Lease, BatchSize)
	if err != nil {
		return fmt.Errorf("claim scim rows: %w", err)
	}

	for _, claim := range claims {
		if j.deps.Now().Sub(started) >= DrainBudget {
			return nil
		}

		err = j.send(ctx, to, claim)
		if err != nil {
			return err
		}
	}

	return nil
}
