// Package syncout tells another service that a profile changed. It sends an invalidation signal, never state: a
// signed message names the issuer, recipient and subject, and the receiver fetches whatever it needs.
//
// A change leaves one pending marker per subject. A sender reads the marker, sends, and clears exactly the marker it
// read, so a change made meanwhile (which replaces the marker) stays pending. Delivery is at least once and
// unordered: a receiver must treat a message as "refresh this subject", and a duplicate is harmless.
package syncout

import (
	"context"
	"errors"
	"fmt"
)

// Version is the schema version in the "v" claim of every message of this contract.
const Version = 2

// Type is the "typ" claim of every message. It separates these messages from the ID tokens and other JWTs the same
// key signs, so a receiver must check it before trusting a message.
const Type = "authsu.change"

// The values of a message's "kind" claim.
const (
	KindUser  = "user"
	KindAgent = "agent"
	KindOrg   = "org"
)

// Message is the claim set of a signed message: the intended recipient and subject that changed, nothing more. It
// carries no profile, no version of the subject, no marker, no timestamp and no secret, or identity-token claims.
type Message struct {
	// Typ is always [Type].
	Typ string `json:"typ"`

	// V is always [Version].
	V int `json:"v"`

	Iss string `json:"iss"`
	Aud string `json:"aud"`

	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Marker is the pending notice that one subject changed. Seq is unique to each change and grows with it, never
// reused, so clearing a marker by its Seq can never clear a later change of the same subject.
type Marker struct {
	Kind string
	ID   string
	Seq  int64
}

// Outbox is the persistence port. Every method is one atomic operation.
type Outbox interface {
	// Pending returns up to limit markers whose Seq is above afterSeq, lowest first. A subject that changes again
	// during a scan gets a higher Seq, so a scan that keeps going forward still meets it.
	Pending(ctx context.Context, afterSeq int64, limit int) ([]Marker, error)

	// Get returns the pending marker of one subject, and whether there is one.
	Get(ctx context.Context, kind, id string) (Marker, bool, error)

	// Clear removes exactly this marker (kind, id and Seq), and nothing else, reporting whether it was still
	// pending. A marker replaced by a newer change, or already cleared, is not an error and stays as it is.
	Clear(ctx context.Context, marker Marker) (bool, error)
}

// Queue accepts one signed message and returns only once it has stored it.
type Queue interface {
	Send(ctx context.Context, body string) error
}

// Signer signs a claim set as a compact JWS.
type Signer func(claims any) (string, error)

// SignerFor returns the Signer of one pass. It is called at most once per pass and only when the pass has a message
// to sign, so a key that is costly to load is loaded once and never by a pass that finds nothing to send. Its error
// leaves every marker of the pass pending.
type SignerFor func() (Signer, error)

// IssuerAudience resolves the issuer and intended recipient for one pass.
type IssuerAudience func() (issuer, audience string, err error)

// Deps are the collaborators of a Dispatcher. All are required.
type Deps struct {
	Outbox         Outbox
	Queue          Queue
	Sign           SignerFor
	IssuerAudience IssuerAudience

	// Log records a failure the dispatcher absorbed.
	Log func(error)

	// Batch is the maximum number of markers examined by a drain.
	Batch int

	// MaxIOFailures stops a pass after that many failures in a row of the queue, the outbox or the signer. They say
	// the queue, the database or the key is down, not that one marker is bad, so scanning on would only repeat them.
	MaxIOFailures int
}

// Dispatcher sends markers. Any number of sends and drains may run concurrently.
type Dispatcher struct {
	deps Deps
}

// NewDispatcher returns a Dispatcher. It panics when a dependency is missing.
func NewDispatcher(deps Deps) *Dispatcher {
	switch {
	case deps.Outbox == nil:
		panic("syncout: Deps.Outbox is required")
	case deps.Queue == nil:
		panic("syncout: Deps.Queue is required")
	case deps.Sign == nil:
		panic("syncout: Deps.Sign is required")
	case deps.IssuerAudience == nil:
		panic("syncout: Deps.IssuerAudience is required")
	case deps.Log == nil:
		panic("syncout: Deps.Log is required")
	case deps.Batch < 1:
		panic("syncout: Deps.Batch must be at least 1")
	case deps.MaxIOFailures < 1:
		panic("syncout: Deps.MaxIOFailures must be at least 1")
	}

	return &Dispatcher{deps: deps}
}

// Stats is what one pass did.
type Stats struct {
	// Sent markers were accepted by the queue and cleared.
	Sent int

	// Superseded markers were accepted by the queue but changed again, or were cleared by a concurrent sender,
	// before this pass could clear them. A newer change stays pending; the receiver may see a duplicate.
	Superseded int

	// Failed counts the markers that could not be signed, sent or cleared, and the reads of the outbox that failed.
	// A failed marker stays pending.
	Failed int
}

// Send delivers the pending marker of one subject, if it has one. It is for the code that has just changed the
// subject, so it only reports what it did: a failure is logged and the marker stays pending for [Dispatcher.Drain].
func (d *Dispatcher) Send(ctx context.Context, kind, id string) Stats {
	pass := &pass{d: d}

	marker, found, err := d.deps.Outbox.Get(ctx, kind, id)
	if err != nil {
		return pass.fail(fmt.Errorf("syncout: read marker %s %s: %w", kind, id, err))
	}

	if found {
		pass.record(ctx, marker)
	}

	return pass.stats
}

// Drain attempts a bounded page of the oldest pending markers.
func (d *Dispatcher) Drain(ctx context.Context) Stats {
	pass := &pass{d: d}

	markers, err := d.deps.Outbox.Pending(ctx, 0, d.deps.Batch)
	if err != nil {
		return pass.fail(fmt.Errorf("syncout: list pending markers: %w", err))
	}

	for _, marker := range markers {
		if pass.ioFailures >= d.deps.MaxIOFailures {
			break
		}

		pass.record(ctx, marker)
	}

	return pass.stats
}

// pass is the state of one Send or Drain: its statistics and its signer, obtained at the first marker that needs it.
type pass struct {
	d              *Dispatcher
	stats          Stats
	signer         Signer
	err            error
	loaded         bool
	identityLoaded bool
	issuer         string
	audience       string
	identityErr    error

	// ioFailures is how many failures of the queue, the outbox or the signer have come in a row.
	ioFailures int
}

func (p *pass) fail(err error) Stats {
	p.d.deps.Log(err)

	p.stats.Failed++
	p.ioFailures++

	return p.stats
}

func (p *pass) record(ctx context.Context, marker Marker) {
	cleared, err := p.deliver(ctx, marker)

	switch {
	case err != nil:
		// A marker that is bad in itself says nothing of the services around it.
		if !errors.Is(err, ErrMarker) {
			p.ioFailures++
		}

		p.d.deps.Log(err)

		p.stats.Failed++
	case cleared:
		p.stats.Sent++
		p.ioFailures = 0
	default:
		p.stats.Superseded++
		p.ioFailures = 0
	}
}

// sign returns the signer of the pass, loading it on first use. A failure to load is the failure of every marker
// that needs it, and the load is not retried within the pass.
func (p *pass) sign(claims any) (string, error) {
	if !p.loaded {
		p.signer, p.err = p.d.deps.Sign()
		p.loaded = true
	}

	if p.err != nil {
		return "", fmt.Errorf("load signer: %w", p.err)
	}

	return p.signer(claims)
}

func (p *pass) resolveIssuerAudience() (string, string, error) {
	if !p.identityLoaded {
		p.issuer, p.audience, p.identityErr = p.d.deps.IssuerAudience()
		p.identityLoaded = true
	}

	if p.identityErr != nil {
		return "", "", fmt.Errorf("resolve issuer and audience: %w", p.identityErr)
	}
	if p.issuer == "" || p.audience == "" {
		return "", "", errEmptyIssuerAudience
	}

	return p.issuer, p.audience, nil
}

// deliver signs, sends and clears one marker. It reports whether this pass cleared it.
func (p *pass) deliver(ctx context.Context, marker Marker) (bool, error) {
	err := checkMarker(marker)
	if err != nil {
		return false, err
	}

	issuer, audience, err := p.resolveIssuerAudience()
	if err != nil {
		return false, fmt.Errorf("syncout: %w", err)
	}

	body, err := p.sign(Message{
		Typ: Type, V: Version, Iss: issuer, Aud: audience, Kind: marker.Kind, ID: marker.ID,
	})
	if err != nil {
		return false, fmt.Errorf("syncout: sign %s %s: %w", marker.Kind, marker.ID, err)
	}

	err = p.d.deps.Queue.Send(ctx, body)
	if err != nil {
		return false, fmt.Errorf("syncout: send %s %s: %w", marker.Kind, marker.ID, err)
	}

	cleared, err := p.d.deps.Outbox.Clear(ctx, marker)
	if err != nil {
		return false, fmt.Errorf("syncout: clear %s %s: %w", marker.Kind, marker.ID, err)
	}

	return cleared, nil
}

// ErrMarker means a marker cannot be a message. It is a defect of the stored data, not of the services around it, so
// the marker stays pending and is logged on every pass.
var ErrMarker = errors.New("syncout: marker is not a valid subject")

var errEmptyIssuerAudience = errors.New("issuer and audience are empty")

func checkMarker(marker Marker) error {
	switch {
	case marker.Kind != KindUser && marker.Kind != KindAgent && marker.Kind != KindOrg:
		return fmt.Errorf("%w: kind %q", ErrMarker, marker.Kind)
	case marker.ID == "":
		return fmt.Errorf("%w: %s has no id", ErrMarker, marker.Kind)
	case marker.Seq < 1:
		return fmt.Errorf("%w: %s %s has seq %d", ErrMarker, marker.Kind, marker.ID, marker.Seq)
	}

	return nil
}
