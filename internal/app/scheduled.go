package app

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"time"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/jws"
	"github.com/susu-dot-dev/authsu/internal/scim"
	"github.com/susu-dot-dev/authsu/internal/scimwire"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// The cron expressions the Worker is triggered with; wrangler.jsonc must list exactly these.
const (
	CronDrain     = "* * * * *"
	CronReconcile = "17 * * * *"
)

// ErrUnknownCron means the scheduled event carried an expression this Worker has no job for.
var ErrUnknownCron = errors.New("no job for this cron expression")

// Job is one run of scheduled work. An error is for the Worker's log; the next trigger runs the job again.
type Job func(ctx context.Context) error

// Jobs are the scheduled work, by trigger. Every field is required.
type Jobs struct {
	// Drain delivers what is queued for outbound receivers; it runs every minute.
	Drain Job
	// Reconcile re-reads the data and queues whatever receivers are missing; it runs hourly.
	Reconcile Job
}

// Scheduled runs the job a cron expression names.
type Scheduled func(ctx context.Context, cron string) error

// NewScheduled returns the Worker's scheduled handler, built from platform. It panics when a Platform field
// is nil, as NewHandler does.
func NewScheduled(platform Platform) Scheduled {
	requirePlatform(platform)

	return NewScheduledWith(jobsFor(platform))
}

// NewScheduledWith returns the scheduled handler for jobs. It panics when a Jobs field is nil.
func NewScheduledWith(jobs Jobs) Scheduled {
	for name, missing := range map[string]bool{"Drain": jobs.Drain == nil, "Reconcile": jobs.Reconcile == nil} {
		if missing {
			panic("app: Jobs." + name + " is required")
		}
	}

	return func(ctx context.Context, cron string) error {
		switch cron {
		case CronDrain:
			return jobs.Drain(ctx)
		case CronReconcile:
			return jobs.Reconcile(ctx)
		default:
			return fmt.Errorf("%w: %q", ErrUnknownCron, cron)
		}
	}
}

// jobsFor wires the jobs from the platform's resources.
func jobsFor(platform Platform) Jobs {
	jobs := scim.New(scim.Deps{
		Store: store.New(platform.Exec, newID), Client: scimwire.NewClient(platform.Fetch), Now: time.Now,
		Signer: func() (scim.Signer, error) { return signerFor(platform.Getenv) }, Entropy: cryptorand.Reader,
		Log: logScheduledTo(log.Default()), Jitter: rand.Float64,
	})

	return Jobs{Drain: jobs.Drain, Reconcile: jobs.Reconcile}
}

// signerFor loads the signing key the key set publishes and the origin it is published at. Both are read from the
// environment, which only exists while an event is handled, so each drain loads them afresh.
func signerFor(getenv func(string) string) (scim.Signer, error) {
	api, err := config.ParseOrigin(getenv(config.VarAPIOrigin))
	if err != nil {
		return scim.Signer{}, fmt.Errorf("%s: %w", config.VarAPIOrigin, err)
	}

	key, err := config.LoadSigningKey(getenv)
	if err != nil {
		return scim.Signer{}, fmt.Errorf("load signing key: %w", err)
	}

	return scim.Signer{
		Issuer: api.String,
		Sign:   func(claims any) (string, error) { return jws.Sign(key.Private(), key.KeyID(), claims) },
	}, nil
}

// logScheduledTo writes a failure of scheduled work to out, with its cause.
func logScheduledTo(out *log.Logger) func(string, error) {
	return func(message string, err error) { out.Printf("scheduled work failed: %s: %v", message, err) }
}
