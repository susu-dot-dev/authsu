package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/jws"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

const (
	// CodeSyncFailed is the log code of a profile change that could not be delivered.
	CodeSyncFailed = "profile_sync_failed"

	// CodeSandboxCleanupFailed is the log code of an expired sandbox cleanup pass that failed.
	CodeSandboxCleanupFailed = "sandbox_cleanup_failed"

	// CodeExpiredSandboxesDeleted is the log code of a scheduled pass that deleted expired sandboxes.
	CodeExpiredSandboxesDeleted = "expired_sandboxes_deleted"

	// CodeSecretCleanupFailed is the log code of an expired secret cleanup pass that failed.
	CodeSecretCleanupFailed = "secret_cleanup_failed"

	// CodeExpiredSecretsDeleted is the log code of a scheduled pass that deleted expired secrets.
	CodeExpiredSecretsDeleted = "expired_secrets_deleted"
)

// Event is a structured non-error operational record that only package constructors can build, so callers cannot
// log free-form text, identifiers, or secrets.
type Event struct {
	code  string
	count int
}

// Code returns the stable log code of the event.
func (e Event) Code() string { return e.code }

// Count returns the numeric count of the event.
func (e Event) Count() int { return e.count }

// ExpiredSandboxesDeleted records how many expired sandboxes a scheduled pass removed.
func ExpiredSandboxesDeleted(count int) Event {
	return Event{code: CodeExpiredSandboxesDeleted, count: count}
}

// ExpiredSecretsDeleted records how many expired secrets a scheduled pass removed.
func ExpiredSecretsDeleted(count int) Event {
	return Event{code: CodeExpiredSecretsDeleted, count: count}
}

const (
	// Each marker takes two subrequests (queue send + conditional D1 ack) plus one
	// initial pending query; 400 stays under the Workers Paid 1,000-subrequest limit
	// (1 + 2 * 400 = 801).
	syncBatch           = 400
	syncIOFailures      = 3
	expiredSandboxBatch = 20
	expiredSecretBatch  = 50
)

var (
	// ErrSyncFailed is what the scheduled pass returns when some change could not be delivered. The change stays
	// pending, so the error is only for the schedule's record.
	ErrSyncFailed = errors.New("app: some profile changes were not delivered")

	// ErrSandboxCleanupFailed is what the scheduled pass returns when expired sandboxes could not be deleted.
	ErrSandboxCleanupFailed = errors.New("app: expired sandboxes could not be deleted")

	// ErrSecretCleanupFailed is what the scheduled pass returns when expired secrets could not be deleted.
	ErrSecretCleanupFailed = errors.New("app: expired secrets could not be deleted")
)

// pendingStore is the store's pending marks, which is all the sender reads and clears.
type pendingStore struct{ db *store.Store }

func (p pendingStore) Pending(ctx context.Context, afterSeq int64, limit int) ([]syncout.Marker, error) {
	rows, err := p.db.PendingProfiles(ctx, afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("pending profiles: %w", err)
	}

	markers := make([]syncout.Marker, len(rows))
	for i, row := range rows {
		markers[i] = syncout.Marker{Kind: row.Kind, ID: row.ID, Seq: row.Marker}
	}

	return markers, nil
}

func (p pendingStore) Get(ctx context.Context, kind, id string) (syncout.Marker, bool, error) {
	row, found, err := p.db.ProfilePending(ctx, kind, id)
	if err != nil {
		return syncout.Marker{}, false, fmt.Errorf("pending profile: %w", err)
	}

	return syncout.Marker{Kind: row.Kind, ID: row.ID, Seq: row.Marker}, found, nil
}

func (p pendingStore) Clear(ctx context.Context, marker syncout.Marker) (bool, error) {
	cleared, err := p.db.AckProfile(ctx, marker.Kind, marker.ID, marker.Seq)
	if err != nil {
		return false, fmt.Errorf("acknowledge profile: %w", err)
	}

	return cleared, nil
}

func newDispatcher(platform Platform, db *store.Store) *syncout.Dispatcher {
	return syncout.NewDispatcher(syncout.Deps{
		Outbox: pendingStore{db: db}, Queue: platform.Queue, Sign: signerFor(platform.Getenv), Log: logSync(platform),
		IssuerAudience: func() (string, string, error) {
			api, err := config.ParseOrigin(platform.Getenv(config.VarAPIOrigin))
			if err != nil {
				return "", "", fmt.Errorf("parse API origin: %w", err)
			}

			return api.String, audience.Select(api.String).App().String(), nil
		},
		Batch: syncBatch, MaxIOFailures: syncIOFailures,
	})
}

func logSync(platform Platform) func(error) {
	return func(err error) { platform.Log(httpapi.Request{}, syncFailure(err)) }
}

func syncFailure(err error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeSyncFailed, "profile synchronization failed").WithCause(err)
}

func sandboxCleanupFailure(err error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeSandboxCleanupFailed, "expired sandbox cleanup failed").WithCause(err)
}

func secretCleanupFailure(err error) *apierr.Error {
	return apierr.New(apierr.Internal, CodeSecretCleanupFailed, "expired secret cleanup failed").WithCause(err)
}

// signerFor loads the OAuth signing key when a message is first signed, never for a pass with nothing to send.
func signerFor(getenv func(string) string) syncout.SignerFor {
	return func() (syncout.Signer, error) {
		key, err := config.LoadSigningKey(getenv)
		if err != nil {
			return nil, fmt.Errorf("load signing key: %w", err)
		}

		return func(claims any) (string, error) { return jws.Sign(key.Private(), key.KeyID(), claims) }, nil
	}
}

func scheduled(
	platform Platform, db *store.Store, dispatcher *syncout.Dispatcher, now func() time.Time,
) func(context.Context) error {
	return func(ctx context.Context) error {
		var errs []error

		deleted, err := db.DeleteExpiredSandboxes(ctx, now(), expiredSandboxBatch)
		if err != nil {
			platform.Log(httpapi.Request{}, sandboxCleanupFailure(err))
			errs = append(errs, fmt.Errorf("%w: %w", ErrSandboxCleanupFailed, err))
		} else if deleted > 0 {
			platform.Info(ExpiredSandboxesDeleted(deleted))
		}

		expiredSecrets, err := db.DeleteExpiredSecrets(ctx, now(), expiredSecretBatch)
		if err != nil {
			platform.Log(httpapi.Request{}, secretCleanupFailure(err))
			errs = append(errs, fmt.Errorf("%w: %w", ErrSecretCleanupFailed, err))
		} else if expiredSecrets > 0 {
			platform.Info(ExpiredSecretsDeleted(expiredSecrets))
		}

		stats := dispatcher.Drain(ctx)
		if stats.Failed > 0 {
			errs = append(errs, fmt.Errorf("%w: %d failed", ErrSyncFailed, stats.Failed))
		}

		return errors.Join(errs...)
	}
}
