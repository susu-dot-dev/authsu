package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/jws"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// CodeSyncFailed is the log code of a profile change that could not be delivered.
const CodeSyncFailed = "profile_sync_failed"

const (
	syncBatch      = 20
	syncIOFailures = 3
)

// ErrSyncFailed is what the scheduled pass returns when some change could not be delivered. The change stays
// pending, so the error is only for the schedule's record.
var ErrSyncFailed = errors.New("app: some profile changes were not delivered")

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

func scheduled(dispatcher *syncout.Dispatcher) func(context.Context) error {
	return func(ctx context.Context) error {
		stats := dispatcher.Drain(ctx)

		if stats.Failed > 0 {
			return fmt.Errorf("%w: %d failed", ErrSyncFailed, stats.Failed)
		}

		return nil
	}
}
