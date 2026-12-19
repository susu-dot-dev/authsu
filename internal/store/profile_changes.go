package store

import "context"

// Error codes of the profile pending operations.
const (
	CodeProfilePendingFailed   = "profile_pending_failed"
	CodeProfilePendingRejected = "profile_pending_rejected"
	CodeProfileAckFailed       = "profile_ack_failed"
	CodeProfileAckRejected     = "profile_ack_rejected"
)

const profileSyncDescription = "profile synchronization is temporarily unavailable"

// Subject kinds of a pending profile. They restate the literals of migration 0015.
const (
	SubjectUser  = "user"
	SubjectAgent = "agent"
	SubjectOrg   = "org"
)

// PendingProfile says a user, agent or organization changed since it was last announced, and carries nothing about
// the change.
type PendingProfile struct {
	Kind string
	ID   string

	// Marker is new at every change of the subject and never reused: it names one change, and is no version.
	Marker int64
}

func readPendingProfile(r *row) PendingProfile {
	return PendingProfile{Marker: r.integer(), Kind: r.text(), ID: r.text()}
}

const profilePendingQuery = `
SELECT marker, subject_kind, subject_id
FROM profile_pending
WHERE subject_kind = ?1 AND subject_id = ?2`

// ProfilePending returns the subject's pending marker, and false when nothing is pending for it.
func (s *Store) ProfilePending(ctx context.Context, kind, id string) (PendingProfile, bool, error) {
	o := op{failed: CodeProfilePendingFailed, rejected: CodeProfilePendingRejected, description: profileSyncDescription}

	return find(ctx, s, o, Read(profilePendingQuery, kind, id), readPendingProfile)
}

const pendingProfilesQuery = `
SELECT marker, subject_kind, subject_id
FROM profile_pending
WHERE marker > ?1
ORDER BY marker
LIMIT ?2`

// PendingProfiles returns up to limit pending subjects whose marker is above afterMarker, oldest change first.
func (s *Store) PendingProfiles(ctx context.Context, afterMarker int64, limit int) ([]PendingProfile, error) {
	o := op{failed: CodeProfilePendingFailed, rejected: CodeProfilePendingRejected, description: profileSyncDescription}

	return queryAll(ctx, s, o, Read(pendingProfilesQuery, afterMarker, int64(max(limit, 0))), readPendingProfile)
}

const ackProfileQuery = `
DELETE FROM profile_pending
WHERE subject_kind = ?1 AND subject_id = ?2 AND marker = ?3`

// AckProfile removes the subject's marker once a message for it was accepted by the queue, and reports whether it
// did. Only the marker that was observed is removed: a change made since replaced it with a newer one, which stays.
func (s *Store) AckProfile(ctx context.Context, kind, id string, marker int64) (bool, error) {
	o := op{failed: CodeProfileAckFailed, rejected: CodeProfileAckRejected, description: profileSyncDescription}

	results, err := s.run(ctx, o, Write(ackProfileQuery, kind, id, marker))
	if err != nil {
		return false, err
	}

	return changedOnce(o, results[0])
}
