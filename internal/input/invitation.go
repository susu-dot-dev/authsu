package input

import "time"

const (
	// MaxNumInvites bounds NumInvites. The schema CHECK is only `num_invites > 0`
	// (migration 0001); the upper bound is Go policy.
	MaxNumInvites = 10000

	// ExpiryHorizon is the furthest ahead an Expiry may lie, and the default
	// invitation lifetime. secrets.expires_at (migration 0001) has no range CHECK.
	ExpiryHorizon = 10 * 365 * 24 * time.Hour
)

// Error codes, stable for clients.
const (
	CodeInvalidNumInvites = "invalid_num_invites"
	CodeInvalidExpiresAt  = "invalid_expires_at"
)

const (
	descInvalidNumInvites = "num_invites must be an integer from 1 to 10000"
	descInvalidExpiresAt  = "expires_at must be a Unix time in seconds, in the future and at most 10 years ahead"
)

// NumInvites is how many people one invitation may admit.
type NumInvites struct{ v int64 }

// ParseNumInvites accepts 1 to MaxNumInvites.
func ParseNumInvites(raw int64) (NumInvites, error) {
	if raw < 1 || raw > MaxNumInvites {
		return NumInvites{}, refuse(CodeInvalidNumInvites, descInvalidNumInvites)
	}

	return NumInvites{v: raw}, nil
}

// Int64 returns the count.
func (n NumInvites) Int64() int64 { return n.v }

// Expiry is the moment an invitation stops working, in Unix seconds.
type Expiry struct{ v int64 }

// ParseExpiry accepts a Unix time in seconds strictly after now and at most
// ExpiryHorizon ahead of it. now is a parameter: the package holds no clock.
func ParseExpiry(unix int64, now time.Time) (Expiry, error) {
	// Checked first so time.Unix below cannot wrap.
	if unix > MaxSafeInteger || unix < -MaxSafeInteger {
		return Expiry{}, refuse(CodeInvalidExpiresAt, descInvalidExpiresAt)
	}

	at := time.Unix(unix, 0)
	if !at.After(now) || at.Sub(now) > ExpiryHorizon {
		return Expiry{}, refuse(CodeInvalidExpiresAt, descInvalidExpiresAt)
	}

	return Expiry{v: unix}, nil
}

// Unix returns the expiry as Unix seconds.
func (e Expiry) Unix() int64 { return e.v }
