package input

import "time"

const (
	// DefaultKeyLifetimeDays is how long a key lives when its creator names none.
	DefaultKeyLifetimeDays = 90

	// MaxUserKeyLifetimeDays is the longest a user may choose for their own key.
	// See docs/permissions_design.md. secrets.expires_at has no range CHECK.
	MaxUserKeyLifetimeDays = 365
)

// CodeInvalidKeyLifetime is the error code of ParseKeyLifetime.
const CodeInvalidKeyLifetime = "invalid_key_lifetime"

const descInvalidKeyLifetime = "lifetimeDays must be a whole number of days from 1 to 365"

// KeyLifetime is how long a new key of the user's own lives.
type KeyLifetime struct{ v time.Duration }

// ParseKeyLifetime accepts a whole number of days from 1 to
// MaxUserKeyLifetimeDays, a day being 24 hours. Zero is refused, not read as the default.
func ParseKeyLifetime(days int64) (KeyLifetime, error) {
	if days < 1 || days > MaxUserKeyLifetimeDays {
		return KeyLifetime{}, refuse(CodeInvalidKeyLifetime, descInvalidKeyLifetime)
	}

	return KeyLifetime{v: time.Duration(days) * 24 * time.Hour}, nil
}

// DefaultKeyLifetime is the lifetime of a key whose creator names none.
func DefaultKeyLifetime() KeyLifetime {
	return KeyLifetime{v: DefaultKeyLifetimeDays * 24 * time.Hour}
}

// Duration returns the lifetime.
func (l KeyLifetime) Duration() time.Duration { return l.v }
