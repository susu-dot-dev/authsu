// Package challenge creates and opens the stateless, signed challenges that
// start a WebAuthn ceremony, and signed payloads handed to the browser and
// received back unchanged. Single use is the caller's job.
//
// Challenge (version 1):
//
//	state     = version(1) || expires_unix_be(8) || nonce(32)
//	tag       = HMAC-SHA256(key, state || SHA256(ad_1) || SHA256(ad_2) || ...)
//	challenge = state || tag
//
// Sealed payload (version 2; signed, not encrypted):
//
//	state  = version(2) || expires_unix_be(8) || payload(0..MaxPayloadLen)
//	tag    = HMAC-SHA256(key, state)
//	sealed = state || tag
//
// Keys must be exactly KeyLen bytes and derived per ceremony (internal/config).
package challenge

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// NonceLen is the length of the random nonce.
	NonceLen = 32

	// KeyLen is the required length of the signing key.
	KeyLen = sha256.Size

	// Len is the length of every challenge.
	Len = stateLen + tagLen

	// MaxPayloadLen is the longest payload Seal accepts. Encoded into a query
	// string it must stay within what browsers and Cloudflare accept for a URL.
	MaxPayloadLen = 4096

	// MaxSealedLen is the length of the longest sealed payload.
	MaxSealedLen = sealedOverhead + MaxPayloadLen

	// MinSealedLen is the length of a sealed empty payload.
	MinSealedLen = sealedOverhead

	version byte = 1

	// sealedVersion differs from version so the two layouts never open as each other.
	sealedVersion byte = 2

	versionLen     = 1
	expiresLen     = 8
	nonceStart     = versionLen + expiresLen
	stateLen       = nonceStart + NonceLen
	tagLen         = sha256.Size
	sealedOverhead = versionLen + expiresLen + tagLen
)

// ErrInvalid is wrapped by every error Open and OpenSealed return for a bad
// challenge. Callers treat every cause alike; the specific cause is for logs.
var ErrInvalid = errors.New("challenge is invalid")

// ErrKey means the key is not KeyLen bytes: a server fault, not ErrInvalid.
var ErrKey = errors.New("challenge key is not 32 bytes")

// ErrEntropy means Create could not read its nonce: a server fault, not ErrInvalid.
var ErrEntropy = errors.New("read entropy for challenge")

// ErrPayload means Seal was given a payload longer than MaxPayloadLen: a server
// fault, not ErrInvalid.
var ErrPayload = errors.New("sealed payload is too long")

var (
	errLength  = errors.New("challenge has the wrong length")
	errVersion = errors.New("challenge has an unknown version")
	errTag     = errors.New("challenge signature does not match")
	errExpired = errors.New("challenge has expired")
	errFuture  = errors.New("challenge expires implausibly far ahead")
)

// Create makes a challenge that expires at expires, bound to ad, and returns it
// with its random nonce. The expiry is stored as whole seconds, rounded down.
// The associated data is hashed per item so its boundaries and count are bound.
func Create(key []byte, entropy io.Reader, expires time.Time, ad ...[]byte) ([]byte, []byte, error) {
	if len(key) != KeyLen {
		return nil, nil, fmt.Errorf("%w: got %d", ErrKey, len(key))
	}

	buf := make([]byte, stateLen, Len)
	buf[0] = version

	putExpiry(buf, expires)

	_, err := io.ReadFull(entropy, buf[nonceStart:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrEntropy, err)
	}

	buf = append(buf, sign(key, buf, ad)...)

	return buf, bytes.Clone(buf[nonceStart:stateLen]), nil
}

// Open verifies challenge at now against ad and returns its nonce. The expiry is
// read only after the tag verifies, and is refused when now is at or after it or
// when it is more than maxTTL ahead (the defence for a leaked key). Failures
// about the challenge wrap ErrInvalid; a bad key is ErrKey.
func Open(key, challenge []byte, now time.Time, maxTTL time.Duration, ad ...[]byte) ([]byte, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("%w: got %d", ErrKey, len(key))
	}

	if len(challenge) != Len {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, errLength)
	}

	if challenge[0] != version {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, errVersion)
	}

	state, tag := challenge[:stateLen], challenge[stateLen:]

	if !hmac.Equal(tag, sign(key, state, ad)) {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, errTag)
	}

	err := checkExpiry(expiry(state), now, maxTTL)
	if err != nil {
		return nil, err
	}

	return bytes.Clone(state[nonceStart:]), nil
}

// Seal signs payload with key, to be opened until expires. The payload may be
// empty. It reports ErrKey and ErrPayload.
func Seal(key []byte, expires time.Time, payload []byte) ([]byte, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("%w: got %d", ErrKey, len(key))
	}

	if len(payload) > MaxPayloadLen {
		return nil, fmt.Errorf("%w: got %d, at most %d", ErrPayload, len(payload), MaxPayloadLen)
	}

	buf := make([]byte, nonceStart, sealedOverhead+len(payload))
	buf[0] = sealedVersion

	putExpiry(buf, expires)

	buf = append(buf, payload...)

	return append(buf, sealTag(key, buf)...), nil
}

// OpenSealed verifies sealed at now and returns its payload, never nil. Expiry
// rules are those of Open. Failures about sealed wrap ErrInvalid; a bad key is
// ErrKey.
func OpenSealed(key, sealed []byte, now time.Time, maxTTL time.Duration) ([]byte, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("%w: got %d", ErrKey, len(key))
	}

	if len(sealed) < MinSealedLen || len(sealed) > MaxSealedLen {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, errLength)
	}

	if sealed[0] != sealedVersion {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, errVersion)
	}

	state, tag := sealed[:len(sealed)-tagLen], sealed[len(sealed)-tagLen:]

	if !hmac.Equal(tag, sealTag(key, state)) {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, errTag)
	}

	err := checkExpiry(expiry(state), now, maxTTL)
	if err != nil {
		return nil, err
	}

	return bytes.Clone(state[nonceStart:]), nil
}

func checkExpiry(expires, now time.Time, maxTTL time.Duration) error {
	if !now.Before(expires) {
		return fmt.Errorf("%w: %w", ErrInvalid, errExpired)
	}

	if expires.After(now.Add(maxTTL)) {
		return fmt.Errorf("%w: %w", ErrInvalid, errFuture)
	}

	return nil
}

func sealTag(key, state []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(state)

	return mac.Sum(nil)
}

// putExpiry writes expires as whole seconds; a time before the epoch is zero.
func putExpiry(state []byte, expires time.Time) {
	var seconds uint64

	if expires.After(time.Unix(0, 0)) {
		//nolint:gosec // the After guard makes the duration positive, so the conversion is exact
		seconds = uint64(expires.Sub(time.Unix(0, 0)) / time.Second)
	}

	binary.BigEndian.PutUint64(state[versionLen:], seconds)
}

// expiry reads the expiry written by putExpiry, clamping so a huge value cannot
// wrap to a negative duration.
func expiry(state []byte) time.Time {
	const maxSeconds = uint64(1<<63-1) / uint64(time.Second)

	seconds := min(binary.BigEndian.Uint64(state[versionLen:]), maxSeconds)

	return time.Unix(0, 0).Add(time.Duration(seconds) * time.Second)
}

// sign hashes each item first so concatenation cannot shift item boundaries.
func sign(key, state []byte, ad [][]byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(state)

	for _, item := range ad {
		sum := sha256.Sum256(item)

		mac.Write(sum[:])
	}

	return mac.Sum(nil)
}
