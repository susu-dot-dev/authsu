// Package webauthn verifies passkey registration and login responses for exactly
// the configuration authsu asks for (attestation "none", ES256 over P-256, user
// presence and verification, no extensions) and fails closed on anything else.
// It does no I/O and reads no clock; the caller checks the challenge.
package webauthn

import (
	"errors"
)

// Sentinel failures. The text is for logs only and must never be sent to a client.
var (
	// ErrClientData means clientDataJSON was malformed or did not describe a
	// registration for this relying party.
	ErrClientData = errors.New("invalid client data")
	// ErrAttestation means the attestation object was malformed or not the
	// "none" format.
	ErrAttestation = errors.New("invalid attestation object")
	// ErrAuthData means the authenticator data was malformed or failed a check.
	ErrAuthData = errors.New("invalid authenticator data")
	// ErrPublicKey means the credential public key was malformed, not ES256,
	// or not a point on the curve.
	ErrPublicKey = errors.New("invalid credential public key")
	// ErrTransports means the reported transports were not a short list of
	// printable-ASCII strings. Order and repeats are not errors.
	ErrTransports = errors.New("invalid transports")
)

// RelyingParty is the relying party configuration. Changing the ID invalidates
// every passkey.
type RelyingParty struct {
	// ID is the RP ID, such as "example.com".
	ID string
	// Origin is the one origin ceremonies may come from, such as
	// "https://auth.example.com" (no path).
	Origin string
}

// Credential is a verified registration.
type Credential struct {
	// ID is the credential id, chosen by the authenticator.
	ID []byte
	// PublicKey is a canonical COSE_Key (CBOR).
	PublicKey []byte
	// Flags are the authenticator data flags.
	Flags Flags
	// AAGUID is all zero when the authenticator does not reveal it.
	AAGUID [16]byte
	// Transports are unverified hints, sorted and without duplicates.
	Transports []string
}

// Flags are the authenticator data flag bits (WebAuthn section 6.1).
type Flags uint8

// The flag bits authsu inspects or stores.
const (
	// FlagUserPresent is UP: the user was present.
	FlagUserPresent Flags = 1 << 0
	// FlagUserVerified is UV: the user was verified (biometric or PIN).
	FlagUserVerified Flags = 1 << 2
	// FlagBackupEligible is BE: the credential can be backed up (synced).
	FlagBackupEligible Flags = 1 << 3
	// FlagBackupState is BS: the credential is currently backed up.
	FlagBackupState Flags = 1 << 4
	// flagAttestedCredentialData is AT: attested credential data follows.
	flagAttestedCredentialData Flags = 1 << 6
	// flagExtensionData is ED: extension data follows.
	flagExtensionData Flags = 1 << 7
	// flagReservedMask covers the reserved bits RFU1 (bit 1) and RFU2 (bit 5),
	// which must be zero.
	flagReservedMask Flags = 1<<1 | 1<<5
	// storedMask is what is kept: UP, UV, BE and BS. AT and ED describe the
	// shape of one response, not the credential.
	storedMask = FlagUserPresent | FlagUserVerified | FlagBackupEligible | FlagBackupState
)

// Stored returns the flags worth persisting (UP, UV, BE, BS).
func (f Flags) Stored() uint8 {
	return uint8(f & storedMask)
}
