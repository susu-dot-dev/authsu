package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// ErrAssertion means an assertion was malformed or failed a check.
var ErrAssertion = errors.New("invalid assertion")

// MaxSignature caps the DER signature before it is parsed.
const MaxSignature = 80

// MaxUserHandle is the WebAuthn limit on a user handle.
const MaxUserHandle = 64

const maxAuthenticatorData = 4096

var (
	errAssertionLength = errors.New("authenticator data is not exactly 37 bytes")
	errSignature       = errors.New("signature does not verify")
	errBackupChanged   = errors.New("backup eligibility changed")
	errUVNotCarried    = errors.New("user verification was not performed")
	errNoUserHandle    = errors.New("user handle is missing")
)

// Assertion is the browser's answer to a request ceremony; members are base64url
// without padding.
type Assertion struct {
	// ID and RawID are the credential id; they must agree.
	ID    string
	RawID string
	// ClientDataJSON, AuthenticatorData and Signature are the response members.
	ClientDataJSON    string
	AuthenticatorData string
	Signature         string
	// UserHandle is required: a discoverable login always carries one.
	UserHandle string
}

// Stored is what registration stored for the credential being asserted.
type Stored struct {
	// PublicKey is the canonical COSE_Key written at registration.
	PublicKey []byte
	// Flags are the stored flags.
	Flags Flags
	// UserHandle is the account's user handle.
	UserHandle []byte
}

// Asserted is an assertion that passed every check.
type Asserted struct {
	// CredentialID is the credential the user proved possession of.
	CredentialID []byte
	// Challenge is the decoded challenge the browser echoed; the caller must
	// still check that it issued it.
	Challenge []byte
	// Flags are signed, so they are what to store when they have changed.
	Flags Flags
}

// Parsed is an assertion that passed every check that needs no stored credential.
// Nothing in it is trusted until Verify has checked the signature.
type Parsed struct {
	// CredentialID is what the caller looks the stored credential up by.
	CredentialID []byte
	// Challenge is the decoded challenge the browser echoed; the caller checks it
	// before the lookup.
	Challenge []byte

	flags      Flags
	authData   []byte
	clientHash [sha256.Size]byte
	signature  []byte
	userHandle []byte
}

// ParseAssertion runs every check that does not need the stored credential, so
// the caller can refuse a malformed or foreign response before reading its
// database. It does not check the challenge. The signature counter is ignored:
// synced passkeys always report zero.
func ParseAssertion(a Assertion, rp RelyingParty) (Parsed, error) {
	id, err := checkAssertionID(a)
	if err != nil {
		return Parsed{}, err
	}

	clientData, err := decodeB64(a.ClientDataJSON, MaxClientDataJSON)
	if err != nil {
		return Parsed{}, fmt.Errorf("%w: clientDataJSON: %w", ErrClientData, err)
	}

	challenge, clientHash, err := ParseAssertionClientData(clientData, rp)
	if err != nil {
		return Parsed{}, err
	}

	authData, err := decodeB64(a.AuthenticatorData, maxAuthenticatorData)
	if err != nil {
		return Parsed{}, fmt.Errorf("%w: authenticatorData: %w", ErrAuthData, err)
	}

	flags, err := checkAssertionAuthData(authData, rp)
	if err != nil {
		return Parsed{}, err
	}

	handle, err := decodeUserHandle(a.UserHandle)
	if err != nil {
		return Parsed{}, err
	}

	signature, err := decodeB64(a.Signature, MaxSignature)
	if err != nil {
		return Parsed{}, fmt.Errorf("%w: signature: %w", ErrAssertion, err)
	}

	return Parsed{
		CredentialID: id,
		Challenge:    challenge,
		flags:        flags,
		authData:     authData,
		clientHash:   clientHash,
		signature:    signature,
		userHandle:   handle,
	}, nil
}

// Verify checks a parsed assertion against the stored credential: user handle,
// unchanged backup eligibility, and the ES256 signature.
func (p Parsed) Verify(stored Stored) (Asserted, error) {
	if !bytes.Equal(p.userHandle, stored.UserHandle) {
		return Asserted{}, fmt.Errorf("%w: user handle is not the account's", ErrAssertion)
	}

	// Backup eligibility is fixed for the life of a credential; backup state and
	// the verified bit may legitimately change.
	if p.flags&FlagBackupEligible != stored.Flags&FlagBackupEligible {
		return Asserted{}, fmt.Errorf("%w: %w", ErrAuthData, errBackupChanged)
	}

	key, err := storedKey(strictOptions(), stored.PublicKey)
	if err != nil {
		return Asserted{}, err
	}

	signed := append(bytes.Clone(p.authData), p.clientHash[:]...)

	err = verifyES256(key, signed, p.signature)
	if err != nil {
		return Asserted{}, err
	}

	return Asserted{CredentialID: p.CredentialID, Challenge: p.Challenge, Flags: p.flags}, nil
}

func checkAssertionID(a Assertion) ([]byte, error) {
	id, err := decodeB64(a.RawID, maxCredentialIDLen)
	if err != nil || len(id) == 0 {
		return nil, fmt.Errorf("%w: rawId", ErrAssertion)
	}

	reported, err := decodeBase64URL(a.ID)
	if err != nil || !bytes.Equal(reported, id) {
		return nil, fmt.Errorf("%w: %w", ErrAssertion, errIDMismatch)
	}

	return id, nil
}

// checkAssertionAuthData checks the 37 bytes of authenticator data (rpIdHash,
// flags, signCount) and returns its flags.
func checkAssertionAuthData(data []byte, rp RelyingParty) (Flags, error) {
	if len(data) != fixedAuthData {
		return 0, fmt.Errorf("%w: %w (%d)", ErrAuthData, errAssertionLength, len(data))
	}

	want := sha256.Sum256([]byte(rp.ID))
	if !bytes.Equal(data[:rpIDHashLen], want[:]) {
		return 0, fmt.Errorf("%w: %w", ErrAuthData, errRPIDHash)
	}

	flags := Flags(data[rpIDHashLen])

	err := checkAssertionFlags(flags)
	if err != nil {
		return 0, err
	}

	return flags, nil
}

// checkAssertionFlags is the one place user verification can be trusted, since
// the flags are signed.
func checkAssertionFlags(flags Flags) error {
	switch {
	case flags&FlagUserPresent == 0:
		return fmt.Errorf("%w: user presence not set", ErrAuthData)
	case flags&FlagUserVerified == 0:
		return fmt.Errorf("%w: %w", ErrAuthData, errUVNotCarried)
	case flags&flagAttestedCredentialData != 0:
		return fmt.Errorf("%w: unexpected attested credential data", ErrAuthData)
	case flags&flagExtensionData != 0:
		return fmt.Errorf("%w: unexpected extension data", ErrAuthData)
	case flags&flagReservedMask != 0:
		return fmt.Errorf("%w: reserved flag bits set", ErrAuthData)
	case flags&FlagBackupState != 0 && flags&FlagBackupEligible == 0:
		return fmt.Errorf("%w: backup state set without backup eligibility", ErrAuthData)
	}

	return nil
}

func decodeUserHandle(reported string) ([]byte, error) {
	if reported == "" {
		return nil, fmt.Errorf("%w: %w", ErrAssertion, errNoUserHandle)
	}

	handle, err := decodeB64(reported, MaxUserHandle)
	if err != nil {
		return nil, fmt.Errorf("%w: userHandle: %w", ErrAssertion, err)
	}

	return handle, nil
}

// storedKey parses the stored COSE_Key into an ECDSA public key. It validates
// again because the database is not the code.
func storedKey(opts cbor.DecOptions, cose []byte) (*ecdsa.PublicKey, error) {
	dec, err := newDecoder(opts, cbor.CTAP2EncOptions())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, err)
	}

	var key coseKey

	err = dec.unmarshal(cose, &key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, err)
	}

	err = key.validate()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, err)
	}

	point := make([]byte, 0, 1+2*coordinateLen)
	point = append(point, uncompressedByte)
	point = append(point, key.X...)
	point = append(point, key.Y...)

	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	// coverage:ignore: validate (ecdh.NewPublicKey) has already refused every point this would
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, err)
	}

	return pub, nil
}

// verifyES256 checks an ECDSA P-256 signature over SHA-256(signed). The standard
// library accepts only strict DER, so a signature has one accepted spelling.
// Low-S is not required; the challenge's single use stops a replay.
func verifyES256(key *ecdsa.PublicKey, signed, signature []byte) error {
	digest := sha256.Sum256(signed)

	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return fmt.Errorf("%w: %w", ErrAssertion, errSignature)
	}

	return nil
}
