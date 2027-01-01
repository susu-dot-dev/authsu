package webauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

const (
	// MaxAttestationObject caps the attestation object before it is parsed.
	MaxAttestationObject = 4096

	maxCredentialIDLen = 1023

	// Authenticator data layout: rpIdHash, flags, signCount, then attested data.
	rpIDHashLen    = sha256.Size
	flagsLen       = 1
	signCountLen   = 4
	aaguidLen      = 16
	credIDLenBytes = 2
	fixedAuthData  = rpIDHashLen + flagsLen + signCountLen
	attestedHeader = aaguidLen + credIDLenBytes
)

const noneFormat = "none"

var (
	errNotNoneFormat = errors.New(`attestation format is not "none"`)
	errStatement     = errors.New("attestation statement is not empty")
	errIDMismatch    = errors.New("credential id does not match id and rawId")
	errRPIDHash      = errors.New("rp id hash does not match")
)

// Registration is the browser's answer to a creation ceremony; members are
// base64url without padding.
type Registration struct {
	// ID and RawID are the credential id; they must agree.
	ID    string
	RawID string
	// ClientDataJSON and AttestationObject are the response members.
	ClientDataJSON    string
	AttestationObject string
	// Transports are hints in any order; Verify returns them sorted and unique.
	Transports []string
}

// Verified is a registration that passed every check.
type Verified struct {
	// Challenge is the decoded challenge the browser echoed; the caller must
	// still check that it issued it.
	Challenge []byte
	// Credential is what to store.
	Credential Credential
}

// Verify checks a registration response against rp and returns the credential.
// It does not check the challenge; see ParseClientData.
func Verify(reg Registration, rp RelyingParty) (Verified, error) {
	return verifyWith(strictOptions(), reg, rp)
}

// verifyWith takes the CBOR options as a parameter so their failure is reachable
// from a test.
func verifyWith(opts cbor.DecOptions, reg Registration, rp RelyingParty) (Verified, error) {
	dec, err := newDecoder(opts, cbor.CTAP2EncOptions())
	if err != nil {
		return Verified{}, fmt.Errorf("%w: %w", ErrAttestation, err)
	}

	clientData, err := decodeB64(reg.ClientDataJSON, MaxClientDataJSON)
	if err != nil {
		return Verified{}, fmt.Errorf("%w: clientDataJSON: %w", ErrClientData, err)
	}

	challenge, _, err := ParseClientData(clientData, rp)
	if err != nil {
		return Verified{}, err
	}

	raw, err := decodeB64(reg.AttestationObject, MaxAttestationObject)
	if err != nil {
		return Verified{}, fmt.Errorf("%w: attestationObject: %w", ErrAttestation, err)
	}

	authData, err := parseAttestationObject(dec, raw)
	if err != nil {
		return Verified{}, err
	}

	credential, err := parseAuthData(dec, authData, rp)
	if err != nil {
		return Verified{}, err
	}

	err = checkCredentialID(credential.ID, reg)
	if err != nil {
		return Verified{}, err
	}

	credential.Transports, err = canonicalTransports(reg.Transports)
	if err != nil {
		return Verified{}, err
	}

	return Verified{Challenge: challenge, Credential: credential}, nil
}

// decodeB64 bounds the decoded size first so a huge string is not decoded just
// to be refused.
func decodeB64(encoded string, maxDecoded int) ([]byte, error) {
	if base64.RawURLEncoding.DecodedLen(len(encoded)) > maxDecoded {
		return nil, errTooLarge
	}

	return decodeBase64URL(encoded)
}

var (
	errTooLarge  = errors.New("too large")
	errLineBreak = errors.New("line break in base64url")
)

// decodeBase64URL gives each value exactly one accepted spelling. Go's decoder
// skips CR and LF even in strict mode, so they are refused first.
func decodeBase64URL(encoded string) ([]byte, error) {
	if strings.ContainsAny(encoded, "\r\n") {
		return nil, errLineBreak
	}

	out, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode base64url: %w", err)
	}

	return out, nil
}

type attestationObject struct {
	Fmt      string          `cbor:"fmt"`
	AttStmt  cbor.RawMessage `cbor:"attStmt"`
	AuthData []byte          `cbor:"authData"`
}

// parseAttestationObject returns authData after requiring canonical CBOR and
// format "none" with an empty statement map (a missing attStmt counts as empty,
// while CBOR null is rejected).
func parseAttestationObject(dec decoder, raw []byte) ([]byte, error) {
	err := dec.requireCanonical(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAttestation, err)
	}

	var object attestationObject

	err = dec.unmarshal(raw, &object)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAttestation, err)
	}

	if object.Fmt != noneFormat {
		return nil, fmt.Errorf("%w: %w: %q", ErrAttestation, errNotNoneFormat, object.Fmt)
	}

	// requireCanonical guarantees an empty CBOR map is exactly 0xa0.
	// Using RawMessage ensures CBOR null (0xf6) is rejected instead of
	// decoding to a nil map.
	if len(object.AttStmt) > 0 && !bytes.Equal(object.AttStmt, []byte{0xa0}) {
		return nil, fmt.Errorf("%w: %w", ErrAttestation, errStatement)
	}

	return object.AuthData, nil
}

func parseAuthData(dec decoder, data []byte, rp RelyingParty) (Credential, error) {
	if len(data) < fixedAuthData+attestedHeader {
		return Credential{}, fmt.Errorf("%w: too short (%d bytes)", ErrAuthData, len(data))
	}

	want := sha256.Sum256([]byte(rp.ID))
	if !bytes.Equal(data[:rpIDHashLen], want[:]) {
		return Credential{}, fmt.Errorf("%w: %w", ErrAuthData, errRPIDHash)
	}

	flags := Flags(data[rpIDHashLen])

	err := checkFlags(flags)
	if err != nil {
		return Credential{}, err
	}

	// signCount is not kept: synced passkeys always report zero.
	_ = binary.BigEndian.Uint32(data[rpIDHashLen+flagsLen:])

	rest := data[fixedAuthData:]

	var aaguid [aaguidLen]byte

	copy(aaguid[:], rest[:aaguidLen])

	idLen := int(binary.BigEndian.Uint16(rest[aaguidLen:]))
	rest = rest[attestedHeader:]

	if idLen == 0 || idLen > maxCredentialIDLen || idLen > len(rest) {
		return Credential{}, fmt.Errorf("%w: credential id length %d", ErrAuthData, idLen)
	}

	id := bytes.Clone(rest[:idLen])

	key, err := parseCOSEKey(dec, rest[idLen:])
	if err != nil {
		return Credential{}, err
	}

	return Credential{
		ID:         id,
		PublicKey:  key,
		Flags:      flags,
		AAGUID:     aaguid,
		Transports: nil,
	}, nil
}

func checkFlags(flags Flags) error {
	switch {
	case flags&FlagUserPresent == 0:
		return fmt.Errorf("%w: user presence not set", ErrAuthData)
	case flags&FlagUserVerified == 0:
		return fmt.Errorf("%w: user verification not set", ErrAuthData)
	case flags&flagAttestedCredentialData == 0:
		return fmt.Errorf("%w: no attested credential data", ErrAuthData)
	case flags&flagExtensionData != 0:
		return fmt.Errorf("%w: unexpected extension data", ErrAuthData)
	case flags&flagReservedMask != 0:
		return fmt.Errorf("%w: reserved flag bits set", ErrAuthData)
	case flags&FlagBackupState != 0 && flags&FlagBackupEligible == 0:
		return fmt.Errorf("%w: backup state set without backup eligibility", ErrAuthData)
	}

	return nil
}

// checkCredentialID stops a client labelling a credential with an id the
// authenticator did not issue.
func checkCredentialID(id []byte, reg Registration) error {
	for _, reported := range []string{reg.ID, reg.RawID} {
		decoded, err := decodeBase64URL(reported)
		if err != nil || !bytes.Equal(decoded, id) {
			return fmt.Errorf("%w: %w", ErrAuthData, errIDMismatch)
		}
	}

	return nil
}

// Transport bounds. Over a bound is refused, never truncated.
const (
	// MaxTransports is the most transports a registration may report. The request
	// decoder's maxitems tag must equal it.
	MaxTransports   = 100
	maxTransportLen = 32
	minPrintable    = 0x20
	maxPrintable    = 0x7e
)

var errTransports = errors.New("transports are not a short list of printable-ASCII strings")

// canonicalTransports returns the hints sorted and unique, since providers do not
// always send them so and they are not security-relevant. A list too large
// (counted as sent) or an entry that is empty, too long or not printable ASCII
// is refused. The input is not modified.
func canonicalTransports(transports []string) ([]string, error) {
	if len(transports) > MaxTransports {
		return nil, fmt.Errorf("%w: %w: %d entries", ErrTransports, errTransports, len(transports))
	}

	for _, transport := range transports {
		if len(transport) == 0 || len(transport) > maxTransportLen || !printableASCII(transport) {
			return nil, fmt.Errorf("%w: %w: %q", ErrTransports, errTransports, transport)
		}
	}

	if len(transports) == 0 {
		return transports, nil
	}

	canonical := slices.Clone(transports)
	slices.Sort(canonical)

	return slices.Compact(canonical), nil
}

func printableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < minPrintable || s[i] > maxPrintable {
			return false
		}
	}

	return true
}
