package webauthn

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

// COSE constants (RFC 9053) for ES256, the one key type accepted.
const (
	coseKeyTypeEC2   = 2  // kty: EC2
	coseAlgES256     = -7 // alg: ECDSA w/ SHA-256
	coseCurveP256    = 1  // crv: P-256
	coordinateLen    = 32 // bytes per P-256 coordinate
	uncompressedByte = 0x04
)

var (
	errKeyType      = errors.New("not an EC2 key")
	errKeyAlgorithm = errors.New("not ES256")
	errKeyCurve     = errors.New("not curve P-256")
	errCoordinate   = errors.New("coordinate is not 32 bytes")
	errTrailingKey  = errors.New("bytes after the public key")
)

// coseKey is a COSE_Key for ES256. Every member is required; pointers tell a
// missing member from zero.
type coseKey struct {
	KeyType   *int64 `cbor:"1,keyasint"`
	Algorithm *int64 `cbor:"3,keyasint"`
	Curve     *int64 `cbor:"-1,keyasint"`
	X         []byte `cbor:"-2,keyasint"`
	Y         []byte `cbor:"-3,keyasint"`
}

// parseCOSEKey parses the credential public key that ends authenticator data: a
// single canonical COSE_Key, the last thing in the data.
func parseCOSEKey(dec decoder, data []byte) ([]byte, error) {
	var key coseKey

	rest, err := dec.unmarshalFirst(data, &key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, err)
	}

	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, errTrailingKey)
	}

	err = key.validate()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, err)
	}

	canonical, err := encodeCanonical(cbor.CTAP2EncOptions(), key)
	// coverage:ignore: a coseKey always encodes under the fixed CTAP2 options
	if err != nil {
		return nil, err
	}

	if !bytes.Equal(canonical, data) {
		return nil, fmt.Errorf("%w: %w", ErrPublicKey, errNotCanonical)
	}

	return canonical, nil
}

func (k coseKey) validate() error {
	if k.KeyType == nil || *k.KeyType != coseKeyTypeEC2 {
		return errKeyType
	}

	if k.Algorithm == nil || *k.Algorithm != coseAlgES256 {
		return errKeyAlgorithm
	}

	if k.Curve == nil || *k.Curve != coseCurveP256 {
		return errKeyCurve
	}

	if len(k.X) != coordinateLen || len(k.Y) != coordinateLen {
		return errCoordinate
	}

	// NewPublicKey rejects a point off the curve (the invalid-curve defence).
	point := make([]byte, 0, 1+2*coordinateLen)
	point = append(point, uncompressedByte)
	point = append(point, k.X...)
	point = append(point, k.Y...)

	_, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		return fmt.Errorf("point is not on the curve: %w", err)
	}

	return nil
}

// encodeCanonical takes its options as a parameter so its failures are reachable
// from a test.
func encodeCanonical(opts cbor.EncOptions, value any) ([]byte, error) {
	mode, err := opts.EncMode()
	if err != nil {
		return nil, fmt.Errorf("%w: build encoder: %w", ErrPublicKey, err)
	}

	out, err := mode.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("%w: encode: %w", ErrPublicKey, err)
	}

	return out, nil
}
