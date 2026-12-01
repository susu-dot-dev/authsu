package webauthn

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const (
	maxNestedLevels = 4
	// maxCBORCollection bounds any array or map before decoding allocates for it.
	maxCBORCollection = 16
)

var errNotCanonical = errors.New("not in CTAP2 canonical CBOR form")

// strictOptions is the strict decoding profile for every CBOR item we accept:
// duplicate keys, indefinite lengths, tags, unknown or case-variant fields are
// errors. Canonical form is checked separately by decoder.requireCanonical.
func strictOptions() cbor.DecOptions {
	return cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
		MaxNestedLevels:   maxNestedLevels,
		MaxArrayElements:  maxCBORCollection,
		MaxMapPairs:       maxCBORCollection,
	}
}

type decoder struct {
	mode      cbor.DecMode
	canonical cbor.EncMode
}

// newDecoder takes its options as parameters so their failures are reachable
// from a test.
func newDecoder(opts cbor.DecOptions, enc cbor.EncOptions) (decoder, error) {
	mode, err := opts.DecMode()
	if err != nil {
		return decoder{}, fmt.Errorf("build CBOR decoder: %w", err)
	}

	canonical, err := enc.EncMode()
	if err != nil {
		return decoder{}, fmt.Errorf("build CBOR encoder: %w", err)
	}

	return decoder{mode: mode, canonical: canonical}, nil
}

// unmarshal decodes data, exactly one CBOR item, into v.
func (d decoder) unmarshal(data []byte, v any) error {
	return d.mode.Unmarshal(data, v) //nolint:wrapcheck // callers wrap it with their sentinel
}

// unmarshalFirst decodes the first item in data and returns the bytes after it.
func (d decoder) unmarshalFirst(data []byte, v any) ([]byte, error) {
	return d.mode.UnmarshalFirst(data, v) //nolint:wrapcheck // callers wrap it with their sentinel
}

// requireCanonical checks that data is in CTAP2 canonical form by re-encoding it.
func (d decoder) requireCanonical(data []byte) error {
	var value any

	err := d.unmarshal(data, &value)
	if err != nil {
		return err
	}

	again, err := d.canonical.Marshal(value)
	// coverage:ignore: every value the decoder produces (maps, strings, integers, simple values) encodes
	if err != nil {
		return fmt.Errorf("re-encode: %w", err)
	}

	if !bytes.Equal(again, data) {
		return errNotCanonical
	}

	return nil
}
