package webauthn

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// MaxClientDataJSON caps clientDataJSON before it is parsed.
const MaxClientDataJSON = 2048

const (
	createType = "webauthn.create"
	getType    = "webauthn.get"
)

var (
	errNotObject    = errors.New("not a JSON object")
	errDuplicateKey = errors.New("duplicate key")
	errTrailingData = errors.New("trailing data")
	errNotString    = errors.New("not a string")
	errMissing      = errors.New("missing member")
	errNotBool      = errors.New("not a boolean")
	errCaseVariant  = errors.New("member name differs from a checked member only in case")
	errInvalidUTF8  = errors.New("not valid UTF-8")
)

// ParseClientData verifies clientDataJSON for a registration at rp and returns
// the decoded challenge the browser echoed, plus the SHA-256 of the JSON. The
// caller compares the challenge. The document is read strictly: names match
// exactly and repeated or case-variant names are errors.
func ParseClientData(raw []byte, rp RelyingParty) ([]byte, [sha256.Size]byte, error) {
	return parseClientData(raw, rp, createType)
}

// ParseAssertionClientData is ParseClientData for a login (type webauthn.get).
func ParseAssertionClientData(raw []byte, rp RelyingParty) ([]byte, [sha256.Size]byte, error) {
	return parseClientData(raw, rp, getType)
}

func parseClientData(raw []byte, rp RelyingParty, want string) ([]byte, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte

	if len(raw) == 0 || len(raw) > MaxClientDataJSON {
		return nil, zero, fmt.Errorf("%w: size %d", ErrClientData, len(raw))
	}

	// Never silently replace invalid UTF-8 bytes; reject malformed encoding outright.
	if !utf8.Valid(raw) {
		return nil, zero, fmt.Errorf("%w: %w", ErrClientData, errInvalidUTF8)
	}

	members, err := strictObject(raw)
	if err != nil {
		return nil, zero, fmt.Errorf("%w: %w", ErrClientData, err)
	}

	err = rejectCaseVariants(members)
	if err != nil {
		return nil, zero, fmt.Errorf("%w: %w", ErrClientData, err)
	}

	err = checkCeremony(members, rp, want)
	if err != nil {
		return nil, zero, fmt.Errorf("%w: %w", ErrClientData, err)
	}

	challenge, err := echoedChallenge(members)
	if err != nil {
		return nil, zero, fmt.Errorf("%w: %w", ErrClientData, err)
	}

	return challenge, sha256.Sum256(raw), nil
}

func checkedMembers() [5]string {
	return [...]string{"type", "challenge", "origin", "crossOrigin", "topOrigin"}
}

// rejectCaseVariants refuses a member such as "ORIGIN" that case-folds to one we
// read: encoding/json would fold it, so two parsers could disagree about the
// document. strings.EqualFold covers everything encoding/json folds.
func rejectCaseVariants(members map[string]json.RawMessage) error {
	for name := range members {
		for _, checked := range checkedMembers() {
			if name != checked && strings.EqualFold(name, checked) {
				return fmt.Errorf("%w: %q", errCaseVariant, name)
			}
		}
	}

	return nil
}

var (
	errWrongType   = errors.New("wrong ceremony type")
	errWrongOrigin = errors.New("origin is not the relying party's")
	errEmptyChal   = errors.New("empty challenge")
)

func checkCeremony(members map[string]json.RawMessage, rp RelyingParty, want string) error {
	typ, err := requiredString(members, "type")
	if err != nil {
		return err
	}

	if typ != want {
		return fmt.Errorf("%w: %q", errWrongType, typ)
	}

	origin, err := requiredString(members, "origin")
	if err != nil {
		return err
	}

	// Compared exactly: a looser match is how origin checks get bypassed.
	if subtle.ConstantTimeCompare([]byte(origin), []byte(rp.Origin)) != 1 {
		return fmt.Errorf("%w: %q", errWrongOrigin, origin)
	}

	return rejectCrossOrigin(members)
}

func echoedChallenge(members map[string]json.RawMessage) ([]byte, error) {
	encoded, err := requiredString(members, "challenge")
	if err != nil {
		return nil, err
	}

	// Strict decoding gives one spelling, so comparing decoded bytes is exact.
	challenge, err := decodeBase64URL(encoded)
	if err != nil {
		return nil, fmt.Errorf("challenge: %w", err)
	}

	if len(challenge) == 0 {
		return nil, errEmptyChal
	}

	return challenge, nil
}

// strictObject decodes a JSON object into its members, rejecting a repeated name
// and trailing data.
func strictObject(raw []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))

	open, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	if delim, ok := open.(json.Delim); !ok || delim != '{' {
		return nil, errNotObject
	}

	members := make(map[string]json.RawMessage)

	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read key: %w", err)
		}

		name, _ := key.(string)

		var value json.RawMessage

		err = decoder.Decode(&value)
		if err != nil {
			return nil, fmt.Errorf("read value of %q: %w", name, err)
		}

		if _, seen := members[name]; seen {
			return nil, fmt.Errorf("%w: %q", errDuplicateKey, name)
		}

		members[name] = value
	}

	_, err = decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("read close: %w", err)
	}

	_, err = decoder.Token()
	if !errors.Is(err, io.EOF) {
		return nil, errTrailingData
	}

	return members, nil
}

// requiredString returns the string member name; null is not a string.
func requiredString(members map[string]json.RawMessage, name string) (string, error) {
	value, ok := members[name]
	if !ok {
		return "", fmt.Errorf("%w: %q", errMissing, name)
	}

	var out *string

	err := json.Unmarshal(value, &out)
	if err != nil || out == nil {
		return "", fmt.Errorf("%q: %w", name, errNotString)
	}

	return *out, nil
}

// rejectCrossOrigin refuses crossOrigin true, a non-boolean crossOrigin, and any
// topOrigin.
func rejectCrossOrigin(members map[string]json.RawMessage) error {
	if value, ok := members["crossOrigin"]; ok {
		var cross *bool

		err := json.Unmarshal(value, &cross)
		if err != nil || cross == nil {
			return fmt.Errorf("crossOrigin: %w", errNotBool)
		}

		if *cross {
			return errCrossOrigin
		}
	}

	if _, ok := members["topOrigin"]; ok {
		return errCrossOrigin
	}

	return nil
}

var errCrossOrigin = errors.New("cross-origin ceremony is not accepted")
