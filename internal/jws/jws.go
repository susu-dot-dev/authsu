// Package jws signs a JSON Web Token as an RS256 JWS in compact form and does
// nothing else.
//
// authsu only signs JWTs, and every byte is server-controlled. If authsu ever
// has to read or verify a JWT, replace this whole package with a vetted crypto
// library; do not extend it to parse.
package jws

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	// maxSafeInteger is 2^53-1, the largest integer a JavaScript client reads unchanged.
	maxSafeInteger = 1<<53 - 1

	maxKeyIDLen = 64
)

// Reasons a token is not signed: all internal errors, never a request's fault.
var (
	errKey    = errors.New("jws: no signing key")
	errKeyID  = errors.New("jws: the key ID must be 1 to 64 base64url characters")
	errClaims = errors.New("jws: the claims must be a JSON object")
	errNumber = errors.New("jws: a claim is a number that is not an integer within 2^53-1")
)

// Sign returns the compact JWS of claims, signed with key and carrying kid in
// its header. claims must encode as a JSON object whose numbers are all integers
// within 2^53-1, and kid must be 1 to 64 base64url characters; otherwise it
// returns an error and no token. The signature is deterministic.
func Sign(key *rsa.PrivateKey, kid string, claims any) (string, error) {
	if key == nil {
		return "", errKey
	}

	if !validKeyID(kid) {
		return "", errKeyID
	}

	payload, err := encodeClaims(claims)
	if err != nil {
		return "", err
	}

	header := `{"alg":"RS256","kid":"` + kid + `","typ":"JWT"}`
	signingInput := b64([]byte(header)) + "." + b64(payload)
	digest := sha256.Sum256([]byte(signingInput))

	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("jws: sign: %w", err)
	}

	return signingInput + "." + b64(signature), nil
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func validKeyID(kid string) bool {
	return kid != "" && len(kid) <= maxKeyIDLen &&
		strings.Trim(kid, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

func encodeClaims(claims any) ([]byte, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("jws: encode claims: %w", err)
	}

	if !bytes.HasPrefix(payload, []byte("{")) {
		return nil, errClaims
	}

	err = checkNumbers(payload)
	if err != nil {
		return nil, err
	}

	return payload, nil
}

func checkNumbers(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()

	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}

		// coverage:ignore: encoding/json emitted these bytes a moment ago, so they are well formed
		if err != nil {
			return fmt.Errorf("jws: scan claims: %w", err)
		}

		number, isNumber := token.(json.Number)
		if isNumber && !safeInteger(number) {
			return errNumber
		}
	}
}

func safeInteger(n json.Number) bool {
	value, err := strconv.ParseInt(string(n), 10, 64)

	return err == nil && value >= -maxSafeInteger && value <= maxSafeInteger
}
