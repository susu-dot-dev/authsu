package auth

import (
	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
)

// Sealer encrypts a secret to a recipient (internal/seal.Seal in production).
type Sealer func(recipient []byte, plaintext string) (string, error)

// CodePublicKeyRequired is a secret requested without the public key it must be sealed to.
const CodePublicKeyRequired = "public_key_required"

// Recipient parses the request's publicKey member (nil when absent or null), which every caller of a route that
// issues a secret must send.
func Recipient(raw *string) result.Result[input.PublicKey] {
	if raw == nil {
		return result.Fail[input.PublicKey](
			apierr.New(apierr.BadRequest, CodePublicKeyRequired,
				"publicKey is required: a secret is only sent sealed to a key"))
	}

	return result.Of(input.ParsePublicKey(*raw))
}

// SealTo is the secret sealed to the recipient. A recipient that cannot be sealed to is a 400, and nothing has been
// created.
func SealTo(seal Sealer, to input.PublicKey, secret string) result.Result[string] {
	sealed, err := seal(to.Recipient(), secret)
	if err != nil {
		return result.Fail[string](
			apierr.New(apierr.BadRequest, input.CodeInvalidPublicKey, "publicKey cannot be sealed to").WithCause(err))
	}

	return result.Ok(sealed)
}
