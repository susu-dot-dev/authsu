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

// Recipient decides who a secret in a response is sealed to, from the request's
// publicKey member (nil when absent or null) and the credential. Only a session
// may omit the key; every other credential is refused. The result is the zero
// PublicKey when the secret is to be sent in plaintext.
func Recipient(who Principal, raw *string) result.Result[input.PublicKey] {
	if raw != nil {
		return result.Of(input.ParsePublicKey(*raw))
	}

	if who.Kind == KindSession {
		return result.Ok(input.PublicKey{})
	}

	return result.Fail[input.PublicKey](
		apierr.New(apierr.BadRequest, CodePublicKeyRequired,
			"publicKey is required: a secret is only sent to this credential sealed to a key"))
}

// SealTo is the secret as the response carries it: sealed to the recipient, or
// "" when there is none. A recipient that cannot be sealed to is a 400, and
// nothing has been created.
func SealTo(seal Sealer, to input.PublicKey, secret string) result.Result[string] {
	if !to.Present() {
		return result.Ok("")
	}

	sealed, err := seal(to.Recipient(), secret)
	if err != nil {
		return result.Fail[string](
			apierr.New(apierr.BadRequest, input.CodeInvalidPublicKey, "publicKey cannot be sealed to").WithCause(err))
	}

	return result.Ok(sealed)
}
