package stepup_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/stepup"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// prepared builds the body of a decision from the world a test arranged, and may change the world first.
type prepared func(t *testing.T, rg *rig, who session) any

// refusedProof is a decision that must be refused, and the cause the log must keep of it. The client is told one answer
// for all of them, so the cause is the only thing that shows a row was refused for the reason it names and not by an
// earlier check; a row cannot be added without one.
type refusedProof struct {
	body  prepared
	cause string
}

// because pairs a decision with the cause its refusedProof is logged under.
func because(cause string, body prepared) refusedProof { return refusedProof{body: body, cause: cause} }

// The causes the log keeps, as the packages that refuse word them.
const (
	causeTag          = "challenge signature does not match"
	causeExpired      = "challenge has expired"
	causeFuture       = "challenge expires implausibly far ahead"
	causeLength       = "challenge has the wrong length"
	causeVersion      = "challenge has an unknown version"
	causeEmptyChal    = "empty challenge"
	causeType         = "credential type is not public-key"
	causeCeremony     = "wrong ceremony type"
	causeOrigin       = "origin is not the relying party's"
	causeRPID         = "rp id hash does not match"
	causeSignature    = "signature does not verify"
	causeSigEncoding  = "signature: decode base64url"
	causeIDMismatch   = "credential id does not match id and rawId"
	causeNoCredential = "no such credential" //nolint:gosec // a refusal cause, not a credential
	causeOtherAccount = "the passkey belongs to another account"
	causeHandle       = "user handle is not the account's"
	causeNoHandle     = "user handle is missing"
	causeAttested     = "unexpected attested credential data"
	causeExtensionBit = "unexpected extension data"
	causeAuthLength   = "authenticator data is not exactly 37 bytes"
	causeBackup       = "backup eligibility changed"
	causeBackupState  = "backup state set without backup eligibility"
	causeNoClient     = "invalid client data: size 0"
	causeExtensions   = "client extension results for extensions that were not requested"
	causePresence     = "user presence not set"
	causeVerification = "user verification was not performed"
)

// signedBy is a decision whose assertion is made by an authenticator that misbehaves as change says, answering the
// challenge begin issues for approval1.
func signedBy(key func(*rig) passkey, change func(*authenticator)) prepared {
	return func(t *testing.T, rg *rig, who session) any {
		t.Helper()

		a := rg.authenticator(key(rg))
		if change != nil {
			change(&a)
		}

		return a.respond(t, unb64(t, rg.begin(who, approval1).PublicKey.Challenge))
	}
}

const evilOrigin = "https://evil.example"

func adminAKey(rg *rig) passkey { return rg.passkeyA }

func adminBKey(rg *rig) passkey { return rg.passkeyB }

// viaA is signedBy the administrator's own passkey.
func viaA(change func(*authenticator)) prepared { return signedBy(adminAKey, change) }

// edited is a decision as the authenticator made it, then changed.
func edited(edit func(jsonBody)) prepared {
	return func(t *testing.T, rg *rig, who session) any {
		t.Helper()

		body := rg.ceremony(who, rg.passkeyA)
		edit(body)

		return body
	}
}

// answering is a decision answering a challenge the test makes itself.
func answering(challenge func(*testing.T, *rig, session) []byte) prepared {
	return func(t *testing.T, rg *rig, who session) any {
		t.Helper()

		return rg.authenticator(rg.passkeyA).respond(t, challenge(t, rg, who))
	}
}

// begunFor is the challenge begin issues for the approval.
func begunFor(id string) func(*testing.T, *rig, session) []byte {
	return func(t *testing.T, rg *rig, who session) []byte {
		t.Helper()

		return unb64(t, rg.begin(who, id).PublicKey.Challenge)
	}
}

// forgedWith is a challenge made with a key, bound to the account, the approval and the request of the seed, expiring
// after the duration; the session is the caller's.
func forgedWith(
	key func(config.Config) []byte, user, id string, seed byte, expires time.Duration,
) func(*testing.T, *rig, session) []byte {
	return func(t *testing.T, rg *rig, who session) []byte {
		t.Helper()

		return rg.forge(key(rg.config()), who, user, id, seed, rg.now.Add(expires))
	}
}

func approvalKey(c config.Config) []byte     { return c.ApprovalKey }
func loginKey(c config.Config) []byte        { return c.LoginKey }
func registrationKey(c config.Config) []byte { return c.RegistrationKey }
func oauthKey(c config.Config) []byte        { return c.OAuthRequestKey }

// mangled is the challenge begin issues, changed.
func mangled(change func([]byte) []byte) prepared {
	return answering(func(t *testing.T, rg *rig, who session) []byte {
		t.Helper()

		return change(begunFor(approval1)(t, rg, who))
	})
}

func flipped(at int) func([]byte) []byte {
	return func(made []byte) []byte {
		made[at] ^= 1

		return made
	}
}

// bindingRefusals are challenges that are not bound to this account, session, approval and request.
func bindingRefusals() map[string]refusedProof {
	const minute = time.Minute

	return map[string]refusedProof{
		"a challenge begun for another approval": because(causeTag,
			answering(begunFor(approval2))),
		"a challenge begun in another session": because(causeTag,
			func(t *testing.T, rg *rig, _ session) any {
				t.Helper()

				again := rg.signIn(adminA, roleAdmin)

				return rg.authenticator(rg.passkeyA).respond(t, begunFor(approval1)(t, rg, again))
			}),
		"the request changed after begin": because(causeTag,
			func(t *testing.T, rg *rig, who session) any {
				t.Helper()

				body := rg.ceremony(who, rg.passkeyA)
				rg.edit(func(a *store.Approval) { a.RequestHash = bytes.Repeat([]byte{9}, 32) })

				return body
			}),
		"a challenge bound to another account": because(causeTag,
			answering(forgedWith(approvalKey, adminB, approval1, 1, minute))),
		"a challenge bound to another approval": because(causeTag,
			answering(forgedWith(approvalKey, adminA, approval2, 1, minute))),
		"a challenge bound to another request": because(causeTag,
			answering(forgedWith(approvalKey, adminA, approval1, 2, minute))),
		"a challenge made with the login key": because(causeTag,
			answering(forgedWith(loginKey, adminA, approval1, 1, minute))),
		"a challenge made with the registration key": because(causeTag,
			answering(
				forgedWith(registrationKey, adminA, approval1, 1, minute))),
		"a challenge made with the oauth key": because(causeTag,
			answering(forgedWith(oauthKey, adminA, approval1, 1, minute))),
	}
}

// challengeRefusals are challenges that are expired, malformed or damaged.
func challengeRefusals() map[string]refusedProof {
	return map[string]refusedProof{
		"a challenge that has expired": because(causeExpired,
			answering(forgedWith(approvalKey, adminA, approval1, 1, -time.Second))),
		"a challenge that expires at the clock": because(causeExpired,
			answering(forgedWith(approvalKey, adminA, approval1, 1, 0))),
		"a challenge that outlives any issued": because(causeFuture,
			answering(
				forgedWith(approvalKey, adminA, approval1, 1, stepup.ChallengeTTL+time.Minute))),
		"a challenge that is empty": because(causeEmptyChal,
			answering(func(*testing.T, *rig, session) []byte { return nil })),
		"a challenge that is garbage": because(causeVersion,
			answering(func(*testing.T, *rig, session) []byte {
				return bytes.Repeat([]byte{7}, 73)
			})),
		"a challenge that is truncated": because(causeLength,
			mangled(func(made []byte) []byte { return made[:72] })),
		"a challenge with an extra byte": because(causeLength,
			mangled(func(made []byte) []byte { return append(made, 0) })),
		"a challenge with a flipped tag": because(causeTag,
			mangled(func(made []byte) []byte { return flipped(len(made) - 1)(made) })),
		"a challenge with a flipped nonce": because(causeTag,
			mangled(flipped(20))),
	}
}

func stranger(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// passkeyRefusals are assertions that are not an answer of the administrator's own passkey, or that the
// authenticator should never have made.
func passkeyRefusals(t *testing.T) map[string]refusedProof {
	t.Helper()

	return map[string]refusedProof{
		"the authenticator of another account, signing the right challenge": because(causeOtherAccount,
			signedBy(adminBKey, nil)),
		"an unknown credential": because(causeNoCredential,
			viaA(func(a *authenticator) { a.credID = []byte("none") })),
		"a signature by another key": because(causeSignature,
			viaA(func(a *authenticator) { a.key = stranger(t) })),
		"user verification missing": because(causeVerification,
			viaA(func(a *authenticator) { a.flags = flagUP })),
		"user presence missing": because(causePresence,
			viaA(func(a *authenticator) { a.flags = flagUV })),
		"another relying party": because(causeRPID,
			viaA(func(a *authenticator) { a.rpID = "evil.example" })),
		"another origin": because(causeOrigin,
			viaA(func(a *authenticator) { a.origin = evilOrigin })),
		"a registration ceremony's client data": because(causeCeremony,
			viaA(func(a *authenticator) {
				a.clientDataType = "webauthn.create"
			})),
		"another user handle": because(causeHandle,
			viaA(func(a *authenticator) { a.handle = []byte("handle-of-someone-else") })),
		"extension data": because(causeExtensionBit,
			viaA(func(a *authenticator) { a.flags |= flagED })),
		"attested credential data": because(causeAttested,
			viaA(func(a *authenticator) {
				a.flags |= flagAT
			})),
		"backup eligibility that changed": because(causeBackup,
			viaA(func(a *authenticator) { a.flags |= flagBE })),
		"backup state without eligibility": because(causeBackupState,
			viaA(func(a *authenticator) { a.flags |= flagBS })),
		"authenticator data with trailing bytes": because(causeAuthLength,
			viaA(func(a *authenticator) { a.trailing = []byte{1} })),
	}
}

// envelopeRefusals are bodies whose members are missing or are not what a browser sends.
func envelopeRefusals() map[string]refusedProof {
	return map[string]refusedProof{
		"a credential of another type": because(causeType,
			edited(func(b jsonBody) { b.set("credential.type", "password") })),
		"client extension results": because(causeExtensions,
			edited(func(b jsonBody) {
				b.set("credential.clientExtensionResults", jsonBody{"appid": true})
			})),
		"no user handle": because(causeNoHandle,
			edited(func(b jsonBody) { b.set("credential.response.userHandle", "") })),
		"an id that is not the raw id": because(causeIDMismatch,
			edited(func(b jsonBody) { b.set("credential.id", b64([]byte("another"))) })),
		"a signature that is not base64": because(causeSigEncoding,
			edited(func(b jsonBody) { b.set("credential.response.signature", "!!") })),
		"a signature that is empty": because(causeSignature,
			edited(func(b jsonBody) { b.set("credential.response.signature", "") })),
		"client data that is empty": because(causeNoClient,
			edited(func(b jsonBody) { b.set("credential.response.clientDataJSON", "") })),
		"authenticator data that is empty": because(causeAuthLength,
			edited(func(b jsonBody) {
				b.set("credential.response.authenticatorData", "")
			})),
		"members missing": because(causeNoClient,
			edited(func(b jsonBody) { b.remove("credential.response") })),
	}
}

// proofRefusals are the decisions that fail as one 403, whatever is wrong with the proof, and write nothing.
func proofRefusals(t *testing.T) map[string]refusedProof {
	t.Helper()

	all := map[string]refusedProof{}

	for _, group := range []map[string]refusedProof{
		bindingRefusals(), challengeRefusals(), passkeyRefusals(t), envelopeRefusals(),
	} {
		maps.Copy(all, group)
	}

	return all
}

// TestAnyFailureOfTheProofIsOneAnswer: whatever is wrong with the passkey's answer, the client is told the same 403
// and nothing is written; the approval is still pending and can be approved by a correct answer. The log keeps the
// cause, and each row names its own, so a row that was refused by an earlier check than the one it is about fails.
func TestAnyFailureOfTheProofIsOneAnswer(t *testing.T) {
	t.Parallel()

	for name, refused := range proofRefusals(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			who := rg.signIn(adminA, roleAdmin)

			body := refused.body(t, rg, who)

			rec := rg.patch(who, approval1, body)

			wantFailure(t, rg, rec, http.StatusForbidden, bodyInvalidProof, stepup.CodeInvalidProof)

			logged := rg.logs()
			if len(logged) != 1 || !strings.Contains(logged[0].Error(), refused.cause) {
				t.Errorf("logged %v, want a cause containing %q", logged, refused.cause)
			}

			if got := rg.store.called(methodApprove); got != 0 {
				t.Errorf("a refused proof reached the write %d times", got)
			}

			// A correct answer still approves it: a bad one spends nothing.
			good := rg.patch(who, approval1, rg.ceremony(who, rg.passkeyA))
			if good.Code != http.StatusOK {
				t.Errorf("a correct answer after a bad one = %d %s", good.Code, good.Body)
			}
		})
	}
}
