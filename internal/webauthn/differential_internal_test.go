package webauthn

import (
	"bytes"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
)

func clientDataWith(members ...string) []byte {
	return []byte("{" + strings.Join(members, ",") + "}")
}

const (
	typeMember   = `"type":"webauthn.create"`
	originMember = `"origin":"` + testOrigin + `"`
)

func challengeMember() string {
	return `"challenge":"` + base64.RawURLEncoding.EncodeToString([]byte(testChalText)) + `"`
}

func withRawClient(raw []byte) func(*response) {
	return func(r *response) { r.rawClient = raw }
}

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// TestVerifyRejectsAmbiguousClientData: go-webauthn accepts every one of these; we must not.
func TestVerifyRejectsAmbiguousClientData(t *testing.T) {
	t.Parallel()

	raw := func(members ...string) func(*response) { return withRawClient(clientDataWith(members...)) }
	plus := func(extra string) func(*response) { return raw(typeMember, challengeMember(), originMember, extra) }
	challengeIs := func(value string) func(*response) { return raw(typeMember, `"challenge":`+value, originMember) }

	runRejections(t, map[string]rejection{
		// go-webauthn keeps the last value, so a proxy and a verifier could disagree.
		"origin repeated, evil first": {
			mutate:  raw(typeMember, challengeMember(), `"origin":"https://evil.example"`, originMember),
			wantErr: ErrClientData,
		},
		"origin name in upper case": {
			mutate: raw(typeMember, challengeMember(), `"ORIGIN":"`+testOrigin+`"`), wantErr: ErrClientData,
		},
		// encoding/json would read the evil origin here.
		"ORIGIN beside origin": {
			mutate:  raw(typeMember, challengeMember(), originMember, `"ORIGIN":"https://evil.example"`),
			wantErr: ErrClientData,
		},
		// An escaped spelling is still the same name.
		"type repeated through an escape": {
			mutate:  raw(typeMember, `"\u0074ype":"webauthn.get"`, challengeMember(), originMember),
			wantErr: ErrClientData,
		},
		"type with an escaped NUL": {
			mutate: raw(`"type":"webauthn.create\u0000"`, challengeMember(), originMember), wantErr: ErrClientData,
		},
		// go-webauthn ignores an empty topOrigin.
		"topOrigin empty": {mutate: plus(`"topOrigin":""`), wantErr: ErrClientData},
		"topOrigin null":  {mutate: plus(`"topOrigin":null`), wantErr: ErrClientData},
		// null is not a boolean; encoding/json reads it as false.
		"crossOrigin null":     {mutate: plus(`"crossOrigin":null`), wantErr: ErrClientData},
		"crossOrigin a number": {mutate: plus(`"crossOrigin":0`), wantErr: ErrClientData},
		// Deliberate deviation: a leading BOM is refused.
		"byte order mark": {
			mutate: withRawClient(concat([]byte("\xef\xbb\xbf"),
				clientDataWith(typeMember, challengeMember(), originMember))),
			wantErr: ErrClientData,
		},
		"challenge padded":                   {mutate: challengeIs(`"AAA="`), wantErr: ErrClientData},
		"challenge in the standard alphabet": {mutate: challengeIs(`"AA+/"`), wantErr: ErrClientData},
		"challenge is a number":              {mutate: challengeIs(`1`), wantErr: ErrClientData},
		"challenge is null":                  {mutate: challengeIs(`null`), wantErr: ErrClientData},
	})
}

// TestVerifyRejectsOriginsNotAsSerialized: a browser-serialized origin has no path, userinfo or
// default port, and a lower-case host.
func TestVerifyRejectsOriginsNotAsSerialized(t *testing.T) {
	t.Parallel()

	origin := func(value string) rejection {
		return rejection{
			mutate:  withRawClient(clientDataWith(typeMember, challengeMember(), `"origin":"`+value+`"`)),
			edit:    nil,
			wantErr: ErrClientData,
		}
	}

	runRejections(t, map[string]rejection{
		"with a path":            origin(testOrigin + "/path"),
		"with userinfo":          origin("https://evil@auth.example.com"),
		"host in upper case":     origin("https://AUTH.EXAMPLE.COM"),
		"with the default port":  origin(testOrigin + ":443"),
		"over http":              origin("http://auth.example.com"),
		"with an escaped NUL":    origin(testOrigin + `\u0000`),
		"with a raw NUL":         origin(testOrigin + "\x00"),
		"with invalid UTF-8":     origin(testOrigin + "\xff"),
		"with a lone surrogate":  origin(testOrigin + `\ud800`),
		"with a homoglyph host":  origin("https://\u0430uth.example.com"),
		"with a trailing space":  origin(testOrigin + " "),
		"with a trailing escape": origin(testOrigin + `\/`),
	})
}

func TestVerifyRejectsAmbiguousAttestation(t *testing.T) {
	t.Parallel()

	base := validResponse(t)
	authData := base.authData(t)

	object := func(members map[any]any) func(*response) {
		return func(r *response) { r.rawAttObject = mustCBOR(t, members) }
	}

	runRejections(t, map[string]rejection{
		"fmt as a byte string": {
			mutate: object(map[any]any{
				memberFmt: []byte(noneFormat), memberAttStmt: map[string]any{}, memberAuthData: authData,
			}),
			wantErr: ErrAttestation,
		},
		"authData as a text string": {
			mutate: object(map[any]any{
				memberFmt: noneFormat, memberAttStmt: map[string]any{}, memberAuthData: string(authData),
			}),
			wantErr: ErrAttestation,
		},
		"attStmt as an array": {
			mutate:  object(map[any]any{memberFmt: noneFormat, memberAttStmt: []any{}, memberAuthData: authData}),
			wantErr: ErrAttestation,
		},
		"attStmt as CBOR null": {
			mutate:  object(map[any]any{memberFmt: noneFormat, memberAttStmt: nil, memberAuthData: authData}),
			wantErr: ErrAttestation,
		},
		"clientDataJSON with invalid UTF-8 in unknown member": {
			mutate: withRawClient(clientDataWith(
				typeMember, challengeMember(), originMember, `"x":"`+"\xff"+`"`)),
			wantErr: ErrClientData,
		},
		"an integer member": {
			mutate:  object(map[any]any{memberFmt: noneFormat, memberAttStmt: map[string]any{}, memberAuthData: authData, 1: 1}),
			wantErr: ErrAttestation,
		},
		// A case-folded second spelling is caught as a repeat.
		"fmt and FMT": {
			mutate: object(map[any]any{
				memberFmt: noneFormat, "FMT": "packed", memberAttStmt: map[string]any{}, memberAuthData: authData,
			}),
			wantErr: ErrAttestation,
		},
		"fmt with a NUL":   {mutate: func(r *response) { r.format = noneFormat + "\x00" }, wantErr: ErrAttestation},
		"fmt in uppercase": {mutate: func(r *response) { r.format = "NONE" }, wantErr: ErrAttestation},
		"fmt with invalid UTF-8": {
			mutate: func(r *response) {
				// A hand-written text string "non\xff" the encoder refuses.
				r.rawAttObject = concat([]byte{0xa3},
					mustCBOR(t, memberFmt), []byte{0x64, 'n', 'o', 'n', 0xff},
					mustCBOR(t, memberAttStmt), []byte{0xa0},
					mustCBOR(t, memberAuthData), mustCBOR(t, authData))
			},
			wantErr: ErrAttestation,
		},
	})
}

func p256Prime(tb testing.TB) *big.Int {
	tb.Helper()

	p, ok := new(big.Int).SetString("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
	if !ok {
		tb.Fatal("parse p")
	}

	return p
}

// smallXPoint is a point whose x+p still fits in 32 bytes: a non-canonical encoding.
func smallXPoint(tb testing.TB) (*big.Int, *big.Int) {
	tb.Helper()

	p := p256Prime(tb)

	b, ok := new(big.Int).SetString("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
	if !ok {
		tb.Fatal("parse b")
	}

	const searchLimit = 100

	for i := int64(1); i < searchLimit; i++ {
		x := big.NewInt(i)
		// y² = x³ - 3x + b
		rhs := new(big.Int).Exp(x, big.NewInt(3), p)
		rhs.Sub(rhs, new(big.Int).Mul(big.NewInt(3), x))
		rhs.Add(rhs, b)
		rhs.Mod(rhs, p)

		if y := new(big.Int).ModSqrt(rhs, p); y != nil {
			return x, y
		}
	}

	tb.Fatal("no small-x point")

	return nil, nil
}

func coord(v *big.Int) []byte { return v.FillBytes(make([]byte, coordinateLen)) }

func TestPublicKeyRejectsAmbiguousKeys(t *testing.T) {
	t.Parallel()

	x, y := smallXPoint(t)
	nonCanonicalX := new(big.Int).Add(x, p256Prime(t))
	valid := validKey(t)
	validX, _ := valid[-2].([]byte)

	withKey := func(edit func(coseMap)) func(*response) {
		return func(r *response) { r.key = keyWith(t, edit) }
	}

	runRejections(t, map[string]rejection{
		// x+p is on the curve; crypto/ecdh refuses an unreduced coordinate.
		"x not reduced mod p": {
			mutate:  withKey(func(k coseMap) { k[-2], k[-3] = coord(nonCanonicalX), coord(y) }),
			wantErr: ErrPublicKey,
		},
		"x with a leading zero byte": {
			mutate:  withKey(func(k coseMap) { k[-2] = append([]byte{0}, validX...) }),
			wantErr: ErrPublicKey,
		},
		"the point at infinity": {
			mutate:  withKey(func(k coseMap) { k[-2], k[-3] = make([]byte, coordinateLen), make([]byte, coordinateLen) }),
			wantErr: ErrPublicKey,
		},
		"curve P-384":           {mutate: withKey(func(k coseMap) { k[-1] = 2 }), wantErr: ErrPublicKey},
		"algorithm ESP256 (-9)": {mutate: withKey(func(k coseMap) { k[3] = -9 }), wantErr: ErrPublicKey},
		"key type OKP":          {mutate: withKey(func(k coseMap) { k[1] = 1 }), wantErr: ErrPublicKey},
		// go-webauthn keeps unknown parameters, including a private key; we refuse them.
		"kid present": {mutate: withKey(func(k coseMap) { k[2] = []byte("kid") }), wantErr: ErrPublicKey},
	})
}

func TestPublicKeyRejectsMistypedKeys(t *testing.T) {
	t.Parallel()

	valid := validKey(t)
	validX, _ := valid[-2].([]byte)

	withKey := func(edit func(coseMap)) func(*response) {
		return func(r *response) { r.key = keyWith(t, edit) }
	}

	runRejections(t, map[string]rejection{
		"key type as a float":   {mutate: withKey(func(k coseMap) { k[1] = 2.0 }), wantErr: ErrPublicKey},
		"key type as a boolean": {mutate: withKey(func(k coseMap) { k[1] = true }), wantErr: ErrPublicKey},
		"x as a text string": {
			mutate:  withKey(func(k coseMap) { k[-2] = string(validX) }),
			wantErr: ErrPublicKey,
		},
		"labels as text": {
			mutate: func(r *response) {
				r.key = mustCBOR(t, map[string]any{"1": 2, "3": -7, "-1": 1, "-2": valid[-2], "-3": valid[-3]})
			},
			wantErr: ErrPublicKey,
		},
		"kty given as both 1 and \"1\"": {
			mutate: func(r *response) {
				r.key = mustCBOR(t, map[any]any{1: 2, "1": 2, 3: -7, -1: 1, -2: valid[-2], -3: valid[-3]})
			},
			wantErr: ErrPublicKey,
		},
		"algorithm below int64": {
			mutate: func(r *response) {
				// {1: 2, 3: -2^64, ...}: a negative integer no int64 holds.
				r.key = concat(
					[]byte{0xa5, 0x01, 0x02, 0x03, 0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x20, 0x01, 0x21},
					mustCBOR(t, valid[-2]), []byte{0x22}, mustCBOR(t, valid[-3]))
			},
			wantErr: ErrPublicKey,
		},
		"x as an array of bytes": {
			// Refused by the collection bound before the type.
			mutate: withKey(func(k coseMap) {
				items := make([]any, 0, len(validX))
				for _, b := range validX {
					items = append(items, b)
				}

				k[-2] = items
			}),
			wantErr: ErrPublicKey,
		},
	})
}

// TestPublicKeyAcceptsTheOtherRoot: the second y for an x is a valid key, so validation is a real
// curve check.
func TestPublicKeyAcceptsTheOtherRoot(t *testing.T) {
	t.Parallel()

	x, y := smallXPoint(t)

	for name, root := range map[string]*big.Int{"y": y, "p-y": new(big.Int).Sub(p256Prime(t), y)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			resp := validResponse(t)
			resp.key = coseMap{1: 2, 3: -7, -1: 1, -2: coord(x), -3: coord(root)}

			_, err := Verify(resp.build(t), testRP())
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

// TestVerifyRejectsAlternativeBase64: go-webauthn strips trailing "=", so it accepts padded
// spellings.
func TestVerifyRejectsAlternativeBase64(t *testing.T) {
	t.Parallel()

	pad := func(s string) string { return s + strings.Repeat("=", (4-len(s)%4)%4) }

	runRejections(t, map[string]rejection{
		"id padded":    {edit: func(reg *Registration) { reg.ID += "=" }, wantErr: ErrAuthData},
		"rawId padded": {edit: func(reg *Registration) { reg.RawID += "=" }, wantErr: ErrAuthData},
		"clientDataJSON padded": {
			edit:    func(reg *Registration) { reg.ClientDataJSON = pad(reg.ClientDataJSON) + "=" },
			wantErr: ErrClientData,
		},
		"attestationObject in the standard alphabet": {
			edit: func(reg *Registration) {
				raw, _ := base64.RawURLEncoding.DecodeString(reg.AttestationObject)
				std := base64.RawStdEncoding.EncodeToString(raw)

				if !strings.ContainsAny(std, "+/") {
					t.Fatal("fixture has no character that differs between the alphabets")
				}

				reg.AttestationObject = std
			},
			wantErr: ErrAttestation,
		},
	})
}

// flipUnusedBit decodes to the same bytes under a lenient decoder.
func flipUnusedBit(tb testing.TB, encoded string) string {
	tb.Helper()

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	if n := len(encoded) % 4; n != 2 && n != 3 {
		tb.Fatalf("%d characters leave no unused bits", len(encoded))
	}

	last := strings.IndexByte(alphabet, encoded[len(encoded)-1])

	return encoded[:len(encoded)-1] + string(alphabet[last^1])
}

// TestVerifyRejectsNonCanonicalBase64: each value has exactly one acceptable spelling; Go's decoder
// skips CR and LF even in Strict mode.
func TestVerifyRejectsNonCanonicalBase64(t *testing.T) {
	t.Parallel()

	// 73 bytes, so the encoding has unused bits.
	challenge := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("z", 73)))
	withChallenge := func(value string) func(*response) {
		return withRawClient(clientDataWith(typeMember, `"challenge":"`+value+`"`, originMember))
	}

	// 25 bytes, so the encoding has unused bits.
	longerID := func(r *response) { r.credID = []byte("credential-id-0123456789!") }
	insert := func(s, extra string) string { return s[:4] + extra + s[4:] }

	runRejections(t, map[string]rejection{
		"challenge with a newline":         {mutate: withChallenge(insert(challenge, `\n`)), wantErr: ErrClientData},
		"challenge with a carriage return": {mutate: withChallenge(insert(challenge, `\r`)), wantErr: ErrClientData},
		"challenge with unused bits set":   {mutate: withChallenge(flipUnusedBit(t, challenge)), wantErr: ErrClientData},
		"clientDataJSON with CR LF": {
			edit:    func(reg *Registration) { reg.ClientDataJSON = insert(reg.ClientDataJSON, "\r\n") },
			wantErr: ErrClientData,
		},
		"attestationObject with a newline": {
			edit:    func(reg *Registration) { reg.AttestationObject = insert(reg.AttestationObject, "\n") },
			wantErr: ErrAttestation,
		},
		"id with a newline":    {edit: func(reg *Registration) { reg.ID = insert(reg.ID, "\n") }, wantErr: ErrAuthData},
		"rawId with a newline": {edit: func(reg *Registration) { reg.RawID = insert(reg.RawID, "\n") }, wantErr: ErrAuthData},
		"id with unused bits set": {
			mutate:  longerID,
			edit:    func(reg *Registration) { reg.ID = flipUnusedBit(t, reg.ID) },
			wantErr: ErrAuthData,
		},
		"rawId with unused bits set": {
			mutate:  longerID,
			edit:    func(reg *Registration) { reg.RawID = flipUnusedBit(t, reg.RawID) },
			wantErr: ErrAuthData,
		},
	})
}

// TestVerifyRejectsCaseFoldedCBORNames: fxamacker/cbor folds case unless told otherwise; "FMT" must
// be refused.
func TestVerifyRejectsCaseFoldedCBORNames(t *testing.T) {
	t.Parallel()

	authData := validResponse(t).authData(t)

	object := func(fmtName, stmtName, dataName string) func(*response) {
		return func(r *response) {
			r.rawAttObject = mustCBOR(t, map[string]any{fmtName: noneFormat, stmtName: map[string]any{}, dataName: authData})
		}
	}

	runRejections(t, map[string]rejection{
		"FMT":      {mutate: object("FMT", memberAttStmt, memberAuthData), wantErr: ErrAttestation},
		"ATTSTMT":  {mutate: object(memberFmt, "ATTSTMT", memberAuthData), wantErr: ErrAttestation},
		"AuthData": {mutate: object(memberFmt, memberAttStmt, "AuthData"), wantErr: ErrAttestation},
	})
}

func TestVerifyRejectsNonCanonicalCBOR(t *testing.T) {
	t.Parallel()

	base := validResponse(t)
	authData := base.authData(t)
	key := validKey(t)

	// keyBytes writes {1: kty, 3: -7, -1: 1, -2: x, -3: y} in the given order.
	keyBytes := func(label1, kty []byte, xFirst bool) []byte {
		x := concat([]byte{0x21}, mustCBOR(t, key[-2]))
		y := concat([]byte{0x22}, mustCBOR(t, key[-3]))

		if !xFirst {
			x, y = y, x
		}

		return concat([]byte{0xa5}, label1, kty, []byte{0x03, 0x26, 0x20, 0x01}, x, y)
	}

	// object writes the members in the given order.
	object := func(fmtValue []byte, order ...string) func(*response) {
		return func(r *response) {
			values := map[string][]byte{
				memberFmt: fmtValue, memberAttStmt: {0xa0}, memberAuthData: mustCBOR(t, authData),
			}

			parts := make([][]byte, 0, 1+2*len(order))
			parts = append(parts, []byte{0xa3})

			for _, name := range order {
				parts = append(parts, mustCBOR(t, name), values[name])
			}

			r.rawAttObject = concat(parts...)
		}
	}

	canonicalFmt := mustCBOR(t, noneFormat)
	longFmt := append([]byte{0x78, 0x04}, noneFormat...) // "none" with a one-byte length prefix

	runRejections(t, map[string]rejection{
		"attestation object members out of order": {
			mutate:  object(canonicalFmt, memberAuthData, memberFmt, memberAttStmt),
			wantErr: ErrAttestation,
		},
		"fmt length not minimal": {
			mutate:  object(longFmt, memberFmt, memberAttStmt, memberAuthData),
			wantErr: ErrAttestation,
		},
		"key label 1 not minimal": {
			mutate:  func(r *response) { r.key = keyBytes([]byte{0x18, 0x01}, []byte{0x02}, true) },
			wantErr: ErrPublicKey,
		},
		"key type value not minimal": {
			mutate:  func(r *response) { r.key = keyBytes([]byte{0x01}, []byte{0x18, 0x02}, true) },
			wantErr: ErrPublicKey,
		},
		"key labels out of order": {
			mutate:  func(r *response) { r.key = keyBytes([]byte{0x01}, []byte{0x02}, false) },
			wantErr: ErrPublicKey,
		},
	})
}

// TestVerifyAcceptsByDesign: inputs accepted on purpose; each means the same to every JSON parser.
func TestVerifyAcceptsByDesign(t *testing.T) {
	t.Parallel()

	authData := validResponse(t).authData(t)

	object := func(members map[string]any) func(*response) {
		return func(r *response) { r.rawAttObject = mustCBOR(t, members) }
	}

	tests := map[string]func(*response){
		// Escapes are JSON and are decoded before comparison.
		"origin with escaped slashes": withRawClient(clientDataWith(
			typeMember, challengeMember(), `"origin":"https:\/\/auth.example.com"`)),
		"type name escaped": withRawClient(clientDataWith(
			`"\u0074ype":"webauthn.create"`, challengeMember(), originMember)),
		// tokenBinding is reserved and not verified.
		"tokenBinding with an unknown status": withRawClient(clientDataWith(
			typeMember, challengeMember(), originMember, `"tokenBinding":{"status":"bogus"}`)),
		// A missing attStmt is the empty statement.
		"attStmt missing": object(map[string]any{memberFmt: noneFormat, memberAuthData: authData}),
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			resp := validResponse(t)
			mutate(&resp)

			_, err := Verify(resp.build(t), testRP())
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}
