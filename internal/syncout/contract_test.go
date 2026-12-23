package syncout_test

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/jws"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

//nolint:gochecknoglobals // a test flag is a global by construction
var update = flag.Bool("update", false, "rewrite testdata/messages.json")

// contractKeyDER is the key the checked-in examples are signed with: a 2048 bit PKCS#8 RSA key made with openssl for
// tests only. RS256 (PKCS#1 v1.5) is deterministic, so the same claims always give the same bytes.
const contractKeyDER = "" +
	"MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC6lbbip9uVmgRj75gQslm3gzvarRtR" +
	"vhlPPms2PFrWam92j3ys4yCcRxp1_CERC63ySVNywcx-kLSU8k64bv2rx8j3gE7zJd8CXj4k9oPKFsju" +
	"EiHq9rnPTdE_ZAG17MBSOw3YlniBVENw6NVod9ho5YQXhsOlmaQmeTRPnAIWwXHwVPjmXFDJKq2UdZyE" +
	"kXlN3fUE_esC2nAoGAK5z23R1wIVtidTHxjHYAyaQs59qSj1zKNXdduXWRlnZW0CpFRuBoCP2p_aicy4" +
	"9EhkzAhtC-burVKr-XKu8e2-_4cSlAxtbyCDNLV53-_NIYbrq7Y6kuOKPvt9xboUPb0Rm7exAgMBAAEC" +
	"ggEATG5TslkMbCXhMobNBdnpQnExrYxHqp5yg7GP_XGPzFFhQ3HXooKPszS1NCuJ6A-eu6cp1dJpUFc6" +
	"geEYOhjNNPbr7ebTcGrNBY1Ra5bHuZrHyC4JUtSqnK7Fzm_K-5j11zl1nIlW57N6xN-7u8WMErwh9fkw" +
	"X7-mLFRuB0Zi3KrCSAIepMKYiQlLyIKCFasg-BhI-IUV8EFwLhlqVTFPE2UADDdiUKGehItd9-l4hEsL" +
	"VuPHRx2_2bDSfhy-hUqo9lxEuFWaxKSGOj4Je5eQ-XMvnLa5fFfeIG7ZpJrjxv2p2jLfa5-P359CeTvL" +
	"8dM42BaH5YztwY8f7seLNhYYmQKBgQDfCZvvd1JvGrXeKpRkss25LZFBk0uaAH26OBqrF_BOXA26jpSB" +
	"QzU7n_Id6USPhBlterWPietw0D0GxXlyK2lh1nAr-EDjp50pPyjWurkO8tuzovuxr6TvGgLxD9OEfe0A" +
	"Z4DjkTGC8mu4rfzdXe_wsFPWeSz4-9hmVCQFA2mvuwKBgQDWKPSD8TXjBR6xh6-lGUqLIhl2zrCYejIj" +
	"bshMt6yKxSSeimXror9cb_D4LUn-r66EhEWmIcBwKU273cHTRDurgISLlt9prFKgPs2jzrhSNVtZf1Ff" +
	"MnFddFmFZU1OQiwtwywvzNnzMxugTDAmvoIEGhdhyFeIbLX8XVU5D2wxgwKBgQDKNbMLi3nQQz4p2x7I" +
	"oRdE0RxFgJ5lVBao816ySbTTxj-oKMZY3y7vDNb86VUAbLqE-GCNb3RmxlTdw8GUkeksC7eNFbj27Sre" +
	"j2WeMJHBDMvFdHmPIfh90m5iUX_qOiTaXfyL1UI3P0QMnqmHpTf5VlPcOeZdIi-SrqwtY2e5KwKBgBUU" +
	"lPUD4k0FbP8Gnyh-M9M8OQtzzvhDVvob5oV-svI585_TebLXI0UDE9IqCxWRz3jl2EFBI0MnHaq3amPU" +
	"XJdGIEXpRPaO6tcxN2a_a29UJzjJCoZ3XadYU5OI5DIm21hp1MijvnRs_HQr67V0nTGwK8sJQGyCXuuH" +
	"eGMUfI7nAoGBANqYDqC2Gcw48cFNZMna-V3sxqYW1kspK9-eEDJSj7Bq8h-DSJ2LGO9DBcrn0P9l1mdC" +
	"zxRBnHpC3sp77Nn8uePUhZ8VFQDtQiAAsnikd2Qk_iPONSk5h9fLuvlkEjSEOIEFTIgMyYRl3RyUyZRC" +
	"2za5CsmpmJmPl6pC739OKBgO"

type example struct {
	Name string `json:"name"`

	// Claims is what the body decodes to, so a consumer in any language can compare it directly.
	Claims json.RawMessage `json:"claims"`

	// JWS is the exact body sent to the queue.
	JWS string `json:"jws"`
}

type examplesFile struct {
	// JWK is the public key the examples verify with, as the key set at /.well-known/jwks.json lists it.
	JWK      config.JWK `json:"jwk"`
	Examples []example  `json:"examples"`
}

func contractKey(t *testing.T) config.SigningKey {
	t.Helper()

	key, err := config.ParseSigningKey(contractKeyDER)
	if err != nil {
		t.Fatalf("ParseSigningKey: %v", err)
	}

	return key
}

//nolint:gochecknoglobals // a fixed order shared by the examples
var contractSubjects = []syncout.Marker{
	{Kind: syncout.KindUser, ID: "11111111-1111-4111-8111-111111111111", Seq: 1},
	{Kind: syncout.KindAgent, ID: "33333333-3333-4333-8333-333333333333", Seq: 2},
	{Kind: syncout.KindOrg, ID: "22222222-2222-4222-8222-222222222222", Seq: 3},
}

// TestContractExamples pins the wire format byte for byte against testdata/messages.json, which is also what a
// consumer's tests are written against. Run with -update after a deliberate change of the contract.
func TestContractExamples(t *testing.T) { //nolint:paralleltest // -update rewrites a file, so it must not race
	key := contractKey(t)

	h := newHarness(t, newOutbox(contractSubjects...), func(d *syncout.Deps) {
		d.Sign = signerOf(func(claims any) (string, error) { return jws.Sign(key.Private(), key.KeyID(), claims) })
	})

	for _, subject := range contractSubjects {
		h.d.Send(ctx(), subject.Kind, subject.ID)
	}

	got := examplesFile{JWK: key.JWK()}

	for i, body := range h.queue.bodies {
		claims := verify(t, key.JWK(), body)

		raw, err := json.Marshal(claims.Claims)
		if err != nil {
			t.Fatal(err)
		}

		got.Examples = append(got.Examples, example{Name: contractSubjects[i].Kind, Claims: raw, JWS: body})
	}

	encoded, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	encoded = append(encoded, '\n')

	if *update {
		err = os.WriteFile("testdata/messages.json", encoded, 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	want, err := os.ReadFile("testdata/messages.json")
	if err != nil {
		t.Fatal(err)
	}

	if string(want) != string(encoded) {
		t.Errorf("testdata/messages.json is out of date: run go test ./internal/syncout -run TestContractExamples -update")
	}

	assertConsumerReads(t, want)
}

// assertConsumerReads is a consumer written only from the documented contract: it decodes the checked-in file with
// no knowledge of this package, verifies each JWS with the public key and reads the claims.
func assertConsumerReads(t *testing.T, file []byte) {
	t.Helper()

	var parsed examplesFile

	err := json.Unmarshal(file, &parsed)
	if err != nil {
		t.Fatal(err)
	}

	der, _ := base64.RawURLEncoding.DecodeString(contractKeyDER)
	parsedKey, _ := x509.ParsePKCS8PrivateKey(der)

	private, _ := parsedKey.(*rsa.PrivateKey)
	if private == nil || parsed.JWK.N != base64.RawURLEncoding.EncodeToString(private.N.Bytes()) {
		t.Fatal("the published key is not the signing key")
	}

	for _, ex := range parsed.Examples {
		verified := verify(t, parsed.JWK, ex.JWS)

		var embedded map[string]any

		err = json.Unmarshal(ex.Claims, &embedded)
		if err != nil || !reflect.DeepEqual(embedded, verified.Claims) {
			t.Errorf("%s: the listed claims differ from the signed ones", ex.Name)
		}

		assertConsumerChecks(t, ex.Name, parsed.JWK, verified)
	}
}

// assertConsumerChecks is what a consumer checks before it trusts a message, and the only claims a message has.
func assertConsumerChecks(t *testing.T, name string, jwk config.JWK, verified verified) {
	t.Helper()

	if verified.Header["kid"] != jwk.Kid || verified.Header["alg"] != "RS256" {
		t.Errorf("%s: header %v", name, verified.Header)
	}

	if verified.Claims["typ"] != "authsu.change.v1" || verified.Claims["v"] != 1.0 ||
		verified.Claims["iss"] != testIssuer || verified.Claims["aud"] != testAudience {
		t.Errorf("%s: typ %v v %v iss %v aud %v", name,
			verified.Claims["typ"], verified.Claims["v"], verified.Claims["iss"], verified.Claims["aud"])
	}

	for claim := range verified.Claims {
		switch claim {
		case "typ", "v", "iss", "aud", "kind", "id":
		default:
			t.Errorf("%s: claim %q is not part of the contract", name, claim)
		}
	}
}
