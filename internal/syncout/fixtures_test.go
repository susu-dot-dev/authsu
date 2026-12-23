package syncout_test

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/jws"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

var errBoom = errors.New("boom")

const (
	testIssuer   = "https://auth.susu.dev"
	testAudience = "https://app.susu.dev"
)

// signingKey is made once per test run: generating an RSA key is slow.
//
//nolint:gochecknoglobals // one key shared by every test
var signingKey = sync.OnceValues(func() (config.SigningKey, error) {
	private, err := rsa.GenerateKey(rand.Reader, config.MinSigningKeyBits)
	if err != nil {
		return config.SigningKey{}, fmt.Errorf("generate: %w", err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return config.SigningKey{}, fmt.Errorf("marshal: %w", err)
	}

	return config.ParseSigningKey(base64.RawURLEncoding.EncodeToString(der))
})

func testSigningKey(t *testing.T) config.SigningKey {
	t.Helper()

	key, err := signingKey()
	if err != nil {
		t.Fatalf("signing key: %v", err)
	}

	return key
}

// realSigner signs as production does: jws.Sign with the loaded key and its key ID.
func realSigner(t *testing.T) syncout.SignerFor {
	t.Helper()

	key := testSigningKey(t)

	return signerOf(func(claims any) (string, error) { return jws.Sign(key.Private(), key.KeyID(), claims) })
}

// signerOf is a SignerFor whose signer is sign.
func signerOf(sign syncout.Signer) syncout.SignerFor {
	return func() (syncout.Signer, error) { return sign, nil }
}

// verified is a consumer: it checks a body against the published JWK alone and returns the header and the
// claims as the generic JSON a consumer in any language would see.
type verified struct {
	Header map[string]any
	Claims map[string]any
	Raw    string
}

func verify(t *testing.T, jwk config.JWK, body string) verified {
	t.Helper()

	parts := strings.Split(body, ".")
	if len(parts) != 3 {
		t.Fatalf("body has %d parts", len(parts))
	}

	decode := func(part string) []byte {
		out, err := base64.RawURLEncoding.Strict().DecodeString(part)
		if err != nil {
			t.Fatalf("part is not unpadded base64url: %v", err)
		}

		return out
	}

	modulus := new(big.Int).SetBytes(decode(jwk.N))
	exponent := new(big.Int).SetBytes(decode(jwk.E))
	public := &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))

	err := rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], decode(parts[2]))
	if err != nil {
		t.Fatalf("signature does not verify with the published key: %v", err)
	}

	out := verified{Raw: body}

	err = json.Unmarshal(decode(parts[0]), &out.Header)
	if err != nil {
		t.Fatalf("header: %v", err)
	}

	err = json.Unmarshal(decode(parts[1]), &out.Claims)
	if err != nil {
		t.Fatalf("claims: %v", err)
	}

	return out
}

// fakeOutbox is an outbox in memory: one marker per subject, replaced by a newer change that takes the next, higher
// Seq. Clear removes a marker only when its Seq is the one stored. Each method can be told to fail or to run a hook,
// which is how interleavings are made.
type fakeOutbox struct {
	mu      sync.Mutex
	markers map[[2]string]int64
	last    int64
	clears  []syncout.Marker

	pendingErr error
	getErr     error
	clearErr   error

	// beforeClear runs after a marker was sent and before it is cleared.
	beforeClear func(syncout.Marker)
	limits      []int
	afters      []int64
}

func newOutbox(markers ...syncout.Marker) *fakeOutbox {
	o := &fakeOutbox{markers: map[[2]string]int64{}}

	for _, m := range markers {
		o.markers[[2]string{m.Kind, m.ID}] = m.Seq
		o.last = max(o.last, m.Seq)
	}

	return o
}

func (o *fakeOutbox) Pending(_ context.Context, afterSeq int64, limit int) ([]syncout.Marker, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.limits = append(o.limits, limit)
	o.afters = append(o.afters, afterSeq)

	if o.pendingErr != nil {
		return nil, o.pendingErr
	}

	var all []syncout.Marker

	for key, seq := range o.markers {
		if seq > afterSeq {
			all = append(all, syncout.Marker{Kind: key[0], ID: key[1], Seq: seq})
		}
	}

	slices.SortFunc(all, func(a, b syncout.Marker) int { return cmp.Compare(a.Seq, b.Seq) })

	return all[:min(limit, len(all))], nil
}

func (o *fakeOutbox) Get(_ context.Context, kind, id string) (syncout.Marker, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.getErr != nil {
		return syncout.Marker{}, false, o.getErr
	}

	seq, found := o.markers[[2]string{kind, id}]

	return syncout.Marker{Kind: kind, ID: id, Seq: seq}, found, nil
}

func (o *fakeOutbox) Clear(ctx context.Context, marker syncout.Marker) (bool, error) {
	if o.beforeClear != nil {
		o.beforeClear(marker)
	}

	return o.rivalClear(ctx, marker)
}

// rivalClear is the clear itself, without the hook: what a concurrent sender does.
func (o *fakeOutbox) rivalClear(_ context.Context, marker syncout.Marker) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.clearErr != nil {
		return false, o.clearErr
	}

	key := [2]string{marker.Kind, marker.ID}
	if seq, found := o.markers[key]; !found || seq != marker.Seq {
		return false, nil
	}

	delete(o.markers, key)

	o.clears = append(o.clears, marker)

	return true, nil
}

// change is what a mutation does: it leaves a fresh, higher Seq as the subject's one marker.
func (o *fakeOutbox) change(kind, id string) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.last++
	o.markers[[2]string{kind, id}] = o.last
}

// seq is the marker now stored for the subject, 0 when there is none.
func (o *fakeOutbox) seq(kind, id string) int64 {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.markers[[2]string{kind, id}]
}

func (o *fakeOutbox) size() int {
	o.mu.Lock()
	defer o.mu.Unlock()

	return len(o.markers)
}

// fakeQueue records every body it accepted and can refuse chosen ones.
type fakeQueue struct {
	mu     sync.Mutex
	bodies []string
	fail   func(body string) error
	calls  int
}

func (q *fakeQueue) Send(_ context.Context, body string) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	q.calls++

	if q.fail != nil {
		err := q.fail(body)
		if err != nil {
			return err
		}
	}

	q.bodies = append(q.bodies, body)

	return nil
}

type logged struct {
	mu   sync.Mutex
	errs []error
}

func (l *logged) log(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.errs = append(l.errs, err)
}

// harness is a dispatcher over fakes, with a real signer.
type harness struct {
	outbox *fakeOutbox
	queue  *fakeQueue
	log    *logged
	d      *syncout.Dispatcher
}

func newHarness(t *testing.T, outbox *fakeOutbox, mutate func(*syncout.Deps)) harness {
	t.Helper()

	h := harness{outbox: outbox, queue: &fakeQueue{}, log: &logged{}}

	deps := syncout.Deps{
		Outbox: outbox, Queue: h.queue, Sign: realSigner(t), Log: h.log.log, Batch: 10, MaxIOFailures: 3,
		IssuerAudience: func() (string, string, error) { return testIssuer, testAudience, nil },
	}

	if mutate != nil {
		mutate(&deps)
	}

	h.d = syncout.NewDispatcher(deps)

	return h
}

// ids are the subjects the tests share.
const (
	userID = "11111111-1111-4111-8111-111111111111"
	orgID  = "22222222-2222-4222-8222-222222222222"
)

func userMarker(seq int64) syncout.Marker {
	return syncout.Marker{Kind: syncout.KindUser, ID: userID, Seq: seq}
}
