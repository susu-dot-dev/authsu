package scim_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/scim"
	"github.com/susu-dot-dev/authsu/internal/scimwire"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	receiverID = "01900000-0000-7000-8000-0000000c0001"
	otherID    = "01900000-0000-7000-8000-0000000c0002"
	userA      = "01900000-0000-7000-8000-0000000b0001"
	userB      = "01900000-0000-7000-8000-0000000b0002"
	userC      = "01900000-0000-7000-8000-0000000b0003"
	orgA       = "01900000-0000-7000-8000-0000000a0001"
	agentA     = "01900000-0000-7000-8000-0000000f0001"
	baseURL    = "https://receiver.example/scim/v2"
	issuer     = "https://authsu.example"
	// audience is the origin of baseURL, which a token for the receiver is made for.
	audience = "https://receiver.example"
	// otherBase is a second receiver's base URL, and otherAudience its origin.
	otherBase     = "https://other.example:8443/scim"
	otherAudience = "https://other.example:8443"
	// signedPrefix starts every token the fake signer makes, followed by the claims as JSON.
	signedPrefix = "signed:"
)

var (
	errStore  = errors.New("store down")
	errWire   = errors.New("wire down")
	errReason = errors.New("a reason")
)

// at is the instant every test runs at.
func at() time.Time { return time.Unix(1_700_000_000, 0) }

// fakeStore is the outbox and the entities in memory, recording what the jobs wrote.
type fakeStore struct {
	mu sync.Mutex

	receivers []store.SCIMReceiver
	claims    map[string][]store.SCIMClaim

	users  map[string]store.SCIMUserRow
	groups map[string]store.SCIMGroupRow
	agents map[string]store.SCIMAgentRow

	// fail makes the named operation return errStore.
	fail map[string]bool

	reconciled int
	calls      []string
	completed  []completion
	failed     []failure
	deferred   []string
	forgotten  []string
	dropped    []string
	finished   []string
	claimedAt  time.Time
	claimLease time.Duration
	claimLimit int
}

type completion struct {
	receiver, kind, entity, remote string
	status                         int
}

type failure struct {
	kind, entity string
	next         time.Time
	status       int
	message      string
}

func newStore() *fakeStore {
	return &fakeStore{
		receivers: []store.SCIMReceiver{{ID: receiverID, Description: "r", BaseURL: baseURL}},
		claims:    map[string][]store.SCIMClaim{}, users: map[string]store.SCIMUserRow{},
		groups: map[string]store.SCIMGroupRow{}, agents: map[string]store.SCIMAgentRow{}, fail: map[string]bool{},
	}
}

func (f *fakeStore) SCIMReceivers(context.Context) ([]store.SCIMReceiver, error) {
	return f.receivers, f.record("receivers")
}

func (f *fakeStore) ClaimSCIM(
	_ context.Context, receiver string, now time.Time, lease time.Duration, limit int,
) ([]store.SCIMClaim, error) {
	f.claimedAt, f.claimLease, f.claimLimit = now, lease, limit

	return f.claims[receiver], f.record("claim")
}

func (f *fakeStore) SCIMUser(_ context.Context, id string) (store.SCIMUserRow, bool, error) {
	user, ok := f.users[id]

	return user, ok, f.record("user")
}

func (f *fakeStore) SCIMGroup(_ context.Context, id, _ string) (store.SCIMGroupRow, bool, error) {
	group, ok := f.groups[id]

	return group, ok, f.record("group")
}

func (f *fakeStore) SCIMAgent(_ context.Context, id, _ string) (store.SCIMAgentRow, bool, error) {
	agent, ok := f.agents[id]

	return agent, ok, f.record("agent")
}

func (f *fakeStore) CompleteSCIM(
	_ context.Context, receiver string, claim store.SCIMClaim, remoteID string, status int, _ time.Time,
) (bool, error) {
	f.completed = append(f.completed,
		completion{receiver: receiver, kind: claim.Kind, entity: claim.EntityID, remote: remoteID, status: status})

	return true, f.record("complete")
}

func (f *fakeStore) FailSCIM(
	_ context.Context, _ string, claim store.SCIMClaim, next time.Time, status int, message string,
) error {
	f.failed = append(f.failed,
		failure{kind: claim.Kind, entity: claim.EntityID, next: next, status: status, message: message})

	return f.record("fail")
}

func (f *fakeStore) DeferSCIM(_ context.Context, _ string, claim store.SCIMClaim, _ time.Time, why string) error {
	f.deferred = append(f.deferred, claim.Kind+" "+claim.EntityID+": "+why)

	return f.record("defer")
}

func (f *fakeStore) ForgetRemoteSCIM(_ context.Context, _ string, claim store.SCIMClaim) error {
	f.forgotten = append(f.forgotten, claim.Kind+" "+claim.EntityID)

	return f.record("forget")
}

func (f *fakeStore) DropSCIM(_ context.Context, _ string, claim store.SCIMClaim) (bool, error) {
	f.dropped = append(f.dropped, claim.Kind+" "+claim.EntityID)

	return true, f.record("drop")
}

func (f *fakeStore) FinishDeletedSCIM(_ context.Context, _ string, claim store.SCIMClaim) (bool, error) {
	f.finished = append(f.finished, claim.Kind+" "+claim.EntityID)

	return true, f.record("finish")
}

func (f *fakeStore) ReconcileSCIM(context.Context, time.Time) (int64, error) {
	f.reconciled++

	return 0, f.record("reconcile")
}

func (f *fakeStore) record(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, name)

	if f.fail[name] {
		return errStore
	}

	return nil
}

// request is what the fake receiver saw.
type request struct {
	op       string
	kind     scimwire.Kind
	id       string
	external string
	resource scimwire.Resource
	base     string
	bearer   string
}

// fakeClient answers each operation from a script and records every request.
type fakeClient struct {
	mu       sync.Mutex
	requests []request

	// answers are the responses of an operation, in order; the last repeats.
	answers map[string][]scimwire.Response
	seen    map[string]int

	// afterEach, when set, runs after every request, so a test can make the receiver take time.
	afterEach func()
}

func newClient() *fakeClient {
	return &fakeClient{answers: map[string][]scimwire.Response{}, seen: map[string]int{}}
}

func (c *fakeClient) Create(_ context.Context, base, token string, resource scimwire.Resource) scimwire.Response {
	return c.answer("create", request{kind: resource.Kind(), resource: resource, base: base, bearer: token})
}

func (c *fakeClient) Replace(
	_ context.Context, base, token, id string, resource scimwire.Resource,
) scimwire.Response {
	return c.answer("replace", request{kind: resource.Kind(), id: id, resource: resource, base: base, bearer: token})
}

func (c *fakeClient) Delete(_ context.Context, base, token string, kind scimwire.Kind, id string) scimwire.Response {
	return c.answer("delete", request{kind: kind, id: id, base: base, bearer: token})
}

func (c *fakeClient) FindByExternalID(
	_ context.Context, base, token string, kind scimwire.Kind, external string,
) scimwire.Response {
	return c.answer("find", request{kind: kind, external: external, base: base, bearer: token})
}

// on scripts the responses of an operation: "create", "replace", "delete" or "find".
func (c *fakeClient) on(op string, responses ...scimwire.Response) *fakeClient {
	c.answers[op] = responses

	return c
}

func (c *fakeClient) answer(op string, req request) scimwire.Response {
	c.mu.Lock()
	defer c.mu.Unlock()

	req.op = op
	c.requests = append(c.requests, req)

	if c.afterEach != nil {
		defer c.afterEach()
	}

	responses := c.answers[op]
	if len(responses) == 0 {
		return scimwire.Response{Outcome: scimwire.OK, Status: 200}
	}

	n := min(c.seen[op], len(responses)-1)
	c.seen[op]++

	return responses[n]
}

// ops is the operations the client was asked for, in order.
func (c *fakeClient) ops() []string {
	out := make([]string, len(c.requests))
	for i, r := range c.requests {
		out[i] = r.op
	}

	return out
}

type logged struct {
	message string
	err     error
}

// harness is the jobs under test with every dependency a test can observe.
type harness struct {
	store  *fakeStore
	client *fakeClient
	jobs   scim.Jobs
	// signer is what Deps.Signer returns, and signerErr what it fails with.
	signer    scim.Signer
	signerErr error
	// signerCalls counts how often the key was loaded.
	signerCalls int
	// signed is the claims of every token made, in order.
	signed []map[string]any
	// entropy is what the token ids are drawn from.
	entropy io.Reader
	logs    []logged
	now     time.Time
	jitter  float64
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	h := &harness{store: newStore(), client: newClient(), now: at(), entropy: &counter{}}
	h.signer = scim.Signer{Issuer: issuer, Sign: h.sign}
	h.jobs = scim.New(h.deps())

	return h
}

func (h *harness) deps() scim.Deps {
	return scim.Deps{
		Store: h.store, Client: h.client, Now: func() time.Time { return h.now },
		Signer: func() (scim.Signer, error) {
			h.signerCalls++

			return h.signer, h.signerErr
		},
		Entropy: readerFunc(func(p []byte) (int, error) { return h.entropy.Read(p) }),
		Log:     func(message string, err error) { h.logs = append(h.logs, logged{message: message, err: err}) },
		Jitter:  func() float64 { return h.jitter },
	}
}

// sign is the signer's Sign: not a signature, the claims behind a prefix, so a test can read what a token says.
func (h *harness) sign(claims any) (string, error) {
	encoded, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode claims: %w", err)
	}

	var decoded map[string]any

	err = json.Unmarshal(encoded, &decoded)
	if err != nil {
		return "", fmt.Errorf("decode claims: %w", err)
	}

	h.signed = append(h.signed, decoded)

	return signedPrefix + string(encoded), nil
}

// counter is an entropy source whose every read is different, so two tokens never share an id.
type counter struct{ n byte }

func (c *counter) Read(p []byte) (int, error) {
	c.n++

	for i := range p {
		p[i] = c.n
	}

	return len(p), nil
}

// claim queues a claim for the receiver.
func (h *harness) claim(claims ...store.SCIMClaim) {
	h.store.claims[receiverID] = append(h.store.claims[receiverID], claims...)
}

func accepted(status int, id string) scimwire.Response {
	return scimwire.Response{Outcome: scimwire.OK, Status: status, ID: id}
}

func created(id string) scimwire.Response {
	return scimwire.Response{Outcome: scimwire.Created, Status: 201, ID: id}
}

func outcome(o scimwire.Outcome, status int) scimwire.Response {
	return scimwire.Response{Outcome: o, Status: status, Err: errReason}
}

func claimOf(kind, id string) store.SCIMClaim {
	return store.SCIMClaim{Kind: kind, EntityID: id, DirtyAt: 7}
}

// logText is every message and error text logged, for a check that no token is among them.
func (h *harness) logText() string {
	var out []string

	for _, l := range h.logs {
		out = append(out, l.message)
		if l.err != nil {
			out = append(out, l.err.Error())
		}
	}

	return strings.Join(out, "\n")
}

// readerFunc is an io.Reader that is a function, so a test can swap what it reads after the jobs are built.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// failingReader is an entropy source that is out of entropy.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errReason }
