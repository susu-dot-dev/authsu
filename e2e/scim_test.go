//go:build e2e

package e2e_test

// The outbound SCIM provisioning of docs/scim_design.md under workerd: a real registration, a profile change, a
// revocation and a sandbox delete reach a receiver, which here is an http server of the test. The Worker's outbound
// fetch, its signing key, the cron entry and the outbox in D1 meet only here.

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	scimDrainCron = "* * * * *"

	scimReceiverOne = "00000000-0000-7000-8000-0000000c1001"
	scimReceiverTwo = "00000000-0000-7000-8000-0000000c1002"

	scimMedia = "application/scim+json"

	scimTimeout = 10 * time.Second
)

// scimRequest is what the fake receiver saw.
type scimRequest struct {
	method string
	path   string
	query  string
	auth   string
	body   map[string]any
}

// scimReceiver is a SCIM server of the test: it answers each kind of request from a script and records them.
type scimReceiver struct {
	url string

	mu       sync.Mutex
	requests []scimRequest
	nextID   int
	ids      map[string]string
	// failNext makes the next n requests that write answer 500.
	failNext int
}

func newSCIMReceiver(t *testing.T) *scimReceiver {
	t.Helper()

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for the receiver: %v", err)
	}

	receiver := &scimReceiver{ids: map[string]string{}}
	server := &http.Server{Handler: http.HandlerFunc(receiver.handle), ReadHeaderTimeout: scimTimeout}

	go func() { _ = server.Serve(listener) }()

	t.Cleanup(func() { _ = server.Close() })

	receiver.url = "http://" + listener.Addr().String() + "/scim/v2"

	return receiver
}

func (r *scimReceiver) handle(w http.ResponseWriter, req *http.Request) {
	data, _ := io.ReadAll(req.Body)

	var body map[string]any

	_ = json.Unmarshal(data, &body)

	r.mu.Lock()
	defer r.mu.Unlock()

	r.requests = append(r.requests, scimRequest{
		method: req.Method, path: req.URL.Path, query: req.URL.RawQuery, auth: req.Header.Get("Authorization"), body: body,
	})

	w.Header().Set("Content-Type", scimMedia)

	if req.Method != http.MethodGet && r.failNext > 0 {
		r.failNext--

		w.WriteHeader(http.StatusInternalServerError)

		return
	}

	switch req.Method {
	case http.MethodGet:
		// Nothing is found by external id: every first send is a create.
		_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
	case http.MethodPost:
		r.nextID++

		id := "remote-" + string(rune('a'+r.nextID-1))
		if external, ok := body["externalId"].(string); ok {
			r.ids[external] = id
		}

		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"` + id + `"}`))
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		_, _ = w.Write([]byte(`{}`))
	}
}

// seen is the requests of a method to a path prefix, since the last call that cleared them.
func (r *scimReceiver) seen(method, prefix string) []scimRequest {
	r.mu.Lock()
	defer r.mu.Unlock()

	var out []scimRequest

	for _, req := range r.requests {
		if req.method == method && strings.HasPrefix(req.path, "/scim/v2/"+prefix) {
			out = append(out, req)
		}
	}

	return out
}

// all is every request seen.
func (r *scimReceiver) all() []scimRequest {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]scimRequest(nil), r.requests...)
}

func (r *scimReceiver) forget() {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.requests = nil
}

func (r *scimReceiver) failWrites(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.failNext = n
}

// seedSCIMReceiver adds a receiver row: scope is an organization id, or "" for everything.
func seedSCIMReceiver(t *testing.T, id, url, scope string) {
	t.Helper()

	var org any
	if scope != "" {
		org = scope
	}

	seed(t, "INSERT INTO scim_receivers (id, description, base_url, scope_org_id, created_at) "+
		"VALUES (?, 'e2e', ?, ?, strftime('%s','now'))", id, url, org)
}

// drainSCIM runs the drain job until the outbox has nothing due, as the cron trigger would on successive minutes.
func drainSCIM(t *testing.T) {
	t.Helper()

	for range 6 {
		if got := fireScheduled(t, scimDrainCron); got != "ok" {
			t.Fatalf("drain outcome = %q, want ok", got)
		}

		if count(t, "scim_sync WHERE state <> 'synced' AND next_attempt_at <= strftime('%s','now')") == "0" {
			return
		}
	}
}

// scimByExternalID is the request that carried the external id, or nil.
func scimByExternalID(requests []scimRequest, external string) *scimRequest {
	for i := range requests {
		if requests[i].body["externalId"] == external {
			return &requests[i]
		}
	}

	return nil
}

// scimWorld is a receiver for everything and the first administrator, signed in, with the receiver's first drain
// done.
type scimWorld struct {
	receiver *scimReceiver
	pk       passkey
	token    string
}

func newSCIMWorld(t *testing.T) scimWorld {
	t.Helper()

	reset(t)

	receiver := newSCIMReceiver(t)
	seedSCIMReceiver(t, scimReceiverOne, receiver.url, "")

	pk := registerAfterReset(t)
	world := scimWorld{receiver: receiver, pk: pk, token: login(t, pk)}

	drainSCIM(t)

	return world
}

// TestSCIMRegistrationCreatesTheUserAndItsOrganization: a registration creates the user and its organization on the
// receiver, authenticated by a token the published key verifies, and leaves nothing waiting.
//
//nolint:paralleltest // resets the shared database
func TestSCIMRegistrationCreatesTheUserAndItsOrganization(t *testing.T) {
	world := newSCIMWorld(t)

	requireSignedForReceiver(t, world.receiver)

	users := world.receiver.seen(http.MethodPost, "Users")
	if len(users) != 1 || users[0].body["externalId"] != world.pk.userID || users[0].body["active"] != true {
		t.Fatalf("creates of users = %+v, want the registered user, active", users)
	}

	org := orgMembership(t, world.pk.userID)

	if groups := world.receiver.seen(http.MethodPost, "Groups"); len(groups) != 1 || groups[0].body["externalId"] != org {
		t.Fatalf("creates of groups = %+v, want the user's organization", groups)
	}

	expectCount(t, "scim_sync WHERE state = 'synced'", "2")
}

// TestSCIMProfileChangeReplacesTheUser: a profile change is one replace of the user by the receiver's id, never a
// second create.
//
//nolint:paralleltest // resets the shared database
func TestSCIMProfileChangeReplacesTheUser(t *testing.T) {
	world := newSCIMWorld(t)
	world.receiver.forget()

	patch(t, pathProfile, []byte(`{"name":"Renamed"}`), world.token).expect(t, "profile change", http.StatusOK, "")
	drainSCIM(t)

	replaced := world.receiver.seen(http.MethodPut, "Users/")
	if len(replaced) != 1 || replaced[0].body["displayName"] != "Renamed" {
		t.Fatalf("replaces of users = %+v, want the new name sent once", replaced)
	}

	if len(world.receiver.seen(http.MethodPost, "Users")) != 0 {
		t.Error("a profile change created the user again")
	}
}

// TestSCIMSandboxDeleteDeletesItOnTheReceiver: a sandbox is created on the receiver, and its deletion deletes it
// there although the row it was read from is gone; the outbox row goes once the receiver has deleted it.
//
//nolint:paralleltest // resets the shared database
func TestSCIMSandboxDeleteDeletesItOnTheReceiver(t *testing.T) {
	world := newSCIMWorld(t)

	box := orgDecode[orgView](t, orgCreate(t, world.token, "Scratch")).ID
	sbSeedAgent(t, idN("5ca1", 1), world.pk.userID, "boxed", box)

	drainSCIM(t)

	if len(world.receiver.seen(http.MethodPost, "Groups")) != 2 {
		t.Fatalf("the sandbox was not created on the receiver: %+v", world.receiver.all())
	}

	del(t, orgItem(box), world.token).expect(t, "delete the sandbox", http.StatusOK, "")
	drainSCIM(t)

	if got := world.receiver.seen(http.MethodDelete, "Groups/"); len(got) != 1 {
		t.Errorf("deletes of groups = %+v, want the sandbox deleted once", got)
	}

	if got := count(t, "scim_sync WHERE kind = 'group' AND entity_id = ?", box); got != "0" {
		t.Errorf("the deleted sandbox still has %s outbox rows, want none once the receiver has deleted it", got)
	}
}

// registerAfterReset registers the first administrator on an already reset deployment.
func registerAfterReset(t *testing.T) passkey {
	t.Helper()

	got := get(t, pathFirstRun, "")
	if got.status != http.StatusOK || !strings.Contains(got.body, "invitation_pending") {
		t.Fatalf("first run = %d %s, want pending", got.status, got.body)
	}

	return registerWith(t, "Admin")
}

// TestSCIMRevokedUserIsSentInactive: a revoked user the receiver already holds is replaced with active false and
// never deleted.
//
//nolint:paralleltest // resets the shared database
func TestSCIMRevokedUserIsSentInactive(t *testing.T) {
	world := newSCIMWorld(t)

	seedUser(t, idUserB, roleMember)

	// The seeded user is told to the receiver by the reconcile, as an account made another way would be.
	if got := fireScheduled(t, "17 * * * *"); got != "ok" {
		t.Fatalf("reconcile outcome = %q, want ok", got)
	}

	drainSCIM(t)

	if scimByExternalID(world.receiver.seen(http.MethodPost, "Users"), idUserB) == nil {
		t.Fatalf("the seeded user was not created on the receiver: %+v", world.receiver.all())
	}

	world.receiver.forget()

	del(t, pathUser+"/"+idUserB, world.token).expect(t, "revoke the user", http.StatusOK, "")
	drainSCIM(t)

	sent := scimByExternalID(world.receiver.seen(http.MethodPut, "Users/"), idUserB)
	if sent == nil || sent.body["active"] != false {
		t.Fatalf("replaces of users = %+v, want the revoked user sent inactive", world.receiver.all())
	}

	if len(world.receiver.seen(http.MethodDelete, "")) != 0 {
		t.Errorf("a revocation deleted something on the receiver: %+v", world.receiver.all())
	}
}

// TestSCIMReceiversAreScoped: two receivers, one for everything and one for an organization, each hear only of what
// is in their scope.
//
//nolint:paralleltest // resets the shared database
func TestSCIMReceiversAreScoped(t *testing.T) {
	reset(t)

	everything, scoped := newSCIMReceiver(t), newSCIMReceiver(t)

	// The scoped receiver is for another administrator's organization, which seedUser makes with the account.
	pk := registerAfterReset(t)
	login(t, pk)

	other := idN("0e50", 1)
	seedUser(t, other, roleMember)

	otherOrg := orgMembership(t, other)

	seedSCIMReceiver(t, scimReceiverOne, everything.url, "")
	seedSCIMReceiver(t, scimReceiverTwo, scoped.url, otherOrg)

	// Nothing has marked anything since the receivers were added: the hourly reconcile queues what they are missing.
	if got := fireScheduled(t, "17 * * * *"); got != "ok" {
		t.Fatalf("reconcile outcome = %q, want ok", got)
	}

	drainSCIM(t)

	if got := len(everything.seen(http.MethodPost, "Users")); got != 2 {
		t.Errorf("the unscoped receiver was sent %d users, want both", got)
	}

	users := scoped.seen(http.MethodPost, "Users")
	if len(users) != 1 || users[0].body["externalId"] != other {
		t.Errorf("the scoped receiver was sent %+v, want only the user of its organization", users)
	}

	if scimByExternalID(scoped.seen(http.MethodPost, "Groups"), orgMembership(t, pk.userID)) != nil {
		t.Error("the scoped receiver was sent another organization")
	}
}

// TestSCIMFailureIsRetried: a receiver that answers 500 leaves the row dirty with its attempt counted, and the drain
// that finds it due sends it again.
//
//nolint:paralleltest // resets the shared database
func TestSCIMFailureIsRetried(t *testing.T) {
	reset(t)

	receiver := newSCIMReceiver(t)
	seedSCIMReceiver(t, scimReceiverOne, receiver.url, "")

	receiver.failWrites(1)

	registerAfterReset(t)

	if got := fireScheduled(t, scimDrainCron); got != "ok" {
		t.Fatalf("drain outcome = %q, want ok", got)
	}

	if got := count(t, "scim_sync WHERE attempts = 1 AND last_status = 500 AND state = 'dirty'"); got != "1" {
		t.Fatalf("rows that failed once = %s, want 1", got)
	}

	if got := count(t, "scim_sync WHERE next_attempt_at > strftime('%s','now')"); got == "0" {
		t.Error("the failed row is due at once, with no backoff")
	}

	// The backoff is minutes: make the row due, as the passing of time would.
	seed(t, "UPDATE scim_sync SET next_attempt_at = 0")
	drainSCIM(t)

	expectCount(t, "scim_sync WHERE state <> 'synced'", "0")
	expectCount(t, "scim_sync WHERE attempts <> 0", "0")
}

// requireSignedForReceiver: every request the receiver saw carried a token that verifies against the key set the
// Worker publishes, names the Worker as its issuer and the receiver's own origin as its audience, and is short-lived.
// That is all a receiver needs to trust it, with nothing shared in advance.
func requireSignedForReceiver(t *testing.T, receiver *scimReceiver) {
	t.Helper()

	requests := receiver.all()
	if len(requests) == 0 {
		t.Fatal("the receiver saw no requests")
	}

	pub, kid := oaPublicKey(t)
	audience := strings.TrimSuffix(receiver.url, "/scim/v2")

	for _, req := range requests {
		token, found := strings.CutPrefix(req.auth, "Bearer ")
		if !found {
			t.Errorf("%s %s carried %q, want a bearer token", req.method, req.path, req.auth)

			continue
		}

		claims := oaVerifyJWT(t, token, pub, kid)

		if claims["iss"] != target.apiOrigin || claims["aud"] != audience {
			t.Errorf("%s %s token iss = %v, aud = %v, want %q and %q", req.method, req.path, claims["iss"],
				claims["aud"], target.apiOrigin, audience)
		}

		issued, expires := oaInt(t, claims, "iat"), oaInt(t, claims, "exp")
		if lifetime := expires - issued; lifetime <= 0 || lifetime > int64((5*time.Minute).Seconds()) {
			t.Errorf("%s %s token lives %ds, want a short life", req.method, req.path, lifetime)
		}

		if id, ok := claims["jti"].(string); !ok || id == "" {
			t.Errorf("%s %s token jti = %v, want an id", req.method, req.path, claims["jti"])
		}
	}
}
