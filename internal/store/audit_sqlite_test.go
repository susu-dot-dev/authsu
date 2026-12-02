package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// This file runs the audit writes against the migrations on real SQLite, since the property they must
// have is the database's: an event is in the batch of the change it records, so there is no change
// without its event, and no event for a request the write did not accept. Which repeats are accepted, and so
// record again, is pinned below.

// The ids of the keys the audit tests create.
const (
	auditKeyOne   = "01900000-0000-7000-8000-000000000e01"
	auditKeyTwo   = "01900000-0000-7000-8000-000000000e02"
	auditKeyScope = `["key:read"]`
)

// auditAt is an event of the type for the account, made at t with an id of its own.
func auditAt(kind, user string, t time.Time, target string) store.Audit {
	audit := testAudit(kind)
	audit.UserID, audit.At, audit.TargetID = user, t, target

	return audit
}

// TestRevokeRecordsOneEventPerRevocation: a revocation writes its event, a repeat of a grant revocation writes
// none, and revoking something that is not the caller's writes none.
func TestRevokeRecordsOneEventPerRevocation(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)
	late := now.Add(time.Second)

	grant := mustIDOf(t, exAgentGrant)

	first := auditAt(store.EventGrantRevoke, sqOwner, late, exAgentGrant)

	_, err := world.store().RevokeGrant(t.Context(), sqOwner, grant, late, first)
	if err != nil {
		t.Fatal(err)
	}

	// The same revocation again, and one by an account that does not own the grant.
	_, err = world.store().RevokeGrant(t.Context(), sqOwner, grant, late.Add(time.Second),
		auditAt(store.EventGrantRevoke, sqOwner, late, exAgentGrant))
	if err != nil {
		t.Fatal(err)
	}

	_, err = world.store().RevokeGrant(t.Context(), sqOther, grant, late.Add(time.Second),
		auditAt(store.EventGrantRevoke, sqOther, late, exAgentGrant))
	if err == nil {
		t.Fatal("revoking another account's grant did not report not found")
	}

	got := world.events(store.EventGrantRevoke)
	if len(got) != 1 || got[0].user != sqOwner || got[0].target != exAgentGrant {
		t.Errorf("events = %+v, want exactly one, of the owner, naming the grant", got)
	}
}

// TestRepeatedRevokesRecordOnce: a repeat of an agent revocation, which keeps the earlier time, records one
// event: the first-write statement matches only an agent not yet revoked.
func TestRepeatedRevokesRecordOnce(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)
	late := now.Add(time.Second)

	for i := range 3 {
		at := late.Add(time.Duration(i) * time.Second)

		_, err := world.store().RevokeAgent(t.Context(), sqOwner, mustIDOf(t, exAgent), at,
			auditAt(store.EventAgentRevoke, sqOwner, at, exAgent))
		if err != nil {
			t.Fatal(err)
		}
	}

	if got := world.events(store.EventAgentRevoke); len(got) != 1 || got[0].at != late.Unix() {
		t.Errorf("agent revoke events = %+v, want one, at the first revocation", got)
	}
}

// TestCodeExchangeNamesTheGrantItSpent: the event of an exchange is read from the grant in the write, so
// the caller cannot name a different account or grant, and a refused exchange records nothing.
func TestCodeExchangeNamesTheGrantItSpent(t *testing.T) {
	t.Parallel()

	world := newExchangeWorld(t)

	got := world.events(store.EventCodeExchange)
	if len(got) != 2 {
		t.Fatalf("code exchange events = %d, want one for each of the two grants", len(got))
	}

	targets := map[string]bool{}

	for _, event := range got {
		if event.user != sqOwner {
			t.Errorf("event user = %q, want the grant's owner %q, not what the caller sent (%q)", event.user, sqOwner, auditUser)
		}

		targets[event.target] = true
	}

	if !targets[exUserGrant] || !targets[exAgentGrant] {
		t.Errorf("event targets = %v, want both grants", targets)
	}
}

// TestFailedWriteRecordsNoEvent: a write the database refuses rolls its event back with it.
func TestFailedWriteRecordsNoEvent(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld()

	// A session for a credential that does not exist: the session row cannot stand.
	err := db.store().CreateSession(t.Context(), store.NewSession{
		ID: grantSession, Hash: hashOf(70), CredentialRowID: "01900000-0000-7000-8000-00000000dead", GrantedFrom: hashOf(71),
		Flags: 0, ExpiresAt: farFuture, CreatedAt: now, Audit: testAudit(store.EventSessionCreate),
	})
	if err == nil {
		t.Fatal("a session for an unknown credential was created")
	}

	if got := db.events(store.EventSessionCreate); len(got) != 0 {
		t.Errorf("events = %+v, want none for a login that did not happen", got)
	}
}

// TestEventStoresOnlyWhatItWasGiven: every column that holds client text is stored as the parser kept it,
// an unknown value is NULL, and the worst case the parser allows fits every CHECK.
func TestEventStoresOnlyWhatItWasGiven(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld()

	event := worstAudit(store.EventKeyCreate)

	err := db.store().CreateKey(t.Context(), store.NewKey{
		ID: auditKeyOne, Owner: sqOwner, Name: mustKeyName(t, "k"), Scope: auditKeyScope, Hash: hashOf(80),
		ExpiresAt: farFuture, MaxActive: 5, CreatedAt: now, Audit: event,
	})
	if err != nil {
		t.Fatalf("a worst-case event was refused: %v", err)
	}

	got := db.events(store.EventKeyCreate)
	if len(got) != 1 {
		t.Fatalf("events = %d, want 1", len(got))
	}

	if got[0].userAgent != event.Client.UserAgent() || got[0].ip != event.Client.IP() ||
		got[0].client != event.Client.Detail() || len(got[0].userAgent) > input.MaxClientUserAgentBytes {
		t.Errorf("stored event differs from what it was given: %+v", got[0])
	}

	// An event with no client facts stores NULL, not the empty string.
	bare := testAudit(store.EventKeyCreate)
	bare.Client = input.ParseClient(input.ClientFacts{})

	err = db.store().CreateKey(t.Context(), store.NewKey{
		ID: auditKeyTwo, Owner: sqOwner, Name: mustKeyName(t, "k2"), Scope: auditKeyScope, Hash: hashOf(81),
		ExpiresAt: farFuture, MaxActive: 5, CreatedAt: now, Audit: bare,
	})
	if err != nil {
		t.Fatal(err)
	}

	nulls := db.count("SELECT count(*) FROM audit_events WHERE ip IS NULL AND user_agent IS NULL AND ray_id IS NULL " +
		"AND country IS NULL AND client IS NULL")
	if nulls != 1 {
		t.Errorf("events with no client facts stored as NULL = %d, want 1", nulls)
	}
}

// TestEventHasNoForeignKeys: the log has no foreign key to the accounts and credentials it names, so
// nothing about them can remove or block its history.
func TestEventHasNoForeignKeys(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")

	if got := db.foreignKeysOf("audit_events"); got != 0 {
		t.Errorf("audit_events declares %d foreign keys; a log must outlive what it describes", got)
	}

	_, table, found := strings.Cut(migrations(t), "CREATE TABLE audit_events")
	if !found || strings.Contains(strings.ToLower(strings.SplitN(table, ");", 2)[0]), "references") {
		t.Error("the audit table mentions REFERENCES, or was not found")
	}
}

// TestAWriteWithoutItsEventFails: a call site that forgets to say what happened is refused whole, rather than
// writing a change with no record of it.
func TestAWriteWithoutItsEventFails(t *testing.T) {
	t.Parallel()

	db := openDB(t, "")
	db.seedWorld()

	err := db.store().CreateKey(t.Context(), store.NewKey{
		ID: auditKeyOne, Owner: sqOwner, Name: mustKeyName(t, "unaudited"), Scope: auditKeyScope, Hash: hashOf(82),
		ExpiresAt: farFuture, MaxActive: 5, CreatedAt: now, Audit: store.Audit{},
	})
	if err == nil {
		t.Fatal("a key was created with no event")
	}

	if keys := db.count("SELECT count(*) FROM api_keys WHERE id = ?", auditKeyOne); keys != 0 {
		t.Errorf("the key exists although its event was refused: %d rows", keys)
	}
}
