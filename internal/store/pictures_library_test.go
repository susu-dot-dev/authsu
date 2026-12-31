package store_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	revokedAccount = "a revoked account"
	picAdaName     = "Ada"
	picAdaEmail    = "ada@example.com"
	picMonogram    = "monogram:cobalt:CL"
	attachMonogram = "monogram:cobalt:AK"
)

const (
	libTokenA = "0123456789abcdef0123456789abcdef"
	libTokenB = "fedcba9876543210fedcba9876543210"
	libTokenC = "00112233445566778899aabbccddeeff"
	libMax    = 3
)

// libPicture is the n-th picture id of the file.
func libPicture(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-0000000c01%02d", n) }

// libWorld seeds an owner with a library of one picture (token A), another account, and an active agent of each.
func libWorld(t *testing.T) testDB {
	t.Helper()

	d := openDB(t, "")
	d.seedWorld()
	d.must("INSERT INTO users (id, user_handle, role, created_at, org_id) VALUES (?, ?, 'member', 2, ?)",
		sqOther, []byte{9, 9}, sqOrg)
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 1)", libPicture(1), sqOwner, libTokenA)
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 2)", libPicture(2), sqOther, libTokenB)

	return d
}

func libDescriptor(n int) string { return input.LibraryPrefix + libPicture(n) }

// showOnProfile makes the owner's profile show the n-th library picture, as the column that holds it does.
func (d testDB) showOnProfile(n int) {
	d.t.Helper()

	d.must("UPDATE users SET picture_id = ? WHERE id = ?", libPicture(n), sqOwner)
}

// showOnAgent inserts an agent of the owner that shows the n-th library picture.
func (d testDB) showOnAgent(n int) {
	d.t.Helper()

	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at, picture_id) VALUES (?, ?, 'bot', '[]', 1, ?)",
		agentTarget, sqOwner, libPicture(n))
}

func libPatch(t *testing.T, descriptor string) input.PicturePatch {
	t.Helper()

	return mustPicturePatch(t, &descriptor)
}

// attachCase is one picture a write is asked to show, and what must come of it.
type attachCase struct {
	name       string
	descriptor string
	wantErr    error
	wantShown  string

	// wantColumn and wantID are what the picture and picture_id columns hold: a built-in descriptor, or a library id.
	wantColumn string
	wantID     string
}

func attachCases() []attachCase {
	return []attachCase{
		{name: "the owner's picture", descriptor: libDescriptor(1), wantShown: "upload:" + libTokenA,
			wantID: libPicture(1)},
		{name: "another account's picture", descriptor: libDescriptor(2), wantErr: store.ErrPictureNotFound},
		{name: "an unknown picture", descriptor: libDescriptor(9), wantErr: store.ErrPictureNotFound},
		{name: "a sprite needs no library", descriptor: exchangedPicture, wantShown: exchangedPicture,
			wantColumn: exchangedPicture},
		{name: "a monogram needs no library", descriptor: attachMonogram, wantShown: attachMonogram,
			wantColumn: attachMonogram},
	}
}

// TestLibraryPictureIsAttachedOnlyByItsOwner: the SQL of every write that sets a picture decides whose library the
// picture must be in, for a picture that is the owner's, another's, unknown, or not a library picture at all.
func TestLibraryPictureIsAttachedOnlyByItsOwner(t *testing.T) {
	t.Parallel()

	for _, tc := range attachCases() {
		t.Run("profile/"+tc.name, func(t *testing.T) { t.Parallel(); checkProfileAttach(t, tc) })
		t.Run("agent patch/"+tc.name, func(t *testing.T) { t.Parallel(); checkAgentPatchAttach(t, tc) })
		t.Run("agent create/"+tc.name, func(t *testing.T) { t.Parallel(); checkAgentCreateAttach(t, tc, false) })
		t.Run("agent create by agent/"+tc.name, func(t *testing.T) { t.Parallel(); checkAgentCreateAttach(t, tc, true) })
	}
}

func checkProfileAttach(t *testing.T, tc attachCase) {
	t.Helper()

	d := libWorld(t)

	got, err := d.store().UpdateProfile(t.Context(), sqOwner,
		store.ProfilePatch{Picture: libPatch(t, tc.descriptor)}, now, anEvent(store.EventProfileUpdate))
	if !errors.Is(err, tc.wantErr) {
		t.Fatalf("err = %v, want %v", err, tc.wantErr)
	}

	stored := d.cells("SELECT picture, ifnull(picture_id, '') FROM users WHERE id = ?", sqOwner)

	if tc.wantErr != nil {
		if stored[0] != "" || stored[1] != "" || len(d.events(store.EventProfileUpdate)) != 0 {
			t.Errorf("a refused write left %v and %d events", stored, len(d.events(store.EventProfileUpdate)))
		}

		return
	}

	if got.Picture != tc.wantShown || stored[0] != tc.wantColumn || stored[1] != tc.wantID {
		t.Errorf("shown = %q, stored = %v; want %q in picture %q and picture_id %q (never the token)",
			got.Picture, stored, tc.wantShown, tc.wantColumn, tc.wantID)
	}
}

func checkAgentPatchAttach(t *testing.T, tc attachCase) {
	t.Helper()

	d := libWorld(t)
	d.must("INSERT INTO agents (id, user_id, name, scopes, created_at) VALUES (?, ?, 'bot', '[]', 1)",
		agentTarget, sqOwner)

	got, err := d.store().PatchAgent(t.Context(), sqOwner, mustAgentID(t),
		store.AgentPatch{Picture: libPatch(t, tc.descriptor), MaxLabels: 20}, now, anEvent(store.EventAgentUpdate))
	if !errors.Is(err, tc.wantErr) {
		t.Fatalf("err = %v, want %v", err, tc.wantErr)
	}

	if tc.wantErr != nil {
		if stored := d.cells("SELECT picture FROM agents WHERE id = ?", agentTarget); stored[0] != "" {
			t.Errorf("a refused patch left picture %v", stored[0])
		}

		return
	}

	if got.Picture != tc.wantShown {
		t.Errorf("shown = %q, want %q", got.Picture, tc.wantShown)
	}
}

// checkAgentCreateAttach creates an agent showing the case's picture, by the owner or by the owner's agent: the two
// are different statements, each with its own copy of the guard.
func checkAgentCreateAttach(t *testing.T, tc attachCase, byAgent bool) {
	t.Helper()

	d := libWorld(t)
	agent := d.byOwner(t, tc.descriptor)

	if byAgent {
		agent.CreatedBy = appCreator
	}

	created, err := d.store().CreateAgent(t.Context(), agent)
	if !errors.Is(err, tc.wantErr) {
		t.Fatalf("err = %v, want %v", err, tc.wantErr)
	}

	if tc.wantErr != nil {
		agents := d.count("SELECT count(*) FROM agents WHERE id = ?", agent.ID)

		secrets := d.count("SELECT count(*) FROM secrets WHERE id = ?", agent.KeyID)
		if agents != 0 || secrets != 0 {
			t.Errorf("a refused create left %d agents and %d secrets", agents, secrets)
		}

		return
	}

	if created.Picture != tc.wantShown {
		t.Errorf("shown = %q, want %q", created.Picture, tc.wantShown)
	}
}

// byOwner is a create of an agent by its owner showing the descriptor.
func (d testDB) byOwner(t *testing.T, descriptor string) store.NewAgent {
	t.Helper()

	picture, err := input.ParsePicture(descriptor)
	if err != nil {
		t.Fatal(err)
	}

	return store.NewAgent{
		ID: agentTarget, Owner: sqOwner, Name: mustAgentName(t, "bot"), Scopes: issuedOf(), KeyScope: issuedOf(),
		Picture: picture, MaxActive: 25, KeyID: sqKey, KeyHash: hashOf(70), KeyExpiresAt: farFuture, CreatedAt: now,
		Audit: anEvent(store.EventAgentCreate),
	}
}

const sqKey = "01900000-0000-7000-8000-0000000c0f01"

func newLibPicture(n int, owner, token string) store.NewPicture {
	return store.NewPicture{
		ID: libPicture(n), Owner: owner, Token: token, MaxHeld: libMax, CreatedAt: now,
		Audit: anEvent(store.EventPictureCreate),
	}
}

func TestCreatePictureUnderTheLimit(t *testing.T) {
	t.Parallel()

	d := libWorld(t)

	got, err := d.store().CreatePicture(t.Context(), newLibPicture(3, sqOwner, libTokenC))
	if err != nil || got.ID != libPicture(3) || got.Token != libTokenC || got.InUse != 0 {
		t.Fatalf("CreatePicture = (%+v, %v)", got, err)
	}

	if n := len(d.events(store.EventPictureCreate)); n != 1 {
		t.Errorf("events = %d, want 1", n)
	}
}

func TestCreatePictureAtTheLimitRecordsNothing(t *testing.T) {
	t.Parallel()

	d := libWorld(t)
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 3)", libPicture(5), sqOwner, libTokenC)
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 3)", libPicture(6), sqOwner,
		strings.Repeat("a", 32))

	_, err := d.store().CreatePicture(t.Context(), newLibPicture(3, sqOwner, strings.Repeat("b", 32)))
	if !errors.Is(err, store.ErrPictureLimit) {
		t.Fatalf("err = %v, want ErrPictureLimit", err)
	}

	held := d.count("SELECT count(*) FROM pictures WHERE user_id = ?", sqOwner)
	if held != libMax || len(d.events(store.EventPictureCreate)) != 0 {
		t.Errorf("pictures = %d, events = %d; want %d and none", held, len(d.events(store.EventPictureCreate)), libMax)
	}
}

func TestCreatePictureCountsOnlyTheOwnersAndNeedsAFreshToken(t *testing.T) {
	t.Parallel()

	_, err := libWorld(t).store().CreatePicture(t.Context(), newLibPicture(3, sqOther, libTokenC))
	if err != nil {
		t.Errorf("another account's pictures counted against the limit: %v", err)
	}

	_, err = libWorld(t).store().CreatePicture(t.Context(), newLibPicture(3, sqOwner, libTokenA))
	if !errors.Is(err, store.ErrConflict) {
		t.Errorf("a token already stored: err = %v, want ErrConflict", err)
	}
}

func TestCreatePictureRefusesAnInactiveOwner(t *testing.T) {
	t.Parallel()

	for name, owner := range map[string]string{
		revokedAccount:       sqOwner,
		"an unknown account": "01900000-0000-7000-8000-0000000c0e01",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			d := libWorld(t)
			if owner == sqOwner {
				d.revokeAccount()
			}

			_, err := d.store().CreatePicture(t.Context(), newLibPicture(3, owner, libTokenC))
			if !errors.Is(err, store.ErrAccountRevoked) {
				t.Fatalf("err = %v, want ErrAccountRevoked", err)
			}
		})
	}
}

// TestDeletePictureIsRefusedWhileShown: what shows a picture is a profile and a live agent; a revoked agent shows
// nothing anyone sees, so it does not hold a picture.
func TestDeletePictureIsRefusedWhileShown(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		arrange func(testDB)
		asker   string
		wantErr error
		gone    bool
	}{
		{name: "unused", asker: sqOwner, gone: true},
		{name: "shown on the profile", asker: sqOwner, wantErr: store.ErrPictureInUse,
			arrange: func(d testDB) { d.showOnProfile(1) }},
		{name: "shown by an agent", asker: sqOwner, wantErr: store.ErrPictureInUse,
			arrange: func(d testDB) { d.showOnAgent(1) }},
		{name: "shown only by an agent that was revoked", asker: sqOwner, gone: true,
			arrange: func(d testDB) {
				d.showOnAgent(1)

				_, err := d.store().RevokeAgent(d.t.Context(), sqOwner, mustAgentID(d.t), now, anEvent(store.EventAgentRevoke))
				requireNoError(d.t, err)
			}},
		{name: "another account's picture", asker: sqOther, wantErr: store.ErrPictureNotFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := libWorld(t)
			if tc.arrange != nil {
				tc.arrange(d)
			}

			got, err := d.store().DeletePicture(
				t.Context(), tc.asker, mustUserID(t, libPicture(1)), now, anEvent(store.EventPictureDelete))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}

			checkDeleted(t, d, tc.gone, got)
		})
	}
}

func checkDeleted(t *testing.T, d testDB, gone bool, got store.Picture) {
	t.Helper()

	remaining := d.count("SELECT count(*) FROM pictures WHERE id = ?", libPicture(1))
	events := len(d.events(store.EventPictureDelete))

	if gone && (remaining != 0 || got.Token != libTokenA || events != 1) {
		t.Errorf("delete left %d rows, returned %+v and recorded %d events", remaining, got, events)
	}

	if !gone && (remaining != 1 || events != 0) {
		t.Errorf("a refused delete left %d rows and recorded %d events", remaining, events)
	}
}

func TestListPicturesPagesNewestFirstWithUse(t *testing.T) {
	t.Parallel()

	d := libWorld(t)
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 3)", libPicture(3), sqOwner, libTokenC)
	d.showOnProfile(3)
	d.showOnAgent(3)

	limit := orgLimitOf(t, "1")

	first := d.listOne(t, input.Cursor{}, limit, libPicture(3), libPicture(3))
	if first.Pictures[0].InUse != 2 {
		t.Errorf("in use = %d, want 2 (the profile and the agent)", first.Pictures[0].InUse)
	}

	second := d.listOne(t, orgCursorOf(t, first.Next), limit, libPicture(1), "")
	if second.Pictures[0].InUse != 0 {
		t.Errorf("in use = %d, want 0", second.Pictures[0].InUse)
	}
}

// listOne lists a page of the owner's pictures that must hold exactly one, wantID, followed by wantNext.
func (d testDB) listOne(
	t *testing.T, cursor input.Cursor, limit input.PageLimit, wantID, wantNext string,
) store.PicturePage {
	t.Helper()

	page, err := d.store().ListPictures(t.Context(), sqOwner, cursor, limit)
	if err != nil || len(page.Pictures) != 1 || page.Pictures[0].ID != wantID || page.Next != wantNext {
		t.Fatalf("page = (%+v, %v), want %s then %q", page, err, wantID, wantNext)
	}

	return page
}

func TestGetAndListPicturesAreTheOwners(t *testing.T) {
	t.Parallel()

	d := libWorld(t)

	got, err := d.store().GetPicture(t.Context(), sqOwner, mustUserID(t, libPicture(1)))
	if err != nil || got.Token != libTokenA {
		t.Fatalf("GetPicture = (%+v, %v)", got, err)
	}

	stranger := "01900000-0000-7000-8000-0000000c0e01"

	for _, who := range []string{sqOther, stranger} {
		_, err = d.store().GetPicture(t.Context(), who, mustUserID(t, libPicture(1)))
		if !errors.Is(err, store.ErrPictureNotFound) {
			t.Errorf("GetPicture by %s = %v, want ErrPictureNotFound", who, err)
		}

		other, err := d.store().ListPictures(t.Context(), who, input.Cursor{}, orgLimitOf(t))
		if err != nil {
			t.Fatal(err)
		}

		for _, p := range other.Pictures {
			if p.ID == libPicture(1) {
				t.Errorf("ListPictures by %s shows the owner's picture", who)
			}
		}
	}
}

// readerCase is one reader of a picture column, run against a user and an agent that show a library picture. It
// returns what the reader shows for that user or agent.
type readerCase struct {
	name string
	read func(t *testing.T, d testDB) string
}

func readerCases() []readerCase {
	return []readerCase{
		{"GetProfile", readProfilePicture},
		{"UserIdentity", readIdentityPicture},
		{"GetUser", readUserPicture},
		{"ListUsers", readListedUserPicture},
		{"GetAgent", readAgentPicture},
		{"ListAgents", readListedAgentPicture},
		{"Directory", readDirectoryPicture},
		{"ListMembers", readMemberPicture},
	}
}

func readProfilePicture(t *testing.T, d testDB) string {
	t.Helper()

	profile, _, err := d.store().GetProfile(t.Context(), sqOwner)
	requireNoError(t, err)

	return profile.Picture
}

func readIdentityPicture(t *testing.T, d testDB) string {
	t.Helper()

	identity, _, err := d.store().UserIdentity(t.Context(), sqOwner)
	requireNoError(t, err)

	return identity.Picture
}

func readUserPicture(t *testing.T, d testDB) string {
	t.Helper()

	user, err := d.store().GetUser(t.Context(), mustIDOf(t, sqOwner))
	requireNoError(t, err)

	return user.Picture
}

func readListedUserPicture(t *testing.T, d testDB) string {
	t.Helper()

	page, err := d.store().ListUsers(t.Context(), input.Cursor{}, orgLimitOf(t, "100"))
	requireNoError(t, err)

	return pictureOfUser(t, page.Users, sqOwner)
}

func readAgentPicture(t *testing.T, d testDB) string {
	t.Helper()

	agent, err := d.store().GetAgent(t.Context(), store.OwnAgents(sqOwner), mustAgentID(t))
	requireNoError(t, err)

	return agent.Picture
}

func readListedAgentPicture(t *testing.T, d testDB) string {
	t.Helper()

	page, err := d.store().ListAgents(t.Context(), store.OwnAgents(sqOwner), input.Cursor{},
		orgLimitOf(t, "100"), store.AgentFilter{})
	requireNoError(t, err)

	for _, agent := range page.Agents {
		if agent.ID == agentTarget {
			return agent.Picture
		}
	}

	t.Fatal("ListAgents does not list the agent")

	return ""
}

// readDirectoryPicture is the picture of the owner as a colleague's directory shows it.
func readDirectoryPicture(t *testing.T, d testDB) string {
	t.Helper()

	pick, err := input.ParseDirectoryLookup("Colleague", "")
	requireNoError(t, err)

	members, err := d.store().Directory(t.Context(), mustIDOf(t, sqOrg), store.CallerFor(sqOther, store.OwnOrgs()), pick)
	requireNoError(t, err)

	if len(members) != 1 {
		t.Fatalf("Directory = %+v, want the one colleague", members)
	}

	return members[0].Picture
}

// readMemberPicture is the picture of the owner as a colleague's roster shows it.
func readMemberPicture(t *testing.T, d testDB) string {
	t.Helper()

	page, err := d.store().ListMembers(t.Context(), mustIDOf(t, sqOrg), store.CallerFor(sqOther, store.OwnOrgs()),
		input.Cursor{}, orgLimitOf(t, "100"), true)
	requireNoError(t, err)

	for _, member := range page.Members {
		if member.ID == sqOwner {
			return member.Picture
		}
	}

	t.Fatal("ListMembers does not list the colleague")

	return ""
}

func requireNoError(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}

func pictureOfUser(t *testing.T, users []store.User, id string) string {
	t.Helper()

	for _, user := range users {
		if user.ID == id {
			return user.Picture
		}
	}

	t.Fatalf("user %s is not listed", id)

	return ""
}

// TestAReaderShowsTheTokenNotTheDescriptor: every reader of a picture column resolves a library descriptor to the
// stored-object descriptor, whichever alias or RETURNING clause it reads the column through.
func TestAReaderShowsTheTokenNotTheDescriptor(t *testing.T) {
	t.Parallel()

	for _, tc := range readerCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := libWorld(t)
			d.must("UPDATE users SET name = 'Owner' WHERE id = ?", sqOther)
			d.must("UPDATE users SET name = 'Colleague' WHERE id = ?", sqOwner)
			d.showOnProfile(1)
			d.showOnAgent(1)

			if got, want := tc.read(t, d), "upload:"+libTokenA; got != want {
				t.Errorf("%s shows %q, want %q", tc.name, got, want)
			}
		})
	}
}

// TestRevokingClearsTheLibraryPicture: a revoked agent shows no library picture, so the one it showed can be deleted,
// and the revoking write answers with the agent as it is left. CreateAgent answers with the picture it stored.
func TestRevokingClearsTheLibraryPicture(t *testing.T) {
	t.Parallel()

	t.Run("RevokeAgent", func(t *testing.T) {
		t.Parallel()

		d := libWorld(t)
		d.showOnAgent(1)

		agent, err := d.store().RevokeAgent(t.Context(), sqOwner, mustAgentID(t), now, anEvent(store.EventAgentRevoke))
		requireNoError(t, err)

		if agent.Picture != "" {
			t.Errorf("a revoked agent shows %q, want none", agent.Picture)
		}

		if held := d.cells("SELECT picture_id FROM agents WHERE id = ?", agentTarget)[0]; held != nil {
			t.Errorf("a revoked agent holds picture_id %v", held)
		}
	})

	t.Run("CreateAgent", func(t *testing.T) {
		t.Parallel()

		d := libWorld(t)

		created, err := d.store().CreateAgent(t.Context(), d.byOwner(t, libDescriptor(1)))
		requireNoError(t, err)

		if want := "upload:" + libTokenA; created.Picture != want {
			t.Errorf("CreateAgent shows %q, want %q", created.Picture, want)
		}
	})
}

// TestTheExchangedCodeClaimsTheTokenNotTheDescriptor: the picture claim of a token exchange resolves too.
func TestTheExchangedCodeClaimsTheTokenNotTheDescriptor(t *testing.T) {
	t.Parallel()

	d := openDB(t, "")
	d.seedWorld()
	d.must("INSERT INTO pictures (id, user_id, token, created_at) VALUES (?, ?, ?, 1)", libPicture(1), sqOwner, libTokenA)
	d.showOnProfile(1)

	code := mustAuthorizationCode(t, 21)

	request := ownedBy(grantRequestOf(t))
	request.ID, request.GrantedFrom, request.CodeHash = exAgentGrant, hashOf(20), code.Hash()
	request.RetainUntil = farFuture
	request.ClientID = mustClientID(t, oauthClient, oauthTable)

	requireNoError(t, d.store().CreateAgentGrant(t.Context(),
		store.AgentGrant{GrantRequest: request, AgentID: exAgent, NewAgent: nil}))

	exchanged, err := d.store().ExchangeCode(t.Context(), store.CodeExchange{
		Code: code, ClientID: request.ClientID, RedirectURI: request.RedirectURI,
		Verifier: mustVerifier(t, strings.Repeat("a", 43)), Resource: nil, CodeLifetime: time.Minute,
		Resources: resourceClasses(t), Audit: anEvent(store.EventCodeExchange),
		Tokens: store.NewTokens{
			RefreshHash: mustRefreshToken(t, 23).Hash(), RefreshExpiresAt: farFuture, AccessID: grantIDAt(920),
			AccessHash: mustAccessToken(t, 22).Hash(), AccessExpiresAt: now.Add(15 * time.Minute),
		},
	}, now)
	requireNoError(t, err)

	if want := "upload:" + libTokenA; exchanged.Picture != want {
		t.Errorf("the exchange claims %q, want %q", exchanged.Picture, want)
	}
}

// TestACreatedGrantAgentMustShowItsOwnersPicture: an OAuth consent that creates an agent is judged by the same
// guard as every other create.
func TestACreatedGrantAgentMustShowItsOwnersPicture(t *testing.T) {
	t.Parallel()

	for _, tc := range attachCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := libWorld(t)

			grant := agentGrantCases(t)[1].grant
			grant.GrantRequest = ownedBy(grant.GrantRequest)
			grant.NewAgent = &store.GrantAgent{
				Name: mustAgentName(t, "bot"), MaxActive: 25, Scopes: issuedOf(), Picture: mustPicture(t, tc.descriptor),
				AppScopes: appScopesNamed(),
			}

			err := d.store().CreateAgentGrant(t.Context(), grant)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}

			agents := d.count("SELECT count(*) FROM agents WHERE id = ?", grant.AgentID)
			grants := d.count("SELECT count(*) FROM oauth_grants WHERE id = ?", grant.ID)

			if tc.wantErr != nil && (agents != 0 || grants != 0) {
				t.Errorf("a refused consent left %d agents and %d grants", agents, grants)
			}

			if tc.wantErr == nil && (agents != 1 || grants != 1) {
				t.Errorf("an accepted consent left %d agents and %d grants, want 1 and 1", agents, grants)
			}
		})
	}
}

// TestTheSchemaRefusesWhatTheWritesWouldNotDo: a picture something shows cannot be deleted, a row cannot show a
// picture that does not exist or a library and a built-in picture at once, and a revoked agent cannot show one.
func TestTheSchemaRefusesWhatTheWritesWouldNotDo(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		arrange func(testDB)
		query   string
		args    []any
	}{
		{"deleting a picture the profile shows", func(d testDB) { d.showOnProfile(1) },
			"DELETE FROM pictures WHERE id = ?", []any{libPicture(1)}},
		{"deleting a picture an agent shows", func(d testDB) { d.showOnAgent(1) },
			"DELETE FROM pictures WHERE id = ?", []any{libPicture(1)}},
		{"a profile showing a picture that does not exist", nil,
			"UPDATE users SET picture_id = ? WHERE id = ?", []any{libPicture(9), sqOwner}},
		{"a profile showing a library and a built-in picture", nil,
			"UPDATE users SET picture = ?, picture_id = ? WHERE id = ?", []any{exchangedPicture, libPicture(1), sqOwner}},
		{"an agent showing a library and a built-in picture", func(d testDB) { d.showOnAgent(1) },
			"UPDATE agents SET picture = ? WHERE id = ?", []any{exchangedPicture, agentTarget}},
		{"an agent revoked while it shows a library picture", func(d testDB) { d.showOnAgent(1) },
			"UPDATE agents SET revoked_at = 5 WHERE id = ?", []any{agentTarget}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			d := libWorld(t)
			if tc.arrange != nil {
				tc.arrange(d)
			}

			_, err := d.db.ExecContext(t.Context(), tc.query, tc.args...)
			if err == nil {
				t.Errorf("%s was accepted", tc.name)
			}
		})
	}
}

// TestPictureSQLRestatesTheUploadPrefix: the readers spell the stored-object prefix out, so it must be the one media
// names. The library prefix is never in SQL: a library picture is held as its id.
func TestPictureSQLRestatesTheUploadPrefix(t *testing.T) {
	t.Parallel()

	if media.UploadPrefix != "upload:" {
		t.Fatalf("the upload prefix is %q, the SQL says upload:", media.UploadPrefix)
	}

	upload := "'" + media.UploadPrefix + "'"

	tests := []struct {
		name  string
		query string
	}{
		{"shownUserPicture", store.ShownUserPicture},
		{"shownAgentPicture", store.ShownAgentPicture},
		{"shownColleaguePicture", store.ShownColleaguePicture},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(tc.query, upload) {
				t.Errorf("%s lacks %s", tc.name, upload)
			}
		})
	}

	for _, tc := range []struct{ name, query string }{
		{"agentCreatePicture", store.AgentCreatePicture}, {"agentCreatePictureByAgent", store.AgentCreatePictureByAgent},
		{"agentPatchPicture", store.AgentPatchPicture}, {"userPatchPicture", store.UserPatchPicture},
		{"pictureUses", store.PictureUses}, {"the delete", store.DeletePictureQuery},
	} {
		if strings.Contains(tc.query, input.LibraryPrefix) || strings.Contains(tc.query, media.UploadPrefix) {
			t.Errorf("%s spells a descriptor prefix; a library picture is held as its id", tc.name)
		}
	}
}

// TestLibraryPictureDescriptorParses: the descriptor a client names a library picture by parses, and is held as its
// id.
func TestLibraryPictureDescriptorParses(t *testing.T) {
	t.Parallel()

	parsed, err := input.ParsePicture(libDescriptor(1))
	if err != nil {
		t.Fatalf("a library descriptor does not parse: %v", err)
	}

	if got := parsed.Stored(); got.LibraryID != libPicture(1) || got.Descriptor != "" {
		t.Errorf("stored = %+v, want only the library id %q", got, libPicture(1))
	}
}

// TestAttachAndDeleteNeverLeaveADanglingDescriptor: attaching a picture and deleting it are each judged in their own
// write against the other's result, so whichever the database runs first, either the delete is refused (the
// picture is shown) or the attach is refused (the picture is gone). The batch port runs one write at a time, so
// both orders are run in turn and both must end consistent.
func TestAttachAndDeleteNeverLeaveADanglingDescriptor(t *testing.T) {
	t.Parallel()

	id := mustUserID(t, libPicture(1))

	t.Run("attach, then delete", func(t *testing.T) {
		t.Parallel()

		d := libWorld(t)

		_, err := d.store().UpdateProfile(t.Context(), sqOwner,
			store.ProfilePatch{Picture: libPatch(t, libDescriptor(1))}, now, anEvent(store.EventProfileUpdate))
		if err != nil {
			t.Fatal(err)
		}

		_, err = d.store().DeletePicture(t.Context(), sqOwner, id, now, anEvent(store.EventPictureDelete))
		if !errors.Is(err, store.ErrPictureInUse) {
			t.Fatalf("delete = %v, want ErrPictureInUse", err)
		}
	})

	t.Run("delete, then attach", func(t *testing.T) {
		t.Parallel()

		d := libWorld(t)

		_, err := d.store().DeletePicture(t.Context(), sqOwner, id, now, anEvent(store.EventPictureDelete))
		if err != nil {
			t.Fatal(err)
		}

		_, err = d.store().UpdateProfile(t.Context(), sqOwner,
			store.ProfilePatch{Picture: libPatch(t, libDescriptor(1))}, now, anEvent(store.EventProfileUpdate))
		if !errors.Is(err, store.ErrPictureNotFound) {
			t.Fatalf("attach = %v, want ErrPictureNotFound", err)
		}

		if stored := d.cells("SELECT picture_id FROM users WHERE id = ?", sqOwner); stored[0] != nil {
			t.Errorf("a refused attach left picture_id %v", stored[0])
		}
	})
}

// TestAnotherAccountsPictureIsNeverAttachedOrListed: a descriptor naming another account's picture cannot be stored
// by a write, and nothing here lets one account read another's picture list.
func TestAnotherAccountsPictureIsNeverAttachedOrListed(t *testing.T) {
	t.Parallel()

	d := libWorld(t)

	_, err := d.store().UpdateProfile(t.Context(), sqOther,
		store.ProfilePatch{Picture: libPatch(t, libDescriptor(1))}, now, anEvent(store.EventProfileUpdate))
	if !errors.Is(err, store.ErrPictureNotFound) {
		t.Fatalf("attaching another account's picture = %v, want ErrPictureNotFound", err)
	}

	list, err := d.store().ListPictures(t.Context(), sqOther, input.Cursor{}, orgLimitOf(t))
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range list.Pictures {
		if p.Token == libTokenA {
			t.Errorf("another account's list holds the owner's picture %+v", p)
		}
	}
}

func TestGetProfileOnRealSchema(t *testing.T) {
	t.Parallel()

	d := libWorld(t)
	d.must("UPDATE users SET name = ?, email = ? WHERE id = ?", picAdaName, picAdaEmail, sqOwner)

	got, found, err := d.store().GetProfile(t.Context(), sqOwner)
	if err != nil || !found || got.Name != picAdaName || got.Email != picAdaEmail {
		t.Fatalf("GetProfile = (%+v, %v, %v)", got, found, err)
	}
}

func TestUpdateProfileOnRealSchema(t *testing.T) {
	t.Parallel()

	d := libWorld(t)
	renamed := mustName(t, "Ada Byron")
	audit := anEvent(store.EventProfileUpdate)

	updated, err := d.store().UpdateProfile(t.Context(), sqOwner,
		store.ProfilePatch{Name: &renamed, Picture: libPatch(t, picMonogram)}, now, audit)
	if err != nil || updated.Name != "Ada Byron" || updated.Picture != picMonogram {
		t.Fatalf("UpdateProfile = (%+v, %v)", updated, err)
	}

	// A patch that leaves the picture absent leaves it as it was.
	named, err := d.store().UpdateProfile(t.Context(), sqOwner, store.ProfilePatch{Name: &renamed}, now, audit)
	if err != nil || named.Picture != picMonogram {
		t.Fatalf("a name-only update changed the picture: (%+v, %v)", named, err)
	}

	cleared, err := d.store().UpdateProfile(t.Context(), sqOwner,
		store.ProfilePatch{Picture: mustPicturePatch(t, nil)}, now, audit)
	if err != nil || cleared.Picture != "" {
		t.Fatalf("clearing = (%+v, %v)", cleared, err)
	}
}

func TestProfileOfARevokedAccount(t *testing.T) {
	t.Parallel()

	d := libWorld(t)
	d.revokeAccount()

	_, found, err := d.store().GetProfile(t.Context(), sqOwner)
	if err != nil || found {
		t.Errorf("revoked GetProfile = (%v, %v), want (false, nil)", found, err)
	}

	renamed := mustName(t, "Ada Byron")

	_, err = d.store().UpdateProfile(t.Context(), sqOwner, store.ProfilePatch{Name: &renamed}, now,
		anEvent(store.EventProfileUpdate))
	if !errors.Is(err, store.ErrAccountRevoked) {
		t.Errorf("revoked UpdateProfile err = %v, want ErrAccountRevoked", err)
	}
}

func TestProfileStoreUnitErrors(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	audit := anEvent(store.EventProfileUpdate)

	runFailures(t, 1, store.CodeUserLookupFailed, store.CodeUserLookupRejected, usersDescription,
		func(s *store.Store) error { return lastErr2(s.GetProfile(ctx, userID1)) })

	runFailures(t, 2, store.CodeUserUpdateFailed, store.CodeUserUpdateRejected, usersDescription,
		func(s *store.Store) error {
			return lastErr(s.UpdateProfile(ctx, userID1, store.ProfilePatch{}, now, audit))
		})

	// A returned row of the wrong shape is a defect.
	_, err := newFake(outcome{results: []store.Result{{Rows: [][]any{row(int64(1))}}, {}}}).
		store().UpdateProfile(ctx, userID1, store.ProfilePatch{}, now, audit)
	checkErr(t, err, defectOf(store.CodeUserUpdateRejected))
}

const (
	pictureOwner  = "user-1"
	picturesAvail = "pictures are temporarily unavailable"
	extraColumn   = "a column too many"
)

func pictureRow(id, token string, created int64) []any { return row(id, token, created, int64(0)) }

func TestPictureStatements(t *testing.T) {
	t.Parallel()

	id := mustUserID(t, libPicture(1))

	t.Run("list", func(t *testing.T) { t.Parallel(); checkListStatement(t) })
	t.Run("get keeps the owner in the match", func(t *testing.T) { t.Parallel(); checkGetStatement(t, id) })
	t.Run("create counts the limit in the write", func(t *testing.T) { t.Parallel(); checkCreateStatements(t) })
	t.Run("delete judges what shows the picture in the delete", func(t *testing.T) {
		t.Parallel()
		checkDeleteStatements(t, id)
	})
}

func checkListStatement(t *testing.T) {
	t.Helper()

	fake := newFake(returning())

	_, err := fake.store().ListPictures(t.Context(), pictureOwner, orgCursorOf(t, libPicture(5)), orgLimitOf(t, "7"))
	checkErr(t, err, nil)

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			"FROM pictures p WHERE p.user_id = ?1 AND p.id < ?2 ORDER BY p.id DESC LIMIT ?3",
			"AS in_use",
			// What shows a picture is counted on the typed reference, an indexed lookup.
			"(SELECT count(*) FROM users pu WHERE pu.id = p.user_id AND pu.picture_id = p.id)",
			"(SELECT count(*) FROM agents pa WHERE pa.user_id = p.user_id AND pa.picture_id = p.id)",
		},
		args: []any{pictureOwner, libPicture(5), int64(8)},
	})

	// The first page starts above every id.
	first := newFake(returning())

	_, err = first.store().ListPictures(t.Context(), pictureOwner, input.Cursor{}, orgLimitOf(t, "1"))
	checkErr(t, err, nil)

	if got := first.calls[0][0].Args[1]; got != "g" {
		t.Errorf("first page bound = %v, want g", got)
	}
}

func checkGetStatement(t *testing.T, id input.ID) {
	t.Helper()

	fake := newFake(returning(pictureRow(libPicture(1), libTokenA, 1)))

	_, err := fake.store().GetPicture(t.Context(), pictureOwner, id)
	checkErr(t, err, nil)

	checkBatch(t, fake, wantStatement{
		fragments: []string{"FROM pictures p WHERE p.id = ?1 AND p.user_id = ?2"},
		args:      []any{libPicture(1), pictureOwner},
	})
}

func checkCreateStatements(t *testing.T) {
	t.Helper()

	fake := newFake(batchOf(3, map[int][][]any{0: {pictureRow(libPicture(1), libTokenA, 1)}}))

	_, err := fake.store().CreatePicture(t.Context(), store.NewPicture{
		ID: libPicture(1), Owner: pictureOwner, Token: libTokenA, MaxHeld: 50, CreatedAt: now,
		Audit: anEvent(store.EventPictureCreate),
	})
	checkErr(t, err, nil)

	checkNumberedStatements(t, fake,
		wantStatement{
			fragments: []string{
				"INSERT INTO pictures (id, user_id, token, created_at) SELECT ?1, u.id, ?2, ?3 FROM users u",
				"WHERE u.id = ?4 AND u.revoked_at IS NULL",
				"AND (SELECT count(*) FROM pictures c WHERE c.user_id = u.id) < ?5",
			},
			args: []any{libPicture(1), libTokenA, now.Unix(), pictureOwner, int64(50)},
		},
		wantEventIfChanged(anEvent(store.EventPictureCreate), now),
		wantStatement{
			fragments: []string{"SELECT u.revoked_at IS NULL AS active", "FROM users u WHERE u.id = ?1"},
			args:      []any{pictureOwner},
		},
	)
}

func checkDeleteStatements(t *testing.T, id input.ID) {
	t.Helper()

	fake := newFake(batchOf(3, map[int][][]any{0: {pictureRow(libPicture(1), libTokenA, 1)}}))

	_, err := fake.store().DeletePicture(t.Context(), pictureOwner, id, now, anEvent(store.EventPictureDelete))
	checkErr(t, err, nil)

	checkNumberedStatements(t, fake,
		wantStatement{
			fragments: []string{
				"DELETE FROM pictures WHERE id = ?1 AND user_id = ?2",
				"AND NOT EXISTS (SELECT 1 FROM users pu WHERE pu.id = pictures.user_id AND pu.picture_id = pictures.id)",
				"AND NOT EXISTS (SELECT 1 FROM agents pa WHERE pa.user_id = pictures.user_id AND pa.picture_id = pictures.id)",
				"RETURNING id, token, created_at, 0 AS in_use",
			},
			args: []any{libPicture(1), pictureOwner},
		},
		wantEventIfChanged(anEvent(store.EventPictureDelete), now),
		wantStatement{
			fragments: []string{"FROM pictures p WHERE p.id = ?1 AND p.user_id = ?2"},
			args:      []any{libPicture(1), pictureOwner},
		},
	)
}

func TestPictureWritesAndReadsFail(t *testing.T) {
	t.Parallel()

	id := mustUserID(t, libPicture(1))
	newPicture := store.NewPicture{
		ID: libPicture(1), Owner: pictureOwner, Token: libTokenA, MaxHeld: 50, CreatedAt: now,
		Audit: anEvent(store.EventPictureCreate),
	}

	runDefectFailures(t, 3, store.CodePictureCreateFailed, store.CodePictureCreateRejected, picturesAvail,
		func(s *store.Store) error { return lastErr(s.CreatePicture(t.Context(), newPicture)) })

	runDefectFailures(t, 3, store.CodePictureDeleteFailed, store.CodePictureDeleteRejected, picturesAvail,
		func(s *store.Store) error {
			return lastErr(s.DeletePicture(t.Context(), pictureOwner, id, now, anEvent(store.EventPictureDelete)))
		})

	runFailures(t, 1, store.CodePictureListFailed, store.CodePictureListRejected, picturesAvail,
		func(s *store.Store) error {
			return lastErr(s.ListPictures(t.Context(), pictureOwner, input.Cursor{}, orgLimitOf(t)))
		})

	runFailures(t, 1, store.CodePictureListFailed, store.CodePictureListRejected, picturesAvail,
		func(s *store.Store) error { return lastErr(s.GetPicture(t.Context(), pictureOwner, id)) })
}

func TestPictureRowsOfTheWrongShapeAreDefects(t *testing.T) {
	t.Parallel()

	id := mustUserID(t, libPicture(1))
	good := pictureRow(libPicture(1), libTokenA, 1)

	defects := []struct {
		name string
		row  []any
	}{
		{"the id is not text", row(int64(1), libTokenA, int64(1), int64(0))},
		{"the token is NULL", row(libPicture(1), nil, int64(1), int64(0))},
		{"the time is text", row(libPicture(1), libTokenA, "1", int64(0))},
		{"the use count is text", row(libPicture(1), libTokenA, int64(1), "0")},
		{"a column is missing", row(libPicture(1), libTokenA, int64(1))},
		{extraColumn, row(libPicture(1), libTokenA, int64(1), int64(0), int64(0))},
	}

	for _, d := range defects {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()

			_, err := newFake(returning(d.row)).store().GetPicture(t.Context(), pictureOwner, id)
			checkErr(t, err, defectOf(store.CodePictureListRejected))
		})
	}

	t.Run("a list that returns too many rows", func(t *testing.T) {
		t.Parallel()

		_, err := newFake(returning(good, good, good)).store().ListPictures(
			t.Context(), pictureOwner, input.Cursor{}, orgLimitOf(t, "1"))
		checkErr(t, err, defectOf(store.CodePictureListRejected))
	})

	t.Run("a list paged on a full page", func(t *testing.T) {
		t.Parallel()

		page, err := newFake(returning(good, pictureRow(libPicture(2), libTokenB, 2))).store().
			ListPictures(t.Context(), pictureOwner, input.Cursor{}, orgLimitOf(t, "1"))
		if err != nil || len(page.Pictures) != 1 || page.Next != libPicture(1) {
			t.Fatalf("page = (%+v, %v)", page, err)
		}
	})

	t.Run("get of nothing", func(t *testing.T) {
		t.Parallel()

		_, err := newFake(returning()).store().GetPicture(t.Context(), pictureOwner, id)
		if !errors.Is(err, store.ErrPictureNotFound) {
			t.Errorf("err = %v, want ErrPictureNotFound", err)
		}
	})
}

func TestARefusedPictureWriteNamesWhyFromTheReadAfterIt(t *testing.T) {
	t.Parallel()

	id := mustUserID(t, libPicture(1))
	newPicture := newLibPicture(1, pictureOwner, libTokenA)

	t.Run("create, from the owner's standing", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name     string
			standing [][]any
			want     error
		}{
			{"revoked", [][]any{row(int64(0), int64(0))}, store.ErrAccountRevoked},
			{"unknown", nil, store.ErrAccountRevoked},
			{"full", [][]any{row(int64(1), int64(50))}, store.ErrPictureLimit},
		}

		for _, c := range cases {
			_, err := newFake(batchOf(3, map[int][][]any{2: c.standing})).store().CreatePicture(t.Context(), newPicture)
			if !errors.Is(err, c.want) {
				t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
			}
		}
	})

	t.Run("create, with a defective standing", func(t *testing.T) {
		t.Parallel()

		for _, standing := range [][]any{row("x", int64(1)), row(int64(1)), row(int64(2), int64(1)), row(int64(1), "x")} {
			_, err := newFake(batchOf(3, map[int][][]any{2: {standing}})).store().CreatePicture(t.Context(), newPicture)
			checkErr(t, err, defectOf(store.CodePictureCreateRejected))
		}
	})

	t.Run("delete", func(t *testing.T) {
		t.Parallel()

		_, err := newFake(batchOf(3, nil)).store().DeletePicture(
			t.Context(), pictureOwner, id, now, anEvent(store.EventPictureDelete))
		if !errors.Is(err, store.ErrPictureNotFound) {
			t.Errorf("unknown: err = %v", err)
		}

		held := pictureRow(libPicture(1), libTokenA, 1)

		_, err = newFake(batchOf(3, map[int][][]any{2: {held}})).store().DeletePicture(
			t.Context(), pictureOwner, id, now, anEvent(store.EventPictureDelete))
		if !errors.Is(err, store.ErrPictureInUse) {
			t.Errorf("shown: err = %v", err)
		}
	})
}

// TestPictureShapeLeavesOtherErrorsAlone: only the picture column's own NOT NULL failure becomes "no such picture".
func TestPictureShapeLeavesOtherErrorsAlone(t *testing.T) {
	t.Parallel()

	const notNull = "D1_ERROR: SQLITE_CONSTRAINT_NOTNULL: NOT NULL constraint failed: "

	other := store.Classify(dbError(notNull + "agents.sandbox_kind"))
	agentPicture := store.Classify(dbError(notNull + "agents.picture"))
	userPicture := store.Classify(dbError(notNull + "users.picture"))

	patch := store.AgentPatch{Name: nil, Labels: mustAgentLabelPatch(t, nil, nil), MaxLabels: 20}

	runs := map[string]struct {
		run  func(error) error
		fail error
	}{
		"agent patch": {fail: agentPicture, run: func(err error) error {
			return lastErr(newFake(failing(err)).store().PatchAgent(
				t.Context(), agentOwner, mustAgentID(t), patch, now, anEvent(store.EventAgentUpdate)))
		}},
		"profile": {fail: userPicture, run: func(err error) error {
			return lastErr(newFake(failing(err)).store().UpdateProfile(
				t.Context(), "user-1", store.ProfilePatch{}, now, anEvent(store.EventProfileUpdate)))
		}},
	}

	for name, c := range runs {
		err := c.run(c.fail)
		if !errors.Is(err, store.ErrPictureNotFound) {
			t.Errorf("%s: the picture column's failure = %v, want ErrPictureNotFound", name, err)
		}

		err = c.run(other)
		if errors.Is(err, store.ErrPictureNotFound) {
			t.Errorf("%s: another column's failure was taken for a missing picture: %v", name, err)
		}
	}
}
