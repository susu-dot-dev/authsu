//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/secret"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Everything this file defines at package level is prefixed "grant" or "oauth" so
// that it cannot collide with the helpers of another area's test file. The
// builders for the OAuth input types are shared with oauth_tokens_test.go and
// oauth_schema_test.go.

const (
	grantsUnavailable = "grants are temporarily unavailable"
	grantOwner        = "user-1"
	grantTarget       = "01900000-0000-7000-8000-000000000042"
	grantAgent        = "01900000-0000-7000-8000-0000000000a1"
	grantSession      = "01900000-0000-7000-8000-0000000000b1"
	grantNewAgent     = "01900000-0000-7000-8000-0000000000c1"
)

// grantIDAt returns the canonical id of the n-th grant. A larger n is a later
// grant and sorts higher.
func grantIDAt(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-%012d", n) }

// grantRowAt is a returned grant row: id, agent_id, agent_name, client_id,
// client_name, resource, scope, expires_at, revoked_at, created_at.
func grantRowAt(n int) []any {
	return row(grantIDAt(n), agentIDAt(n), "bot "+strconv.Itoa(n), "https://client.example.com/app", "Client",
		oauthAppResource, "mcp:read openid", int64(1_800_000_000+n), nil, int64(1_700_000_000+n))
}

// grantRow is the row of the grant grantTarget.
func grantRow() []any {
	return row(grantTarget, grantAgent, "build bot", "https://client.example.com/app", "Client",
		oauthAppResource, "mcp:read openid", int64(1_800_000_000), nil, int64(1_700_000_000))
}

// grantRevokedRow is grantRow once it is revoked.
func grantRevokedRow() []any { return with(grantRow(), 8, int64(1_700_000_100)) }

// grantColumnKinds are the column kinds of a grant row, for defectResults.
func grantColumnKinds() []string {
	return []string{
		"text", "optText", "optText", "text", "text", "text", "text", "integer", "optInteger", "integer",
	}
}

// oauthTable is the production table of resources, and oauthDevTable the
// development one, which allows a localhost client.
//
//nolint:gochecknoglobals // fixed tables shared by the tests
var (
	oauthTable    = audience.Select("https://auth.susu.dev")
	oauthDevTable = audience.Select("http://localhost:8787")
)

const (
	oauthClient   = "https://client.example.com/app"
	oauthRedirect = "https://client.example/cb"

	// oauthAppResource and oauthAuthResource are the two resources of the
	// production table, spelled out.
	oauthAppResource  = "https://app.susu.dev"
	oauthAuthResource = "https://auth.susu.dev"

	// oauthTrustedClient is the trusted client of the production table.
	oauthTrustedClient = "https://app.susu.dev/oauth/client.json"
)

func mustClientID(tb testing.TB, raw string, table audience.Table) input.ClientID {
	tb.Helper()

	id, err := input.ParseClientID(raw, table)
	if err != nil {
		tb.Fatalf("parse client_id %q: %v", raw, err)
	}

	return id
}

func mustRedirectURI(tb testing.TB, raw string) input.RedirectURI {
	tb.Helper()

	uri, err := input.ParseRedirectURI(raw)
	if err != nil {
		tb.Fatalf("parse redirect_uri %q: %v", raw, err)
	}

	return uri
}

// mustAuthResourceID is the production Auth resource.
func mustAuthResourceID(tb testing.TB) input.ResourceID {
	tb.Helper()

	id, err := input.ParseResourceID(oauthAuthResource, oauthTable)
	if err != nil {
		tb.Fatal(err)
	}

	return id
}

// mustResourceID is the production App resource.
func mustResourceID(tb testing.TB) input.ResourceID {
	tb.Helper()

	id, err := input.ParseResourceID(oauthAppResource, oauthTable)
	if err != nil {
		tb.Fatalf("parse resource: %v", err)
	}

	return id
}

func mustOAuthScopes(tb testing.TB, raw string) input.OAuthScopes {
	tb.Helper()

	scopes, err := input.ParseOAuthScopes(raw, true, mustResourceID(tb).Resource())
	if err != nil {
		tb.Fatalf("parse scope %q: %v", raw, err)
	}

	return scopes
}

func mustVerifier(tb testing.TB, raw string) input.CodeVerifier {
	tb.Helper()

	verifier, err := input.ParseCodeVerifier(raw)
	if err != nil {
		tb.Fatalf("parse code verifier %q: %v", raw, err)
	}

	return verifier
}

func mustNonce(tb testing.TB, raw string) input.Nonce {
	tb.Helper()

	nonce, err := input.ParseNonce(raw)
	if err != nil {
		tb.Fatalf("parse nonce %q: %v", raw, err)
	}

	return nonce
}

func mustAuthorizationCode(tb testing.TB, seed byte) input.AuthorizationCode {
	tb.Helper()

	token, err := input.ParseAuthorizationCode(tokenOf(tb, secret.TagOAuthCode, seed))
	if err != nil {
		tb.Fatalf("parse authorization code: %v", err)
	}

	return token
}

func mustRefreshToken(tb testing.TB, seed byte) input.RefreshToken {
	tb.Helper()

	token, err := input.ParseRefreshToken(tokenOf(tb, secret.TagOAuthRefresh, seed))
	if err != nil {
		tb.Fatalf("parse refresh token: %v", err)
	}

	return token
}

func mustAccessToken(tb testing.TB, seed byte) input.AccessToken {
	tb.Helper()

	token, err := input.ParseAccessToken(tokenOf(tb, secret.TagOAuthAccess, seed))
	if err != nil {
		tb.Fatalf("parse access token: %v", err)
	}

	return token
}

// mustExchangeScopes is the scope of a token exchange for the names, as the
// exchange parses it (the allow-list and the Auth resource).
func mustExchangeScopes(tb testing.TB, raw string) input.ExchangeScopes {
	tb.Helper()

	target, err := input.ParseExchangeAudience(oauthAuthResource, oauthTable)
	if err != nil {
		tb.Fatalf("parse audience: %v", err)
	}

	allowed := []scope.Scope{scope.OrgRead, scope.DirectoryRead}

	scopes, err := input.ParseExchangeScopes(raw, true, target, allowed)
	if err != nil {
		tb.Fatalf("parse exchange scopes %q: %v", raw, err)
	}

	return scopes
}

func mustGrantID(tb testing.TB) input.ID {
	tb.Helper()

	id, err := input.ParseID(grantTarget)
	if err != nil {
		tb.Fatalf("parse id %q: %v", grantTarget, err)
	}

	return id
}

// grantRead is one operation that reads a grant row, for the tables that hold for
// all of them.
type grantRead struct {
	name     string
	rejected string

	// one is true when the operation reads exactly one row, false for a page.
	one bool

	// outcome is the batch the operation gets for the rows its read returned.
	outcome func(rows ...[]any) outcome

	// call runs the operation and returns the grants it read.
	call func(*store.Store) ([]store.Grant, error)
}

// afterRevokes is the batch of the two writes of a grant revoke followed by the
// read of the grant: the writes changed secrets, and the read returned rows.
func afterRevokes(rows ...[]any) outcome {
	return outcome{results: []store.Result{
		{Changes: 1, Rows: nil}, {Changes: 1, Rows: nil}, {Changes: 0, Rows: rows},
	}, err: nil}
}

// grantReadOps are the operations that decode grant rows.
func grantReadOps(t *testing.T) []grantRead {
	t.Helper()

	ctx := context.Background()
	id := mustGrantID(t)

	single := func(grant store.Grant, err error) ([]store.Grant, error) { return []store.Grant{grant}, err }

	return []grantRead{
		{
			name: "list", rejected: store.CodeGrantListRejected, one: false, outcome: returning,
			call: func(s *store.Store) ([]store.Grant, error) {
				page, err := s.ListGrants(ctx, grantOwner, mustAgentCursor(t), mustAgentLimit(t))

				return page.Grants, passErr(err)
			},
		},
		{
			name: "get", rejected: store.CodeGrantLookupRejected, one: true, outcome: returning,
			call: func(s *store.Store) ([]store.Grant, error) { return single(s.GetGrant(ctx, grantOwner, id)) },
		},
		{
			name: "revoke", rejected: store.CodeGrantRevokeRejected, one: true, outcome: afterRevokes,
			call: func(s *store.Store) ([]store.Grant, error) { return single(s.RevokeGrant(ctx, grantOwner, id, now)) },
		},
	}
}

// TestGrantDecoding holds how a returned row becomes a Grant, for every operation
// that reads one: they share a reader.
func TestGrantDecoding(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_100)

	tests := []struct {
		name string
		row  []any
		want store.Grant
	}{
		{name: "an active grant", row: grantRow(), want: store.Grant{
			ID: grantTarget, AgentID: grantAgent, AgentName: "build bot", ClientID: "https://client.example.com/app",
			ClientName: "Client", Resource: oauthAppResource, Scope: "mcp:read openid", ExpiresAt: 1_800_000_000,
			RevokedAt: nil, CreatedAt: 1_700_000_000,
		}},
		{name: "a revoked grant", row: grantRevokedRow(), want: store.Grant{
			ID: grantTarget, AgentID: grantAgent, AgentName: "build bot", ClientID: "https://client.example.com/app",
			ClientName: "Client", Resource: oauthAppResource, Scope: "mcp:read openid", ExpiresAt: 1_800_000_000,
			RevokedAt: &revokedAt, CreatedAt: 1_700_000_000,
		}},
		{name: "multibyte names are kept as they are", row: with(with(grantRow(), 2, "ボット 🤖"), 4, "デプロイ 🔑"),
			want: store.Grant{
				ID: grantTarget, AgentID: grantAgent, AgentName: "ボット 🤖", ClientID: "https://client.example.com/app",
				ClientName: "デプロイ 🔑", Resource: oauthAppResource, Scope: "mcp:read openid",
				ExpiresAt: 1_800_000_000, RevokedAt: nil, CreatedAt: 1_700_000_000,
			}},
		{name: "a grant the user holds has no agent", row: with(with(grantRow(), 1, nil), 2, nil), want: store.Grant{
			ID: grantTarget, AgentID: "", AgentName: "", ClientID: "https://client.example.com/app",
			ClientName: "Client", Resource: oauthAppResource, Scope: "mcp:read openid", ExpiresAt: 1_800_000_000,
			RevokedAt: nil, CreatedAt: 1_700_000_000,
		}},
		{name: "the scopes are the stored text", row: with(grantRow(), 6, "mcp:read"), want: store.Grant{
			ID: grantTarget, AgentID: grantAgent, AgentName: "build bot", ClientID: "https://client.example.com/app",
			ClientName: "Client", Resource: oauthAppResource, Scope: "mcp:read", ExpiresAt: 1_800_000_000,
			RevokedAt: nil, CreatedAt: 1_700_000_000,
		}},
	}

	for _, op := range grantReadOps(t) {
		for _, test := range tests {
			t.Run(op.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(op.outcome(test.row))

				got, err := op.call(fake.store())
				checkErr(t, err, nil)

				if !reflect.DeepEqual(got, []store.Grant{test.want}) {
					t.Errorf("grants = %+v, want %+v", got, test.want)
				}
			})
		}
	}
}

// TestGrantDefects holds that a row that is not the grant the statement promises
// is a defect and not a missing grant or a wrong one.
func TestGrantDefects(t *testing.T) {
	t.Parallel()

	for _, op := range grantReadOps(t) {
		for name, rows := range defectResults(grantRow(), grantColumnKinds()...) {
			// Two rows is a defect only where one row is promised; a page may hold
			// several.
			if name == "two rows" && !op.one {
				continue
			}

			t.Run(op.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(op.outcome(rows...))

				got, err := op.call(fake.store())

				checkErr(t, err, defectOf(op.rejected))

				if len(got) > 0 && got[0].ID != "" {
					t.Errorf("a defective row returned %+v", got)
				}
			})
		}
	}
}

// TestGrantNoRowIsNotFound holds that no row from a statement aimed at one grant
// is the grant not being there, an unclassified sentinel for the feature to
// name.
func TestGrantNoRowIsNotFound(t *testing.T) {
	t.Parallel()

	for _, op := range grantReadOps(t) {
		if !op.one {
			continue
		}

		t.Run(op.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(op.outcome())

			_, err := op.call(fake.store())
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("error = %v, want ErrNotFound", err)
			}

			if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
				t.Errorf("a missing grant %v is classified; the feature must decide that", err)
			}
		})
	}
}

// checkGrantPage asserts the page a grants read produced.
func checkGrantPage(t *testing.T, page store.GrantPage, fake *fakeExec, test keyPaging) {
	t.Helper()

	if page.Grants == nil {
		t.Fatalf("page has nil grants, want %d", test.keys)
	}

	ids := make([]string, len(page.Grants))
	for i, grant := range page.Grants {
		ids[i] = grant.ID
	}

	checkPage(t, pageResult{ids: ids, next: page.Next, args: fake.calls[0][0].Args, argc: 3, idAt: grantIDAt},
		pageWant{size: test.size, ids: test.keys, next: test.next})
}

// listGrantsPage runs ListGrants over a database that returned the given number
// of rows, newest first, for a page of the given size.
func listGrantsPage(t *testing.T, returned int, limit input.PageLimit) (store.GrantPage, *fakeExec) {
	t.Helper()

	rows := make([][]any, returned)
	for i := range rows {
		rows[i] = grantRowAt(1000 - i)
	}

	fake := newFake(returning(rows...))

	page, err := fake.store().ListGrants(context.Background(), grantOwner, mustAgentCursor(t), limit)
	checkErr(t, err, nil)

	return page, fake
}

// TestListGrantsPaging holds how the rows of a page become the page: the query
// asks for one row more than the page holds, and that extra row only says there
// is a next page, whose cursor is the last grant that is returned.
func TestListGrantsPaging(t *testing.T) {
	t.Parallel()

	for name, test := range keyPagingCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			page, fake := listGrantsPage(t, test.returned, pageLimitOf(t, test.size))

			checkGrantPage(t, page, fake, test)
		})
	}

	t.Run("a zero PageLimit is read as 1", func(t *testing.T) {
		t.Parallel()

		page, fake := listGrantsPage(t, 2, input.PageLimit{})

		checkGrantPage(t, page, fake, keyPaging{size: 1, returned: 2, keys: 1, next: true})
	})
}

// TestListGrantsMoreRowsThanAsked holds that a database that returns more rows
// than the LIMIT it was given is a defect.
func TestListGrantsMoreRowsThanAsked(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(grantRowAt(5), grantRowAt(4), grantRowAt(3)))

	page, err := fake.store().ListGrants(context.Background(), grantOwner, mustAgentCursor(t), mustAgentLimit(t, "1"))

	checkErr(t, err, defectOf(store.CodeGrantListRejected))

	if page.Grants != nil || page.Next != "" {
		t.Errorf("a defective page returned %+v", page)
	}
}

// grantReadFragments are the guards both reads of a grant carry: the grant's
// secret is joined on the id and the kind together, and the agent for its name,
// on the left, because a grant the user holds has none.
// Nothing here may depend on the grant's access token (see
// TestGrantVisibilityDoesNotDependOnAccessTokens).
func grantReadFragments() []string {
	return []string{
		"FROM oauth_grants_v3 g",
		"JOIN secrets s ON s.id = g.id AND s.kind = g.kind",
		"LEFT JOIN agents a ON a.id = g.agent_id",
	}
}

// TestListGrantsStatement pins the query's guards and its arguments in
// placeholder order: the owner scopes the page, the cursor is an exclusive upper
// bound on the id, and the first page has a bound above every id.
func TestListGrantsStatement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		cursor input.Cursor
		limit  input.PageLimit
		before string
		rows   int64
	}{
		{name: "first page", cursor: mustAgentCursor(t), limit: mustAgentLimit(t), before: "", rows: 26},
		{name: "after a cursor", cursor: mustAgentCursor(t, agentCursorID), limit: mustAgentLimit(t, "7"),
			before: agentCursorID, rows: 8},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning())

			_, err := fake.store().ListGrants(context.Background(), grantOwner, test.cursor, test.limit)
			checkErr(t, err, nil)

			before := test.before
			if before == "" {
				before = store.GrantsFirstPage
			}

			checkBatch(t, fake, wantStatement{
				fragments: append(grantReadFragments(),
					"WHERE g.user_id = ?1 AND g.id < ?2",
					"ORDER BY g.id DESC",
					"LIMIT ?3",
				),
				args: []any{grantOwner, before, test.rows},
			})
		})
	}
}

// TestListGrantsFailures holds how a failed or malformed batch is reported.
func TestListGrantsFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeGrantListFailed, store.CodeGrantListRejected, grantsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.ListGrants(context.Background(), grantOwner, mustAgentCursor(t), mustAgentLimit(t)))
		})
}

// TestGetGrantStatement pins that the owner is part of the match, so another
// user's grant is not found, and the arguments in order.
func TestGetGrantStatement(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(grantRow()))

	_, err := fake.store().GetGrant(context.Background(), grantOwner, mustGrantID(t))
	checkErr(t, err, nil)

	checkBatch(t, fake, wantStatement{
		fragments: append(grantReadFragments(), "WHERE g.id = ?1 AND g.user_id = ?2"),
		args:      []any{grantTarget, grantOwner},
	})
}

// TestGetGrantFailures holds how a failed or malformed batch is reported.
func TestGetGrantFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeGrantLookupFailed, store.CodeGrantLookupRejected, grantsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.GetGrant(context.Background(), grantOwner, mustGrantID(t)))
		})
}

// grantRequestOf is the common part of every grant under test: an App-resource
// grant of an untrusted client, for the owner, with a session and a consent.
func grantRequestOf(t *testing.T) store.GrantRequest {
	t.Helper()

	return store.GrantRequest{
		ID: grantTarget, Owner: grantOwner,
		ClientID: mustClientID(t, oauthClient, oauthTable), ClientName: "Client",
		RedirectURI: mustRedirectURI(t, oauthRedirect), Resource: mustResourceID(t),
		Scope:         mustOAuthScopes(t, "mcp:read openid"),
		CodeChallenge: mustVerifier(t, strings.Repeat("a", 43)).Challenge(), Nonce: nil,
		SessionID: grantSession, GrantedFrom: hashOf(2), CodeHash: hashOf(1),
		RetainUntil: now.Add(10 * time.Minute), CreatedAt: now,
	}
}

// trustedClientID is the production table's trusted client, parsed.
func trustedClientID(t *testing.T) input.ClientID {
	t.Helper()

	return mustClientID(t, oauthTrustedClient, oauthTable)
}

// trustedList is the list of trusted clients the write is given from code.
func trustedList() []string { return audience.TrustedClients() }

// userGrantCase is a UserGrant and the batch it writes.
type userGrantCase struct {
	name  string
	grant store.UserGrant
}

func userGrantCases(t *testing.T) []userGrantCase {
	t.Helper()

	typical := grantRequestOf(t)
	typical.ClientID = trustedClientID(t)

	nonce := mustNonce(t, "n-0S6_WzA2Mj")

	every := typical
	every.ID = grantIDAt(7)
	every.Nonce = &nonce
	every.ClientName = "デプロイ 🔑"
	every.Resource = mustAuthResourceID(t)
	every.Scope = mustScopeOf(t, every.Resource, "openid profile email org:read")
	every.CodeChallenge = mustVerifier(t, strings.Repeat("Zy-._~9", 10)).Challenge()
	every.SessionID, every.GrantedFrom, every.CodeHash = grantIDAt(9), hashOf(4), hashOf(3)
	every.RetainUntil, every.CreatedAt = now.Add(12*time.Minute), now.Add(time.Second)

	return []userGrantCase{
		{name: "the app resource and no nonce", grant: store.UserGrant{GrantRequest: typical, Trusted: trustedList()}},
		{name: "the auth resource, a nonce and multibyte names",
			grant: store.UserGrant{GrantRequest: every, Trusted: trustedList()}},
	}
}

// agentGrantCase is an AgentGrant and the batch it writes.
type agentGrantCase struct {
	name  string
	grant store.AgentGrant

	// newAgent is whether the batch creates the agent.
	newAgent bool
}

// extends is whether the batch extends the existing agent's list: an existing
// agent and names approved.
func (c agentGrantCase) extends() bool { return !c.newAgent && len(c.grant.Approved) > 0 }

func agentGrantCases(t *testing.T) []agentGrantCase {
	t.Helper()

	typical := store.AgentGrant{GrantRequest: grantRequestOf(t), AgentID: grantAgent, NewAgent: nil}

	nonce := mustNonce(t, "n-0S6_WzA2Mj")

	withAgent := typical
	withAgent.ID, withAgent.AgentID = grantIDAt(7), grantNewAgent
	withAgent.NewAgent = &store.GrantAgent{
		Name: mustAgentName(t, "ボット 🤖"), MaxActive: 25, Scopes: scope.List{"agent:read", "org:read"},
		Profile: mustAgentProfile(t, "courier"),
	}
	withAgent.Nonce = &nonce
	withAgent.ClientName = "デプロイ 🔑"
	withAgent.Scope = mustOAuthScopes(t, "mcp:write")
	withAgent.CodeChallenge = mustVerifier(t, strings.Repeat("Zy-._~9", 10)).Challenge()
	withAgent.SessionID, withAgent.GrantedFrom, withAgent.CodeHash = grantIDAt(9), hashOf(4), hashOf(3)
	withAgent.RetainUntil, withAgent.CreatedAt = now.Add(12*time.Minute), now.Add(time.Second)

	withNames := typical
	withNames.ID = grantIDAt(13)
	withNames.Scope = mustOAuthScopes(t, "openid mcp:read pages:write")
	withNames.Approved = scope.List{"mcp:read", "pages:write"}
	withNames.GrantedFrom, withNames.CodeHash = hashOf(8), hashOf(7)

	onAuth := typical
	onAuth.ID = grantIDAt(11)
	onAuth.Resource = mustAuthResourceID(t)
	onAuth.Scope = mustScopeOf(t, onAuth.Resource, "openid org:read agent:read")
	onAuth.GrantedFrom, onAuth.CodeHash = hashOf(6), hashOf(5)

	return []agentGrantCase{
		{name: "an existing agent and no nonce", grant: typical, newAgent: false},
		{name: "a new agent, a nonce and multibyte names", grant: withAgent, newAgent: true},
		{name: "an existing agent at the auth resource", grant: onAuth, newAgent: false},
		{name: "an existing agent and approved names to add", grant: withNames, newAgent: false},
	}
}

// userGrantWant is the batch a UserGrant must write: the secret and the grant
// row, with the trusted list bound as an argument and a NULL agent.
func userGrantWant(grant store.UserGrant) []wantStatement {
	var nonce any
	if grant.Nonce != nil {
		nonce = grant.Nonce.String()
	}

	return []wantStatement{
		{
			fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
			args: []any{
				grant.ID, store.KindOAuthGrant, grant.CodeHash, grant.RetainUntil.Unix(), grant.CreatedAt.Unix(),
			},
		},
		{
			fragments: []string{
				"INSERT INTO oauth_grants_v3 (id, kind, user_id, held_by, agent_id, client_id, client_name, " +
					"redirect_uri, resource, scope, code_challenge, nonce, auth_time, granted_from)",
				// The account must be active.
				"(SELECT u.id FROM users u WHERE u.id = ?3 AND u.revoked_at IS NULL)",
				// The user holds the grant and no agent does, and the client is the
				// presented one only if it is one of the trusted ids the code bound: that
				// is the write's own authorization, NULL (and a failed batch) for any
				// other client.
				"'user', NULL, (SELECT t.value FROM json_each(?15) t WHERE t.value = ?4)",
				// auth_time is the approving session's secret's creation, and the
				// session must be the owner's and active now.
				"(SELECT s.created_at FROM secrets s JOIN sessions x ON x.id = s.id AND x.kind = s.kind " +
					"WHERE s.id = ?11 AND s.kind = ?12 AND x.user_id = ?3 " +
					"AND (s.revoked_at IS NULL OR s.revoked_at > ?13) AND s.expires_at > ?13)",
			},
			args: []any{
				grant.ID, store.KindOAuthGrant, grant.Owner, grant.ClientID.String(), grant.ClientName,
				grant.RedirectURI.String(), grant.Resource.String(), grant.Scope.String(),
				grant.CodeChallenge.String(), nonce, grant.SessionID, store.KindSession, grant.CreatedAt.Unix(),
				grant.GrantedFrom, jsonList(grant.Trusted),
			},
		},
	}
}

// agentGrantWant is the batch an AgentGrant must write: the agent when it is
// created, the secret, and the grant row, which finds the agent.
func agentGrantWant(grant store.AgentGrant) []wantStatement {
	var nonce any
	if grant.Nonce != nil {
		nonce = grant.Nonce.String()
	}

	var want []wantStatement

	if grant.NewAgent != nil {
		want = append(want, wantStatement{
			fragments: []string{
				"INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, profile)",
				// The owner is read from users and must be active, and the limit
				// counts the owner's active agents in the write.
				"WHERE u.id = ?5 AND u.revoked_at IS NULL",
				"AND (SELECT count(*) FROM agents a WHERE a.user_id = u.id AND a.revoked_at IS NULL",
				"AND (a.sandbox_id IS NULL OR EXISTS (SELECT 1 FROM orgs g WHERE g.id = a.sandbox_id AND g.expires_at > ?4))) < ?6",
			},
			// A consent never puts the agent it creates in a sandbox: ?7 is NULL. The
			// scopes (?3) and profile (?9) are the ones the user chose.
			args: []any{
				grant.AgentID, grant.NewAgent.Name.String(), grant.NewAgent.Scopes.JSON(),
				grant.CreatedAt.Unix(), grant.Owner, int64(grant.NewAgent.MaxActive), nil, store.OrgKindSandbox,
				grant.NewAgent.Profile.JSON(),
			},
		})
	}

	// An existing agent's list is extended by the one UPDATE that can touch it, first.
	if grant.NewAgent == nil && len(grant.Approved) > 0 {
		want = append(want, extendListWant(grant))
	}

	return append(want,
		wantStatement{
			fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
			args: []any{
				grant.ID, store.KindOAuthGrant, grant.CodeHash, grant.RetainUntil.Unix(), grant.CreatedAt.Unix(),
			},
		},
		wantStatement{
			fragments: []string{
				"INSERT INTO oauth_grants_v3 (id, kind, user_id, held_by, agent_id, client_id, client_name, " +
					"redirect_uri, resource, scope, code_challenge, nonce, auth_time, granted_from)",
				"(SELECT u.id FROM users u WHERE u.id = ?3 AND u.revoked_at IS NULL)",
				// An agent holds the grant, and its id is NULL (which the grant_held_by
				// CHECK refuses, failing the batch) unless the agent is the owner's, active
				// and in no sandbox: one created in this batch is found. An agent of a
				// sandbox reads as unavailable.
				"'agent', (SELECT a.id FROM agents a WHERE a.id = ?4 AND a.user_id = ?3 AND a.revoked_at IS NULL " +
					"AND a.sandbox_id IS NULL)",
				"(SELECT s.created_at FROM secrets s JOIN sessions x ON x.id = s.id AND x.kind = s.kind " +
					"WHERE s.id = ?12 AND s.kind = ?13 AND x.user_id = ?3 " +
					"AND (s.revoked_at IS NULL OR s.revoked_at > ?14) AND s.expires_at > ?14)",
			},
			args: []any{
				grant.ID, store.KindOAuthGrant, grant.Owner, grant.AgentID, grant.ClientID.String(), grant.ClientName,
				grant.RedirectURI.String(), grant.Resource.String(), grant.Scope.String(),
				grant.CodeChallenge.String(), nonce, grant.SessionID, store.KindSession, grant.CreatedAt.Unix(),
				grant.GrantedFrom,
			},
		},
	)
}

// extendListWant is the UPDATE that adds the approved names to an existing agent's
// list.
func extendListWant(grant store.AgentGrant) wantStatement {
	return wantStatement{
		fragments: []string{
			"UPDATE agents SET scopes =",
			// The union is of the row's own list and the approved names, in the write: the
			// row's names first in their order, then the approved ones, each once.
			"json_each(agents.scopes)", "json_each(?3)", "GROUP BY e.value ORDER BY min(e.ord)",
			// The size is judged in the write: over the bound the list is NULL, which the
			// column refuses, so the batch fails by a name the store reads.
			"CASE WHEN length(cast(l.list AS BLOB)) <= ?4 THEN l.list END",
			// Under the conditions of the grant's own agent subselect, and the account's.
			"WHERE id = ?1 AND user_id = ?2 AND revoked_at IS NULL AND sandbox_id IS NULL",
			"json_valid(scopes) AND json_type(scopes) = 'array'",
			"EXISTS (SELECT 1 FROM users u WHERE u.id = ?2 AND u.revoked_at IS NULL)",
		},
		args: []any{grant.AgentID, grant.Owner, grant.Approved.JSON(), int64(input.MaxScopeListJSONBytes)},
	}
}

// agentGrantStatements is how many statements an AgentGrant's batch has: the
// secret and the grant, and one more for the agent a consent creates or for the
// names added to the list of an existing one.
func agentGrantStatements(c agentGrantCase) int {
	if c.newAgent || c.extends() {
		return 3
	}

	return 2
}

// userGrantStatements is how many statements a UserGrant's batch has: the secret
// and the grant.
const userGrantStatements = 2

// TestCreateUserGrantStatements pins the batch of a trusted client's grant: the
// secret, then the grant row with no agent and the trusted ids bound from code.
func TestCreateUserGrantStatements(t *testing.T) {
	t.Parallel()

	for _, test := range userGrantCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(applied(userGrantStatements))

			checkErr(t, fake.store().CreateUserGrant(context.Background(), test.grant), nil)

			checkBatch(t, fake, userGrantWant(test.grant)...)

			// The challenge is the 43 characters of an S256 challenge, never a verifier.
			challenge, _ := fake.calls[0][1].Args[8].(string)
			if len(challenge) != input.CodeChallengeLen {
				t.Errorf("code_challenge argument = %q, want %d characters", challenge, input.CodeChallengeLen)
			}
		})
	}
}

// TestCreateAgentGrantStatements pins the batch of an agent's grant: the agent
// when one is created (with its limit in the write), the secret of the code, then
// the grant row that finds the agent.
func TestCreateAgentGrantStatements(t *testing.T) {
	t.Parallel()

	for _, test := range agentGrantCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(applied(agentGrantStatements(test)))

			checkErr(t, fake.store().CreateAgentGrant(context.Background(), test.grant), nil)

			checkBatch(t, fake, agentGrantWant(test.grant)...)

			challenge, _ := fake.calls[0][len(fake.calls[0])-1].Args[9].(string)
			if len(challenge) != input.CodeChallengeLen {
				t.Errorf("code_challenge argument = %q, want %d characters", challenge, input.CodeChallengeLen)
			}
		})
	}
}

// TestUserGrantTrustedListIsBoundFromCode: the trusted list is an argument of the
// write, as the JSON array of the ids the caller passed, so the authorization
// reads nothing from the request: a different list is a different argument, and
// an empty one authorizes no client.
func TestUserGrantTrustedListIsBoundFromCode(t *testing.T) {
	t.Parallel()

	for name, trusted := range map[string][]string{
		"both trusted clients": audience.TrustedClients(),
		"one":                  {oauthTrustedClient},
		"none":                 {},
		"a nil list":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			grant := userGrantCases(t)[0].grant
			grant.Trusted = trusted

			fake := newFake(applied(userGrantStatements))
			checkErr(t, fake.store().CreateUserGrant(context.Background(), grant), nil)

			want := jsonList(trusted)
			if trusted == nil {
				want = "[]"
			}

			if got := fake.calls[0][1].Args[14]; got != want {
				t.Errorf("the trusted list is bound as %v, want %s", got, want)
			}
		})
	}
}

// grantRefusal is a constraint failure of a grant batch, and the refusal it must
// be named.
type grantRefusal struct {
	name string
	text string
	want error
}

func notNullFailure(column string) string {
	return "D1_ERROR: NOT NULL constraint failed: " + column + ": SQLITE_CONSTRAINT_NOTNULL"
}

const replayedFailure = "D1_ERROR: UNIQUE constraint failed: oauth_grants_v3.granted_from: SQLITE_CONSTRAINT_UNIQUE"

// userGrantRefusals are the failures CreateUserGrant names, as D1 reports them.
func userGrantRefusals() []grantRefusal {
	return []grantRefusal{
		{"the account is revoked", notNullFailure("oauth_grants_v3.user_id"), store.ErrUserInactive},
		{"the client is not a trusted one", notNullFailure("oauth_grants_v3.client_id"), store.ErrClientNotTrusted},
		{"the session ended", notNullFailure("oauth_grants_v3.auth_time"), store.ErrSessionInactive},
		{"the consent was used", replayedFailure, store.ErrGrantReplayed},
	}
}

// heldByFailure is how SQLite words the failure of the grant's named CHECK, which
// is how an agent's grant that found no usable agent fails.
const heldByFailure = "D1_ERROR: CHECK constraint failed: grant_held_by: SQLITE_CONSTRAINT_CHECK"

// agentGrantRefusals are the failures CreateAgentGrant names. A missing agent is
// the grant_held_by CHECK, and is the limit when the batch creates the agent.
func agentGrantRefusals() []grantRefusal {
	return []grantRefusal{
		{"the account is revoked", notNullFailure("oauth_grants_v3.user_id"), store.ErrUserInactive},
		{"the agent is missing", heldByFailure, store.ErrAgentUnavailable},
		{"the session ended", notNullFailure("oauth_grants_v3.auth_time"), store.ErrSessionInactive},
		{"the consent was used", replayedFailure, store.ErrGrantReplayed},
		{"the agent's list would be too long", notNullFailure("agents.scopes"), store.ErrAgentListTooLong},
	}
}

// allGrantRefusals are every refusal a grant batch names.
func allGrantRefusals() []error {
	return []error{
		store.ErrUserInactive, store.ErrAgentLimit, store.ErrAgentUnavailable, store.ErrSessionInactive,
		store.ErrGrantReplayed, store.ErrClientNotTrusted, store.ErrAgentListTooLong,
	}
}

// requireRefusal checks that err is exactly the refusal want, a kind of conflict
// that is not classified and keeps the database's text for the log.
func requireRefusal(t *testing.T, err, want error, text string) {
	t.Helper()

	for _, refusal := range allGrantRefusals() {
		if got := errors.Is(err, refusal); got != errors.Is(refusal, want) {
			t.Errorf("errors.Is(%v) = %v, want %v", refusal, got, !got)
		}
	}

	// Each is a kind of conflict, for a feature that does not tell them apart.
	if !errors.Is(err, store.ErrConflict) {
		t.Errorf("a refusal %v is not an ErrConflict", err)
	}

	if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
		t.Errorf("a refusal %v is classified; the feature must decide that", err)
	}

	if !strings.Contains(err.Error(), text) {
		t.Errorf("error %q lost the database's text %q", err, text)
	}
}

// TestCreateUserGrantRefusals holds that each way the batch fails is named, the
// cause is kept for the log, and no other refusal is claimed.
func TestCreateUserGrantRefusals(t *testing.T) {
	t.Parallel()

	grant := userGrantCases(t)[0].grant

	for _, test := range userGrantRefusals() {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(failing(store.Classify(dbError(test.text))))

			err := fake.store().CreateUserGrant(context.Background(), grant)
			requireRefusal(t, err, test.want, test.text)

			if got := len(fake.calls[0]); got != userGrantStatements {
				t.Errorf("batch has %d statements, want %d", got, userGrantStatements)
			}
		})
	}
}

// TestCreateAgentGrantRefusals is the same for a grant held by an agent, with and
// without a new agent: a missing agent is the limit only when the batch creates
// one.
func TestCreateAgentGrantRefusals(t *testing.T) {
	t.Parallel()

	cases := agentGrantCases(t)

	for _, test := range agentGrantRefusals() {
		for _, c := range cases[:2] {
			want := test.want
			if c.newAgent && errors.Is(want, store.ErrAgentUnavailable) {
				want = store.ErrAgentLimit
			}

			t.Run(test.name+", "+c.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(failing(store.Classify(dbError(test.text))))

				err := fake.store().CreateAgentGrant(context.Background(), c.grant)
				requireRefusal(t, err, want, test.text)

				if got := len(fake.calls[0]); got != agentGrantStatements(c) {
					t.Errorf("batch has %d statements, want %d", got, agentGrantStatements(c))
				}
			})
		}
	}
}

// TestAgentGrantAttributesTheFirstFailureInTheOrderOfTheDatabase holds the order
// the refusals are tried in when the database's text names more than one
// constraint: the account, then the session, then the held_by CHECK (the agent),
// then the replay. It is the order SQLite checks them in, so only the first of
// them is ever in a real error, and this holds the code to the same order.
func TestAgentGrantAttributesTheFirstFailureInTheOrderOfTheDatabase(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		texts []string
		want  error
	}{
		{"the account before the agent",
			[]string{heldByFailure, notNullFailure("oauth_grants_v3.user_id")}, store.ErrUserInactive},
		{"the session before the agent",
			[]string{heldByFailure, notNullFailure("oauth_grants_v3.auth_time")}, store.ErrSessionInactive},
		{"the agent before the replay", []string{replayedFailure, heldByFailure}, store.ErrAgentUnavailable},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			text := strings.Join(test.texts, " ")
			fake := newFake(failing(store.Classify(dbError(text))))

			requireRefusal(t, fake.store().CreateAgentGrant(context.Background(), agentGrantCases(t)[0].grant), test.want, text)
		})
	}
}

// TestCreateGrantUnattributedConflicts holds that a conflict the write cannot
// attribute is the bare ErrConflict and never one of the named refusals: a
// column of another table, another constraint on a column that is named, and
// text that names no column.
func TestCreateGrantUnattributedConflicts(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, text string }{
		{name: "the code's hash is taken",
			text: "D1_ERROR: UNIQUE constraint failed: secrets.hash: SQLITE_CONSTRAINT_UNIQUE"},
		{name: "the id is taken",
			text: "D1_ERROR: UNIQUE constraint failed: oauth_grants_v3.id: SQLITE_CONSTRAINT_PRIMARYKEY"},
		{name: "the new agent's id is taken",
			text: "D1_ERROR: UNIQUE constraint failed: agents.id: SQLITE_CONSTRAINT_PRIMARYKEY"},
		{name: "no column is named", text: "D1_ERROR: NOT NULL constraint failed: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "a column of another table of a similar name",
			text: "D1_ERROR: NOT NULL constraint failed: oauth_access_tokens_v3.grant_id: SQLITE_CONSTRAINT_NOTNULL"},
		{name: "another column of the guard's old table",
			text: "D1_ERROR: NOT NULL constraint failed: agent_labels.agent_id: SQLITE_CONSTRAINT_NOTNULL"},
	}

	creates := map[string]func(*store.Store, context.Context) error{}

	for _, c := range agentGrantCases(t) {
		creates["agent: "+c.name] = func(s *store.Store, ctx context.Context) error {
			return s.CreateAgentGrant(ctx, c.grant)
		}
	}

	for _, c := range userGrantCases(t) {
		creates["user: "+c.name] = func(s *store.Store, ctx context.Context) error {
			return s.CreateUserGrant(ctx, c.grant)
		}
	}

	for _, test := range tests {
		for name, create := range creates {
			t.Run(test.name+"/"+name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(failing(store.Classify(dbError(test.text))))

				err := create(fake.store(), context.Background())
				if !errors.Is(err, store.ErrConflict) {
					t.Fatalf("error = %v, want ErrConflict", err)
				}

				for _, refusal := range allGrantRefusals() {
					if errors.Is(err, refusal) {
						t.Errorf("an unattributed conflict is %v", refusal)
					}
				}
			})
		}
	}
}

// TestCreateGrantRuleFailureIsADefect holds that a CHECK or FOREIGN KEY refusal
// is a defect even when it names a column of the grant: it is the code
// disagreeing with the schema, not the consent being refused. The one CHECK that
// is the consent's own refusal is the named grant_held_by (see
// TestHeldByCheckIsTheMissingAgent), and that includes only the failure that
// names it: the held_by enumeration's own CHECK is a defect.
func TestCreateGrantRuleFailureIsADefect(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		"D1_ERROR: CHECK constraint failed: oauth_grants_v3.client_id: SQLITE_CONSTRAINT_CHECK",
		"D1_ERROR: CHECK constraint failed: held_by IN ('user', 'agent'): SQLITE_CONSTRAINT_CHECK",
		"D1_ERROR: CHECK constraint failed: oauth_grants_v3.agent_id: SQLITE_CONSTRAINT_CHECK",
		"D1_ERROR: FOREIGN KEY constraint failed: oauth_grants_v3.user_id: SQLITE_CONSTRAINT_FOREIGNKEY",
		"D1_ERROR: FOREIGN KEY constraint failed: oauth_grants_v3.agent_id: SQLITE_CONSTRAINT_FOREIGNKEY",
	} {
		fake := newFake(failing(store.Classify(dbError(text))))
		checkErr(t, fake.store().CreateAgentGrant(context.Background(), agentGrantCases(t)[0].grant),
			defectOf(store.CodeGrantCreateRejected))

		fake = newFake(failing(store.Classify(dbError(text))))
		checkErr(t, fake.store().CreateUserGrant(context.Background(), userGrantCases(t)[0].grant),
			defectOf(store.CodeGrantCreateRejected))
	}
}

// TestCreateGrantFailures holds how a failed or malformed batch is reported, for
// a user's grant (two statements) and an agent's, with an existing agent (two)
// and a new one (three).
func TestCreateGrantFailures(t *testing.T) {
	t.Parallel()

	for _, test := range userGrantCases(t) {
		t.Run("user: "+test.name, func(t *testing.T) {
			t.Parallel()

			runFailures(t, userGrantStatements, store.CodeGrantCreateFailed, store.CodeGrantCreateRejected, grantsUnavailable,
				func(s *store.Store) error { return passErr(s.CreateUserGrant(context.Background(), test.grant)) })
		})
	}

	for _, test := range agentGrantCases(t) {
		t.Run("agent: "+test.name, func(t *testing.T) {
			t.Parallel()

			runFailures(t, agentGrantStatements(test), store.CodeGrantCreateFailed,
				store.CodeGrantCreateRejected, grantsUnavailable,
				func(s *store.Store) error { return passErr(s.CreateAgentGrant(context.Background(), test.grant)) })
		})
	}
}

// TestCreateAgentGrantWritesAnAttachedAgentOnlyWhenNamesAreApproved holds that the
// consent that attaches an agent the user chose writes that agent only to add the
// names the user approved: with none approved (an Auth grant, or one that names no
// scope of the App's) the batch is the code's secret and the grant row, which only
// reads the agent; with some, exactly one more statement, the UPDATE of the agent's
// list, which is first and touches nothing but scopes.
func TestCreateAgentGrantWritesAnAttachedAgentOnlyWhenNamesAreApproved(t *testing.T) {
	t.Parallel()

	for _, test := range agentGrantCases(t) {
		if test.newAgent {
			continue
		}

		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(applied(agentGrantStatements(test)))
			checkErr(t, fake.store().CreateAgentGrant(context.Background(), test.grant), nil)

			if got, want := agentWrites(t, fake.calls[0]), map[bool]int{false: 0, true: 1}[test.extends()]; got != want {
				t.Errorf("an attach writes the agent %d times, want %d", got, want)
			}
		})
	}
}

// agentWrites is how many statements of the batch write the agent, holding that none
// inserts one and that any that does write one writes nothing but its list.
func agentWrites(t *testing.T, batch []store.Statement) int {
	t.Helper()

	writes := 0

	for _, statement := range batch {
		query := squash(statement.Query)

		if strings.Contains(query, "INTO agents") {
			t.Errorf("an attach inserts an agent: %s", query)
		}

		if !strings.Contains(query, "UPDATE agents") {
			continue
		}

		writes++

		for _, other := range []string{"SET name", "revoked_at =", "sandbox_id ="} {
			if strings.Contains(query, other) {
				t.Errorf("an attach writes more than the list (%s): %s", other, query)
			}
		}

		if !strings.HasPrefix(query, "UPDATE agents SET scopes =") {
			t.Errorf("an attach writes something other than the list: %s", query)
		}
	}

	return writes
}

// TestNewAgentIsInsertedWithTheUsersList holds that an agent the consent creates
// is inserted with the list the user chose, whatever the grant's scope holds: it
// is never derived from it.
func TestNewAgentIsInsertedWithTheUsersList(t *testing.T) {
	t.Parallel()

	for name, scopes := range map[string]string{
		"an app scope":   "mcp:write",
		"openid alone":   "openid mcp:read",
		"the claims":     "profile email pages:read",
		"every app name": "pages:read pages:write pages:share mcp:read mcp:write",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			grant := agentGrantCases(t)[1].grant
			grant.Scope = mustOAuthScopes(t, scopes)

			fake := newFake(applied(3))
			checkErr(t, fake.store().CreateAgentGrant(context.Background(), grant), nil)

			if got := fake.calls[0][0].Args[2]; got != grant.NewAgent.Scopes.JSON() {
				t.Errorf("the new agent is inserted with %v, want the chosen %s", got, grant.NewAgent.Scopes.JSON())
			}
		})
	}
}

// TestGrantQueriesNoLongerKnowFirstParty holds that nothing in the grant
// statements reads or writes the first-party columns of agents or the removed
// widening: the trust of a client matters only in the user grant's trusted list.
func TestGrantQueriesNoLongerKnowFirstParty(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	for name, text := range queries {
		for _, banned := range []string{"first_party", "firstParty"} {
			if strings.Contains(text, banned) && !strings.Contains(name, "agent") && !strings.Contains(name, "Agent") {
				t.Errorf("%s mentions %s: %s", name, banned, squash(text))
			}
		}
	}

	for _, name := range []string{"insertFirstPartyAgentQuery", "grantFirstPartyScopesQuery"} {
		if _, found := queries[name]; found {
			t.Errorf("the statement %s still exists", name)
		}
	}
}

// jsonList is the JSON array text of names, written independently of the code
// under test.
func jsonList(names []string) string {
	encoded, err := json.Marshal(names)
	if err != nil {
		panic(err)
	}

	return string(encoded)
}

// mustScopeOf parses scope for the resource.
func mustScopeOf(tb testing.TB, target input.ResourceID, raw string) input.OAuthScopes {
	tb.Helper()

	scopes, err := input.ParseOAuthScopes(raw, true, target.Resource())
	if err != nil {
		tb.Fatalf("parse scope %q: %v", raw, err)
	}

	return scopes
}

// grantWriteFailures is infraFailures for an operation that writes nothing a
// constraint of the data could refuse (a revoke): a conflict is a defect there.
func grantWriteFailures(statements int, failed, rejected, description string) []failure {
	return defectConflicts(infraFailures(statements, failed, rejected, description), rejected)
}

// revokeGrantStatements are the three statements a revoke runs, in order.
func revokeGrantStatements() []wantStatement {
	return []wantStatement{
		{
			fragments: []string{
				"UPDATE secrets SET revoked_at = ?1",
				// A due revocation keeps its time; a later one is brought forward.
				"WHERE id = ?2 AND (revoked_at IS NULL OR revoked_at > ?1)",
				// Only the user's own grant, whether or not it was exchanged.
				"AND id IN (SELECT g.id FROM oauth_grants_v3 g WHERE g.id = ?2 AND g.user_id = ?3)",
			},
			args: []any{now.Unix(), grantTarget, grantOwner},
		},
		{
			fragments: []string{
				// The grant's access token, under the same conditions on the grant.
				"UPDATE secrets SET revoked_at = ?1",
				"WHERE (revoked_at IS NULL OR revoked_at > ?1)",
				"AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t JOIN oauth_grants_v3 g ON g.id = t.grant_id " +
					"WHERE g.id = ?2 AND g.user_id = ?3)",
			},
			args: []any{now.Unix(), grantTarget, grantOwner},
		},
		{
			fragments: append(grantReadFragments(), "WHERE g.id = ?1 AND g.user_id = ?2"),
			args:      []any{grantTarget, grantOwner},
		},
	}
}

// TestRevokeGrant holds the outcomes of a revoke: the row is whatever the closing
// read returns, so a grant revoked earlier is returned with its earlier time, and
// revoking twice succeeds.
func TestRevokeGrant(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_100)
	revoked := store.Grant{
		ID: grantTarget, AgentID: grantAgent, AgentName: "build bot", ClientID: "https://client.example.com/app",
		ClientName: "Client", Resource: oauthAppResource, Scope: "mcp:read openid", ExpiresAt: 1_800_000_000,
		RevokedAt: &revokedAt, CreatedAt: 1_700_000_000,
	}

	tests := []struct {
		name    string
		outcome outcome
		want    store.Grant
		err     error
	}{
		{name: "revoked now", outcome: afterRevokes(grantRevokedRow()), want: revoked},
		{name: "revoked already: the writes changed nothing", want: revoked, outcome: outcome{
			results: []store.Result{
				{Changes: 0, Rows: nil}, {Changes: 0, Rows: nil}, {Changes: 0, Rows: [][]any{grantRevokedRow()}},
			},
			err: nil,
		}},
		{name: "no such grant", outcome: afterRevokes(), err: store.ErrNotFound},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(test.outcome)

			got, err := fake.store().RevokeGrant(context.Background(), grantOwner, mustGrantID(t), now)

			if !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("grant = %+v, want %+v", got, test.want)
			}

			checkBatch(t, fake, revokeGrantStatements()...)
		})
	}
}

// TestRevokeGrantFailures holds that a conflict is as much a defect as a schema
// rule: a revoke sets nothing the data could collide with.
func TestRevokeGrantFailures(t *testing.T) {
	t.Parallel()

	failures := grantWriteFailures(3, store.CodeGrantRevokeFailed, store.CodeGrantRevokeRejected, grantsUnavailable)

	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			_, err := fake.store().RevokeGrant(context.Background(), grantOwner, mustGrantID(t), now)

			checkFailure(t, err, f)

			if errors.Is(err, store.ErrNotFound) {
				t.Error("a failure is reported as a missing grant")
			}
		})
	}
}

// queryGuard is a rule about the text of some statements: each of queries must
// start with prefix (when set), contain every mustContain fragment and none of
// mustNotContain. The text is compared with its whitespace squashed; upper
// folds its case first, for rules about SQL keywords.
type queryGuard struct {
	name           string
	queries        []string
	prefix         string
	mustContain    []string
	mustNotContain []string
	upper          bool
}

// runQueryGuards checks every guard against the package's own query constants.
func runQueryGuards(t *testing.T, guards []queryGuard) {
	t.Helper()

	queries := packageQueries(t)

	for _, guard := range guards {
		t.Run(guard.name, func(t *testing.T) {
			t.Parallel()

			for _, name := range guard.queries {
				text, found := queries[name]
				if !found {
					t.Fatalf("there is no query %s", name)
				}

				for _, problem := range guard.problems(squash(text)) {
					t.Errorf("%s %s:\n%s", name, problem, text)
				}
			}
		})
	}
}

// problems lists the ways a statement, with its whitespace squashed, breaks the
// guard.
func (g queryGuard) problems(text string) []string {
	if g.upper {
		text = strings.ToUpper(text)
	}

	var problems []string

	if !strings.HasPrefix(text, g.prefix) {
		problems = append(problems, fmt.Sprintf("does not start with %q", g.prefix))
	}

	for _, fragment := range g.mustContain {
		if !strings.Contains(text, fragment) {
			problems = append(problems, fmt.Sprintf("does not contain %q", fragment))
		}
	}

	for _, fragment := range g.mustNotContain {
		if strings.Contains(text, fragment) {
			problems = append(problems, fmt.Sprintf("contains %q", fragment))
		}
	}

	return problems
}

// accessTokenTable is the table of the access tokens a grant issues.
const accessTokenTable = "oauth_access" + "_tokens"

// TestGrantQueryGuards holds the text of the statements on grants. Every one that
// reads or changes a user's grant names the owner in its match, so a grant of
// another user can be neither seen nor changed, and the two that read one select
// no hash.
//
// No statement that lists, reads or revokes a grant's own secret asks whether the
// grant has an access token. That row goes when its secret has expired and been
// swept (15 minutes after an exchange), while the grant lives 30 days, so a
// condition on it would hide a live grant from its user, who could then neither
// see nor revoke it. Revoking the access token's secret is a separate statement,
// which names the table because it must.
func TestGrantQueryGuards(t *testing.T) {
	t.Parallel()

	runQueryGuards(t, []queryGuard{
		{
			name:        "every grant statement matches on the owner",
			queries:     []string{"grantListQuery", "grantGetQuery", "grantRevokeQuery", "grantRevokeAccessQuery"},
			mustContain: []string{"user_id = ?"},
		},
		{
			name:           "reading a grant selects or names no hash",
			queries:        []string{"grantListQuery", "grantGetQuery"},
			mustNotContain: []string{"hash"},
		},
		{
			name:           "a grant's own statements do not depend on its access token",
			queries:        []string{"grantListQuery", "grantGetQuery", "grantRevokeQuery"},
			mustNotContain: []string{accessTokenTable},
		},
		{
			name:        "revoking a grant's access token names it",
			queries:     []string{"grantRevokeAccessQuery"},
			mustContain: []string{accessTokenTable},
		},
	})
}

// TestGrantCodes pins the wire codes the operations report. Clients and
// dashboards match on them, so they change only deliberately.
func TestGrantCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeGrantCreateFailed, "oauth_grant_create_failed"},
		{store.CodeGrantCreateRejected, "oauth_grant_create_rejected"},
		{store.CodeGrantListFailed, "oauth_grant_list_failed"},
		{store.CodeGrantListRejected, "oauth_grant_list_rejected"},
		{store.CodeGrantLookupFailed, "oauth_grant_lookup_failed"},
		{store.CodeGrantLookupRejected, "oauth_grant_lookup_rejected"},
		{store.CodeGrantRevokeFailed, "oauth_grant_revoke_failed"},
		{store.CodeGrantRevokeRejected, "oauth_grant_revoke_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}

// TestGrantsFirstPageSortsAboveEveryID holds the property the first page relies on,
// as for keys: its bound is not an id and sorts above every character an id holds.
func TestGrantsFirstPageSortsAboveEveryID(t *testing.T) {
	t.Parallel()

	if store.GrantsFirstPage != store.AgentsFirstPage {
		t.Errorf("the grants' first page bound %q differs from the agents' %q",
			store.GrantsFirstPage, store.AgentsFirstPage)
	}

	if store.GrantsFirstPage <= agentLargestID {
		t.Errorf("the first page bound %q does not sort above the greatest id %q", store.GrantsFirstPage, agentLargestID)
	}

	_, err := input.ParseID(store.GrantsFirstPage)
	if err == nil {
		t.Errorf("the first page bound %q parses as an id", store.GrantsFirstPage)
	}
}
