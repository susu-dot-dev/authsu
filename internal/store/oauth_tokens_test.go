//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Everything this file defines at package level is prefixed "token" or "exchange"
// so that it cannot collide with the helpers of another area's test file.

const tokensUnavailable = "tokens are temporarily unavailable"

// exchangedRow is the row a rotation returns: user_id, agent_id, client_id,
// resource, scope, nonce, auth_time, profile, org_id.
func exchangedRow() []any {
	return row(grantOwner, grantAgent, oauthClient, oauthAppResource, "mcp:read openid", "n-1",
		int64(1_699_999_000), exchangedProfile, grantOrg)
}

// exchangedProfile is the users.profile an exchange reports.
const exchangedProfile = `{"name":"Alice A","email":"alice@example.com"}`

// grantOrg is the users.org_id of the grant's owner, which an exchange and an
// introspection report.
const grantOrg = "01900000-0000-7000-8000-0000000000b1"

// exchangedKinds are the column kinds of exchangedRow, for defectResults.
func exchangedKinds() []string {
	return []string{"text", "optText", "text", "text", "text", "optText", "integer", "text", "text"}
}

// tokensRotated is the batch of a rotation of n statements: the rotation returned
// rows, the diagnosis (which finds nothing when the rotation matched) and the rest
// changed rows. n is exchangeStatementCount or refreshStatementCount.
func tokensRotated(n int, rows ...[]any) outcome {
	results := make([]store.Result, n)
	results[0] = store.Result{Changes: 0, Rows: rows}

	for i := 2; i < n; i++ {
		results[i] = store.Result{Changes: 1, Rows: nil}
	}

	return outcome{results: results, err: nil}
}

// tokensRefused is the batch of a rotation of n statements that matched nothing,
// whose diagnosis returned rows.
func tokensRefused(n int, diagnosis ...[]any) outcome {
	results := make([]store.Result, n)
	results[1] = store.Result{Changes: 0, Rows: diagnosis}

	return outcome{results: results, err: nil}
}

// The statements of each rotation's batch: the rotation, its diagnosis and the
// access token's four, and for an exchange the two that supersede older grants.
const (
	refreshStatementCount  = 6
	exchangeStatementCount = refreshStatementCount + 2
)

// exchangeTokens are the tokens a grant is rotated to, each value told apart by
// its seed so that a swapped argument is visible.
func exchangeTokens(seed byte) store.NewTokens {
	return store.NewTokens{
		RefreshHash: hashOf(seed), RefreshExpiresAt: now.Add(30*24*time.Hour + time.Duration(seed)*time.Second),
		AccessID: grantIDAt(int(seed) + 500), AccessHash: hashOf(seed + 1),
		AccessExpiresAt: now.Add(15*time.Minute + time.Duration(seed)*time.Second),
	}
}

// accessStatements are the four statements that follow a rotation's diagnosis,
// in order, and what each carries: they find the grant by the new refresh hash
// alone. scope is the scope text the access token carries, nil for the grant's.
func accessStatements(tokens store.NewTokens, scope any) []wantStatement {
	return []wantStatement{
		{
			fragments: []string{
				// The primary access token (not an exchanged one) the grant has is
				// replaced in place, and a revocation of the old one does not
				// carry over.
				"UPDATE secrets SET hash = ?1, expires_at = ?2, revoked_at = NULL, created_at = ?3",
				"WHERE kind = ?4",
				"AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t " +
					"JOIN secrets g ON g.id = t.grant_id AND g.kind = ?5 AND g.hash = ?6 WHERE t.exchanged = 0)",
			},
			args: []any{
				tokens.AccessHash, tokens.AccessExpiresAt.Unix(), now.Unix(), store.KindOAuthAccess, store.KindOAuthGrant,
				tokens.RefreshHash,
			},
		},
		{
			fragments: []string{
				// Its scope: the one asked for, or the grant's, for the grant the
				// rotation rotated and no other.
				"UPDATE oauth_access_tokens_v3 SET scope = COALESCE(?1, " +
					"(SELECT g.scope FROM oauth_grants_v3 g WHERE g.id = oauth_access_tokens_v3.grant_id))",
				"WHERE exchanged = 0 AND grant_id IN (SELECT s.id FROM secrets s WHERE s.kind = ?2 AND s.hash = ?3)",
			},
			args: []any{scope, store.KindOAuthGrant, tokens.RefreshHash},
		},
		{
			fragments: []string{
				// The first primary access token, only for the rotated grant and
				// only when it has none.
				"INSERT INTO secrets (id, kind, hash, expires_at, created_at) SELECT ?1, ?2, ?3, ?4, ?5",
				"WHERE EXISTS (SELECT 1 FROM secrets g WHERE g.hash = ?6 AND g.kind = ?7)",
				"AND NOT EXISTS (SELECT 1 FROM oauth_access_tokens_v3 t " +
					"JOIN secrets g ON g.id = t.grant_id AND g.kind = ?7 AND g.hash = ?6 WHERE t.exchanged = 0)",
			},
			args: []any{
				tokens.AccessID, store.KindOAuthAccess, tokens.AccessHash, tokens.AccessExpiresAt.Unix(), now.Unix(),
				tokens.RefreshHash, store.KindOAuthGrant,
			},
		},
		{
			fragments: []string{
				// Its row, with its scope, the grant's resource and not exchanged,
				// only if its secret was written, for the rotated grant.
				"INSERT INTO oauth_access_tokens_v3 (id, kind, grant_id, scope, resource, exchanged) " +
					"SELECT ?1, ?2, g.id, COALESCE(?5, og.scope), og.resource, 0 " +
					"FROM secrets g JOIN oauth_grants_v3 og ON og.id = g.id",
				"WHERE g.hash = ?3 AND g.kind = ?4",
				"AND EXISTS (SELECT 1 FROM secrets x WHERE x.id = ?1 AND x.kind = ?2)",
			},
			args: []any{tokens.AccessID, store.KindOAuthAccess, tokens.RefreshHash, store.KindOAuthGrant, scope},
		},
	}
}

// exchangeCase is a code presented at the token endpoint.
type exchangeCase struct {
	name     string
	exchange store.CodeExchange
}

func exchangeCases(t *testing.T) []exchangeCase {
	t.Helper()

	target := mustResourceID(t)

	return []exchangeCase{
		{name: "a typical exchange", exchange: store.CodeExchange{
			Code: mustAuthorizationCode(t, 1), ClientID: mustClientID(t, oauthClient, oauthTable),
			RedirectURI: mustRedirectURI(t, oauthRedirect), Verifier: mustVerifier(t, strings.Repeat("a", 43)),
			Resource: nil, CodeLifetime: time.Minute, Tokens: exchangeTokens(10),
		}},
		{name: "another client, redirect, verifier, resource, life and tokens", exchange: store.CodeExchange{
			Code:        mustAuthorizationCode(t, 2),
			ClientID:    mustClientID(t, "http://localhost:3000/client.json", oauthDevTable),
			RedirectURI: mustRedirectURI(t, "http://127.0.0.1:8123/callback"),
			Verifier:    mustVerifier(t, strings.Repeat("Zy-._~9", 18)),
			Resource:    &target, CodeLifetime: 90*time.Second + 500*time.Millisecond,
			Tokens: exchangeTokens(20),
		}},
	}
}

// exchangeStatements is the batch an exchange must run, for the exchange.
func exchangeStatements(ex store.CodeExchange) []wantStatement {
	tokens := ex.Tokens

	var named any
	if ex.Resource != nil {
		named = ex.Resource.String()
	}

	conditions := []any{
		ex.Code.Hash(), store.KindOAuthGrant, now.Unix(), ex.ClientID.String(), ex.RedirectURI.String(),
		ex.Verifier.Challenge().String(), int64(ex.CodeLifetime / time.Second), named,
	}

	secretConditions := "hash = ?1 AND kind = ?2 " +
		// Active now, and the code younger than its life, judged from the
		// creation time: the expiry is the retention of the consent guard.
		"AND (revoked_at IS NULL OR revoked_at > ?3) AND expires_at > ?3 AND created_at + ?7 > ?3"
	grantConditions := "FROM oauth_grants_v3 g " +
		"JOIN users u ON u.id = g.user_id AND u.revoked_at IS NULL " +
		"LEFT JOIN agents a ON a.id = g.agent_id " +
		"WHERE g.client_id = ?4 AND g.redirect_uri = ?5 AND g.code_challenge = ?6 " +
		"AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL))"

	return append(append([]wantStatement{
		{
			fragments: []string{
				"UPDATE secrets SET hash = ?9, expires_at = ?10",
				// The code's hash, of a grant's secret, active, and young.
				"WHERE " + secretConditions,
				// The grant is the presented client's, for the presented redirect URI
				// and the verifier's challenge, with its account and agent live, and
				// the resource it was asked for, if one was.
				"AND id IN (SELECT g.id " + grantConditions + " AND (?8 IS NULL OR g.resource = ?8))",
				// One statement reports its own outcome, with the grant's whole scope.
				"RETURNING",
				"(SELECT g.scope FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS scope",
				"(SELECT g.nonce FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS nonce",
				"(SELECT g.auth_time FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS auth_time",
				// The subject's profile, read in the same statement, for the ID token.
				"(SELECT u.profile FROM oauth_grants_v3 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS profile",
				// The subject's organization, in the same statement, for the ID token's oid.
				"(SELECT u.org_id FROM oauth_grants_v3 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS org_id",
			},
			args: append(append([]any{}, conditions...), tokens.RefreshHash, tokens.RefreshExpiresAt.Unix()),
		},
		{
			fragments: []string{
				// The same grant and secret conditions, only the resource unjudged.
				"SELECT (?8 IS NULL OR g.resource = ?8) AS resource_ok, 1 AS scope_ok " + grantConditions,
				"AND g.id IN (SELECT id FROM secrets WHERE " + secretConditions + ")",
			},
			args: conditions,
		},
	}, accessStatements(tokens, nil)...), supersedeStatements(tokens)...)
}

// supersededGrants is the text of the grants an exchange supersedes, as the two
// statements that end them share it: the exchanged grant is found by the new
// refresh hash (?1, ?2) and its own row gives the user, client and resource; the
// others are the same user's, client's and resource's and were created before it
// (a smaller id, a UUIDv7).
const supersededGrants = "SELECT g.id FROM oauth_grants_v3 g " +
	"JOIN oauth_grants_v3 ng ON ng.user_id = g.user_id AND ng.client_id = g.client_id " +
	"AND ng.resource = g.resource AND g.id < ng.id " +
	"JOIN secrets ns ON ns.id = ng.id AND ns.kind = ?2 AND ns.hash = ?1"

// supersedeStatements are the two statements that end the older grants and their
// access tokens, after the access token's four. Their arguments are the new refresh
// hash, the grant kind and now, which carries no value from the request.
func supersedeStatements(tokens store.NewTokens) []wantStatement {
	args := []any{tokens.RefreshHash, store.KindOAuthGrant, now.Unix()}

	return []wantStatement{
		{
			fragments: []string{
				// The older grants' secrets, which stop at once. A revocation already
				// due keeps its time.
				"UPDATE secrets SET revoked_at = ?3",
				"WHERE (revoked_at IS NULL OR revoked_at > ?3)",
				"AND id IN (" + supersededGrants + ")",
			},
			args: args,
		},
		{
			fragments: []string{
				// Their access tokens, under the same grants.
				"UPDATE secrets SET revoked_at = ?3",
				"WHERE (revoked_at IS NULL OR revoked_at > ?3)",
				"AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t WHERE t.grant_id IN (" + supersededGrants + "))",
			},
			args: args,
		},
	}
}

// TestExchangeCodeStatements pins the batch of an exchange: one rotation that
// carries every guard and reports the grant, its diagnosis over the same
// conditions, then the access token's four statements. The hash compared is the
// code's, the PKCE value is the verifier's challenge (never the verifier), the
// code's life is whole seconds, and each value is where its placeholder reads it.
func TestExchangeCodeStatements(t *testing.T) {
	t.Parallel()

	for _, test := range exchangeCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(tokensRotated(exchangeStatementCount, exchangedRow()))

			_, err := fake.store().ExchangeCode(context.Background(), test.exchange, now)
			checkErr(t, err, nil)

			checkBatch(t, fake, exchangeStatements(test.exchange)...)

			// The challenge is a hash of the verifier: the verifier is never bound.
			ex := test.exchange
			args := fake.calls[0][0].Args

			if args[5] == ex.Verifier.String() || args[5] != ex.Verifier.Challenge().String() {
				t.Errorf("code_challenge argument = %v, want the S256 challenge of the verifier", args[5])
			}
		})
	}
}

// TestExchangeCodeDecoding holds how the rotation's row becomes the Exchanged the
// ID token is made from, for a grant with a nonce and without one.
func TestExchangeCodeDecoding(t *testing.T) {
	t.Parallel()

	nonce := "n-1"

	tests := []struct {
		name string
		row  []any
		want store.Exchanged
	}{
		{name: "a grant with a nonce", row: exchangedRow(), want: store.Exchanged{
			UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
			Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: &nonce, AuthTime: time.Unix(1_699_999_000, 0),
			Profile: exchangedProfile, OrgID: grantOrg,
		}},
		{name: "a grant with none", row: with(exchangedRow(), 5, nil), want: store.Exchanged{
			UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
			Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: nil, AuthTime: time.Unix(1_699_999_000, 0),
			Profile: exchangedProfile, OrgID: grantOrg,
		}},
		{name: "an empty profile is kept as it is", row: with(exchangedRow(), 7, `{}`), want: store.Exchanged{
			UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
			Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: &nonce,
			AuthTime: time.Unix(1_699_999_000, 0), Profile: `{}`, OrgID: grantOrg,
		}},
		{name: "another organization", row: with(exchangedRow(), 8, "org-2"), want: store.Exchanged{
			UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
			Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: &nonce,
			AuthTime: time.Unix(1_699_999_000, 0), Profile: exchangedProfile, OrgID: "org-2",
		}},
	}

	for callName, call := range rotationCalls(t) {
		for _, test := range tests {
			t.Run(callName+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(tokensRotated(call.statements, test.row))

				got, err := call.call(fake.store())
				checkErr(t, err, nil)

				if !reflect.DeepEqual(got, test.want) {
					t.Errorf("exchanged = %+v, want %+v", got, test.want)
				}
			})
		}
	}
}

// rotationCalls are the two rotations, each with the code of its defects.
func rotationCalls(t *testing.T) map[string]struct {
	rejected   string
	statements int
	call       func(*store.Store) (store.Exchanged, error)
} {
	t.Helper()

	return map[string]struct {
		rejected   string
		statements int
		call       func(*store.Store) (store.Exchanged, error)
	}{
		"exchange": {store.CodeOAuthExchangeRejected, exchangeStatementCount, func(s *store.Store) (store.Exchanged, error) {
			return s.ExchangeCode(context.Background(), exchangeCases(t)[0].exchange, now)
		}},
		"refresh": {store.CodeOAuthRefreshRejected, refreshStatementCount, func(s *store.Store) (store.Exchanged, error) {
			return s.Refresh(context.Background(), refreshCases(t)[0].exchange, now)
		}},
	}
}

// TestRotationOutcomes holds how a rotation that matched nothing is reported,
// for both rotations. The diagnosis row says whether the live token's grant
// refuses the resource or the scope that was asked for, and each is its own
// refusal; with no row nothing about the token is right and the answer is
// ErrInvalidGrant whatever the reason. None is classified: the feature decides
// what a client is told. A diagnosis in which everything holds cannot explain a
// refusal, so it is ErrInvalidGrant too, and the resource is reported before the
// scope when both are wrong.
func TestRotationOutcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		diagnosis [][]any
		want      error
	}{
		{name: "no live grant of the client", diagnosis: nil, want: store.ErrInvalidGrant},
		{name: "the resource is not the grant's", diagnosis: [][]any{row(int64(0), int64(1))}, want: store.ErrInvalidTarget},
		{name: "the scope is not within the grant's", diagnosis: [][]any{row(int64(1), int64(0))},
			want: store.ErrInvalidScope},
		{name: "the resource before the scope", diagnosis: [][]any{row(int64(0), int64(0))}, want: store.ErrInvalidTarget},
		{name: "nothing wrong the diagnosis can see", diagnosis: [][]any{row(int64(1), int64(1))},
			want: store.ErrInvalidGrant},
	}

	for name, call := range rotationCalls(t) {
		for _, test := range tests {
			t.Run(name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(tokensRefused(call.statements, test.diagnosis...))

				got, err := call.call(fake.store())

				wantOnlyRefusal(t, err, test.want)

				if !reflect.DeepEqual(got, store.Exchanged{}) {
					t.Errorf("a refused exchange returned %+v", got)
				}
			})
		}
	}
}

// wantOnlyRefusal holds that err is the one refusal want, and not another of
// them or a classified error.
func wantOnlyRefusal(t *testing.T, err, want error) {
	t.Helper()

	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}

	others := []error{store.ErrInvalidGrant, store.ErrInvalidScope, store.ErrInvalidTarget, store.ErrNotFound}

	for _, other := range others {
		if !errors.Is(other, want) && errors.Is(err, other) {
			t.Errorf("error %v is also %v", err, other)
		}
	}

	if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
		t.Errorf("a refusal %v is classified; the feature must decide that", err)
	}
}

// TestRotationDefects holds that a row of the rotation, or of its diagnosis, that
// is not the shape the statement promises is a defect, for both rotations.
func TestRotationDefects(t *testing.T) {
	t.Parallel()

	for name, call := range rotationCalls(t) {
		for defect, rows := range defectResults(exchangedRow(), exchangedKinds()...) {
			t.Run(name+"/"+defect, func(t *testing.T) {
				t.Parallel()

				fake := newFake(tokensRotated(call.statements, rows...))

				got, err := call.call(fake.store())

				checkErr(t, err, defectOf(call.rejected))

				if got.UserID != "" {
					t.Errorf("a defective row returned %+v", got)
				}
			})
		}

		for defect, rows := range defectResults(row(int64(1), int64(1)), "boolean", "boolean") {
			t.Run(name+"/diagnosis/"+defect, func(t *testing.T) {
				t.Parallel()

				fake := newFake(tokensRefused(call.statements, rows...))

				_, err := call.call(fake.store())

				checkErr(t, err, defectOf(call.rejected))
			})
		}
	}
}

// TestExchangeCodeFailures holds how a failed or malformed batch is reported. A
// rotation writes nothing the data could collide with (the hashes are random and
// the id fresh), so a conflict is a defect.
func TestExchangeCodeFailures(t *testing.T) {
	t.Parallel()

	runDefectFailures(t, exchangeStatementCount, store.CodeOAuthExchangeFailed, store.CodeOAuthExchangeRejected,
		tokensUnavailable, func(s *store.Store) error {
			return lastErr(s.ExchangeCode(context.Background(), exchangeCases(t)[0].exchange, now))
		})
}

// refreshCase is a refresh token presented at the token endpoint.
type refreshCase struct {
	name     string
	exchange store.RefreshExchange

	// names and scope are the arguments the request's scope becomes: the JSON
	// array the rotation checks against the grant's, and the text the access
	// token carries (nil for none).
	names string
	scope any

	// resource is the argument of the resource asked for (nil for none).
	resource any
}

func refreshCases(t *testing.T) []refreshCase {
	t.Helper()

	narrower := mustOAuthScopes(t, "mcp:write mcp:read")
	openid := mustOAuthScopes(t, "openid mcp:read")
	target := mustResourceID(t)

	return []refreshCase{
		{name: "a typical refresh", exchange: store.RefreshExchange{
			Token: mustRefreshToken(t, 1), ClientID: mustClientID(t, oauthClient, oauthTable), Scope: nil, Resource: nil,
			Tokens: exchangeTokens(10),
		}, names: "[]", scope: nil, resource: nil},
		{name: "another client and tokens", exchange: store.RefreshExchange{
			Token: mustRefreshToken(t, 2), ClientID: mustClientID(t, "http://localhost:3000/client.json", oauthDevTable),
			Scope: nil, Resource: nil, Tokens: exchangeTokens(20),
		}, names: "[]", scope: nil, resource: nil},
		{name: "a scope, in the order it was written", exchange: store.RefreshExchange{
			Token: mustRefreshToken(t, 3), ClientID: mustClientID(t, oauthClient, oauthTable), Scope: &narrower,
			Resource: nil, Tokens: exchangeTokens(30),
		}, names: `["mcp:write","mcp:read"]`, scope: "mcp:write mcp:read", resource: nil},
		{name: "openid and a resource", exchange: store.RefreshExchange{
			Token: mustRefreshToken(t, 4), ClientID: mustClientID(t, oauthClient, oauthTable), Scope: &openid,
			Resource: &target, Tokens: exchangeTokens(40),
		}, names: `["openid","mcp:read"]`, scope: "openid mcp:read", resource: oauthAppResource},
	}
}

// TestRefreshStatements pins the batch of a refresh: the same rotation keyed on
// the refresh token's hash and the client, with the scope and the resource asked
// for checked in the write, then its diagnosis, then the access token's four
// statements carrying the scope.
func TestRefreshStatements(t *testing.T) {
	t.Parallel()

	for _, test := range refreshCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(tokensRotated(refreshStatementCount, exchangedRow()))

			_, err := fake.store().Refresh(context.Background(), test.exchange, now)
			checkErr(t, err, nil)

			ex := test.exchange
			tokens := ex.Tokens

			conditions := []any{
				ex.Token.Hash(), store.KindOAuthGrant, now.Unix(), ex.ClientID.String(), test.names, test.resource,
			}

			secretConditions := "hash = ?1 AND kind = ?2 " +
				"AND (revoked_at IS NULL OR revoked_at > ?3) AND expires_at > ?3"
			// The client only: no redirect URI and no challenge, and the account and
			// agent live.
			grantConditions := "FROM oauth_grants_v3 g " +
				"JOIN users u ON u.id = g.user_id AND u.revoked_at IS NULL " +
				"LEFT JOIN agents a ON a.id = g.agent_id " +
				"WHERE g.client_id = ?4 " +
				"AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL))"
			// Every name asked for is a whole name of the grant's scope, between
			// delimiters, so mcp:read is not found in mcp:readwrite.
			within := "NOT EXISTS (SELECT 1 FROM json_each(?5) j " +
				"WHERE instr(' ' || g.scope || ' ', ' ' || j.value || ' ') = 0)"

			want := append([]wantStatement{
				{
					fragments: []string{
						"UPDATE secrets SET hash = ?8, expires_at = ?9",
						"WHERE " + secretConditions,
						"AND id IN (SELECT g.id " + grantConditions + " AND " + within + " AND (?6 IS NULL OR g.resource = ?6))",
						"RETURNING",
						// The scope of the access token being issued, not always the grant's.
						"COALESCE(?7, (SELECT g.scope FROM oauth_grants_v3 g WHERE g.id = secrets.id)) AS scope",
						"(SELECT g.nonce FROM oauth_grants_v3 g WHERE g.id = secrets.id) AS nonce",
						"(SELECT u.org_id FROM oauth_grants_v3 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS org_id",
					},
					args: append(append([]any{}, conditions...), test.scope, tokens.RefreshHash, tokens.RefreshExpiresAt.Unix()),
				},
				{
					fragments: []string{
						"SELECT (?6 IS NULL OR g.resource = ?6) AS resource_ok, " + within + " AS scope_ok " + grantConditions,
						"AND g.id IN (SELECT id FROM secrets WHERE " + secretConditions + ")",
					},
					args: conditions,
				},
			}, accessStatements(tokens, test.scope)...)

			checkBatch(t, fake, want...)
		})
	}
}

// TestRefreshFailures holds how a failed or malformed batch is reported.
func TestRefreshFailures(t *testing.T) {
	t.Parallel()

	runDefectFailures(t, refreshStatementCount, store.CodeOAuthRefreshFailed, store.CodeOAuthRefreshRejected,
		tokensUnavailable, func(s *store.Store) error {
			return lastErr(s.Refresh(context.Background(), refreshCases(t)[0].exchange, now))
		})
}

// TestRotationQueryGuards holds that a rotation replaces the hash and writes no
// other secret for the old one: the previous token is not kept
// (docs/secrets_design.md), so no statement of an exchange inserts a second row
// for the grant's own secret, and none deletes.
//
// The statements that explain a refused rotation only read: they run in the
// rotation's batch, after it, and must not be able to change what it decided.
func TestRotationQueryGuards(t *testing.T) {
	t.Parallel()

	runQueryGuards(t, []queryGuard{
		{
			name:           "the code rotation is in place",
			queries:        []string{"rotateCodeQuery"},
			prefix:         "UPDATE secrets SET hash = ?9, expires_at = ?10 WHERE hash = ?1",
			mustNotContain: []string{"INSERT", "revoked_at = ?"},
		},
		{
			// A supersession only ever sets a revocation, on secrets, for grants
			// found from the exchanged grant's own row: it deletes nothing, inserts
			// nothing and never writes the agent.
			name:    "the supersession only revokes grants and their access tokens",
			queries: []string{"supersedeGrantQuery", "supersedeAccessQuery"},
			prefix:  "UPDATE secrets SET revoked_at = ?3 WHERE (revoked_at IS NULL OR revoked_at > ?3) AND id IN (",
			mustContain: []string{
				"g.id < ng.id", "ng.user_id = g.user_id", "ng.client_id = g.client_id", "ng.resource = g.resource",
			},
			mustNotContain: []string{"INSERT", "DELETE", "agents"},
		},
		{
			name:           "the refresh rotation is in place",
			queries:        []string{"rotateRefreshQuery"},
			prefix:         "UPDATE secrets SET hash = ?8, expires_at = ?9 WHERE hash = ?1",
			mustNotContain: []string{"INSERT", "revoked_at = ?"},
		},
		{
			name:           "the diagnoses are plain reads",
			queries:        []string{"diagnoseCodeQuery", "diagnoseRefreshQuery"},
			prefix:         "SELECT ",
			mustNotContain: []string{"UPDATE", "INSERT", "DELETE"},
			upper:          true,
		},
		{
			name: "the queries that match a token by its hash also match its kind",
			queries: []string{
				"rotateCodeQuery", "rotateRefreshQuery", "introspectQuery", "revokeRefreshTokenQuery",
				"revokeAccessTokenQuery",
			},
			mustContain: []string{"kind = ?"},
		},
	})
}

// introspectRow is the row of a live access token: user_id, agent_id,
// client_id, resource, scope, issued_at, expires_at, org_id.
func introspectRow() []any {
	return row(grantOwner, grantAgent, oauthClient, oauthAppResource, "mcp:read openid", `["mcp:read"]`,
		`["pages:read","mcp:read"]`, int64(1_700_000_000), int64(1_700_000_900), grantOrg)
}

// TestIntrospectAccessToken holds the statement of an introspection, and how its
// row becomes the answer.
func TestIntrospectAccessToken(t *testing.T) {
	t.Parallel()

	token := mustAccessToken(t, 3)

	fake := newFake(returning(introspectRow()))

	got, found, err := fake.store().IntrospectAccessToken(context.Background(), token, mustResourceID(t), now)
	checkErr(t, err, nil)

	want := store.ActiveAccessToken{
		UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
		Resource: oauthAppResource, Scope: "mcp:read openid", AgentScopes: `["mcp:read"]`,
		AgentAppScopes: appScopesNamed("pages:read", "mcp:read"),
		IssuedAt:       time.Unix(1_700_000_000, 0), ExpiresAt: time.Unix(1_700_000_900, 0), OrgID: grantOrg,
	}

	if !found || !reflect.DeepEqual(got, want) {
		t.Errorf("token = %+v, %v; want %+v", got, found, want)
	}

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			// The access token's secret, its own row on the id and the kind together,
			// the grant, the grant's secret, the account and the agent: one read.
			"FROM secrets s JOIN oauth_access_tokens_v3 t ON t.id = s.id AND t.kind = s.kind",
			"JOIN oauth_grants_v3 g ON g.id = t.grant_id",
			"JOIN secrets gs ON gs.id = g.id AND gs.kind = g.kind",
			"JOIN users u ON u.id = g.user_id",
			"LEFT JOIN agents a ON a.id = g.agent_id",
			// The hash is of an access token's secret, which is active now.
			"WHERE s.hash = ?1 AND s.kind = ?2",
			"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
			// The grant's secret is active too, so revoking a grant ends its token.
			"AND gs.kind = ?5 AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
			// The account is not revoked, the agent, if the grant has one, is not and is
			// in no sandbox (consent never attaches one), and the TOKEN is for exactly
			// this resource: its own, never its grant's, which an exchanged token's is not.
			"AND u.revoked_at IS NULL AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL)) " +
				"AND t.resource = ?4",
			// The resource reported is the token's, and the scope list of the agent that
			// holds the grant is read in the same statement, as stored now.
			"t.resource AS resource", "t.scope AS scope, a.scopes AS agent_scopes",
			// and so is its list of the app's scopes, which bounds the app's names.
			"a.app_scopes AS agent_app_scopes",
		},
		args: []any{token.Hash(), store.KindOAuthAccess, now.Unix(), oauthAppResource, store.KindOAuthGrant},
	})

	if strings.Contains(squash(fake.calls[0][0].Query), "s.hash AS") {
		t.Error("introspection selects the token's hash")
	}

	if strings.Contains(squash(fake.calls[0][0].Query), "g.resource") {
		t.Error("introspection compares or reads the grant's resource, not the token's")
	}
}

// TestIntrospectAccessTokenOutcomes holds that no row is an inactive token, not an
// error, and that a malformed row is a defect.
func TestIntrospectAccessTokenOutcomes(t *testing.T) {
	t.Parallel()

	call := func(fake *fakeExec) (store.ActiveAccessToken, bool, error) {
		return fake.store().IntrospectAccessToken(context.Background(), mustAccessToken(t, 3), mustResourceID(t), now)
	}

	t.Run("no row", func(t *testing.T) {
		t.Parallel()

		got, found, err := call(newFake(returning()))
		if err != nil || found || !reflect.DeepEqual(got, store.ActiveAccessToken{}) {
			t.Errorf("got %+v, %v, %v; want the zero token, not found, no error", got, found, err)
		}
	})

	kinds := []string{"text", "optText", "text", "text", "text", "optText", "optText", "integer", "integer", "text"}

	for name, rows := range defectResults(introspectRow(), kinds...) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, found, err := call(newFake(returning(rows...)))

			checkErr(t, err, defectOf(store.CodeOAuthIntrospectRejected))

			if found || got.UserID != "" {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

// TestIntrospectAccessTokenOfAGrantTheUserHolds holds that a grant with no agent
// reads as an active token with no agent id and no agent scope lists: NULL is the
// user acting alone, not a defect.
func TestIntrospectAccessTokenOfAGrantTheUserHolds(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(with(with(with(introspectRow(), 1, nil), 5, nil), 6, nil)))

	token, target := mustAccessToken(t, 3), mustResourceID(t)
	got, found, err := fake.store().IntrospectAccessToken(context.Background(), token, target, now)
	checkErr(t, err, nil)

	if !found || got.AgentID != "" || got.AgentScopes != "" || got.UserID != grantOwner ||
		len(got.AgentAppScopes.Claim()) != 0 {
		t.Errorf("token = %+v, %v; want no agent id and no agent scopes", got, found)
	}
}

// TestIntrospectAccessTokenFailures holds how a failed or malformed batch is
// reported.
func TestIntrospectAccessTokenFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeOAuthIntrospectFailed, store.CodeOAuthIntrospectRejected, tokensUnavailable,
		func(s *store.Store) error {
			return lastErr2(s.IntrospectAccessToken(context.Background(), mustAccessToken(t, 3), mustResourceID(t), now))
		})
}

// resolveGrantRow is the row of a live access token read as a credential of authsu's
// own API: id, user_id, role, expires_at, org_id, agent_id, agent_scopes, scope,
// sandbox_id (NULL: the statement admits no sandboxed agent).
func resolveGrantRow() []any {
	return row("access-1", grantOwner, "member", int64(1_700_000_900), "org-1", grantAgent, `["agent:read"]`,
		"openid profile agent:read", nil)
}

// TestResolveGrant holds the statement that resolves an access token as a
// credential of authsu's own API: every condition that makes the token live, each
// of which fails the read alone, and the token's own resource, which is exactly the
// one the caller names (the boundary names the Auth resource, and no other).
func TestResolveGrant(t *testing.T) {
	t.Parallel()

	token := mustAccessToken(t, 3)
	login := mustAuthResourceID(t)

	fake := newFake(returning(resolveGrantRow()))

	got, found, err := fake.store().ResolveAPIAccessToken(context.Background(), token, login, now)
	checkErr(t, err, nil)

	want := store.ActiveOAuthAccess{
		ID: "access-1", UserID: grantOwner, Role: "member", ExpiresAt: time.Unix(1_700_000_900, 0), OrgID: "org-1",
		AgentID: grantAgent, AgentScopes: `["agent:read"]`, Scope: "openid profile agent:read",
	}

	if !found || !reflect.DeepEqual(got, want) {
		t.Errorf("grant = %+v, %v; want %+v", got, found, want)
	}

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			// What is read now: the account's role and organization, the agent's list
			// and the token's own scope.
			"u.role AS role", "u.org_id AS org_id", "a.scopes AS agent_scopes", "t.scope AS scope",
			// The agent's sandbox, which the conditions below make NULL: it is read so the
			// credential's sandbox is the row's and not assumed.
			"a.sandbox_id AS sandbox_id",
			// The access token's secret, its own row on the id and the kind together,
			// the grant, the grant's secret, the account and the agent: one read.
			"FROM secrets s JOIN oauth_access_tokens_v3 t ON t.id = s.id AND t.kind = s.kind",
			"JOIN oauth_grants_v3 g ON g.id = t.grant_id",
			"JOIN secrets gs ON gs.id = g.id AND gs.kind = g.kind",
			"JOIN users u ON u.id = g.user_id",
			"LEFT JOIN agents a ON a.id = g.agent_id",
			// The hash is of an access token's secret, which is active now, and so is
			// the grant's.
			"WHERE s.hash = ?1 AND s.kind = ?2",
			"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
			"AND gs.kind = ?5 AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
			// The account is not revoked, the agent if there is one is not revoked and is
			// in no sandbox (a grant the user holds has none), and the TOKEN is for the
			// Auth resource and no other (its own resource, not its grant's): a token of
			// another resource, the App resource's included, has no row.
			"AND u.revoked_at IS NULL AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL)) " +
				"AND t.resource = ?4",
		},
		args: []any{
			token.Hash(), store.KindOAuthAccess, now.Unix(), oauthAuthResource, store.KindOAuthGrant,
		},
	})

	if strings.Contains(squash(fake.calls[0][0].Query), "IN (") {
		t.Error("resolution accepts a set of resources")
	}

	if strings.Contains(squash(fake.calls[0][0].Query), "s.hash AS") {
		t.Error("resolution selects the token's hash")
	}

	if strings.Contains(squash(fake.calls[0][0].Query), "g.resource") {
		t.Error("resolution compares the grant's resource, not the token's")
	}
}

// TestTheReadsAndTheWriteOfAnAccessTokenShareOneLiveness holds that the
// introspection and the resolution of an access token (and the write of a token
// exchange, which reads the same conditions in its own statement as the subject
// check, see TestCreateExchangedToken) cannot drift: each statement is its own
// select list followed by liveAccessTokenConditions, the one constant (the tables
// and every condition but the audience), and then its own condition on the token's
// resource, so a token one finds live the other does too except for what is asked.
// The select lists are pinned in full, so a column dropped from either (the sandbox
// of the agent, the role) is a visible test change.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestTheReadsAndTheWriteOfAnAccessTokenShareOneLiveness(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)
	// The shared text is what follows the select list: from the first FROM, up to the
	// audience condition the statement adds.
	_, whole, found := strings.Cut(squash(queries["introspectQuery"]), " FROM ")
	if !found {
		t.Fatal("introspectQuery has no FROM")
	}

	live, ok := strings.CutSuffix("FROM "+whole, " AND t.resource = ?4")
	if !ok {
		t.Fatal("introspectQuery does not end in the condition on the token's resource")
	}

	tests := []struct {
		name     string
		query    string
		columns  string
		audience string
	}{
		{"introspection", "introspectQuery",
			"SELECT g.user_id AS user_id, g.agent_id AS agent_id, g.client_id AS client_id, " +
				"t.resource AS resource, t.scope AS scope, a.scopes AS agent_scopes, a.app_scopes AS agent_app_scopes, " +
				"s.created_at AS issued_at, s.expires_at AS expires_at, u.org_id AS org_id", " AND t.resource = ?4"},
		{"resolution", "resolveAPIAccessTokenQuery",
			"SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id, " +
				"g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope, a.sandbox_id AS sandbox_id",
			" AND t.resource = ?4"},
		// UserInfo's read is the resolution's columns and no condition on the resource: it
		// is asked of the authorization server about every token it issued.
		{"the read of any resource", "resolveAccessTokenQuery",
			"SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id, " +
				"g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope, a.sandbox_id AS sandbox_id",
			" AND (?4 IS NULL OR t.resource = ?4)"},
	}

	// Both are exactly their select list, that text and their audience, and the text
	// is the one constant of the source: the source names it in each statement.
	source, err := os.ReadFile("oauth_tokens.go")
	if err != nil {
		t.Fatalf("read the source: %v", err)
	}

	// The token exchange's write (insertExchangedTokenQuery) reads it once, for the
	// grant of the subject, so that a token that is not acceptable issues nothing:
	// the source names the constant in all four statements, four times.
	if strings.Count(string(source), "` + liveAccessTokenConditions") != 4 {
		t.Error("introspectQuery, resolveAPIAccessTokenQuery, resolveAccessTokenQuery and insertExchangedTokenQuery " +
			"do not share liveAccessTokenConditions")
	}

	for _, test := range tests {
		got := squash(queries[test.query])
		if got != test.columns+" "+live+test.audience {
			t.Errorf("%s is not its select list, the shared conditions and its audience:\n%s", test.name, got)
		}
	}

	// What makes a token live, stated once: each is in the shared text, and the
	// audience, which is the token's and never the grant's, is in none of it.
	for _, want := range []string{
		"s.hash = ?1", "s.kind = ?2", "(s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
		"gs.kind = ?5", "(gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
		"u.revoked_at IS NULL", "a.revoked_at IS NULL", "a.sandbox_id IS NULL",
	} {
		if !strings.Contains(live, want) {
			t.Errorf("the shared conditions lack %q", want)
		}
	}

	if strings.Contains(live, "resource") {
		t.Error("the shared conditions name a resource: the audience is each statement's own")
	}
}

// TestResolveGrantOutcomes holds that no row is an inactive token, not an
// error, and that a malformed row is a defect.
func TestResolveGrantOutcomes(t *testing.T) {
	t.Parallel()

	call := func(fake *fakeExec) (store.ActiveOAuthAccess, bool, error) {
		return fake.store().ResolveAPIAccessToken(context.Background(), mustAccessToken(t, 3), mustAuthResourceID(t), now)
	}

	t.Run("no row", func(t *testing.T) {
		t.Parallel()

		got, found, err := call(newFake(returning()))
		if err != nil || found || !reflect.DeepEqual(got, store.ActiveOAuthAccess{}) {
			t.Errorf("got %+v, %v, %v; want the zero grant, not found, no error", got, found, err)
		}
	})

	t.Run("a sandbox is read from the row, as it is", func(t *testing.T) {
		t.Parallel()

		got, found, err := call(newFake(returning(with(resolveGrantRow(), 8, "sandbox-1"))))
		if err != nil || !found || got.SandboxID != "sandbox-1" {
			t.Errorf("got %+v, %v, %v; want the row's sandbox kept, so the boundary would confine it", got, found, err)
		}
	})

	kinds := []string{"text", "text", "text", "integer", "text", "optText", "optText", "text", "optText"}

	for name, rows := range defectResults(resolveGrantRow(), kinds...) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, found, err := call(newFake(returning(rows...)))

			checkErr(t, err, defectOf(store.CodeSessionVerifyRejected))

			if found || got.ID != "" {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

// TestResolveGrantOfAGrantTheUserHolds holds that a grant with no agent resolves
// with no agent id, no agent list and no sandbox: nothing narrows it, and it is
// not a defect.
func TestResolveGrantOfAGrantTheUserHolds(t *testing.T) {
	t.Parallel()

	row := with(with(with(resolveGrantRow(), 5, nil), 6, nil), 8, nil)
	fake := newFake(returning(row))

	token := mustAccessToken(t, 3)
	got, found, err := fake.store().ResolveAPIAccessToken(context.Background(), token, mustAuthResourceID(t), now)
	checkErr(t, err, nil)

	want := store.ActiveOAuthAccess{
		ID: "access-1", UserID: grantOwner, Role: "member", ExpiresAt: time.Unix(1_700_000_900, 0), OrgID: "org-1",
		AgentID: "", AgentScopes: "", Scope: "openid profile agent:read",
	}

	if !found || !reflect.DeepEqual(got, want) {
		t.Errorf("grant = %+v, %v; want %+v", got, found, want)
	}
}

// TestRotationOfAGrantTheUserHolds holds that the exchange and the refresh of a
// grant with no agent return it with an empty agent id.
func TestRotationOfAGrantTheUserHolds(t *testing.T) {
	t.Parallel()

	for name, call := range rotationCalls(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(tokensRotated(call.statements, with(exchangedRow(), 1, nil)))

			got, err := call.call(fake.store())
			checkErr(t, err, nil)

			if got.AgentID != "" || got.UserID != grantOwner {
				t.Errorf("got %+v, want a grant with no agent", got)
			}
		})
	}
}

// TestResolveAccessToken holds UserInfo's read of an access token: the columns of
// the resolution, the conditions that make a token live (shared with it), and no
// condition on the token's resource: the audience argument is NULL and the
// statement accepts a token of every resource.
func TestResolveAccessToken(t *testing.T) {
	t.Parallel()

	token := mustAccessToken(t, 3)
	fake := newFake(returning(resolveGrantRow()))

	got, found, err := fake.store().ResolveAccessToken(context.Background(), token, now)
	checkErr(t, err, nil)

	want := store.ActiveOAuthAccess{
		ID: "access-1", UserID: grantOwner, Role: "member", ExpiresAt: time.Unix(1_700_000_900, 0), OrgID: "org-1",
		AgentID: grantAgent, AgentScopes: `["agent:read"]`, Scope: "openid profile agent:read",
	}

	if !found || !reflect.DeepEqual(got, want) {
		t.Errorf("token = %+v, %v; want %+v", got, found, want)
	}

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			"u.role AS role", "u.org_id AS org_id", "a.scopes AS agent_scopes", "t.scope AS scope",
			"FROM secrets s JOIN oauth_access_tokens_v3 t ON t.id = s.id AND t.kind = s.kind",
			"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
			"AND gs.kind = ?5 AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
			"AND u.revoked_at IS NULL AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL))",
			// The audience is optional, and not asked for: NULL names no resource.
			"AND (?4 IS NULL OR t.resource = ?4)",
		},
		args: []any{token.Hash(), store.KindOAuthAccess, now.Unix(), nil, store.KindOAuthGrant},
	})
}

// TestResolveAccessTokenOutcomes holds that no row is an inactive token and a
// malformed row is a defect, as for the resolution at the API.
//
//nolint:cyclop // the case table is the test; splitting it would only scatter the cases
func TestResolveAccessTokenOutcomes(t *testing.T) {
	t.Parallel()

	call := func(fake *fakeExec) (store.ActiveOAuthAccess, bool, error) {
		return fake.store().ResolveAccessToken(context.Background(), mustAccessToken(t, 3), now)
	}

	t.Run("no row", func(t *testing.T) {
		t.Parallel()

		got, found, err := call(newFake(returning()))
		if err != nil || found || !reflect.DeepEqual(got, store.ActiveOAuthAccess{}) {
			t.Errorf("got %+v, %v, %v; want the zero grant, not found, no error", got, found, err)
		}
	})

	t.Run("a grant the user holds", func(t *testing.T) {
		t.Parallel()

		row := with(with(with(resolveGrantRow(), 5, nil), 6, nil), 8, nil)

		got, found, err := call(newFake(returning(row)))
		if err != nil || !found || got.AgentID != "" || got.AgentScopes != "" || got.SandboxID != "" {
			t.Errorf("got %+v, %v, %v; want a grant with no agent", got, found, err)
		}
	})

	kinds := []string{"text", "text", "text", "integer", "text", "optText", "optText", "text", "optText"}

	for name, rows := range defectResults(resolveGrantRow(), kinds...) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, found, err := call(newFake(returning(rows...)))

			checkErr(t, err, defectOf(store.CodeSessionVerifyRejected))

			if found || got.ID != "" {
				t.Errorf("a defective row returned %+v, %v", got, found)
			}
		})
	}
}

// TestResolveAccessTokenFailures holds how a failed or malformed batch is reported:
// as the resolution of a session, a key and a grant at the API.
func TestResolveAccessTokenFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeSessionVerifyFailed, store.CodeSessionVerifyRejected, sessionsDescription,
		func(s *store.Store) error {
			return lastErr2(s.ResolveAccessToken(context.Background(), mustAccessToken(t, 3), now))
		})
}

// TestResolveGrantFailures holds how a failed or malformed batch is reported:
// as the resolution of a session or a key, so a client takes an outage for
// neither a sign-out nor a refusal.
func TestResolveGrantFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeSessionVerifyFailed, store.CodeSessionVerifyRejected, sessionsDescription,
		func(s *store.Store) error {
			return lastErr2(s.ResolveAPIAccessToken(context.Background(), mustAccessToken(t, 3), mustAuthResourceID(t), now))
		})
}

// revokeTokenCase is one of the two ways to revoke a token and the batch it runs.
type revokeTokenCase struct {
	name       string
	statements []wantStatement
	call       func(*store.Store) error
}

func revokeTokenCases(t *testing.T) []revokeTokenCase {
	t.Helper()

	client := mustClientID(t, oauthClient, oauthTable)
	refresh := mustRefreshToken(t, 4)
	access := mustAccessToken(t, 5)

	return []revokeTokenCase{
		{
			name: "a refresh token",
			call: func(s *store.Store) error { return s.RevokeRefreshToken(context.Background(), refresh, client, now) },
			statements: []wantStatement{
				{
					fragments: []string{
						"UPDATE secrets SET revoked_at = ?1",
						// The grant's secret, by the refresh token's hash, for the client's grant.
						"WHERE hash = ?2 AND kind = ?3",
						// A due revocation keeps its time; a later one is brought forward.
						"AND (revoked_at IS NULL OR revoked_at > ?1)",
						"AND id IN (SELECT g.id FROM oauth_grants_v3 g WHERE g.client_id = ?4)",
					},
					args: []any{now.Unix(), refresh.Hash(), store.KindOAuthGrant, oauthClient},
				},
				{
					fragments: []string{
						"UPDATE secrets SET revoked_at = ?1",
						"WHERE (revoked_at IS NULL OR revoked_at > ?1)",
						// The grant's access token, under the same hash and client.
						"AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t JOIN oauth_grants_v3 g ON g.id = t.grant_id " +
							"JOIN secrets gs ON gs.id = g.id AND gs.kind = ?4 WHERE gs.hash = ?2 AND g.client_id = ?3)",
					},
					args: []any{now.Unix(), refresh.Hash(), oauthClient, store.KindOAuthGrant},
				},
			},
		},
		{
			name: "an access token",
			call: func(s *store.Store) error { return s.RevokeAccessToken(context.Background(), access, client, now) },
			statements: []wantStatement{
				{
					fragments: []string{
						"UPDATE secrets SET revoked_at = ?1",
						// The access token's own secret only, for the client's grant.
						"WHERE hash = ?2 AND kind = ?3",
						"AND (revoked_at IS NULL OR revoked_at > ?1)",
						"AND id IN (SELECT t.id FROM oauth_access_tokens_v3 t JOIN oauth_grants_v3 g ON g.id = t.grant_id " +
							"WHERE g.client_id = ?4)",
					},
					args: []any{now.Unix(), access.Hash(), store.KindOAuthAccess, oauthClient},
				},
			},
		},
	}
}

// TestRevokeTokenStatements pins the batch of each revocation.
func TestRevokeTokenStatements(t *testing.T) {
	t.Parallel()

	for _, test := range revokeTokenCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(applied(len(test.statements)))

			checkErr(t, test.call(fake.store()), nil)

			checkBatch(t, fake, test.statements...)
		})
	}
}

// TestRevokeTokenOutcomes holds that revoking a token that matched nothing (an
// unknown token, another client's, one already revoked) is not an error: RFC
// 7009 requires the same answer, and the caller learns nothing.
func TestRevokeTokenOutcomes(t *testing.T) {
	t.Parallel()

	for _, test := range revokeTokenCases(t) {
		for _, changes := range []int64{0, 1, 2} {
			t.Run(fmt.Sprintf("%s/%d rows changed", test.name, changes), func(t *testing.T) {
				t.Parallel()

				results := make([]store.Result, len(test.statements))
				for i := range results {
					results[i].Changes = changes
				}

				fake := newFake(outcome{results: results, err: nil})

				checkErr(t, test.call(fake.store()), nil)
			})
		}
	}
}

// TestRevokeTokenFailures holds that a conflict is as much a defect as a schema
// rule: a revoke sets nothing the data could collide with.
func TestRevokeTokenFailures(t *testing.T) {
	t.Parallel()

	for _, test := range revokeTokenCases(t) {
		for _, f := range grantWriteFailures(len(test.statements),
			store.CodeOAuthRevokeFailed, store.CodeOAuthRevokeRejected, tokensUnavailable) {
			t.Run(test.name+"/"+f.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(f.outcome)

				checkFailure(t, test.call(fake.store()), f)
			})
		}
	}
}

// TestTokenCodes pins the wire codes the operations report. Clients and
// dashboards match on them, so they change only deliberately.
func TestTokenCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeOAuthExchangeFailed, "oauth_exchange_failed"},
		{store.CodeOAuthExchangeRejected, "oauth_exchange_rejected"},
		{store.CodeOAuthRefreshFailed, "oauth_refresh_failed"},
		{store.CodeOAuthRefreshRejected, "oauth_refresh_rejected"},
		{store.CodeOAuthIntrospectFailed, "oauth_introspect_failed"},
		{store.CodeOAuthIntrospectRejected, "oauth_introspect_rejected"},
		{store.CodeOAuthRevokeFailed, "oauth_revoke_failed"},
		{store.CodeOAuthRevokeRejected, "oauth_revoke_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}

// TestTokenKinds pins the kinds of the OAuth secrets.
func TestTokenKinds(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.KindOAuthGrant, "oauth_grant"},
		{store.KindOAuthAccess, "oauth_access"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("kind %q, want %q", test.got, test.want)
		}
	}
}

// TestResolveGrantExpiryBoundary holds how a token's expiry is compared at the
// API, as introspection does: now is bound as whole seconds and the comparison is
// strict on both the access token's secret and the grant's, so a token whose
// expiry is this very second is over (not live at expires_at), and one second
// later is live. The statement's text is shared with introspection, so the
// boundary is the same for both. The e2e table runs it against the real database
// (TestGrantLivenessAtTheAPI, "the access token expires this second").
func TestResolveGrantExpiryBoundary(t *testing.T) {
	t.Parallel()

	token := mustAccessToken(t, 3)
	login := mustAuthResourceID(t)

	for _, at := range []time.Time{now, now.Add(time.Second), now.Add(500 * time.Millisecond), now.Add(-time.Second)} {
		fake := newFake(returning())

		_, _, err := fake.store().ResolveAPIAccessToken(context.Background(), token, login, at)
		checkErr(t, err, nil)

		args := fake.calls[0][0].Args
		if args[2] != at.Unix() {
			t.Errorf("now %v bound as %v, want whole seconds %d", at, args[2], at.Unix())
		}
	}

	text := squash(newFakeQuery(t, "resolveAPIAccessTokenQuery"))
	for _, want := range []string{
		"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
		"AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the resolver lacks the strict comparison %q", want)
		}
	}

	if strings.Contains(text, "expires_at >= ?3") || strings.Contains(text, "expires_at <= ?3") {
		t.Error("the resolver compares an expiry inclusively")
	}
}

// newFakeQuery is the text of a query constant of the package.
func newFakeQuery(t *testing.T, name string) string {
	t.Helper()

	text, ok := packageQueries(t)[name]
	if !ok {
		t.Fatalf("no query %s", name)
	}

	return text
}

// exchangedToken is an access token a token exchange writes.
func exchangedToken(t *testing.T) store.ExchangedToken {
	t.Helper()

	return store.ExchangedToken{
		Subject: mustAccessToken(t, 3), SubjectResource: mustResourceID(t), Resource: mustAuthResourceID(t),
		ID: "token-1", Scope: mustExchangeScopes(t, "directory:read org:read"), Hash: hashOf(4),
		ExpiresAt: now.Add(5 * time.Minute), CreatedAt: now,
	}
}

// TestCreateExchangedToken holds the two statements of an exchange's write: the
// token's secret, then its row, whose grant is read in the write from the subject
// token under the same conditions that make an access token live anywhere else, and
// the two that make a live token a subject (the grant's own, and for the app), and
// is no argument.
func TestCreateExchangedToken(t *testing.T) {
	t.Parallel()

	token := exchangedToken(t)
	fake := newFake(applied(2))

	checkErr(t, fake.store().CreateExchangedToken(context.Background(), token), nil)

	live := []string{
		"FROM secrets s JOIN oauth_access_tokens_v3 t ON t.id = s.id AND t.kind = s.kind",
		"JOIN oauth_grants_v3 g ON g.id = t.grant_id",
		"JOIN secrets gs ON gs.id = g.id AND gs.kind = g.kind",
		"JOIN users u ON u.id = g.user_id",
		"LEFT JOIN agents a ON a.id = g.agent_id",
		"WHERE s.hash = ?1 AND s.kind = ?2",
		"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
		"AND gs.kind = ?5 AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
		"AND u.revoked_at IS NULL AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL))",
		// The subject: for the app resource, by its own row, and the grant's primary
		// token and not an exchanged one.
		"AND t.resource = ?4 AND t.exchanged = 0",
	}

	checkBatch(t, fake,
		wantStatement{
			fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
			args:      []any{token.ID, store.KindOAuthAccess, token.Hash, token.ExpiresAt.Unix(), now.Unix()},
		},
		wantStatement{
			fragments: append([]string{
				"INSERT INTO oauth_access_tokens_v3 (id, kind, scope, grant_id, resource, exchanged)",
				// The row is the exchange's: its scope, the Auth resource and exchanged.
				"VALUES (?6, ?7, ?9, (SELECT g.id ", "), ?8, 1)",
			}, live...),
			args: []any{
				token.Subject.Hash(), store.KindOAuthAccess, now.Unix(), oauthAppResource, store.KindOAuthGrant,
				token.ID, store.KindOAuthAccess, oauthAuthResource, "directory:read org:read",
			},
		},
	)

	query := squash(fake.calls[0][1].Query)

	// The subject's grant is read in the write, so neither it nor its user or agent
	// is a parameter, the write names no kind or exchanged flag but its own as a
	// literal, and it writes only the access token table.
	for _, banned := range []string{
		"grant_id = ?", "user_id = ?", "agent_id = ?", "'oauth_access'", "'oauth_grant'", "UPDATE", "DELETE",
	} {
		if strings.Contains(query, banned) {
			t.Errorf("the token's statement contains %q", banned)
		}
	}
}

// TestCreateExchangedTokenOutcomes holds how a refused write is told: a conflict
// that names the row's grant is a subject that is not acceptable
// (ErrSubjectInactive, with the conflict still in its chain); a conflict that
// names anything else, or nothing, is a defect, as for the other writes that can
// violate no constraint of the data.
func TestCreateExchangedTokenOutcomes(t *testing.T) {
	t.Parallel()

	notNull := func(column string) error {
		return store.Classify(dbError("D1_ERROR: NOT NULL constraint failed: " + column + ": SQLITE_CONSTRAINT_NOTNULL"))
	}

	t.Run("the subject is not acceptable", func(t *testing.T) {
		t.Parallel()

		err := newFake(failing(notNull("oauth_access_tokens_v3.grant_id"))).store().
			CreateExchangedToken(context.Background(), exchangedToken(t))

		if !errors.Is(err, store.ErrSubjectInactive) || !errors.Is(err, store.ErrConflict) {
			t.Errorf("error = %v, want ErrSubjectInactive with the conflict in its chain", err)
		}
	})

	t.Run("another column is a defect", func(t *testing.T) {
		t.Parallel()

		err := newFake(failing(notNull("oauth_access_tokens_v3.scope"))).store().
			CreateExchangedToken(context.Background(), exchangedToken(t))

		checkErr(t, err, defectOf(store.CodeOAuthExchangeTokenRejected))

		if errors.Is(err, store.ErrSubjectInactive) {
			t.Error("a conflict on another column was read as an inactive subject")
		}
	})

	runDefectFailures(t, 2, store.CodeOAuthExchangeTokenFailed, store.CodeOAuthExchangeTokenRejected, tokensUnavailable,
		func(s *store.Store) error {
			return passErr(s.CreateExchangedToken(context.Background(), exchangedToken(t)))
		})
}
