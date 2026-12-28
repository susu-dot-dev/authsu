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
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// Package-level names here are prefixed "token" or "exchange" to avoid collisions.

const tokensUnavailable = "tokens are temporarily unavailable"

func exchangedRow() []any {
	return row(grantOwner, grantAgent, oauthClient, oauthAppResource, "mcp:read openid", "n-1",
		int64(1_699_999_000), exchangedName, exchangedEmail, exchangedPicture, grantOrg, "member", int64(0))
}

const (
	exchangedName    = "Alice A"
	exchangedEmail   = "alice@example.com"
	exchangedPicture = "sprite:courier"
)

// grantOrg is the users.org_id of the grant's owner, which an exchange and an
// introspection report.
const grantOrg = "01900000-0000-7000-8000-0000000000b1"

// exchangedKinds are the column kinds of exchangedRow, for defectResults.
func exchangedKinds() []string {
	return []string{
		"text", "optText", "text", "text", "text", "optText", "integer", "text", "text", "text", "text",
		"text", "boolean",
	}
}

// tokensRotated is a rotation batch of n statements: the rotation's rows, an
// empty diagnosis, and changed rows for the rest.
func tokensRotated(n int, rows ...[]any) outcome {
	results := make([]store.Result, n)
	results[0] = store.Result{Changes: 0, Rows: rows}

	for i := 2; i < n; i++ {
		results[i] = store.Result{Changes: 1, Rows: nil}
	}

	return outcome{results: results, err: nil}
}

// tokensRefused is the answer to a rotation that matched nothing: n results for n statements, the diagnosis
// being the statement after the rotation, and after the rotation's event when it has one.
func tokensRefused(n int, diagnosis ...[]any) outcome {
	results := make([]store.Result, n)
	results[diagnosisAt(n)] = store.Result{Changes: 0, Rows: diagnosis}

	return outcome{results: results, err: nil}
}

// diagnosisAt is where the diagnosis sits in a rotation batch of n statements: an exchange batch is the
// only one with an event, and it follows the rotation.
func diagnosisAt(n int) int {
	if n == exchangeStatementCount {
		return 2
	}

	return 1
}

// The statements of each rotation's batch: the rotation, its diagnosis and the
// access token's four, and for an exchange the two that supersede older grants and the event.
const (
	refreshStatementCount  = 6
	exchangeStatementCount = refreshStatementCount + 3
)

// exchangeEvent is the event the exchange tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var exchangeEvent = anEvent(store.EventCodeExchange)

func exchangeTokens(seed byte) store.NewTokens {
	return store.NewTokens{
		RefreshHash: hashOf(seed), RefreshExpiresAt: now.Add(30*24*time.Hour + time.Duration(seed)*time.Second),
		AccessID: grantIDAt(int(seed) + 500), AccessHash: hashOf(seed + 1),
		AccessExpiresAt: now.Add(15*time.Minute + time.Duration(seed)*time.Second),
	}
}

// accessStatements are the four statements that follow a rotation's diagnosis.
// scope is nil for the grant's own.
func accessStatements(tokens store.NewTokens, scope any) []wantStatement {
	return []wantStatement{
		{
			fragments: []string{
				// The primary access token is replaced in place; a revocation of the old one
				// must not carry over.
				"UPDATE secrets SET hash = ?1, expires_at = ?2, revoked_at = NULL, created_at = ?3",
				"WHERE kind = ?4",
				"AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t " +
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
				"UPDATE oauth_access_tokens_v4 SET scope = COALESCE(?1, " +
					"(SELECT g.scope FROM oauth_grants_v4 g WHERE g.id = oauth_access_tokens_v4.grant_id))",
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
				"AND NOT EXISTS (SELECT 1 FROM oauth_access_tokens_v4 t " +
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
				"INSERT INTO oauth_access_tokens_v4 (id, kind, grant_id, scope, resource, exchanged) " +
					"SELECT ?1, ?2, g.id, COALESCE(?5, og.scope), og.resource, 0 " +
					"FROM secrets g JOIN oauth_grants_v4 og ON og.id = g.id",
				"WHERE g.hash = ?3 AND g.kind = ?4",
				"AND EXISTS (SELECT 1 FROM secrets x WHERE x.id = ?1 AND x.kind = ?2)",
			},
			args: []any{tokens.AccessID, store.KindOAuthAccess, tokens.RefreshHash, store.KindOAuthGrant, scope},
		},
	}
}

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
			Resource: nil, CodeLifetime: time.Minute, Resources: resourceClasses(t), Tokens: exchangeTokens(10),
			Audit: exchangeEvent,
		}},
		{name: "another client, redirect, verifier, resource, life and tokens", exchange: store.CodeExchange{
			Code:        mustAuthorizationCode(t, 2),
			ClientID:    mustClientID(t, "http://localhost:3000/client.json", oauthDevTable),
			RedirectURI: mustRedirectURI(t, "http://127.0.0.1:8123/callback"),
			Verifier:    mustVerifier(t, strings.Repeat("Zy-._~9", 18)),
			Resource:    &target, CodeLifetime: 90*time.Second + 500*time.Millisecond,
			Resources: resourceClasses(t), Tokens: exchangeTokens(20), Audit: exchangeEvent,
		}},
	}
}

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
	grantConditions := "FROM oauth_grants_v4 g " +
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
				// The grant is the presented client's, redirect URI and challenge, and live.
				"AND id IN (SELECT g.id " + grantConditions + " AND (?8 IS NULL OR g.resource = ?8))",
				// One statement reports its own outcome, with the grant's whole scope.
				"RETURNING",
				"(SELECT g.scope FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS scope",
				"(SELECT g.nonce FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS nonce",
				"(SELECT g.auth_time FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS auth_time",
				// The subject's identity columns, read in the same statement, for the ID token.
				"(SELECT u.name FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS name",
				"(SELECT u.email FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS email",
				"(SELECT " + shownColleaguePictureFragment + " FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id " +
					"WHERE g.id = secrets.id) AS picture",
				// The subject's organization, in the same statement, for the ID token's oid.
				"(SELECT u.org_id FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS org_id",
				"(SELECT u.role FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS role",
				"(SELECT EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = u.org_id AND oa.user_id = u.id) " +
					"FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS org_admin",
			},
			args: append(append([]any{}, conditions...), tokens.RefreshHash, tokens.RefreshExpiresAt.Unix()),
		},
		// Directly after the rotation, which is the write the event is about.
		exchangeEventStatement(ex.Audit, tokens),
		{
			fragments: []string{
				// The same grant and secret conditions, only the resource unjudged.
				"SELECT (?8 IS NULL OR g.resource = ?8) AS resource_ok, 1 AS scope_ok, g.resource AS resource " + grantConditions,
				"AND g.id IN (SELECT id FROM secrets WHERE " + secretConditions + ")",
			},
			args: conditions,
		},
	}, accessStatements(tokens, nil)...), supersedeStatements(tokens)...)
}

// exchangeEventStatement is the event of a code exchange: it is read from the grant the rotation wrote the new
// refresh hash to, so it matches nothing unless the code was spent.
func exchangeEventStatement(audit store.Audit, tokens store.NewTokens) wantStatement {
	return wantStatement{
		fragments: []string{
			"INSERT INTO audit_events (id, at, type, user_id, actor_agent_id, target_id, ip, user_agent, ray_id, " +
				"country, client)",
			"SELECT ?1, ?2, ?3, src.user_id, src.agent_id, src.target_id, ?4, ?5, ?6, ?7, ?8",
			"FROM (SELECT g.user_id AS user_id, g.agent_id AS agent_id, g.id AS target_id",
			"FROM oauth_grants_v4 g JOIN secrets gs ON gs.id = g.id AND gs.kind = ?10 AND gs.hash = ?9) src",
			"WHERE changes() > 0",
		},
		args: grantEventArgs(audit, store.KindOAuthGrant, tokens.RefreshHash, now),
	}
}

// grantEventArgs are the ten values of an event derived from a grant: the event's id, time, type and client
// facts, then the kind and hash of the secret that names the grant.
func grantEventArgs(a store.Audit, kind string, hash []byte, at time.Time) []any {
	args := eventArgs(a, firstEventID, at)

	return []any{
		args[0], args[1], args[2], args[9], args[10], args[11], args[12], args[13], hash, kind,
	}
}

// supersededGrants is the text the two superseding statements share.
const supersededGrants = "SELECT g.id FROM oauth_grants_v4 g " +
	"JOIN oauth_grants_v4 ng ON ng.user_id = g.user_id AND ng.client_id = g.client_id " +
	"AND g.id < ng.id " +
	"JOIN secrets ns ON ns.id = ng.id AND ns.kind = ?2 AND ns.hash = ?1 " +
	"WHERE EXISTS (SELECT 1 FROM json_each(?4) c " +
	"WHERE g.resource IN (SELECT m.value FROM json_each(c.value) m) " +
	"AND ng.resource IN (SELECT m.value FROM json_each(c.value) m))"

// supersedeStatements end the older grants and their access tokens.
func supersedeStatements(tokens store.NewTokens) []wantStatement {
	args := []any{tokens.RefreshHash, store.KindOAuthGrant, now.Unix(), resourceClassesJSON}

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
				"AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t WHERE t.grant_id IN (" + supersededGrants + "))",
			},
			args: args,
		},
	}
}

// TestExchangeCodeStatements pins the exchange batch. The PKCE value bound is the
// verifier's challenge, never the verifier.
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
			Name: exchangedName, Email: exchangedEmail, Picture: exchangedPicture, OrgID: grantOrg, Role: "member",
		}},
		{name: "a grant with none", row: with(exchangedRow(), 5, nil), want: store.Exchanged{
			UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
			Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: nil, AuthTime: time.Unix(1_699_999_000, 0),
			Name: exchangedName, Email: exchangedEmail, Picture: exchangedPicture, OrgID: grantOrg, Role: "member",
		}},
		{name: "an empty picture is kept as it is", row: with(exchangedRow(), 9, ""), want: store.Exchanged{
			UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
			Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: &nonce,
			AuthTime: time.Unix(1_699_999_000, 0), Name: exchangedName, Email: exchangedEmail, Picture: "",
			OrgID: grantOrg, Role: "member",
		}},
		{name: "another organization", row: with(exchangedRow(), 10, "org-2"), want: store.Exchanged{
			UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
			Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: &nonce,
			AuthTime: time.Unix(1_699_999_000, 0),
			Name:     exchangedName, Email: exchangedEmail, Picture: exchangedPicture, OrgID: "org-2", Role: "member",
		}},
		{name: "platform and organization administrator", row: with(with(exchangedRow(), 11, "admin"), 12, int64(1)),
			want: store.Exchanged{
				UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
				Resource: oauthAppResource, Scope: "mcp:read openid", Nonce: &nonce,
				AuthTime: time.Unix(1_699_999_000, 0),
				Name:     exchangedName, Email: exchangedEmail, Picture: exchangedPicture, OrgID: grantOrg,
				Role: "admin", OrgAdmin: true,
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

// TestRotationOutcomes holds how a rotation that matched nothing is reported. The
// resource is reported before the scope, and a diagnosis in which everything
// holds is still ErrInvalidGrant.
func TestRotationOutcomes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		diagnosis [][]any
		want      error
	}{
		{name: "no live grant of the client", diagnosis: nil, want: store.ErrInvalidGrant},
		{name: "the resource is not the grant's", diagnosis: [][]any{row(int64(0), int64(1), oauthAppResource)},
			want: store.ErrInvalidTarget},
		{name: "the scope is not within the grant's", diagnosis: [][]any{row(int64(1), int64(0), oauthAppResource)},
			want: store.ErrInvalidScope},
		{name: "the resource before the scope", diagnosis: [][]any{row(int64(0), int64(0), oauthAppResource)},
			want: store.ErrInvalidTarget},
		{name: "nothing wrong the diagnosis can see", diagnosis: [][]any{row(int64(1), int64(1), oauthAppResource)},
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

// TestRotationTargetRefusalNamesBothResources: an ErrInvalidTarget carries the resource the request named
// and the one the grant holds, which is all the log has to go on, and still is an ErrInvalidTarget.
func TestRotationTargetRefusalNamesBothResources(t *testing.T) {
	t.Parallel()

	const granted = "https://app.susu.dev/mcp"

	for name, call := range rotationCalls(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(tokensRefused(call.statements, row(int64(0), int64(1), granted)))

			_, err := call.call(fake.store())

			mismatch, ok := errors.AsType[store.TargetMismatchError](err)
			if !ok || !errors.Is(err, store.ErrInvalidTarget) {
				t.Fatalf("error = %v, want a TargetMismatchError that is ErrInvalidTarget", err)
			}

			if mismatch.Granted != granted {
				t.Errorf("granted = %q, want %q", mismatch.Granted, granted)
			}

			for _, want := range []string{mismatch.Requested, granted} {
				if !strings.Contains(err.Error(), fmt.Sprintf("%q", want)) {
					t.Errorf("error %q does not name %q", err, want)
				}
			}
		})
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

		for defect, rows := range defectResults(row(int64(1), int64(1), oauthAppResource), "boolean", "boolean", "text") {
			t.Run(name+"/diagnosis/"+defect, func(t *testing.T) {
				t.Parallel()

				fake := newFake(tokensRefused(call.statements, rows...))

				_, err := call.call(fake.store())

				checkErr(t, err, defectOf(call.rejected))
			})
		}
	}
}

// TestExchangeCodeFailures: a rotation writes nothing the data could collide
// with, so a conflict is a defect.
func TestExchangeCodeFailures(t *testing.T) {
	t.Parallel()

	runDefectFailures(t, exchangeStatementCount, store.CodeOAuthExchangeFailed, store.CodeOAuthExchangeRejected,
		tokensUnavailable, func(s *store.Store) error {
			return lastErr(s.ExchangeCode(context.Background(), exchangeCases(t)[0].exchange, now))
		})
}

type refreshCase struct {
	name     string
	exchange store.RefreshExchange

	names string
	scope any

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

// TestRefreshStatements pins the refresh batch.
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
			grantConditions := "FROM oauth_grants_v4 g " +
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
						"COALESCE(?7, (SELECT g.scope FROM oauth_grants_v4 g WHERE g.id = secrets.id)) AS scope",
						"(SELECT g.nonce FROM oauth_grants_v4 g WHERE g.id = secrets.id) AS nonce",
						"(SELECT u.org_id FROM oauth_grants_v4 g JOIN users u ON u.id = g.user_id WHERE g.id = secrets.id) AS org_id",
					},
					args: append(append([]any{}, conditions...), test.scope, tokens.RefreshHash, tokens.RefreshExpiresAt.Unix()),
				},
				{
					fragments: []string{
						"SELECT (?6 IS NULL OR g.resource = ?6) AS resource_ok, " + within +
							" AS scope_ok, g.resource AS resource " + grantConditions,
						"AND g.id IN (SELECT id FROM secrets WHERE " + secretConditions + ")",
					},
					args: conditions,
				},
			}, accessStatements(tokens, test.scope)...)

			checkBatch(t, fake, want...)
		})
	}
}

func TestRefreshFailures(t *testing.T) {
	t.Parallel()

	runDefectFailures(t, refreshStatementCount, store.CodeOAuthRefreshFailed, store.CodeOAuthRefreshRejected,
		tokensUnavailable, func(s *store.Store) error {
			return lastErr(s.Refresh(context.Background(), refreshCases(t)[0].exchange, now))
		})
}

// TestRotationQueryGuards holds that a rotation replaces the hash and keeps no
// second row for the old token (docs/secrets_design.md), and that the diagnosis
// statements only read.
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
			// A supersession only revokes: it deletes nothing, inserts nothing and never
			// writes the agent.
			name:    "the supersession only revokes grants and their access tokens",
			queries: []string{"supersedeGrantQuery", "supersedeAccessQuery"},
			prefix:  "UPDATE secrets SET revoked_at = ?3 WHERE (revoked_at IS NULL OR revoked_at > ?3) AND id IN (",
			mustContain: []string{
				"g.id < ng.id", "ng.user_id = g.user_id", "ng.client_id = g.client_id",
				"g.resource IN (SELECT m.value FROM json_each(c.value) m)",
				"ng.resource IN (SELECT m.value FROM json_each(c.value) m)",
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

func introspectRow() []any {
	return row(grantOwner, grantAgent, oauthClient, oauthAppResource, "mcp:read openid", `["mcp:read"]`,
		`["pages:read","mcp:read"]`, int64(1_700_000_000), int64(1_700_000_900), grantOrg, "member", int64(0))
}

func TestIntrospectAccessToken(t *testing.T) {
	t.Parallel()

	token := mustAccessToken(t, 3)

	fake := newFake(returning(introspectRow()))

	got, found, err := fake.store().IntrospectAccessToken(context.Background(), token, appIdentifiers(t), now)
	checkErr(t, err, nil)

	want := store.ActiveAccessToken{
		UserID: grantOwner, AgentID: grantAgent, ClientID: oauthClient,
		Resource: oauthAppResource, Scope: "mcp:read openid", AgentScopes: `["mcp:read"]`,
		AgentAppScopes: appScopesNamed("pages:read", "mcp:read"),
		IssuedAt:       time.Unix(1_700_000_000, 0), ExpiresAt: time.Unix(1_700_000_900, 0), OrgID: grantOrg,
		Role: "member", OrgAdmin: false,
	}

	if !found || !reflect.DeepEqual(got, want) {
		t.Errorf("token = %+v, %v; want %+v", got, found, want)
	}

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			// The access token's secret, its own row on the id and the kind together,
			// the grant, the grant's secret, the account and the agent: one read.
			"FROM secrets s JOIN oauth_access_tokens_v4 t ON t.id = s.id AND t.kind = s.kind",
			"JOIN oauth_grants_v4 g ON g.id = t.grant_id",
			"JOIN secrets gs ON gs.id = g.id AND gs.kind = g.kind",
			"JOIN users u ON u.id = g.user_id",
			"LEFT JOIN agents a ON a.id = g.agent_id",
			// The hash is of an access token's secret, which is active now.
			"WHERE s.hash = ?1 AND s.kind = ?2",
			"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
			// The grant's secret is active too, so revoking a grant ends its token.
			"AND gs.kind = ?5 AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
			// The TOKEN's own resource is compared, never its grant's, which an exchanged
			// token's is not.
			"AND u.revoked_at IS NULL AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL)) " +
				"AND t.resource IN (SELECT j.value FROM json_each(?4) j)",
			// The resource reported is the token's, and the scope list of the agent that
			// holds the grant is read in the same statement, as stored now.
			"t.resource AS resource", "t.scope AS scope, a.scopes AS agent_scopes",
			// and so is its list of the app's scopes, which bounds the app's names.
			"a.app_scopes AS agent_app_scopes",
		},
		args: []any{token.Hash(), store.KindOAuthAccess, now.Unix(), appIdentifiersJSON, store.KindOAuthGrant},
	})

	if strings.Contains(squash(fake.calls[0][0].Query), "s.hash AS") {
		t.Error("introspection selects the token's hash")
	}

	if strings.Contains(squash(fake.calls[0][0].Query), "g.resource") {
		t.Error("introspection compares or reads the grant's resource, not the token's")
	}
}

func TestIntrospectAccessTokenOutcomes(t *testing.T) {
	t.Parallel()

	call := func(fake *fakeExec) (store.ActiveAccessToken, bool, error) {
		return fake.store().IntrospectAccessToken(context.Background(), mustAccessToken(t, 3), appIdentifiers(t), now)
	}

	t.Run("no row", func(t *testing.T) {
		t.Parallel()

		got, found, err := call(newFake(returning()))
		if err != nil || found || !reflect.DeepEqual(got, store.ActiveAccessToken{}) {
			t.Errorf("got %+v, %v, %v; want the zero token, not found, no error", got, found, err)
		}
	})

	kinds := []string{
		"text", "optText", "text", "text", "text", "optText", "optText", "integer", "integer", "text",
		"text", "boolean",
	}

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

// TestIntrospectAccessTokenOfAGrantTheUserHolds: NULL agent columns are the user
// acting alone, not a defect.
func TestIntrospectAccessTokenOfAGrantTheUserHolds(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(with(with(with(introspectRow(), 1, nil), 5, nil), 6, nil)))

	token, target := mustAccessToken(t, 3), appIdentifiers(t)
	got, found, err := fake.store().IntrospectAccessToken(context.Background(), token, target, now)
	checkErr(t, err, nil)

	if !found || got.AgentID != "" || got.AgentScopes != "" || got.UserID != grantOwner ||
		len(got.AgentAppScopes.Claim()) != 0 {
		t.Errorf("token = %+v, %v; want no agent id and no agent scopes", got, found)
	}
}

func TestIntrospectAccessTokenFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeOAuthIntrospectFailed, store.CodeOAuthIntrospectRejected, tokensUnavailable,
		func(s *store.Store) error {
			return lastErr2(s.IntrospectAccessToken(context.Background(), mustAccessToken(t, 3), appIdentifiers(t), now))
		})
}

// resolveGrantRow is the row of a grant an agent holds.
func resolveGrantRow() []any {
	return row("access-1", grantOwner, "member", int64(1_700_000_900), "org-1", grantAgent, `["agent:read"]`,
		"openid profile agent:read", nil, int64(0), int64(0))
}

// userHeldGrantRow is resolveGrantRow for a grant the user holds.
func userHeldGrantRow() []any {
	return with(with(with(with(resolveGrantRow(), 5, nil), 6, nil), 8, nil), 9, int64(1))
}

// TestResolveGrant holds that each liveness condition fails the read alone and
// that only the Auth resource resolves.
func TestResolveGrant(t *testing.T) {
	t.Parallel()

	token := mustAccessToken(t, 3)
	login := authIdentifiers(t)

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
			"FROM secrets s JOIN oauth_access_tokens_v4 t ON t.id = s.id AND t.kind = s.kind",
			"JOIN oauth_grants_v4 g ON g.id = t.grant_id",
			"JOIN secrets gs ON gs.id = g.id AND gs.kind = g.kind",
			"JOIN users u ON u.id = g.user_id",
			"LEFT JOIN agents a ON a.id = g.agent_id",
			// The hash is of an access token's secret, which is active now, and so is
			// the grant's.
			"WHERE s.hash = ?1 AND s.kind = ?2",
			"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
			"AND gs.kind = ?5 AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
			// The TOKEN's own resource must be an identifier of the Auth resource: a token of
			// another resource, the App resource's included, has no row.
			"AND u.revoked_at IS NULL AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL)) " +
				"AND t.resource IN (SELECT j.value FROM json_each(?4) j)",
		},
		args: []any{
			token.Hash(), store.KindOAuthAccess, now.Unix(), `["` + oauthAuthResource + `","` + oauthAuthMCP + `"]`,
			store.KindOAuthGrant,
		},
	})

	if strings.Contains(squash(fake.calls[0][0].Query), "s.hash AS") {
		t.Error("resolution selects the token's hash")
	}

	if strings.Contains(squash(fake.calls[0][0].Query), "g.resource") {
		t.Error("resolution compares the grant's resource, not the token's")
	}
}

// TestTheReadsAndTheWriteOfAnAccessTokenShareOneLiveness holds that the reads and
// the exchange write cannot drift: each statement is its own select list plus
// liveAccessTokenConditions plus its own audience condition.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestTheReadsAndTheWriteOfAnAccessTokenShareOneLiveness(t *testing.T) {
	t.Parallel()

	// Introspection and the exchange's subject take any identifier of the resource;
	// resolution at authsu's own API takes exactly one.
	const anyOfAudience = " AND t.resource IN (SELECT j.value FROM json_each(?4) j)"

	queries := packageQueries(t)
	// The shared text follows the select list, up to the audience condition.
	_, whole, found := strings.Cut(squash(queries["introspectQuery"]), " FROM secrets s ")
	if !found {
		t.Fatal("introspectQuery has no FROM secrets s")
	}

	live, ok := strings.CutSuffix("FROM secrets s "+whole, anyOfAudience)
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
				"s.created_at AS issued_at, s.expires_at AS expires_at, u.org_id AS org_id, u.role AS role, " +
				"EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = u.org_id AND oa.user_id = u.id) AS org_admin",
			anyOfAudience},
		{"resolution", "resolveAPIAccessTokenQuery",
			"SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id, " +
				"g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope, a.sandbox_id AS sandbox_id, " +
				"(g.held_by = 'user') AS held_by_user, " +
				"EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = u.org_id AND oa.user_id = u.id) AS org_admin",
			anyOfAudience},
		// UserInfo's read has no condition on the resource.
		{"the read of any resource", "resolveAccessTokenQuery",
			"SELECT s.id AS id, g.user_id AS user_id, u.role AS role, s.expires_at AS expires_at, u.org_id AS org_id, " +
				"g.agent_id AS agent_id, a.scopes AS agent_scopes, t.scope AS scope, a.sandbox_id AS sandbox_id, " +
				"(g.held_by = 'user') AS held_by_user, " +
				"EXISTS (SELECT 1 FROM org_admins oa WHERE oa.org_id = u.org_id AND oa.user_id = u.id) AS org_admin",
			" AND (?4 IS NULL OR t.resource = ?4)"},
	}

	source, err := os.ReadFile("oauth_tokens.go")
	if err != nil {
		t.Fatalf("read the source: %v", err)
	}

	// The token exchange's write reads the shared conditions once; the source names
	// the constant in all four statements.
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
		return fake.store().ResolveAPIAccessToken(context.Background(), mustAccessToken(t, 3), authIdentifiers(t), now)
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

	kinds := []string{
		"text", "text", "text", "integer", "text", "optText", "optText", "text", "optText", "boolean", "boolean",
	}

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

	fake := newFake(returning(userHeldGrantRow()))

	token := mustAccessToken(t, 3)
	got, found, err := fake.store().ResolveAPIAccessToken(context.Background(), token, authIdentifiers(t), now)
	checkErr(t, err, nil)

	want := store.ActiveOAuthAccess{
		ID: "access-1", UserID: grantOwner, Role: "member", ExpiresAt: time.Unix(1_700_000_900, 0), OrgID: "org-1",
		AgentID: "", AgentScopes: "", Scope: "openid profile agent:read", HeldByUser: true,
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
			"FROM secrets s JOIN oauth_access_tokens_v4 t ON t.id = s.id AND t.kind = s.kind",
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

		got, found, err := call(newFake(returning(userHeldGrantRow())))
		if err != nil || !found || got.AgentID != "" || got.AgentScopes != "" || got.SandboxID != "" || !got.HeldByUser {
			t.Errorf("got %+v, %v, %v; want a grant with no agent, held by the user", got, found, err)
		}
	})

	kinds := []string{
		"text", "text", "text", "integer", "text", "optText", "optText", "text", "optText", "boolean", "boolean",
	}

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
			return lastErr2(s.ResolveAPIAccessToken(context.Background(), mustAccessToken(t, 3), authIdentifiers(t), now))
		})
}

// tokenRevokeEvent is the event the token revoke tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var tokenRevokeEvent = anEvent(store.EventTokenRevoke)

// revokeTokenCase is one of the two ways to revoke a token and the batch it runs.
type revokeTokenCase struct {
	name       string
	statements []wantStatement
	call       func(*store.Store) error
}

func revokeTokenCases(t *testing.T) []revokeTokenCase {
	t.Helper()

	client := mustClientID(t, oauthClient, oauthTable)

	return []revokeTokenCase{revokeRefreshCase(t, client), revokeAccessCase(t, client)}
}

func revokeRefreshCase(t *testing.T, client input.ClientID) revokeTokenCase {
	t.Helper()

	refresh := mustRefreshToken(t, 4)

	return revokeTokenCase{
		name: "a refresh token",
		call: func(s *store.Store) error {
			return s.RevokeRefreshToken(context.Background(), refresh, client, now, tokenRevokeEvent)
		},
		statements: []wantStatement{
			{
				fragments: []string{
					"UPDATE secrets SET revoked_at = ?1",
					// The grant's secret, by the refresh token's hash, for the client's grant.
					"WHERE hash = ?2 AND kind = ?3",
					// A due revocation keeps its time; a later one is brought forward.
					"AND (revoked_at IS NULL OR revoked_at > ?1)",
					"AND id IN (SELECT g.id FROM oauth_grants_v4 g WHERE g.client_id = ?4)",
				},
				args: []any{now.Unix(), refresh.Hash(), store.KindOAuthGrant, oauthClient},
			},
			{
				fragments: []string{
					"INSERT INTO audit_events (id, at, type, user_id, actor_agent_id, target_id, ip, user_agent, " +
						"ray_id, country, client)",
					// The account and the grant are the grant's, found by the refresh token's hash.
					"SELECT ?1, ?2, ?3, src.user_id, src.agent_id, src.target_id, ?4, ?5, ?6, ?7, ?8",
					"FROM (SELECT g.user_id AS user_id, g.agent_id AS agent_id, g.id AS target_id",
					"FROM oauth_grants_v4 g JOIN secrets gs ON gs.id = g.id AND gs.kind = ?10 AND gs.hash = ?9) src",
					"WHERE changes() > 0",
				},
				args: grantEventArgs(tokenRevokeEvent, store.KindOAuthGrant, refresh.Hash(), now),
			},
			{
				fragments: []string{
					"UPDATE secrets SET revoked_at = ?1",
					"WHERE (revoked_at IS NULL OR revoked_at > ?1)",
					// The grant's access token, under the same hash and client.
					"AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id " +
						"JOIN secrets gs ON gs.id = g.id AND gs.kind = ?4 WHERE gs.hash = ?2 AND g.client_id = ?3)",
				},
				args: []any{now.Unix(), refresh.Hash(), oauthClient, store.KindOAuthGrant},
			},
		},
	}
}

func revokeAccessCase(t *testing.T, client input.ClientID) revokeTokenCase {
	t.Helper()

	access := mustAccessToken(t, 5)

	return revokeTokenCase{
		name: "an access token",
		call: func(s *store.Store) error {
			return s.RevokeAccessToken(context.Background(), access, client, now, tokenRevokeEvent)
		},
		statements: []wantStatement{
			{
				fragments: []string{
					"UPDATE secrets SET revoked_at = ?1",
					// The access token's own secret only, for the client's grant.
					"WHERE hash = ?2 AND kind = ?3",
					"AND (revoked_at IS NULL OR revoked_at > ?1)",
					"AND id IN (SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id " +
						"WHERE g.client_id = ?4)",
				},
				args: []any{now.Unix(), access.Hash(), store.KindOAuthAccess, oauthClient},
			},
			{
				fragments: []string{
					"INSERT INTO audit_events (id, at, type, user_id, actor_agent_id, target_id, ip, user_agent, " +
						"ray_id, country, client)",
					// The target is the access token itself; the account is its grant's.
					"SELECT ?1, ?2, ?3, src.user_id, src.agent_id, src.target_id, ?4, ?5, ?6, ?7, ?8",
					"FROM (SELECT g.user_id AS user_id, g.agent_id AS agent_id, t.id AS target_id",
					"FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id",
					"JOIN secrets ts ON ts.id = t.id AND ts.kind = ?10 AND ts.hash = ?9) src",
					"WHERE changes() > 0",
				},
				args: grantEventArgs(tokenRevokeEvent, store.KindOAuthAccess, access.Hash(), now),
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
	login := authIdentifiers(t)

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
		Subject: mustAccessToken(t, 3), SubjectResource: appIdentifiers(t), Resource: mustAuthResourceID(t),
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
		"FROM secrets s JOIN oauth_access_tokens_v4 t ON t.id = s.id AND t.kind = s.kind",
		"JOIN oauth_grants_v4 g ON g.id = t.grant_id",
		"JOIN secrets gs ON gs.id = g.id AND gs.kind = g.kind",
		"JOIN users u ON u.id = g.user_id",
		"LEFT JOIN agents a ON a.id = g.agent_id",
		"WHERE s.hash = ?1 AND s.kind = ?2",
		"AND (s.revoked_at IS NULL OR s.revoked_at > ?3) AND s.expires_at > ?3",
		"AND gs.kind = ?5 AND (gs.revoked_at IS NULL OR gs.revoked_at > ?3) AND gs.expires_at > ?3",
		"AND u.revoked_at IS NULL AND (g.agent_id IS NULL OR (a.revoked_at IS NULL AND a.sandbox_id IS NULL))",
		// The subject: for the app resource, by its own row, and the grant's primary
		// token and not an exchanged one.
		"AND t.resource IN (SELECT j.value FROM json_each(?4) j) AND t.exchanged = 0",
	}

	checkBatch(t, fake,
		wantStatement{
			fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
			args:      []any{token.ID, store.KindOAuthAccess, token.Hash, token.ExpiresAt.Unix(), now.Unix()},
		},
		wantStatement{
			fragments: append([]string{
				"INSERT INTO oauth_access_tokens_v4 (id, kind, scope, grant_id, resource, exchanged)",
				// The row is the exchange's: its scope, the Auth resource and exchanged.
				"VALUES (?6, ?7, ?9, (SELECT g.id ", "), ?8, 1)",
			}, live...),
			args: []any{
				token.Subject.Hash(), store.KindOAuthAccess, now.Unix(), appIdentifiersJSON, store.KindOAuthGrant,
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

		err := newFake(failing(notNull("oauth_access_tokens_v4.grant_id"))).store().
			CreateExchangedToken(context.Background(), exchangedToken(t))

		if !errors.Is(err, store.ErrSubjectInactive) || !errors.Is(err, store.ErrConflict) {
			t.Errorf("error = %v, want ErrSubjectInactive with the conflict in its chain", err)
		}
	})

	t.Run("another column is a defect", func(t *testing.T) {
		t.Parallel()

		err := newFake(failing(notNull("oauth_access_tokens_v4.scope"))).store().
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
