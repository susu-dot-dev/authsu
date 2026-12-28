//nolint:goconst // table-driven tests repeat case names and inputs on purpose; a constant per row would hide the table
package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	agentLabelsColumn = "(SELECT json_group_array(label) FROM (SELECT label FROM agent_labels " +
		"WHERE agent_id = agents.id ORDER BY label)) AS labels"

	agentsUnavailable = "agents are temporarily unavailable"
	agentOwner        = "user-1"
	agentTarget       = "01900000-0000-7000-8000-000000000042"

	agentSandbox      = "01900000-0000-7000-8000-0000000005a1"
	agentOtherSandbox = "01900000-0000-7000-8000-0000000005a2"
	agentCursorID     = "01900000-0000-7000-8000-000000000050"

	// agentLargestID is the greatest id an agent can have in the database's text order.
	agentLargestID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
)

func agentIDAt(n int) string { return fmt.Sprintf("01900000-0000-7000-8000-%012d", n) }

func agentRowAt(n int) []any {
	return row(agentIDAt(n), "agent "+strconv.Itoa(n), `["default:agent"]`, nil, int64(1_700_000_000+n), "[]", nil,
		"", "[]", "user-"+strconv.Itoa(n))
}

func agentRow() []any {
	return row(agentTarget, "build bot", `["default:agent"]`, nil, int64(1_700_000_000), "[]", nil,
		"", "[]", agentOwner)
}

func agentRevokedRow() []any { return with(agentRow(), 3, int64(1_700_000_100)) }

func mustAgentName(tb testing.TB, raw string) input.AgentName {
	tb.Helper()

	name, err := input.ParseAgentName(raw)
	if err != nil {
		tb.Fatalf("parse agent name %q: %v", raw, err)
	}

	return name
}

func mustAgentSandboxID(tb testing.TB, raw string) input.SandboxID {
	tb.Helper()

	id, err := input.ParseSandboxID(raw)
	if err != nil {
		tb.Fatalf("parse sandbox id %q: %v", raw, err)
	}

	return id
}

func mustAgentID(tb testing.TB) input.ID {
	tb.Helper()

	id, err := input.ParseID(agentTarget)
	if err != nil {
		tb.Fatalf("parse id %q: %v", agentTarget, err)
	}

	return id
}

func mustAgentCursor(tb testing.TB, values ...string) input.Cursor {
	tb.Helper()

	cursor, err := input.ParseCursor(values)
	if err != nil {
		tb.Fatalf("parse cursor %q: %v", values, err)
	}

	return cursor
}

func mustAgentFilter(tb testing.TB, values ...string) store.AgentFilter {
	tb.Helper()

	filter, err := input.ParseLabelFilter(values)
	if err != nil {
		tb.Fatalf("parse label filter %q: %v", values, err)
	}

	return store.AgentFilter{Label: filter, Sandbox: input.SandboxFilter{}}
}

func mustAgentSandboxFilter(tb testing.TB, values ...string) store.AgentFilter {
	tb.Helper()

	filter, err := input.ParseSandboxFilter(values)
	if err != nil {
		tb.Fatalf("parse sandbox filter %q: %v", values, err)
	}

	return store.AgentFilter{Label: input.LabelFilter{}, Sandbox: filter}
}

func mustAgentLabelPatch(tb testing.TB, add, remove []string) input.LabelPatch {
	tb.Helper()

	patch, err := input.ParseLabelPatch(add, remove)
	if err != nil {
		tb.Fatalf("parse label patch %q %q: %v", add, remove, err)
	}

	return patch
}

func mustAgentLabelSet(tb testing.TB, labels ...string) input.LabelSet {
	tb.Helper()

	set, err := input.ParseLabelSet(labels)
	if err != nil {
		tb.Fatalf("parse label set %q: %v", labels, err)
	}

	return set
}

func mustAgentLimit(tb testing.TB, values ...string) input.PageLimit {
	tb.Helper()

	limit, err := input.ParsePageLimit(values)
	if err != nil {
		tb.Fatalf("parse limit %q: %v", values, err)
	}

	return limit
}

// agentCreateEvent is the event the create tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var agentCreateEvent = anEvent(store.EventAgentCreate)

// agentRevokeEvent is the event the revoke tests give and expect back.
//
//nolint:gochecknoglobals // a fixed event shared by the table tests
var agentRevokeEvent = anEvent(store.EventAgentRevoke)

// agentRevoked is the batch's four results: the first write, its event, the revoke that returns the agent, and
// the keys. first is how many rows the first write changed; the event follows it.
func agentRevoked(first, keys int64, rows ...[]any) outcome {
	return outcome{results: []store.Result{
		{Changes: first, Rows: nil}, {Changes: min(first, 1), Rows: nil}, {Changes: 0, Rows: rows},
		{Changes: keys, Rows: nil},
	}, err: nil}
}

func agentWriteFailures(statements int, failed, rejected string) []failure {
	failures := infraFailures(statements, failed, rejected, agentsUnavailable)

	for i := range failures {
		if failures[i].conflict {
			failures[i].conflict = false
			failures[i].want = wantErr{kind: apierr.Internal, code: rejected, description: internalDescription}
		}
	}

	return failures
}

type agentOp struct {
	name     string
	rejected string

	one bool

	outcome func(rows ...[]any) outcome

	call func(*store.Store) ([]store.Agent, error)
}

func agentReadOps(t *testing.T) []agentOp {
	t.Helper()

	ctx := context.Background()
	id := mustAgentID(t)
	name := mustAgentName(t, "renamed")
	limit := mustAgentLimit(t)
	cursor := mustAgentCursor(t)

	single := func(agent store.Agent, err error) ([]store.Agent, error) { return []store.Agent{agent}, err }

	return []agentOp{
		{
			name: "list", rejected: store.CodeAgentListRejected, one: false, outcome: returning,
			call: func(s *store.Store) ([]store.Agent, error) {
				page, err := s.ListAgents(ctx, store.OwnAgents(agentOwner), cursor, limit, mustAgentFilter(t))

				return page.Agents, passErr(err)
			},
		},
		{
			name: "get", rejected: store.CodeAgentLookupRejected, one: true, outcome: returning,
			call: func(s *store.Store) ([]store.Agent, error) {
				return single(s.GetAgent(ctx, store.OwnAgents(agentOwner), id))
			},
		},
		{
			name: "patch", rejected: store.CodeAgentUpdateRejected, one: true,

			outcome: func(rows ...[]any) outcome { return patchRead(1, rows...) },
			call: func(s *store.Store) ([]store.Agent, error) {
				patched, err := s.PatchAgent(ctx, agentOwner, id, store.AgentPatch{
					Name: &name, Labels: mustAgentLabelPatch(t, nil, nil), MaxLabels: input.MaxLabelsPerAgent,
				}, now, anEvent(store.EventAgentUpdate))

				return single(patched, err)
			},
		},
		{
			name: "revoke", rejected: store.CodeAgentRevokeRejected, one: true,
			outcome: func(rows ...[]any) outcome { return agentRevoked(1, 0, rows...) },
			call: func(s *store.Store) ([]store.Agent, error) {
				return single(s.RevokeAgent(ctx, agentOwner, id, now, agentRevokeEvent))
			},
		},
	}
}

type agentDecodingCase struct {
	name string
	row  []any
	want store.Agent
}

func agentDecodingCases() []agentDecodingCase {
	return slices.Concat(agentDecodingBaseCases(), agentDecodingProfileCases(), agentDecodingAppScopeCases())
}

// The column is read leniently, failing closed: a damaged value, an unowned name or a repeat
// never widens what the agent has. The expected value is built from names, not the reader.
func agentDecodingAppScopeCases() []agentDecodingCase {
	cases := []struct {
		name   string
		stored string
		want   []string
	}{
		{"every app scope", `["pages:read","pages:write","pages:share","pages:policy","mcp:read","mcp:write"]`,
			[]string{"pages:read", "pages:write", "pages:share", "pages:policy", "mcp:read", "mcp:write"}},
		{"one app scope", `["mcp:read"]`, []string{"mcp:read"}},
		{"stored out of order is read in the table's order", `["mcp:write","pages:read"]`,
			[]string{"pages:read", "mcp:write"}},
		{"a repeat is kept once", `["pages:read","pages:read"]`, []string{"pages:read"}},
		{"an authsu scope is dropped", `["pages:read","agent:read"]`, []string{"pages:read"}},
		{"a bundle is dropped", `["default:agent","mcp:read"]`, []string{"mcp:read"}},
		{"an OpenID Connect scope is dropped", `["profile","email","pages:write"]`, []string{"pages:write"}},
		{"an unknown name is dropped", `["pages:read","nope:read"]`, []string{"pages:read"}},
		{"a name in another case is dropped", `["Pages:Read"]`, []string{}},
		{"a name with whitespace is dropped", `[" pages:read"]`, []string{}},
		{"the empty list", `[]`, []string{}},
		{"null", `null`, []string{}},
		{"empty text", ``, []string{}},
		{"an object", `{"pages:read":true}`, []string{}},
		{"a string", `"pages:read"`, []string{}},
		{"mixed types", `["pages:read",1]`, []string{}},
		{"truncated", `["pages:read"`, []string{}},
		{"the text of a list that is not JSON", `pages:read`, []string{}},
	}

	out := make([]agentDecodingCase, len(cases))

	for i, c := range cases {
		want := store.Agent{
			ID: agentTarget, Picture: "", Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil,
			CreatedAt: 1_700_000_000, Labels: []string{}, AppScopes: appScopesNamed(c.want...),
		}

		out[i] = agentDecodingCase{name: "app_scopes " + c.name, row: with(agentRow(), 8, c.stored), want: want}
	}

	return out
}

func appScopesNamed(names ...string) audience.AppScopes {
	encoded, err := json.Marshal(names)
	if err != nil {
		panic(err)
	}

	return audience.ReadAppScopes(string(encoded))
}

func agentDecodingProfileCases() []agentDecodingCase {
	return []agentDecodingCase{
		{name: "a picture is kept as the text the database gave", row: with(agentRow(), 7, "sprite:cat"),
			want: store.Agent{
				ID: agentTarget, Picture: "sprite:cat", Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil,
				CreatedAt: 1_700_000_000, Labels: []string{},
			}},
		{name: "a monogram picture is kept as stored", row: with(agentRow(), 7, "monogram:cobalt:AI"),
			want: store.Agent{
				ID: agentTarget, Picture: "monogram:cobalt:AI", Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil,
				CreatedAt: 1_700_000_000, Labels: []string{},
			}},
	}
}

func agentDecodingBaseCases() []agentDecodingCase {
	revokedAt := int64(1_700_000_100)

	return []agentDecodingCase{
		{name: "an active agent", row: agentRow(), want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
			Labels: []string{},
		}},
		{name: "a revoked agent", row: agentRevokedRow(), want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: &revokedAt, CreatedAt: 1_700_000_000,
			Labels: []string{},
		}},
		{name: "a multibyte name is kept as is", row: with(agentRow(), 1, "ビルド・ボット 🤖"), want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "ビルド・ボット 🤖", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
			Labels: []string{},
		}},
		{name: "one label", row: with(agentRow(), 5, `["prod"]`), want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
			Labels: []string{"prod"},
		}},
		{name: "labels are kept in the order the database gave them",
			row: with(agentRow(), 5, `["a","b.c","d-e","f_g","0"]`), want: store.Agent{
				ID: agentTarget, Picture: "",
				Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
				Labels: []string{"a", "b.c", "d-e", "f_g", "0"},
			}},
		{name: "labels with whitespace in the JSON", row: with(agentRow(), 5, ` [ "a" , "b" ] `), want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
			Labels: []string{"a", "b"},
		}},
		{name: "an agent in a sandbox", row: with(agentRow(), 6, agentSandbox), want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
			Labels: []string{}, SandboxID: new(agentSandbox),
		}},
		{name: "a revoked agent in a sandbox, with labels",
			row: with(with(agentRevokedRow(), 6, agentSandbox), 5, `["a"]`), want: store.Agent{
				ID: agentTarget, Picture: "",
				Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: &revokedAt, CreatedAt: 1_700_000_000,
				Labels: []string{"a"}, SandboxID: new(agentSandbox),
			}},
	}
}

func TestAgentDecoding(t *testing.T) {
	t.Parallel()

	for _, op := range agentReadOps(t) {
		for _, test := range agentDecodingCases() {
			test.want.UserID = agentOwner

			t.Run(op.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(op.outcome(test.row))

				got, err := op.call(fake.store())
				checkErr(t, err, nil)

				if !reflect.DeepEqual(got, []store.Agent{test.want}) {
					t.Errorf("agents = %+v (labels %#v), want %+v (labels %#v)", got, got[0].Labels, test.want, test.want.Labels)
				}
			})
		}
	}
}

// A lookup must not read a broken row as an absent one.
func TestAgentDefects(t *testing.T) {
	t.Parallel()

	for _, op := range agentReadOps(t) {
		for _, test := range agentDefectCases() {
			t.Run(op.name+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				fake := newFake(op.outcome(test.row))

				got, err := op.call(fake.store())

				checkErr(t, err, defectOf(op.rejected))

				if len(got) > 0 && got[0].ID != "" {
					t.Errorf("a defective row returned %+v", got)
				}
			})
		}
	}
}

type agentDefectCase struct {
	name string
	row  []any
}

func agentDefectCases() []agentDefectCase {
	return []agentDefectCase{
		{name: "profile is NULL", row: with(agentRow(), 7, nil)},
		{name: "profile is an integer", row: with(agentRow(), 7, int64(1))},
		{name: "profile is a blob", row: with(agentRow(), 7, []byte("{}"))},
		{name: "profile is missing", row: agentRow()[:7]},
		{name: "app_scopes is NULL", row: with(agentRow(), 8, nil)},
		{name: "app_scopes is an integer", row: with(agentRow(), 8, int64(1))},
		{name: "app_scopes is a blob", row: with(agentRow(), 8, []byte("[]"))},
		{name: "app_scopes is missing", row: agentRow()[:8]},
		{name: "owner is NULL", row: with(agentRow(), 9, nil)},
		{name: "owner is not text", row: with(agentRow(), 9, int64(1))},
		{name: "owner is a blob", row: with(agentRow(), 9, []byte(agentOwner))},
		{name: "owner is missing", row: agentRow()[:9]},
		{name: "id is an integer", row: with(agentRow(), 0, int64(1))},
		{name: "id is NULL", row: with(agentRow(), 0, nil)},
		{name: "name is NULL", row: with(agentRow(), 1, nil)},
		{name: "name is a blob", row: with(agentRow(), 1, []byte("bot"))},
		{name: "scopes is NULL", row: with(agentRow(), 2, nil)},
		{name: "scopes is an integer", row: with(agentRow(), 2, int64(1))},
		{name: "revoked_at is a float", row: with(agentRow(), 3, 1.7e9)},
		{name: "revoked_at is text", row: with(agentRow(), 3, "yesterday")},
		{name: "created_at is a float", row: with(agentRow(), 4, 1.7e9)},
		{name: "created_at is text", row: with(agentRow(), 4, "now")},
		{name: "created_at is NULL", row: with(agentRow(), 4, nil)},
		{name: "labels is NULL", row: with(agentRow(), 5, nil)},
		{name: "labels is an integer", row: with(agentRow(), 5, int64(1))},
		{name: "labels is a blob", row: with(agentRow(), 5, []byte("[]"))},
		{name: "labels is not JSON", row: with(agentRow(), 5, "a,b")},
		{name: "labels is empty text", row: with(agentRow(), 5, "")},
		{name: "labels is a JSON object", row: with(agentRow(), 5, `{"a":1}`)},
		{name: "labels is a JSON string", row: with(agentRow(), 5, `"a"`)},
		{name: "labels is JSON null", row: with(agentRow(), 5, `null`)},
		{name: "labels holds a number", row: with(agentRow(), 5, `[1]`)},
		{name: "labels holds null: not read as an empty label", row: with(agentRow(), 5, `[null]`)},
		{name: "labels holds null after a label", row: with(agentRow(), 5, `["a",null]`)},
		{name: "labels holds a nested array", row: with(agentRow(), 5, `[["a"]]`)},
		{name: "labels is truncated", row: with(agentRow(), 5, `["a"`)},
		{name: "sandbox_id is an integer", row: with(agentRow(), 6, int64(1))},
		{name: "sandbox_id is a blob", row: with(agentRow(), 6, []byte(agentSandbox))},
		{name: "sandbox_id is a float", row: with(agentRow(), 6, 1.5)},
		{name: "a column too few", row: agentRow()[:6]},
		{name: "the sandbox column is missing", row: agentRow()[:6]},
		{name: "the labels column is missing", row: agentRow()[:5]},
		{name: "a column too many", row: append(agentRow(), "extra")},
		{name: "an empty row", row: row()},
	}
}

func TestAgentSingleRowDefects(t *testing.T) {
	t.Parallel()

	for _, op := range agentReadOps(t) {
		if !op.one {
			continue
		}

		t.Run(op.name+"/two rows", func(t *testing.T) {
			t.Parallel()

			fake := newFake(op.outcome(agentRow(), agentRow()))

			_, err := op.call(fake.store())

			checkErr(t, err, defectOf(op.rejected))
		})

		t.Run(op.name+"/no row", func(t *testing.T) {
			t.Parallel()

			fake := newFake(op.outcome())

			_, err := op.call(fake.store())
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("error = %v, want ErrNotFound", err)
			}

			if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
				t.Errorf("a missing agent %v is classified; the feature must decide that", err)
			}
		})
	}
}

type agentPagingCase struct {
	name  string
	limit input.PageLimit

	size int

	returned int
	agents   int
	next     bool
}

func checkAgentPage(t *testing.T, page store.AgentPage, fake *fakeExec, test agentPagingCase) {
	t.Helper()

	if page.Agents == nil {
		t.Fatalf("page has nil agents, want %d", test.agents)
	}

	ids := make([]string, len(page.Agents))
	for i, agent := range page.Agents {
		ids[i] = agent.ID
	}

	checkPage(t, pageResult{ids: ids, next: page.Next, args: fake.calls[0][0].Args, argc: 8, idAt: agentIDAt},
		pageWant{size: test.size, ids: test.agents, next: test.next})
}

// The extra row only says there is a next page, whose cursor is the last agent returned.
func TestListAgentsPaging(t *testing.T) {
	t.Parallel()

	three := mustAgentLimit(t, "3")
	one := mustAgentLimit(t, "1")

	tests := []agentPagingCase{
		{name: "no agents", limit: three, size: 3, returned: 0, agents: 0, next: false},
		{name: "fewer than the limit", limit: three, size: 3, returned: 2, agents: 2, next: false},
		{name: "exactly the limit: no next page", limit: three, size: 3, returned: 3, agents: 3, next: false},
		{name: "one more than the limit: a next page", limit: three, size: 3, returned: 4, agents: 3, next: true},
		{name: "a limit of one, with a next page", limit: one, size: 1, returned: 2, agents: 1, next: true},
		{name: "a limit of one, the last agent", limit: one, size: 1, returned: 1, agents: 1, next: false},
		{name: "the default limit", limit: mustAgentLimit(t), size: 25, returned: 26, agents: 25, next: true},
		{name: "the largest limit", limit: mustAgentLimit(t, "100"), size: 100, returned: 101, agents: 100, next: true},
		{name: "a zero PageLimit is read as 1", limit: input.PageLimit{}, size: 1, returned: 2, agents: 1, next: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rows := make([][]any, test.returned)
			for i := range rows {
				rows[i] = agentRowAt(1000 - i)
			}

			fake := newFake(returning(rows...))

			page, err := fake.store().ListAgents(
				context.Background(), store.OwnAgents(agentOwner), mustAgentCursor(t), test.limit, mustAgentFilter(t))
			checkErr(t, err, nil)

			checkAgentPage(t, page, fake, test)
		})
	}
}

// More rows than the LIMIT is a defect: the page would silently hold agents the cursor does
// not account for.
func TestListAgentsMoreRowsThanAsked(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(agentRowAt(5), agentRowAt(4), agentRowAt(3)))

	page, err := fake.store().ListAgents(
		context.Background(), store.OwnAgents(agentOwner), mustAgentCursor(t), mustAgentLimit(t, "1"), mustAgentFilter(t))

	checkErr(t, err, defectOf(store.CodeAgentListRejected))

	if page.Agents != nil || page.Next != "" {
		t.Errorf("a defective page returned %+v", page)
	}
}

type listStatementCase struct {
	name   string
	reach  store.AgentReach
	cursor input.Cursor
	limit  input.PageLimit

	filter store.AgentFilter

	before string
	rows   int64

	// label, mode, confinedTo and sandbox are NULL (nil) for none; mode is 0 (all), 1 (one
	// sandbox's or the ordinary ones') or 2 (sandboxes the owner administers).
	label      any
	mode       int64
	confinedTo any
	sandbox    any
}

func listStatementCases(t *testing.T) []listStatementCase {
	t.Helper()

	return []listStatementCase{
		{name: "first page", reach: store.OwnAgents(agentOwner), cursor: mustAgentCursor(t), limit: mustAgentLimit(t),
			filter: mustAgentFilter(t), before: "", rows: 26, label: nil, mode: 0, confinedTo: nil, sandbox: nil},
		{name: "after a cursor", reach: store.OwnAgents(agentOwner), cursor: mustAgentCursor(t, agentCursorID),
			limit: mustAgentLimit(t, "7"), filter: mustAgentFilter(t), before: agentCursorID, rows: 8,
			label: nil, mode: 0, confinedTo: nil, sandbox: nil},
		{name: "filtered by a label", reach: store.OwnAgents(agentOwner), cursor: mustAgentCursor(t),
			limit: mustAgentLimit(t, "3"), filter: mustAgentFilter(t, "prod"), before: "", rows: 4,
			label: "prod", mode: 0, confinedTo: nil, sandbox: nil},
		{name: "filtered, after a cursor", reach: store.OwnAgents(agentOwner), cursor: mustAgentCursor(t, agentCursorID),
			limit: mustAgentLimit(t, "3"), filter: mustAgentFilter(t, "a.b_c-1"), before: agentCursorID, rows: 4,
			label: "a.b_c-1", mode: 0, confinedTo: nil, sandbox: nil},
		{name: "filtered by a sandbox", reach: store.OwnAgents(agentOwner), cursor: mustAgentCursor(t),
			limit: mustAgentLimit(t, "3"), filter: mustAgentSandboxFilter(t, agentSandbox), before: "", rows: 4,
			label: nil, mode: 0, confinedTo: nil, sandbox: agentSandbox},
		{name: "an agent of a sandbox is confined to it", reach: store.SandboxAgents(agentOwner, agentSandbox),
			cursor: mustAgentCursor(t), limit: mustAgentLimit(t, "3"), filter: mustAgentFilter(t), before: "", rows: 4,
			label: nil, mode: 1, confinedTo: agentSandbox, sandbox: nil},
		{name: "an ordinary agent is confined to none", reach: store.SandboxAgents(agentOwner, ""),
			cursor: mustAgentCursor(t), limit: mustAgentLimit(t, "3"), filter: mustAgentFilter(t), before: "", rows: 4,
			label: nil, mode: 1, confinedTo: nil, sandbox: nil},
		{name: "a confined agent filtering by another sandbox", reach: store.SandboxAgents(agentOwner, agentSandbox),
			cursor: mustAgentCursor(t), limit: mustAgentLimit(t, "3"), filter: mustAgentSandboxFilter(t, agentOtherSandbox),
			before: "", rows: 4, label: nil, mode: 1, confinedTo: agentSandbox, sandbox: agentOtherSandbox},
		{name: "everything at once", reach: store.SandboxAgents(agentOwner, agentSandbox),
			cursor: mustAgentCursor(t, agentCursorID), limit: mustAgentLimit(t, "2"),
			filter: store.AgentFilter{
				Label:   mustAgentFilter(t, "prod").Label,
				Sandbox: mustAgentSandboxFilter(t, agentSandbox).Sandbox,
			},
			before: agentCursorID, rows: 3, label: "prod", mode: 1, confinedTo: agentSandbox, sandbox: agentSandbox},
		{name: "a grant reaches the sandboxes the owner administers", reach: store.AdministeredSandboxAgents(agentOwner),
			cursor: mustAgentCursor(t), limit: mustAgentLimit(t, "3"), filter: mustAgentFilter(t), before: "", rows: 4,
			label: nil, mode: 2, confinedTo: nil, sandbox: nil},
		{name: "a grant filtering by a sandbox", reach: store.AdministeredSandboxAgents(agentOwner),
			cursor: mustAgentCursor(t), limit: mustAgentLimit(t, "3"), filter: mustAgentSandboxFilter(t, agentSandbox),
			before: "", rows: 4, label: nil, mode: 2, confinedTo: nil, sandbox: agentSandbox},
	}
}

// The owner scopes the page, the cursor is an exclusive upper bound, and the sandbox filter
// is the last argument.
func TestListAgentsStatement(t *testing.T) {
	t.Parallel()

	for _, test := range listStatementCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning())

			_, err := fake.store().ListAgents(context.Background(), test.reach, test.cursor, test.limit, test.filter)
			checkErr(t, err, nil)

			before := test.before
			if before == "" {
				var isText bool

				before, isText = fake.calls[0][0].Args[1].(string)
				if !isText || before <= agentLargestID {
					t.Errorf("first page bound %#v does not sort above every id", fake.calls[0][0].Args[1])
				}
			}

			checkBatch(t, fake, wantStatement{
				fragments: []string{
					"FROM agents",
					"WHERE user_id = ?1 AND id < ?2",

					"AND (?4 IS NULL OR EXISTS (SELECT 1 FROM agent_labels f WHERE f.agent_id = agents.id AND f.label = ?4))",

					"AND " + reachSQL("?5", "?6", "?8"),

					"AND (?7 IS NULL OR sandbox_id = ?7)",
					"ORDER BY id DESC",
					"LIMIT ?3",
				},
				args: []any{
					agentOwner, before, test.rows, test.label, test.mode, test.confinedTo, test.sandbox, store.OrgKindSandbox,
				},
			})
		})
	}
}

func TestListAgentsFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeAgentListFailed, store.CodeAgentListRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.ListAgents(
				context.Background(), store.OwnAgents(agentOwner), mustAgentCursor(t), mustAgentLimit(t), mustAgentFilter(t)))
		})
}

func TestListAdminAgentsPaging(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(agentRowAt(9), agentRowAt(8), agentRowAt(7)))
	sandbox := mustAgentSandboxFilter(t, agentSandbox).Sandbox
	page, err := fake.store().ListAdminAgents(
		context.Background(), mustAgentCursor(t), mustAgentLimit(t, "2"), sandbox)
	checkErr(t, err, nil)

	if len(page.Agents) != 2 || page.Agents[0].UserID != "user-9" || page.Agents[1].UserID != "user-8" ||
		page.Next != agentIDAt(8) {
		t.Fatalf("admin page = %+v, want two globally ordered rows with the last id as cursor", page)
	}

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			"FROM agents",
			"WHERE id < ?1",
			"AND (?3 IS NULL OR sandbox_id = ?3)",
			"ORDER BY id DESC",
			"LIMIT ?2",
		},
		args: []any{store.AgentsFirstPage, int64(3), agentSandbox},
	})
	if strings.Contains(fake.calls[0][0].Query, "f.label =") {
		t.Fatal("admin list query filters by label")
	}
}

func TestListAdminAgentsFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeAgentListFailed, store.CodeAgentListRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.ListAdminAgents(
				context.Background(), mustAgentCursor(t), mustAgentLimit(t), input.SandboxFilter{}))
		})
}

func TestGetAgentStatement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		reach      store.AgentReach
		mode       int64
		confinedTo any
	}{
		{"the user", store.OwnAgents(agentOwner), 0, nil},
		{"an agent of a sandbox", store.SandboxAgents(agentOwner, agentSandbox), 1, agentSandbox},
		{"an ordinary agent", store.SandboxAgents(agentOwner, ""), 1, nil},
		{"a grant", store.AdministeredSandboxAgents(agentOwner), 2, nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(returning(agentRow()))

			_, err := fake.store().GetAgent(context.Background(), test.reach, mustAgentID(t))
			checkErr(t, err, nil)

			checkBatch(t, fake, wantStatement{
				fragments: []string{
					"SELECT id, name, scopes, revoked_at, created_at,",
					"sandbox_id, " + shownAgentPictureFragment + " AS picture, app_scopes, user_id FROM agents",
					"WHERE id = ?1 AND user_id = ?2 AND " + reachSQL("?3", "?4", "?5"),
				},
				args: []any{agentTarget, agentOwner, test.mode, test.confinedTo, store.OrgKindSandbox},
			})
		})
	}
}

// The zero value reaches nothing: no owner, and not confined.
func TestAgentReach(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		reach    store.AgentReach
		owner    string
		confined bool
		sandbox  string
		granted  bool
	}{
		{"the zero reach", store.AgentReach{}, "", false, "", false},
		{"the user", store.OwnAgents(agentOwner), agentOwner, false, "", false},
		{"an agent of a sandbox", store.SandboxAgents(agentOwner, agentSandbox), agentOwner, true, agentSandbox, false},
		{"an ordinary agent", store.SandboxAgents(agentOwner, ""), agentOwner, true, "", false},
		{"a grant", store.AdministeredSandboxAgents(agentOwner), agentOwner, false, "", true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if test.reach.Owner() != test.owner || test.reach.Confined() != test.confined ||
				test.reach.Sandbox() != test.sandbox || test.reach.Administered() != test.granted {
				t.Errorf("reach = %q, %v, %q, %v; want %q, %v, %q, %v", test.reach.Owner(), test.reach.Confined(),
					test.reach.Sandbox(), test.reach.Administered(), test.owner, test.confined, test.sandbox, test.granted)
			}
		})
	}
}

func TestGetAgentFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeAgentLookupFailed, store.CodeAgentLookupRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.GetAgent(context.Background(), store.OwnAgents(agentOwner), mustAgentID(t)))
		})
}

func TestGetAdminAgentStatement(t *testing.T) {
	t.Parallel()

	fake := newFake(returning(agentRowAt(42)))
	agent, err := fake.store().GetAdminAgent(context.Background(), mustAgentID(t))
	checkErr(t, err, nil)
	if agent.UserID != "user-42" || agent.ID != agentTarget {
		t.Errorf("admin agent = %+v, want owner user-42", agent)
	}

	checkBatch(t, fake, wantStatement{
		fragments: []string{
			"SELECT id, name, scopes, revoked_at, created_at,",
			"sandbox_id, " + shownAgentPictureFragment + " AS picture, app_scopes, user_id FROM agents",
			"WHERE id = ?1",
		},
		args: []any{agentTarget},
	})
}

func TestGetAdminAgentFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 1, store.CodeAgentLookupFailed, store.CodeAgentLookupRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.GetAdminAgent(context.Background(), mustAgentID(t)))
		})
}

type createAgentCase struct {
	name  string
	agent store.NewAgent

	labels []string
}

func createAgentCases(t *testing.T) []createAgentCase {
	t.Helper()

	expires := time.Unix(1_707_776_123, 0)

	return []createAgentCase{
		{name: "a typical agent", agent: store.NewAgent{
			Audit: agentCreateEvent,
			ID:    agentTarget, Owner: agentOwner, Name: mustAgentName(t, "build bot"), Scopes: issuedOf("default:agent"),
			KeyScope: issuedOf("agent:read"), MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1),
			KeyExpiresAt: expires, CreatedAt: now,
		}},
		{name: "a multibyte name and another limit", agent: store.NewAgent{
			Audit: agentCreateEvent,
			ID:    agentCursorID, Owner: "user-2", Name: mustAgentName(t, "ボット 🤖"), Scopes: issuedOf(),
			KeyScope: issuedOf(), MaxActive: 1, KeyID: "key-2", KeyHash: hashOf(2), KeyExpiresAt: expires.Add(time.Hour),
			CreatedAt: now.Add(time.Minute),
		}},
		{name: "one label", labels: []string{"prod"}, agent: store.NewAgent{
			Audit: agentCreateEvent,
			ID:    agentTarget, Owner: agentOwner, Name: mustAgentName(t, "build bot"), Scopes: issuedOf("default:agent"),
			KeyScope: issuedOf("agent:read"), MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1),
			KeyExpiresAt: expires, CreatedAt: now, Labels: mustAgentLabelSet(t, "prod"),
		}},
		{name: "labels are written in the order sent, not sorted", labels: []string{"zeta", "alpha", "mid"},
			agent: store.NewAgent{
				Audit: agentCreateEvent,
				ID:    agentTarget, Owner: agentOwner, Name: mustAgentName(t, "build bot"), Scopes: issuedOf("default:agent"),
				KeyScope: issuedOf("agent:read"), MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1),
				KeyExpiresAt: expires, CreatedAt: now, Labels: mustAgentLabelSet(t, "zeta", "alpha", "mid"),
			}},
		{name: "with a profile", agent: store.NewAgent{
			Audit: agentCreateEvent,
			ID:    agentTarget, Owner: agentOwner, Name: mustAgentName(t, "build bot"), Scopes: issuedOf("default:agent"),
			KeyScope: issuedOf("agent:read"), MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1),
			KeyExpiresAt: expires, CreatedAt: now, Picture: mustPicture(t, "sprite:coat"),
		}},
		{name: "in a sandbox", agent: store.NewAgent{
			Audit: agentCreateEvent,
			ID:    agentTarget, Owner: agentOwner, Name: mustAgentName(t, "build bot"), Scopes: issuedOf("default:agent"),
			KeyScope: issuedOf("agent:read"), MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1),
			KeyExpiresAt: expires, CreatedAt: now, Sandbox: mustAgentSandboxID(t, agentSandbox),
		}},
		{name: "in a sandbox, with labels", labels: []string{"b", "a"}, agent: store.NewAgent{
			Audit: agentCreateEvent,
			ID:    agentCursorID, Owner: "user-2", Name: mustAgentName(t, "ボット 🤖"), Scopes: issuedOf(),
			KeyScope: issuedOf(), MaxActive: 1, KeyID: "key-2", KeyHash: hashOf(2), KeyExpiresAt: expires.Add(time.Hour),
			CreatedAt: now.Add(time.Minute), Labels: mustAgentLabelSet(t, "b", "a"),
			Sandbox: mustAgentSandboxID(t, agentOtherSandbox),
		}},
		{name: "the most labels, each the longest", labels: longestLabelSet(), agent: store.NewAgent{
			Audit: agentCreateEvent,
			ID:    agentTarget, Owner: agentOwner, Name: mustAgentName(t, "build bot"), Scopes: issuedOf("default:agent"),
			KeyScope: issuedOf("agent:read"), MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1),
			KeyExpiresAt: expires, CreatedAt: now, Labels: mustAgentLabelSet(t, longestLabelSet()...),
		}},
	}
}

func longestLabelSet() []string {
	labels := make([]string, input.MaxLabelsPerCreate)
	for i := range labels {
		labels[i] = longestLabelOf("label-" + strconv.Itoa(i) + "-")
	}

	return labels
}

func labelStatements(agent string, labels []string) []wantStatement {
	statements := make([]wantStatement, len(labels))
	for i, label := range labels {
		statements[i] = createLabelStatement(agent, label)
	}

	return statements
}

func createLabelStatement(agent, label string) wantStatement {
	return wantStatement{
		fragments: []string{
			"INSERT INTO agent_labels (agent_id, label)",

			"VALUES ((SELECT id FROM agents WHERE id = ?1), ?2)",
		},
		args: []any{agent, label},
	}
}

// appScopesBoundFragment is written out on purpose: it is the text both agent inserts share.
// The picture a reader shows and the picture a write stores are the production text, written out so changing what a
// stored descriptor shows, or whose picture a write may name, is a security change that must change this line with
// it (pictures_library_test.go runs both against real SQLite).
const (
	shownAgentPictureFragment = "COALESCE((SELECT 'upload:' || sp.token FROM pictures sp " +
		"WHERE sp.id = agents.picture_id), agents.picture)"

	// createPictureFragment is the picture and picture_id values of an agent a user creates, whose library id is ?12.
	createPictureFragment = "CASE WHEN ?12 = '' THEN ?7 " +
		"WHEN EXISTS (SELECT 1 FROM pictures wp WHERE wp.id = ?12 AND wp.user_id = u.id) THEN '' END, NULLIF(?12, '')"

	// createByAgentPictureFragment is the same for an agent creating the agent, whose library id is ?10.
	createByAgentPictureFragment = "CASE WHEN ?10 = '' THEN ?7 " +
		"WHEN EXISTS (SELECT 1 FROM pictures wp WHERE wp.id = ?10 AND wp.user_id = u.id) THEN '' END, NULLIF(?10, '')"

	patchPictureFragment = "CASE WHEN ?4 = '' THEN ?1 " +
		"WHEN EXISTS (SELECT 1 FROM pictures wp WHERE wp.id = ?4 AND wp.user_id = agents.user_id) THEN '' END, " +
		"picture_id = NULLIF(?4, '')"

	createReturningFragment = "RETURNING agents.scopes AS scopes, agents.sandbox_id AS sandbox_id, " +
		"agents.app_scopes AS app_scopes, " + shownAgentPictureFragment + " AS picture"
)

const appScopesBoundFragment = "CASE WHEN ?9 IS NULL OR NOT EXISTS (SELECT 1 FROM json_each(?8) n " +
	"WHERE NOT EXISTS (SELECT 1 FROM agents c, json_each(c.app_scopes) h " +
	"WHERE c.id = ?9 AND c.user_id = ?5 AND c.revoked_at IS NULL AND h.value = n.value)) THEN ?8 END"

func agentInsertFragments() []string {
	return []string{
		"INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, sandbox_kind, picture, picture_id, " +
			"app_scopes)",
		// The sandbox and app scopes conditions are column values: each is NULL, a NOT NULL failure
		// naming its own column, when its condition does not hold.
		"SELECT ?1, u.id, ?2, ?3, ?4, ?10, CASE WHEN ?10 IS NULL THEN ?11 ELSE " +
			"(SELECT g.kind FROM orgs g JOIN org_admins m ON m.org_id = g.id " +
			"WHERE g.id = ?10 AND g.kind = ?11 AND g.expires_at > ?4 AND m.user_id = ?5) END, " +
			createPictureFragment + ", " + appScopesBoundFragment + " FROM users u",

		"WHERE u.id = ?5 AND u.revoked_at IS NULL",
		// Agents of a sandbox that has expired as of the write do not count.
		"AND (SELECT count(*) FROM agents a WHERE a.user_id = u.id AND a.revoked_at IS NULL",
		"AND (a.sandbox_id IS NULL OR EXISTS (SELECT 1 FROM orgs g WHERE g.id = a.sandbox_id AND g.expires_at > ?4))) < ?6",

		createReturningFragment,
	}
}

// There is no guard statement before the agent: its conditions are its own column values.
func createAgentWant(test createAgentCase) []wantStatement {
	agent := test.agent

	var sandbox any

	if agent.Sandbox.String() != "" {
		sandbox = agent.Sandbox.String()
	}

	fixed := []wantStatement{
		{
			fragments: agentInsertFragments(),
			args: []any{
				agent.ID, agent.Name.String(), agent.Scopes.JSON(), agent.CreatedAt.Unix(),
				agent.Owner, int64(agent.MaxActive), agent.Picture.Stored().Descriptor, agent.AppScopes.JSON(), nil,
				sandbox, store.OrgKindSandbox, agent.Picture.Stored().LibraryID,
			},
		},
		{
			fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)"},
			args: []any{
				agent.KeyID, store.KindAPIKey, agent.KeyHash, agent.KeyExpiresAt.Unix(), agent.CreatedAt.Unix(),
			},
		},
		{
			fragments: []string{
				"INSERT INTO api_keys (id, kind, user_id, agent_id, name, scope)",

				"(SELECT user_id FROM agents WHERE id = ?3)",
				"(SELECT id FROM agents WHERE id = ?3)",
				"(SELECT name FROM agents WHERE id = ?3)",
			},
			args: []any{agent.KeyID, store.KindAPIKey, agent.ID, agent.KeyScope.JSON()},
		},
	}

	// The event follows the agent insert, the write that defines the create, and so precedes the key and labels.
	return slices.Concat(fixed[:1], []wantStatement{wantEvent(agent.Audit, agent.CreatedAt)}, fixed[1:],
		labelStatements(agent.ID, test.labels))
}

// The key's owner is read from the agent's row, so no agent means a failed batch.
func TestCreateAgentStatements(t *testing.T) {
	t.Parallel()

	for _, test := range createAgentCases(t) {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			agent := test.agent
			inSandbox := agent.Sandbox.String() != ""

			var sandbox any
			if inSandbox {
				sandbox = agent.Sandbox.String()
			}

			fake := newFake(createdAgent(row(agent.Scopes.JSON(), sandbox, agent.AppScopes.JSON(), ""), test.labels...))

			stored, err := fake.store().CreateAgent(context.Background(), agent)
			checkErr(t, err, nil)

			if stored.Scopes != agent.Scopes.JSON() || stored.SandboxID != agent.Sandbox.String() {
				t.Errorf("stored = %+v, want scopes %q in sandbox %q", stored, agent.Scopes.JSON(), agent.Sandbox.String())
			}

			want := createAgentWant(test)
			checkBatch(t, fake, want...)

			for i, statement := range fake.calls[0] {
				text := squash(statement.Query)
				if strings.Contains(text, "'api_key'") || strings.Contains(text, "'sandbox'") {
					t.Errorf("statement %d writes a kind as a literal; bind it", i)
				}
			}
		})
	}
}

// A sandbox expiring at the request's whole second has expired: every expires_at comparison
// is a strict ">" against the create's time in whole seconds. The real comparison runs in
// e2e; this pins the operator and the instant.
func TestSandboxExpiryIsExclusiveAtTheRequestSecond(t *testing.T) {
	t.Parallel()

	second := time.Unix(1_700_000_200, 0)
	expiry := regexp.MustCompile(`expires_at (\S+) \?(\d+)`)

	tests := []struct {
		name string

		at      time.Time
		sandbox string
		by      string // the creating agent, "" for the user's own create

		judged int
	}{
		{name: "an ordinary create", at: second, judged: 2},
		{name: "an ordinary create a moment into the second", at: second.Add(999 * time.Millisecond), judged: 2},
		{name: "a create in a sandbox", at: second, sandbox: agentSandbox, judged: 2},
		{name: "a create in a sandbox a moment into the second", at: second.Add(999 * time.Millisecond),
			sandbox: agentSandbox, judged: 2},
		{name: "a create by an agent", at: second, by: "agent-1", judged: 2},
		{name: "a create by an agent a moment into the second", at: second.Add(999 * time.Millisecond),
			by: "agent-1", judged: 2},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			agent := store.NewAgent{
				ID: agentTarget, Owner: agentOwner, Name: mustAgentName(t, "bot"), Scopes: issuedOf(), KeyScope: issuedOf(),
				MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1), KeyExpiresAt: test.at, CreatedAt: test.at,
				CreatedBy: test.by,
			}
			if test.sandbox != "" {
				agent.Sandbox = mustAgentSandboxID(t, test.sandbox)
			}

			var sandbox any
			if test.sandbox != "" {
				sandbox = test.sandbox
			}

			fake := newFake(createdAgent(row("[]", sandbox, "[]", "")))

			_, err := fake.store().CreateAgent(context.Background(), agent)
			checkErr(t, err, nil)

			judged := 0
			for _, statement := range fake.calls[0] {
				judged += checkExpiryComparisons(t, statement, expiry, test.at)
			}

			if judged != test.judged {
				t.Errorf("the batch compares an expiry %d times, want %d", judged, test.judged)
			}
		})
	}
}

func checkExpiryComparisons(t *testing.T, statement store.Statement, expiry *regexp.Regexp, at time.Time) int {
	t.Helper()

	matches := expiry.FindAllStringSubmatch(squash(statement.Query), -1)

	for _, match := range matches {
		if match[1] != ">" {
			t.Errorf("an expiry is compared with %q, want a strict >:\n%s", match[1], statement.Query)
		}

		position, err := strconv.Atoi(match[2])
		if err != nil || position < 1 || position > len(statement.Args) {
			t.Fatalf("expires_at is compared with ?%s, not an argument of %v", match[2], statement.Args)
		}

		if got := statement.Args[position-1]; got != at.Unix() {
			t.Errorf("expires_at is compared with %v, want the request's whole second %d", got, at.Unix())
		}
	}

	return len(matches)
}

func TestCreateAgentFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 4, store.CodeAgentCreateFailed, store.CodeAgentCreateRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.CreateAgent(context.Background(), store.NewAgent{
				ID: agentTarget, Owner: agentOwner, Name: mustAgentName(t, "bot"), Scopes: issuedOf(), KeyScope: issuedOf(),
				MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(3), KeyExpiresAt: now, CreatedAt: now,
			}))
		})
}

// A NOT NULL failure (the agent was not created) is still the conflict the feature answers as
// the limit.
func TestCreateAgentWithLabelsFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 6, store.CodeAgentCreateFailed, store.CodeAgentCreateRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.CreateAgent(context.Background(), store.NewAgent{
				ID: agentTarget, Owner: agentOwner, Name: mustAgentName(t, "bot"), Scopes: issuedOf(), KeyScope: issuedOf(),
				MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(3), KeyExpiresAt: now, CreatedAt: now,
				Labels: mustAgentLabelSet(t, "a", "b"),
			}))
		})
}

func agentByAgentInsertFragments() []string {
	return []string{
		"INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, picture, picture_id, app_scopes)",

		"SELECT ?1, u.id, ?2, c.scopes, ?4, c.sandbox_id, " + createByAgentPictureFragment + ", " +
			appScopesBoundFragment + " FROM users u",

		"JOIN agents c ON c.user_id = u.id AND c.id = ?3 AND c.revoked_at IS NULL",
		"WHERE u.id = ?5 AND u.revoked_at IS NULL",
		// Agents of a sandbox that has expired as of the write do not count.
		"AND (SELECT count(*) FROM agents a WHERE a.user_id = u.id AND a.revoked_at IS NULL",
		"AND (a.sandbox_id IS NULL OR EXISTS (SELECT 1 FROM orgs g WHERE g.id = a.sandbox_id AND g.expires_at > ?4))) < ?6",

		"AND (c.sandbox_id IS NULL OR EXISTS (SELECT 1 FROM orgs g",
		"WHERE g.id = c.sandbox_id AND g.kind = c.sandbox_kind AND g.expires_at > ?4))",

		createReturningFragment,
	}
}

// The new agent's scopes come from the creating agent's row, not an argument.
func TestCreateAgentByAgentStatements(t *testing.T) {
	t.Parallel()

	expires := time.Unix(1_707_776_123, 0)
	agent := store.NewAgent{
		ID: agentTarget, Owner: agentOwner, Name: mustAgentName(t, "child"),
		Scopes: issuedOf("user:read"), KeyScope: issuedOf("default:agent"), CreatedBy: agentCursorID,
		Sandbox: mustAgentSandboxID(t, agentOtherSandbox),

		Picture:   mustPicture(t, "sprite:blazer"),
		AppScopes: appScopesNamed("pages:read"), AppScopesBoundBy: agentCursorID,
		MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(1), KeyExpiresAt: expires, CreatedAt: now,
		Audit: agentCreateEvent,
	}

	const creatorScopes = `["default:agent","agent:create"]`

	fake := newFake(createdAgent(row(creatorScopes, agentSandbox, `["pages:read"]`, "")))

	stored, err := fake.store().CreateAgent(context.Background(), agent)
	checkErr(t, err, nil)

	if stored.Scopes != creatorScopes || stored.SandboxID != agentSandbox ||
		!slices.Equal(stored.AppScopes.Claim(), []string{"pages:read"}) {
		t.Errorf("stored = %+v, want the creating agent's scopes %q and sandbox %q, and the app scopes the row holds",
			stored, creatorScopes, agentSandbox)
	}

	checkBatch(t, fake,
		wantStatement{
			fragments: agentByAgentInsertFragments(),
			args: []any{
				agent.ID, agent.Name.String(), agent.CreatedBy, agent.CreatedAt.Unix(), agent.Owner, int64(agent.MaxActive),
				agent.Picture.Stored().Descriptor, agent.AppScopes.JSON(), agent.AppScopesBoundBy,
				agent.Picture.Stored().LibraryID,
			},
		},
		wantEvent(agentCreateEvent, agent.CreatedAt),
		wantStatement{
			fragments: []string{"INSERT INTO secrets (id, kind, hash, expires_at, created_at)"},
			args: []any{
				agent.KeyID, store.KindAPIKey, agent.KeyHash, agent.KeyExpiresAt.Unix(), agent.CreatedAt.Unix(),
			},
		},
		wantStatement{
			fragments: []string{"(SELECT user_id FROM agents WHERE id = ?3)"},
			args:      []any{agent.KeyID, store.KindAPIKey, agent.ID, agent.KeyScope.JSON()},
		},
	)

	wantNothingTheRequestChose(t, fake.calls[0], agent)
}

// wantNothingTheRequestChose asserts an agent's create binds neither the request's scopes nor its sandbox, which
// come from the creating agent's row, and runs exactly the agent, its secret, its key and its event, with no guard.
func wantNothingTheRequestChose(t *testing.T, batch []store.Statement, agent store.NewAgent) {
	t.Helper()

	for _, arg := range batch[0].Args {
		if arg == agent.Scopes.JSON() {
			t.Error("the request's scopes were bound in an agent's create; they must come from the creating agent's row")
		}

		if arg == agent.Sandbox.String() {
			t.Error("the request's sandbox was bound in an agent's create; it must come from the creating agent's row")
		}
	}

	if len(batch) != 4 {
		t.Errorf("an agent's create ran %d statements, want 4: the agent, its secret, its key and its event (and no guard)",
			len(batch))
	}
}

func TestCreateAgentByAgentFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 4, store.CodeAgentCreateFailed, store.CodeAgentCreateRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.CreateAgent(context.Background(), store.NewAgent{
				ID: agentTarget, Owner: agentOwner, Name: mustAgentName(t, "bot"), Scopes: issuedOf(), KeyScope: issuedOf(),
				CreatedBy: agentCursorID, AppScopesBoundBy: agentCursorID,
				MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(3), KeyExpiresAt: now, CreatedAt: now,
			}))
		})
}

func createdAgent(first []any, labels ...string) outcome {
	results := make([]store.Result, 0, 1+2+len(labels)+1)

	results = append(results, store.Result{Changes: 1, Rows: [][]any{first}})

	// The key's secret and key, the labels, and the event last.
	for range 2 + len(labels) + 1 {
		results = append(results, store.Result{Changes: 1, Rows: nil})
	}

	return outcome{results: results, err: nil}
}

// A batch that succeeded without the promised row is a defect, never a missing agent.
func TestCreateAgentResultShape(t *testing.T) {
	t.Parallel()

	// The agent, its key's secret and key, and its event: one result for each statement of the batch.
	two := func(rows [][]any) outcome {
		return outcome{err: nil, results: []store.Result{
			{Changes: 1, Rows: rows}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil}, {Changes: 1, Rows: nil},
		}}
	}

	tests := []struct {
		name string
		out  outcome
	}{
		{name: "no row returned", out: two(nil)},
		{name: "two rows returned", out: two([][]any{row("[]", nil, "[]", ""), row("[]", nil, "[]", "")})},
		{name: "scopes not text", out: two([][]any{row(int64(1), nil, "[]", "")})},
		{name: "scopes is NULL", out: two([][]any{row(nil, nil, "[]", "")})},
		{name: "the sandbox is an integer", out: two([][]any{row("[]", int64(1), "[]", "")})},
		{name: "the sandbox is a blob", out: two([][]any{row("[]", []byte("x"), "[]", "")})},
		{name: "the app scopes are not text", out: two([][]any{row("[]", nil, int64(1), "")})},
		{name: "the app scopes are NULL", out: two([][]any{row("[]", nil, nil, "")})},
		{name: "the app scopes are a blob", out: two([][]any{row("[]", nil, []byte("[]"), "")})},
		{name: "the picture is not text", out: two([][]any{row("[]", nil, "[]", int64(1))})},
		{name: "the picture is NULL", out: two([][]any{row("[]", nil, "[]", nil)})},
		{name: "the picture column is missing", out: two([][]any{row("[]", nil, "[]")})},
		{name: "the app scopes column is missing", out: two([][]any{row("[]", nil)})},
		{name: "the sandbox column is missing", out: two([][]any{row("[]")})},
		{name: "an extra column", out: two([][]any{row("[]", nil, "[]", "", "[]")})},
		{name: "no column", out: two([][]any{row()})},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(test.out)

			stored, err := fake.store().CreateAgent(context.Background(), store.NewAgent{
				ID: agentTarget, Owner: agentOwner, Name: mustAgentName(t, "bot"), Scopes: issuedOf(), KeyScope: issuedOf(),
				MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(3), KeyExpiresAt: now, CreatedAt: now,
			})

			checkErr(t, err, defectOf(store.CodeAgentCreateRejected))

			if stored.Scopes != "" || stored.SandboxID != "" || len(stored.AppScopes.Claim()) != 0 {
				t.Errorf("stored = %+v on a defect, want none", stored)
			}
		})
	}
}

func TestCreateAgentInASandboxFailures(t *testing.T) {
	t.Parallel()

	runFailures(t, 4, store.CodeAgentCreateFailed, store.CodeAgentCreateRejected, agentsUnavailable,
		func(s *store.Store) error {
			return lastErr(s.CreateAgent(context.Background(), store.NewAgent{
				ID: agentTarget, Owner: agentOwner, Name: mustAgentName(t, "bot"), Scopes: issuedOf(), KeyScope: issuedOf(),
				MaxActive: 25, KeyID: "key-1", KeyHash: hashOf(3), KeyExpiresAt: now, CreatedAt: now,
				Sandbox: mustAgentSandboxID(t, agentSandbox),
			}))
		})
}

func conflictingCreates() map[string]func(t *testing.T) store.NewAgent {
	return map[string]func(t *testing.T) store.NewAgent{
		"a user's create in a sandbox": func(t *testing.T) store.NewAgent {
			t.Helper()

			return store.NewAgent{Sandbox: mustAgentSandboxID(t, agentSandbox)}
		},
		"a user's create in no sandbox": func(*testing.T) store.NewAgent { return store.NewAgent{} },
		"a create bounded by an agent": func(*testing.T) store.NewAgent {
			return store.NewAgent{CreatedBy: agentCursorID, AppScopesBoundBy: agentCursorID}
		},
	}
}

type conflictCause struct {
	name  string
	cause error

	sandbox, appScopes bool
}

func conflictCauses() []conflictCause {
	notNull := func(column string) error {
		return store.Classify(dbError("D1_ERROR: NOT NULL constraint failed: " + column + ": SQLITE_CONSTRAINT_NOTNULL"))
	}

	return []conflictCause{
		{"the sandbox condition's column", notNull("agents.sandbox_kind"), true, false},
		{"the app scopes bound's column", notNull("agents.app_scopes"), false, true},
		{"the agent's other NOT NULL columns", notNull("agents.profile"), false, false},
		{"the agent's owner column", notNull("agents.user_id"), false, false},
		{"another table's column of the same name", notNull("other.app_scopes"), false, false},
		{"the old guards' columns are no longer anyone's", notNull("org_admins.org_id"), false, false},
		{"the old guards' other column", notNull("org_admins.created_at"), false, false},
		{"the key's owner: the limit or a revoked owner", notNull("api_keys.user_id"), false, false},
		{"a label's agent", notNull("agent_labels.agent_id"), false, false},
		{"no column named", notNull(""), false, false},
		{"the column of another table", notNull("secrets.created_at"), false, false},
		{"a unique value", store.Classify(dbError(
			"D1_ERROR: UNIQUE constraint failed: secrets.hash: SQLITE_CONSTRAINT_UNIQUE")), false, false},
	}
}

// A create conflicts when the owner is at the limit or revoked, or the creating agent is gone,
// and is told apart only by the column named: agents.sandbox_kind is ErrSandboxUnavailable and
// agents.app_scopes is ErrAppScopesExceeded, each keeping the conflict in its chain.
func TestCreateAgentClassifiesItsConflicts(t *testing.T) {
	t.Parallel()

	for kind, build := range conflictingCreates() {
		for _, test := range conflictCauses() {
			t.Run(kind+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				agent := build(t)
				agent.ID, agent.Owner, agent.Name = agentTarget, agentOwner, mustAgentName(t, "bot")
				agent.Scopes, agent.KeyScope, agent.MaxActive = issuedOf(), issuedOf(), 25
				agent.KeyID, agent.KeyHash, agent.KeyExpiresAt, agent.CreatedAt = "key-1", hashOf(3), now, now

				_, err := newFake(failing(test.cause)).store().CreateAgent(context.Background(), agent)

				if !errors.Is(err, store.ErrConflict) {
					t.Fatalf("error = %v, want ErrConflict in the chain", err)
				}

				if got := errors.Is(err, store.ErrSandboxUnavailable); got != test.sandbox {
					t.Errorf("ErrSandboxUnavailable = %v, want %v for %v", got, test.sandbox, err)
				}

				if got := errors.Is(err, store.ErrAppScopesExceeded); got != test.appScopes {
					t.Errorf("ErrAppScopesExceeded = %v, want %v for %v", got, test.appScopes, err)
				}

				if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
					t.Errorf("conflict %v is classified; the feature must decide that", err)
				}
			})
		}
	}
}

// The sandbox and app scopes conditions are the insert's own column values, so the batch is
// always the agent insert, the key's secret, the key, the labels and the event, agent first.
func TestCreateAgentHasNoGuards(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		agent   store.NewAgent
		sandbox bool
		insert  string
	}{
		{"no bound, no sandbox", store.NewAgent{}, false, "insertAgentQuery"},
		{"a bound, no sandbox", store.NewAgent{AppScopesBoundBy: agentCursorID}, false, "insertAgentQuery"},
		{"a sandbox, no bound", store.NewAgent{}, true, "insertAgentQuery"},
		{"a bound and a sandbox", store.NewAgent{AppScopesBoundBy: agentCursorID}, true, "insertAgentQuery"},
		{"an agent creates", store.NewAgent{CreatedBy: agentCursorID, AppScopesBoundBy: agentCursorID}, false,
			"insertAgentByAgentQuery"},
	}

	queries := packageQueries(t)

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			agent := test.agent
			agent.ID, agent.Owner, agent.Name, agent.Scopes, agent.KeyScope = agentTarget, agentOwner,
				mustAgentName(t, "bot"), issuedOf(), issuedOf()
			agent.MaxActive, agent.KeyID, agent.KeyHash, agent.KeyExpiresAt, agent.CreatedAt = 25, "key-1", hashOf(3), now, now

			var sandbox any

			if test.sandbox {
				agent.Sandbox = mustAgentSandboxID(t, agentSandbox)
				sandbox = agentSandbox
			}

			fake := newFake(createdAgent(row("[]", sandbox, "[]", "")))

			_, err := fake.store().CreateAgent(context.Background(), agent)
			checkErr(t, err, nil)

			statements := fake.calls[0]
			if len(statements) != 4 {
				t.Fatalf("the batch has %d statements, want the agent, its secret, its key and its event", len(statements))
			}

			// The event follows the agent insert directly: it is the write that defines the create.
			if !strings.HasPrefix(squash(statements[1].Query), "INSERT INTO audit_events") {
				t.Errorf("the statement after the agent insert is not the audit event:\n%s", statements[1].Query)
			}

			if statements[0].Query != queries[test.insert] {
				t.Errorf("the first statement is not %s:\n%s", test.insert, statements[0].Query)
			}

			for i, statement := range statements {
				if strings.Contains(statement.Query, "INSERT INTO org_admins") {
					t.Errorf("statement %d writes org_admins, which no create does any more", i)
				}
			}
		})
	}
}

func labelsJSON(labels ...string) string {
	encoded, err := json.Marshal(labels)
	if err != nil {
		panic(err)
	}

	return string(encoded)
}

func patchRead(writes int, rows ...[]any) outcome {
	// The event that records the patch follows the first write, and the read of the agent comes last.
	events := min(writes, 1)
	results := make([]store.Result, writes+events+1)
	results[writes+events] = store.Result{Changes: 0, Rows: rows}

	return outcome{results: results, err: nil}
}

// A revoked agent comes back unchanged for the caller to refuse.
func TestPatchAgentOutcomes(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_100)
	name := mustAgentName(t, "renamed")

	tests := []struct {
		name string
		rows [][]any
		want store.Agent
		err  error
	}{
		{name: "patched, no labels", rows: [][]any{with(agentRow(), 1, "renamed")}, want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "renamed", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
			Labels: []string{},
		}},
		{name: "patched, with labels", rows: [][]any{with(agentRow(), 5, labelsJSON("a", "b"))}, want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: nil, CreatedAt: 1_700_000_000,
			Labels: []string{"a", "b"},
		}},
		{name: "revoked comes back as it is and says so", rows: [][]any{agentRevokedRow()}, want: store.Agent{
			ID: agentTarget, Picture: "",
			Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: &revokedAt, CreatedAt: 1_700_000_000,
			Labels: []string{},
		}},
		{name: "no such agent", rows: nil, err: store.ErrNotFound},
	}

	for _, test := range tests {
		if len(test.rows) > 0 {
			test.want.UserID = agentOwner
		}

		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(patchRead(1, test.rows...))

			got, err := fake.store().PatchAgent(context.Background(), agentOwner, mustAgentID(t), store.AgentPatch{
				Name: &name, Labels: mustAgentLabelPatch(t, nil, nil), MaxLabels: 20,
			}, now, anEvent(store.EventAgentUpdate))

			if !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("agent = %+v, want %+v", got, test.want)
			}
		})
	}
}

func patchRename(name input.AgentName) wantStatement {
	return wantStatement{
		fragments: []string{
			"UPDATE agents",
			"SET name = ?1",
			// A revoked agent is final.
			"WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
		},
		args: []any{name.String(), agentTarget, agentOwner},
	}
}

func patchPicture(picture input.PicturePatch) wantStatement {
	return wantStatement{
		fragments: []string{
			"UPDATE agents",
			"SET picture = " + patchPictureFragment,
			// A revoked agent is final.
			"WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
		},
		args: []any{picture.Stored().Descriptor, agentTarget, agentOwner, picture.Stored().LibraryID},
	}
}

// patchAppScopes is the write of a list; narrow is 1 when the list must be within the agent's own, else 0.
func patchAppScopes(list audience.AppScopes, narrow int64) wantStatement {
	return wantStatement{
		fragments: []string{
			"UPDATE agents",

			"SET app_scopes = CASE WHEN ?4 = 0 OR NOT EXISTS (SELECT 1 FROM json_each(?1) n",
			"WHERE NOT EXISTS (SELECT 1 FROM json_each(agents.app_scopes) h WHERE h.value = n.value)) THEN ?1 END",

			"WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
		},
		args: []any{list.JSON(), agentTarget, agentOwner, narrow},
	}
}

func patchReadStatement() wantStatement {
	return wantStatement{
		fragments: []string{
			"SELECT id, name, scopes, revoked_at, created_at,",
			agentLabelsColumn,
			"sandbox_id, " + shownAgentPictureFragment + " AS picture, app_scopes, user_id " +
				"FROM agents WHERE id = ?1 AND user_id = ?2",
		},
		args: []any{agentTarget, agentOwner},
	}
}

func patchRemoval(label string) wantStatement {
	return wantStatement{
		fragments: []string{
			"DELETE FROM agent_labels",
			"WHERE agent_id = ?1 AND label = ?2",

			"AND EXISTS (SELECT 1 FROM agents a WHERE a.id = ?1 AND a.user_id = ?3 AND a.revoked_at IS NULL)",
		},
		args: []any{agentTarget, label, agentOwner},
	}
}

func patchAddition(label string, limit int64) wantStatement {
	return wantStatement{
		fragments: []string{
			"INSERT INTO agent_labels (agent_id, label)",

			"SELECT CASE WHEN (SELECT count(*) FROM agent_labels l WHERE l.agent_id = a.id) < ?4",
			"OR EXISTS (SELECT 1 FROM agent_labels l WHERE l.agent_id = a.id AND l.label = ?2) THEN a.id END, ?2",

			"FROM agents a WHERE a.id = ?1 AND a.user_id = ?3 AND a.revoked_at IS NULL",
			"ON CONFLICT DO NOTHING",
		},
		args: []any{agentTarget, label, agentOwner, limit},
	}
}

// Every write names the owner and skips a revoked agent in its own text.
//
//nolint:funlen // the case table is the test; splitting it would only scatter the cases
func TestPatchAgentStatements(t *testing.T) {
	t.Parallel()

	name := mustAgentName(t, "ボット 🤖")
	none := mustAgentLabelPatch(t, nil, nil)
	read := patchReadStatement()
	ev := wantEventIfChanged(anEvent(store.EventAgentUpdate), now)
	sprite := mustPicturePatch(t, new("sprite:blazer"))
	some, cleared := appScopesNamed("mcp:write", "pages:read"), audience.NoAppScopes()

	tests := []struct {
		name  string
		patch store.AgentPatch
		want  []wantStatement
	}{
		{
			name:  "app scopes alone",
			patch: store.AgentPatch{AppScopes: &some, Labels: none, MaxLabels: 20},
			want:  []wantStatement{patchAppScopes(some, 0), ev, read},
		},
		{
			name:  "app scopes by a caller that may only narrow bind the bound",
			patch: store.AgentPatch{AppScopes: &some, Labels: none, MaxLabels: 20, NarrowOnly: true},
			want:  []wantStatement{patchAppScopes(some, 1), ev, read},
		},
		{
			name:  "an empty list clears them, and is a write",
			patch: store.AgentPatch{AppScopes: &cleared, Labels: none, MaxLabels: 20},
			want:  []wantStatement{patchAppScopes(cleared, 0), ev, read},
		},
		{
			name:  "absent app scopes are not written",
			patch: store.AgentPatch{Name: &name, AppScopes: nil, Labels: none, MaxLabels: 20},
			want:  []wantStatement{patchRename(name), ev, read},
		},
		{
			name:  "nothing but the read",
			patch: store.AgentPatch{Name: nil, Labels: none, MaxLabels: 20},
			want:  []wantStatement{read},
		},
		{
			name:  "a rename",
			patch: store.AgentPatch{Name: &name, Labels: none, MaxLabels: 20},
			want:  []wantStatement{patchRename(name), ev, read},
		},
		{
			name:  "one addition",
			patch: store.AgentPatch{Name: nil, Labels: mustAgentLabelPatch(t, []string{"a"}, nil), MaxLabels: 20},
			want:  []wantStatement{patchAddition("a", 20), ev, read},
		},
		{
			name:  "one removal",
			patch: store.AgentPatch{Name: nil, Labels: mustAgentLabelPatch(t, nil, []string{"a"}), MaxLabels: 20},
			want:  []wantStatement{patchRemoval("a"), ev, read},
		},
		{
			name: "everything: rename, picture, app scopes, removals in order, additions in order, read",
			patch: store.AgentPatch{
				Name: &name, Picture: sprite, AppScopes: &some,
				Labels:    mustAgentLabelPatch(t, []string{"z", "b"}, []string{"y", "c"}),
				MaxLabels: 7, NarrowOnly: true,
			},
			want: []wantStatement{
				patchRename(name), ev, patchPicture(sprite), patchAppScopes(some, 1), patchRemoval("y"),
				patchRemoval("c"),
				patchAddition("z", 7), patchAddition("b", 7), read,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			// Every statement but the event and the agent read is a write; a patch with none has no event either.
			fake := newFake(patchRead(max(len(test.want)-2, 0), agentRow()))

			_, err := fake.store().PatchAgent(
				context.Background(), agentOwner, mustAgentID(t), test.patch, now, anEvent(store.EventAgentUpdate))
			checkErr(t, err, nil)

			checkBatch(t, fake, test.want...)
		})
	}
}

func TestPatchAgentPictureStatement(t *testing.T) {
	t.Parallel()

	for name, pic := range map[string]input.PicturePatch{
		"a sprite":                 mustPicturePatch(t, new("sprite:blazer")),
		"a null picture clears it": mustPicturePatch(t, nil),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(patchRead(1, agentRow()))

			_, err := fake.store().PatchAgent(context.Background(), agentOwner, mustAgentID(t), store.AgentPatch{
				Name: nil, Picture: pic, Labels: mustAgentLabelPatch(t, nil, nil), MaxLabels: 20,
			}, now, anEvent(store.EventAgentUpdate))
			checkErr(t, err, nil)

			checkBatch(t, fake, patchPicture(pic),
				wantEventIfChanged(anEvent(store.EventAgentUpdate), now), patchReadStatement())
		})
	}
}

// The cap's conflict is returned as the bare sentinel for the feature to name.
func TestPatchAgentTheLabelCapIsTheCallers(t *testing.T) {
	t.Parallel()

	notNull := store.Classify(dbError(
		"D1_ERROR: NOT NULL constraint failed: agent_labels.agent_id: SQLITE_CONSTRAINT_NOTNULL"))
	fake := newFake(failing(notNull))

	_, err := fake.store().PatchAgent(context.Background(), agentOwner, mustAgentID(t), store.AgentPatch{
		Name: nil, Labels: mustAgentLabelPatch(t, []string{"a"}, nil), MaxLabels: 20,
	}, now, anEvent(store.EventAgentUpdate))

	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("error = %v, want ErrConflict", err)
	}

	if _, isAPI := errors.AsType[*apierr.Error](err); isAPI {
		t.Errorf("the label cap %v is classified; the feature must decide that", err)
	}
}

func TestPatchAgentFailures(t *testing.T) {
	t.Parallel()

	patch := store.AgentPatch{Name: nil, Labels: mustAgentLabelPatch(t, []string{"a"}, nil), MaxLabels: 20}

	for _, f := range infraFailures(3, store.CodeAgentUpdateFailed, store.CodeAgentUpdateRejected, agentsUnavailable) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			_, err := fake.store().PatchAgent(
				context.Background(), agentOwner, mustAgentID(t), patch, now, anEvent(store.EventAgentUpdate))

			checkFailure(t, err, f)

			if errors.Is(err, store.ErrNotFound) {
				t.Error("a failure is reported as a missing agent")
			}
		})
	}
}

func TestPatchAgentDefects(t *testing.T) {
	t.Parallel()

	patch := store.AgentPatch{Name: nil, Labels: mustAgentLabelPatch(t, nil, nil), MaxLabels: 20}

	tests := []struct {
		name string
		rows [][]any
	}{
		{name: "two rows", rows: [][]any{agentRow(), agentRow()}},
		{name: "labels is not text", rows: [][]any{with(agentRow(), 5, int64(1))}},
		{name: "labels is NULL", rows: [][]any{with(agentRow(), 5, nil)}},
		{name: "labels is not JSON", rows: [][]any{with(agentRow(), 5, "a,b")}},
		{name: "labels is a JSON object", rows: [][]any{with(agentRow(), 5, `{"a":1}`)}},
		{name: "labels is a JSON string", rows: [][]any{with(agentRow(), 5, `"a"`)}},
		{name: "labels is JSON null", rows: [][]any{with(agentRow(), 5, `null`)}},
		{name: "labels holds a number", rows: [][]any{with(agentRow(), 5, `[1]`)}},
		{name: "labels holds null", rows: [][]any{with(agentRow(), 5, `[null]`)}},
		{name: "labels holds an array", rows: [][]any{with(agentRow(), 5, `[["a"]]`)}},
		{name: "labels is empty text", rows: [][]any{with(agentRow(), 5, "")}},
		{name: "labels is truncated JSON", rows: [][]any{with(agentRow(), 5, `["a"`)}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(patchRead(0, test.rows...))

			got, err := fake.store().PatchAgent(
				context.Background(), agentOwner, mustAgentID(t), patch, now, anEvent(store.EventAgentUpdate))

			checkErr(t, err, defectOf(store.CodeAgentUpdateRejected))

			if got.ID != "" {
				t.Errorf("a defective result returned %+v", got)
			}
		})
	}
}

func revokeStatements() []wantStatement {
	return []wantStatement{
		{
			fragments: []string{
				"UPDATE agents",

				// A revoked agent shows no library picture, so the one it showed can be deleted.
				"SET revoked_at = ?1, picture_id = NULL",
				"WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
			},
			args: []any{now.Unix(), agentTarget, agentOwner},
		},
		wantEventIfChanged(agentRevokeEvent, now),
		{
			fragments: []string{
				"UPDATE agents",

				"SET revoked_at = COALESCE(revoked_at, ?1)",
				"WHERE id = ?2 AND user_id = ?3",
				"RETURNING id, name, scopes, revoked_at, created_at,",
				agentLabelsColumn,
			},
			args: []any{now.Unix(), agentTarget, agentOwner},
		},
		{
			fragments: []string{

				"UPDATE secrets",
				"SET revoked_at = ?1",
				"WHERE id IN (SELECT id FROM api_keys WHERE agent_id = ?2 AND user_id = ?3 " +
					"UNION ALL SELECT id FROM oauth_grants_v4 WHERE agent_id = ?2 AND user_id = ?3 " +
					"UNION ALL SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id " +
					"WHERE g.agent_id = ?2 AND g.user_id = ?3)",

				"AND (revoked_at IS NULL OR revoked_at > ?1)",

				"AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NOT NULL)",
			},
			args: []any{now.Unix(), agentTarget, agentOwner},
		},
	}
}

func TestRevokeAgent(t *testing.T) {
	t.Parallel()

	revokedAt := int64(1_700_000_100)
	revoked := store.Agent{
		ID: agentTarget, UserID: agentOwner, Picture: "",
		Name: "build bot", Scopes: `["default:agent"]`, RevokedAt: &revokedAt, CreatedAt: 1_700_000_000,
		Labels: []string{},
	}

	tests := []struct {
		name    string
		outcome outcome
		want    store.Agent
		err     error
	}{
		{name: "revoked with two keys", outcome: agentRevoked(1, 2, agentRevokedRow()), want: revoked},
		{name: "revoked with no key left to revoke", outcome: agentRevoked(1, 0, agentRevokedRow()), want: revoked},
		{name: "already revoked, so nothing is recorded", outcome: agentRevoked(0, 0, agentRevokedRow()), want: revoked},
		{name: "no such agent", outcome: agentRevoked(0, 0), err: store.ErrNotFound},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(test.outcome)

			got, err := fake.store().RevokeAgent(context.Background(), agentOwner, mustAgentID(t), now, agentRevokeEvent)

			if !errors.Is(err, test.err) {
				t.Fatalf("error = %v, want %v", err, test.err)
			}

			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("agent = %+v, want %+v", got, test.want)
			}

			checkBatch(t, fake, revokeStatements()...)
		})
	}
}

func TestRevokeAgentFailures(t *testing.T) {
	t.Parallel()

	for _, f := range agentWriteFailures(4, store.CodeAgentRevokeFailed, store.CodeAgentRevokeRejected) {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()

			fake := newFake(f.outcome)

			_, err := fake.store().RevokeAgent(context.Background(), agentOwner, mustAgentID(t), now, agentRevokeEvent)

			checkFailure(t, err, f)

			if errors.Is(err, store.ErrNotFound) {
				t.Error("a failure is reported as a missing agent")
			}
		})
	}
}

func TestAgentQueriesAreChecked(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	for _, name := range []string{
		"agentListQuery", "adminAgentListQuery", "agentGetQuery", "adminAgentGetQuery",
		"insertAgentQuery", "insertAgentKeyQuery", "insertAgentLabelQuery",
		"insertSecretQuery",
		"agentPatchRenameQuery", "agentPatchReadQuery", "agentLabelAddQuery", "agentLabelRemoveQuery",
		"agentRevokeQuery", "agentRevokeFirstQuery", "agentRevokeKeysQuery", "agentPatchAppScopesQuery",
		"insertAgentByAgentQuery",
	} {
		if _, ok := queries[name]; !ok {
			t.Errorf("query %s was not found", name)
		}
	}
}

// An agent of another user must be neither seen nor changed; the key insert reads its owner
// from the agent's row.
func TestAgentQueriesScopeToTheOwner(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	for _, name := range []string{
		"agentListQuery", "agentGetQuery", "agentPatchRenameQuery", "agentPatchReadQuery",
		"agentLabelAddQuery", "agentLabelRemoveQuery", "agentRevokeQuery", "agentRevokeFirstQuery",
		"agentRevokeKeysQuery", "agentPatchAppScopesQuery",
	} {
		if !strings.Contains(squash(queries[name]), "user_id = ?") {
			t.Errorf("%s does not match on the owner:\n%s", name, queries[name])
		}
	}
}

func TestAgentCodes(t *testing.T) {
	t.Parallel()

	tests := []struct{ got, want string }{
		{store.CodeAgentListFailed, "agent_list_failed"},
		{store.CodeAgentListRejected, "agent_list_rejected"},
		{store.CodeAgentLookupFailed, "agent_lookup_failed"},
		{store.CodeAgentLookupRejected, "agent_lookup_rejected"},
		{store.CodeAgentCreateFailed, "agent_create_failed"},
		{store.CodeAgentCreateRejected, "agent_create_rejected"},
		{store.CodeAgentUpdateFailed, "agent_update_failed"},
		{store.CodeAgentUpdateRejected, "agent_update_rejected"},
		{store.CodeAgentRevokeFailed, "agent_revoke_failed"},
		{store.CodeAgentRevokeRejected, "agent_revoke_rejected"},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("code %q, want %q", test.got, test.want)
		}
	}
}

// The first page's bound sorts above every id input.ParseID accepts, in SQLite's BINARY
// collation, so `id < bound` holds for every agent. A format putting a character above 'g'
// in an id breaks this test, which would otherwise silently drop agents from the first page.
func TestAgentsFirstPageSortsAboveEveryID(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"the greatest id":                    agentLargestID,
		"the least id":                       "00000000-0000-0000-0000-000000000000",
		"a UUIDv7":                           "01900000-0000-7000-8000-000000000050",
		"the greatest id with a zero first":  "0fffffff-ffff-ffff-ffff-ffffffffffff",
		"the greatest id but the last digit": "ffffffff-ffff-ffff-ffff-fffffffffffe",
	}

	for position := range len(agentLargestID) {
		if agentLargestID[position] == '-' {
			continue
		}

		high := []byte("00000000-0000-0000-0000-000000000000")
		high[position] = 'f'
		tests[fmt.Sprintf("only position %d is f", position)] = string(high)

		low := []byte(agentLargestID)
		low[position] = '0'
		tests[fmt.Sprintf("only position %d is 0", position)] = string(low)
	}

	for name, id := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			parsed, err := input.ParseID(id)
			if err != nil {
				t.Fatalf("test bug: %q is not an id: %v", id, err)
			}

			if parsed.String() >= store.AgentsFirstPage {
				t.Errorf("id %q does not sort below the first page bound %q", id, store.AgentsFirstPage)
			}
		})
	}

	_, err := input.ParseID(store.AgentsFirstPage)
	if err == nil {
		t.Errorf("the first page bound %q parses as an id", store.AgentsFirstPage)
	}

	for _, c := range "0123456789abcdef-" {
		if string(c) >= store.AgentsFirstPage {
			t.Errorf("id character %q does not sort below %q", c, store.AgentsFirstPage)
		}
	}
}

// The list and the read carry the same reach text but for placeholder numbers, so they cannot
// disagree about what a reach allows.
func TestAgentReachIsOneRule(t *testing.T) {
	t.Parallel()

	queries := packageQueries(t)

	numbered := regexp.MustCompile(`\?\d`)
	reach := regexp.MustCompile(`\(\?\d = 0 OR .*?ra\.user_id = agents\.user_id\)\)\)`)

	conditions := map[string]string{}

	for _, name := range []string{"agentListQuery", "agentGetQuery"} {
		found := reach.FindAllString(squash(queries[name]), -1)
		if len(found) != 1 {
			t.Fatalf("%s holds %d reach conditions, want one:\n%s", name, len(found), squash(queries[name]))
		}

		conditions[name] = numbered.ReplaceAllString(found[0], "?")
	}

	if conditions["agentListQuery"] != conditions["agentGetQuery"] {
		t.Errorf("the reach differs:\n%s\n%s", conditions["agentListQuery"], conditions["agentGetQuery"])
	}

	for name, text := range conditions {
		for _, want := range []string{
			"? = 0 OR (? = 1 AND agents.sandbox_id IS ?)",
			"(? = 2 AND EXISTS (SELECT 1 FROM orgs rg JOIN org_admins ra ON ra.org_id = rg.id " +
				"WHERE rg.id = agents.sandbox_id AND rg.kind = ? AND ra.user_id = agents.user_id))",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: the reach lacks %q:\n%s", name, want, text)
			}
		}
	}
}

// reachSQL is written out on purpose: changing what a reach allows is a security change and
// must change these lines with it.
func reachSQL(mode, sandbox, kind string) string {
	return "(" + mode + " = 0 OR (" + mode + " = 1 AND agents.sandbox_id IS " + sandbox + ") " +
		"OR (" + mode + " = 2 AND EXISTS (SELECT 1 FROM orgs rg JOIN org_admins ra ON ra.org_id = rg.id " +
		"WHERE rg.id = agents.sandbox_id AND rg.kind = " + kind + " AND ra.user_id = agents.user_id)))"
}
