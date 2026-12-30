package agents_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/agents"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

func TestAdminListWalksAgentsAcrossOwners(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, "alpha", 1, nil))
	rg.seed(userB, stored(agentB1, "bravo", 2, nil))
	session := rg.signIn(userA, roleAdmin)

	first := rg.as(session, http.MethodGet, adminCollection+"?limit=1", "")
	page := decodeAdminList(t, first)
	if len(page.Agents) != 1 || page.Agents[0].ID != agentB1 || page.Agents[0].UserID != userB || page.Next != agentB1 {
		t.Fatalf("first admin page = %+v, want B's agent and its cursor", page)
	}

	second := rg.as(session, http.MethodGet, adminCollection+"?limit=1&cursor="+page.Next, "")
	last := decodeAdminList(t, second)
	if len(last.Agents) != 1 || last.Agents[0].ID != agentA1 || last.Agents[0].UserID != userA || last.Next != "" {
		t.Fatalf("second admin page = %+v, want A's agent without a next cursor", last)
	}

	wantCalls := []storeCall{
		{method: methodAdminList, limit: 1},
		{method: methodAdminList, cursor: agentB1, limit: 1},
	}
	if !reflect.DeepEqual(rg.store.calls, wantCalls) {
		t.Errorf("store calls = %+v, want global list calls %+v", rg.store.calls, wantCalls)
	}
}

func TestAdminListRejectsLabelFilter(t *testing.T) {
	t.Parallel()

	const message = "admin agent listings do not support filtering by label"

	for _, query := range []struct {
		name  string
		query string
	}{
		{name: "valid label", query: "?label=prod"},
		{name: "empty label", query: "?label="},
		{name: "missing value", query: "?label"},
		{name: "repeated labels", query: "?label=prod&label=web"},
		{name: "with sandbox filter", query: "?label=prod&sandbox=" + sandboxMine},
	} {
		t.Run(query.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rec := rg.as(rg.signIn(userA, roleAdmin), http.MethodGet, adminCollection+query.query, "")

			wantFailure(t, rg, rec, http.StatusBadRequest,
				errorBody(agents.CodeLabelFilterUnsupported, message), agents.CodeLabelFilterUnsupported)
			if len(rg.store.calls) != 0 {
				t.Errorf("unsupported query reached the store: %+v", rg.store.calls)
			}
		})
	}
}

func TestAdminListCanFilterBySandbox(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, withSandbox(stored(agentA1, "mine", 1, nil), sandboxMine))
	rg.seed(userB, withSandbox(stored(agentB1, "other", 2, nil), sandboxOther))

	page := decodeAdminList(t, rg.as(rg.signIn(userA, roleAdmin), http.MethodGet,
		adminCollection+"?sandbox="+sandboxMine, ""))
	if len(page.Agents) != 1 || page.Agents[0].ID != agentA1 ||
		page.Agents[0].SandboxID == nil || *page.Agents[0].SandboxID != sandboxMine {
		t.Fatalf("sandbox-filtered admin page = %+v, want only the matching agent with sandboxId %s", page, sandboxMine)
	}
	if !reflect.DeepEqual(rg.store.calls, []storeCall{{method: methodAdminList, limit: 25, sandbox: sandboxMine}}) {
		t.Errorf("store calls = %+v, want the sandbox filter forwarded", rg.store.calls)
	}
}

func TestAdminGetReturnsSandboxIDOnlyForSandboxedAgents(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, "alpha", 1, nil))
	rg.seed(userB, withSandbox(stored(agentB1, "boxed", 2, nil), sandboxOther))
	session := rg.signIn(userA, roleAdmin)

	ordinaryRec := rg.as(session, http.MethodGet, adminItemPrefix+agentA1, "")
	if ordinaryRec.Code != http.StatusOK {
		t.Fatalf("ordinary admin get status = %d, body = %s", ordinaryRec.Code, ordinaryRec.Body.String())
	}

	var ordinary map[string]any
	err := json.Unmarshal(ordinaryRec.Body.Bytes(), &ordinary)
	if err != nil {
		t.Fatalf("decode ordinary admin agent: %v", err)
	}
	if _, present := ordinary["sandboxId"]; present {
		t.Errorf("ordinary admin agent sandboxId = %v, want absent", ordinary["sandboxId"])
	}

	boxed := decodeAdminAgent(t, rg.as(session, http.MethodGet, adminItemPrefix+agentB1, ""))
	if boxed.SandboxID == nil || *boxed.SandboxID != sandboxOther {
		t.Errorf("sandboxed admin agent sandboxId = %v, want %s", boxed.SandboxID, sandboxOther)
	}
}

func TestAdminGetReadsAnotherOwnersAgent(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, "alpha", 1, nil))
	rg.seed(userB, stored(agentB1, "bravo", 2, nil))

	rec := rg.as(rg.signIn(userA, roleAdmin), http.MethodGet, adminItemPrefix+agentB1, "")
	got := decodeAdminAgent(t, rec)
	if got.ID != agentB1 || got.UserID != userB || got.Name != "bravo" {
		t.Errorf("admin get = %+v, want B's agent", got)
	}
	if !reflect.DeepEqual(rg.store.calls, []storeCall{{method: methodAdminGet, id: agentB1}}) {
		t.Errorf("store calls = %+v, want one global lookup", rg.store.calls)
	}
}

func TestAdminAgentReadsRequireAdminAndReadScope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		owner  string
		role   string
		scopes scope.List
		body   string
		code   string
	}{
		{name: "member session", owner: userA, role: roleMember,
			body: errorBody("forbidden", "administrator access is required"), code: "forbidden"},
		{name: "admin key without read scope", owner: userA, role: roleAdmin, scopes: scope.List{string(scope.AgentUpdate)},
			body: errorBody("insufficient_scope", "this credential lacks the scope agent:read"), code: "insufficient_scope"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			rg.seed(userB, stored(agentB1, "bravo", 2, nil))

			var rec *httptest.ResponseRecorder
			if tt.scopes == nil {
				rec = rg.as(rg.signIn(tt.owner, tt.role), http.MethodGet, adminCollection, "")
			} else {
				header := rg.signInKey(keySpec{owner: tt.owner, role: tt.role, scope: tt.scopes})
				rec = rg.withKey(header, http.MethodGet, adminCollection, "")
			}

			wantFailure(t, rg, rec, http.StatusForbidden, tt.body, tt.code)
			if len(rg.store.calls) != 0 {
				t.Errorf("unauthorized request reached the store: %+v", rg.store.calls)
			}
		})
	}
}

func TestAgentReadOnlyAdminKeyCannotWriteAgents(t *testing.T) {
	t.Parallel()

	rg := newRig(t)
	rg.seed(userA, stored(agentA1, "alpha", 1, nil))
	header := rg.signInKey(keySpec{owner: userA, role: roleAdmin, scope: scope.List{string(scope.AgentRead)}})

	list := rg.withKey(header, http.MethodGet, adminCollection, "")
	if list.Code != http.StatusOK {
		t.Fatalf("list with agent:read key = %d %s, want 200", list.Code, list.Body)
	}

	read := rg.withKey(header, http.MethodGet, adminItemPrefix+agentA1, "")
	if read.Code != http.StatusOK {
		t.Fatalf("read with agent:read key = %d %s, want 200", read.Code, read.Body)
	}

	for _, tc := range []struct {
		method, target, body, scopeName string
	}{
		{method: http.MethodPost, target: collection, body: bodyAssistant, scopeName: string(scope.AgentCreate)},
		{method: http.MethodPatch, target: itemPrefix + agentA1, body: bodyX, scopeName: string(scope.AgentUpdate)},
		{method: http.MethodDelete, target: itemPrefix + agentA1, scopeName: string(scope.AgentRevoke)},
	} {
		rg.logged = nil
		rec := rg.withKey(header, tc.method, tc.target, tc.body)
		wantFailure(t, rg, rec, http.StatusForbidden,
			errorBody("insufficient_scope", "this credential lacks the scope "+tc.scopeName), "insufficient_scope")
	}

	want := []storeCall{{method: methodAdminList, limit: 25}, {method: methodAdminGet, id: agentA1}}
	if !reflect.DeepEqual(rg.store.calls, want) {
		t.Errorf("store calls = %+v, want only the admin reads %+v", rg.store.calls, want)
	}
}

func decodeAdminList(t *testing.T, rec *httptest.ResponseRecorder) agents.ListResponse {
	t.Helper()

	if rec.Code != http.StatusOK {
		t.Fatalf("admin list = %d %s, want 200", rec.Code, rec.Body)
	}

	var page agents.ListResponse
	err := json.Unmarshal(rec.Body.Bytes(), &page)
	if err != nil {
		t.Fatal(err)
	}

	return page
}

func decodeAdminAgent(t *testing.T, rec *httptest.ResponseRecorder) agents.Agent {
	t.Helper()

	if rec.Code != http.StatusOK {
		t.Fatalf("admin get = %d %s, want 200", rec.Code, rec.Body)
	}

	var agent agents.Agent
	err := json.Unmarshal(rec.Body.Bytes(), &agent)
	if err != nil {
		t.Fatal(err)
	}

	return agent
}
