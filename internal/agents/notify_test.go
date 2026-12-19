package agents_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// notifyCase is one request to the agent routes and who the notifier must have been told of.
type notifyCase struct {
	name    string
	method  string
	target  string
	body    string
	prepare func(*rig)
	status  int
	want    []syncout.Subject
}

const bodyRename = `{"name":"renamed"}`

// seeded puts an agent of the signed-in user in the store.
func seeded(revokedAt *int64) func(*rig) {
	return func(rg *rig) { rg.seed(userA, stored(agentA1, nameAlpha, 100, revokedAt)) }
}

// failing puts an agent in the store and makes the store fail method.
func failing(method, code string) func(*rig) {
	return func(rg *rig) {
		rg.seed(userA, stored(agentA1, nameAlpha, 100, nil))
		rg.store.failures[method] = unavailableErr(code)
	}
}

func createNotifyCases() []notifyCase {
	return []notifyCase{
		{
			name: "a create", method: http.MethodPost, target: collection, body: bodyAssistant,
			status: http.StatusCreated, want: []syncout.Subject{syncout.Agent(newAgentID)},
		},
		{
			name: "a create the store refuses", method: http.MethodPost, target: collection, body: bodyAssistant,
			prepare: func(rg *rig) { rg.store.failures[methodCreate] = store.Classify(errNotNull) },
			status:  http.StatusConflict,
		},
		{
			name: "a create the database fails", method: http.MethodPost, target: collection, body: bodyAssistant,
			prepare: func(rg *rig) { rg.store.failures[methodCreate] = unavailableErr("agent_create_failed") },
			status:  http.StatusServiceUnavailable,
		},
		{
			name: "a create that is not valid", method: http.MethodPost, target: collection, body: `{}`,
			status: http.StatusBadRequest,
		},
	}
}

func patchNotifyCases() []notifyCase {
	target := itemPrefix + agentA1

	return []notifyCase{
		{
			name: "a rename", method: http.MethodPatch, target: target, body: bodyRename, prepare: seeded(nil),
			status: http.StatusOK, want: []syncout.Subject{syncout.Agent(agentA1)},
		},
		{
			// The store leaves a revoked agent as it was, so nothing changed for anyone to be told of.
			name: "a rename of a revoked agent", method: http.MethodPatch, target: target, body: bodyRename,
			prepare: seeded(new(int64(150))), status: http.StatusConflict,
		},
		{
			name: "a rename of an agent that does not exist", method: http.MethodPatch, target: itemPrefix + nobody,
			body: bodyRename, status: http.StatusNotFound,
		},
		{
			name: "a rename the database fails", method: http.MethodPatch, target: target, body: bodyRename,
			prepare: failing(methodPatch, "agent_update_failed"), status: http.StatusServiceUnavailable,
		},
	}
}

func revokeAndReadNotifyCases() []notifyCase {
	target := itemPrefix + agentA1

	return []notifyCase{
		{
			name: "a revocation", method: http.MethodDelete, target: target, prepare: seeded(nil),
			status: http.StatusOK, want: []syncout.Subject{syncout.Agent(agentA1)},
		},
		{
			name: "a revocation of an agent that does not exist", method: http.MethodDelete, target: itemPrefix + nobody,
			status: http.StatusNotFound,
		},
		{
			name: "a revocation the database fails", method: http.MethodDelete, target: target,
			prepare: failing(methodRevoke, "agent_revoke_failed"), status: http.StatusServiceUnavailable,
		},
		{name: "a read", method: http.MethodGet, target: target, prepare: seeded(nil), status: http.StatusOK},
		{name: "a list", method: http.MethodGet, target: collection, prepare: seeded(nil), status: http.StatusOK},
	}
}

// TestOnlyAWriteThatChangedAnAgentTellsTheNotifier: a create, a change and a revocation that the store accepted
// name the one agent they touched, once, and nothing else does: not a read, not a refused write, not a change of a
// revoked agent, which the store leaves as it was.
func TestOnlyAWriteThatChangedAnAgentTellsTheNotifier(t *testing.T) {
	t.Parallel()

	tests := slices.Concat(createNotifyCases(), patchNotifyCases(), revokeAndReadNotifyCases())

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rg := newRig(t)
			if tt.prepare != nil {
				tt.prepare(rg)
			}

			rec := rg.as(rg.signIn(userA, roleMember), tt.method, tt.target, tt.body)
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d; body %s", rec.Code, tt.status, rec.Body.String())
			}

			if !slices.Equal(rg.told, tt.want) {
				t.Errorf("told %v, want %v", rg.told, tt.want)
			}
		})
	}
}
