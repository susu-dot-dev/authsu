package agents_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/susu-dot-dev/authsu/internal/agents"
	"github.com/susu-dot-dev/authsu/internal/apierr"
	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/config"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/seal"
	"github.com/susu-dot-dev/authsu/internal/store"
	"github.com/susu-dot-dev/authsu/internal/syncout"
)

// *store.Store is what runs in production, so it must satisfy the interface the
// routes are written against.
var _ agents.Store = (*store.Store)(nil)

// Causes the tests inject. They are only ever in the log, never in a response.
var (
	errDB      = errors.New("INSERT INTO agents: database is on fire")
	errEntropy = errors.New("the entropy source is broken")
	errNotNull = errors.New("D1_ERROR: SQLITE_CONSTRAINT_NOTNULL: NOT NULL")
)

// Users, agents and deployment settings.
const (
	userA = "00000000-0000-7000-8000-00000000000a"
	userB = "00000000-0000-7000-8000-00000000000b"

	// Agents of user A, user B, and one nobody has.
	agentA1 = "00000000-0000-7000-8000-0000000000a1"
	agentA2 = "00000000-0000-7000-8000-0000000000a2"
	agentA3 = "00000000-0000-7000-8000-0000000000a3"
	agentB1 = "00000000-0000-7000-8000-0000000000b1"
	// agentB0 sorts below every other agent, so a cursor at an agent of user A
	// still has one of user B's below it.
	agentB0 = "00000000-0000-7000-8000-000000000001"
	nobody  = "00000000-0000-7000-8000-0000000000ee"

	// newAgentID is the id NewID hands out first, for the new agent, and
	// newKeyID the one it hands out second, for the agent's key.
	newAgentID = "00000000-0000-7000-8000-0000000000cc"
	newKeyID   = "00000000-0000-7000-8000-0000000000dd"

	roleMember = "member"
	roleAdmin  = auth.RoleAdmin

	jsonType = "application/json"

	// Names of the routes, and of cases several tables share.
	routeList   = "list"
	routeCreate = "create"
	routeGet    = "get"
	routePatch  = "patch"
	routeRevoke = "revoke"
	nameAlpha   = "alpha"

	// Names of the malformed-input cases that the id, label and scope tables
	// share.
	caseUpper    = "upper case"
	caseNUL      = "a NUL"
	caseWildcard = "a wildcard"

	// Codes that several tables name.
	codeUnknownField = "unknown_field"
	codeInvalidName  = "invalid_agent_name"
	codeInvalidJSON  = "invalid_json"
	codeFieldType    = "invalid_field_type"
	codeNotFound     = "agent_not_found"
	codeInvalidID    = "invalid_id"
	codeInvalidText  = "invalid_text"
	codeLimit        = "invalid_limit"
	codeCursor       = "invalid_cursor"
	codeNoRoute      = "not_found"
	codeDuplicate    = "duplicate_field"
	codeNotAllowed   = "method_not_allowed"

	// fieldName is the member of a body that names an agent.
	fieldName = "name"

	// Bodies several tables send.
	bodyX         = `{"name":"x"}`
	bodyAssistant = `{"name":"assistant"}`
	bodyRenamed   = `{"name":"renamed"}`
	itemPattern   = "/api/agent/{id}"

	collection = "/api/agent"
	itemPrefix = "/api/agent/"

	adminCollection        = "/api/admin/agent"
	adminItemPrefix        = "/api/admin/agent/"
	adminCollectionPattern = "/api/admin/agent"
	adminItemPattern       = "/api/admin/agent/{id}"
)

// Names of the methods of fakeStore, for its call log and its programmed
// failures.
const (
	methodList      = "ListAgents"
	methodAdminList = "ListAdminAgents"
	methodGet       = "GetAgent"
	methodAdminGet  = "GetAdminAgent"
	methodCreate    = "CreateAgent"
	methodPatch     = "PatchAgent"
	methodRevoke    = "RevokeAgent"
)

// unavailableErr is how the store reports a database that failed: 503 under
// the operation's code.
func unavailableErr(code string) *apierr.Error {
	return apierr.New(apierr.Unavailable, code, "agents are temporarily unavailable").WithCause(errDB)
}

// internalErr is how the store reports a write the schema rejected, or a result
// that is not the shape promised: 500 under the operation's code.
func internalErr(code string) *apierr.Error {
	return apierr.New(apierr.Internal, code, "internal error").WithCause(errDB)
}

// storeCall is one call to the fake store, with everything it was given.
type storeCall struct {
	method string
	owner  string
	id     string
	// cursor is the cursor's id, "" for the first page.
	cursor string
	limit  int
	now    time.Time
	// agent is the NewAgent of a create.
	agent store.NewAgent
	// patch is the AgentPatch of a patch.
	patch store.AgentPatch
	// label is the label filter of a list, "" for none; and sandbox the sandbox
	// filter, "" for none.
	label   string
	sandbox string
	// confined and confinedTo are the reach a list or a get was made with: an
	// agent's (confined, to its sandbox or to none) and not the user's.
	confined   bool
	confinedTo string
	// audit is the event a create or a revoke was given.
	audit store.Audit
}

// fakeSandbox is a sandbox as the fake database holds it: who administers it,
// and whether it is usable. A sandbox that is expired, or is not a sandbox at
// all (a standard organization), is not one an agent can be created in.
type fakeSandbox struct {
	admin   string
	expired bool
}

// ownedAgent is an agent as the fake database holds it: with its owner.
type ownedAgent struct {
	owner string
	agent store.Agent
}

// fakeStore is the agent store: the rows of every user, scoped by owner as the
// real one is, with a programmable failure per method. It records every call.
type fakeStore struct {
	rows []ownedAgent
	// library is each owner's pictures: id to token. A library picture is shown only for the owner who holds it.
	library map[string]map[string]string
	// sandboxes are the sandboxes that exist, by id.
	sandboxes map[string]fakeSandbox
	// failures are returned by the named method instead of its normal outcome.
	failures map[string]error
	calls    []storeCall
}

// ListAgents is the contract of store.ListAgents: the agents the reach allows
// with an id below the cursor, newest first, at most limit, only those with the
// filter's label and in the filter's sandbox when they are set, and Next set when
// more remain.
func (f *fakeStore) ListAgents(
	_ context.Context, reach store.AgentReach, cursor input.Cursor, limit input.PageLimit, filter store.AgentFilter,
) (store.AgentPage, error) {
	before := ""
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	want := ""
	if label, ok := filter.Label.Label(); ok {
		want = label.String()
	}

	inSandbox := ""
	if sandbox, ok := filter.Sandbox.Sandbox(); ok {
		inSandbox = sandbox.String()
	}

	f.calls = append(f.calls, storeCall{
		method: methodList, owner: reach.Owner(), cursor: before, limit: limit.Int(), label: want, sandbox: inSandbox,
		confined: reach.Confined(), confinedTo: reach.Sandbox(),
	})

	err := f.fail(methodList)
	if err != nil {
		return store.AgentPage{}, err
	}

	mine := f.matching(reach, before, want, inSandbox)

	slices.SortFunc(mine, func(a, b store.Agent) int { return cmp.Compare(b.ID, a.ID) })

	if len(mine) <= limit.Int() {
		return store.AgentPage{Agents: mine, Next: ""}, nil
	}

	mine = mine[:limit.Int()]

	return store.AgentPage{Agents: mine, Next: mine[len(mine)-1].ID}, nil
}

func (f *fakeStore) ListAdminAgents(
	_ context.Context, cursor input.Cursor, limit input.PageLimit, sandboxFilter input.SandboxFilter,
) (store.AgentPage, error) {
	before := ""
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	inSandbox := ""
	if sandbox, ok := sandboxFilter.Sandbox(); ok {
		inSandbox = sandbox.String()
	}

	f.calls = append(f.calls, storeCall{
		method: methodAdminList, cursor: before, limit: limit.Int(), sandbox: inSandbox,
	})

	err := f.fail(methodAdminList)
	if err != nil {
		return store.AgentPage{}, err
	}

	var all []store.Agent
	for _, row := range f.rows {
		if listed(row.agent, before, "", inSandbox) {
			all = append(all, f.shown(row.owner, normalised(row.agent)))
		}
	}

	slices.SortFunc(all, func(a, b store.Agent) int { return cmp.Compare(b.ID, a.ID) })

	if len(all) <= limit.Int() {
		return store.AgentPage{Agents: all}, nil
	}

	all = all[:limit.Int()]

	return store.AgentPage{Agents: all, Next: all[len(all)-1].ID}, nil
}

// GetAgent is the contract of store.GetAgent.
func (f *fakeStore) GetAgent(_ context.Context, reach store.AgentReach, id input.ID) (store.Agent, error) {
	f.calls = append(f.calls, storeCall{
		method: methodGet, owner: reach.Owner(), id: id.String(), confined: reach.Confined(), confinedTo: reach.Sandbox(),
	})

	err := f.fail(methodGet)
	if err != nil {
		return store.Agent{}, err
	}

	at, ok := f.find(reach.Owner(), id.String())
	if !ok || !f.reaches(reach, f.rows[at].agent) {
		return store.Agent{}, store.ErrNotFound
	}

	return f.shown(reach.Owner(), normalised(f.rows[at].agent)), nil
}

func (f *fakeStore) GetAdminAgent(_ context.Context, id input.ID) (store.Agent, error) {
	f.calls = append(f.calls, storeCall{method: methodAdminGet, id: id.String()})

	err := f.fail(methodAdminGet)
	if err != nil {
		return store.Agent{}, err
	}

	at := slices.IndexFunc(f.rows, func(row ownedAgent) bool { return row.agent.ID == id.String() })
	if at < 0 {
		return store.Agent{}, store.ErrNotFound
	}

	row := f.rows[at]
	return f.shown(row.owner, normalised(row.agent)), nil
}

// normalised returns agent with a non-nil, sorted label list, as the store
// returns it.
func normalised(agent store.Agent) store.Agent {
	agent.Labels = slices.Sorted(slices.Values(agent.Labels))
	if agent.Labels == nil {
		agent.Labels = []string{}
	}

	return agent
}

// CreateAgent is the contract of store.CreateAgent. A programmed failure is
// returned before anything is written.
func (f *fakeStore) CreateAgent(_ context.Context, agent store.NewAgent) (store.CreatedAgent, error) {
	f.calls = append(f.calls, storeCall{method: methodCreate, owner: agent.Owner, agent: agent})

	err := f.fail(methodCreate)
	if err != nil {
		return store.CreatedAgent{}, err
	}

	// The picture is judged in the write: a library picture that is not the owner's fails the whole create.
	if !f.mayShow(agent.Owner, agent.Picture.String(), agent.Picture.String() != "") {
		return store.CreatedAgent{}, store.ErrPictureNotFound
	}

	scopes, sandbox, err := f.inherited(agent)
	if err != nil {
		return store.CreatedAgent{}, err
	}

	// The contract: the app scopes are within those of the bounding agent's row as
	// the write reads it, or nothing is written.
	err = f.boundAppScopes(agent)
	if err != nil {
		return store.CreatedAgent{}, err
	}

	// The contract: the labels are written with the agent, in the same batch.
	labels := make([]string, 0, len(agent.Labels.Labels()))
	for _, label := range agent.Labels.Labels() {
		labels = append(labels, label.String())
	}

	f.rows = append(f.rows, ownedAgent{owner: agent.Owner, agent: store.Agent{
		ID: agent.ID, UserID: agent.Owner, Name: agent.Name.String(), Scopes: scopes,
		RevokedAt: nil, CreatedAt: agent.CreatedAt.Unix(),
		Labels: labels, SandboxID: sandbox, Picture: agent.Picture.String(), AppScopes: agent.AppScopes,
	}})

	// The contract: what the row holds is what is returned.
	created := store.CreatedAgent{
		Scopes: scopes, SandboxID: "", AppScopes: agent.AppScopes,
		Picture: f.shown(agent.Owner, store.Agent{Picture: agent.Picture.String()}).Picture,
	}
	if sandbox != nil {
		created.SandboxID = *sandbox
	}

	return created, nil
}

// PatchAgent is the contract of store.PatchAgent: the whole patch takes effect
// or none of it does, and a NarrowOnly patch whose app scopes are not within the agent's own is
// store.ErrAppScopesExceeded. A revoked agent is returned as it is. The removals are
// applied before the additions, an added label the agent has is a no-op, and a
// patch that would leave the agent over patch.MaxLabels is ErrConflict.
func (f *fakeStore) PatchAgent(
	_ context.Context, owner string, id input.ID, patch store.AgentPatch, now time.Time, audit store.Audit,
) (store.Agent, error) {
	f.calls = append(f.calls,
		storeCall{method: methodPatch, owner: owner, id: id.String(), patch: patch, now: now, audit: audit})

	err := f.fail(methodPatch)
	if err != nil {
		return store.Agent{}, err
	}

	at, ok := f.find(owner, id.String())
	if !ok {
		return store.Agent{}, store.ErrNotFound
	}

	if f.rows[at].agent.RevokedAt != nil {
		return f.shown(owner, normalised(f.rows[at].agent)), nil
	}

	// The picture is judged in the write: a library picture that is not the owner's fails the whole patch.
	if !f.mayShow(owner, patch.Picture.Value(), patch.Picture.State() == input.PatchSet) {
		return store.Agent{}, store.ErrPictureNotFound
	}

	// The bound is part of the batch: a list beyond it fails the whole patch, as the real write's NOT NULL does.
	if narrowRefuses(patch, f.rows[at].agent) {
		return store.Agent{}, errors.Join(store.ErrAppScopesExceeded, store.ErrConflict)
	}

	updated, err := applyLabels(f.rows[at].agent, patch)
	if err != nil {
		return store.Agent{}, err
	}

	if patch.Name != nil {
		updated.Name = patch.Name.String()
	}

	updated = applyPictureAndAppScopes(updated, patch)

	f.rows[at].agent = updated

	return f.shown(owner, normalised(updated)), nil
}

// applyLabels is the part of a patch that changes the labels: the removals come first, an added label the agent has
// is a no-op, and a patch that would leave the agent over the cap is store.ErrConflict.
func applyLabels(agent store.Agent, patch store.AgentPatch) (store.Agent, error) {
	agent.Labels = slices.Clone(agent.Labels)

	for _, label := range patch.Labels.Remove() {
		agent.Labels = slices.DeleteFunc(agent.Labels, func(have string) bool { return have == label.String() })
	}

	for _, label := range patch.Labels.Add() {
		if slices.Contains(agent.Labels, label.String()) {
			continue
		}

		if len(agent.Labels) >= patch.MaxLabels {
			return store.Agent{}, store.ErrConflict
		}

		agent.Labels = append(agent.Labels, label.String())
	}

	return agent, nil
}

// narrowRefuses is whether a patch that may only narrow names an app scope the agent does not hold.
func narrowRefuses(patch store.AgentPatch, agent store.Agent) bool {
	return patch.NarrowOnly && patch.AppScopes != nil && !patch.AppScopes.SubsetOf(agent.AppScopes)
}

// applyPictureAndAppScopes is the part of a patch that changes the picture and the app scopes. The contract: a
// picture is set or cleared whole, and app scopes replace the stored list whole.
func applyPictureAndAppScopes(agent store.Agent, patch store.AgentPatch) store.Agent {
	switch patch.Picture.State() {
	case input.PatchSet:
		agent.Picture = patch.Picture.Value()
	case input.PatchNull:
		agent.Picture = ""
	case input.PatchAbsent:
	}

	if patch.AppScopes != nil {
		agent.AppScopes = *patch.AppScopes
	}

	return agent
}

// RevokeAgent is the contract of store.RevokeAgent: an agent already revoked
// keeps its earlier time.
func (f *fakeStore) RevokeAgent(
	_ context.Context, owner string, id input.ID, now time.Time, audit store.Audit,
) (store.Agent, error) {
	f.calls = append(f.calls, storeCall{method: methodRevoke, owner: owner, id: id.String(), now: now, audit: audit})

	err := f.fail(methodRevoke)
	if err != nil {
		return store.Agent{}, err
	}

	at, ok := f.find(owner, id.String())
	if !ok {
		return store.Agent{}, store.ErrNotFound
	}

	if f.rows[at].agent.RevokedAt == nil {
		unix := now.Unix()
		f.rows[at].agent.RevokedAt = &unix
	}

	return normalised(f.rows[at].agent), nil
}

// mayShow is the contract of a write that sets a picture: a library picture ("picture:<id>") is the owner's, or the
// write is refused whole. Any other descriptor needs no library. set is false for a write that does not set one.
func (f *fakeStore) mayShow(owner, descriptor string, set bool) bool {
	id, library := strings.CutPrefix(descriptor, input.LibraryPrefix)
	if !set || !library {
		return true
	}

	return f.library[owner][id] != ""
}

// shown is the contract of a read of a picture column: a library descriptor is the stored-object descriptor of the
// picture it names, which is none if the picture is gone.
func (f *fakeStore) shown(owner string, agent store.Agent) store.Agent {
	agent.UserID = owner

	if id, library := strings.CutPrefix(agent.Picture, input.LibraryPrefix); library {
		agent.Picture = ""
		if token := f.library[owner][id]; token != "" {
			agent.Picture = media.UploadPrefix + token
		}
	}

	return agent
}

// boundAppScopes is the app scopes bound of a create: when the create names a
// bounding agent, its app scopes must be within the app scopes of that agent's row
// (the owner's, and not revoked), or the write is refused as store.ErrAppScopesExceeded
// wrapping the conflict, as the real write is.
func (f *fakeStore) boundAppScopes(agent store.NewAgent) error {
	if agent.AppScopesBoundBy == "" {
		return nil
	}

	at, ok := f.find(agent.Owner, agent.AppScopesBoundBy)
	if !ok || f.rows[at].agent.RevokedAt != nil || !agent.AppScopes.SubsetOf(f.rows[at].agent.AppScopes) {
		return errors.Join(store.ErrAppScopesExceeded, store.ErrConflict)
	}

	return nil
}

// reaches is the reach's rule: a confined reach allows only agents whose
// sandbox is exactly its own (none equals none), an administered one only agents
// in a sandbox the owner administers, and an unconfined one allows every agent of
// the owner.
func (f *fakeStore) reaches(reach store.AgentReach, agent store.Agent) bool {
	if reach.Administered() {
		return agent.SandboxID != nil && f.sandboxes[*agent.SandboxID].admin == reach.Owner()
	}

	if !reach.Confined() {
		return true
	}

	if agent.SandboxID == nil {
		return reach.Sandbox() == ""
	}

	return *agent.SandboxID == reach.Sandbox()
}

// inherited is the scopes and sandbox a create writes: the creating agent's, read
// from its row, for an agent's create; the ones offered for a user's.
func (f *fakeStore) inherited(agent store.NewAgent) (string, *string, error) {
	if agent.CreatedBy == "" {
		return f.offered(agent)
	}

	at, ok := f.find(agent.Owner, agent.CreatedBy)
	if !ok || f.rows[at].agent.RevokedAt != nil {
		return "", nil, store.ErrConflict
	}

	creator := f.rows[at].agent
	if creator.SandboxID != nil && f.sandboxes[*creator.SandboxID].expired {
		return "", nil, store.ErrConflict
	}

	return creator.Scopes, creator.SandboxID, nil
}

// offered is the sandbox a user's create names, or the refusal of it.
func (f *fakeStore) offered(agent store.NewAgent) (string, *string, error) {
	named := agent.Sandbox.String()
	if named == "" {
		return agent.Scopes.JSON(), nil, nil
	}

	have, ok := f.sandboxes[named]
	if !ok || have.admin != agent.Owner || have.expired {
		return "", nil, errors.Join(store.ErrSandboxUnavailable, store.ErrConflict)
	}

	return agent.Scopes.JSON(), &named, nil
}

// matching is the agents the reach allows with an id below before (any, when it
// is ""), with the label (any, when it is "") and in the sandbox (any, when it is
// "").
func (f *fakeStore) matching(reach store.AgentReach, before, label, sandbox string) []store.Agent {
	var mine []store.Agent

	for _, row := range f.rows {
		if row.owner == reach.Owner() && f.reaches(reach, row.agent) && listed(row.agent, before, label, sandbox) {
			mine = append(mine, normalised(row.agent))
		}
	}

	return mine
}

// listed is the part of a list's match that is a filter: the id below the
// cursor, the label and the sandbox, each of them any when it is "".
func listed(agent store.Agent, before, label, sandbox string) bool {
	below := before == "" || agent.ID < before
	labelled := label == "" || slices.Contains(agent.Labels, label)
	inSandbox := sandbox == "" || (agent.SandboxID != nil && *agent.SandboxID == sandbox)

	return below && labelled && inSandbox
}

// fail is the failure programmed for method, if any.
func (f *fakeStore) fail(method string) error { return f.failures[method] }

// find returns the position of the agent of owner with id.
func (f *fakeStore) find(owner, id string) (int, bool) {
	at := slices.IndexFunc(f.rows, func(row ownedAgent) bool { return row.owner == owner && row.agent.ID == id })

	return at, at >= 0
}

// agent returns the stored agent with id, whoever owns it.
func (f *fakeStore) agent(t *testing.T, id string) store.Agent {
	t.Helper()

	at := slices.IndexFunc(f.rows, func(row ownedAgent) bool { return row.agent.ID == id })
	if at < 0 {
		t.Fatalf("the store has no agent %s", id)
	}

	return f.rows[at].agent
}

// stored is a stored agent with the fixture's name and scopes, and no labels.
func stored(id, name string, createdAt int64, revokedAt *int64) store.Agent {
	return store.Agent{
		ID: id, UserID: userA, Name: name, Scopes: agents.DefaultScopes().JSON(), RevokedAt: revokedAt, CreatedAt: createdAt,
		Labels: []string{},
	}
}

// labelled is stored with labels.
func labelled(agent store.Agent, labels ...string) store.Agent {
	agent.Labels = labels

	return agent
}

// sameAgent reports whether two stored agents are equal: Agent holds a slice,
// so it cannot be compared with ==.
func sameAgent(a, b store.Agent) bool {
	return reflect.DeepEqual(normalised(a), normalised(b))
}

// fakeCredentials is the credential store the boundary resolves tokens with:
// the active sessions and API keys by the hash their token has, as the real
// store holds them. It is keyed by hash, so a key is found only when the hash
// that was written for it is the hash of the token presented.
type fakeCredentials struct {
	sessions map[string]store.ActiveSession
	keys     map[string]store.ActiveAPIKey
	// grants are the active OAuth access tokens of the Auth resource, by the
	// token's text.
	grants map[string]store.ActiveOAuthAccess
}

// ResolveSession answers for an active session.
func (f *fakeCredentials) ResolveSession(
	_ context.Context, token input.SessionToken, _ time.Time,
) (store.ActiveSession, bool, error) {
	row, found := f.sessions[string(token.Hash())]

	return row, found, nil
}

// ResolveAPIKey answers for an active API key.
func (f *fakeCredentials) ResolveAPIKey(
	_ context.Context, token input.APIKeyToken, _ time.Time,
) (store.ActiveAPIKey, bool, error) {
	row, found := f.keys[string(token.Hash())]

	return row, found, nil
}

// ResolveAPIAccessToken answers for an active access token. The fake holds only tokens of
// the Auth resource, which is the only resource the boundary asks for.
func (f *fakeCredentials) ResolveAPIAccessToken(
	_ context.Context, token input.AccessToken, _ []input.ResourceID, _ time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	row, found := f.grants[token.String()]

	return row, found, nil
}

// ResolveAccessToken finds no token: these routes never take an Identified
// credential.
func (f *fakeCredentials) ResolveAccessToken(
	context.Context, input.AccessToken, time.Time,
) (store.ActiveOAuthAccess, bool, error) {
	return store.ActiveOAuthAccess{}, false, nil
}

// sequence is a deterministic source of entropy: each read returns bytes that
// differ from every other read's, so issued tokens are distinct. A sequence
// starts from its seed, so two with different seeds never agree.
type sequence struct{ reads uint64 }

func (s *sequence) Read(p []byte) (int, error) {
	s.reads++

	sum := sha256.Sum256(binary.BigEndian.AppendUint64(nil, s.reads))

	return copy(p, sum[:]), nil
}

// brokenReader is an entropy source that always fails.
type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, errEntropy }

// issueCall is one call to the IssueAPIKey the routes were given: what it was
// asked for and what it answered.
type issueCall struct {
	now      time.Time
	lifetime time.Duration
	issued   auth.Issued
	err      error
}

// rig is one deployment under test: the real boundary and the real agent routes
// over a fake store, a fake credential store and a clock the test controls.
type rig struct {
	t     *testing.T
	store *fakeStore
	creds *fakeCredentials
	// now is the clock the routes run on.
	now time.Time
	// entropy is what the routes issue keys from. signer is the separate
	// source the rig's own sign-ins use, so the two never produce the same
	// token.
	entropy io.Reader
	signer  *sequence
	// ids is how many ids NewID has handed out, and signs how many the rig's
	// own sign-ins have used.
	ids, signs int
	// issueCalls records every key the routes issued, and issueErr, when set,
	// makes issuing fail without calling auth.IssueAPIKey.
	issueCalls []issueCall
	issueErr   error
	// sealCalls records every secret the routes sealed, and sealErr, when set,
	// makes sealing fail without calling seal.Seal.
	sealCalls []sealCall
	sealErr   error
	// told is what the routes told the notifier, in order.
	told []syncout.Subject
	// approvals is what the gated routes ask for approvals. By default every request is approved.
	approvals *fakeApprovals
	// logged records every error the boundary turned into a response.
	logged  []*apierr.Error
	env     map[string]string
	handler http.Handler
}

func newRig(t *testing.T) *rig {
	t.Helper()

	env := map[string]string{
		config.SecretHMAC:   "agents-test-secret-0123456789ABCDEFGHIJKLMN",
		config.VarAPIOrigin: "https://auth.example.com",
		config.VarUIOrigin:  "https://example.com",
	}

	rg := &rig{
		t:     t,
		store: &fakeStore{rows: nil, sandboxes: map[string]fakeSandbox{}, failures: map[string]error{}, calls: nil},
		creds: &fakeCredentials{
			sessions: map[string]store.ActiveSession{}, keys: map[string]store.ActiveAPIKey{},
			grants: map[string]store.ActiveOAuthAccess{},
		},
		// A fixed instant, in whole seconds: the response carries Unix seconds.
		now:       time.Date(2030, time.March, 4, 5, 6, 7, 0, time.UTC),
		entropy:   &sequence{reads: 1 << 32},
		signer:    &sequence{reads: 0},
		env:       env,
		approvals: approvedApprovals(),
	}

	rg.handler = auth.Handler(agents.Routes(rg.deps()), auth.Deps{
		Credentials: rg.creds,
		Resources:   audience.Select,
		Now:         func() time.Time { return rg.now },
		Getenv:      func(name string) string { return rg.env[name] },
		Log:         func(_ httpapi.Request, failure *apierr.Error) { rg.logged = append(rg.logged, failure) },
		StepUp:      auth.StepUpDeps{Approvals: rg.approvals, NewID: func() string { return "" }},
	})

	return rg
}

// newID is the routes' id source: the new agent's id first, then its key's, and
// distinct ones after that.
// firstSessionID is the id of the first session the rig signs in, which is the credential of a request made with it.
const firstSessionID = "00000000-0000-7000-8000-000000005001"

// eventFor is the audit event an agent route is expected to write: in the owner's history, made with
// the session the request was signed in with, naming the agent it acted on, and with what the connection showed. A
// session is not asked for an approval, so the event names none.
func eventFor(kind, target, session string) store.Audit {
	return store.Audit{
		Type: kind, UserID: userA, CredentialKind: auth.KindSession, SecretID: session, TargetID: target,
		Client: input.ParseClient(input.ClientFacts{IP: "192.0.2.1:1234"}),
	}
}

// asAsker sends method target with body as a credential the approval gate asks: a user's own key holding every
// scope. It is what a test of the approval's mechanics presents, since the person at a session is not asked.
func (r *rig) asAsker(method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	everything := scope.List{scope.DefaultSession}

	return r.serve(request{
		method: method, target: target, body: sealed(method, target, body),
		authorization: r.signInKey(keySpec{owner: userA, role: roleMember, scope: everything}),
	})
}

func (r *rig) newID() string {
	r.ids++

	switch r.ids {
	case 1:
		return newAgentID
	case 2:
		return newKeyID
	default:
		return fmt.Sprintf("00000000-0000-7000-8000-%012x", 0x1000+r.ids)
	}
}

// deps are the agent routes' dependencies, over the rig's fakes. The entropy is
// read through the rig, so a test may replace it before a request.
func (r *rig) deps() agents.Deps {
	return agents.Deps{
		Store:       r.store,
		Now:         func() time.Time { return r.now },
		NewID:       r.newID,
		Entropy:     readerFunc(func(p []byte) (int, error) { return r.entropy.Read(p) }),
		IssueAPIKey: r.issueAPIKey,
		Seal:        r.seal,
		Notify:      func(_ context.Context, subjects ...syncout.Subject) { r.told = append(r.told, subjects...) },
	}
}

// sealCall is one call to the Seal the routes were given.
type sealCall struct {
	recipient []byte
	plaintext string
}

// seal is the routes' Seal: seal.Seal, recorded, unless a test programmed a
// failure, which is returned without calling it.
func (r *rig) seal(recipient []byte, plaintext string) (string, error) {
	r.sealCalls = append(r.sealCalls, sealCall{recipient: recipient, plaintext: plaintext})

	if r.sealErr != nil {
		return "", r.sealErr
	}

	return seal.Seal(recipient, plaintext) //nolint:wrapcheck // a test double passes the real sealer's answer through
}

// issueAPIKey is the routes' IssueAPIKey: auth.IssueAPIKey, recorded, unless a
// test programmed a failure, which is returned without calling it.
func (r *rig) issueAPIKey(
	entropy io.Reader, newID func() string, now time.Time, lifetime time.Duration,
) (auth.Issued, error) {
	call := issueCall{now: now, lifetime: lifetime, issued: auth.Issued{}, err: r.issueErr}

	if r.issueErr == nil {
		call.issued, call.err = auth.IssueAPIKey(entropy, newID, now, lifetime)
	}

	r.issueCalls = append(r.issueCalls, call)

	return call.issued, call.err
}

// readerFunc is an io.Reader made of a function.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// seed puts agents in the store for owner.
func (r *rig) seed(owner string, agent ...store.Agent) {
	for _, one := range agent {
		one.UserID = owner
		r.store.rows = append(r.store.rows, ownedAgent{owner: owner, agent: one})
	}
}

// signID is an id for the rig's own sign-ins, apart from the routes' ids.
func (r *rig) signID() string {
	r.signs++

	return fmt.Sprintf("00000000-0000-7000-8000-%012x", 0x5000+r.signs)
}

// signIn issues a session for owner, with role, stores it as active and returns
// the cookie a browser would send.
func (r *rig) signIn(owner, role string) *http.Cookie {
	r.t.Helper()

	issued, err := auth.IssueSession(r.signer, r.signID, r.now)
	if err != nil {
		r.t.Fatalf("IssueSession: %v", err)
	}

	r.creds.sessions[string(issued.Hash)] = store.ActiveSession{
		ID: issued.ID, UserID: owner, Role: role, ExpiresAt: issued.ExpiresAt,
	}

	return sessionCookie(issued.Token)
}

// sessionCookie is the session cookie with value as a browser returns it: only
// a name and a value.
func sessionCookie(value string) *http.Cookie {
	//nolint:gosec // a request cookie carries no attributes; G124 is about Set-Cookie
	return &http.Cookie{Name: auth.CookieName, Value: value}
}

// request is one request to send.
type request struct {
	method, target, body string
	// contentType defaults to application/json; "-" sends none.
	contentType string
	cookies     []*http.Cookie
	// authorization is sent as the Authorization header when set.
	authorization string
}

// serve sends req and returns the response.
func (r *rig) serve(req request) *httptest.ResponseRecorder {
	r.t.Helper()

	var reader io.Reader

	if req.body != "" {
		reader = strings.NewReader(req.body)
	}

	httpReq := httptest.NewRequestWithContext(r.t.Context(), req.method, req.target, reader)

	switch req.contentType {
	case "":
		httpReq.Header.Set("Content-Type", jsonType)
	case "-":
	default:
		httpReq.Header.Set("Content-Type", req.contentType)
	}

	for _, cookie := range req.cookies {
		httpReq.AddCookie(cookie)
	}

	if req.authorization != "" {
		httpReq.Header.Set("Authorization", req.authorization)
	}

	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, httpReq)

	return rec
}

// as sends method target with body, signed in as cookie. A create carries a publicKey, as every client's does,
// unless the body already names one; a test of the absence of the key, or of the body's exact shape, sends its
// request with serve.
func (r *rig) as(cookie *http.Cookie, method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(request{
		method: method, target: target, body: sealed(method, target, body), cookies: []*http.Cookie{cookie},
	})
}

// asRaw sends body as it is, with no publicKey added, for a test whose point is the body's exact size or shape.
func (r *rig) asRaw(cookie *http.Cookie, method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(request{method: method, target: target, body: body, cookies: []*http.Cookie{cookie}})
}

// writes counts the calls to the store that change something.
func (r *rig) writes() int {
	count := 0

	for _, call := range r.store.calls {
		if call.method == methodCreate || call.method == methodPatch || call.method == methodRevoke {
			count++
		}
	}

	return count
}

// untouched asserts that no request reached the store or issued a key.
func (r *rig) untouched() {
	r.t.Helper()

	if len(r.store.calls) != 0 || len(r.issueCalls) != 0 || len(r.sealCalls) != 0 {
		r.t.Errorf("the request reached the store (%+v), issued %d keys or sealed %d", r.store.calls, len(r.issueCalls),
			len(r.sealCalls))
	}
}

// errorBody is the exact body of a failure with this code and message.
func errorBody(code, message string) string {
	return `{"error":{"code":"` + code + `","message":"` + message + `"}}` + "\n"
}

// bodyInternal is what a client is told for any Internal failure, whatever its
// code in the log.
const bodyInternal = `{"error":{"code":"internal","message":"internal error"}}` + "\n"

// Exact bodies of the failures several tables share.
const (
	bodyNotFound  = `{"error":{"code":"agent_not_found","message":"no such agent"}}` + "\n"
	bodyUnauth    = `{"error":{"code":"unauthenticated","message":"not signed in"}}` + "\n"
	bodyInvalidID = `{"error":{"code":"invalid_id","message":` +
		`"id must be a lower-case UUID such as 01234567-89ab-cdef-0123-456789abcdef"}}` + "\n"
)

// wantFailure asserts the status and exact body of a failure, and that the
// failure was logged once under code.
func wantFailure(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, body, code string) {
	t.Helper()

	if rec.Code != status || rec.Body.String() != body {
		t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), status, body)
	}

	if len(rec.Result().Cookies()) != 0 {
		t.Errorf("a failure set cookies: %v", rec.Result().Cookies())
	}

	if len(r.logged) != 1 {
		t.Fatalf("logged %d errors, want 1: %v", len(r.logged), r.logged)
	}

	if r.logged[0].Code != code {
		t.Errorf("logged code = %q, want %q", r.logged[0].Code, code)
	}
}

// wantOK asserts a success: status, exact body and the JSON content type.
func wantOK(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, body string) {
	t.Helper()

	if rec.Code != status || rec.Body.String() != body {
		t.Errorf("response = %d %q, want %d %q", rec.Code, rec.Body.String(), status, body)
	}

	if got := rec.Header().Get("Content-Type"); got != jsonType {
		t.Errorf("Content-Type = %q, want %q", got, jsonType)
	}

	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}

	if len(r.logged) != 0 {
		t.Errorf("a success logged %v", r.logged)
	}
}

// agentJSON is the exact JSON of an agent in a response, with no labels.
func agentJSON(userID, id, name string, createdAt int64, revokedAt *int64) string {
	return agentJSONWith(userID, id, name, createdAt, revokedAt, "[]")
}

// agentJSONWith is agentJSON with the JSON text of the labels, such as `["a","b"]`.
func agentJSONWith(userID, id, name string, createdAt int64, revokedAt *int64, labels string) string {
	if revokedAt != nil {
		return fmt.Sprintf(`{"id":%q,"userId":%q,"name":%q,"scopes":["default:agent"],`+
			`"appScopes":[],"status":"revoked","revokedAt":%d,`+
			`"createdAt":%d,"labels":%s}`,
			id, userID, name, *revokedAt, createdAt, labels)
	}

	return fmt.Sprintf(`{"id":%q,"userId":%q,"name":%q,"scopes":["default:agent"],`+
		`"appScopes":[],"status":"active",`+
		`"createdAt":%d,"labels":%s}`,
		id, userID, name, createdAt, labels)
}

// wantBadRequest is wantCode for the common case, a 400.
func wantBadRequest(t *testing.T, r *rig, rec *httptest.ResponseRecorder, code string) {
	t.Helper()

	wantCode(t, r, rec, http.StatusBadRequest, code)
}

// wantCode asserts a failure's status and the code in its body, for a table
// whose messages are not what it pins, and that it was logged once under that
// code. It is for failures a client sees: an Internal one has the code
// "internal" in its body whatever it was logged as.
func wantCode(t *testing.T, r *rig, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()

	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}

	err := json.Unmarshal(rec.Body.Bytes(), &body)
	if err != nil {
		t.Fatalf("the failure's body %q is not the error envelope: %v", rec.Body.String(), err)
	}

	if rec.Code != status || body.Error.Code != code || body.Error.Message == "" {
		t.Errorf("response = %d %q, want %d with code %q and a message", rec.Code, rec.Body.String(), status, code)
	}

	if len(r.logged) != 1 || r.logged[0].Code != code {
		t.Errorf("logged %v, want one %q", r.logged, code)
	}
}

// keySpec describes an API key of a user, or of one of their agents.
type keySpec struct {
	// owner and role are the account's, as the row holds them.
	owner, role string
	// scope is the key's own list, as stored with it.
	scope scope.List
	// agent is the agent the key acts for, or "" for the user's own key; and
	// agentScopes is that agent's stored list (JSON), read now.
	agent, agentScopes string
	// sandbox is the sandbox that agent is confined to, or "" for none.
	sandbox string
}

// signInKey issues an API key as spec describes, stores its row as active, and
// returns the Authorization header value a client would send.
func (r *rig) signInKey(spec keySpec) string {
	r.t.Helper()

	issued, err := auth.IssueAPIKey(r.signer, r.signID, r.now, time.Hour)
	if err != nil {
		r.t.Fatalf("IssueAPIKey: %v", err)
	}

	r.creds.keys[string(issued.Hash)] = store.ActiveAPIKey{
		ID: issued.ID, UserID: spec.owner, Role: spec.role, ExpiresAt: issued.ExpiresAt,
		AgentID: spec.agent, AgentScopes: spec.agentScopes, Scope: spec.scope.JSON(), SandboxID: spec.sandbox,
	}

	return "Bearer " + issued.Token
}

// withKey sends method target with body, authorized by header (an API key), with a publicKey added as for as.
func (r *rig) withKey(header, method, target, body string) *httptest.ResponseRecorder {
	r.t.Helper()

	return r.serve(request{method: method, target: target, body: sealed(method, target, body), authorization: header})
}

// sealed is the body of a create with the public key every create needs, unless it names one or has no members to
// add it to.
func sealed(method, target, body string) string {
	path, _, _ := strings.Cut(target, "?")

	if method == http.MethodPost && path == collection && strings.HasPrefix(body, "{") &&
		!strings.Contains(body, `"publicKey"`) {
		return withPublicKey(body)
	}

	return body
}

// clientKey is a public key as a client sends it, the suite byte and 32 bytes.
func clientKey() string {
	key := bytes.Repeat([]byte{0x2a}, seal.KeyLen)

	return base64.RawURLEncoding.EncodeToString(append([]byte{seal.SuiteX25519}, key...))
}

// otherKey is a public key other than clientKey.
func otherKey() string {
	return base64.RawURLEncoding.EncodeToString(
		append([]byte{seal.SuiteX25519}, bytes.Repeat([]byte{0x2b}, seal.KeyLen)...))
}

// withPublicKey adds the publicKey member to a JSON object body.
func withPublicKey(body string) string {
	member := `"publicKey":"` + clientKey() + `"`

	switch {
	case body == "" || body == "{}":
		return "{" + member + "}"
	case strings.HasPrefix(body, "{"):
		return "{" + member + "," + body[1:]
	default:
		return body
	}
}

// storeKeyRow is the row the database would hold for the key a create wrote,
// found by the hash that was written: the owner's, the agent's id and that
// agent's stored scopes, read from its row.
func storeKeyRow(written store.NewAgent, rg *rig) store.ActiveAPIKey {
	return store.ActiveAPIKey{
		ID: written.KeyID, UserID: written.Owner, Role: roleMember, ExpiresAt: written.KeyExpiresAt,
		AgentID: written.ID, AgentScopes: rg.store.agent2(written.ID).Scopes, Scope: written.KeyScope.JSON(),
		SandboxID: rg.store.sandboxOf(written.ID),
	}
}

// agent2 returns the stored agent with id, or the zero agent.
func (f *fakeStore) agent2(id string) store.Agent {
	for _, row := range f.rows {
		if row.agent.ID == id {
			return row.agent
		}
	}

	return store.Agent{ID: "", Name: "", Scopes: "", RevokedAt: nil, CreatedAt: 0, Labels: nil, SandboxID: nil}
}

// sandboxOf is the sandbox of the stored agent with id, or "".
func (f *fakeStore) sandboxOf(id string) string {
	if in := f.agent2(id).SandboxID; in != nil {
		return *in
	}

	return ""
}

// grantSpec describes an OAuth grant's access token of user A, held by an agent:
// the token's own scope text, as stored, and the agent's list (JSON), read now.
type grantSpec struct {
	// scope is the access token's scope text, space-delimited.
	scope string
	// agentScopes is the stored list (JSON) of the agent that holds the grant.
	agentScopes string
	// role is the account's, defaulting to a member.
	role string
	// noAgent is a grant the user holds (a trusted client's): no agent holds it,
	// so its row has no agent id and no agent list narrows the token's own.
	noAgent bool
}

// signInGrant issues an access token as spec describes, stores its row as active
// for the Auth resource and returns the Authorization header value.
func (r *rig) signInGrant(spec grantSpec) string {
	r.t.Helper()

	issued, err := auth.IssueAccessToken(r.signer, r.signID, r.now)
	if err != nil {
		r.t.Fatalf("IssueAccessToken: %v", err)
	}

	role := spec.role
	if role == "" {
		role = roleMember
	}

	active := store.ActiveOAuthAccess{
		ID: issued.ID, UserID: userA, Role: role, ExpiresAt: issued.ExpiresAt, OrgID: "",
		AgentID: agentA1, AgentScopes: spec.agentScopes, Scope: spec.scope,
	}

	if spec.noAgent {
		// The schema ties a grant the user holds to no agent.
		active.AgentID, active.AgentScopes, active.HeldByUser = "", "", true
	}

	r.creds.grants[issued.Token] = active

	return "Bearer " + issued.Token
}

// approvalID is the approval the routes find approved.
const approvalID = "01890000-0000-7000-8000-0000000000ee"

// fakeApprovals is the approvals the routes ask. By default it holds an approved approval of whatever is asked, so a
// test of a route's own behaviour is not about approvals; a test of the gate programs it.
type fakeApprovals struct {
	// match is what MatchApproval answers, and found whether it answers one.
	match store.ApprovalMatch
	found bool
	// gone is whether the approval is no longer there when it is redeemed.
	gone bool
	// matchErr, redeemErr and createErr fail the call.
	matchErr, redeemErr, createErr error

	// matched is every request hash asked about, redeemed every redemption and created every approval stored, in order.
	matched  [][]byte
	redeemed []store.Redeem
	created  []store.NewApproval
}

func (f *fakeApprovals) MatchApproval(
	_ context.Context, _ string, hash input.RequestHash, _ time.Time,
) (store.ApprovalMatch, bool, error) {
	f.matched = append(f.matched, hash.Bytes())

	return f.match, f.found, f.matchErr
}

func (f *fakeApprovals) RedeemApproval(_ context.Context, redeem store.Redeem) (bool, error) {
	f.redeemed = append(f.redeemed, redeem)

	return !f.gone && f.redeemErr == nil, f.redeemErr
}

func (f *fakeApprovals) CreateApproval(_ context.Context, approval store.NewApproval) error {
	f.created = append(f.created, approval)

	return f.createErr
}

// none programs the fake to hold no approval of whatever is asked.
func (f *fakeApprovals) none() {
	f.found, f.match = false, store.ApprovalMatch{}
}

// approvedApprovals is a fake that holds an approved approval for every request.
func approvedApprovals() *fakeApprovals {
	return &fakeApprovals{match: store.ApprovalMatch{ID: approvalID, Approved: true}, found: true}
}
