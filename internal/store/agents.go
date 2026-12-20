package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/susu-dot-dev/authsu/internal/audience"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/result"
	"github.com/susu-dot-dev/authsu/internal/scope"
)

// Error codes of the agent operations.
const (
	CodeAgentListFailed     = "agent_list_failed"
	CodeAgentListRejected   = "agent_list_rejected"
	CodeAgentLookupFailed   = "agent_lookup_failed"
	CodeAgentLookupRejected = "agent_lookup_rejected"
	CodeAgentCreateFailed   = "agent_create_failed"
	CodeAgentCreateRejected = "agent_create_rejected"
	CodeAgentUpdateFailed   = "agent_update_failed"
	CodeAgentUpdateRejected = "agent_update_rejected"
	CodeAgentRevokeFailed   = "agent_revoke_failed"
	CodeAgentRevokeRejected = "agent_revoke_rejected"
)

const agentsDescription = "agents are temporarily unavailable"

// agentsFirstPage sorts above every id (lowercase hex and dashes).
const agentsFirstPage = "g"

// Agent is one stored agent, including its owner.
type Agent struct {
	ID     string
	UserID string
	Name   string
	Scopes string

	// RevokedAt (Unix seconds) is nil unless revoked; any value revokes.
	RevokedAt *int64

	CreatedAt int64

	// Labels are in ascending order and never nil.
	Labels []string

	// SandboxID is nil for an ordinary agent.
	SandboxID *string

	// AppScopes is what the agent may do at the Pages application, read failing
	// closed. It bounds an OAuth access token's app scopes and those of agents it creates.
	AppScopes audience.AppScopes

	// Picture is agents.picture as stored (e.g. "sprite:courier", "monogram:...", "upload:...").
	Picture string
}

// AgentReach is which of a user's agents a request may reach, built only by
// OwnAgents, SandboxAgents and AdministeredSandboxAgents; the zero value reaches
// nothing.
type AgentReach struct {
	owner string
	mode  reachMode

	sandbox string
}

// reachMode's values are the numbers the agent queries' SQL uses.
type reachMode int64

const (
	reachAll reachMode = 0

	reachConfined reachMode = 1

	reachAdministered reachMode = 2
)

// OwnAgents is the reach of the user themselves: every agent they own.
func OwnAgents(owner string) AgentReach {
	return AgentReach{owner: owner, mode: reachAll, sandbox: ""}
}

// SandboxAgents is the reach of an agent: the owner's agents in its own sandbox
// ("" for an ordinary agent, which reaches only ordinary agents).
func SandboxAgents(owner, sandbox string) AgentReach {
	return AgentReach{owner: owner, mode: reachConfined, sandbox: sandbox}
}

// AdministeredSandboxAgents is the reach of an OAuth access token: only the owner's
// agents in a sandbox the owner administers, never an ordinary agent.
func AdministeredSandboxAgents(owner string) AgentReach {
	return AgentReach{owner: owner, mode: reachAdministered, sandbox: ""}
}

// Owner is the user whose agents are reached.
func (r AgentReach) Owner() string { return r.owner }

// Confined reports whether the reach is that of an agent (SandboxAgents).
func (r AgentReach) Confined() bool { return r.mode == reachConfined }

// Administered reports whether the reach is that of an OAuth token (AdministeredSandboxAgents).
func (r AgentReach) Administered() bool { return r.mode == reachAdministered }

// Sandbox is the sandbox a confined reach is limited to, or "".
func (r AgentReach) Sandbox() string { return r.sandbox }

func (r AgentReach) args() (string, int64, any) {
	var sandbox any
	if r.sandbox != "" {
		sandbox = r.sandbox
	}

	return r.owner, int64(r.mode), sandbox
}

const agentColumns = `id, name, scopes, revoked_at, created_at,
  (SELECT json_group_array(label)
   FROM (SELECT label FROM agent_labels WHERE agent_id = agents.id ORDER BY label)) AS labels,
  sandbox_id, ` + shownAgentPicture + ` AS picture, app_scopes, user_id`

// readAgent reads the labels column as a JSON array computed by a subselect, not a
// join, which would repeat the agent once per label and break keyset paging.
func readAgent(r *row) Agent {
	// Fields are evaluated in order, which is the column order.
	agent := Agent{
		ID: r.text(), Name: r.text(), Scopes: r.text(),
		RevokedAt: r.optInteger(), CreatedAt: r.integer(), Labels: nil, SandboxID: nil, Picture: "",
		AppScopes: audience.NoAppScopes(),
	}

	agent.Labels = r.labels()
	agent.SandboxID = r.optText()
	agent.Picture = r.text()
	agent.AppScopes = audience.ReadAppScopes(r.text())
	agent.UserID = r.text()

	return agent
}

// The reach's part of the match, numbered for each statement; a test holds the two
// to the same text. An unknown mode matches nothing, so a mode added without its
// predicate reaches no agent.
const (
	agentListReach = `(?5 = 0 OR (?5 = 1 AND agents.sandbox_id IS ?6)
         OR (?5 = 2 AND EXISTS (SELECT 1 FROM orgs rg JOIN org_admins ra ON ra.org_id = rg.id
                                WHERE rg.id = agents.sandbox_id AND rg.kind = ?8 AND ra.user_id = agents.user_id)))`
	agentGetReach = `(?3 = 0 OR (?3 = 1 AND agents.sandbox_id IS ?4)
         OR (?3 = 2 AND EXISTS (SELECT 1 FROM orgs rg JOIN org_admins ra ON ra.org_id = rg.id
                                WHERE rg.id = agents.sandbox_id AND rg.kind = ?5 AND ra.user_id = agents.user_id)))`
)

// agentListQuery pages by UUIDv7 id. The owner and the reach (agentListReach) must
// stay in the match; the label filter is a semi-join so labels do not repeat the
// agent, and ?7 can only narrow the reach.
const agentListQuery = `
SELECT ` + agentColumns + `
FROM agents
WHERE user_id = ?1 AND id < ?2
  AND (?4 IS NULL OR EXISTS (SELECT 1 FROM agent_labels f WHERE f.agent_id = agents.id AND f.label = ?4))
  AND ` + agentListReach + `
  AND (?7 IS NULL OR sandbox_id = ?7)
ORDER BY id DESC
LIMIT ?3`

const adminAgentListQuery = `
SELECT ` + agentColumns + `
FROM agents
WHERE id < ?1
  AND (?3 IS NULL OR sandbox_id = ?3)
ORDER BY id DESC
LIMIT ?2`

// AgentFilter narrows a list by label, sandbox or both; the zero value is no filter.
type AgentFilter struct {
	Label   input.LabelFilter
	Sandbox input.SandboxFilter
}

// AgentPage is one page of agents, newest first.
type AgentPage struct {
	Agents []Agent

	// Next is empty on the last page.
	Next string
}

// ListAgents returns a page of the agents the reach allows, revoked included, newest first.
func (s *Store) ListAgents(
	ctx context.Context, reach AgentReach, cursor input.Cursor, limit input.PageLimit, filter AgentFilter,
) (AgentPage, error) {
	o := op{failed: CodeAgentListFailed, rejected: CodeAgentListRejected, description: agentsDescription}

	before := agentsFirstPage
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	size := max(limit.Int(), 1)
	wanted := size + 1

	var label, sandbox any
	if filtered, ok := filter.Label.Label(); ok {
		label = filtered.String()
	}

	if filtered, ok := filter.Sandbox.Sandbox(); ok {
		sandbox = filtered.String()
	}

	owner, mode, confinedTo := reach.args()

	agents, err := queryAll(ctx, s, o,
		Statement{Query: agentListQuery, Args: []any{
			owner, before, int64(wanted), label, mode, confinedTo, sandbox, OrgKindSandbox,
		}},
		readAgent)
	if err != nil {
		return AgentPage{}, err
	}

	if len(agents) > wanted {
		return AgentPage{}, o.defect(fmt.Errorf("%w: %d rows, want at most %d", errRowCount, len(agents), wanted))
	}

	if len(agents) < wanted {
		return AgentPage{Agents: agents, Next: ""}, nil
	}

	agents = agents[:size]

	return AgentPage{Agents: agents, Next: agents[len(agents)-1].ID}, nil
}

// ListAdminAgents returns a page of agents across all accounts, revoked included, newest first.
func (s *Store) ListAdminAgents(
	ctx context.Context, cursor input.Cursor, limit input.PageLimit, sandboxFilter input.SandboxFilter,
) (AgentPage, error) {
	o := op{failed: CodeAgentListFailed, rejected: CodeAgentListRejected, description: agentsDescription}

	before, size := pageWindow(cursor, limit)
	var sandbox any

	if filtered, ok := sandboxFilter.Sandbox(); ok {
		sandbox = filtered.String()
	}

	return pageOf(o,
		result.Of(queryAll(ctx, s, o,
			Statement{Query: adminAgentListQuery, Args: []any{before, int64(size + 1), sandbox}}, readAgent)),
		size, func(agent Agent) string { return agent.ID },
		func(agents []Agent, next string) AgentPage {
			return AgentPage{Agents: agents, Next: next}
		})
}

// agentGetQuery keeps the owner and the reach in the match, so another user's or an
// out-of-reach agent is indistinguishable from an unknown id.
const agentGetQuery = `
SELECT ` + agentColumns + `
FROM agents
WHERE id = ?1 AND user_id = ?2 AND ` + agentGetReach

const adminAgentGetQuery = `
SELECT ` + agentColumns + `
FROM agents
WHERE id = ?1`

// GetAgent returns one of the agents the reach allows, or ErrNotFound.
func (s *Store) GetAgent(ctx context.Context, reach AgentReach, id input.ID) (Agent, error) {
	o := op{failed: CodeAgentLookupFailed, rejected: CodeAgentLookupRejected, description: agentsDescription}

	owner, mode, confinedTo := reach.args()

	return queryOne(ctx, s, o,
		Statement{Query: agentGetQuery, Args: []any{id.String(), owner, mode, confinedTo, OrgKindSandbox}}, readAgent)
}

// GetAdminAgent returns an agent by id across all accounts, or ErrNotFound.
func (s *Store) GetAdminAgent(ctx context.Context, id input.ID) (Agent, error) {
	o := op{failed: CodeAgentLookupFailed, rejected: CodeAgentLookupRejected, description: agentsDescription}

	return queryOne(ctx, s, o, Statement{Query: adminAgentGetQuery, Args: []any{id.String()}}, readAgent)
}

// ownerHasRoomForAgent is shared by both creates. Agents of an expired sandbox are
// not counted: it is inert but may not be deleted yet.
const ownerHasRoomForAgent = `(SELECT count(*) FROM agents a WHERE a.user_id = u.id AND a.revoked_at IS NULL
         AND (a.sandbox_id IS NULL
              OR EXISTS (SELECT 1 FROM orgs g WHERE g.id = a.sandbox_id AND g.expires_at > ?4))) < ?6`

// appScopesWithinBound is the value of the new row's app_scopes in both agent
// inserts: ?8 the list, ?9 the bounding agent (NULL for none), ?5 the owner. It is
// judged on the bounding agent's row in the write itself, which must be the
// owner's and unrevoked. A CASE without ELSE is NULL, so an out-of-bound list fails
// NOT NULL on agents.app_scopes, which agentInsertShape reads.
const appScopesWithinBound = `CASE WHEN ?9 IS NULL OR NOT EXISTS (SELECT 1 FROM json_each(?8) n
         WHERE NOT EXISTS (SELECT 1 FROM agents c, json_each(c.app_scopes) h
                           WHERE c.id = ?9 AND c.user_id = ?5 AND c.revoked_at IS NULL AND h.value = n.value))
       THEN ?8 END`

// agentSandboxKind is the value of sandbox_kind in a user's create. A requested
// sandbox must be an unexpired sandbox the owner administers, read in the write;
// otherwise the value is NULL and NOT NULL fails on agents.sandbox_kind, which
// stops an agent being put in someone else's or a standard organization.
const agentSandboxKind = `CASE WHEN ?10 IS NULL THEN ?11
         ELSE (SELECT g.kind FROM orgs g JOIN org_admins m ON m.org_id = g.id
               WHERE g.id = ?10 AND g.kind = ?11 AND g.expires_at > ?4 AND m.user_id = ?5) END`

// insertAgentQuery requires an unrevoked owner under the active-agent limit, counted
// in the write so two creates at the limit cannot both pass. The sandbox and app
// scopes conditions are column values that fail NOT NULL, so the column name says
// which failed. See docs/agents_design.md.
const insertAgentQuery = `
INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, sandbox_kind, picture, picture_id, app_scopes)
SELECT ?1, u.id, ?2, ?3, ?4, ?10, ` + agentSandboxKind + `,
       ` + agentCreatePicture + `, ` + agentCreatePictureID + `, ` + appScopesWithinBound + `
FROM users u
WHERE u.id = ?5
  AND u.revoked_at IS NULL
  AND ` + ownerHasRoomForAgent + `
RETURNING agents.scopes AS scopes, agents.sandbox_id AS sandbox_id, agents.app_scopes AS app_scopes,
          ` + shownAgentPicture + ` AS picture`

// insertAgentByAgentQuery is insertAgentQuery for an agent creating another. The
// scopes and sandbox are copied from the creating agent's row in the write, never
// from the request, and that agent must be the owner's and unrevoked; the app
// scopes are the request's, bounded by the creating agent (?3 and ?9 are the same
// agent). See docs/agents_design.md.
const insertAgentByAgentQuery = `
INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, picture, picture_id, app_scopes)
SELECT ?1, u.id, ?2, c.scopes, ?4, c.sandbox_id,
       ` + agentCreatePictureByAgent + `, ` + agentCreatePictureIDByAgent + `, ` + appScopesWithinBound + `
FROM users u
JOIN agents c ON c.user_id = u.id AND c.id = ?3 AND c.revoked_at IS NULL
WHERE u.id = ?5
  AND u.revoked_at IS NULL
  AND ` + ownerHasRoomForAgent + `
  AND (c.sandbox_id IS NULL OR EXISTS (SELECT 1 FROM orgs g
                                       WHERE g.id = c.sandbox_id AND g.kind = c.sandbox_kind AND g.expires_at > ?4))
RETURNING agents.scopes AS scopes, agents.sandbox_id AS sandbox_id, agents.app_scopes AS app_scopes,
          ` + shownAgentPicture + ` AS picture`

// insertAgentKeyQuery reads the owner and agent id from the agent's row, so the key
// belongs to the agent's owner by construction. If the agent was not created the
// subselects are NULL, user_id's NOT NULL fails, and the agent and secret roll back.
const insertAgentKeyQuery = `
INSERT INTO api_keys (id, kind, user_id, agent_id, name, scope)
VALUES (?1, ?2, (SELECT user_id FROM agents WHERE id = ?3), (SELECT id FROM agents WHERE id = ?3),
        (SELECT name FROM agents WHERE id = ?3), ?4)`

// insertAgentLabelQuery reads the agent id from the agent's row so an uncreated agent
// fails NOT NULL (a conflict) rather than the foreign key (a defect). It has no cap
// or ON CONFLICT: the labels are the parsed, bounded, distinct set.
const insertAgentLabelQuery = `
INSERT INTO agent_labels (agent_id, label)
VALUES ((SELECT id FROM agents WHERE id = ?1), ?2)`

// NewAgent is an agent and its first API key as a create writes them; the key
// arrives as its hash.
type NewAgent struct {
	ID    string
	Owner string

	Name input.AgentName

	// Scopes is the agent's scope list, used only when CreatedBy is empty;
	// otherwise the row gets the creating agent's, read in the write.
	Scopes scope.Issued

	// KeyScope is the key's scope list; nothing updates it afterwards. Both lists are already bounded by the issuer.
	KeyScope scope.Issued

	// CreatedBy is the creating agent's id, or "" when the user creates. It only
	// chooses where the scopes and sandbox come from and what must be active.
	CreatedBy string

	// Sandbox is the sandbox to create in, or "" for an ordinary agent; ignored
	// when CreatedBy is set.
	Sandbox input.SandboxID

	Picture input.Picture

	// AppScopes is the request's list for every kind of create, never copied.
	AppScopes audience.AppScopes

	// AppScopesBoundBy is the agent whose app_scopes the list must be within, or
	// "" for no bound; it is judged in the write (appScopesWithinBound).
	AppScopesBoundBy string

	// Audit is the create's event, written in the same batch.
	Audit Audit

	// Labels are written in the same batch as the agent.
	Labels input.LabelSet

	// MaxActive is the most active agents a user may have.
	MaxActive int

	// KeyID is also the key's secret id.
	KeyID        string
	KeyHash      []byte
	KeyExpiresAt time.Time

	CreatedAt time.Time
}

// CreatedAgent is what a create wrote to the agent's row, not what the request offered.
type CreatedAgent struct {
	Scopes string

	// SandboxID is "" for an ordinary agent.
	SandboxID string

	AppScopes audience.AppScopes

	// Picture is the picture as every reader shows it: a library picture is its "upload:<token>" descriptor.
	Picture string
}

// CreateAgent writes an agent, its first key and its labels as one batch and
// returns what the row holds. It returns ErrAppScopesExceeded or
// ErrSandboxUnavailable (both keep ErrConflict in their chain), and a plain
// ErrConflict when the owner is revoked or at the limit. When both column
// conditions fail, the sandbox wins. See docs/agents_design.md.
func (s *Store) CreateAgent(ctx context.Context, agent NewAgent) (CreatedAgent, error) {
	o := op{failed: CodeAgentCreateFailed, rejected: CodeAgentCreateRejected, description: agentsDescription}

	created := agent.CreatedAt.Unix()
	descriptor, library := pictureArgs(agent.Picture.Stored())
	appScopes := agent.AppScopes.JSON()

	var bound any
	if agent.AppScopesBoundBy != "" {
		bound = agent.AppScopesBoundBy
	}

	insert := Statement{Query: insertAgentByAgentQuery, Args: []any{
		agent.ID, agent.Name.String(), agent.CreatedBy, created, agent.Owner, int64(agent.MaxActive), descriptor, appScopes,
		bound, library,
	}}

	if agent.CreatedBy == "" {
		var sandbox any
		if agent.Sandbox.String() != "" {
			sandbox = agent.Sandbox.String()
		}

		insert = Statement{Query: insertAgentQuery, Args: []any{
			agent.ID, agent.Name.String(), agent.Scopes.JSON(), created, agent.Owner, int64(agent.MaxActive), descriptor,
			appScopes,
			bound, sandbox, OrgKindSandbox, library,
		}}
	}

	secret := insertSecret(agent.KeyID, KindAPIKey, agent.KeyHash, agent.KeyExpiresAt.Unix(), created)

	key := Statement{Query: insertAgentKeyQuery, Args: []any{agent.KeyID, KindAPIKey, agent.ID, agent.KeyScope.JSON()}}

	labels := agent.Labels.Labels()
	labelInserts := make([]Statement, len(labels))

	for i, label := range labels {
		labelInserts[i] = Statement{Query: insertAgentLabelQuery, Args: []any{agent.ID, label.String()}}
	}

	insert = insert.AlwaysAudited(agent.Audit, agent.CreatedAt)
	statements := slices.Concat([]Statement{insert, secret, key}, labelInserts)

	stored, err := result.Of(s.run(ctx, o, statements...)).
		Then(func(results []Result) (CreatedAgent, error) { return one(results[0].Rows, o, readCreated) }).
		MapErr(func(err error) error { return agentInsertShape(o, err) }).
		Get()

	return stored, err //nolint:wrapcheck // every error in the chain is already classified by run, one or agentInsertShape
}

// ErrSandboxUnavailable means the sandbox is not an unexpired sandbox of the user; the
// reasons are answered alike so a request cannot probe other users' sandboxes.
var ErrSandboxUnavailable = errors.New("the sandbox is not an unexpired sandbox of the user")

// agentInsert is the insert of an unbounded agent a user creates in no sandbox, as a consent does.
func agentInsert(
	id, name, scopes string, created int64, owner string, maxActive int, picture input.Stored, appScopes string,
) Statement {
	descriptor, library := pictureArgs(picture)

	return Statement{Query: insertAgentQuery, Args: []any{
		id, name, scopes, created, owner, int64(maxActive), descriptor, appScopes, nil, nil, OrgKindSandbox, library,
	}}
}

// ErrAppScopesExceeded means the requested app scopes are not within the bounding
// agent's, as its row stood in the write, or a narrowing patch's are not within the agent's own. Nothing was
// written.
var ErrAppScopesExceeded = errors.New("the app scopes are not within the creating agent's")

// The columns whose NOT NULL failure names which insert condition failed.
const (
	agentAppScopesColumn = "agents.app_scopes"
	agentSandboxColumn   = "agents.sandbox_kind"
)

// agentInsertShape classifies an agent create's failure. SQLite checks NOT NULL in
// column order, so a create failing more than one condition is reported as the first of sandbox_kind, picture and
// app_scopes.
func agentInsertShape(o op, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return o.defect(fmt.Errorf("%w: the insert returned no row", errRowCount))
	case errors.Is(err, ErrConflict) && failedOn(err, agentSandboxColumn):
		return fmt.Errorf("%w: %w", ErrSandboxUnavailable, err)
	case errors.Is(err, ErrConflict) && failedOn(err, agentPictureColumn):
		return fmt.Errorf("%w: %w", ErrPictureNotFound, err)
	case errors.Is(err, ErrConflict) && failedOn(err, agentAppScopesColumn):
		return fmt.Errorf("%w: %w", ErrAppScopesExceeded, err)
	default:
		return err
	}
}

func readCreated(r *row) CreatedAgent {
	created := CreatedAgent{Scopes: r.text(), SandboxID: "", AppScopes: audience.NoAppScopes(), Picture: ""}

	if sandbox := r.optText(); sandbox != nil {
		created.SandboxID = *sandbox
	}

	created.AppScopes = audience.ReadAppScopes(r.text())
	created.Picture = r.text()

	return created
}

// agentPatchReadQuery is a SELECT of its own because the patch's writes are separate
// statements. No row is no such agent; revoked_at set means every write skipped it.
const agentPatchReadQuery = `
SELECT ` + agentColumns + `
FROM agents
WHERE id = ?1 AND user_id = ?2`

// agentLabelRemoveQuery is idempotent, and keeps the owner and active conditions in the DELETE.
const agentLabelRemoveQuery = `
DELETE FROM agent_labels
WHERE agent_id = ?1 AND label = ?2
  AND EXISTS (SELECT 1 FROM agents a WHERE a.id = ?1 AND a.user_id = ?3 AND a.revoked_at IS NULL)`

// agentLabelAddQuery is idempotent (ON CONFLICT DO NOTHING). The cap is counted in the
// write: agent_id is NULL when the agent is at the cap and lacks the label, so NOT NULL
// fails the whole batch rather than silently committing the rest. That is the only
// ErrConflict here; the other guards match no row.
const agentLabelAddQuery = `
INSERT INTO agent_labels (agent_id, label)
SELECT CASE
         WHEN (SELECT count(*) FROM agent_labels l WHERE l.agent_id = a.id) < ?4
           OR EXISTS (SELECT 1 FROM agent_labels l WHERE l.agent_id = a.id AND l.label = ?2)
         THEN a.id
       END, ?2
FROM agents a
WHERE a.id = ?1 AND a.user_id = ?3 AND a.revoked_at IS NULL
ON CONFLICT DO NOTHING`

// agentPatchRenameQuery skips a revoked agent, which is final.
const agentPatchRenameQuery = `
UPDATE agents
SET name = ?1
WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`

// agentPatchPictureQuery sets the picture whole: ?1 is its built-in descriptor and ?4 the id of a library picture, one
// of them empty. A library picture must be the owner's, judged in the write (agentPatchPicture), and a picture that
// is not fails NOT NULL on agents.picture, which pictureShape reads.
const agentPatchPictureQuery = `
UPDATE agents
SET picture = ` + agentPatchPicture + `,
    picture_id = ` + agentPatchPictureID + `
WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`

// agentPatchAppScopesQuery replaces the list whole. ?4 is 1 for a caller that may only narrow, in which case every
// name of the new list (?1) must already be in the agent's stored list, judged on the row being updated, so the list
// cannot be widened whatever it was a moment ago. A CASE without ELSE is NULL, so a list beyond the bound fails NOT
// NULL on agents.app_scopes, which patchShape reads; the whole batch rolls back with it.
const agentPatchAppScopesQuery = `
UPDATE agents
SET app_scopes = CASE WHEN ?4 = 0 OR NOT EXISTS (SELECT 1 FROM json_each(?1) n
        WHERE NOT EXISTS (SELECT 1 FROM json_each(agents.app_scopes) h WHERE h.value = n.value))
    THEN ?1 END
WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`

// AgentPatch is a change to one agent; every part is optional. Labels are removed
// first, then added, so a patch at the limit may swap one label for another.
type AgentPatch struct {
	Name *input.AgentName

	// Picture updates or clears agents.picture when State() != PatchAbsent.
	Picture input.PicturePatch

	// AppScopes replaces the stored list whole; a pointer to an empty list clears it.
	AppScopes *audience.AppScopes

	Labels input.LabelPatch

	// MaxLabels is the most labels an agent may have.
	MaxLabels int

	// NarrowOnly is whether the patch may only take app scopes away: the new list must be within the agent's own,
	// as the write finds it. Only the person at a passkey session widens a list, so it is true for every other
	// caller.
	NarrowOnly bool
}

// PatchAgent applies a patch as one batch (all or nothing) and returns the agent as
// left. A revoked agent comes back unchanged for the caller to refuse. It returns
// ErrNotFound for an unknown agent, ErrPictureNotFound when the patch sets a library picture that is not the
// owner's, ErrAppScopesExceeded when a NarrowOnly patch names an app scope the agent does not hold, and
// ErrConflict when the patch would exceed MaxLabels.
func (s *Store) PatchAgent(
	ctx context.Context, owner string, id input.ID, patch AgentPatch, now time.Time, audit Audit,
) (Agent, error) {
	o := op{failed: CodeAgentUpdateFailed, rejected: CodeAgentUpdateRejected, description: agentsDescription}

	statements := patchStatements(owner, id, patch)

	// One event records the whole change, after its first statement, and only when that statement changed a row. A
	// patch with no write changes nothing and records nothing.
	if len(statements) > 0 {
		statements[0] = statements[0].Audited(audit, now)
	}

	results, err := s.run(ctx, o, slices.Concat(statements, []Statement{Read(agentPatchReadQuery, id.String(), owner)})...)
	if err != nil {
		return Agent{}, patchShape(err)
	}

	return one(results[len(results)-1].Rows, o, readAgent)
}

// patchShape names the NOT NULL failures of a patch that are not the label cap: the picture that is not the owner's
// and the app scope bound.
func patchShape(err error) error {
	switch {
	case errors.Is(err, ErrConflict) && failedOn(err, agentPictureColumn):
		return fmt.Errorf("%w: %w", ErrPictureNotFound, err)
	case errors.Is(err, ErrConflict) && failedOn(err, agentAppScopesColumn):
		return fmt.Errorf("%w: %w", ErrAppScopesExceeded, err)
	default:
		return err
	}
}

// narrowArg is the 0 or 1 the patch query binds for whether the caller may only narrow.
func narrowArg(narrowOnly bool) int64 {
	if narrowOnly {
		return 1
	}

	return 0
}

// patchStatements are the writes of a patch, in the order they apply; a patch that changes nothing has none, and the
// route refuses it before the store is asked.
func patchStatements(owner string, id input.ID, patch AgentPatch) []Statement {
	statements := make([]Statement, 0, 3+len(patch.Labels.Remove())+len(patch.Labels.Add()))

	if patch.Name != nil {
		statements = append(statements, Write(agentPatchRenameQuery, patch.Name.String(), id.String(), owner))
	}

	if patch.Picture.State() != input.PatchAbsent {
		descriptor, library := pictureArgs(patch.Picture.Stored())

		statements = append(statements, Write(agentPatchPictureQuery, descriptor, id.String(), owner, library))
	}

	if patch.AppScopes != nil {
		statements = append(statements,
			Write(agentPatchAppScopesQuery, patch.AppScopes.JSON(), id.String(), owner, narrowArg(patch.NarrowOnly)))
	}

	for _, label := range patch.Labels.Remove() {
		statements = append(statements, Write(agentLabelRemoveQuery, id.String(), label.String(), owner))
	}

	for _, label := range patch.Labels.Add() {
		statements = append(statements,
			Write(agentLabelAddQuery, id.String(), label.String(), owner, int64(patch.MaxLabels)))
	}

	return statements
}

// agentRevokeQuery matches by id and owner and keeps an earlier revocation time (the COALESCE).
const agentRevokeQuery = `
UPDATE agents
SET revoked_at = COALESCE(revoked_at, ?1)
WHERE id = ?2 AND user_id = ?3
RETURNING ` + agentColumns

// agentRevokeFirstQuery revokes an agent only if it is not revoked yet, so its change count says
// whether this call is the one that revoked it. A revoked agent shows no library picture, which the schema holds.
const agentRevokeFirstQuery = `
UPDATE agents
SET revoked_at = ?1, picture_id = NULL
WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`

// agentRevokeKeysQuery revokes the agent's keys, grants and access tokens. It must run
// after agentRevokeQuery, applying only once the agent is revoked, and only to the owner's agent.
const agentRevokeKeysQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE id IN (SELECT id FROM api_keys WHERE agent_id = ?2 AND user_id = ?3
             UNION ALL
             SELECT id FROM oauth_grants_v4 WHERE agent_id = ?2 AND user_id = ?3
             UNION ALL
             SELECT t.id FROM oauth_access_tokens_v4 t JOIN oauth_grants_v4 g ON g.id = t.grant_id
             WHERE g.agent_id = ?2 AND g.user_id = ?3)
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NOT NULL)`

// RevokeAgent revokes one of the user's agents and every key and grant it holds as
// one batch, and returns the agent as left. It is idempotent and returns ErrNotFound
// for an unknown agent, touching nothing.
func (s *Store) RevokeAgent(
	ctx context.Context, owner string, id input.ID, now time.Time, audit Audit,
) (Agent, error) {
	o := op{failed: CodeAgentRevokeFailed, rejected: CodeAgentRevokeRejected, description: agentsDescription}

	results, err := s.run(ctx, o,
		// The first write is the one that revokes an agent that is not yet revoked, so the event
		// that follows it records a revocation that happened and not a repeat. agentRevokeQuery
		// then answers for an agent already revoked too, keeping its earlier time.
		Write(agentRevokeFirstQuery, now.Unix(), id.String(), owner).Audited(audit, now),
		Read(agentRevokeQuery, now.Unix(), id.String(), owner),
		Write(agentRevokeKeysQuery, now.Unix(), id.String(), owner),
	)
	if err != nil {
		return Agent{}, rejectAgentConflict(o, err)
	}

	return one(results[1].Rows, o, readAgent)
}

// rejectAgentConflict turns a conflict into a defect, since these writes cannot collide with data.
func rejectAgentConflict(o op, err error) error {
	if errors.Is(err, ErrConflict) {
		return o.defect(err)
	}

	return err
}
