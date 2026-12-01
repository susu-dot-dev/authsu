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
)

// Error codes of the agent operations. They are stable: clients and dashboards
// may match on them.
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

// agentsDescription is the client-safe text of every agent operation's
// Unavailable error.
const agentsDescription = "agents are temporarily unavailable"

// agentsFirstPage is the cursor bound of the first page. Ids are lowercase hex
// and dashes, and 'g' sorts above both, so every id is below it. It keeps the
// list query one statement with one shape for every page, and it is internal:
// callers pass an input.Cursor, which is empty for the first page.
const agentsFirstPage = "g"

// Agent is one agent as stored. The owner is not part of it: every operation is
// scoped to one, so an agent is always the caller's.
type Agent struct {
	ID     string
	Name   string
	Scopes string

	// RevokedAt is when the agent was revoked, in Unix seconds, or nil. Any
	// value at all revokes.
	RevokedAt *int64

	// CreatedAt is in Unix seconds.
	CreatedAt int64

	// Labels are the agent's labels, in ascending order. It is never nil.
	Labels []string

	// SandboxID is the sandbox the agent is confined to, or nil for an ordinary
	// agent.
	SandboxID *string

	// AppScopes is the agent's app scope list (agents.app_scopes): what it may do
	// at the Pages application. It is read as scope.Read reads a list, leniently
	// and failing closed: a stored value that is damaged is the empty list, and a
	// name the App resource does not own is dropped. It bounds the app's names an
	// OAuth access token of the agent's grant is reported with (introspection), and
	// the app scopes of an agent it creates.
	AppScopes audience.AppScopes

	// Profile is agents.profile as stored: JSON text of an object, such as the
	// sprite its user chose. The database only checks that it is valid JSON of
	// bounded size, so a caller that sends it on checks it is an object.
	Profile string
}

// AgentReach is which of a user's agents a request may reach. Every agent read
// is scoped to one owner, and to one more thing: how far the caller reaches among
// them. It is built only by OwnAgents, SandboxAgents and AdministeredSandboxAgents,
// so a caller states which it is; the zero value has no owner and reaches
// nothing.
type AgentReach struct {
	owner string
	mode  reachMode
	// sandbox is the sandbox a reach of reachConfined is limited to.
	sandbox string
}

// reachMode is the rule of an AgentReach, as agentListQuery and agentGetQuery
// number it in their SQL: the values are the statements' own, and the zero value
// is the widest, which only OwnAgents sets (an AgentReach of no owner matches no
// agent whatever its mode).
type reachMode int64

const (
	// reachAll is every agent of the owner.
	reachAll reachMode = 0
	// reachConfined is the agents of one sandbox, or the ordinary ones.
	reachConfined reachMode = 1
	// reachAdministered is the agents that are in a sandbox the owner
	// administers, and no other: never an ordinary agent.
	reachAdministered reachMode = 2
)

// OwnAgents is the reach of the user themselves, a session or one of their own
// keys: every agent they own, ordinary or in a sandbox.
func OwnAgents(owner string) AgentReach {
	return AgentReach{owner: owner, mode: reachAll, sandbox: ""}
}

// SandboxAgents is the reach of an agent: the owner's agents that are in the
// same sandbox as it, and nothing else. sandbox is the acting agent's own
// sandbox, and "" for an ordinary agent, which therefore reaches only ordinary
// agents. The match is on equality with the NULL of an ordinary agent included
// (IS, not =), so an ordinary agent cannot see a sandbox's agents any more than
// a sandbox's agent can see ordinary ones.
func SandboxAgents(owner, sandbox string) AgentReach {
	return AgentReach{owner: owner, mode: reachConfined, sandbox: sandbox}
}

// AdministeredSandboxAgents is the reach of an OAuth access token, which manages the
// user's sandboxes and not the user's whole inventory: the owner's agents that
// are in a sandbox the owner administers (an unexpired one or not, as for the
// sandbox itself) and nothing else. An ordinary agent, whose list and labels are
// the user's own business, is never reached, and neither is an agent of a
// sandbox the owner does not administer. Whether the owner administers it is read
// in the same statement as the agent (org_admins), so it is the state the read
// saw.
func AdministeredSandboxAgents(owner string) AgentReach {
	return AgentReach{owner: owner, mode: reachAdministered, sandbox: ""}
}

// Owner is the user whose agents are reached.
func (r AgentReach) Owner() string { return r.owner }

// Confined reports whether the reach is that of an agent (SandboxAgents), which
// is limited to one sandbox, and not that of the user (OwnAgents).
func (r AgentReach) Confined() bool { return r.mode == reachConfined }

// Administered reports whether the reach is that of an OAuth token
// (AdministeredSandboxAgents): the agents of the sandboxes the owner administers.
func (r AgentReach) Administered() bool { return r.mode == reachAdministered }

// Sandbox is the sandbox a confined reach is limited to, and "" when it is
// limited to the agents of none, or is not confined at all.
func (r AgentReach) Sandbox() string { return r.sandbox }

// args are the reach's arguments, in the order agentReachPredicate numbers
// them: the owner, the mode and the sandbox (NULL for none).
func (r AgentReach) args() (string, int64, any) {
	var sandbox any
	if r.sandbox != "" {
		sandbox = r.sandbox
	}

	return r.owner, int64(r.mode), sandbox
}

// readAgent reads one agent row, in the column order every agent statement
// selects or returns: id, name, scopes, revoked_at, created_at, labels,
// sandbox_id, profile, app_scopes.
//
// labels is the agent's labels as the text of a JSON array, sorted, and "[]" for
// none. Every statement computes it with a subselect over agent_labels, and not
// a join, so a read stays one row per agent, which keyset paging and LIMIT
// depend on (a join repeats the agent once per label). The label alphabet has no
// character JSON escapes, so the text decodes to the labels exactly. Each query
// writes the subselect out in full, because the queries are single literals that
// a test reads.
func readAgent(r *row) Agent {
	// Struct fields are evaluated in order, which is the column order.
	agent := Agent{
		ID: r.text(), Name: r.text(), Scopes: r.text(),
		RevokedAt: r.optInteger(), CreatedAt: r.integer(), Labels: nil, SandboxID: nil, Profile: "",
		AppScopes: audience.NoAppScopes(),
	}

	agent.Labels = r.labels()
	agent.SandboxID = r.optText()
	agent.Profile = r.text()
	agent.AppScopes = audience.ReadAppScopes(r.text())

	return agent
}

// The reach's part of the match of the two statements that read agents for a
// caller, over the table agents. Each statement numbers its own arguments (the
// reach's mode, the confining sandbox with NULL for none, and the kind of a
// sandbox), so the condition is written once for each, and a test holds the two
// to the same text with the numbers taken out (TestAgentReachIsOneRule), so a list
// and a read cannot disagree about what a reach is:
//
//   - mode 0: every agent of the owner;
//   - mode 1: only agents whose sandbox_id IS the sandbox, which for NULL is the
//     ordinary agents;
//   - mode 2: only agents in a sandbox the owner administers, an org_admins row
//     for the sandbox's own row, read in this statement. An ordinary agent has no
//     sandbox and so matches no row.
//
// Any other mode matches nothing, so a mode that is added without its predicate
// reaches no agent and never all.
const (
	agentListReach = `(?5 = 0 OR (?5 = 1 AND agents.sandbox_id IS ?6)
         OR (?5 = 2 AND EXISTS (SELECT 1 FROM orgs rg JOIN org_admins ra ON ra.org_id = rg.id
                                WHERE rg.id = agents.sandbox_id AND rg.kind = ?8 AND ra.user_id = agents.user_id)))`
	agentGetReach = `(?3 = 0 OR (?3 = 1 AND agents.sandbox_id IS ?4)
         OR (?3 = 2 AND EXISTS (SELECT 1 FROM orgs rg JOIN org_admins ra ON ra.org_id = rg.id
                                WHERE rg.id = agents.sandbox_id AND rg.kind = ?5 AND ra.user_id = agents.user_id)))`
)

// agentListQuery reads one page of a user's agents, revoked ones included,
// newest first. The id is a UUIDv7, so it is in creation order and is both the
// sort key and the cursor: the page is the agents with an id below the cursor,
// and the cursor is the id of the last agent of the previous page. Keyset
// paging never skips or repeats an agent that exists throughout, whatever is
// created or revoked in between, which an offset would. A page asks for one row
// more than it returns, so the caller can tell whether there is a next page
// without counting.
//
// The owner is part of the match, so a user's page holds only their agents.
//
// ?4 is the label to filter by, or NULL for no filter, so every page has one
// shape. The filter is a semi-join on agent_labels' primary key, not a join, so
// an agent with the label is one row however many labels it has. The labels
// column still lists ALL of the agent's labels, not only the one filtered by.
//
// The reach is part of the match too, as agentListReach states it: ?5 is
// the reach's mode (reachAll, reachConfined or reachAdministered), ?6 the
// sandbox a confined caller is limited to, NULL for none (so an agent reaches
// nothing outside the sandbox it is in, and an ordinary agent only ordinary
// ones), and ?8 the kind of a sandbox, for the mode that is limited to the
// sandboxes the owner administers (an OAuth access token). ?7 is the sandbox to filter
// by, or NULL for no filter; it narrows further and cannot widen what the reach
// allows.
//
// Arguments, by number: ?1 user id, ?2 cursor (the id to start below;
// agentsFirstPage for the first page), ?3 rows wanted, ?4 the label or NULL, ?5
// the reach's mode (0, 1 or 2), ?6 the confining sandbox or NULL, ?7 the sandbox
// filter or NULL, ?8 the kind of a sandbox.
const agentListQuery = `
SELECT id, name, scopes, revoked_at, created_at,
  (SELECT json_group_array(label)
   FROM (SELECT label FROM agent_labels WHERE agent_id = agents.id ORDER BY label)) AS labels,
  sandbox_id, profile, app_scopes
FROM agents
WHERE user_id = ?1 AND id < ?2
  AND (?4 IS NULL OR EXISTS (SELECT 1 FROM agent_labels f WHERE f.agent_id = agents.id AND f.label = ?4))
  AND ` + agentListReach + `
  AND (?7 IS NULL OR sandbox_id = ?7)
ORDER BY id DESC
LIMIT ?3`

// AgentFilter narrows a list: to agents with a label, to agents in a sandbox,
// or both. The zero value is no filter.
type AgentFilter struct {
	Label   input.LabelFilter
	Sandbox input.SandboxFilter
}

// AgentPage is one page of a user's agents, newest first.
type AgentPage struct {
	Agents []Agent

	// Next is the cursor of the following page: the id of the last agent of
	// this one. It is empty on the last page. It is an id the database
	// returned and not something a client sent, so it is a plain string.
	Next string
}

// ListAgents returns up to limit of the agents the reach allows with an id below
// the cursor, revoked ones included, newest first. An empty cursor starts at the
// newest agent. A label filter limits the page to agents that have that label,
// and a sandbox filter to agents in that sandbox.
//
// It reads one row more than the page holds. If that row is there, there is a
// next page, and it starts below the last agent that is returned.
func (s *Store) ListAgents(
	ctx context.Context, reach AgentReach, cursor input.Cursor, limit input.PageLimit, filter AgentFilter,
) (AgentPage, error) {
	o := op{failed: CodeAgentListFailed, rejected: CodeAgentListRejected, description: agentsDescription}

	before := agentsFirstPage
	if id, ok := cursor.ID(); ok {
		before = id.String()
	}

	// A PageLimit made by its parser is at least 1; the zero value is read as 1
	// and not as a page that could never name a next one.
	size := max(limit.Int(), 1)
	wanted := size + 1

	// No filter is a NULL, which the query reads as "any".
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

	// More rows than LIMIT allows is the database not doing what the query says.
	if len(agents) > wanted {
		return AgentPage{}, o.defect(fmt.Errorf("%w: %d rows, want at most %d", errRowCount, len(agents), wanted))
	}

	if len(agents) < wanted {
		return AgentPage{Agents: agents, Next: ""}, nil
	}

	agents = agents[:size]

	return AgentPage{Agents: agents, Next: agents[len(agents)-1].ID}, nil
}

// agentGetQuery reads one agent of a user, within a reach. The owner is part of
// the match, so another user's agent is not found, and so is an agent outside
// the reach (agentGetReach, the rule of agentListReach): which is what the caller
// is told for an id that does not exist at all.
//
// Arguments: ?1 id, ?2 user id, ?3 the reach's mode, ?4 the confining sandbox or
// NULL, ?5 the kind of a sandbox.
const agentGetQuery = `
SELECT id, name, scopes, revoked_at, created_at,
  (SELECT json_group_array(label)
   FROM (SELECT label FROM agent_labels WHERE agent_id = agents.id ORDER BY label)) AS labels,
  sandbox_id, profile, app_scopes
FROM agents
WHERE id = ?1 AND user_id = ?2 AND ` + agentGetReach

// GetAgent returns one of the agents the reach allows. It returns ErrNotFound
// when the user has none with this id, which includes an id that belongs to
// someone else and one outside a sandbox the caller is confined to.
func (s *Store) GetAgent(ctx context.Context, reach AgentReach, id input.ID) (Agent, error) {
	o := op{failed: CodeAgentLookupFailed, rejected: CodeAgentLookupRejected, description: agentsDescription}

	owner, mode, confinedTo := reach.args()

	return queryOne(ctx, s, o,
		Statement{Query: agentGetQuery, Args: []any{id.String(), owner, mode, confinedTo, OrgKindSandbox}}, readAgent)
}

// ownerHasRoomForAgent holds when the owner u of a new agent has fewer than ?6
// active agents, as of ?4. It is part of the write that creates the agent, and
// both ways of creating one include it, so what counts toward the limit is
// the same for each. An agent of a sandbox that has expired is not counted: the
// sandbox is inert and may not have been deleted yet, so its agents must not
// hold the user at the limit.
const ownerHasRoomForAgent = `(SELECT count(*) FROM agents a WHERE a.user_id = u.id AND a.revoked_at IS NULL
         AND (a.sandbox_id IS NULL
              OR EXISTS (SELECT 1 FROM orgs g WHERE g.id = a.sandbox_id AND g.expires_at > ?4))) < ?6`

// appScopesWithinBound is the app scopes rule of both agent inserts, written once
// and shared so that they cannot disagree about it. It is the whole expression of
// the new row's app_scopes column:
//
//	CASE WHEN <within> THEN ?8 END
//
// Both statements number the parameters it reads the same way: ?8 is the list (the
// JSON text of an audience.AppScopes), ?9 the agent that bounds it, NULL for no
// bound, and ?5 the owner (which each statement also joins users on, so it is the
// owner the row is written for). <within> holds when there is no bound, or every
// name of the list is a name of the app_scopes of the bounding agent's row, read
// here as the insert reads it, in the same statement and the same instant, so there
// is no earlier read for another request to make stale. The agent must also be the
// owner's and not revoked, so a bound by an agent that was revoked, or is not the
// owner's, or does not exist, is not within: nothing is within a row that is not
// there. An empty list is within every list, so an agent with no app scopes may
// still create an agent that has none. A stored list that is not a JSON array makes
// json_each fail, which fails the batch as a defect and creates nothing, the safe
// way to fail; the column's CHECK keeps it text, and every write of it is Go's.
// json_each is part of the JSON functions D1 supports (see scopeWithinGrant).
//
// A CASE without an ELSE is NULL, and app_scopes is NOT NULL, so a list that is not
// within the bound fails the INSERT on agents.app_scopes, which the batch reports
// as a conflict that names that column: the refusal says why it is one (see
// agentInsertShape). Only an agent insert writes that column in a create, and a
// NULL is refused as NOT NULL before the column's CHECK is looked at, so the name
// cannot be anyone else's.
const appScopesWithinBound = `CASE WHEN ?9 IS NULL OR NOT EXISTS (SELECT 1 FROM json_each(?8) n
         WHERE NOT EXISTS (SELECT 1 FROM agents c, json_each(c.app_scopes) h
                           WHERE c.id = ?9 AND c.user_id = ?5 AND c.revoked_at IS NULL AND h.value = n.value))
       THEN ?8 END`

// agentSandboxKind is the value of the new row's sandbox_kind column in a create
// by a user, as the whole column expression. A sandbox_kind is fixed to 'sandbox'
// by the schema (its CHECK) and is the second half of the foreign key to the
// sandbox, so the only value a create ever writes is the kind of a sandbox
// (?11, OrgKindSandbox, bound and not written as a literal). The condition on the
// sandbox is its value:
//
//   - no sandbox asked for (?10 is NULL): ?11, which is the kind of a sandbox and so
//     what the column is fixed to; the key does not look at it, because sandbox_id
//     is NULL (an ordinary agent);
//   - a sandbox asked for: the kind of the row of orgs that is that sandbox, of the
//     kind ?11, not expired as of ?4, and administered by the owner ?5 (an
//     org_admins row), read here, in the write. A sandbox that is not one the
//     owner administers, is a standard organization, has run out, or does not
//     exist selects no row: the value is NULL, and sandbox_kind is NOT NULL, so
//     the INSERT fails on agents.sandbox_kind, which the batch reports as a
//     conflict that names that column (see agentInsertShape).
//
// A user's sandbox is the one they created, so this is also what stops an agent
// being put in someone else's sandbox, or in a standard organization, or one that
// has run out. The kind it selects is the same one the column is fixed to, so
// the composite foreign key (sandbox_id, sandbox_kind) to orgs (id, kind) is
// satisfied by the very row the condition found, and by no other.
//
// An agent's create (insertAgentByAgentQuery) does not use it: its sandbox is the
// creating agent's own, read from that agent's row, and judged in its WHERE.
const agentSandboxKind = `CASE WHEN ?10 IS NULL THEN ?11
         ELSE (SELECT g.kind FROM orgs g JOIN org_admins m ON m.org_id = g.id
               WHERE g.id = ?10 AND g.kind = ?11 AND g.expires_at > ?4 AND m.user_id = ?5) END`

// insertAgentQuery creates an agent for a user, if the user may have another.
// The conditions are part of the write, because D1 has no interactive
// transaction and a count read before it would race with another create. Two of
// them are in the WHERE, and fail as no row:
//
//   - the owner must be an active account. The owner is read from users here,
//     not trusted from the request, so an account revoked after the request was
//     authenticated gets no agent;
//   - the owner must have fewer than ?6 active agents. The count is taken in
//     the write, so two creates at the limit cannot both succeed. An agent of a
//     sandbox that has expired as of ?4 is not counted: the sandbox is inert
//     and may not have been deleted yet, so its agents must not hold the
//     user at the limit.
//
// A conditional INSERT ... SELECT that matches nothing is not an error, so the
// key insert that follows in the same batch depends on this row existing (see
// insertAgentKeyQuery), which turns "no agent was created" into a failed batch
// that names agent... api_keys.user_id: a conflict the feature answers as the
// limit.
//
// The other two conditions are the VALUE of a column that is NOT NULL, and that no
// statement but an agent insert writes, so a condition that fails is a constraint
// failure on that column, and the column's name is what says which condition it was
// (agentInsertShape), with nothing else in the batch to be taken for it:
//
//   - the sandbox (agentSandboxKind) is the value of sandbox_kind: when one is
//     asked for (?10 is not NULL) it must be a sandbox (?11 is its kind), not
//     expired as of ?4, and the owner must be its administrator, an org_admins row
//     read here;
//   - the app scopes (appScopesWithinBound) are the value of app_scopes: when an
//     agent bounds them (?9 is not NULL) every name must be one of that agent's
//     own, read here.
//
// NOT NULL is checked in column order, so when both fail the earlier column is the
// one that is named: sandbox_kind comes before app_scopes in the table, so a create
// that is refused for both is told its sandbox is unavailable. It is the order
// agentInsertShape documents and a test pins. A WHERE that matches nothing never
// reaches the columns, so a revoked owner or the limit is reported by the key insert
// whatever the sandbox and the list were.
//
// RETURNING gives the scopes and the sandbox the row was written with, so a
// caller reports what is stored and not what it offered.
//
// The agent's app scopes are the list the create names (?8, the JSON text of an
// audience.AppScopes, '[]' for none), written out in full and not left to the
// column's default. They are the request's, never copied from anywhere; whether
// they may be what the request names is the bound's rule (?9), which an agent's
// create and a create through an OAuth access token whose grant an agent holds
// both state, in the same text as insertAgentByAgentQuery.
//
// Arguments, by number: ?1 id, ?2 name, ?3 scopes, ?4 created_at, ?5 user id,
// ?6 the maximum active agents a user may have, ?7 the profile (JSON text), ?8 the
// app scopes (JSON text), ?9 the agent that bounds the app scopes, or NULL, ?10 the
// sandbox or NULL for an ordinary agent, ?11 the kind of a sandbox.
const insertAgentQuery = `
INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, sandbox_kind, profile, app_scopes)
SELECT ?1, u.id, ?2, ?3, ?4, ?10, ` + agentSandboxKind + `, ?7, ` + appScopesWithinBound + `
FROM users u
WHERE u.id = ?5
  AND u.revoked_at IS NULL
  AND ` + ownerHasRoomForAgent + `
RETURNING scopes, sandbox_id, app_scopes`

// insertAgentByAgentQuery creates an agent on behalf of another agent of the
// same user. It is insertAgentQuery with three differences, all part of the
// write for the same reason as its other conditions:
//
//   - the new agent's scopes are the creating agent's, read from that agent's
//     row here and never taken from the request. An agent cannot give a new
//     agent more than it has, and a request cannot misstate what it has;
//   - the new agent's sandbox is the creating agent's, read from its row too
//     (c.sandbox_id, NULL for an ordinary agent), and never from the request.
//     An agent in a sandbox therefore creates agents only in that sandbox, and
//     an ordinary one only ordinary agents. The sandbox must still stand, as it
//     is judged when a key is used (resolveAPIKeyQuery), so an agent whose
//     sandbox expired after the request was authenticated creates nothing;
//   - the creating agent must belong to the owner and still be active, so an
//     agent revoked after the request was authenticated creates nothing.
//
// All three are conditions of the WHERE and the join, and fail as no row, which
// the key insert after it turns into the conflict the feature answers as the
// limit. There is no sandbox condition on a column here: the sandbox is the
// creating agent's own and its standing is the limit's kind of refusal.
//
// RETURNING gives the scopes and sandbox the row was written with, which here
// are the creating agent's as the write read them: the only place they are
// known, since they are not arguments.
//
// The profile is the request's (?7), as the name is, and is not copied from the
// creating agent: like labels it is presentation and carries no authority.
//
// The app scopes are the request's (?8), unlike the authsu scopes, which are
// copied, and bounded by the creating agent's, which is ?9 (the creating agent
// itself, here), by the same text as insertAgentQuery's: appScopesWithinBound, the
// value of the app_scopes column. The rule is the write's own condition, so it is
// judged on the row the insert reads, in the same instant as the agent's being
// active, and an agent that was narrowed between the request being verified and
// this write cannot create a wider one: the list is not within it, the column is
// NULL, and the batch fails on agents.app_scopes, which is how the refusal names
// itself.
//
// The creating agent is ?3 and ?9 both, and the statement reads it twice, once
// through the join and once in the bound, which is harmless: they are the same row
// of the same transaction.
//
// Arguments, by number: ?1 id, ?2 name, ?3 the creating agent's id, ?4
// created_at, ?5 user id, ?6 the maximum active agents a user may have, ?7 the
// profile (JSON text), ?8 the app scopes (JSON text), ?9 the agent that bounds
// them (the creating agent's id again).
const insertAgentByAgentQuery = `
INSERT INTO agents (id, user_id, name, scopes, created_at, sandbox_id, profile, app_scopes)
SELECT ?1, u.id, ?2, c.scopes, ?4, c.sandbox_id, ?7, ` + appScopesWithinBound + `
FROM users u
JOIN agents c ON c.user_id = u.id AND c.id = ?3 AND c.revoked_at IS NULL
WHERE u.id = ?5
  AND u.revoked_at IS NULL
  AND ` + ownerHasRoomForAgent + `
  AND (c.sandbox_id IS NULL OR EXISTS (SELECT 1 FROM orgs g
                                       WHERE g.id = c.sandbox_id AND g.kind = c.sandbox_kind AND g.expires_at > ?4))
RETURNING scopes, sandbox_id, app_scopes`

// insertAgentKeyQuery writes an agent's API key's own row, after its secret
// (insertSecretQuery, in the same batch). The key's owner and the agent it
// belongs to are read from the agent's row, in the write, so the key's subject
// is the agent's owner by construction. If the agent was not created (the user
// was at the limit, or was revoked in the meantime, or the creating agent was
// revoked) the subselects are NULL, user_id is NOT NULL, and the whole batch
// fails as a conflict, which rolls the agent insert and the secret back with
// it. Without this the batch would commit with no key. The secret is written
// before this statement and does not depend on the agent, which is why a
// refused agent must fail here and not earlier.
//
// agent_id is read from the agent's row too, and not bound, so it can never
// name an agent the owner does not have; a NULL one would make a user's own
// key, but user_id fails first.
//
// The key's name is the agent's name, read from its row here: an agent's first
// key is not named by the client, and listing it beside the user's own keys
// should say whose it is. Renaming the agent later does not rename the key (a
// key's name is its own, changed by PATCH /api/key/{id}).
//
// Arguments, by number: ?1 key id, ?2 kind, ?3 agent id (for the subselects),
// ?4 scope.
const insertAgentKeyQuery = `
INSERT INTO api_keys (id, kind, user_id, agent_id, name, scope)
VALUES (?1, ?2, (SELECT user_id FROM agents WHERE id = ?3), (SELECT id FROM agents WHERE id = ?3),
        (SELECT name FROM agents WHERE id = ?3), ?4)`

// insertAgentLabelQuery gives a new agent one label, in the batch that creates
// it. Like insertAgentKeyQuery it reads the agent's id from the agent's row, in
// the write: if the agent was not created (the user was at the limit, or was
// revoked in the meantime, or the creating agent was revoked) the subselect is
// NULL, agent_id is NOT NULL, and the whole batch fails as a conflict, which
// rolls the agent insert back with it. A plain VALUES (?1, ?2) would instead
// fail on the foreign key, which is a defect and not the conflict this is.
//
// There is no cap here, unlike agentLabelAddQuery: the agent has just been
// created in the same batch, so it has no labels, and the labels written are
// the parsed set, which input.ParseLabelSet bounds at input.MaxLabelsPerCreate
// and refuses to repeat. No ON CONFLICT clause either, for the same reason: a
// repeat would be a defect and must not be hidden.
//
// Arguments, by number: ?1 agent id, ?2 label.
const insertAgentLabelQuery = `
INSERT INTO agent_labels (agent_id, label)
VALUES ((SELECT id FROM agents WHERE id = ?1), ?2)`

// NewAgent is an agent and its first API key, as a create writes them. The
// caller has already made the key: the store only records it.
type NewAgent struct {
	// ID is the new agent's id, and Owner the user it belongs to.
	ID    string
	Owner string

	// Name is the label the user gave it.
	Name input.AgentName

	// Scopes is the agent's scope list as JSON. When CreatedBy is empty it is
	// written to the agent's row as it is. When CreatedBy is set it is not used:
	// the row gets the creating agent's scopes, read in the write. Either way
	// CreateAgent returns what the row holds.
	Scopes string

	// KeyScope is the key's scope list as JSON, stored on the key's row. It is
	// authoritative: nothing updates it.
	KeyScope string

	// CreatedBy is the id of the agent that is creating this one, or "" when its
	// user is. The new agent is an agent of the same owner either way, and
	// nothing records who created it: the id only chooses where the scopes and
	// the sandbox come from and what must still be active (see
	// insertAgentByAgentQuery).
	CreatedBy string

	// Sandbox is the sandbox the new agent is to be created in, or "" for an
	// ordinary agent. It is used only when CreatedBy is empty: an agent's
	// create always puts the new agent in the creating agent's own sandbox,
	// read in the write, and ignores this.
	Sandbox input.SandboxID

	// Profile is the new agent's profile, the empty one when the request set
	// none. It is written as it is, for a user's create and an agent's alike.
	Profile input.AgentProfile

	// AppScopes is the new agent's app scope list, empty when the request names
	// none (never defaulted to anything wider). It is written as it is, and is
	// the request's for every kind of create: an agent's create does not copy
	// it, unlike Scopes.
	AppScopes audience.AppScopes

	// AppScopesBoundBy is the id of the agent whose app_scopes the list must be
	// within, or "" for no bound. It is the creating agent for an agent's create
	// (CreatedBy), and the agent that holds the grant for a create through an
	// OAuth access token whose grant an agent holds (where CreatedBy is empty,
	// because the new agent is not a copy of it). The bound is part of the write,
	// read from that agent's row there (appScopesWithinBound), not compared by
	// the caller beforehand: a create whose list is not within the list the row
	// holds when the write runs creates nothing and is ErrAppScopesExceeded, so
	// an agent narrowed after the request was verified cannot create a wider one.
	AppScopesBoundBy string

	// Labels are the labels the new agent starts with, possibly none. They are
	// written in the same batch as the agent, so an agent is never seen
	// without them and a create that cannot give them creates nothing.
	Labels input.LabelSet

	// MaxActive is how many active agents a user may have: the create is
	// refused when the owner already has that many.
	MaxActive int

	// KeyID is the key's id, which is also its secret's id. KeyHash is the
	// SHA-256 of the key's token (32 bytes): the token itself is never stored.
	// KeyExpiresAt is when it stops working.
	KeyID        string
	KeyHash      []byte
	KeyExpiresAt time.Time

	// CreatedAt is when the agent and its key were created.
	CreatedAt time.Time
}

// CreatedAgent is what a create wrote to the agent's row, as the write left
// it, and not what the request offered.
type CreatedAgent struct {
	// Scopes is the agent's scope list as JSON.
	Scopes string

	// SandboxID is the sandbox the agent is in, or "" for an ordinary agent.
	SandboxID string

	// AppScopes is the agent's app scope list as the row was written, read as the
	// store reads any stored list (audience.ReadAppScopes).
	AppScopes audience.AppScopes
}

// CreateAgent writes an agent, its first key (the key's secret, then its own
// row) and its labels as one batch: either all of them exist or none does. See
// insertAgentQuery,
// insertAgentKeyQuery and insertAgentLabelQuery for how the owner being revoked
// or at the limit fails the batch and not just the first statement.
//
// It returns the scope list and the sandbox the agent's row was written with,
// as the write left them. For an agent created by another agent those are the
// creating agent's as the write read them, so the caller reports what is stored
// even if the creating agent's scopes changed after the request was verified.
//
// It returns ErrAppScopesExceeded when the create is bounded by an agent's app
// scopes (AppScopesBoundBy) and the list asked for is not within the app_scopes
// the agent's row holds in the write. There is no earlier read, so a creator
// narrowed between the request being verified and the write cannot make a wider
// agent: the bound is judged on the row the write reads, in the batch that writes.
//
// It returns ErrSandboxUnavailable when a user asked for a sandbox that is not
// an unexpired sandbox they administer: it does not exist, is someone else's,
// is a standard organization, or has expired. Both refusals are conflicts that
// name the column the agent insert failed on (agentInsertShape), and keep
// ErrConflict in their chain.
//
// When more than one condition fails at once, the refusal is the one whose column
// comes first in the agents table, because SQLite checks NOT NULL in column order:
// sandbox_kind is before app_scopes, so a create that names an unavailable sandbox
// AND an app scope list outside its bound is ErrSandboxUnavailable. A create the
// WHERE refuses (the owner revoked, or at the limit) never reaches the columns:
// it is a plain ErrConflict, whatever else was wrong with it, and so is an agent's
// create whose creating agent is revoked, is not the owner's or has no standing
// sandbox (insertAgentByAgentQuery joins it in the WHERE). The key insert's own
// failure is what names those, as api_keys.user_id, and they are the limit's kind
// of refusal.
//
// The id and the key's id are fresh UUIDv7s and the key's hash that of 256
// random bits, so no other constraint can conflict.
func (s *Store) CreateAgent(ctx context.Context, agent NewAgent) (CreatedAgent, error) {
	o := op{failed: CodeAgentCreateFailed, rejected: CodeAgentCreateRejected, description: agentsDescription}

	created := agent.CreatedAt.Unix()
	profile := agent.Profile.JSON()
	appScopes := agent.AppScopes.JSON()

	// The agent's own create is bounded by itself, and a create through a grant an
	// agent holds by that agent: both state it in AppScopesBoundBy, and NULL is no
	// bound.
	var bound any
	if agent.AppScopesBoundBy != "" {
		bound = agent.AppScopesBoundBy
	}

	insert := Statement{Query: insertAgentByAgentQuery, Args: []any{
		agent.ID, agent.Name.String(), agent.CreatedBy, created, agent.Owner, int64(agent.MaxActive), profile, appScopes,
		bound,
	}}

	if agent.CreatedBy == "" {
		var sandbox any
		if agent.Sandbox.String() != "" {
			sandbox = agent.Sandbox.String()
		}

		insert = Statement{Query: insertAgentQuery, Args: []any{
			agent.ID, agent.Name.String(), agent.Scopes, created, agent.Owner, int64(agent.MaxActive), profile, appScopes,
			bound, sandbox, OrgKindSandbox,
		}}
	}

	secret := insertSecret(agent.KeyID, KindAPIKey, agent.KeyHash, agent.KeyExpiresAt.Unix(), created)

	key := Statement{Query: insertAgentKeyQuery, Args: []any{agent.KeyID, KindAPIKey, agent.ID, agent.KeyScope}}

	labels := agent.Labels.Labels()
	labelInserts := make([]Statement, len(labels))

	for i, label := range labels {
		labelInserts[i] = Statement{Query: insertAgentLabelQuery, Args: []any{agent.ID, label.String()}}
	}

	// The agent, its key's secret, its key, then each label: the key and every
	// label read the agent's row, so none of them can be written for an agent that
	// was not, and the key's failure rolls back the secret before it.
	statements := slices.Concat([]Statement{insert, secret, key}, labelInserts)

	stored, err := result.Of(s.run(ctx, o, statements...)).
		Then(func(results []Result) (CreatedAgent, error) { return one(results[0].Rows, o, readCreated) }).
		MapErr(func(err error) error { return agentInsertShape(o, err) }).
		Get()

	return stored, err //nolint:wrapcheck // every error in the chain is already classified by run, one or agentInsertShape
}

// ErrSandboxUnavailable means the sandbox a create asked for is not an
// unexpired sandbox the user administers. The write cannot tell which, and the
// reasons are answered alike so that a request cannot probe other users'
// sandboxes.
var ErrSandboxUnavailable = errors.New("the sandbox is not an unexpired sandbox of the user")

// agentInsert is the insert of an agent a user creates in no sandbox and with no
// bound on its app scopes, as a consent creates one: its scopes, its profile as
// JSON text and its app scopes as JSON text are the user's choice, and whether
// the user may give them is not a question here.
func agentInsert(
	id, name, scopes string, created int64, owner string, maxActive int, profile, appScopes string,
) Statement {
	return Statement{Query: insertAgentQuery, Args: []any{
		id, name, scopes, created, owner, int64(maxActive), profile, appScopes, nil, nil, OrgKindSandbox,
	}}
}

// ErrAppScopesExceeded means the app scopes a create asked for are not within the
// app scopes of the agent that bounds them, as that agent's row stood in the write:
// an agent's own create, and a create through an OAuth access token whose grant an
// agent holds. Nothing was created. The write cannot tell a list that was always
// too wide from an agent that was narrowed after the request was verified, and
// need not: either way the new agent would hold more than its creator does.
var ErrAppScopesExceeded = errors.New("the app scopes are not within the creating agent's")

// The columns an agent insert fails on, as SQLite names them in "NOT NULL
// constraint failed: agents.app_scopes". Each is the value of a condition of the
// insert (appScopesWithinBound, agentSandboxKind), and no other statement of a
// create writes either, so the name says which condition failed.
const (
	agentAppScopesColumn = "agents.app_scopes"
	agentSandboxColumn   = "agents.sandbox_kind"
)

// agentInsertShape classifies a failure of an agent create. The key insert
// names the agent's row, so a batch that succeeded without it is not a conflict
// or a missing agent: the database did not do what the statements say, which is
// a defect. A conflict that names agents.sandbox_kind is the sandbox condition's,
// and is ErrSandboxUnavailable; one that names agents.app_scopes is the app scopes
// bound's, and is ErrAppScopesExceeded. SQLite checks NOT NULL in column order,
// and sandbox_kind is declared before app_scopes, so a create that fails both is
// reported as the sandbox (the one the user has to fix first, and the one that
// reveals no more than the sandbox's own refusal). Any other error, including
// the conflict the key insert reports for the limit or a revoked owner, is
// returned as it is.
func agentInsertShape(o op, err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return o.defect(fmt.Errorf("%w: the insert returned no row", errRowCount))
	case errors.Is(err, ErrConflict) && failedOn(err, agentSandboxColumn):
		return fmt.Errorf("%w: %w", ErrSandboxUnavailable, err)
	case errors.Is(err, ErrConflict) && failedOn(err, agentAppScopesColumn):
		return fmt.Errorf("%w: %w", ErrAppScopesExceeded, err)
	default:
		return err
	}
}

// readCreated reads the three columns an agent insert returns: scopes,
// sandbox_id and app_scopes.
func readCreated(r *row) CreatedAgent {
	created := CreatedAgent{Scopes: r.text(), SandboxID: "", AppScopes: audience.NoAppScopes()}

	if sandbox := r.optText(); sandbox != nil {
		created.SandboxID = *sandbox
	}

	created.AppScopes = audience.ReadAppScopes(r.text())

	return created
}

// agentPatchReadQuery is the last statement of PatchAgent: it reads the agent as
// the batch left it. The batch is one transaction, so this reads the writes
// before it and nothing another request did in between.
//
// The outcome is read off the row, as for rename: no row is no such agent for
// this owner (the earlier statements matched nothing too), and revoked_at set
// means the earlier statements, which skip a revoked agent, changed nothing.
//
// It is a SELECT of its own, and not a RETURNING of one write, because the
// rename and the label writes are separate statements and the read must see all
// of them.
//
// Arguments, by number: ?1 id, ?2 user id.
const agentPatchReadQuery = `
SELECT id, name, scopes, revoked_at, created_at,
  (SELECT json_group_array(label)
   FROM (SELECT label FROM agent_labels WHERE agent_id = agents.id ORDER BY label)) AS labels,
  sandbox_id, profile, app_scopes
FROM agents
WHERE id = ?1 AND user_id = ?2`

// agentLabelRemoveQuery removes one label from an agent, unless the agent is not
// the owner's or is revoked. Removing a label the agent does not have matches no
// row and is not an error, so removal is idempotent. The owner and the agent
// being active are part of the DELETE, because D1 has no interactive
// transaction and a read before it could be stale by the time it ran.
//
// Arguments, by number: ?1 agent id, ?2 label, ?3 user id.
const agentLabelRemoveQuery = `
DELETE FROM agent_labels
WHERE agent_id = ?1 AND label = ?2
  AND EXISTS (SELECT 1 FROM agents a WHERE a.id = ?1 AND a.user_id = ?3 AND a.revoked_at IS NULL)`

// agentLabelAddQuery adds one label to an agent, if the agent is the owner's, is
// not revoked, and either already has the label or has fewer than ?4 labels.
//
//   - The agent row is selected under the owner and active conditions, so another
//     user's agent, a revoked one and a missing one match no row and nothing is
//     inserted: the final read reports why.
//   - ON CONFLICT DO NOTHING makes adding a label the agent has a no-op, so the
//     call is idempotent and two requests adding the same label both succeed.
//   - The cap is part of the write: the count is taken here, not read earlier, so
//     two requests adding different labels at the cap cannot both succeed. The
//     agent_id is a CASE that is NULL when the agent is at the cap and lacks the
//     label, and agent_id is NOT NULL, so that case is a constraint failure,
//     which fails the whole batch and rolls back the removals and adds before it:
//     a patch that would exceed the cap changes nothing, and is not partly
//     applied. A conditional INSERT ... SELECT that matched nothing would be
//     silent, and the batch would commit the rest. The label being present is
//     checked in the CASE too, because the conflict is only found after the
//     CASE has run, and re-adding a label at the cap must not fail.
//
// A NOT NULL failure is therefore this statement's, and only this statement's,
// ErrConflict: every other guard matches no row instead.
//
// Arguments, by number: ?1 agent id, ?2 label, ?3 user id, ?4 the most labels an
// agent may have.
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

// agentPatchRenameQuery renames an agent as part of a patch, unless it is
// revoked. A revoked agent is final, as for invitations: changing it would
// suggest it could be revived. It has no RETURNING: PatchAgent reads the agent
// once, after every write, with agentPatchReadQuery, so the outcome and the row
// are the same instant.
//
// Arguments, by number: ?1 name, ?2 id, ?3 user id.
const agentPatchRenameQuery = `
UPDATE agents
SET name = ?1
WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`

// agentPatchProfileQuery merge-patches an agent's profile as part of a patch,
// unless the agent is revoked, for the reason agentPatchRenameQuery gives. It
// has no RETURNING, for the same reason.
//
// json_patch is RFC 7396 inside the UPDATE, so the merge reads the stored
// profile and writes the result as one statement: a member in the patch
// overwrites, a member that is null is removed, and one that is absent is kept.
// No read comes before it, so two patches of different members cannot undo each
// other. A stored profile that is not an object is replaced by the patch, as the
// RFC says of a target that is not an object. The merged text must still pass
// the CHECK on agents.profile: input.AgentProfilePatch is bounded so that it
// does, and a profile that somehow would not fails the batch as a rejected
// write (a defect), changing nothing.
//
// Arguments, by number: ?1 the merge patch (JSON text), ?2 id, ?3 user id.
const agentPatchProfileQuery = `
UPDATE agents
SET profile = json_patch(profile, ?1)
WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`

// agentPatchAppScopesQuery replaces an agent's app scope list as part of a patch,
// unless the agent is revoked, for the reason agentPatchRenameQuery gives. It has
// no RETURNING, for the same reason.
//
// The list is replaced whole, not merged: the caller sends the list the agent is
// to have, and the write is one UPDATE of one column, so there is nothing for a
// concurrent request to interleave with. Two requests that replace the list
// leave the last one's, as two renames do. It is judged by the owner and by the
// agent being active in the write itself, like every part of a patch, and it
// stays the user's to set whatever the agent holds: only the owner reaches this
// statement, and a route that refuses agents is the only caller.
//
// Arguments, by number: ?1 the list (JSON text), ?2 id, ?3 user id.
const agentPatchAppScopesQuery = `
UPDATE agents
SET app_scopes = ?1
WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL`

// AgentPatch is a change to one agent: a new name, a merge patch of its profile,
// a replacement of its app scope list, and labels to add and remove. Each part is
// optional. The labels are applied removals first,
// then additions, so a patch at the label limit may swap one label for another.
type AgentPatch struct {
	// Name is the new name, or nil to keep it.
	Name *input.AgentName

	// Profile is the merge patch of the profile (RFC 7396), or nil to leave it
	// alone. The empty patch changes nothing.
	Profile *input.AgentProfilePatch

	// AppScopes is the list the agent's app scopes become, or nil to leave them
	// alone. An empty list (a non-nil pointer to NoAppScopes) clears them. It
	// replaces the stored list whole.
	AppScopes *audience.AppScopes

	// Labels are the labels to add and remove.
	Labels input.LabelPatch

	// MaxLabels is how many labels an agent may have: the patch is refused when
	// it would leave the agent with more.
	MaxLabels int
}

// PatchAgent applies a patch to one of the user's agents as one batch: the new
// name, the profile patch, the app scopes, the removed labels, then the added labels, then a read
// of the agent. Either every part takes effect or none does, so a patch that
// would exceed MaxLabels changes nothing, not even the name.
//
// It returns the agent as the batch left it. A revoked agent is returned
// unchanged, for the caller to refuse: every write skips a revoked agent, so the
// row comes back with revoked_at set. It returns
// ErrNotFound when the user has no such agent, which includes one that belongs
// to someone else. It returns ErrConflict when the patch would leave the agent
// with more than MaxLabels labels.
//
// A patch that changes nothing is valid and returns the agent. Every other
// constraint failure is a defect on our side (a label is bounded by its parser,
// and nothing else the batch writes can collide), but the label cap's
// ErrConflict is the batch working as designed, so it is returned as is.
func (s *Store) PatchAgent(ctx context.Context, owner string, id input.ID, patch AgentPatch) (Agent, error) {
	o := op{failed: CodeAgentUpdateFailed, rejected: CodeAgentUpdateRejected, description: agentsDescription}

	statements := make([]Statement, 0, 3+len(patch.Labels.Remove())+len(patch.Labels.Add())+1)

	if patch.Name != nil {
		statements = append(statements,
			Statement{Query: agentPatchRenameQuery, Args: []any{patch.Name.String(), id.String(), owner}})
	}

	if patch.Profile != nil {
		statements = append(statements,
			Statement{Query: agentPatchProfileQuery, Args: []any{patch.Profile.JSON(), id.String(), owner}})
	}

	if patch.AppScopes != nil {
		statements = append(statements,
			Statement{Query: agentPatchAppScopesQuery, Args: []any{patch.AppScopes.JSON(), id.String(), owner}})
	}

	for _, label := range patch.Labels.Remove() {
		statements = append(statements,
			Statement{Query: agentLabelRemoveQuery, Args: []any{id.String(), label.String(), owner}})
	}

	for _, label := range patch.Labels.Add() {
		statements = append(statements,
			Statement{Query: agentLabelAddQuery, Args: []any{id.String(), label.String(), owner, int64(patch.MaxLabels)}})
	}

	// The read is last, so it sees every write. It is the only statement whose
	// rows are read.
	statements = append(statements, Statement{Query: agentPatchReadQuery, Args: []any{id.String(), owner}})

	results, err := s.run(ctx, o, statements...)
	if err != nil {
		return Agent{}, err
	}

	return one(results[len(results)-1].Rows, o, readAgent)
}

// agentRevokeQuery revokes an agent now. The row is matched by id and owner, so
// a user can revoke only their own agents, and one that is already revoked
// keeps its earlier time (the COALESCE), so revoking twice succeeds and cannot
// move the revocation later. RETURNING gives the row as it was left, and no row
// returned means the user has no such agent.
//
// RETURNING is the columns readAgent reads, in that order.
//
// Arguments, by number: ?1 revoked_at (unix seconds), ?2 id, ?3 user id.
const agentRevokeQuery = `
UPDATE agents
SET revoked_at = COALESCE(revoked_at, ?1)
WHERE id = ?2 AND user_id = ?3
RETURNING id, name, scopes, revoked_at, created_at,
  (SELECT json_group_array(label)
   FROM (SELECT label FROM agent_labels WHERE agent_id = agents.id ORDER BY label)) AS labels,
  sandbox_id, profile, app_scopes`

// agentRevokeKeysQuery revokes the secret of every key of an agent, and of every
// OAuth grant it holds with the grant's access token, in the same batch as
// agentRevokeQuery and after it. Introspection already refuses the access token
// of a revoked agent's grant (it reads agents.revoked_at), so this is not what
// ends it; it keeps the secrets table honest and lists the grant as revoked. It
// applies only if the agent is revoked once agentRevokeQuery has run, and only to
// keys and grants of that owner's agent.
// A secret whose revocation is already due keeps its time; one scheduled for
// later is brought forward.
//
// Arguments, by number: ?1 revoked_at (unix seconds), ?2 agent id, ?3 user id.
const agentRevokeKeysQuery = `
UPDATE secrets
SET revoked_at = ?1
WHERE id IN (SELECT id FROM api_keys WHERE agent_id = ?2 AND user_id = ?3
             UNION ALL
             SELECT id FROM oauth_grants_v3 WHERE agent_id = ?2 AND user_id = ?3
             UNION ALL
             SELECT t.id FROM oauth_access_tokens_v3 t JOIN oauth_grants_v3 g ON g.id = t.grant_id
             WHERE g.agent_id = ?2 AND g.user_id = ?3)
  AND (revoked_at IS NULL OR revoked_at > ?1)
  AND EXISTS (SELECT 1 FROM agents WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NOT NULL)`

// RevokeAgent revokes one of the user's agents and every key and OAuth grant it
// holds (with the grants' access tokens), as one batch, and returns the agent as
// the write left it. Revoking an agent that is already revoked succeeds and keeps
// the earlier time, so the call is idempotent. Other agents of the same user are
// not touched. It returns ErrNotFound when the user has no such agent, in which
// case no key or grant is touched either.
//
// As for PatchAgent, a constraint failure of any kind is a defect.
func (s *Store) RevokeAgent(ctx context.Context, owner string, id input.ID, now time.Time) (Agent, error) {
	o := op{failed: CodeAgentRevokeFailed, rejected: CodeAgentRevokeRejected, description: agentsDescription}

	results, err := s.run(ctx, o,
		Statement{Query: agentRevokeQuery, Args: []any{now.Unix(), id.String(), owner}},
		Statement{Query: agentRevokeKeysQuery, Args: []any{now.Unix(), id.String(), owner}},
	)
	if err != nil {
		return Agent{}, rejectAgentConflict(o, err)
	}

	return one(results[0].Rows, o, readAgent)
}

// rejectAgentConflict turns a conflict into a defect for an operation that
// writes nothing a constraint of the data could refuse: run passes a conflict
// through for the operation to hand to its feature, and there is none here.
// Any other error is returned as is.
func rejectAgentConflict(o op, err error) error {
	if errors.Is(err, ErrConflict) {
		return o.defect(err)
	}

	return err
}
