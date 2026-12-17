package store

import (
	"strconv"
	"strings"
	"time"
)

// The resource kinds of scim_sync.kind. They are the store's own names, as internal/scimwire is not imported here.
const (
	SCIMUser  = "user"
	SCIMGroup = "group"
	SCIMAgent = "agent"
)

// The states of scim_sync.state.
const (
	scimDirty   = "dirty"
	scimSynced  = "synced"
	scimDeleted = "deleted"
)

// scimScope holds for a receiver r and an entity e that carries its two organizations as org_id and alt_org_id:
// the receiver is unscoped, or scoped to either. An entity is in the scope of the organization it belongs to
// (a user's own, a group's own id, an agent's owner's) and also of the sandbox it is confined to or the
// organization of the user who made the sandbox, so a receiver scoped to an organization is told of its users,
// of their agents, sandbox agents included, and of the sandboxes they made.
const scimScope = `(r.scope_org_id IS NULL OR r.scope_org_id = e.org_id OR r.scope_org_id = e.alt_org_id)`

// The selections a mark is made of: each yields rows of kind, id, org_id and alt_org_id from its own tables, and
// takes the condition that picks the rows (on the alias it names) so one text serves a single entity and all of them.
const (
	markUserFrom = `SELECT '` + SCIMUser + `' AS kind, u.id AS id, u.org_id AS org_id, NULL AS alt_org_id
FROM users u WHERE `

	markOrgFrom = `SELECT '` + SCIMGroup + `' AS kind, o.id AS id, o.id AS org_id,
       (SELECT c.org_id FROM users c WHERE c.id = o.created_by) AS alt_org_id
FROM orgs o WHERE `

	markAgentFrom = `SELECT '` + SCIMAgent + `' AS kind, a.id AS id, ow.org_id AS org_id, a.sandbox_id AS alt_org_id
FROM agents a JOIN users ow ON ow.id = a.user_id WHERE `

	markUserOrgFrom = `SELECT '` + SCIMGroup + `' AS kind, o.id AS id, o.id AS org_id, NULL AS alt_org_id
FROM users u JOIN orgs o ON o.id = u.org_id WHERE `

	markCreatedGroupFrom = `SELECT '` + SCIMGroup + `' AS kind, o.id AS id, o.id AS org_id, cu.org_id AS alt_org_id
FROM orgs o JOIN users cu ON cu.id = o.created_by WHERE o.kind = '` + OrgKindSandbox + `' AND `

	markUserRows         = markUserFrom + `u.id = {id}`
	markOrgRows          = markOrgFrom + `o.id = {id}`
	markAgentRows        = markAgentFrom + `a.id = {id}`
	markUserAgentRows    = markAgentFrom + `a.user_id = {id}`
	markUserOrgRows      = markUserOrgFrom + `u.id = {id}`
	markCreatedGroupRows = markCreatedGroupFrom + `o.created_by = {id}`

	// allEntities is every user, organization and agent: what a reconcile compares the outbox to.
	allEntities = markUserFrom + `1 UNION ALL ` + markOrgFrom + `1 UNION ALL ` + markAgentFrom + `1`
)

// Mark is what a write tells the outbox: the entities that may now differ from what receivers hold.
type Mark struct {
	selection string
	id        string
}

// MarkUser marks one user.
func MarkUser(id string) Mark { return Mark{selection: markUserRows, id: id} }

// MarkOrg marks one organization or sandbox, as a group.
func MarkOrg(id string) Mark { return Mark{selection: markOrgRows, id: id} }

// MarkAgent marks one agent.
func MarkAgent(id string) Mark { return Mark{selection: markAgentRows, id: id} }

// MarkUserOrg marks the standard organization a user belongs to, as a group.
func MarkUserOrg(user string) Mark { return Mark{selection: markUserOrgRows, id: user} }

// MarkUserAgents marks every agent a user owns.
func MarkUserAgents(user string) Mark { return Mark{selection: markUserAgentRows, id: user} }

// MarkCreatedGroups marks every sandbox a user made.
func MarkCreatedGroups(user string) Mark { return Mark{selection: markCreatedGroupRows, id: user} }

// marksOf is the marks of a statement and the instant they are dated.
type marksOf struct {
	marks []Mark
	at    time.Time
}

// Marked tells the outbox of the marks, dated at, when this statement changed a row. They are written in the
// same batch, after the statement and its audit event, so a refused or matchless write marks nothing and a
// marked change is never lost.
func (s Statement) Marked(at time.Time, marks ...Mark) Statement {
	s.marks = &marksOf{marks: marks, at: at}

	return s
}

// statement is the one statement that marks every entity of the marks for every receiver whose scope
// holds it, gated on the change count of the statement before it. ON CONFLICT re-dirties an existing row and
// resets its attempts, so a change after a permanent failure is tried again; remote_id is kept, and a row that
// is to be deleted stays so. dirty_at is the token a send completes against and counts in whole seconds, so a
// re-mark always moves it past the one before: a change in the same second as a claim must still outdate the claim.
func (m *marksOf) statement() Statement {
	selections := make([]string, len(m.marks))
	args := make([]any, 1, 1+len(m.marks))
	args[0] = m.at.Unix()

	for i, mark := range m.marks {
		args = append(args, mark.id)
		selections[i] = strings.Replace(mark.selection, "{id}", "?"+strconv.Itoa(len(args)), 1)
	}

	return Statement{Query: `
INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at)
SELECT r.id, e.kind, e.id, '` + scimDirty + `', ?1
FROM scim_receivers r, (` + strings.Join(selections, " UNION ALL ") + `) e
WHERE ` + auditWhenChanged + ` AND ` + scimScope + `
ON CONFLICT (receiver_id, kind, entity_id) DO UPDATE
SET state = CASE WHEN scim_sync.state = '` + scimDeleted + `' THEN scim_sync.state ELSE '` + scimDirty + `' END,
    dirty_at = max(excluded.dirty_at, scim_sync.dirty_at + 1), attempts = 0,
    next_attempt_at = 0`, Args: args, audit: nil, marks: nil}
}

// markSandboxDeletedQuery tells the outbox that a sandbox and its agents are to be deleted, as the sandbox's own
// delete would remove the rows this reads. It runs just before that delete and carries the delete's conditions, so a
// refused delete marks nothing. ?1 to ?4 are the caller's (Caller.callerArgs), ?5 the sandbox kind and ?6 the time.
// An agent is scoped by its sandbox and its owner's organization, as in markAgentRows.
const markSandboxDeletedQuery = `
INSERT INTO scim_sync (receiver_id, kind, entity_id, state, dirty_at)
SELECT r.id, e.kind, e.id, '` + scimDeleted + `', ?6
FROM scim_receivers r, (
  SELECT '` + SCIMGroup + `' AS kind, o.id AS id, o.id AS org_id, cu.org_id AS alt_org_id
  FROM orgs o JOIN users cu ON cu.id = o.created_by WHERE o.id = ?1
  UNION ALL
  SELECT '` + SCIMAgent + `', a.id, ow.org_id, a.sandbox_id
  FROM agents a JOIN users ow ON ow.id = a.user_id WHERE a.sandbox_id = ?1) e
WHERE ` + scimScope + `
  AND EXISTS (SELECT 1 FROM orgs o WHERE o.id = ?1 AND o.kind = ?5 AND ` + callerAdministersOrg + `)
ON CONFLICT (receiver_id, kind, entity_id) DO UPDATE
SET state = '` + scimDeleted + `', dirty_at = max(excluded.dirty_at, scim_sync.dirty_at + 1), attempts = 0,
    next_attempt_at = 0`
