package store

import (
	"context"
)

// This file exposes the unexported helpers to the external test package.

// NewWithMarshal returns a Store whose JSON encoder is marshal.
func NewWithMarshal(exec Exec, marshal func(any) ([]byte, error)) *Store {
	return &Store{exec: exec, marshal: marshal}
}

func helperOp() op {
	return op{failed: HelperFailed, rejected: HelperRejected, description: HelperDescription}
}

const (
	HelperFailed      = "helper_failed"
	HelperRejected    = "helper_rejected"
	HelperDescription = "helper is unavailable"
)

// Run exposes run.
func Run(ctx context.Context, s *Store, statements ...Statement) ([]Result, error) {
	return s.run(ctx, helperOp(), statements...)
}

// ChangedOnce exposes changedOnce.
func ChangedOnce(res Result) (bool, error) { return changedOnce(helperOp(), res) }

// readKinds applies the named column readers in order; optional kinds collect nil
// or the value itself, so a table can compare them with ==.
func readKinds(kinds []string) func(*row) []any {
	readers := map[string]func(*row) any{
		"text":    func(r *row) any { return r.text() },
		"integer": func(r *row) any { return r.integer() },
		"blob":    func(r *row) any { return r.blob() },
		"octet":   func(r *row) any { return r.octet() },
		"boolean": func(r *row) any { return r.boolean() },
		"timestamp": func(r *row) any {
			return r.timestamp()
		},
		"optText": func(r *row) any {
			if text := r.optText(); text != nil {
				return *text
			}

			return nil
		},
		"optInteger": func(r *row) any {
			if number := r.optInteger(); number != nil {
				return *number
			}

			return nil
		},
	}

	return func(r *row) []any {
		out := make([]any, 0, len(kinds))

		for _, kind := range kinds {
			out = append(out, readers[kind](r))
		}

		return out
	}
}

// DecodeRow decodes values with the column kinds in order: text, optText,
// integer, optInteger, blob, octet, boolean, timestamp.
func DecodeRow(values []any, kinds ...string) ([]any, error) {
	return decode(values, readKinds(kinds))
}

// One exposes one for rows read as kinds.
func One(rows [][]any, kinds ...string) ([]any, error) {
	return one(rows, helperOp(), readKinds(kinds))
}

// All exposes all for rows read as kinds.
func All(rows [][]any, kinds ...string) ([][]any, error) {
	return all(rows, helperOp(), readKinds(kinds))
}

// QueryOne exposes queryOne for a statement whose rows are read as kinds.
func QueryOne(ctx context.Context, s *Store, statement Statement, kinds ...string) ([]any, error) {
	return queryOne(ctx, s, helperOp(), statement, readKinds(kinds))
}

// QueryAll exposes queryAll for a statement whose rows are read as kinds.
func QueryAll(ctx context.Context, s *Store, statement Statement, kinds ...string) ([][]any, error) {
	return queryAll(ctx, s, helperOp(), statement, readKinds(kinds))
}

// Find exposes find for a statement whose row is read as kinds.
func Find(ctx context.Context, s *Store, statement Statement, kinds ...string) ([]any, bool, error) {
	return find(ctx, s, helperOp(), statement, readKinds(kinds))
}

// ErrRowShape is the cause of every row defect.
var ErrRowShape = errRowShape

// AgentsFirstPage exposes the first page's cursor bound.
const AgentsFirstPage = agentsFirstPage

// KeysFirstPage exposes the keys list's first page cursor bound.
const KeysFirstPage = keysFirstPage

// GrantsFirstPage exposes the grants list's first page cursor bound.
const GrantsFirstPage = grantsFirstPage

// ApprovalNames are the level and target names the approval statements compare with, as the store spells them.
func ApprovalNames() map[string]string {
	return map[string]string{
		"user": levelUser, "org_admin": levelOrgAdmin, "platform_admin": levelPlatformAdmin,
		"none": targetNone, "key": targetKey, "agent": targetAgent, "account": targetMember, "org": targetOrg,
		"platform": targetPlatform,
	}
}

// ApprovalQueryText is every approval statement together, for a test that asks what they compare with.
func ApprovalQueryText() string {
	return approvalReadQuery + createApprovalQuery + createStandingQuery + approveQuery + rejectQuery +
		matchApprovalQuery + redeemApprovalQuery
}

// ApprovalStandings are the spellings of the owner's standing, each with the alias of the approvals row and the
// placeholder of the protected role it is written for.
func ApprovalStandings() []ApprovalStanding {
	const table = "approvals"

	return []ApprovalStanding{
		{Row: "a", Role: "?4", Text: standingA},
		{Row: table, Role: "?4", Text: standingRow4},
		{Row: table, Role: "?5", Text: standingRow5},
		{Row: table, Role: "?11", Text: standingRow11},
	}
}

// ApprovalStanding is one spelling of the owner's standing.
type ApprovalStanding struct{ Row, Role, Text string }

// ApprovalConditions are the create's two spellings of each condition, the insert's first.
func ApprovalConditions() map[string][2]string {
	return map[string][2]string{
		"target owned": {targetOwnedInsert, targetOwnedStanding},
		"level held":   {levelHeldInsert, levelHeldStanding},
	}
}

// The picture SQL fragments, for the test that holds their prefixes to the Go names.
const (
	ShownUserPicture      = shownUserPicture
	ShownAgentPicture     = shownAgentPicture
	ShownColleaguePicture = shownColleaguePicture
	AgentCreatePicture    = agentCreatePicture
	AgentPatchPicture     = agentPatchPicture
	UserPatchPicture      = userPatchPicture

	AgentCreatePictureByAgent = agentCreatePictureByAgent
	PictureUses               = pictureUses
	DeletePictureQuery        = deletePictureQuery
)

// ClaimSCIMQuery is the claim statement, for a test of the plan SQLite gives it.
const ClaimSCIMQuery = claimSCIMQuery
