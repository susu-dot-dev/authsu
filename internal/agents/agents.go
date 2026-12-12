// Package agents implements the agent API: list, create, read, change and
// revoke a user's agents, with their labels, picture and app scopes. Every route
// acts only on the signed-in user's own agents. See docs/agents_design.md,
// docs/permissions_design.md and docs/orgs_design.md.
package agents

import (
	"context"
	"io"
	"time"

	"github.com/susu-dot-dev/authsu/internal/auth"
	"github.com/susu-dot-dev/authsu/internal/httpapi"
	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/media"
	"github.com/susu-dot-dev/authsu/internal/scope"
	"github.com/susu-dot-dev/authsu/internal/store"
)

// MaxAgentsPerUser is how many active agents one user may have.
const MaxAgentsPerUser = 25

// DefaultScopes is the scope list a create gives an agent and its key when the
// request names none (docs/permissions_design.md).
func DefaultScopes() scope.List { return scope.DefaultAgentList() }

// Store is the part of the database the agent routes use, scoped to one owner.
// A failure must come back classified, because it is sent as is.
type Store interface {
	// ListAgents returns a page of the agents the reach allows, newest first.
	ListAgents(
		ctx context.Context, reach store.AgentReach, cursor input.Cursor, limit input.PageLimit, filter store.AgentFilter,
	) (store.AgentPage, error)
	// GetAgent returns one of the agents the reach allows, or store.ErrNotFound.
	GetAgent(ctx context.Context, reach store.AgentReach, id input.ID) (store.Agent, error)
	// CreateAgent writes an agent, its first key and its labels as one batch,
	// or writes nothing and returns store.ErrSandboxUnavailable or
	// store.ErrConflict.
	CreateAgent(ctx context.Context, agent store.NewAgent) (store.CreatedAgent, error)
	// PatchAgent applies a patch as one batch and returns the agent as the batch
	// left it (a revoked agent is unchanged), or store.ErrNotFound or
	// store.ErrConflict.
	PatchAgent(
		ctx context.Context, owner string, id input.ID, patch store.AgentPatch, now time.Time, audit store.Audit,
	) (store.PatchedAgent, error)
	// SetAgentPicture atomically replaces or clears an active agent's picture descriptor.
	SetAgentPicture(
		ctx context.Context, owner string, id input.ID, picture string, now time.Time, audit store.Audit,
	) (store.PatchedAgent, error)
	// RevokeAgent revokes an agent and its keys, or returns store.ErrNotFound.
	RevokeAgent(ctx context.Context, owner string, id input.ID, now time.Time, audit store.Audit) (store.Agent, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store Store

	Now func() time.Time

	// NewID returns a fresh UUIDv7 in canonical text form.
	NewID func() string

	// Entropy is the randomness a key's token is generated from.
	Entropy io.Reader

	IssueAPIKey func(r io.Reader, newID func() string, now time.Time, lifetime time.Duration) (auth.Issued, error)

	// Seal seals the first key's token to the caller's public key.
	Seal auth.Sealer

	// Log records background picture cleanup failures.
	Log httpapi.Logger

	// Blobs stores uploaded agent picture variants.
	Blobs media.BlobStore

	// Images validates and resizes uploaded agent pictures.
	Images media.ImageProcessor
}

// Status is derived from the row, never stored.
type Status string

// Statuses.
const (
	StatusActive Status = "active"

	StatusRevoked Status = "revoked"
)

// Agent is one agent as its user sees it.
type Agent struct {
	ID string `json:"id"`

	Name string `json:"name"`

	// Scopes are authsu's own scopes; AppScopes the app's, never merged with them.
	Scopes []string `json:"scopes"`

	AppScopes []string `json:"appScopes"`
	Status    Status   `json:"status"`

	RevokedAt *int64 `json:"revokedAt,omitempty"`

	// CreatedAt is in Unix seconds.
	CreatedAt int64 `json:"createdAt"`

	// Labels are in ascending order and never null.
	Labels []string `json:"labels"`

	// SandboxID is absent for an ordinary agent.
	SandboxID *string `json:"sandboxId,omitempty"`

	// Picture is the formatted picture URL or built-in descriptor, absent when unset.
	Picture string `json:"picture,omitempty"`
}

// present is the client's view of a stored agent.
func (d Deps) present(apiOrigin string, stored store.Agent) Agent {
	status := StatusActive
	if stored.RevokedAt != nil {
		status = StatusRevoked
	}

	return Agent{
		ID: stored.ID, Name: stored.Name, Scopes: scope.Read(stored.Scopes).Claim(), AppScopes: stored.AppScopes.Claim(),
		Status:    status,
		RevokedAt: stored.RevokedAt, CreatedAt: stored.CreatedAt, Labels: stored.Labels, SandboxID: stored.SandboxID,
		Picture: media.FormatURL(apiOrigin, stored.Picture),
	}
}
