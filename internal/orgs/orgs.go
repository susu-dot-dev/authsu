// Package orgs implements the API for organizations and sandboxes: list, read
// and rename them, create and delete sandboxes, and see and change a standard
// organization's members. Who may do what is decided by the store, in the write.
// See docs/orgs_design.md, docs/permissions_design.md and docs/oauth_design.md.
package orgs

import (
	"context"
	"time"

	"github.com/susu-dot-dev/authsu/internal/input"
	"github.com/susu-dot-dev/authsu/internal/store"
)

const (
	// MaxSandboxesPerUser is how many unexpired sandboxes a user may hold.
	MaxSandboxesPerUser = 25

	// SandboxLifetime is how long a sandbox lasts from its creation.
	SandboxLifetime = 7 * 24 * time.Hour
)

// Store is the part of the database the routes use. Every method takes the
// caller and the role that makes a caller a platform administrator (empty for a
// credential with no such override). A failure must come back classified,
// because it is sent as is.
type Store interface {
	OrgStore
	MemberStore
}

// OrgStore is the part of Store that is about organizations and sandboxes.
type OrgStore interface {
	// CreateSandbox creates a sandbox, or returns store.ErrAccountRevoked or
	// store.ErrSandboxLimit.
	CreateSandbox(ctx context.Context, sandbox store.NewSandbox) (store.Org, error)
	// GetOrg returns an organization the caller may see, or store.ErrNotFound.
	GetOrg(ctx context.Context, id input.ID, caller, adminRole string) (store.Org, error)
	// ListOrgs returns a page of the organizations the caller may see.
	ListOrgs(
		ctx context.Context, caller, adminRole string, cursor input.Cursor, limit input.PageLimit,
	) (store.OrgPage, error)
	// RenameOrg renames one, or returns store.ErrNotFound, store.ErrNotAdmin or
	// store.ErrExpired.
	RenameOrg(
		ctx context.Context, id input.ID, name input.OrgName, caller, adminRole string, now time.Time,
	) (store.Org, error)
	// DeleteSandbox deletes a sandbox and returns it as it was, or returns
	// store.ErrNotFound, store.ErrNotAdmin or store.ErrNotSandbox.
	DeleteSandbox(ctx context.Context, id input.ID, caller, adminRole string) (store.Org, error)
}

// MemberStore is the part of Store that is about the members of an organization.
type MemberStore interface {
	Directory(
		ctx context.Context, org input.ID, caller string, pick input.DirectoryLookup,
	) ([]store.DirectoryMember, error)
	// ListMembers returns a page of a standard organization's members, or
	// store.ErrNotFound or store.ErrNotStandard.
	ListMembers(
		ctx context.Context, id input.ID, caller, adminRole string, cursor input.Cursor, limit input.PageLimit,
		directoryNames bool,
	) (store.MemberPage, error)
	// SetMemberAdmin promotes or demotes a member, or returns store.ErrNotFound,
	// store.ErrNotAdmin or store.ErrLastOrgAdmin.
	SetMemberAdmin(
		ctx context.Context, id input.ID, admin bool, caller, adminRole string, now time.Time,
	) (store.Member, error)
	// RevokeMember revokes a member's account and returns the member as revoked,
	// or returns store.ErrNotFound, store.ErrNotAdmin,
	// store.ErrPlatformAdminTarget, store.ErrSelfRevoke or store.ErrLastAdmin.
	RevokeMember(
		ctx context.Context, id input.ID, caller, adminRole string, now time.Time,
	) (store.Member, error)
}

// Deps are the collaborators of Routes. All are required.
type Deps struct {
	Store Store

	Now func() time.Time

	// NewID returns a fresh UUIDv7 in canonical text form.
	NewID func() string
}
