package store

import (
	"context"
	"github.com/susu-dot-dev/authsu/internal/input"
)

// DirectoryMember is the public directory entry. ID is the account's OIDC subject.
type DirectoryMember struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Only the user-chosen, non-email-shaped name is a directory display label.
const profileName = "json_extract(u.profile, '$.name')"
const visibleProfileName = "json_type(u.profile, '$.name') = 'text' AND length(" + profileName + ") > 0" +
	" AND instr(" + profileName + ", '@') = 0 AND instr(" + profileName + ", '＠') = 0" +
	" AND instr(" + profileName + ", '﹫') = 0"

// No platform override: both accounts must be active in the requested organization.
// The query is literal, including percent and underscore. Never return an email-shaped name.
const directoryQuery = `
SELECT u.id, ` + profileName + ` AS name
FROM users caller JOIN users u ON u.org_id = caller.org_id
WHERE caller.id = ?1 AND caller.org_id = ?2 AND caller.revoked_at IS NULL
  AND u.id <> caller.id AND u.revoked_at IS NULL
  AND ` + visibleProfileName + `
  AND ((?3 <> '' AND instr(lower(name), lower(?3)) > 0) OR u.id = ?4)
ORDER BY name COLLATE NOCASE, u.id LIMIT 10`

// Directory returns a bounded set of active colleagues. A foreign organization,
// a missing account and an empty search all reveal the same empty list.
func (s *Store) Directory(
	ctx context.Context, org input.ID, caller string, pick input.DirectoryLookup,
) ([]DirectoryMember, error) {
	o := op{failed: CodeMemberListFailed, rejected: CodeMemberListRejected, description: orgsDescription}
	stmt := Statement{Query: directoryQuery, Args: []any{caller, org.String(), pick.Query(), pick.MemberID()}}
	return queryAll(ctx, s, o, stmt,
		func(r *row) DirectoryMember { return DirectoryMember{ID: r.text(), Name: r.text()} })
}
