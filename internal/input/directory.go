package input

import "unicode/utf8"

// DirectoryLookup selects either a literal piece of a display name or one exact account.
type DirectoryLookup struct {
	query  string
	member ID
}

// ParseDirectoryLookup accepts exactly one selector. A name query has the same
// text rules and byte budget as an account name, and at least two characters.
func ParseDirectoryLookup(query, member string) (DirectoryLookup, error) {
	if query == "" && member != "" {
		id, err := ParseID(member)
		return DirectoryLookup{member: id}, err
	}
	if member != "" || utf8.RuneCountInString(query) < 2 {
		return DirectoryLookup{}, refuse("invalid_directory_lookup",
			"send a name query of at least two characters or a memberId")
	}
	name, err := ParseAccountName(query)
	return DirectoryLookup{query: name.String()}, err
}

// Query is empty for an exact lookup.
func (p DirectoryLookup) Query() string { return p.query }

// MemberID is empty for a search.
func (p DirectoryLookup) MemberID() string { return p.member.String() }
