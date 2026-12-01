package input

// Bounds for the display-text types, each within the schema CHECK it names.
const (
	// MaxAccountNameBytes bounds AccountName in bytes. Must fit within
	// `length(profile) <= 1024` on users.profile (migration 0001) after six-fold
	// JSON escaping, leaving room for MaxEmailBytes.
	MaxAccountNameBytes = 128

	// MaxAgentNameRunes bounds AgentName in runes. Must fit within
	// `length(cast(name AS BLOB)) BETWEEN 1 AND 1024` (migration 0001): 256 runes
	// of 4 bytes is exactly 1024.
	MaxAgentNameRunes = 256

	// MaxKeyNameRunes bounds KeyName in runes. Must fit within
	// `length(cast(name AS BLOB)) BETWEEN 1 AND 1024` on api_keys.name
	// (migration 0001).
	MaxKeyNameRunes = 256

	// MaxInvitationLabelRunes bounds InvitationLabel in runes. Must fit within
	// `length(cast(label AS BLOB)) <= 1024` on invitations.label (migration 0001).
	MaxInvitationLabelRunes = 256

	// MaxOrgNameRunes bounds OrgName in runes. Must fit within
	// `length(cast(name AS BLOB)) BETWEEN 1 AND 1024` on orgs.name (migration 0001).
	MaxOrgNameRunes = 256
)

// Error codes, stable for clients.
const (
	CodeInvalidName      = "invalid_name"
	CodeInvalidAgentName = "invalid_agent_name"
	CodeInvalidKeyName   = "invalid_key_name"
	CodeInvalidOrgName   = "invalid_org_name"
	CodeInvalidLabel     = "invalid_label"
)

const (
	textRules            = " of normalised text without control or formatting characters"
	displayRules         = " of normalised text without control characters or hidden formatting"
	descInvalidName      = "name must be 1 to 128 bytes" + textRules
	descInvalidAgentName = "agent name must be 1 to 256 characters" + displayRules
	descInvalidKeyName   = "key name must be 1 to 256 characters" + displayRules
	descInvalidOrgName   = "organization name must be 1 to 256 characters" + displayRules
	descInvalidLabel     = "label must be at most 256 characters" + displayRules
)

// AccountName is the display name a person gives their account. It identifies
// the account, so it admits no formatting character at all, joiners included.
type AccountName struct{ v string }

// ParseAccountName accepts display text of 1 to MaxAccountNameBytes bytes.
func ParseAccountName(raw string) (AccountName, error) {
	if !displayText(raw, textRule{unit: unitBytes, max: MaxAccountNameBytes, allowEmpty: false, identifying: true}) {
		return AccountName{}, refuse(CodeInvalidName, descInvalidName)
	}

	return AccountName{v: raw}, nil
}

// String returns the name exactly as it was parsed.
func (n AccountName) String() string { return n.v }

// AgentName is the label a user gives an agent to tell their agents apart.
type AgentName struct{ v string }

// ParseAgentName accepts display text of 1 to MaxAgentNameRunes runes.
func ParseAgentName(raw string) (AgentName, error) {
	if !displayText(raw, textRule{unit: unitRunes, max: MaxAgentNameRunes, allowEmpty: false, identifying: false}) {
		return AgentName{}, refuse(CodeInvalidAgentName, descInvalidAgentName)
	}

	return AgentName{v: raw}, nil
}

// String returns the name exactly as it was parsed.
func (n AgentName) String() string { return n.v }

// KeyName is the label a user gives an API key to tell their keys apart.
type KeyName struct{ v string }

// ParseKeyName accepts display text of 1 to MaxKeyNameRunes runes.
func ParseKeyName(raw string) (KeyName, error) {
	if !displayText(raw, textRule{unit: unitRunes, max: MaxKeyNameRunes, allowEmpty: false, identifying: false}) {
		return KeyName{}, refuse(CodeInvalidKeyName, descInvalidKeyName)
	}

	return KeyName{v: raw}, nil
}

// String returns the name exactly as it was parsed.
func (n KeyName) String() string { return n.v }

// OrgName is the name of an organization or a sandbox.
type OrgName struct{ v string }

// ParseOrgName accepts display text of 1 to MaxOrgNameRunes runes.
func ParseOrgName(raw string) (OrgName, error) {
	if !displayText(raw, textRule{unit: unitRunes, max: MaxOrgNameRunes, allowEmpty: false, identifying: false}) {
		return OrgName{}, refuse(CodeInvalidOrgName, descInvalidOrgName)
	}

	return OrgName{v: raw}, nil
}

// String returns the name exactly as it was parsed.
func (n OrgName) String() string { return n.v }

const personalOrgSuffix = "'s org"

// OrgNameOf is the default name of the organization created for an account,
// "<name>'s org". It cannot fail because every AccountName with the suffix is
// an OrgName.
func OrgNameOf(n AccountName) OrgName { return OrgName{v: n.v + personalOrgSuffix} }

// OrgNameChoice is the optional name a registrant gives their organization. The
// zero value chooses none, meaning OrgNameOf.
type OrgNameChoice struct{ v string }

// ParseOrgNameChoice accepts the empty string as no choice; anything else must
// be an OrgName.
func ParseOrgNameChoice(raw string) (OrgNameChoice, error) {
	if raw == "" {
		return OrgNameChoice{}, nil
	}

	name, err := ParseOrgName(raw)

	return OrgNameChoice(name), err
}

// String returns the choice exactly as parsed: empty when none was made.
func (c OrgNameChoice) String() string { return c.v }

// OrNameOf is the registrant's choice, or else OrgNameOf(n).
func (c OrgNameChoice) OrNameOf(n AccountName) OrgName {
	if c.v == "" {
		return OrgNameOf(n)
	}

	return OrgName(c)
}

// InvitationLabel is the note an administrator attaches to an invitation. It may be empty.
type InvitationLabel struct{ v string }

// ParseInvitationLabel accepts the empty string, or display text of up to
// MaxInvitationLabelRunes runes.
func ParseInvitationLabel(raw string) (InvitationLabel, error) {
	if !displayText(raw, textRule{unit: unitRunes, max: MaxInvitationLabelRunes, allowEmpty: true, identifying: false}) {
		return InvitationLabel{}, refuse(CodeInvalidLabel, descInvalidLabel)
	}

	return InvitationLabel{v: raw}, nil
}

// String returns the label exactly as it was parsed.
func (l InvitationLabel) String() string { return l.v }
