package input

// Bounds of the values that say who may give an approval and what it is about. The server writes both, so a
// refusal here is a defect of the caller and never a client's mistake.
const (
	// MaxApprovalLevelBytes bounds ApprovalLevel. Must fit within
	// `length(cast(level AS BLOB)) BETWEEN 1 AND 32` on approvals.level (migration 0010).
	MaxApprovalLevelBytes = 32

	// MaxApprovalTargetKindBytes bounds ApprovalTarget's kind. Must fit within
	// `length(cast(target_kind AS BLOB)) BETWEEN 1 AND 32` on approvals.target_kind (migration 0010).
	MaxApprovalTargetKindBytes = 32
)

// Error codes, stable for the callers that surface them.
const (
	CodeInvalidApprovalLevel  = "invalid_approval_level"
	CodeInvalidApprovalTarget = "invalid_approval_target"
	CodeInvalidApprovalScope  = "invalid_approval_scope"
)

const (
	descInvalidApprovalLevel  = `an approval's level must be "user", "org_admin" or "platform_admin"`
	descInvalidApprovalTarget = "an approval's target must be a known kind, with an id exactly when the kind names one"
	descInvalidApprovalScope  = "an organization-administrator approval must be over an account or an organization"
)

// The approval levels: the standing the owner of an approval must hold, now and when it is used.
const (
	// ApprovalLevelUser is any unrevoked account, for a change to the owner's own things.
	ApprovalLevelUser = "user"
	// ApprovalLevelOrgAdmin is an unrevoked account that administers the organization the target belongs to.
	ApprovalLevelOrgAdmin = "org_admin"
	// ApprovalLevelPlatformAdmin is an unrevoked platform administrator.
	ApprovalLevelPlatformAdmin = "platform_admin"
)

// The approval target kinds: what a gated request acts on.
const (
	// ApprovalTargetNone is a request that acts only on the owner's own account and names nothing.
	ApprovalTargetNone = "none"
	// ApprovalTargetKey is one of the owner's own API keys.
	ApprovalTargetKey = "key"
	// ApprovalTargetAgent is one of the owner's own agents.
	ApprovalTargetAgent = "agent"
	// ApprovalTargetMember is an account (an organization member) that belongs to an organization the owner
	// administers.
	ApprovalTargetMember = "account"
	// ApprovalTargetOrg is an organization or sandbox the owner administers.
	ApprovalTargetOrg = "org"
	// ApprovalTargetPlatform is a request on the platform as a whole and names nothing.
	ApprovalTargetPlatform = "platform"
)

// ApprovalLevel is the standing an approval's owner must hold. It is one of the three constants above, and
// only the server declares one.
type ApprovalLevel struct{ v string }

// ParseApprovalLevel accepts exactly one of the level names.
func ParseApprovalLevel(raw string) (ApprovalLevel, error) {
	switch raw {
	case ApprovalLevelUser, ApprovalLevelOrgAdmin, ApprovalLevelPlatformAdmin:
		return ApprovalLevel{v: raw}, nil
	default:
		return ApprovalLevel{}, refuse(CodeInvalidApprovalLevel, descInvalidApprovalLevel)
	}
}

// String returns the level as parsed; the zero ApprovalLevel is empty.
func (l ApprovalLevel) String() string { return l.v }

// ApprovalTarget is what a gated request acts on: a kind, and the id of the one thing when the kind names one.
type ApprovalTarget struct {
	kind string
	id   ID
}

// ParseApprovalTarget accepts a kind and its id. The kinds none and platform take no id, and every other kind
// takes exactly one canonical id, so a target cannot say less or more than its kind needs.
func ParseApprovalTarget(kind, id string) (ApprovalTarget, error) {
	switch kind {
	case ApprovalTargetNone, ApprovalTargetPlatform:
		if id != "" {
			return ApprovalTarget{}, refuse(CodeInvalidApprovalTarget, descInvalidApprovalTarget)
		}

		return ApprovalTarget{kind: kind}, nil
	case ApprovalTargetKey, ApprovalTargetAgent, ApprovalTargetMember, ApprovalTargetOrg:
		parsed, err := ParseID(id)
		if err != nil {
			return ApprovalTarget{}, refuse(CodeInvalidApprovalTarget, descInvalidApprovalTarget)
		}

		return ApprovalTarget{kind: kind, id: parsed}, nil
	default:
		return ApprovalTarget{}, refuse(CodeInvalidApprovalTarget, descInvalidApprovalTarget)
	}
}

// Kind returns the target's kind; the zero ApprovalTarget has none.
func (t ApprovalTarget) Kind() string { return t.kind }

// ID returns the id of the one thing the target names, and "" for a kind that names none.
func (t ApprovalTarget) ID() string { return t.id.String() }

// CheckApprovalScope refuses a level and a target that no request can mean: an organization administrator's
// standing is the standing over an organization, so it needs a target that belongs to one, an account or the
// organization itself. Every other pairing is the owner's or the platform's to ask, and who may is decided by the
// write that stores the approval.
func CheckApprovalScope(level ApprovalLevel, target ApprovalTarget) error {
	if level.v == ApprovalLevelOrgAdmin && target.kind != ApprovalTargetMember && target.kind != ApprovalTargetOrg {
		return refuse(CodeInvalidApprovalScope, descInvalidApprovalScope)
	}

	return nil
}
