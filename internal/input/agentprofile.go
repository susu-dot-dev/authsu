package input

const (
	// MaxSpriteBytes bounds the sprite in bytes.
	MaxSpriteBytes = 63

	// MaxAgentProfileBytes bounds the stored AgentProfile. Must fit within
	// `length(profile) <= 1024` on agents.profile (migration 0002).
	MaxAgentProfileBytes = len(`{"sprite":""}`) + MaxSpriteBytes
)

// CodeInvalidAgentProfile is the code of a refused agent profile.
const CodeInvalidAgentProfile = "invalid_agent_profile"

const descInvalidAgentProfile = "sprite must be 1 to 63 characters, each a lower-case letter, a digit, '_' or '-'"

// isSpriteByte reports whether c is in [a-z0-9_-], which needs no JSON escaping.
func isSpriteByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// AgentProfile is the optional, client-chosen description a UI shows beside an
// agent. It carries no authority. The zero value is the empty profile.
type AgentProfile struct {
	sprite string
}

// ParseAgentProfile parses a profile's members. sprite is nil when absent;
// otherwise it is 1 to MaxSpriteBytes bytes of [a-z0-9_-].
func ParseAgentProfile(sprite *string) (AgentProfile, error) {
	if sprite == nil {
		return AgentProfile{}, nil
	}

	if len(*sprite) == 0 || len(*sprite) > MaxSpriteBytes || !onlyBytes(*sprite, isSpriteByte) {
		return AgentProfile{}, refuse(CodeInvalidAgentProfile, descInvalidAgentProfile)
	}

	return AgentProfile{sprite: *sprite}, nil
}

// Sprite returns the sprite, and false when the profile has none.
func (p AgentProfile) Sprite() (string, bool) { return p.sprite, p.sprite != "" }

// JSON returns the profile as stored in agents.profile, `{}` for none.
func (p AgentProfile) JSON() string {
	if p.sprite == "" {
		return "{}"
	}

	return `{"sprite":"` + p.sprite + `"}`
}

// CodeUnknownAgentProfileMember is the code of a profile patch naming an unknown member.
const CodeUnknownAgentProfileMember = "unknown_agent_profile_member"

const descUnknownAgentProfileMember = "profile has a member that is not known; the members are: sprite"

const spriteMember = "sprite"

// PatchState is what a JSON merge patch (RFC 7396) says about one member.
type PatchState uint8

const (
	// PatchAbsent leaves the member as it is.
	PatchAbsent PatchState = iota
	// PatchNull removes the member.
	PatchNull
	// PatchSet sets the member to the value given.
	PatchSet
)

// AgentProfilePatch is a change to an agent's profile as a JSON merge patch,
// applied by the database in one UPDATE. The zero value changes nothing. A member
// added to AgentProfile must be added to MaxAgentProfileBytes too.
type AgentProfilePatch struct {
	spriteState PatchState
	sprite      string
}

// ParseAgentProfilePatch parses a profile patch's members: nil means null, and a
// missing key means absent. Present members are parsed as ParseAgentProfile does.
func ParseAgentProfilePatch(members map[string]*string) (AgentProfilePatch, error) {
	// Checked first so a body with both faults gets the same refusal whatever the map order.
	for name := range members {
		if name != spriteMember {
			return AgentProfilePatch{}, refuse(CodeUnknownAgentProfileMember, descUnknownAgentProfileMember)
		}
	}

	value, named := members[spriteMember]

	switch {
	case !named:
		return AgentProfilePatch{}, nil
	case value == nil:
		return AgentProfilePatch{spriteState: PatchNull}, nil
	}

	profile, err := ParseAgentProfile(value)
	if err != nil {
		return AgentProfilePatch{}, err
	}

	return AgentProfilePatch{spriteState: PatchSet, sprite: profile.sprite}, nil
}

// Sprite returns the sprite, and false when the profile has none.
func (p AgentProfilePatch) Sprite() (string, PatchState) { return p.sprite, p.spriteState }

// JSON returns the merge patch document the database applies, `{}` for none.
func (p AgentProfilePatch) JSON() string {
	if p.spriteState == PatchNull {
		return `{"sprite":null}`
	}

	if p.spriteState == PatchSet {
		return `{"sprite":"` + p.sprite + `"}`
	}

	return "{}"
}
