package input

// Bounds of AgentProfile.
const (
	// MaxSpriteBytes bounds the sprite, in bytes. The alphabet is ASCII, so bytes
	// and characters are the same.
	MaxSpriteBytes = 63

	// MaxAgentProfileBytes bounds the stored text of an AgentProfile: the
	// longest sprite in `{"sprite":"..."}`. The schema CHECK `length(profile) <=
	// 1024` on agents.profile (migration 0002) counts characters of TEXT, and
	// this is ASCII, so it fits with room for members that are added later.
	MaxAgentProfileBytes = len(`{"sprite":""}`) + MaxSpriteBytes
)

// CodeInvalidAgentProfile is the code of a refused agent profile.
const CodeInvalidAgentProfile = "invalid_agent_profile"

const descInvalidAgentProfile = "sprite must be 1 to 63 characters, each a lower-case letter, a digit, '_' or '-'"

// isSpriteByte reports whether c may appear in a sprite: [a-z0-9_-]. As for a
// label, the alphabet is narrow so that a sprite is compared as the same bytes
// in every layer, and needs no JSON escaping when it is stored.
func isSpriteByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// AgentProfile is how an agent presents itself: the optional, client-chosen
// description a UI shows beside it. It carries no authority. The zero value is
// the empty profile, which is what an agent has until one is set.
type AgentProfile struct {
	sprite string
}

// ParseAgentProfile parses the members of a profile in a request body. sprite
// is nil when the request names none; a sprite that is present is 1 to
// MaxSpriteBytes bytes of [a-z0-9_-], and the empty string is refused, not read
// as absent. It refuses, and never corrects: "Cat" is not an alias for "cat".
// Members that are not listed here are refused by the body decoder before this
// runs.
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

// JSON returns the profile as the text stored in agents.profile: a JSON object
// with the members that are set, `{}` for none. The alphabet holds no character
// JSON escapes, so the text is exact.
func (p AgentProfile) JSON() string {
	if p.sprite == "" {
		return "{}"
	}

	return `{"sprite":"` + p.sprite + `"}`
}

// CodeUnknownAgentProfileMember is the code of a profile patch that names a
// member an AgentProfile does not have.
const CodeUnknownAgentProfileMember = "unknown_agent_profile_member"

const descUnknownAgentProfileMember = "profile has a member that is not known; the members are: sprite"

// spriteMember is the name of the sprite in a profile and in a patch of one.
const spriteMember = "sprite"

// PatchState is what a patch says about one member of a JSON object, in the
// terms of a JSON merge patch (RFC 7396).
type PatchState uint8

// The states of a member in a patch. The zero value is PatchAbsent, so a patch
// that says nothing changes nothing.
const (
	// PatchAbsent leaves the member as it is.
	PatchAbsent PatchState = iota
	// PatchNull removes the member.
	PatchNull
	// PatchSet sets the member to the value given.
	PatchSet
)

// AgentProfilePatch is a change to an agent's profile, as a JSON merge patch
// (RFC 7396): a member that is set overwrites, a member that is null is
// removed, and a member that is absent is kept. It is applied by the database
// in the one UPDATE (json_patch), so two requests that change different members
// cannot undo each other, and clearing a member needs no read first. The zero
// value is the empty patch, which changes nothing.
//
// A profile's members are independent, so a merged profile holds each member
// once, at most as large as that member's own bound. It therefore never exceeds
// MaxAgentProfileBytes, which is what the schema CHECK on agents.profile is
// sized for. A member added to AgentProfile must be added to that bound too.
type AgentProfilePatch struct {
	spriteState PatchState
	sprite      string
}

// ParseAgentProfilePatch parses the members of a profile patch in a request
// body. A member maps to nil when the request sent it as null, and is absent
// from members when the request did not name it. Every member that is present
// is parsed as the create parser does, so a sprite is 1 to MaxSpriteBytes bytes
// of [a-z0-9_-]. A member that is not known is refused. It refuses, and never
// corrects.
func ParseAgentProfilePatch(members map[string]*string) (AgentProfilePatch, error) {
	// Unknown members are refused before any value is parsed, so a body with
	// both faults always gets the same refusal, whatever order the map yields.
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

// Sprite returns what the patch does to the sprite and, for PatchSet, the new
// sprite.
func (p AgentProfilePatch) Sprite() (string, PatchState) { return p.sprite, p.spriteState }

// JSON returns the patch as the merge patch document the database applies: the
// members it changes, a removal as an explicit null, `{}` for none. The
// alphabet holds no character JSON escapes, so the text is exact.
func (p AgentProfilePatch) JSON() string {
	if p.spriteState == PatchNull {
		return `{"sprite":null}`
	}

	if p.spriteState == PatchSet {
		return `{"sprite":"` + p.sprite + `"}`
	}

	return "{}"
}
