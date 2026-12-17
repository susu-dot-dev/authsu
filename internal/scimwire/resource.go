package scimwire

import "encoding/json"

// Schema URNs.
const (
	SchemaUser           = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup          = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaAgent          = "urn:authsu:scim:2.0:Agent"
	SchemaGroupExtension = "urn:authsu:scim:2.0:Group"
)

// Kind is a resource type and names its endpoint on the receiver.
type Kind string

// The three resource kinds.
const (
	Users  Kind = "Users"
	Groups Kind = "Groups"
	Agents Kind = "Agents"
)

// Org kinds carried by GroupExtension.
const (
	KindStandard = "standard"
	KindSandbox  = "sandbox"
)

// Meta is the receiver's own bookkeeping, of which only the resource type is sent.
type Meta struct {
	ResourceType string `json:"resourceType"`
}

// Email is one entry of a user's emails.
type Email struct {
	Value   string `json:"value"`
	Primary bool   `json:"primary"`
}

// User is the core SCIM user.
type User struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId"`
	UserName    string   `json:"userName"`
	DisplayName string   `json:"displayName,omitempty"`
	Emails      []Email  `json:"emails,omitempty"`
	Active      bool     `json:"active"`
	Meta        Meta     `json:"meta"`
}

// NewUser returns a User with its schema and resource type set.
func NewUser(externalID, userName, displayName string, emails []Email, active bool) User {
	return User{
		Schemas: []string{SchemaUser}, ExternalID: externalID, UserName: userName, DisplayName: displayName,
		Emails: emails, Active: active, Meta: Meta{ResourceType: "User"},
	}
}

// Member is one entry of a group's members.
type Member struct {
	Value   string `json:"value"`
	Type    string `json:"type"`
	Display string `json:"display,omitempty"`
}

// GroupExtension carries what core SCIM cannot say about an organization.
type GroupExtension struct {
	Kind      string   `json:"kind"`
	Admins    []string `json:"admins"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
}

// Group is the core SCIM group, an organization, with its extension.
type Group struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId"`
	DisplayName string   `json:"displayName"`
	Members     []Member `json:"members"`
	//nolint:tagliatelle // the member name is the schema URN
	Extension *GroupExtension `json:"urn:authsu:scim:2.0:Group,omitempty"`

	Meta Meta `json:"meta"`
}

// NewGroup returns a Group with its schemas and resource type set. Members is never null on the wire.
func NewGroup(externalID, displayName string, members []Member, ext GroupExtension) Group {
	if members == nil {
		members = []Member{}
	}

	if ext.Admins == nil {
		ext.Admins = []string{}
	}

	return Group{
		Schemas: []string{SchemaGroup, SchemaGroupExtension}, ExternalID: externalID, DisplayName: displayName,
		Members: members, Extension: &ext, Meta: Meta{ResourceType: "Group"},
	}
}

// Agent is the custom resource for an agent: a principal that acts for a user.
type Agent struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id,omitempty"`
	ExternalID  string   `json:"externalId"`
	DisplayName string   `json:"displayName"`
	Owner       string   `json:"owner"`
	Labels      []string `json:"labels,omitempty"`
	Active      bool     `json:"active"`
	Meta        Meta     `json:"meta"`
}

// NewAgent returns an Agent with its schema and resource type set.
func NewAgent(externalID, displayName, owner string, labels []string, active bool) Agent {
	return Agent{
		Schemas: []string{SchemaAgent}, ExternalID: externalID, DisplayName: displayName, Owner: owner,
		Labels: labels, Active: active, Meta: Meta{ResourceType: "Agent"},
	}
}

// Resource is what the client sends: any of User, Group or Agent.
type Resource interface {
	// Kind is the endpoint the resource belongs to.
	Kind() Kind
	// Encode is the resource as the JSON a receiver is sent.
	Encode() ([]byte, error)
	// WithID returns the resource carrying the receiver's id, as a replace requires.
	WithID(id string) Resource
}

// Kind returns Users.
func (User) Kind() Kind { return Users }

// Kind returns Groups.
func (Group) Kind() Kind { return Groups }

// Kind returns Agents.
func (Agent) Kind() Kind { return Agents }

// Encode returns the user as JSON.
func (u User) Encode() ([]byte, error) { return marshal(u) }

// Encode returns the group as JSON.
func (g Group) Encode() ([]byte, error) { return marshal(g) }

// Encode returns the agent as JSON.
func (a Agent) Encode() ([]byte, error) { return marshal(a) }

// WithID returns u carrying id.
func (u User) WithID(id string) Resource { u.ID = id; return u }

// WithID returns g carrying id.
func (g Group) WithID(id string) Resource { g.ID = id; return g }

// WithID returns a carrying id.
func (a Agent) WithID(id string) Resource { a.ID = id; return a }

func marshal(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller wraps it with the request it belongs to
	}

	return data, nil
}
