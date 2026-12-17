package scimwire_test

import (
	"encoding/json"
	"testing"

	"github.com/susu-dot-dev/authsu/internal/scimwire"
)

const (
	userSchemas  = `"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]`
	groupSchemas = `"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group","urn:authsu:scim:2.0:Group"]`
	groupMeta    = `"meta":{"resourceType":"Group"}}`
)

type jsonCase struct {
	resource scimwire.Resource
	kind     scimwire.Kind
	want     string
}

func jsonCases() map[string]jsonCase {
	emails := []scimwire.Email{{Value: "a@example.com", Primary: true}}
	members := []scimwire.Member{{Value: "r-1", Type: "User", Display: "Alice"}}

	return map[string]jsonCase{
		"user": {
			resource: scimwire.NewUser("u1", "u1", "Alice", emails, true), kind: scimwire.Users,
			want: `{` + userSchemas + `,"externalId":"u1","userName":"u1","displayName":"Alice",` +
				`"emails":[{"value":"a@example.com","primary":true}],"active":true,"meta":{"resourceType":"User"}}`,
		},
		"user without emails, inactive": {
			resource: scimwire.NewUser("u2", "b", "Bob", nil, false), kind: scimwire.Users,
			want: `{` + userSchemas + `,"externalId":"u2","userName":"b","displayName":"Bob","active":false,` +
				`"meta":{"resourceType":"User"}}`,
		},
		"user without a name": {
			resource: scimwire.NewUser("u3", "u3", "", emails, true), kind: scimwire.Users,
			want: `{` + userSchemas + `,"externalId":"u3","userName":"u3",` +
				`"emails":[{"value":"a@example.com","primary":true}],"active":true,"meta":{"resourceType":"User"}}`,
		},
		"standard group": {
			resource: scimwire.NewGroup("o1", "Acme", members,
				scimwire.GroupExtension{Kind: scimwire.KindStandard, Admins: []string{"r-1"}}),
			kind: scimwire.Groups,
			want: `{` + groupSchemas + `,"externalId":"o1","displayName":"Acme",` +
				`"members":[{"value":"r-1","type":"User","display":"Alice"}],` +
				`"urn:authsu:scim:2.0:Group":{"kind":"standard","admins":["r-1"]},` + groupMeta,
		},
		"sandbox group with no members": {
			resource: scimwire.NewGroup("o2", "Sandbox", nil,
				scimwire.GroupExtension{Kind: scimwire.KindSandbox, ExpiresAt: "2026-12-31T00:00:00Z"}),
			kind: scimwire.Groups,
			want: `{` + groupSchemas + `,"externalId":"o2","displayName":"Sandbox","members":[],` +
				`"urn:authsu:scim:2.0:Group":{"kind":"sandbox","admins":[],"expiresAt":"2026-12-31T00:00:00Z"},` +
				groupMeta,
		},
		"agent": {
			resource: scimwire.NewAgent("a1", "Bot", "r-1", []string{"ci"}, true), kind: scimwire.Agents,
			want: `{"schemas":["urn:authsu:scim:2.0:Agent"],"externalId":"a1","displayName":"Bot","owner":"r-1",` +
				`"labels":["ci"],"active":true,"meta":{"resourceType":"Agent"}}`,
		},
	}
}

// TestResourceJSON pins the wire form of each resource: schemas, resource type, the group extension under its
// URN, and that an empty member list is an array, never null.
func TestResourceJSON(t *testing.T) {
	t.Parallel()

	for name, tt := range jsonCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if tt.resource.Kind() != tt.kind {
				t.Errorf("Kind() = %q, want %q", tt.resource.Kind(), tt.kind)
			}

			got, err := tt.resource.Encode()
			if err != nil {
				t.Fatalf("Encode() error = %v", err)
			}

			if string(got) != tt.want {
				t.Errorf("Encode() =\n%s\nwant\n%s", got, tt.want)
			}
		})
	}
}

// TestWithIDOnlySetsTheID: replacing keeps every other member and does not touch the original.
func TestWithIDOnlySetsTheID(t *testing.T) {
	t.Parallel()

	for name, original := range map[string]scimwire.Resource{
		"user":  scimwire.NewUser("u", "n", "d", nil, true),
		"group": scimwire.NewGroup("g", "d", nil, scimwire.GroupExtension{Kind: scimwire.KindStandard}),
		"agent": scimwire.NewAgent("a", "d", "o", nil, true),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			before, _ := original.Encode()
			withID, _ := original.WithID("r-7").Encode()
			after, _ := original.Encode()

			if string(before) != string(after) {
				t.Errorf("WithID changed the original: %s became %s", before, after)
			}

			var plain, replaced map[string]any

			_ = json.Unmarshal(before, &plain)
			_ = json.Unmarshal(withID, &replaced)

			if replaced["id"] != "r-7" {
				t.Errorf("id = %v, want r-7", replaced["id"])
			}

			delete(replaced, "id")

			if len(plain) != len(replaced) {
				t.Errorf("WithID changed other members: %v vs %v", plain, replaced)
			}
		})
	}
}

// TestUnencodableValue: Encode reports a value encoding/json cannot write, so a caller never sends a
// half-built body.
func TestUnencodableValue(t *testing.T) {
	t.Parallel()

	_, err := scimwire.EncodeForTest(make(chan int))
	if err == nil {
		t.Error("encoding a channel succeeded, want an error")
	}
}
