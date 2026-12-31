package store_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/susu-dot-dev/authsu/internal/input"
)

// agents.name, agents.scopes and api_keys.scope bound BYTES and refuse NUL, because SQLite's
// length() on TEXT stops at the first NUL.

const agentDefaultScopes = "default:agent"

func agentWorstName(t *testing.T) input.AgentName {
	t.Helper()

	return mustAgentName(t, strings.Repeat("\U00010000", input.MaxAgentNameRunes))
}

func keyWorstName(t *testing.T) input.KeyName {
	t.Helper()

	return mustKeyName(t, strings.Repeat("\U00010000", input.MaxKeyNameRunes))
}

func agentSchemaBounds(t *testing.T) []bound {
	t.Helper()

	name := agentWorstName(t)

	column := func(name string) string {
		return fmt.Sprintf(`CHECK \(instr\(%[1]s, char\(0\)\) = 0 AND `, name)
	}

	return []bound{

		// agents.name and api_keys.name share a CHECK, so each pattern names the column after it.
		{name: "agents.name bytes",
			pattern: column("name") + `length\(cast\(name AS BLOB\)\) BETWEEN (\d+) AND (\d+)\), scopes TEXT`,
			lowest:  1, highest: len(name.String()), exact: false},
		// A ScopeList's stored form is at most input.MaxScopeListJSONBytes, and at least "[]".
		{name: "agents.scopes bytes",
			pattern: column("scopes") + `json_valid\(scopes\) AND json_type\(scopes\) = 'array' ` +
				`AND length\(cast\(scopes AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: len("[]"), highest: input.MaxScopeListJSONBytes, exact: false},
		// A key's name has the agent name's rule.
		{name: "api_keys.name bytes",
			pattern: column("name") + `length\(cast\(name AS BLOB\)\) BETWEEN (\d+) AND (\d+)\), scope TEXT`,
			lowest:  1, highest: len(keyWorstName(t).String()), exact: false},
		// The pattern ends at the key's foreign key: oauth_grants.scope has a similar CHECK.
		{name: "api_keys.scope bytes",
			pattern: column("scope") + `json_valid\(scope\) AND json_type\(scope\) = 'array' ` +
				`AND length\(cast\(scope AS BLOB\)\) BETWEEN (\d+) AND (\d+)\), FOREIGN KEY`,
			lowest: len("[]"), highest: input.MaxScopeListJSONBytes, exact: false},
		// The largest picture descriptor fits within input.MaxPictureBytes.
		{name: "agents.picture bytes",
			pattern: `CREATE TABLE agents \(.*? picture TEXT NOT NULL DEFAULT '' ` +
				`CHECK \(instr\(picture, char\(0\)\) = 0 AND length\(cast\(picture AS BLOB\)\) <= (\d+)\)`,
			lowest: 0, highest: input.MaxPictureBytes, exact: false},
		// A label's alphabet is ASCII, so bytes are characters.
		{name: "agent_labels.label bytes", pattern: column("label") +
			`length\(cast\(label AS BLOB\)\) BETWEEN (\d+) AND (\d+)\)`,
			lowest: 1, highest: len(worstLabel(t)), exact: false},
	}
}

func worstLabel(t *testing.T) string {
	t.Helper()

	label, err := input.ParseLabel(strings.Repeat("z", input.MaxLabelBytes))
	if err != nil {
		t.Fatalf("parse the longest label: %v", err)
	}

	return label.String()
}

func TestAgentBoundsFitTheSchema(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	for _, b := range agentSchemaBounds(t) {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()

			matches := regexp.MustCompile(b.pattern).FindAllStringSubmatch(text, -1)
			if len(matches) != 1 {
				t.Fatalf("%d CHECKs match %s, want exactly one; was the migration text changed?", len(matches), b.pattern)
			}

			checkBound(t, b, matches[0][1:])
		})
	}
}

func TestAgentBoundsAreMeaningful(t *testing.T) {
	t.Parallel()

	name := agentWorstName(t).String()

	if want := input.MaxAgentNameRunes * utf8.UTFMax; len(name) != want {
		t.Errorf("worst-case name is %d bytes, want %d", len(name), want)
	}

	_, err := input.ParseAgentName(strings.Repeat("\U00010000", input.MaxAgentNameRunes+1))
	if err == nil {
		t.Error("a name of one rune more than the maximum was accepted")
	}

	// The CHECK refuses NUL (length() would stop at it); so must the parser.
	for _, raw := range []string{"\x00", "a\x00b", "bot\x00" + strings.Repeat("x", 4096)} {
		_, err = input.ParseAgentName(raw)
		if err == nil {
			t.Errorf("a name holding NUL was accepted: %q", raw[:min(len(raw), 8)])
		}
	}

	if agentDefaultScopes == "" || strings.ContainsRune(agentDefaultScopes, 0) {
		t.Errorf("the default scopes %q break the CHECK (1 to 1024 bytes, no NUL)", agentDefaultScopes)
	}
}

func TestLabelBoundsAreMeaningful(t *testing.T) {
	t.Parallel()

	if got := worstLabel(t); len(got) != input.MaxLabelBytes {
		t.Errorf("the worst label is %d bytes, want %d", len(got), input.MaxLabelBytes)
	}

	_, err := input.ParseLabel(strings.Repeat("z", input.MaxLabelBytes+1))
	if err == nil {
		t.Error("a label one byte over the maximum was accepted")
	}

	for _, raw := range []string{"a", "z", "0", "9", ".", "_", "-", "az09._-"} {
		label, parseErr := input.ParseLabel(raw)
		if parseErr != nil || utf8.RuneCountInString(label.String()) != len(label.String()) {
			t.Errorf("label %q: %v; want an ASCII label", raw, parseErr)
		}
	}

	// The CHECK refuses NUL (length() would stop at it); so must the parser.
	for _, raw := range []string{"\x00", "a\x00b", "ab\x00" + strings.Repeat("c", 4096)} {
		_, err = input.ParseLabel(raw)
		if err == nil {
			t.Errorf("a label holding NUL was accepted: %q", raw[:min(len(raw), 8)])
		}
	}
}

func TestLabelMigrationShape(t *testing.T) {
	t.Parallel()

	text := migrations(t)

	tests := []struct {
		name    string
		pattern string
	}{
		{name: "a label belongs to one agent and is unique within it", pattern: `PRIMARY KEY \(agent_id, label\)`},
		{
			name:    "the agent is a foreign key that cascades",
			pattern: `agent_id TEXT NOT NULL REFERENCES agents \(id\) ON DELETE CASCADE`,
		},
		{name: "agent_id is NOT NULL: the cap's batch failure depends on it", pattern: `agent_id TEXT NOT NULL`},
		{name: "the table is WITHOUT ROWID, keyed by the primary key", pattern: `\) WITHOUT ROWID, STRICT;`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if matches := regexp.MustCompile(test.pattern).FindAllString(text, -1); len(matches) == 0 {
				t.Errorf("no migration matches %s", test.pattern)
			}
		})
	}
}

func TestLargestPatchIsLargest(t *testing.T) {
	t.Parallel()

	patch := largestPatch(t)

	for name, labels := range map[string][]input.Label{"added": patch.Labels.Add(), "removed": patch.Labels.Remove()} {
		if len(labels) != input.MaxLabelsPerPatch {
			t.Errorf("%s %d labels, want %d", name, len(labels), input.MaxLabelsPerPatch)
		}

		for _, label := range labels {
			if len(label.String()) != input.MaxLabelBytes {
				t.Errorf("%s label %q is %d bytes, want %d", name, label.String(), len(label.String()), input.MaxLabelBytes)
			}
		}
	}
}
