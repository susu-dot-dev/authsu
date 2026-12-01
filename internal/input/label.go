package input

const (
	// MaxLabelBytes bounds Label. Must fit within
	// `length(cast(label AS BLOB)) BETWEEN 1 AND 63` (migration 0001).
	MaxLabelBytes = 63

	// MaxLabelsPerAgent bounds how many labels one agent may have. No schema
	// CHECK states it; the write that adds a label enforces it.
	MaxLabelsPerAgent = 20

	// MaxLabelsPerPatch bounds the labels one request may add, and may remove. It
	// is the `maxitems` of the PATCH body's arrays.
	MaxLabelsPerPatch = MaxLabelsPerAgent

	// MaxLabelsPerCreate bounds the labels a create may give; it is the
	// `maxitems` of the create body's array.
	MaxLabelsPerCreate = MaxLabelsPerAgent
)

// Error codes, stable for clients.
const (
	CodeInvalidLabelName   = "invalid_agent_label"
	CodeInvalidLabelFilter = "invalid_label_filter"
	CodeInvalidLabelPatch  = "invalid_label_patch"
	CodeInvalidLabelSet    = "invalid_label_set"
)

const (
	descInvalidLabelName = "label must be 1 to 63 characters, each a lower-case letter, a digit, '.', '_' or '-'"
	descInvalidFilter    = "label must be given at most once, as 1 to 63 characters, each a lower-case letter, " +
		"a digit, '.', '_' or '-'"
	descInvalidPatch = "a label may be added or removed, not both, and not twice"
	descInvalidSet   = "labels must be at most 20 in number, and none may be given twice"
)

// isLabelByte reports whether c is in [a-z0-9._-]. The alphabet is narrow so
// every layer compares the same bytes.
func isLabelByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
}

func validLabel(s string) bool {
	return s != "" && len(s) <= MaxLabelBytes && onlyBytes(s, isLabelByte)
}

// Label is a tag a user attaches to one of their agents.
type Label struct{ v string }

// ParseLabel accepts 1 to MaxLabelBytes bytes of [a-z0-9._-].
func ParseLabel(raw string) (Label, error) {
	if !validLabel(raw) {
		return Label{}, refuse(CodeInvalidLabelName, descInvalidLabelName)
	}

	return Label{v: raw}, nil
}

// String returns the label exactly as it was parsed.
func (l Label) String() string { return l.v }

// LabelFilter is the label a list request asks for, or nothing for no filter.
type LabelFilter struct {
	label Label
	set   bool
}

// ParseLabelFilter reads the "label" query parameter: no values mean no filter,
// otherwise exactly one Label. A repeated or empty value is refused.
func ParseLabelFilter(values []string) (LabelFilter, error) {
	raw, present, single := singleValue(values)
	if !single || (present && !validLabel(raw)) {
		return LabelFilter{}, refuse(CodeInvalidLabelFilter, descInvalidFilter)
	}

	if !present {
		return LabelFilter{}, nil
	}

	return LabelFilter{label: Label{v: raw}, set: true}, nil
}

// Label returns the label to filter by, and false when there is no filter.
func (f LabelFilter) Label() (Label, bool) { return f.label, f.set }

// LabelPatch is a change to an agent's labels. A label is never in both lists
// or repeated within one. It may be empty.
type LabelPatch struct {
	add    []Label
	remove []Label
}

// ParseLabelPatch parses the two lists of a PATCH body, each of at most
// MaxLabelsPerPatch labels.
func ParseLabelPatch(add, remove []string) (LabelPatch, error) {
	if len(add) > MaxLabelsPerPatch || len(remove) > MaxLabelsPerPatch {
		return LabelPatch{}, refuse(CodeInvalidLabelPatch, descInvalidPatch)
	}

	seen := make(map[string]struct{}, len(add)+len(remove))

	adds, err := parseLabelList(add, seen, repeated{CodeInvalidLabelPatch, descInvalidPatch})
	if err != nil {
		return LabelPatch{}, err
	}

	removes, err := parseLabelList(remove, seen, repeated{CodeInvalidLabelPatch, descInvalidPatch})
	if err != nil {
		return LabelPatch{}, err
	}

	return LabelPatch{add: adds, remove: removes}, nil
}

type repeated struct{ code, description string }

func parseLabelList(raw []string, seen map[string]struct{}, again repeated) ([]Label, error) {
	labels := make([]Label, 0, len(raw))

	for _, text := range raw {
		label, err := ParseLabel(text)
		if err != nil {
			return nil, err
		}

		if _, dup := seen[text]; dup {
			return nil, refuse(again.code, again.description)
		}

		seen[text] = struct{}{}

		labels = append(labels, label)
	}

	return labels, nil
}

// Add returns a copy of the labels to add, in the order sent.
func (p LabelPatch) Add() []Label { return append([]Label(nil), p.add...) }

// Remove returns a copy of the labels to remove, in the order sent.
func (p LabelPatch) Remove() []Label { return append([]Label(nil), p.remove...) }

// Empty reports whether the patch changes nothing.
func (p LabelPatch) Empty() bool { return len(p.add) == 0 && len(p.remove) == 0 }

// LabelSet is the labels a new agent is created with: at most MaxLabelsPerCreate,
// none repeated. It may be empty.
type LabelSet struct {
	labels []Label
}

// ParseLabelSet parses the labels of a create body. A repeated label is refused,
// not collapsed.
func ParseLabelSet(raw []string) (LabelSet, error) {
	if len(raw) > MaxLabelsPerCreate {
		return LabelSet{}, refuse(CodeInvalidLabelSet, descInvalidSet)
	}

	labels, err := parseLabelList(raw, make(map[string]struct{}, len(raw)), repeated{CodeInvalidLabelSet, descInvalidSet})
	if err != nil {
		return LabelSet{}, err
	}

	if len(labels) == 0 {
		return LabelSet{}, nil
	}

	return LabelSet{labels: labels}, nil
}

// Labels returns a copy of the labels, in the order sent.
func (s LabelSet) Labels() []Label { return append([]Label(nil), s.labels...) }

// Empty reports whether there are no labels.
func (s LabelSet) Empty() bool { return len(s.labels) == 0 }
