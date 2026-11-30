package checker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// rawFixture mirrors the frozen repository fixture. Threshold components are
// kept as raw JSON so integer pairs stay exact: [2,3] must mean the rational
// 2/3, never the float 0.666...
type rawFixture struct {
	Title    string `json:"title"`
	Exercise string `json:"exercise"`
	Cases    []struct {
		ID    string `json:"id"`
		Input struct {
			Code      string            `json:"code"`
			Class     string            `json:"class"`
			Rechecks  []string          `json:"rechecks"`
			Threshold []json.RawMessage `json:"threshold"`
		} `json:"input"`
	} `json:"cases"`
}

// Vocabulary is the finite set of values the repository actually declares.
// Anything not listed here is "undeclared" and must not be given a meaning.
type Vocabulary struct {
	Title      string
	Exercise   string
	Codes      []string          // declared return codes, sorted
	Classes    []string          // declared class labels, sorted
	Rechecks   []string          // declared fallback points, sorted
	Thresholds []Rational        // declared rational thresholds, sorted ascending
	Sources    map[string]string // provenance note per declared item
}

// LoadVocabulary parses the fixture strictly. It returns an error if a
// threshold entry is not an exact integer pair.
func LoadVocabulary(path string) (*Vocabulary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read fixture: %w", err)
	}
	return ParseVocabulary(data)
}

// ParseVocabulary parses fixture bytes into a Vocabulary.
func ParseVocabulary(data []byte) (*Vocabulary, error) {
	var raw rawFixture
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode fixture: %w", err)
	}

	v := &Vocabulary{
		Title:    raw.Title,
		Exercise: raw.Exercise,
		Sources:  map[string]string{},
	}
	codeSet := map[string]bool{}
	classSet := map[string]bool{}
	recheckSet := map[string]bool{}
	threshSet := map[string]Rational{}

	for _, c := range raw.Cases {
		if c.Input.Code != "" {
			codeSet[c.Input.Code] = true
			v.Sources["code:"+c.Input.Code] = "case " + c.ID
		}
		if c.Input.Class != "" {
			classSet[c.Input.Class] = true
			v.Sources["class:"+c.Input.Class] = "case " + c.ID
		}
		for _, r := range c.Input.Rechecks {
			recheckSet[r] = true
			v.Sources["recheck:"+r] = "case " + c.ID
		}
		if len(c.Input.Threshold) != 2 {
			return nil, fmt.Errorf("case %s: threshold must be a 2-element integer pair, got %d elements", c.ID, len(c.Input.Threshold))
		}
		num, err := parseIntRaw(c.Input.Threshold[0])
		if err != nil {
			return nil, fmt.Errorf("case %s: threshold numerator: %w", c.ID, err)
		}
		den, err := parseIntRaw(c.Input.Threshold[1])
		if err != nil {
			return nil, fmt.Errorf("case %s: threshold denominator: %w", c.ID, err)
		}
		th, err := NewRational(num, den)
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", c.ID, err)
		}
		key := th.String()
		if _, ok := threshSet[key]; !ok {
			threshSet[key] = th
			v.Sources["threshold:"+key] = "case " + c.ID
		}
	}

	v.Codes = sortedKeys(codeSet)
	v.Classes = sortedKeys(classSet)
	v.Rechecks = sortedKeys(recheckSet)
	for _, th := range threshSet {
		v.Thresholds = append(v.Thresholds, th)
	}
	sort.Slice(v.Thresholds, func(i, j int) bool { return v.Thresholds[i].Cmp(v.Thresholds[j]) < 0 })
	return v, nil
}

func parseIntRaw(r json.RawMessage) (int64, error) {
	var num json.Number
	if err := json.Unmarshal(r, &num); err != nil {
		return 0, fmt.Errorf("not a number: %q", string(r))
	}
	i, err := num.Int64()
	if err != nil {
		return 0, fmt.Errorf("not an integer: %q", string(r))
	}
	return i, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// HasCode reports whether code is declared.
func (v *Vocabulary) HasCode(code string) bool { return contains(v.Codes, code) }

// HasClass reports whether class is declared.
func (v *Vocabulary) HasClass(class string) bool { return contains(v.Classes, class) }

// HasRecheck reports whether the fallback point is declared.
func (v *Vocabulary) HasRecheck(name string) bool {
	if name == "" {
		return true // "no fallback" is always structurally allowed
	}
	return contains(v.Rechecks, name)
}

// HasThreshold reports whether limit is a declared rational threshold.
func (v *Vocabulary) HasThreshold(limit Rational) bool {
	for _, t := range v.Thresholds {
		if t.Cmp(limit) == 0 {
			return true
		}
	}
	return false
}

// ValidateCheck rejects any check that uses an undeclared value. It is the
// guard that enforces "只解释仓内声明的有限条件".
func (v *Vocabulary) ValidateCheck(c Check) error {
	if !v.HasCode(c.Code) {
		return fmt.Errorf("undeclared return code %q (declared: %v)", c.Code, v.Codes)
	}
	if !v.HasRecheck(c.Recheck) {
		return fmt.Errorf("undeclared fallback point %q (declared: %v)", c.Recheck, v.Rechecks)
	}
	if c.Layer == "" {
		return fmt.Errorf("check has empty layer")
	}
	return nil
}

// ValidateGuard rejects a guard whose limit is not a declared threshold.
func (v *Vocabulary) ValidateGuard(g Guard) error {
	if !v.HasThreshold(g.Limit) {
		return fmt.Errorf("undeclared threshold %s (declared: %v)", g.Limit, v.ThresholdStrings())
	}
	return nil
}

// ThresholdStrings renders declared thresholds for messages.
func (v *Vocabulary) ThresholdStrings() []string {
	out := make([]string, len(v.Thresholds))
	for i, t := range v.Thresholds {
		out[i] = t.String()
	}
	return out
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
