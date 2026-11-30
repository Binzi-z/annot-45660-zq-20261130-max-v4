package checker

import (
	"fmt"
	"sort"
)

// Class is the severity of a return code *as resolved at a particular layer*.
// The repository declares exactly two labels: "soft" and "hard".
type Class int

const (
	Soft Class = iota
	Hard
)

// String renders the declared label.
func (c Class) String() string {
	switch c {
	case Soft:
		return "soft"
	case Hard:
		return "hard"
	default:
		return fmt.Sprintf("unknown-class(%d)", int(c))
	}
}

// ParseClass accepts only the two declared labels.
func ParseClass(s string) (Class, bool) {
	switch s {
	case "soft":
		return Soft, true
	case "hard":
		return Hard, true
	default:
		return Soft, false
	}
}

// Key identifies one layer mapping entry: "the return code Code, when produced
// at Layer". This is the unit that the exercise says can differ per layer:
// the same code at different layers may resolve to different classes.
type Key struct {
	Layer string
	Code  string
}

func (k Key) String() string { return fmt.Sprintf("%s@%s", k.Code, k.Layer) }

// LayerMap resolves (layer, code) -> Class. The map is explicit and finite:
// an unresolved key is an error, never a guess.
type LayerMap struct {
	m map[Key]Class
}

// NewLayerMap builds a layer map from explicit entries.
func NewLayerMap(entries map[Key]Class) LayerMap {
	m := make(map[Key]Class, len(entries))
	for k, v := range entries {
		m[k] = v
	}
	return LayerMap{m: m}
}

// Resolve returns the class for (layer, code) and whether the entry exists.
func (lm LayerMap) Resolve(layer, code string) (Class, bool) {
	c, ok := lm.m[Key{Layer: layer, Code: code}]
	return c, ok
}

// Set flips/assigns a single entry; used by the recount experiment.
func (lm LayerMap) Set(layer, code string, c Class) {
	lm.m[Key{Layer: layer, Code: code}] = c
}

// Clone returns an independent copy.
func (lm LayerMap) Clone() LayerMap {
	m := make(map[Key]Class, len(lm.m))
	for k, v := range lm.m {
		m[k] = v
	}
	return LayerMap{m: m}
}

// Keys returns the mapping keys in sorted order (stable for reporting).
func (lm LayerMap) Keys() []Key {
	out := make([]Key, 0, len(lm.m))
	for k := range lm.m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Layer != out[j].Layer {
			return out[i].Layer < out[j].Layer
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// Check is one component judgment in a chain.
//
//   - Code/Layer select which layer-map entry resolves the severity.
//   - Recheck names a fallback point; per the declared rule it may be used
//     only after a *soft* failure. An empty string means "no fallback point".
//   - Guard/Value model a read gated by the警戒线: when Guard is set, the
//     measured Value must be inside the exact rational limit before the code
//     is even resolved.
type Check struct {
	Code    string
	Layer   string
	Recheck string
	Guard   *Guard
	Value   *Rational
}

// Decision is what a policy does with one check.
type Decision int

const (
	Continue Decision = iota
	Stop
)

func (d Decision) String() string {
	if d == Stop {
		return "STOP"
	}
	return "CONTINUE"
}

// Policy encodes the combination judgment. The reference policy honors the
// hierarchy; the buggy policy mistakes a component's hard rejection for a soft
// failure (the regression described in the prompt).
type Policy struct {
	Name string
	// MistakeHardAsSoft relabels a *perceived* hard rejection as soft in the
	// combination step. Because the fallback-point gate and the continuation
	// decision both consume the perceived class, this single relabel is what
	// lets the chain run past a real stop.
	MistakeHardAsSoft bool
}

// Reference is the correct policy: hard ends the chain, soft may recheck.
var Reference = Policy{Name: "reference"}

// BuggyHardAsSoft is the regression: a component hard rejection is treated as
// a soft failure and validation continues.
var BuggyHardAsSoft = Policy{Name: "buggy-hard-as-soft", MistakeHardAsSoft: true}

// Perceive maps the actually-resolved class to the class the combination step
// acts on. Only the buggy policy changes it.
func (p Policy) Perceive(actual Class) Class {
	if p.MistakeHardAsSoft && actual == Hard {
		return Soft
	}
	return actual
}

// StepOutcome records exactly what happened at one check, with enough detail
// to reconstruct a condition certificate.
type StepOutcome struct {
	Index        int
	Check        Check
	Executed     bool
	GuardPresent bool
	GuardInside  bool
	GuardCert    string // exact rational comparison, e.g. "2/3 <= 2/3"
	ActualClass  Class
	PerceivedCls Class
	RecheckUsed  bool
	Stopped      bool
	StopReason   string // "read-not-permitted", "hard-rejection", "no-fallback", ""
}

// Trace is the full evaluation of a chain under one policy.
type Trace struct {
	PolicyName    string
	Steps         []StepOutcome
	StoppedAt     int  // index of the stopping step, or -1 if the chain completed
	Completed     bool // true if every check executed and nothing stopped
	ExecutedCount int
}

// Stopped reports whether the chain stopped early.
func (t Trace) Stopped() bool { return t.StoppedAt >= 0 }

// HardRejectionAt returns the index of the first hard rejection, if any.
func (t Trace) HardRejectionAt() (int, bool) {
	for _, s := range t.Steps {
		if s.Executed && s.Stopped && s.StopReason == "hard-rejection" {
			return s.Index, true
		}
	}
	return 0, false
}

// Evaluate runs a chain under a policy. It returns an error if the model is
// incomplete (e.g. an unresolved layer-map entry, or a guard without a value):
// the checker refuses to invent semantics for undeclared conditions.
func Evaluate(chain []Check, lm LayerMap, p Policy) (Trace, error) {
	tr := Trace{PolicyName: p.Name, StoppedAt: -1, Completed: true}
	for i, c := range chain {
		out := StepOutcome{Index: i, Check: c, Executed: true}
		// Guard gate: a read is permitted only inside the警戒线.
		if c.Guard != nil {
			if c.Value == nil {
				return tr, fmt.Errorf("check %d: guard set but value missing", i)
			}
			out.GuardPresent = true
			out.GuardInside = c.Guard.Inside(*c.Value)
			out.GuardCert = fmt.Sprintf("%s %s %s (%s)", c.Value, cmpOp(c.Guard), c.Guard.Limit, boolWord(out.GuardInside, "inside", "outside"))
			if !out.GuardInside {
				out.Stopped = true
				out.StopReason = "read-not-permitted"
				tr.Steps = append(tr.Steps, out)
				tr.StoppedAt = i
				tr.Completed = false
				tr.ExecutedCount = i + 1
				return tr, nil
			}
		}
		actual, ok := lm.Resolve(c.Layer, c.Code)
		if !ok {
			return tr, fmt.Errorf("check %d: undeclared layer resolution %s", i, Key{Layer: c.Layer, Code: c.Code})
		}
		out.ActualClass = actual
		out.PerceivedCls = p.Perceive(actual)

		if out.PerceivedCls == Hard {
			out.Stopped = true
			out.StopReason = "hard-rejection"
			tr.Steps = append(tr.Steps, out)
			tr.StoppedAt = i
			tr.Completed = false
			tr.ExecutedCount = i + 1
			return tr, nil
		}
		// Perceived soft: continue only via a declared fallback point.
		if c.Recheck == "" {
			out.Stopped = true
			out.StopReason = "no-fallback"
			tr.Steps = append(tr.Steps, out)
			tr.StoppedAt = i
			tr.Completed = false
			tr.ExecutedCount = i + 1
			return tr, nil
		}
		out.RecheckUsed = true
		tr.Steps = append(tr.Steps, out)
	}
	tr.ExecutedCount = len(chain)
	return tr, nil
}

func cmpOp(g *Guard) string {
	if g.Inclusive {
		return "<="
	}
	return "<"
}

func boolWord(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}

// Crossing describes where a buggy trace ran past a reference stop.
type Crossing struct {
	BreakIndex    int  // index where the reference stopped (hard rejection)
	ExecutedAfter int  // checks executed by the buggy policy strictly after BreakIndex
	Crossed       bool // buggy did not stop at BreakIndex with a hard rejection
}

// DetectCrossing compares the reference trace with a candidate trace produced
// by another policy on the same chain.
//
//   - Crossed means the buggy policy failed to stop where the reference did.
//   - Bypasses means validation actually continued: at least one check executed
//     strictly after the breakpoint.
//
// A buggy trace that re-stops at the *same* index for a different reason (for
// example "no-fallback") has not passed the stop state, so Bypasses is false
// even though Crossed is true.
func DetectCrossing(ref, other Trace) Crossing {
	k, ok := ref.HardRejectionAt()
	if !ok {
		return Crossing{BreakIndex: -1}
	}
	otherHardAtK := false
	for _, s := range other.Steps {
		if s.Index == k && s.Executed && s.Stopped && s.StopReason == "hard-rejection" {
			otherHardAtK = true
		}
	}
	execAfter := 0
	for _, s := range other.Steps {
		if s.Index > k && s.Executed {
			execAfter++
		}
	}
	return Crossing{BreakIndex: k, ExecutedAfter: execAfter, Crossed: !otherHardAtK}
}

// Bypasses reports whether the candidate actually ran a check past the stop.
func (c Crossing) Bypasses() bool { return c.Crossed && c.ExecutedAfter > 0 }
