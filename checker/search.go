package checker

import (
	"fmt"
	"sort"
)

// Layers used by the checker. These are *constructed* identifiers, not literal
// fixture strings: the fixture declares that code "X" resolves to "hard" in one
// place and "soft" in another (reference vs boundary case), which is exactly the
// "same code, different layer" axis. L1 and L2 name those two resolutions.
const (
	LayerHard = "L1" // X resolves to hard here (fixture "reference" case)
	LayerSoft = "L2" // X resolves to soft here (fixture "boundary" case)
)

// Model is the fully declared finite model: the vocabulary plus the constructed
// layer resolutions. It can be validated against the repository.
type Model struct {
	Vocab    *Vocabulary
	BaseMap  LayerMap // L1: X->hard, L2: X->soft
	Guard    Guard    // 2/3, inclusive read line (the declared threshold)
	StepSize int64    // probe spacing for boundary tests, in rational units
}

// BuildModel constructs the small finite model strictly from declared values and
// errors if any constructed value falls outside the declared vocabulary.
func BuildModel(v *Vocabulary) (*Model, error) {
	if !v.HasCode("X") {
		return nil, fmt.Errorf("model requires declared code X")
	}
	if !v.HasClass("hard") || !v.HasClass("soft") {
		return nil, fmt.Errorf("model requires declared classes hard and soft")
	}
	if !v.HasRecheck("next") {
		return nil, fmt.Errorf("model requires declared fallback point \"next\"")
	}
	// The declared threshold is 2/3; refuse to proceed if it vanished.
	limit := MustRational(2, 3)
	if !v.HasThreshold(limit) {
		return nil, fmt.Errorf("model requires declared threshold %s", limit)
	}
	base := NewLayerMap(map[Key]Class{
		{Layer: LayerHard, Code: "X"}: Hard,
		{Layer: LayerSoft, Code: "X"}: Soft,
	})
	// Sanity: the constructed resolutions must use declared classes only.
	for _, k := range base.Keys() {
		c, _ := base.Resolve(k.Layer, k.Code)
		if !v.HasClass(c.String()) {
			return nil, fmt.Errorf("constructed class %s for %s is undeclared", c, k)
		}
	}
	return &Model{
		Vocab:    v,
		BaseMap:  base,
		Guard:    Guard{Limit: limit, Inclusive: true},
		StepSize: 3,
	}, nil
}

// CheckVariant is a reusable template for one judgment.
type CheckVariant struct {
	Label   string
	Layer   string
	Recheck string
	Guard   *Guard
	// valueKind selects the rational value relative to the guard limit.
	valueKind int // 0 none, 1 below, 2 at, 3 above
}

// Labels for guard value placement.
const (
	valNone = iota
	valBelow
	valAt
	valAbove
)

// Make builds a concrete Check from the variant, anchored at the model's limit.
func (cv CheckVariant) Make(limit Rational, step int64) Check {
	c := Check{Code: "X", Layer: cv.Layer, Recheck: cv.Recheck}
	if cv.Guard != nil {
		g := *cv.Guard
		g.Limit = limit
		c.Guard = &g
		var v Rational
		switch cv.valueKind {
		case valBelow:
			v, _ = limit.Neighbors(step)
		case valAt:
			v = limit
		case valAbove:
			_, v = limit.Neighbors(step)
		default:
			v = limit
		}
		c.Value = &v
	}
	return c
}

// AllCheckVariants enumerates the finite per-check domain built only from
// declared values: layer ∈ {L1,L2}, recheck ∈ {"", "next"}, and guard ∈
// {none, inclusive, exclusive} × value ∈ {below, at, above}.
func AllCheckVariants() []CheckVariant {
	var out []CheckVariant
	for _, layer := range []string{LayerHard, LayerSoft} {
		for _, recheck := range []string{"", "next"} {
			// no guard
			out = append(out, CheckVariant{
				Label: fmt.Sprintf("%s/%s/no-guard", layer, dash(recheck)),
				Layer: layer, Recheck: recheck, Guard: nil, valueKind: valNone,
			})
			// inclusive guard
			for _, vk := range []int{valBelow, valAt, valAbove} {
				out = append(out, CheckVariant{
					Label: fmt.Sprintf("%s/%s/incl-%s", layer, dash(recheck), valName(vk)),
					Layer: layer, Recheck: recheck,
					Guard: &Guard{Inclusive: true}, valueKind: vk,
				})
			}
			// exclusive guard
			for _, vk := range []int{valBelow, valAt, valAbove} {
				out = append(out, CheckVariant{
					Label: fmt.Sprintf("%s/%s/excl-%s", layer, dash(recheck), valName(vk)),
					Layer: layer, Recheck: recheck,
					Guard: &Guard{Inclusive: false}, valueKind: vk,
				})
			}
		}
	}
	return out
}

func dash(s string) string {
	if s == "" {
		return "no-recheck"
	}
	return s
}

func valName(vk int) string {
	switch vk {
	case valBelow:
		return "below"
	case valAt:
		return "at"
	case valAbove:
		return "above"
	default:
		return "none"
	}
}

// CombinedMap returns one of the four (L1,L2) resolutions of code X.
func CombinedMap(l1, l2 Class) LayerMap {
	return NewLayerMap(map[Key]Class{
		{Layer: LayerHard, Code: "X"}: l1,
		{Layer: LayerSoft, Code: "X"}: l2,
	})
}

// Witness is the shortest input that crosses a reference stop, with both traces.
type Witness struct {
	Length   int
	Chain    []Check
	Map      LayerMap
	Ref      Trace
	Buggy    Trace
	Crossing Crossing
	// ExecutedAfter > 0 means validation actually ran past the stop.
	ExecutedAfter int
}

// SearchShortest finds the shortest chain (by length) on which the buggy policy
// actually runs a check past a reference stop. Among chains of the minimal
// length it returns the most illustrative witness: the one where the buggy rule
// executes the most checks after the break, preferring a fully-completed buggy
// chain. The search is over the finite declared domain only.
func SearchShortest(m *Model, maxLen int, requireExecAfter bool) (*Witness, error) {
	variants := AllCheckVariants()
	maps := []LayerMap{
		m.BaseMap, // L1 hard, L2 soft (the declared split)
		CombinedMap(Hard, Hard),
		CombinedMap(Soft, Soft),
		CombinedMap(Soft, Hard),
	}
	for length := 1; length <= maxLen; length++ {
		w, err := searchLength(m, variants, maps, length, requireExecAfter)
		if err != nil {
			return nil, err
		}
		if w != nil {
			return w, nil
		}
	}
	return nil, fmt.Errorf("no crossing found up to length %d (requireExecAfter=%v)", maxLen, requireExecAfter)
}

// searchLength enumerates all chains of exactly the given length and returns the
// best bypass witness (max executed-after, then completed buggy chain, then
// deterministic order).
func searchLength(m *Model, variants []CheckVariant, maps []LayerMap, length int, requireExecAfter bool) (*Witness, error) {
	idx := make([]int, length)
	total := 1
	for i := 0; i < length; i++ {
		total *= len(variants)
	}
	var best *Witness
	better := func(a, b *Witness) bool {
		// returns true if a is strictly better than b
		if b == nil {
			return true
		}
		if a.ExecutedAfter != b.ExecutedAfter {
			return a.ExecutedAfter > b.ExecutedAfter
		}
		if a.Buggy.Completed != b.Buggy.Completed {
			return a.Buggy.Completed
		}
		return false
	}
	for n := 0; n < total; n++ {
		x := n
		for i := length - 1; i >= 0; i-- {
			idx[i] = x % len(variants)
			x /= len(variants)
		}
		chain := make([]Check, length)
		for i := 0; i < length; i++ {
			chain[i] = variants[idx[i]].Make(m.Guard.Limit, m.StepSize)
		}
		for i := range chain {
			if err := m.Vocab.ValidateCheck(chain[i]); err != nil {
				return nil, err
			}
			if chain[i].Guard != nil {
				if err := m.Vocab.ValidateGuard(*chain[i].Guard); err != nil {
					return nil, err
				}
			}
		}
		for _, lm := range maps {
			ref, err := Evaluate(chain, lm, Reference)
			if err != nil {
				return nil, err
			}
			buggy, err := Evaluate(chain, lm, BuggyHardAsSoft)
			if err != nil {
				return nil, err
			}
			cr := DetectCrossing(ref, buggy)
			if !cr.Crossed {
				continue
			}
			if requireExecAfter && cr.ExecutedAfter < 1 {
				continue
			}
			cand := &Witness{
				Length:        length,
				Chain:         cloneChain(chain),
				Map:           lm.Clone(),
				Ref:           ref,
				Buggy:         buggy,
				Crossing:      cr,
				ExecutedAfter: cr.ExecutedAfter,
			}
			if better(cand, best) {
				best = cand
			}
		}
	}
	return best, nil
}

func cloneChain(c []Check) []Check {
	out := make([]Check, len(c))
	for i := range c {
		out[i] = c[i]
		if c[i].Guard != nil {
			g := *c[i].Guard
			out[i].Guard = &g
		}
		if c[i].Value != nil {
			v := *c[i].Value
			out[i].Value = &v
		}
	}
	return out
}

// SortedVariants is a stable ordering helper (kept for reporting).
func SortedVariants() []CheckVariant {
	vs := AllCheckVariants()
	sort.SliceStable(vs, func(i, j int) bool { return vs[i].Label < vs[j].Label })
	return vs
}
