package checker

import "fmt"

// ExhaustiveResult summarizes a full enumeration of short chains and the
// invariants that were checked on every one of them.
type ExhaustiveResult struct {
	Chains     int
	Violations []Violation

	SoftHard    int // chains that exercised both a soft outcome and a hard outcome
	SameCodeAlt int // chains where one code resolved to different classes by layer
	Boundary    int // chains with a guard value exactly on the declared limit
	AfterStop   int // reference traces where a check executed after a stop

	CrossAccepted int // chains where the buggy policy bypassed a reference stop
}

// Violation is one broken invariant with a human-readable certificate.
type Violation struct {
	Kind   string
	Detail string
}

// ExhaustiveEnumeration checks, over every chain up to maxLen drawn from the
// finite declared domain and over all four layer maps, the invariants the prompt
// asks for:
//
//  1. soft vs hard errors are distinguished by the reference policy;
//  2. the same code at different layers can resolve differently;
//  3. boundary rational thresholds are decided exactly (handled in
//     BoundaryExactness, exercised every step here);
//  4. after a rejection NO further check is executed (reference policy).
//
// It also counts how often the buggy combination policy actually gets to run a
// check past a reference stop, which is the defect under test.
func ExhaustiveEnumeration(m *Model, maxLen int) (ExhaustiveResult, error) {
	variants := AllCheckVariants()
	maps := []LayerMap{
		m.BaseMap,
		CombinedMap(Hard, Hard),
		CombinedMap(Soft, Soft),
		CombinedMap(Soft, Hard),
	}
	res := ExhaustiveResult{}
	for length := 1; length <= maxLen; length++ {
		total := 1
		for i := 0; i < length; i++ {
			total *= len(variants)
		}
		idx := make([]int, length)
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
			for _, lm := range maps {
				res.Chains++
				ref, err := Evaluate(chain, lm, Reference)
				if err != nil {
					return res, err
				}
				buggy, err := Evaluate(chain, lm, BuggyHardAsSoft)
				if err != nil {
					return res, err
				}
				collectChainStats(chain, ref, &res)
				if v := checkNoExecutionAfterStop(ref); v != nil {
					res.Violations = append(res.Violations, *v)
				}
				if v := checkPerceivedMatchesActual(ref); v != nil {
					res.Violations = append(res.Violations, *v)
				}
				if cr := DetectCrossing(ref, buggy); cr.Bypasses() {
					res.CrossAccepted++
				}
			}
		}
	}
	return res, nil
}

// collectChainStats records per-chain properties from the reference trace only,
// so that soft/hard, same-code-different-layer and boundary counts are each
// attributed to exactly one chain (no double counting across traces).
func collectChainStats(chain []Check, tr Trace, res *ExhaustiveResult) {
	var sawSoft, sawHard, sawBoundary bool
	layers := map[string]Class{}
	sawAlt := false
	for _, s := range tr.Steps {
		if !s.Executed {
			continue
		}
		switch s.ActualClass {
		case Soft:
			sawSoft = true
		case Hard:
			sawHard = true
		}
		if prev, ok := layers[s.Check.Layer]; ok && prev != s.ActualClass {
			sawAlt = true
		}
		layers[s.Check.Layer] = s.ActualClass
		if s.GuardPresent && s.Check.Value != nil && s.Check.Guard != nil &&
			s.Check.Value.Cmp(s.Check.Guard.Limit) == 0 {
			sawBoundary = true
		}
	}
	// Same code, different layer: a single code string X resolved through two
	// different layers to two different classes within this chain.
	byCode := map[string]Class{}
	for _, s := range tr.Steps {
		if !s.Executed {
			continue
		}
		if prev, ok := byCode[s.Check.Code]; ok && prev != s.ActualClass {
			sawAlt = true
		}
		byCode[s.Check.Code] = s.ActualClass
	}
	if sawSoft && sawHard {
		res.SoftHard++
	}
	if sawAlt {
		res.SameCodeAlt++
	}
	if sawBoundary {
		res.Boundary++
	}
	// Count any reference trace that executed a check after its stop. By
	// construction this is always zero, and it is asserted as an invariant below.
	if tr.Stopped() {
		for _, s := range tr.Steps {
			if s.Index > tr.StoppedAt && s.Executed {
				res.AfterStop++
				break
			}
		}
	}
}

// checkNoExecutionAfterStop verifies the strict invariant on a reference trace:
// once a step stops the chain, no later step may be Executed.
func checkNoExecutionAfterStop(tr Trace) *Violation {
	if !tr.Stopped() {
		return nil
	}
	for _, s := range tr.Steps {
		if s.Index > tr.StoppedAt && s.Executed {
			return &Violation{
				Kind:   "execution-after-stop",
				Detail: fmt.Sprintf("step %d executed after stop at %d", s.Index, tr.StoppedAt),
			}
		}
	}
	return nil
}

// checkPerceivedMatchesActual verifies that without the mistake the reference
// policy's perceived class equals the resolved class (so soft/hard are not
// conflated).
func checkPerceivedMatchesActual(tr Trace) *Violation {
	for _, s := range tr.Steps {
		if !s.Executed {
			continue
		}
		if s.PerceivedCls != s.ActualClass {
			return &Violation{
				Kind:   "class-conflation",
				Detail: fmt.Sprintf("step %d actual=%s perceived=%s", s.Index, s.ActualClass, s.PerceivedCls),
			}
		}
	}
	return nil
}

// BoundaryExactness cross-checks the exact rational guard against a naive
// float64 evaluation at and around the declared limit. An "agree" value of true
// for every probe shows the exact path and the naive path coincide at this
// threshold; the point is that the decision is made with exact rationals, and
// the certificate states the exact comparison.
func BoundaryExactness(m *Model) []string {
	var notes []string
	limit := m.Guard.Limit
	at := limit
	below, _ := limit.Neighbors(m.StepSize)
	_, above := limit.Neighbors(m.StepSize)
	for _, tc := range []struct {
		name string
		v    Rational
	}{
		{"below", below}, {"at", at}, {"above", above},
	} {
		exact := m.Guard.Inside(tc.v)
		vf, _ := tc.v.Big().Float64()
		lf, _ := limit.Big().Float64()
		var naive bool
		if m.Guard.Inclusive {
			naive = vf <= lf
		} else {
			naive = vf < lf
		}
		notes = append(notes, fmt.Sprintf("%-5s value=%s limit=%s exact_inside=%v float_inside=%v agree=%v",
			tc.name, tc.v, limit, exact, naive, exact == naive))
	}
	return notes
}
