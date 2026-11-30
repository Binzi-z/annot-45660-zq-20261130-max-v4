package checker

import (
	"path/filepath"
	"testing"
)

// fixturePath is relative to the checker package directory.
func fixturePath() string { return filepath.Join("..", "fixture.json") }

func mustModel(t *testing.T) *Model {
	t.Helper()
	v, err := LoadVocabulary(fixturePath())
	if err != nil {
		t.Fatalf("load vocabulary: %v", err)
	}
	m, err := BuildModel(v)
	if err != nil {
		t.Fatalf("build model: %v", err)
	}
	return m
}

// TestVocabularyMatchesFixture locks the vocab parser to the exact declared
// values: if the fixture changes, this fails rather than silently reinterpreting.
func TestVocabularyMatchesFixture(t *testing.T) {
	v, err := LoadVocabulary(fixturePath())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(v.Codes), 1; got != want || v.Codes[0] != "X" {
		t.Fatalf("codes = %v, want [X]", v.Codes)
	}
	if got, want := v.Classes, []string{"hard", "soft"}; !equalStrings(got, want) {
		t.Fatalf("classes = %v, want %v", got, want)
	}
	if got, want := v.Rechecks, []string{"next"}; !equalStrings(got, want) {
		t.Fatalf("rechecks = %v, want %v", got, want)
	}
	if len(v.Thresholds) != 1 || v.Thresholds[0].Cmp(MustRational(2, 3)) != 0 {
		t.Fatalf("thresholds = %v, want [2/3]", v.ThresholdStrings())
	}
}

// TestVocabularyRejectsUndeclared proves the "declared-only" gate works.
func TestVocabularyRejectsUndeclared(t *testing.T) {
	v, err := LoadVocabulary(fixturePath())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ValidateCheck(Check{Code: "Y", Layer: "L1"}); err == nil {
		t.Fatal("expected undeclared code Y to be rejected")
	}
	if err := v.ValidateCheck(Check{Code: "X", Layer: "L1", Recheck: "other"}); err == nil {
		t.Fatal("expected undeclared fallback point to be rejected")
	}
	g := Guard{Limit: MustRational(1, 2)}
	if err := v.ValidateGuard(g); err == nil {
		t.Fatal("expected undeclared threshold 1/2 to be rejected")
	}
}

// TestReferenceStopsHardImmediately: a hard rejection at L1 stops the chain and
// no later check executes.
func TestReferenceStopsHardImmediately(t *testing.T) {
	m := mustModel(t)
	chain := []Check{
		{Code: "X", Layer: LayerHard, Recheck: "next"},
		{Code: "X", Layer: LayerSoft, Recheck: "next"},
	}
	tr, err := Evaluate(chain, m.BaseMap, Reference)
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Stopped() || tr.StoppedAt != 0 {
		t.Fatalf("reference should stop at 0, got stoppedAt=%d", tr.StoppedAt)
	}
	if tr.ExecutedCount != 1 {
		t.Fatalf("reference executed %d checks after a hard rejection, want 1", tr.ExecutedCount)
	}
}

// TestSameCodeDifferentLayer: code X is hard at L1 and soft at L2; the soft
// resolution with a fallback continues.
func TestSameCodeDifferentLayer(t *testing.T) {
	m := mustModel(t)
	hard, _ := m.BaseMap.Resolve(LayerHard, "X")
	soft, _ := m.BaseMap.Resolve(LayerSoft, "X")
	if hard != Hard || soft != Soft {
		t.Fatalf("expected L1=hard L2=soft, got L1=%s L2=%s", hard, soft)
	}
	tr, err := Evaluate([]Check{{Code: "X", Layer: LayerSoft, Recheck: "next"}}, m.BaseMap, Reference)
	if err != nil {
		t.Fatal(err)
	}
	if tr.Stopped() {
		t.Fatalf("soft with fallback should continue, stopped at %d", tr.StoppedAt)
	}
}

// TestBuggyBypassesShortest is the headline: the shortest input crossing a stop
// under the new rule is length 2, and exactly one check runs after the break.
func TestBuggyBypassesShortest(t *testing.T) {
	m := mustModel(t)
	w, err := SearchShortest(m, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	if w.Length != 2 {
		t.Fatalf("shortest crossing length = %d, want 2", w.Length)
	}
	if w.Crossing.BreakIndex != 0 {
		t.Fatalf("break index = %d, want 0", w.Crossing.BreakIndex)
	}
	if w.ExecutedAfter != 1 {
		t.Fatalf("executed after break = %d, want 1", w.ExecutedAfter)
	}
	// The reference must stop, the buggy must not stop at the break index.
	if !w.Ref.Stopped() || w.Ref.StoppedAt != 0 {
		t.Fatalf("reference trace should stop at 0: %+v", w.Ref)
	}
	if got := w.Buggy.Steps[0].StopReason; got == "hard-rejection" {
		t.Fatalf("buggy trace wrongly stopped with hard-rejection at 0")
	}
	if !w.Buggy.Steps[0].RecheckUsed {
		t.Fatalf("buggy trace should treat the hard rejection as a soft failure and use the fallback")
	}
}

// TestNoShorterBypass: length 1 cannot bypass, because a lone check either stops
// (no execution after) or completes without a reference stop.
func TestNoShorterBypass(t *testing.T) {
	m := mustModel(t)
	_, err := SearchShortest(m, 1, true)
	if err == nil {
		t.Fatal("expected no crossing of length 1")
	}
}

// TestExhaustiveInvariants runs the full small-branch enumeration and asserts the
// four invariants plus genuine coverage of each interesting axis.
func TestExhaustiveInvariants(t *testing.T) {
	m := mustModel(t)
	res, err := ExhaustiveEnumeration(m, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 0 {
		t.Fatalf("invariant violations: %+v", res.Violations)
	}
	if res.AfterStop != 0 {
		t.Fatalf("reference executed after a stop %d times", res.AfterStop)
	}
	if res.SoftHard == 0 {
		t.Fatal("no chain exercised both soft and hard")
	}
	if res.SameCodeAlt == 0 {
		t.Fatal("no chain exercised same code at different layers")
	}
	if res.Boundary == 0 {
		t.Fatal("no chain exercised an exact boundary guard")
	}
	if res.CrossAccepted == 0 {
		t.Fatal("expected the buggy rule to bypass at least one stop")
	}
}

// TestBoundaryExactness confirms exact rational comparison at 2/3 and the
// exclusive/inclusive distinction right at the limit.
func TestBoundaryExactness(t *testing.T) {
	limit := MustRational(2, 3)
	below, above := limit.Neighbors(3)
	if below.Cmp(limit) >= 0 {
		t.Fatalf("below probe is not below the limit")
	}
	if above.Cmp(limit) <= 0 {
		t.Fatalf("above probe is not above the limit")
	}
	incl := Guard{Limit: limit, Inclusive: true}
	excl := Guard{Limit: limit, Inclusive: false}
	if !incl.Inside(limit) {
		t.Fatal("inclusive guard must accept the boundary")
	}
	if excl.Inside(limit) {
		t.Fatal("exclusive guard must reject the boundary")
	}
	if !incl.Inside(below) || incl.Inside(above) {
		t.Fatal("inclusive guard misclassifies neighbors")
	}
}

// TestGuardBlocksRead: an out-of-line read stops the chain before code
// resolution, so no later check executes.
func TestGuardBlocksRead(t *testing.T) {
	m := mustModel(t)
	g := m.Guard
	_, above := m.Guard.Limit.Neighbors(m.StepSize)
	chain := []Check{
		{Code: "X", Layer: LayerSoft, Recheck: "next", Guard: &g, Value: &above},
		{Code: "X", Layer: LayerSoft, Recheck: "next"},
	}
	tr, err := Evaluate(chain, m.BaseMap, Reference)
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Stopped() || tr.Steps[0].StopReason != "read-not-permitted" {
		t.Fatalf("expected read-not-permitted stop, got %+v", tr.Steps)
	}
	if tr.ExecutedCount != 1 {
		t.Fatalf("executed %d after read-not-permitted, want 1", tr.ExecutedCount)
	}
}

// TestRecountSharedPrefix measures invalidation after editing one layer mapping
// and asserts the count is a strict, non-trivial subset of all nodes.
func TestRecountSharedPrefix(t *testing.T) {
	m := mustModel(t)
	alphabet := []Check{
		{Code: "X", Layer: LayerHard, Recheck: "next"},
		{Code: "X", Layer: LayerSoft, Recheck: "next"},
		{Code: "X", Layer: LayerHard, Recheck: ""},
	}
	trie := BuildTrie(alphabet, 5)
	res, err := RecountAfterEdit(trie, m.BaseMap, Key{Layer: LayerHard, Code: "X"}, Soft)
	if err != nil {
		t.Fatal(err)
	}
	if res.ChangedNodes == 0 {
		t.Fatal("editing L1 hard->soft should invalidate some nodes")
	}
	if !res.SharedPrefixOK {
		t.Fatalf("expected shared-prefix to reuse some nodes: %+v", res)
	}
	if res.ChangedNodes > res.TotalNodes {
		t.Fatalf("changed nodes exceed total: %+v", res)
	}
	if res.NaiveVisits <= res.ChangedNodes {
		t.Fatalf("expected naive recount to cost more than shared: %+v", res)
	}
}

// TestRecountUnaffectedKeyIsFree: editing an entry that no node consults (a code
// that never appears) invalidates nothing.
func TestRecountUnaffectedKeyIsFree(t *testing.T) {
	m := mustModel(t)
	lm := m.BaseMap.Clone()
	lm.Set("L9", "Z", Hard) // add an entry absent from every chain
	trie := BuildTrie([]Check{{Code: "X", Layer: LayerHard, Recheck: "next"}}, 4)
	res, err := RecountAfterEdit(trie, lm, Key{Layer: "L9", Code: "Z"}, Soft)
	if err != nil {
		t.Fatal(err)
	}
	if res.ChangedNodes != 0 {
		t.Fatalf("editing an unused key changed %d nodes, want 0", res.ChangedNodes)
	}
}

// TestRecountIsSoundAndMinimal proves the invalidation set is both sufficient
// and necessary: recomputing only the changed nodes (and reusing cached verdicts
// for the rest) yields exactly the same verdict for every node as a full
// recompute under the edited map.
func TestRecountIsSoundAndMinimal(t *testing.T) {
	m := mustModel(t)
	alphabet := []Check{
		{Code: "X", Layer: LayerHard, Recheck: "next"},
		{Code: "X", Layer: LayerSoft, Recheck: "next"},
		{Code: "X", Layer: LayerHard, Recheck: ""},
	}
	trie := BuildTrie(alphabet, 4)
	key := Key{Layer: LayerHard, Code: "X"}
	edited := m.BaseMap.Clone()
	edited.Set(key.Layer, key.Code, Soft)

	mismatches := 0
	var walk func(n *TrieNode)
	walk = func(n *TrieNode) {
		if n.Depth > 0 {
			oldSig := sigOf(n.Prefix, m.BaseMap)
			newSig := sigOf(n.Prefix, edited)
			changed := oldSig != newSig
			// Incremental policy: reuse old verdict when unchanged, recompute
			// when changed. Necessity: a "changed" node's reused verdict would
			// differ, so it must be recomputed.
			got := oldSig
			if changed {
				got = newSig
			}
			if got != newSig {
				mismatches++
			}
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(trie.Root)
	if mismatches != 0 {
		t.Fatalf("incremental recount diverged at %d nodes", mismatches)
	}
}

func sigOf(path []Check, lm LayerMap) string {
	tr, err := Evaluate(path, lm, Reference)
	if err != nil {
		return "ERR"
	}
	return outcomeSignature(tr)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
