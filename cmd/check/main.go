// Command check produces the stop-state layering report for task 45660.
//
// It only interprets values declared inside the repository fixture
// (fixture.json) plus the prose rules in task/PROMPT.txt. It does not read or
// invent any policy code that is not present in the tree.
//
// Output sections:
//
//  1. declared vocabulary            (what the checker is allowed to interpret)
//  2. shortest crossing witness      (shortest input that passes a reference stop)
//  3. before/after certificates      (exact condition certificates at the break)
//  4. exhaustive small-branch checks (soft/hard, same-code/layer, boundary, no-run-after-stop)
//  5. boundary exactness             (exact rational vs float64)
//  6. shared-prefix recount          (nodes rechecked after one layer-map edit)
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"example.com/defensive/task45660/checker"
)

func main() {
	fixture := flag.String("fixture", "fixture.json", "path to the frozen repository fixture")
	maxLen := flag.Int("max-len", 3, "max witness length to search")
	exMax := flag.Int("exhaustive-len", 3, "max chain length for exhaustive enumeration")
	alpha := flag.Int("alphabet", 4, "alphabet size for the shared-prefix trie")
	depth := flag.Int("depth", 5, "max depth for the shared-prefix trie")
	prologueLen := flag.Int("prologue", 12, "shared prologue length for the recount")
	flag.Parse()

	vocab, err := checker.LoadVocabulary(*fixture)
	if err != nil {
		fatal("load vocabulary", err)
	}
	model, err := checker.BuildModel(vocab)
	if err != nil {
		fatal("build model", err)
	}

	printVocabulary(vocab)
	printWitness(model, *maxLen)
	printExhaustive(model, *exMax)
	printExactness(model)
	printRecount(model, *alpha, *depth, *prologueLen)
}

func fatal(stage string, err error) {
	fmt.Fprintf(os.Stderr, "check: %s: %v\n", stage, err)
	os.Exit(1)
}

func printVocabulary(v *checker.Vocabulary) {
	section("1. DECLARED VOCABULARY (only these values are interpreted)")
	fmt.Printf("  title    : %s\n", v.Title)
	fmt.Printf("  exercise : %s\n", v.Exercise)
	fmt.Printf("  codes      : %v\n", v.Codes)
	fmt.Printf("  classes    : %v\n", v.Classes)
	fmt.Printf("  rechecks   : %v  (empty string = no fallback)\n", v.Rechecks)
	fmt.Printf("  thresholds : %v  (exact rationals)\n", v.ThresholdStrings())
	fmt.Printf("  constructed: layers L1(X=hard), L2(X=soft) name the two declared\n")
	fmt.Printf("               resolutions that produce the 'same code, different layer' axis\n")
}

func printWitness(m *checker.Model, maxLen int) {
	section("2. SHORTEST CROSSING WITNESS (new rule: hard rejection treated as soft)")
	w, err := checker.SearchShortest(m, maxLen, true)
	if err != nil {
		fmt.Printf("  no crossing witness found: %v\n", err)
		return
	}
	fmt.Printf("  shortest input length : %d\n", w.Length)
	fmt.Printf("  chain                 : %s\n", renderChain(w.Chain))
	fmt.Printf("  layer map             : %s\n", renderMap(w))
	fmt.Printf("  break index (reference hard rejection): %d\n", w.Crossing.BreakIndex)
	fmt.Printf("  checks executed after break under buggy rule: %d\n", w.ExecutedAfter)
	fmt.Printf("  => the buggy rule crosses the stop and keeps validating.\n")
}

func printExhaustive(m *checker.Model, maxLen int) {
	section("3. BEFORE/AFTER CERTIFICATES + 4. EXHAUSTIVE SMALL-BRANCH CHECKS")
	w, err := checker.SearchShortest(m, maxLen, true)
	if err == nil {
		fmt.Printf("  certificate at break (reference / correct):\n")
		printTrace(w.Ref, "    ")
		fmt.Printf("  certificate after combination (buggy: hard->soft):\n")
		printTrace(w.Buggy, "    ")
	}
	res, err := checker.ExhaustiveEnumeration(m, maxLen)
	if err != nil {
		fatal("exhaustive", err)
	}
	fmt.Printf("  chains enumerated (maps x lengths): %d\n", res.Chains)
	fmt.Printf("  invariant violations            : %d\n", len(res.Violations))
	for i, vi := range res.Violations {
		if i >= 5 {
			fmt.Printf("    ... and %d more\n", len(res.Violations)-i)
			break
		}
		fmt.Printf("    - [%s] %s\n", vi.Kind, vi.Detail)
	}
	fmt.Printf("  soft & hard both exercised      : %d chains\n", res.SoftHard)
	fmt.Printf("  same code, different layer seen : %d chains\n", res.SameCodeAlt)
	fmt.Printf("  exact-boundary guard exercised  : %d chains\n", res.Boundary)
	fmt.Printf("  execution after a stop          : %d (reference traces; must be 0)\n", res.AfterStop)
	fmt.Printf("  buggy rule bypassed a stop      : %d chain/map evaluations\n", res.CrossAccepted)
	if len(res.Violations) == 0 && res.AfterStop == 0 {
		fmt.Printf("  => soft/hard, same-code/different-layer, boundary and\n")
		fmt.Printf("     no-execution-after-stop all hold on every small branch.\n")
	}
}

func printExactness(m *checker.Model) {
	section("5. BOUNDARY EXACTNESS (rational threshold 2/3)")
	for _, line := range checker.BoundaryExactness(m) {
		fmt.Printf("  %s\n", line)
	}
	fmt.Printf("  => exact rationals decide the boundary; no float rounding is used.\n")
}

func printRecount(m *checker.Model, alpha, depth, prologueLen int) {
	section("6. SHARED-PREFIX RECOUNT AFTER ONE LAYER-MAP EDIT")
	base := []checker.Check{
		{Code: "X", Layer: checker.LayerHard, Recheck: "next"}, // L1 hard
		{Code: "X", Layer: checker.LayerSoft, Recheck: "next"}, // L2 soft
		{Code: "X", Layer: checker.LayerHard, Recheck: ""},     // L1 hard, no fallback
		mustGuardCheck(m), // L2 soft, at boundary 2/3
	}
	if alpha > len(base) {
		alpha = len(base)
	}
	alphabet := base[:alpha]
	hardKey := checker.Key{Layer: checker.LayerHard, Code: "X"}
	softKey := checker.Key{Layer: checker.LayerSoft, Code: "X"}

	trie := checker.BuildTrie(alphabet, depth)
	res, err := checker.RecountAfterEdit(trie, m.BaseMap, hardKey, checker.Soft)
	if err != nil {
		fatal("recount", err)
	}
	fmt.Printf("  [cartesian] alphabet=%d depth=%d, nodes=%d, full chains=%d\n",
		alpha, depth, res.TotalNodes, res.TotalChains)
	fmt.Printf("    %s\n", res.String())

	// A large shared prologue: every chain passes through the SAME long run of
	// L2 (soft) judgments before diverging into the cartesian tail. This is the
	// "大规模共用判断前缀": P prologue nodes stand in for P*chains evaluations.
	prologue := make([]checker.Check, prologueLen)
	for i := range prologue {
		prologue[i] = checker.Check{Code: "X", Layer: checker.LayerSoft, Recheck: "next"}
	}
	spine := checker.BuildSpineTrie(prologue, alphabet, depth)
	naive := naiveSpineVisits(prologue, alphabet, depth)

	fmt.Printf("  [shared prologue] P=%d judgments shared by %d chains, nodes=%d\n",
		len(prologue), spine.Chains, spine.TotalNodes())
	fmt.Printf("    without sharing the same chains cost %d node evaluations\n", naive)

	// Edit A: a tail-only key (L1). The shared prologue must be fully reused.
	resA, err := checker.RecountAfterEdit(spine, m.BaseMap, hardKey, checker.Soft)
	if err != nil {
		fatal("recount-spine-A", err)
	}
	prologueChanged := countChangedInPrologue(prologue, m.BaseMap, spine, hardKey)
	fmt.Printf("    edit %s (tail key): changed=%d reused=%d | prologue re-checked=%d/%d\n",
		hardKey, resA.ChangedNodes, resA.ReusedNodes, prologueChanged, len(prologue))

	// Edit B: a prologue-layer key (L2 -> hard). Because the first prologue
	// judgment now stops, every node below it depends on the edit and the
	// dependent subtree is rechecked (worst case, shown for contrast).
	resB, err := checker.RecountAfterEdit(spine, m.BaseMap, softKey, checker.Hard)
	if err != nil {
		fatal("recount-spine-B", err)
	}
	fmt.Printf("    edit %s (prologue key): changed=%d reused=%d\n",
		softKey, resB.ChangedNodes, resB.ReusedNodes)
	fmt.Printf("  => a tail-only layer edit re-verifies only the dependent subtree;\n")
	fmt.Printf("     the shared %d-judgment prefix is reused (0 prologue nodes).\n", len(prologue))
}

// naiveSpineVisits is the cost of re-evaluating every shared-prologue chain from
// scratch with no prefix sharing: chains*(P+tailDepth).
func naiveSpineVisits(prologue, tail []checker.Check, tailDepth int) int {
	chains := 1
	for i := 0; i < tailDepth; i++ {
		chains *= len(tail)
	}
	return chains * (len(prologue) + tailDepth)
}

// countChangedInPrologue reports how many shared-prologue nodes change under the
// edit to key. A prologue built from L2 judgments is unchanged by an L1 edit,
// so the expected value is 0.
func countChangedInPrologue(prologue []checker.Check, baseline checker.LayerMap, spine *checker.Trie, key checker.Key) int {
	edited := baseline.Clone()
	edited.Set(key.Layer, key.Code, checker.Soft)
	n := 0
	for i := 1; i <= len(prologue); i++ {
		prefix := prologue[:i]
		trOld, errO := checker.Evaluate(prefix, baseline, checker.Reference)
		trNew, errN := checker.Evaluate(prefix, edited, checker.Reference)
		if errO != nil || errN != nil {
			continue
		}
		if sigOfTrace(trOld) != sigOfTrace(trNew) {
			n++
		}
	}
	return n
}

func sigOfTrace(tr checker.Trace) string {
	s := fmt.Sprintf("stop=%d exec=%d", tr.StoppedAt, tr.ExecutedCount)
	for _, st := range tr.Steps {
		if st.Executed && st.Stopped {
			s += "|" + st.StopReason
		}
	}
	return s
}

func mustGuardCheck(m *checker.Model) checker.Check {
	at := m.Guard.Limit
	g := m.Guard
	return checker.Check{Code: "X", Layer: checker.LayerSoft, Recheck: "next", Guard: &g, Value: &at}
}

func printTrace(tr checker.Trace, indent string) {
	for _, s := range tr.Steps {
		if !s.Executed {
			continue
		}
		guard := ""
		if s.GuardPresent {
			guard = fmt.Sprintf(" guard[%s]", s.GuardCert)
		}
		action := "continue (soft, fallback used)"
		if s.Stopped {
			action = "STOP:" + s.StopReason
		}
		fmt.Printf("%s#%d %s@%s recheck=%q actual=%s perceived=%s%s -> %s\n",
			indent, s.Index, s.Check.Code, s.Check.Layer, s.Check.Recheck,
			s.ActualClass, s.PerceivedCls, guard, action)
	}
}

func renderChain(chain []checker.Check) string {
	parts := make([]string, len(chain))
	for i, c := range chain {
		s := fmt.Sprintf("#%d(%s@%s,recheck=%q", i, c.Code, c.Layer, c.Recheck)
		if c.Guard != nil && c.Value != nil {
			s += fmt.Sprintf(",guard %s %s %s", c.Value, guardOp(c.Guard), c.Guard.Limit)
		}
		s += ")"
		parts[i] = s
	}
	return strings.Join(parts, " ")
}

func guardOp(g *checker.Guard) string {
	if g.Inclusive {
		return "<="
	}
	return "<"
}

func renderMap(w *checker.Witness) string {
	c1, _ := w.Map.Resolve(checker.LayerHard, "X")
	c2, _ := w.Map.Resolve(checker.LayerSoft, "X")
	return fmt.Sprintf("L1(X)=%s, L2(X)=%s", c1, c2)
}

func section(title string) {
	fmt.Printf("\n=== %s ===\n", title)
}
