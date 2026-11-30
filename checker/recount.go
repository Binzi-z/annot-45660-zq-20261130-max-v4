package checker

import "fmt"

// TrieNode is one node of a decision trie over judgment sequences. A node is
// identified by its prefix; siblings share their parent prefix. This is the
// "大规模共用判断前缀" structure: distinct prefixes are far fewer than the full
// chains once common judgments are shared.
type TrieNode struct {
	Depth    int
	Prefix   []Check
	Children map[int]*TrieNode // key: alphabet index
}

// Trie is a shared-prefix decision structure built from an alphabet of checks.
type Trie struct {
	Root     *TrieNode
	Alphabet []Check
	MaxDepth int
	Nodes    int
	Chains   int // number of full chains represented (may be < |alphabet|^maxDepth)
}

// BuildTrie enumerates every sequence over the alphabet up to maxDepth, sharing
// common prefixes. Node count equals sum_{k=0..maxDepth} |alphabet|^k, while the
// number of full chains is |alphabet|^maxDepth.
func BuildTrie(alphabet []Check, maxDepth int) *Trie {
	root := &TrieNode{Depth: 0, Children: map[int]*TrieNode{}}
	chains := 1
	for i := 0; i < maxDepth; i++ {
		chains *= len(alphabet)
	}
	t := &Trie{Root: root, Alphabet: alphabet, MaxDepth: maxDepth, Chains: chains}
	var grow func(n *TrieNode)
	grow = func(n *TrieNode) {
		t.Nodes++
		if n.Depth == maxDepth {
			return
		}
		for i := range alphabet {
			child := &TrieNode{Depth: n.Depth + 1, Children: map[int]*TrieNode{}}
			child.Prefix = append(append([]Check{}, n.Prefix...), alphabet[i])
			n.Children[i] = child
			grow(child)
		}
	}
	grow(root)
	return t
}

// BuildSpineTrie builds a forest in which every chain shares one common prologue
// of judgments (the "大规模共用判断前缀") and then diverges into a full
// |tail|^tailDepth set of suffixes. The prologue nodes are stored exactly once
// and shared by all chains, which is the whole point of the measurement: a layer
// edit that touches only the suffixes leaves the shared prologue untouched.
func BuildSpineTrie(prologue []Check, tail []Check, tailDepth int) *Trie {
	root := &TrieNode{Depth: 0, Children: map[int]*TrieNode{}}
	chains := 1
	for i := 0; i < tailDepth; i++ {
		chains *= len(tail)
	}
	t := &Trie{Root: root, Alphabet: tail, MaxDepth: len(prologue) + tailDepth, Chains: chains}
	t.Nodes = 1 // root

	// Linear shared prologue.
	cur := root
	for i := range prologue {
		child := &TrieNode{Depth: cur.Depth + 1, Children: map[int]*TrieNode{}}
		child.Prefix = append(append([]Check{}, cur.Prefix...), prologue[i])
		cur.Children[0] = child
		t.Nodes++
		cur = child
	}
	// Cartesian tail subtree, attached once at the end of the shared prologue.
	var grow func(n *TrieNode)
	grow = func(n *TrieNode) {
		if n.Depth == t.MaxDepth {
			return
		}
		for i := range tail {
			child := &TrieNode{Depth: n.Depth + 1, Children: map[int]*TrieNode{}}
			child.Prefix = append(append([]Check{}, n.Prefix...), tail[i])
			n.Children[i] = child
			t.Nodes++
			grow(child)
		}
	}
	grow(cur)
	return t
}

// TotalNodes returns the number of nodes in the trie (including the root).
func (t *Trie) TotalNodes() int { return t.Nodes }

// EditResult is the outcome of the recount experiment.
type EditResult struct {
	TotalNodes    int
	EditedKey     Key
	OldClass      Class
	NewClass      Class
	ChangedNodes  int // exact minimal set: cached verdicts invalidated by the edit
	ReusedNodes   int // TotalNodes - ChangedNodes
	TotalChains   int
	ChangedChains int
	RecheckPct    float64 // ChangedNodes / TotalNodes
	// NaiveVisits is what a from-scratch recount of every changed full chain
	// costs: ChangedChains * MaxDepth node evaluations, with no prefix sharing.
	NaiveVisits    int
	Speedup        float64 // NaiveVisits / ChangedNodes
	SharedPrefixOK bool
}

// RecountAfterEdit measures how many cached decision nodes must be recomputed
// after changing a single layer-map entry.
//
// The cached verdict of a node is the reference evaluation of its prefix. Editing
// (layer, code) -> class can only change a verdict when the executed, stop-
// truncated path consults the edited key; a prefix that stops before reaching the
// key, or never contains it, is provably identical after the edit and is reused.
//
// ChangedNodes is therefore exactly the minimum invalidation set: recomputing
// precisely these nodes is sound (no changed node is skipped) and minimal (no
// unchanged node is recomputed).
func RecountAfterEdit(t *Trie, baseline LayerMap, editedKey Key, newClass Class) (EditResult, error) {
	oldClass, ok := baseline.Resolve(editedKey.Layer, editedKey.Code)
	if !ok {
		return EditResult{}, fmt.Errorf("edited key %s not present in baseline map", editedKey)
	}
	edited := baseline.Clone()
	edited.Set(editedKey.Layer, editedKey.Code, newClass)

	res := EditResult{
		TotalNodes:  t.Nodes,
		EditedKey:   editedKey,
		OldClass:    oldClass,
		NewClass:    newClass,
		TotalChains: t.Chains,
	}

	var walk func(n *TrieNode)
	walk = func(n *TrieNode) {
		if n.Depth > 0 && nodeOutcomeChanged(n.Prefix, baseline, edited) {
			res.ChangedNodes++
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(t.Root)

	res.ReusedNodes = res.TotalNodes - res.ChangedNodes
	if res.TotalNodes > 0 {
		res.RecheckPct = 100 * float64(res.ChangedNodes) / float64(res.TotalNodes)
	}
	res.SharedPrefixOK = res.ChangedNodes < res.TotalNodes

	res.ChangedChains = countLeaves(t, func(path []Check) bool {
		return nodeOutcomeChanged(path, baseline, edited)
	})
	res.NaiveVisits = res.ChangedChains * t.MaxDepth
	if res.ChangedNodes > 0 {
		res.Speedup = float64(res.NaiveVisits) / float64(res.ChangedNodes)
	}
	return res, nil
}

// nodeOutcomeChanged reports whether the reference stop signature of the prefix
// differs between two layer maps. The signature captures everything a cached
// verification result depends on: whether/where it stopped, why, and how much
// executed.
func nodeOutcomeChanged(path []Check, a, b LayerMap) bool {
	ta, errA := Evaluate(path, a, Reference)
	tb, errB := Evaluate(path, b, Reference)
	if errA != nil || errB != nil {
		return true
	}
	return outcomeSignature(ta) != outcomeSignature(tb)
}

func outcomeSignature(tr Trace) string {
	sig := fmt.Sprintf("stop=%d exec=%d", tr.StoppedAt, tr.ExecutedCount)
	for _, s := range tr.Steps {
		if s.Executed && s.Stopped {
			sig += "|" + s.StopReason
		}
	}
	return sig
}

func countLeaves(t *Trie, pred func([]Check) bool) int {
	count := 0
	var walk func(n *TrieNode)
	walk = func(n *TrieNode) {
		if n.Depth == t.MaxDepth {
			if pred(n.Prefix) {
				count++
			}
			return
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(t.Root)
	return count
}

// String renders the measurement for the report.
func (e EditResult) String() string {
	return fmt.Sprintf("edit %s: %s->%s | nodes total=%d changed=%d reused=%d (%.4f%%) | chains total=%d changed=%d | naive visits=%d speedup=%.2fx | shared-prefix=%v",
		e.EditedKey, e.OldClass, e.NewClass,
		e.TotalNodes, e.ChangedNodes, e.ReusedNodes, e.RecheckPct,
		e.TotalChains, e.ChangedChains, e.NaiveVisits, e.Speedup, e.SharedPrefixOK)
}
