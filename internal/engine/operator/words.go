package operator

import "slices"

// A WordIndex finds, in one pass over a value, the words of many operators:
// the prefilter words of the regular expressions and the phrases of @pm and
// @pmFromFile (J1 of docs/engine/development-plan-faster-matching.md).
//
// Without it, every one of those operators makes its own pass over the
// value to find out whether one of its words is there. On a short value
// that costs little; on a response body of 512 KB, CRS's response rules
// made 58 such passes. With it, one pass gives the answer for all of them,
// and an operator none of whose words is in the value is passed over: it
// could not have matched. An operator one of whose words is there runs its
// test as before, so what it matches and captures does not change.
//
// Words are compared without regard to the case of ASCII letters, as the
// prefilter and @pm compare them. A WordIndex is built once, when the rules
// are loaded, and only read afterwards, so many requests may use it at once.
type WordIndex struct {
	// The automaton (Aho-Corasick) of all words, its states in one list
	// and their edges in another, so that a pass reads few separate
	// places in memory.
	nodes []wordNode
	edges []pmEdge
	root  [256]int32
	// words is the number of distinct words; ops[i] are the numbers of the
	// words of operator i.
	words int
	ops   [][]int32
}

// wordNode is one state of a WordIndex's automaton.
type wordNode struct {
	// first and count give the state's edges in WordIndex.edges, sorted
	// by byte.
	first, count int32
	fail         int32
	// word is the number of the word that ends in this state, or -1. out
	// is the nearest state, this one or one on its fail path, in which a
	// word ends, or 0 when there is none.
	word int32
	out  int32
}

// A WordIndexBuilder collects the operators of a WordIndex.
type WordIndexBuilder struct {
	numbers map[string]int32
	ops     [][]int32
}

// NewWordIndexBuilder returns an empty builder.
func NewWordIndexBuilder() *WordIndexBuilder {
	return &WordIndexBuilder{numbers: map[string]int32{}}
}

// Add adds an operator's words and returns the operator's number, or -1
// for an operator that has no word set: a regular expression without a
// prefilter, or a test of another kind. A negated operator has the words
// of the one it negates.
func (b *WordIndexBuilder) Add(op Operator) int {
	var words []string
	switch o := op.(type) {
	case not:
		return b.Add(o.inner)
	case rx:
		if o.pre == nil {
			return -1
		}
		words = o.pre.words.words
	case pm:
		words = o.words
	default:
		return -1
	}
	ids := make([]int32, 0, len(words))
	for _, w := range words {
		id, ok := b.numbers[w]
		if !ok {
			id = int32(len(b.numbers))
			b.numbers[w] = id
		}
		ids = append(ids, id)
	}
	b.ops = append(b.ops, ids)
	return len(b.ops) - 1
}

// Build makes the index of the operators added, or returns nil when none
// had words.
func (b *WordIndexBuilder) Build() *WordIndex {
	if len(b.ops) == 0 {
		return nil
	}
	words := make([]string, len(b.numbers))
	for w, id := range b.numbers {
		words[id] = w
	}
	ix := &WordIndex{words: len(words), ops: b.ops}

	// The trie, built with maps, then the fail links level by level.
	type building struct {
		next       map[byte]int32
		fail, word int32
	}
	nodes := []building{{next: map[byte]int32{}, word: -1}}
	for id, w := range words {
		state := int32(0)
		for i := 0; i < len(w); i++ {
			next, ok := nodes[state].next[w[i]]
			if !ok {
				next = int32(len(nodes))
				nodes = append(nodes, building{next: map[byte]int32{}, word: -1})
				nodes[state].next[w[i]] = next
			}
			state = next
		}
		nodes[state].word = int32(id)
	}
	out := make([]int32, len(nodes))
	queue := make([]int32, 0, len(nodes))
	for _, child := range nodes[0].next {
		queue = append(queue, child)
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		// The fail link of state is set, and so is out of every state
		// nearer the root: out can be worked out now.
		if nodes[state].word >= 0 {
			out[state] = state
		} else {
			out[state] = out[nodes[state].fail]
		}
		for c, child := range nodes[state].next {
			fail := nodes[state].fail
			for fail != 0 {
				if _, ok := nodes[fail].next[c]; ok {
					break
				}
				fail = nodes[fail].fail
			}
			if target, ok := nodes[fail].next[c]; ok && target != child {
				fail = target
			}
			nodes[child].fail = fail
			queue = append(queue, child)
		}
	}

	ix.nodes = make([]wordNode, len(nodes))
	for i, n := range nodes {
		first := int32(len(ix.edges))
		for c, next := range n.next {
			ix.edges = append(ix.edges, pmEdge{c: c, next: next})
		}
		edges := ix.edges[first:]
		slices.SortFunc(edges, func(a, b pmEdge) int { return int(a.c) - int(b.c) })
		ix.nodes[i] = wordNode{first: first, count: int32(len(edges)), fail: n.fail, word: n.word, out: out[i]}
	}
	for c, next := range nodes[0].next {
		ix.root[c] = next
	}
	return ix
}

// step returns the state after reading c in state, or -1.
func (ix *WordIndex) step(state int32, c byte) int32 {
	n := ix.nodes[state]
	for _, e := range ix.edges[n.first : n.first+n.count] {
		if e.c == c {
			return e.next
		}
		if e.c > c {
			break
		}
	}
	return -1
}

// A Scan is what one pass of a WordIndex found in one value: whether the
// value is pure ASCII, and for each operator whether one of its words is in
// it.
type Scan struct {
	ascii bool
	has   []bool
	// The value as RE2 reads it (readableText), made the first time an
	// expression on RE2 needs it.
	readable bool
	text     string
	fix      *replaced
}

// Scan reads value once. The memory it takes grows with the number of
// words and states, not with the value.
func (ix *WordIndex) Scan(value string) *Scan {
	present := make([]uint64, (ix.words+63)/64)
	// seen marks the states whose words, and the words on their fail
	// path, have been recorded: each is followed once a value.
	seen := make([]uint64, (len(ix.nodes)+63)/64)
	var all byte
	state := int32(0)
	for i := 0; i < len(value); i++ {
		b := value[i]
		all |= b
		c := lowerASCII(b)
		for {
			if state == 0 {
				state = ix.root[c]
				break
			}
			if next := ix.step(state, c); next >= 0 {
				state = next
				break
			}
			state = ix.nodes[state].fail
		}
		for s := ix.nodes[state].out; s != 0 && seen[s>>6]&(1<<(s&63)) == 0; s = ix.nodes[ix.nodes[s].fail].out {
			seen[s>>6] |= 1 << (s & 63)
			w := ix.nodes[s].word
			present[w>>6] |= 1 << (w & 63)
		}
	}
	sc := &Scan{ascii: all < 0x80, has: make([]bool, len(ix.ops))}
	if !slices.ContainsFunc(present, func(w uint64) bool { return w != 0 }) {
		return sc
	}
	for i, ids := range ix.ops {
		for _, w := range ids {
			if present[w>>6]&(1<<(w&63)) != 0 {
				sc.has[i] = true
				break
			}
		}
	}
	return sc
}

// Match is op.Match for a value that sc was made from, by this index. id is
// the number Add gave op, or -1. An operator none of whose words is in the
// value does not match, as its own pass would have found; every other one
// runs its test, with the value's ASCII check taken from the scan.
func (ix *WordIndex) Match(id int, op Operator, value string, expand func(string) string, sc *Scan) Result {
	switch o := op.(type) {
	case not:
		return Result{Matched: !ix.Match(id, o.inner, value, expand, sc).Matched}
	case rx:
		if o.pre != nil && id >= 0 && sc.ascii && !sc.has[id] {
			return Result{}
		}
		return o.match(value, sc.ascii, sc)
	case pm:
		if id >= 0 && !sc.has[id] {
			return Result{}
		}
		return o.Match(value, expand)
	}
	return op.Match(value, expand)
}
