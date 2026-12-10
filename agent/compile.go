package main

// Rule compiler: turns a list of named regular expressions into lookup tables
// that the kernel program can walk one byte at a time.
//
// The rules are spread over a small, fixed number of state machines. Each
// machine follows several rules at once; the kernel steps every machine once
// per byte. Putting all rules into one machine would be fastest, but the
// number of states multiplies as rules are added, so the compiler fills one
// machine until it is full and then starts the next.
//
// Where a match may begin:
//
//   - A rule whose first byte can be a letter, digit or underscore may begin
//     at the start of the stream, after a byte that is not a letter, digit,
//     underscore or backslash, or after a JSON escape such as \n or \".
//     "card 4111..." matches, "ref4111..." does not.
//   - A rule whose first byte can never be a letter, digit or underscore
//     (for example one that starts with '+' or '-') may begin anywhere.
//
// Every state carries one of three labels:
//
//   idle       no rule has consumed a byte of a possible match
//   busy       at least one possible match (a "candidate") is in progress
//   accepting  some rule matches a string that ends at the current byte
//
// The kernel masks from the byte after the last idle state up to the last
// accepting state, so the tables do not need to say where a match began.
//
// Normally every place a rule could begin is followed at the same time. A few
// rules (a long counted run whose bytes include a separator, such as an API
// key that may contain '-') would need far too many states for that. Such a
// rule is compiled as "first candidate wins": while one candidate of the rule
// is alive, a second candidate of the same rule is not started. Tables.First
// says which rules were compiled this way.

import (
	"encoding/binary"
	"fmt"
	"regexp/syntax"
	"sort"
	"strings"
)

const (
	numMachines = 4  // must match MACHINES in dlp.c
	numClasses  = 64 // must match NCLS in dlp.c
	maxRules    = 31 // must match MAX_RULES in dlp.c

	noAccept     = 1 << 16 // "accept from" value of a machine with no accepting state
	soloStateCap = 4096    // a rule that alone needs more than this becomes "first candidate wins"
)

// The table layout. The agent carries two builds of the kernel program, one
// per layout, and SetLayout chooses which one the compiler produces tables
// for.
//
//	small  tables of 2,048 states. The six demo rules need two tables, so the
//	       kernel does two lookups per byte. About 1 MiB of kernel memory per
//	       rule set.
//	large  tables of 8,192 states. The six demo rules fit one table, so the
//	       kernel does one lookup per byte. About 4 MiB of kernel memory per
//	       rule set.
//
// A table entry is the next state's number shifted left by stateShift, chosen
// so that the largest state number still fits in 16 bits. Shifting an entry
// left by rowShift gives the place where that state's row begins in the table
// (state number times numClasses), so the kernel needs no masking to find it.
// States are numbered so that their label follows from the number alone: idle
// states first, then busy ones, then accepting ones.
var (
	machineStates = 2048                           // must match STATES in dlp.c
	stateShift    = 5                              // must match STATE_SHIFT in dlp.c
	rowShift      = 1                              // must match ROW_SHIFT in dlp.c
	tableLen      = machineStates*numClasses + 256 // must match NEXT_LEN in dlp.c
	rawStateCap   = 8 * machineStates              // gives up on a machine that grows past this before minimisation
)

// SetLayout switches between the two table layouts.
func SetLayout(large bool) {
	if large {
		machineStates, stateShift, rowShift = 8192, 3, 3
		rawStateCap = 60000 // state numbers are 16 bits wide while a machine is built
	} else {
		machineStates, stateShift, rowShift = 2048, 5, 1
		rawStateCap = 8 * machineStates
	}
	tableLen = machineStates*numClasses + 256
}

// Rule is one named pattern. Rule ids are the 1-based position in the list.
type Rule struct {
	Name string
	Expr string
}

// Machine is one state machine over byte classes.
type Machine struct {
	Fwd        []uint16 // tableLen entries: [state][class] -> next state << stateShift
	RuleAt     []uint8  // machineStates: the id of the rule that matches in an accepting state
	Init       uint16   // entry value at the start of a stream, as if a separator had just been seen
	IdleBelow  uint32   // entry values below this are idle states
	AcceptFrom uint32   // entry values from this on are accepting states

	Rules                []int // ids of the rules in this machine
	NumStates, RawStates int   // sizes, for reporting
}

// Tables is the compiled form of a rule list.
type Tables struct {
	Cls      [256]uint8         // class of each byte, shared by all machines
	M        [numMachines]Machine
	Used     int                // machines that hold at least one rule
	NumCls   int                // byte classes in use
	Boundary [maxRules + 1]bool // rule must begin after a separator
	First    [maxRules + 1]bool // rule is compiled as "first candidate wins"
}

// item is one position in one rule's program: rule id << 16 | program counter.
type item uint32

// busyItem marks a set in which some candidate has consumed a byte.
const busyItem = item(0xffff)

type itemSet map[item]struct{}

func (s itemSet) key() string {
	items := make([]uint32, 0, len(s))
	for it := range s {
		items = append(items, uint32(it))
	}
	sort.Slice(items, func(i, j int) bool { return items[i] < items[j] })
	buf := make([]byte, 4*len(items))
	for i, it := range items {
		binary.LittleEndian.PutUint32(buf[4*i:], it)
	}
	return string(buf)
}

// addClosure adds program position pc of the given rule to set, following
// every instruction that does not consume a byte.
func addClosure(prog *syntax.Prog, rule int, set itemSet, pc uint32) {
	visited := map[uint32]bool{}
	stack := []uint32{pc}
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[pc] {
			continue
		}
		visited[pc] = true
		inst := &prog.Inst[pc]
		switch inst.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, inst.Out, inst.Arg)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, inst.Out)
		case syntax.InstFail, syntax.InstEmptyWidth:
			// InstEmptyWidth is rejected before we get here.
		default: // byte-consuming instructions and InstMatch
			set[item(uint32(rule)<<16|pc)] = struct{}{}
		}
	}
}

func consumes(op syntax.InstOp) bool {
	return op == syntax.InstRune || op == syntax.InstRune1 || op == syntax.InstRuneAny || op == syntax.InstRuneAnyNotNL
}

// compiledRule is one rule ready to be placed in a machine.
type compiledRule struct {
	id         int
	name       string
	prog       *syntax.Prog    // the rule, with the separator in front when one is needed
	prefix     map[uint32]bool // positions of prog that belong to the separator
	boundary   bool
	first      bool
	startBytes [256]bool // bytes the rule itself can begin with
}

// step returns the positions reachable from set by consuming byte b. The
// result contains busyItem when a candidate that consumed b is alive.
func step(rules []*compiledRule, set itemSet, b byte) itemSet {
	next := itemSet{}
	var held []item        // steps out of the separator of a "first wins" rule
	var alive map[int]bool // "first wins" rules with a candidate that survives b
	busy := false
	for it := range set {
		if it == busyItem {
			continue
		}
		id, pc := int(it>>16), uint32(it&0xffff)
		r := rules[id]
		inst := &r.prog.Inst[pc]
		if !consumes(inst.Op) || !inst.MatchRune(rune(b)) {
			continue
		}
		if r.prefix[pc] {
			if r.first {
				held = append(held, it)
			} else {
				addClosure(r.prog, id, next, inst.Out)
			}
			continue
		}
		busy = true
		if r.first {
			if alive == nil {
				alive = map[int]bool{}
			}
			alive[id] = true
		}
		addClosure(r.prog, id, next, inst.Out)
	}
	for _, it := range held {
		id, pc := int(it>>16), uint32(it&0xffff)
		if !alive[id] {
			addClosure(rules[id].prog, id, next, rules[id].prog.Inst[pc].Out)
		}
	}
	if busy {
		next[busyItem] = struct{}{}
	}
	return next
}

// acceptingRule returns the lowest rule id that has reached its end, or 0.
func acceptingRule(rules []*compiledRule, set itemSet) uint8 {
	best := 0
	for it := range set {
		if it == busyItem {
			continue
		}
		id, pc := int(it>>16), uint32(it&0xffff)
		if rules[id].prog.Inst[pc].Op == syntax.InstMatch && (best == 0 || id < best) {
			best = id
		}
	}
	return uint8(best)
}

// prefixPositions returns the byte-consuming positions of prog that lie
// before the start of capture group 1, which is where the rule itself begins.
func prefixPositions(prog *syntax.Prog) map[uint32]bool {
	out := map[uint32]bool{}
	visited := map[uint32]bool{}
	stack := []uint32{uint32(prog.Start)}
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[pc] {
			continue
		}
		visited[pc] = true
		inst := &prog.Inst[pc]
		switch inst.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, inst.Out, inst.Arg)
		case syntax.InstNop:
			stack = append(stack, inst.Out)
		case syntax.InstCapture:
			if inst.Arg != 2 { // 2 is the opening of group 1
				stack = append(stack, inst.Out)
			}
		case syntax.InstFail, syntax.InstMatch, syntax.InstEmptyWidth:
		default:
			out[pc] = true
			stack = append(stack, inst.Out)
		}
	}
	return out
}

func compileProg(re *syntax.Regexp) (*syntax.Prog, error) {
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return nil, err
	}
	if len(prog.Inst) >= 0xffff {
		return nil, fmt.Errorf("pattern is too large")
	}
	for i := range prog.Inst {
		if prog.Inst[i].Op == syntax.InstEmptyWidth {
			return nil, fmt.Errorf("anchors and word boundaries (^ $ \\b) are not supported")
		}
	}
	return prog, nil
}

// byteClasses groups bytes that every byte-consuming instruction of every
// rule treats the same way. It returns the class of each byte and one
// representative byte per class.
func byteClasses(rules []*compiledRule) (cls [256]uint8, reps []byte, err error) {
	classOf := map[string]int{}
	for b := 0; b < 256; b++ {
		var sig []byte
		for _, r := range rules {
			if r == nil {
				continue
			}
			for i := range r.prog.Inst {
				inst := &r.prog.Inst[i]
				if !consumes(inst.Op) {
					continue
				}
				if inst.MatchRune(rune(b)) {
					sig = append(sig, 1)
				} else {
					sig = append(sig, 0)
				}
			}
		}
		c, ok := classOf[string(sig)]
		if !ok {
			if len(reps) >= numClasses {
				return cls, nil, fmt.Errorf("more than %d byte classes", numClasses)
			}
			c = len(reps)
			classOf[string(sig)] = c
			reps = append(reps, byte(b))
		}
		cls[b] = uint8(c)
	}
	return cls, reps, nil
}

// dfa is a state machine before it is packed.
type dfa struct {
	trans  [][]uint16 // [state][class] -> state
	accept []uint8    // per state: 0 or a rule id
	busy   []bool     // per state: a candidate is in progress
}

// build runs the subset construction from the state `start`. The positions
// of `start` are added to every state, which lets a match begin at any byte.
func build(rules []*compiledRule, start itemSet, reps []byte, limit int) (*dfa, error) {
	sets := []itemSet{start}
	index := map[string]int{start.key(): 0}
	d := &dfa{}
	for i := 0; i < len(sets); i++ {
		row := make([]uint16, len(reps))
		for c, b := range reps {
			next := step(rules, sets[i], b)
			for it := range start {
				next[it] = struct{}{}
			}
			k := next.key()
			id, ok := index[k]
			if !ok {
				if len(sets) >= limit {
					return nil, fmt.Errorf("more than %d states", limit)
				}
				id = len(sets)
				sets = append(sets, next)
				index[k] = id
			}
			row[c] = uint16(id)
		}
		_, busy := sets[i][busyItem]
		d.trans = append(d.trans, row)
		d.accept = append(d.accept, acceptingRule(rules, sets[i]))
		d.busy = append(d.busy, busy)
	}
	return d, nil
}

// minimise merges states that behave identically and carry the same label.
// State 0 stays state 0. remap gives the new id of every old state.
func minimise(d *dfa) (out *dfa, remap []int) {
	n := len(d.trans)
	block := make([]int, n)
	count := 0
	labels := map[[2]int]int{}
	for s := 0; s < n; s++ {
		label := [2]int{int(d.accept[s]), 0}
		if d.busy[s] {
			label[1] = 1
		}
		id, ok := labels[label]
		if !ok {
			id = count
			count++
			labels[label] = id
		}
		block[s] = id
	}
	for {
		ids := map[string]int{}
		next := make([]int, n)
		buf := make([]byte, 4*(len(d.trans[0])+1))
		for s := 0; s < n; s++ {
			binary.LittleEndian.PutUint32(buf, uint32(block[s]))
			for c, t := range d.trans[s] {
				binary.LittleEndian.PutUint32(buf[4*(c+1):], uint32(block[t]))
			}
			id, ok := ids[string(buf)]
			if !ok {
				id = len(ids)
				ids[string(buf)] = id
			}
			next[s] = id
		}
		block = next
		if len(ids) == count {
			break
		}
		count = len(ids)
	}
	// Renumber so that the block of state 0 is 0 and the rest keep their order.
	newID := make([]int, count)
	for i := range newID {
		newID[i] = -1
	}
	nextID := 0
	for s := 0; s < n; s++ {
		if newID[block[s]] == -1 {
			newID[block[s]] = nextID
			nextID++
		}
	}
	out = &dfa{trans: make([][]uint16, count), accept: make([]uint8, count), busy: make([]bool, count)}
	remap = make([]int, n)
	for s := 0; s < n; s++ {
		id := newID[block[s]]
		remap[s] = id
		if out.trans[id] == nil {
			row := make([]uint16, len(d.trans[s]))
			for c, t := range d.trans[s] {
				row[c] = uint16(newID[block[t]])
			}
			out.trans[id] = row
			out.accept[id] = d.accept[s]
			out.busy[id] = d.busy[s]
		}
	}
	return out, remap
}

func isWordByte(b int) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

// separator is what must precede a rule that can begin with a word byte:
// a byte that is not a letter, digit, underscore or backslash, or a complete
// JSON escape. A line break inside a JSON string travels as the two bytes
// \ and n, so the escape as a whole has to count as the separator.
const separator = `(?:[^A-Za-z0-9_\\]|\\(?:[nrtbf"/\\]|u[0-9A-Fa-f]{4}))`

// plainSeparators are tried, in order, to find the stream-start state.
var plainSeparators = []int{'\n', ' ', 0, '\t', '"', ','}

func prepareRule(id int, rule Rule) (*compiledRule, error) {
	re, err := syntax.Parse(rule.Expr, syntax.Perl)
	if err != nil {
		return nil, err
	}
	bare, err := compileProg(re)
	if err != nil {
		return nil, err
	}
	r := &compiledRule{id: id, name: rule.Name, prog: bare, prefix: map[uint32]bool{}}

	// Which bytes can the rule begin with?
	probe := make([]*compiledRule, id+1)
	probe[id] = r
	first := itemSet{}
	addClosure(bare, id, first, uint32(bare.Start))
	for it := range first {
		if bare.Inst[it&0xffff].Op == syntax.InstMatch {
			return nil, fmt.Errorf("it matches the empty string")
		}
	}
	for b := 0; b < 256; b++ {
		if len(step(probe, first, byte(b))) == 0 {
			continue
		}
		r.startBytes[b] = true
		if isWordByte(b) {
			r.boundary = true
		}
	}
	if r.boundary {
		guarded, err := syntax.Parse(separator+"("+rule.Expr+")", syntax.Perl)
		if err != nil {
			return nil, err
		}
		if r.prog, err = compileProg(guarded); err != nil {
			return nil, err
		}
		r.prefix = prefixPositions(r.prog)
	}

	// Does the rule, alone, stay small when every candidate is followed?
	if _, err := buildMachine(probe, nil, nil, soloStateCap); err != nil {
		if !r.boundary {
			return nil, fmt.Errorf("it is too complex; simplify it")
		}
		r.first = true
		if _, err := buildMachine(probe, nil, nil, soloStateCap); err != nil {
			return nil, fmt.Errorf("it is too complex; simplify it")
		}
	}
	return r, nil
}

// buildMachine compiles the given rules (indexed by rule id, nil entries are
// skipped) into one machine over the given byte classes; without classes it
// works them out for these rules alone. It fails when the machine would be
// too large.
func buildMachine(rules []*compiledRule, cls *[256]uint8, reps []byte, rawLimit int) (*Machine, error) {
	if cls == nil {
		own, ownReps, err := byteClasses(rules)
		if err != nil {
			return nil, err
		}
		cls, reps = &own, ownReps
	}
	start := itemSet{}
	m := &Machine{}
	for _, r := range rules {
		if r != nil {
			addClosure(r.prog, r.id, start, uint32(r.prog.Start))
			m.Rules = append(m.Rules, r.id)
		}
	}
	raw, err := build(rules, start, reps, rawLimit)
	if err != nil {
		return nil, err
	}
	// The stream-start state is where a plain separator leads from state 0.
	initRaw := 0
	for _, b := range plainSeparators {
		plain := true
		for _, r := range rules {
			if r != nil && r.startBytes[b] {
				plain = false
			}
		}
		if plain {
			initRaw = int(raw.trans[0][cls[b]])
			break
		}
	}
	small, remap := minimise(raw)
	m.RawStates, m.NumStates = len(raw.trans), len(small.trans)
	if m.NumStates > machineStates {
		return nil, fmt.Errorf("%d states, the limit is %d", m.NumStates, machineStates)
	}
	// Renumber: idle states first (state 0 stays 0), then busy, then accepting.
	order := make([]int, 0, m.NumStates)
	for pass := 0; pass < 3; pass++ {
		for st := 0; st < m.NumStates; st++ {
			kind := 1
			if small.accept[st] != 0 {
				kind = 2
			} else if !small.busy[st] {
				kind = 0
			}
			if kind == pass {
				order = append(order, st)
			}
		}
		if pass == 0 {
			m.IdleBelow = uint32(len(order)) << stateShift
		}
		if pass == 1 {
			m.AcceptFrom = uint32(len(order)) << stateShift
		}
	}
	if int(m.AcceptFrom>>stateShift) == m.NumStates {
		m.AcceptFrom = noAccept
	}
	if order[0] != 0 {
		return nil, fmt.Errorf("internal error: the start state is not idle")
	}
	newID := make([]int, m.NumStates)
	for id, st := range order {
		newID[st] = id
	}
	m.Init = uint16(newID[remap[initRaw]] << stateShift)
	m.Fwd = make([]uint16, tableLen)
	m.RuleAt = make([]uint8, machineStates)
	for st, row := range small.trans {
		m.RuleAt[newID[st]] = small.accept[st]
		for c, next := range row {
			m.Fwd[newID[st]*numClasses+c] = uint16(newID[next] << stateShift)
		}
	}
	return m, nil
}

// emptyMachine stays idle on every byte.
func emptyMachine() Machine {
	return Machine{Fwd: make([]uint16, tableLen), RuleAt: make([]uint8, machineStates),
		IdleBelow: 1 << stateShift, AcceptFrom: noAccept}
}

// Compile builds the tables for a rule list.
func Compile(rules []Rule) (*Tables, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("no rules")
	}
	if len(rules) > maxRules {
		return nil, fmt.Errorf("%d rules, the limit is %d", len(rules), maxRules)
	}
	t := &Tables{}
	for m := range t.M {
		t.M[m] = emptyMachine()
	}

	// all[id] is rule id, ready to be placed.
	all := make([]*compiledRule, len(rules)+1)
	for i, rule := range rules {
		r, err := prepareRule(i+1, rule)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %v", rule.Name, err)
		}
		all[i+1] = r
		t.Boundary[i+1], t.First[i+1] = r.boundary, r.first
	}

	// One table of byte classes serves every machine.
	cls, reps, err := byteClasses(all)
	if err != nil {
		return nil, fmt.Errorf("the rules use %v between them; remove or simplify a rule", err)
	}
	t.Cls, t.NumCls = cls, len(reps)

	// Put each rule into the first machine that still has room for it.
	// groups[g] holds machine g's rules, indexed by rule id.
	var groups [][]*compiledRule
	for id := 1; id <= len(rules); id++ {
		placed := false
		for g := 0; g <= len(groups) && g < numMachines && !placed; g++ {
			trial := make([]*compiledRule, len(rules)+1)
			if g < len(groups) {
				copy(trial, groups[g])
			}
			trial[id] = all[id]
			m, err := buildMachine(trial, &cls, reps, rawStateCap)
			if err != nil {
				continue
			}
			if g == len(groups) {
				groups = append(groups, nil)
			}
			groups[g] = trial
			t.M[g] = *m
			placed = true
		}
		if !placed {
			return nil, fmt.Errorf("rule %s does not fit: the %d state machines are full; remove or simplify a rule", rules[id-1].Name, numMachines)
		}
	}
	t.Used = len(groups)
	return t, nil
}

// describe lists rule names for log lines.
func describe(rules []Rule) string {
	names := make([]string, len(rules))
	for i, r := range rules {
		names[i] = r.Name
	}
	return strings.Join(names, ", ")
}
