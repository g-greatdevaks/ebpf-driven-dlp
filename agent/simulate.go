package main

// Reference implementation, in Go, of what guard_prompt does in the kernel.
// The kernel code in dlp.c follows the same steps (it works through a buffer in
// blocks of 16 bytes, so one of its runs may stop up to 15 bytes earlier than a
// run here; the result is the same). Keeping a Go twin
// lets the matching logic be tested without loading anything into a kernel.

const (
	runMax    = 32768 // must match RUN_MAX in dlp.c: bytes scanned per run
	holdMax   = 4096  // must match HOLD_MAX in dlp.c: longest tail that is held back
	pullAhead = 4096  // must match PULL_AHEAD in dlp.c: bytes joined to a held tail
	maxRanges = 8     // must match MAX_RANGES in dlp.c: masked ranges per run

	modeObserve = 0
	modeMask    = 1
	modeDrop    = 2
)

// connState is what the guard remembers about a socket between runs.
type connState struct {
	st      [numMachines]uint16 // state of every machine after the last byte seen
	pending bool                // a match was still open when the last run ended
	rule    uint8               // rule of that open match
}

func newConn(t *Tables) *connState {
	cs := &connState{}
	for m := range t.M {
		cs.st[m] = t.M[m].Init
	}
	return cs
}

// totals is what the guard counts.
type totals struct {
	runs      int  // guard runs
	matches   int  // matches found
	masked    int  // matches overwritten
	straddled int  // matches whose candidate began in an earlier piece
	held      int  // runs that held back a tail to join it with the next piece
	pulled    int  // runs that joined a held tail with the bytes after it
	dropped   bool // a message was refused
}

func allIdle(t *Tables, st [numMachines]uint16) bool {
	for m := range t.M {
		if uint32(st[m]) >= t.M[m].IdleBelow {
			return false
		}
	}
	return true
}

// runOnce mirrors one invocation of guard_prompt. buf holds the directly
// readable bytes; total is the size of the whole message from buf[0] on. It
// returns how many bytes of buf the verdict applies to. In mask mode it
// overwrites matches in buf.
func runOnce(t *Tables, cs *connState, buf []byte, total int, mode int, sum *totals) (processed int) {
	st := cs.st
	idleSt := st
	pending, rule := cs.pending, cs.rule
	lastIdle := 0 // first byte after the last idle state; -1: no idle state yet in this run
	if !allIdle(t, st) {
		lastIdle = -1
	}
	lastEnd, start, straddles := -1, 0, false // the match that is open in this run
	ranges := 0

	flush := func() {
		ranges++
		sum.matches++
		if straddles {
			sum.straddled++
		}
		switch mode {
		case modeMask:
			for p := start; p <= lastEnd; p++ {
				buf[p] = '*'
			}
			sum.masked++
		case modeDrop:
			sum.dropped = true
		}
	}

	sum.runs++
	n := len(buf)
	if n > runMax {
		n = runMax
	}
	for i := 0; i < n; i++ {
		accepting, idle := false, true
		var first uint8
		for m := 0; m < numMachines; m++ {
			mm := &t.M[m]
			st[m] = mm.Fwd[int(st[m])<<rowShift+int(t.Cls[buf[i]])]
			if uint32(st[m]) >= mm.AcceptFrom {
				if !accepting {
					first = mm.RuleAt[st[m]>>stateShift]
				}
				accepting = true
			}
			if uint32(st[m]) >= mm.IdleBelow {
				idle = false
			}
		}
		processed = i + 1
		if accepting { // some rule matches up to here
			if lastEnd < 0 {
				if lastIdle < 0 {
					start, straddles = 0, true
				} else {
					start, straddles = lastIdle, false
				}
				if !pending {
					rule = first
				}
			}
			pending = true
			lastEnd = i
		} else if idle { // nothing is in progress
			if lastEnd >= 0 {
				flush()
				if sum.dropped {
					return processed
				}
			}
			pending = false
			lastEnd = -1
			lastIdle = i + 1
			idleSt = st
			if ranges >= maxRanges { // the rest waits for the next run
				break
			}
		}
	}

	// More of this message follows and a candidate is in progress: stop at
	// the last idle point, so that the next run sees the candidate whole.
	if processed < total && lastIdle > 0 && lastIdle < processed && processed-lastIdle <= holdMax {
		sum.held++
		cs.st, cs.pending = idleSt, false
		return lastIdle
	}
	if lastEnd >= 0 {
		flush()
	}
	cs.st, cs.pending, cs.rule = st, pending, rule
	return processed
}

// processMessage feeds one message, given as the pieces the kernel holds it
// in, through the guard and returns what would reach the receiver.
func processMessage(t *Tables, cs *connState, pieces [][]byte, mode int, sum *totals) (out []byte) {
	var queue [][]byte
	total := 0
	for _, p := range pieces {
		if len(p) > 0 {
			queue = append(queue, append([]byte(nil), p...))
			total += len(p)
		}
	}
	for len(queue) > 0 {
		window := queue[0]
		// A short first piece with more behind it is a held tail: join it
		// with what follows, as bpf_msg_pull_data does.
		if len(window) <= holdMax && total > len(window) {
			want := len(window) + pullAhead
			if want > total {
				want = total
			}
			for len(queue[0]) < want {
				queue[0] = append(queue[0], queue[1]...)
				queue = append(queue[:1], queue[2:]...)
			}
			window = queue[0][:want]
			sum.pulled++
		}
		n := runOnce(t, cs, window, total, mode, sum)
		if sum.dropped {
			return out
		}
		out = append(out, queue[0][:n]...)
		queue[0] = queue[0][n:]
		total -= n
		if len(queue[0]) == 0 {
			queue = queue[1:]
		}
	}
	return out
}

// processSends treats every piece as a separate send() on one connection.
func processSends(t *Tables, sends [][]byte, mode int) (out []byte, sum totals) {
	cs := newConn(t)
	for _, s := range sends {
		out = append(out, processMessage(t, cs, [][]byte{s}, mode, &sum)...)
		if sum.dropped {
			break
		}
	}
	return out, sum
}

// processPieces treats the pieces as one send() that the kernel holds in
// several buffers.
func processPieces(t *Tables, pieces [][]byte, mode int) (out []byte, sum totals) {
	out = processMessage(t, newConn(t), pieces, mode, &sum)
	return out, sum
}
