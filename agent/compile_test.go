package main

import (
	"bytes"
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The rule set shipped in the demo's ConfigMap.
var demoRules = []Rule{
	{"CreditCard", `[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{1,7}`},
	{"Email", `[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`},
	{"GoogleApiKey", `AIza[0-9A-Za-z_-]{35}`},
	{"PhoneNumber", `\+[0-9]{1,3}[ -]?[0-9]{2,4}[ -]?[0-9]{3,4}[ -]?[0-9]{3,4}`},
	{"PrivateKey", `-----BEGIN [A-Z ]*PRIVATE KEY-----`},
	{"Ssn", `[0-9]{3}-[0-9]{2}-[0-9]{4}`},
}

// Rules a user might add later; used to see how the tables grow.
var extraRules = []Rule{
	{"Jwt", `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`},
	{"Ipv4", `[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}`},
	{"Iban", `[A-Z]{2}[0-9]{2}[ ]?[A-Z0-9]{4}[ ]?[0-9]{4}[ ]?[0-9]{4}[ ]?[0-9]{4}[ ]?[0-9]{0,4}`},
	{"BearerToken", `Bearer [A-Za-z0-9._~+/-]{20,}`},
	{"MyNumber", `[0-9]{4} [0-9]{4} [0-9]{4}`},
	{"Passport", `[A-Z]{2}[0-9]{7}`},
}

var demoTables *Tables

func demo(t *testing.T) *Tables {
	t.Helper()
	if demoTables == nil {
		demoTables = mustCompile(t, demoRules)
	}
	return demoTables
}

func mustCompile(t *testing.T, rules []Rule) *Tables {
	t.Helper()
	tables, err := Compile(rules)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return tables
}

func report(t *testing.T, tables *Tables, rules []Rule) {
	t.Helper()
	for m := 0; m < tables.Used; m++ {
		var names []string
		for _, id := range tables.M[m].Rules {
			names = append(names, rules[id-1].Name)
		}
		t.Logf("machine %d: %d states (%d before merging), rules: %s",
			m, tables.M[m].NumStates, tables.M[m].RawStates, strings.Join(names, ", "))
	}
	t.Logf("%d byte classes", tables.NumCls)
}

func stars(n int) string { return strings.Repeat("*", n) }

// oracle returns the spans Go's own regexp engine finds for every rule, with
// the same "must begin after a separator" condition the tables use.
func oracle(tables *Tables, rules []Rule, in []byte) (spans [][2]int) {
	for i, r := range rules {
		if tables.Boundary[i+1] {
			re := regexp.MustCompile(`(?:^|` + separator + `)(` + r.Expr + `)`)
			for _, loc := range re.FindAllSubmatchIndex(in, -1) {
				spans = append(spans, [2]int{loc[2], loc[3]})
			}
			continue
		}
		for _, loc := range regexp.MustCompile(r.Expr).FindAllIndex(in, -1) {
			spans = append(spans, [2]int{loc[0], loc[1]})
		}
	}
	return spans
}

func TestCuratedCases(t *testing.T) {
	tables := demo(t)
	report(t, tables, demoRules)
	key := "AIza" + strings.Repeat("a1B2c3D", 5)
	cases := []struct{ name, in, want string }{
		{"card", `{"prompt": "My card number is 4111111111111111. Summarise my bill."}`,
			`{"prompt": "My card number is ` + stars(16) + `. Summarise my bill."}`},
		{"card with dashes", "pay with 4111-1111-1111-1111 today", "pay with " + stars(19) + " today"},
		{"card with spaces", "pay with 4111 1111 1111 1111 today", "pay with " + stars(19) + " today"},
		{"card after digit groups", "order 1234 5678 9012 4111111111111111 end", "order " + stars(31) + " end"},
		{"ssn", "SSN 123-45-6789, thanks", "SSN " + stars(11) + ", thanks"},
		{"email", "write to bob.smith+x@mail.example.co.uk please", "write to " + stars(30) + " please"},
		{"email then dot", "ask alice@example.com. Then stop", "ask " + stars(17) + ". Then stop"},
		{"phone", "call +81 3 1234 5678 now", "call +81 3 1234 5678 now"}, // group sizes do not fit the rule
		{"phone ok", "call +44 20 7946 0958 now", "call " + stars(16) + " now"},
		{"api key", "key=" + key + ";", "key=" + stars(39) + ";"},
		{"key with dashes", "k: AIza-_-_" + strings.Repeat("a-b", 10) + "Q end", "k: " + stars(39) + " end"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE", stars(31) + "\nMIIE"},
		{"two secrets", "a@b.io and 123-45-6789", stars(6) + " and " + stars(11)},
		{"glued to a word", "ref4111111111111111 id123-45-6789", "ref4111111111111111 id123-45-6789"},
		{"after punctuation", `card="4111111111111111",ssn:123-45-6789`, `card="` + stars(16) + `",ssn:` + stars(11)},
		{"nothing sensitive", "The year 2026 has 365 days; see section 4.2.1 or call 12345.",
			"The year 2026 has 365 days; see section 4.2.1 or call 12345."},
		{"at symbol alone", "meet @ noon, 3 @ a time", "meet @ noon, 3 @ a time"},
		// Inside a JSON string a line break travels as backslash + n. The
		// escape must survive, or the receiver can no longer parse the JSON.
		{"after a JSON line break", `{"prompt":"my card:\n4111111111111111\nmy mail:\tbob@example.com\n"}`,
			`{"prompt":"my card:\n` + stars(16) + `\nmy mail:\t` + stars(15) + `\n"}`},
		{"after a JSON quote", `{"prompt":"he said \"bob@example.com\" twice"}`,
			`{"prompt":"he said \"` + stars(15) + `\" twice"}`},
		// The mask starts where the candidate started, so text glued to the
		// front of a match by '-' or '.' is masked with it.
		{"glued by a dash", "see x-4111111111111111 now", "see " + stars(18) + " now"},
	}
	for _, c := range cases {
		got, sum := processSends(tables, [][]byte{[]byte(c.in)}, modeMask)
		if string(got) != c.want {
			t.Errorf("%s:\n   in: %s\n  got: %s\n want: %s", c.name, c.in, got, c.want)
		}
		if sum.straddled != 0 {
			t.Errorf("%s: straddled=%d in an unsplit stream", c.name, sum.straddled)
		}
	}
}

func TestModes(t *testing.T) {
	tables := demo(t)
	in := []byte("card 4111111111111111 end")
	got, sum := processSends(tables, [][]byte{in}, modeObserve)
	if !bytes.Equal(got, in) || sum.matches != 1 || sum.masked != 0 {
		t.Errorf("observe: got %q matches=%d masked=%d", got, sum.matches, sum.masked)
	}
	_, sum = processSends(tables, [][]byte{in}, modeDrop)
	if !sum.dropped {
		t.Errorf("drop: not dropped")
	}
	_, sum = processSends(tables, [][]byte{[]byte("nothing here")}, modeDrop)
	if sum.dropped {
		t.Errorf("drop: clean text was dropped")
	}
}

const splitText = `say: "My card number is 4111111111111111. Mail bob@example.com or call +44 20 7946 0958." ok`

// One send that the kernel holds in two buffers, cut at every position: the
// result must be exactly what an uncut message gives, with nothing straddled.
func TestOneSendCutEverywhere(t *testing.T) {
	tables := demo(t)
	in := []byte(splitText)
	whole, _ := processSends(tables, [][]byte{in}, modeMask)
	if n := strings.Count(string(whole), "*"); n != 16+15+16 {
		t.Fatalf("uncut message: %d bytes masked, want 47: %s", n, whole)
	}
	for cut := 1; cut < len(in); cut++ {
		got, sum := processPieces(tables, [][]byte{in[:cut], in[cut:]}, modeMask)
		if !bytes.Equal(got, whole) || sum.straddled != 0 {
			t.Errorf("cut %d: straddled=%d\n  got: %s\n want: %s", cut, sum.straddled, got, whole)
		}
		if sum.matches != 3 {
			t.Errorf("cut %d: matches=%d, want 3", cut, sum.matches)
		}
	}
	// Three buffers, the middle one a single byte.
	for cut := 1; cut < len(in)-1; cut++ {
		got, sum := processPieces(tables, [][]byte{in[:cut], in[cut : cut+1], in[cut+1:]}, modeMask)
		if !bytes.Equal(got, whole) || sum.straddled != 0 || sum.matches != 3 {
			t.Errorf("cuts %d,%d: straddled=%d matches=%d\n  got: %s", cut, cut+1, sum.straddled, sum.matches, got)
		}
	}
}

// Two separate sends, cut at every position. A cut outside every secret must
// give the same output as no cut. A cut inside a secret cannot un-send the
// first half, but the second half must be masked, the event must be counted,
// and drop mode must refuse the second send.
func TestTwoSendsCutEverywhere(t *testing.T) {
	tables := demo(t)
	in := []byte(splitText)
	whole, _ := processSends(tables, [][]byte{in}, modeMask)
	spans := oracle(tables, demoRules, in)
	if len(spans) != 3 {
		t.Fatalf("oracle found %d secrets, want 3", len(spans))
	}
	for cut := 1; cut < len(in); cut++ {
		got, sum := processSends(tables, [][]byte{in[:cut], in[cut:]}, modeMask)
		if len(got) != len(in) {
			t.Fatalf("cut %d: length %d, want %d", cut, len(got), len(in))
		}
		var hit *[2]int
		for i := range spans {
			if cut > spans[i][0] && cut < spans[i][1] {
				hit = &spans[i]
			}
		}
		if hit == nil {
			if !bytes.Equal(got, whole) || sum.straddled != 0 {
				t.Errorf("cut %d (outside any secret): straddled=%d\n  got: %s\n want: %s", cut, sum.straddled, got, whole)
			}
			continue
		}
		if sum.straddled == 0 {
			t.Errorf("cut %d (inside a secret): not counted as straddled", cut)
		}
		for p := cut; p < hit[1]; p++ {
			if got[p] != '*' {
				t.Errorf("cut %d: byte %d of the secret's second half not masked: %s", cut, p, got)
				break
			}
		}
		if _, dsum := processSends(tables, [][]byte{in[:cut], in[cut:]}, modeDrop); !dsum.dropped {
			t.Errorf("cut %d (inside a secret): not dropped in drop mode", cut)
		}
	}
}

// Whatever Go's own regexp engine finds for any rule must be fully masked,
// and text without any match must come out unchanged.
func TestRandomAgainstRegexp(t *testing.T) {
	tables := demo(t)
	secrets := []string{
		"4111111111111111", "4111-1111-1111-1111", "5500 0000 0000 0004", "123-45-6789",
		"bob@example.com", "a.b-c+d@x-y.example.org", "+44 20 7946 0958",
		"AIza" + strings.Repeat("Zz9_-x0", 5), "-----BEGIN PRIVATE KEY-----",
	}
	filler := []string{" ", "  ", ", ", ". ", "\n", "\": \"", "the", "bill", "2026", "42", "x-1", "@", "a@b", "+1", "--", "{", "}", "AIz", "BEGIN", "3.14", "id=7;", `\n`, `\"`, `\`}
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < 5000; round++ {
		var sb strings.Builder
		for n := rng.Intn(12) + 1; n > 0; n-- {
			if rng.Intn(3) == 0 {
				sb.WriteString(secrets[rng.Intn(len(secrets))])
			} else {
				sb.WriteString(filler[rng.Intn(len(filler))])
			}
		}
		in := []byte(sb.String())
		got, _ := processSends(tables, [][]byte{in}, modeMask)
		if len(got) != len(in) {
			t.Fatalf("length changed: %q -> %q", in, got)
		}
		spans := oracle(tables, demoRules, in)
		for _, loc := range spans {
			for p := loc[0]; p < loc[1]; p++ {
				if got[p] != '*' {
					t.Fatalf("match %q at %d not fully masked:\n   in: %q\n  got: %q", in[loc[0]:loc[1]], loc[0], in, got)
				}
			}
		}
		if len(spans) == 0 && !bytes.Equal(got, in) {
			t.Fatalf("clean input changed:\n   in: %q\n  got: %q", in, got)
		}
		// The same bytes as one send in random buffers must give the same result.
		var pieces [][]byte
		for rest := in; len(rest) > 0; {
			n := rng.Intn(len(rest)) + 1
			pieces = append(pieces, rest[:n])
			rest = rest[n:]
		}
		if cut, sum := processPieces(tables, pieces, modeMask); !bytes.Equal(cut, got) || sum.straddled != 0 {
			t.Fatalf("one send in %d buffers differs (straddled=%d):\n   in: %q\n  got: %q\n want: %q", len(pieces), sum.straddled, in, cut, got)
		}
	}
}

// Messages larger than one run, with secrets at the start, middle and end,
// and secrets placed across the run boundary and across buffer boundaries.
func TestLargeMessages(t *testing.T) {
	tables := demo(t)
	pad := func(n int) string { return strings.Repeat("lorem ipsum dolor sit amet ", n/27+1)[:n] }
	card := "4111111111111111"
	for _, size := range []int{1000, runMax - 8, runMax, runMax + 5, 100000, 1 << 20} {
		body := card + " " + pad(size/2) + " " + card + " " + pad(size/2) + " " + card
		got, sum := processSends(tables, [][]byte{[]byte(body)}, modeMask)
		if strings.Contains(string(got), "4111") || len(got) != len(body) {
			t.Errorf("size %d: a card number survived or the length changed", size)
		}
		if n := strings.Count(string(got), "*"); n != 3*16 || sum.matches != 3 || sum.straddled != 0 {
			t.Errorf("size %d: %d bytes masked, matches=%d straddled=%d", size, n, sum.matches, sum.straddled)
		}
	}
	// A card number across the run boundary of one large buffer.
	body := pad(runMax-9) + " " + card + " " + pad(100)
	got, sum := processSends(tables, [][]byte{[]byte(body)}, modeMask)
	if strings.Count(string(got), "*") != 16 || sum.matches != 1 || sum.straddled != 0 || sum.held == 0 {
		t.Errorf("card across the run boundary: matches=%d straddled=%d held=%d", sum.matches, sum.straddled, sum.held)
	}
	// 1 MiB as one send in 4 KiB buffers, a card number across every boundary.
	var pieces [][]byte
	var want int
	for len(pieces) < 256 {
		p := pad(4096-9) + " " + card[:8]
		if len(pieces) > 0 {
			p = card[8:] + " " + pad(4096-18) + " " + card[:8]
		}
		pieces = append(pieces, []byte(p))
		want++
	}
	pieces = append(pieces, []byte(card[8:]+" end"))
	got, sum = processPieces(tables, pieces, modeMask)
	if strings.ContainsAny(string(got), "0123456789") || sum.matches != want || sum.straddled != 0 {
		t.Errorf("cards across buffer boundaries: matches=%d want %d, straddled=%d", sum.matches, want, sum.straddled)
	}
	t.Logf("1 MiB in 4 KiB buffers: runs=%d held=%d pulled=%d matches=%d", sum.runs, sum.held, sum.pulled, sum.matches)
}

// Long tokens: fully masked inside one buffer whatever their length; when a
// token longer than the hold limit crosses a buffer boundary, its first part
// has already left and the event is counted.
func TestLongTokens(t *testing.T) {
	rules := []Rule{{"Token", `tok_[A-Za-z0-9]{20,}`}}
	tables := mustCompile(t, rules)
	token := "tok_" + strings.Repeat("Ab3", 2000)
	in := "x " + token + " y"
	got, sum := processSends(tables, [][]byte{[]byte(in)}, modeMask)
	if want := "x " + stars(len(token)) + " y"; string(got) != want || sum.straddled != 0 {
		t.Errorf("long token in one buffer: straddled=%d starts %q ends %q", sum.straddled, got[:20], got[len(got)-20:])
	}
	got, sum = processPieces(tables, [][]byte{[]byte(in[:5000]), []byte(in[5000:])}, modeMask)
	if sum.straddled != 1 || !strings.HasSuffix(string(got), stars(len(in)-5000-2)+" y") {
		t.Errorf("long token across buffers: straddled=%d", sum.straddled)
	}
	short := "x tok_" + strings.Repeat("Ab3", 1000) + " y"
	got, sum = processPieces(tables, [][]byte{[]byte(short[:2500]), []byte(short[2500:])}, modeMask)
	if want := "x " + stars(len(short)-4) + " y"; string(got) != want || sum.straddled != 0 {
		t.Errorf("3 KiB token across buffers: straddled=%d", sum.straddled)
	}
}

func TestRejectedRules(t *testing.T) {
	for _, expr := range []string{`\bfoo\b`, `^abc`, `a*`, `(`} {
		if _, err := Compile([]Rule{{"bad", expr}}); err == nil {
			t.Errorf("rule %q was accepted", expr)
		}
	}
}

// A rule that begins with an optional or repeated part must still be masked
// from its first byte.
func TestRepeatedStart(t *testing.T) {
	tables := mustCompile(t, []Rule{{"Odd", `a*bc`}, {"Opt", `x?yz[0-9]+`}})
	got, _ := processSends(tables, [][]byte{[]byte("1 aaabc 2 bc 3 xyz77 4 yz8 5 aab")}, modeMask)
	if want := "1 ***** 2 ** 3 ***** 4 *** 5 aab"; string(got) != want {
		t.Errorf("got %q want %q", got, want)
	}
}

// Records the known gap of a "first candidate wins" rule: a second candidate
// that begins inside a live first candidate is not followed.
func TestFirstCandidateWins(t *testing.T) {
	tables := demo(t)
	for id := 1; id <= len(demoRules); id++ {
		if want := demoRules[id-1].Name == "GoogleApiKey"; tables.First[id] != want {
			t.Errorf("%s: first-candidate-wins=%v, want %v", demoRules[id-1].Name, tables.First[id], want)
		}
	}
	key := "AIza" + strings.Repeat("a1B2c3D", 5)
	in := "x AIzaXXXX-" + key + " y"
	got, _ := processSends(tables, [][]byte{[]byte(in)}, modeMask)
	t.Logf("in:  %s", in)
	t.Logf("got: %s", got)
	if !strings.HasPrefix(string(got), "x "+stars(39)) {
		t.Errorf("the first candidate was not masked")
	}
}

// Reports how the tables grow as rules are added.
func TestGrowth(t *testing.T) {
	rules := append([]Rule(nil), demoRules...)
	for i := 0; i <= len(extraRules); i++ {
		if i > 0 {
			rules = append(rules, extraRules[i-1])
		}
		tables, err := Compile(rules)
		if err != nil {
			t.Logf("%2d rules: %v", len(rules), err)
			break
		}
		var sizes []string
		for m := 0; m < tables.Used; m++ {
			sizes = append(sizes, strings.Join([]string{itoa(len(tables.M[m].Rules)), " rules/", itoa(tables.M[m].NumStates), " states"}, ""))
		}
		t.Logf("%2d rules (last %s): %d byte classes; %s", len(rules), rules[len(rules)-1].Name, tables.NumCls, strings.Join(sizes, ", "))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

func BenchmarkScan(b *testing.B) {
	tables, err := Compile(demoRules)
	if err != nil {
		b.Fatal(err)
	}
	buf := []byte(strings.Repeat("lorem ipsum dolor sit amet ", 1214)[:32768])
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		var sum totals
		runOnce(tables, newConn(tables), buf, len(buf), modeMask, &sum)
	}
}

// The large layout: all six demo rules share one table, and the results are
// the same as with the small layout.
func TestLargeLayout(t *testing.T) {
	SetLayout(true)
	defer SetLayout(false)
	began := time.Now()
	large := mustCompile(t, demoRules)
	t.Logf("compiled in %s", time.Since(began).Round(time.Millisecond))
	report(t, large, demoRules)
	if large.Used != 1 {
		t.Errorf("the demo rules use %d tables in the large layout, want 1", large.Used)
	}
	SetLayout(false)
	small := mustCompile(t, demoRules)
	rng := rand.New(rand.NewSource(2))
	parts := []string{"4111 1111 1111 1111", "bob@example.com", "123-45-6789", "+44 20 7946 0958", "AIza" + strings.Repeat("Zz9_-x0", 5),
		"-----BEGIN PRIVATE KEY-----", " ", ", ", "the", "bill", "2026", "x-1", "@", "a@b", "--", "AIz", `\n`, `\"`, "id=7;"}
	for round := 0; round < 3000; round++ {
		var sb strings.Builder
		for n := rng.Intn(14) + 1; n > 0; n-- {
			sb.WriteString(parts[rng.Intn(len(parts))])
		}
		in := []byte(sb.String())
		SetLayout(false)
		want, _ := processSends(small, [][]byte{in}, modeMask)
		SetLayout(true)
		got, _ := processSends(large, [][]byte{in}, modeMask)
		if !bytes.Equal(got, want) {
			t.Fatalf("layouts disagree:\n   in: %q\nsmall: %q\nlarge: %q", in, want, got)
		}
	}
}
