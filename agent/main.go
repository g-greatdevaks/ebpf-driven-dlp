//go:build linux

// Node agent for the prompt guard. It loads the two eBPF programs into the
// kernel, attaches them, compiles the rules into lookup tables for the
// kernel program, reloads them when they change, and prints the counters
// until it is stopped. Without -pin, stopping it detaches everything again.
// With -pin, the guard stays attached in the kernel, and the next agent takes
// it over.
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// kernelTLSBuild selects the build of the kernel program for kernel TLS ports; set by -kernel-tls.
var kernelTLSBuild bool

// Must match "enum mode" in dlp.c.
var modes = map[string]uint32{"observe": 0, "mask": 1, "drop": 2}

// readyFile exists while the guard is attached. "dlp-agent -probe" checks it.
const readyFile = "/run/dlp-agent/ready"

// Must match "enum setting" in dlp.c.
const (
	settingMode     = uint32(0)
	settingRedirect = uint32(1)
	settingVersion  = uint32(2)
	settingPort     = uint32(3)
)

// Must match "enum stat" in dlp.c.
var statNames = []string{"enrolled", "runs", "no_data", "matches", "masked", "dropped", "redirected", "straddled", "bytes", "held", "pulled", "replayed"}

// Must match "enum rx_stat" in dlp.c. These counters exist only in the build
// for kernel TLS ports, which also guards what a socket receives.
var rxStatNames = []string{"rx_runs", "rx_not_ktls", "rx_split", "rx_control", "rx_records", "rx_bytes", "rx_unscanned", "rx_matches", "rx_masked", "rx_straddled", "rx_unmasked"}

// guard holds the kernel objects of whichever build of the program is loaded.
// The receive-side objects are nil except in the build for kernel TLS ports.
type guard struct {
	Config, Stats, Rules, RuleHits, SockHash *ebpf.Map
	GuardPrompt, EnrollSockets               *ebpf.Program
	RxStats                                  *ebpf.Map
	GuardReply                               *ebpf.Program
	close                                    func() error
}

// guardObjects are the kernel objects that every build of the program has.
type guardObjects struct {
	Config        *ebpf.Map     `ebpf:"config"`
	Stats         *ebpf.Map     `ebpf:"stats"`
	Rules         *ebpf.Map     `ebpf:"rules"`
	RuleHits      *ebpf.Map     `ebpf:"rule_hits"`
	SockHash      *ebpf.Map     `ebpf:"sock_hash"`
	ConnStates    *ebpf.Map     `ebpf:"conn_states"`
	GuardPrompt   *ebpf.Program `ebpf:"guard_prompt"`
	EnrollSockets *ebpf.Program `ebpf:"enroll_sockets"`
}

// rxObjects are the receive-side objects of the build for kernel TLS ports.
type rxObjects struct {
	RxStats    *ebpf.Map     `ebpf:"rx_stats"`
	RxStates   *ebpf.Map     `ebpf:"rx_states"`
	RxProgs    *ebpf.Map     `ebpf:"rx_progs"`
	GuardReply *ebpf.Program `ebpf:"guard_reply"`
	ScanReply  *ebpf.Program `ebpf:"scan_reply"`
}

// Names of the maps that stay in the kernel when the agent runs with -pin,
// and the name under which the attachment of enroll_sockets is kept.
var pinnedMaps = []string{"sock_hash", "config", "stats", "rules", "rule_hits", "conn_states"}

// The receive-side maps, kept as well when the build for kernel TLS ports runs
// with -pin. rx_progs must be among them: the kernel empties a program table
// that no process and no name refers to any more, and guard_reply could then
// no longer enter scan_reply while the agent is stopped.
var rxPinnedMaps = []string{"rx_stats", "rx_states", "rx_progs"}

const enrollPin = "enroll_link"

// loadGuard loads the build of the kernel program that matches the chosen
// table layout. Loading runs the kernel verifier on both of its programs.
// With a pin directory, the maps are created there under their names, or
// taken over if an earlier agent left them there.
func loadGuard(large bool, pinDir string) (*guard, error) {
	load := loadDlp
	if large {
		load = loadDlpLarge
	}
	if kernelTLSBuild {
		load = loadDlpTls
	}
	spec, err := load()
	if err != nil {
		return nil, err
	}
	var opts ebpf.CollectionOptions
	if pinDir != "" {
		kept := pinnedMaps
		if kernelTLSBuild {
			kept = append(append([]string{}, pinnedMaps...), rxPinnedMaps...)
		}
		for _, name := range kept {
			m := spec.Maps[name]
			if m == nil {
				return nil, fmt.Errorf("the program has no map %q", name)
			}
			m.Pinning = ebpf.PinByName
		}
		opts.Maps.PinPath = pinDir
	}
	var o guardObjects
	var rx rxObjects
	if kernelTLSBuild {
		// One load for both sides, so that they share the maps.
		var both struct {
			guardObjects
			rxObjects
		}
		if err := spec.LoadAndAssign(&both, &opts); err != nil {
			return nil, err
		}
		o, rx = both.guardObjects, both.rxObjects
		// guard_reply enters scan_reply through this table. With -pin the
		// table of an earlier agent is taken over, so the receive program
		// that sockets enrolled back then still run enters this agent's
		// scan_reply from here on.
		if err := rx.RxProgs.Put(uint32(0), rx.ScanReply); err != nil {
			return nil, fmt.Errorf("putting scan_reply in place: %w", err)
		}
	} else if err := spec.LoadAndAssign(&o, &opts); err != nil {
		return nil, err
	}
	closeAll := func() error {
		for _, m := range []*ebpf.Map{o.Config, o.Stats, o.Rules, o.RuleHits, o.SockHash, o.ConnStates} {
			m.Close()
		}
		if kernelTLSBuild {
			rx.RxStats.Close()
			rx.RxStates.Close()
			rx.RxProgs.Close()
			rx.GuardReply.Close()
			rx.ScanReply.Close()
		}
		o.GuardPrompt.Close()
		return o.EnrollSockets.Close()
	}
	return &guard{
		Config: o.Config, Stats: o.Stats, Rules: o.Rules, RuleHits: o.RuleHits, SockHash: o.SockHash,
		GuardPrompt: o.GuardPrompt, EnrollSockets: o.EnrollSockets,
		RxStats: rx.RxStats, GuardReply: rx.GuardReply,
		close: closeAll,
	}, nil
}

// otherGuardForPort looks through the programs loaded in the kernel for an
// enroll_sockets program whose settings name the given port, and describes
// the first one it finds. It only reads; "" means there is none.
func otherGuardForPort(port uint32) string {
	var id ebpf.ProgramID
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			return ""
		}
		id = next
		prog, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		info, err := prog.Info()
		prog.Close()
		if err != nil || info.Name != "enroll_sockets" {
			continue
		}
		mapIDs, _ := info.MapIDs()
		for _, mapID := range mapIDs {
			m, err := ebpf.NewMapFromID(mapID)
			if err != nil {
				continue
			}
			var guarded uint32
			mi, err := m.Info()
			found := err == nil && mi.Name == "config" && m.Lookup(settingPort, &guarded) == nil && guarded == port
			m.Close()
			if found {
				return fmt.Sprintf("program %d", id)
			}
		}
	}
}

// onBpffs reports whether dir is on a BPF file system, the only place where
// kernel objects can be kept under a name.
func onBpffs(dir string) bool {
	var st unix.Statfs_t
	return unix.Statfs(dir, &st) == nil && st.Type == unix.BPF_FS_MAGIC
}

// removePins takes away what -pin left in dir: the attachment that enrols
// sockets, then the names of the maps. New connections are no longer guarded
// after this.
func removePins(dir string) {
	if l, err := link.LoadPinnedLink(filepath.Join(dir, enrollPin), nil); err == nil {
		l.Unpin()
		l.Close()
	}
	os.Remove(filepath.Join(dir, enrollPin))
	for _, name := range pinnedMaps {
		os.Remove(filepath.Join(dir, name))
	}
	for _, name := range rxPinnedMaps { // only there if the build for kernel TLS ports left them
		os.Remove(filepath.Join(dir, name))
	}
	os.Remove(dir)
}

// marshalTables lays the compiled tables out byte for byte as "struct
// rule_tables" in dlp.c: for every machine its table, its rule numbers, its
// start entry and its two thresholds; then the byte classes and the number of
// machines in use. Numbers are little-endian, as on every machine the agent
// is built for.
func marshalTables(t *Tables) []byte {
	perMachine := tableLen*2 + machineStates + 4 + 8
	buf := make([]byte, numMachines*perMachine+256+4)
	for m := range t.M {
		o := m * perMachine
		for i, entry := range t.M[m].Fwd {
			binary.LittleEndian.PutUint16(buf[o+2*i:], entry)
		}
		o += tableLen * 2
		copy(buf[o:], t.M[m].RuleAt)
		o += machineStates
		binary.LittleEndian.PutUint16(buf[o:], t.M[m].Init)
		binary.LittleEndian.PutUint32(buf[o+4:], t.M[m].IdleBelow)
		binary.LittleEndian.PutUint32(buf[o+8:], t.M[m].AcceptFrom)
	}
	o := numMachines * perMachine
	copy(buf[o:], t.Cls[:])
	binary.LittleEndian.PutUint32(buf[o+256:], uint32(t.Used))
	return buf
}

func main() {
	cgroupPath := flag.String("cgroup", "/sys/fs/cgroup", "cgroup v2 directory whose sockets are enrolled")
	modeName := flag.String("mode", "observe", "what to do with a match: observe, mask or drop")
	redirect := flag.Bool("redirect", false, "hand messages straight to the peer socket when both ends are on this node")
	rulesDir := flag.String("rules", "/etc/dlp/rules", "directory with one file per rule: the file name is the rule name, the content is a regular expression")
	rulesConfigMap := flag.String("rules-configmap", "", "read the rules from this ConfigMap, given as namespace/name, through the Kubernetes API instead of from the -rules directory; a change then takes effect at once")
	port := flag.Uint("port", 8080, "TCP port to guard: connections to or from this port are inspected; two agents on one node must guard different ports")
	tablesName := flag.String("tables", "small", "table layout: small (tables of 2,048 states, less kernel memory) or large (tables of 8,192 states, so more rules share one table and the scan does fewer lookups per byte)")
	checkRules := flag.Bool("check-rules", false, "compile the rules, print the result, then exit without touching the kernel")
	verifyOnly := flag.Bool("verify-only", false, "load the programs into the kernel, then exit without attaching")
	probe := flag.Bool("probe", false, "exit with status 0 if an agent in this container has attached the guard, 1 if not; for a Kubernetes readiness probe")
	timing := flag.Bool("stats", false, "also print how often guard_prompt ran and its average run time; turns on kernel BPF statistics while the agent runs")
	kernelTLS := flag.Bool("kernel-tls", false, "load the build of the kernel program for a port whose connections use kernel TLS (for example 443 with a client that switches kernel TLS on): it passes messages on instead of redirecting them to their own socket, because the kernel only encrypts passed messages, and it also guards what a socket receives: a reply that the kernel decrypts is checked against the same rules and matches are overwritten before the application reads it (in mask and drop mode; sockets that do not use kernel TLS for receiving are left alone); run a separate agent for such a port; small table layout only")
	kernelTLSReceive := flag.Bool("kernel-tls-receive", false, "with -kernel-tls: also guard what sockets receive. Switch this off for a port whose clients use kernel TLS with TLS 1.2, or whose servers send data before the client has finished the handshake: what a socket has received but the application has not yet read at the moment the application switches kernel TLS on for receiving is then lost to the kernel's TLS layer, and the connection fails. A guard kept with -pin by an agent that had the receive side on keeps it until -unpin")
	pinFlag := flag.String("pin", "", "keep the guard in the kernel when the agent stops: its maps and its attachment are kept under this directory, which must be on a BPF file system (for example /sys/fs/bpf/dlp-8080), and the next agent started with the same -pin takes them over, so that connections opened in between are guarded too; empty means detach when the agent stops")
	unpin := flag.Bool("unpin", false, "remove the guard that an earlier agent left under -pin, then exit")
	metricsAddr := flag.String("metrics", "", "serve the counters as plain text over HTTP at this address, for example :9100; empty means do not serve them")
	flag.Parse()

	mode, ok := modes[*modeName]
	if !ok {
		log.Fatalf("unknown mode %q: use observe, mask or drop", *modeName)
	}

	if *probe {
		if _, err := os.Stat(readyFile); err != nil {
			os.Exit(1)
		}
		return
	}

	if *tablesName != "small" && *tablesName != "large" {
		log.Fatalf("unknown table layout %q: use small or large", *tablesName)
	}
	SetLayout(*tablesName == "large")
	if *kernelTLS && *tablesName == "large" {
		log.Fatal("-kernel-tls exists for the small table layout only")
	}
	kernelTLSBuild = *kernelTLS

	if *checkRules {
		rules, _, err := readRules(*rulesDir)
		if err != nil {
			log.Fatalf("reading rules: %v", err)
		}
		tables, err := Compile(rules)
		if err != nil {
			log.Fatalf("compiling rules: %v", err)
		}
		log.Print(summary(rules, tables))
		return
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("removing memlock limit: %v", err)
	}

	if *unpin {
		if *pinFlag == "" {
			log.Fatal("-unpin needs -pin with the directory to clear")
		}
		removePins(*pinFlag)
		log.Printf("removed the guard kept under %s; new connections are not guarded any more", *pinFlag)
		return
	}
	pin := *pinFlag
	if pin != "" {
		if err := os.MkdirAll(pin, 0o700); err != nil || !onBpffs(pin) {
			log.Printf("WARNING: %s is not on a BPF file system (mount one with: mount -t bpf bpf /sys/fs/bpf); running without -pin, so the guard is detached when this agent stops", pin)
			pin = ""
		}
	}

	// Before loading anything: if this agent has nothing to take over, no
	// other guard may be enrolling sockets for the same port. If one is,
	// starting a second one would leave the first in charge of the traffic
	// while this agent's rules and counters go unused. That happens when a
	// second BPF file system is mounted over the one that holds the kept guard.
	if _, err := os.Stat(filepath.Join(pin, enrollPin)); pin == "" || err != nil {
		if other := otherGuardForPort(uint32(*port)); other != "" {
			log.Fatalf("not starting: a guard for port %d is already attached in the kernel (%s), but this agent has nothing kept to take over (-pin=%q). "+
				"Either another agent guards this port, or a second BPF file system was mounted over the one that holds the kept guard. "+
				"To recover: stop the agents, unmount every BPF file system at the pin location (or run the other agent's -unpin), mount it once, and start the agents again.", *port, other, *pinFlag)
		}
	}

	// Loading runs the kernel verifier on both programs.
	objs, err := loadGuard(*tablesName == "large", pin)
	if err != nil && pin != "" && errors.Is(err, ebpf.ErrMapIncompatible) {
		log.Printf("WARNING: the guard kept under %s does not fit this agent (%v); removing it and starting fresh, so connections that are open now are not guarded any more", pin, err)
		removePins(pin)
		if err := os.MkdirAll(pin, 0o700); err != nil {
			log.Fatalf("creating %s: %v", pin, err)
		}
		objs, err = loadGuard(*tablesName == "large", pin)
	}
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			log.Fatalf("the verifier rejected a program:\n%+v", verr)
		}
		log.Fatalf("loading eBPF objects: %v", err)
	}
	defer objs.close()
	if objs.GuardReply != nil {
		log.Printf("loaded and verified: enroll_sockets (sockops), guard_prompt (sk_msg), guard_reply and scan_reply (sk_skb stream verdict)")
	} else {
		log.Printf("loaded and verified: enroll_sockets (sockops), guard_prompt (sk_msg)")
	}

	if objs.GuardReply != nil && !*kernelTLSReceive {
		// Loaded and verified, but not attached and not reported.
		objs.RxStats, objs.GuardReply = nil, nil
		log.Printf("receive side: off (-kernel-tls-receive=false)")
	}

	if *verifyOnly {
		return
	}

	if *timing {
		// Kernel-wide switch; it is turned off again when the agent exits.
		stats, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME))
		if err != nil {
			log.Fatalf("enabling BPF statistics: %v", err)
		}
		defer stats.Close()
	}

	if err := objs.Config.Put(settingMode, mode); err != nil {
		log.Fatalf("setting mode: %v", err)
	}
	var redirectSetting uint32
	if *redirect {
		redirectSetting = 1
	}
	if err := objs.Config.Put(settingRedirect, redirectSetting); err != nil {
		log.Fatalf("setting redirect: %v", err)
	}
	if *port == 0 || *port > 65535 {
		log.Fatalf("port %d is not a TCP port", *port)
	}
	if err := objs.Config.Put(settingPort, uint32(*port)); err != nil {
		log.Fatalf("setting port: %v", err)
	}

	// Load the rules before anything is attached, so that no message passes
	// unchecked at start-up.
	loader := &ruleLoader{objs: objs, source: func() ([]Rule, string, error) { return readRules(*rulesDir) }}
	if pin != "" {
		// When the tables of an earlier agent are in use, continue from their
		// version, so that the first load goes into the slot the kernel is not using.
		var current uint32
		if err := objs.Config.Lookup(settingVersion, &current); err == nil {
			loader.version = current
		}
	}
	var rulesChanged <-chan struct{} // stays nil, and so never fires, when the rules come from files
	rulesFrom := *rulesDir
	if *rulesConfigMap != "" {
		watch, err := newRuleWatch(*rulesConfigMap)
		if err != nil {
			log.Fatalf("rules: %v", err)
		}
		go watch.run()
		<-watch.changed // do not attach, and so do not report ready, before the rules have been read once
		loader.source, rulesChanged, rulesFrom = watch.rules, watch.changed, "configmap "+*rulesConfigMap
	}
	loader.poll()

	// Attach the message program to the sockhash first, so that every socket
	// enrolled afterwards inherits it.
	msgAttach := link.RawAttachProgramOptions{
		Target:  objs.SockHash.FD(),
		Program: objs.GuardPrompt,
		Attach:  ebpf.AttachSkMsgVerdict,
	}
	if err := link.RawAttachProgram(msgAttach); err != nil {
		log.Fatalf("attaching guard_prompt to the sockhash: %v", err)
	}
	if pin == "" {
		defer link.RawDetachProgram(link.RawDetachProgramOptions(msgAttach))
	}

	// The build for kernel TLS ports also guards what an enrolled socket
	// receives: guard_reply goes on the same sockhash, without a stream parser
	// program next to it (see dlp.c for why).
	if objs.GuardReply != nil {
		rxAttach := link.RawAttachProgramOptions{
			Target:  objs.SockHash.FD(),
			Program: objs.GuardReply,
			Attach:  ebpf.AttachSkSKBStreamVerdict,
		}
		if err := link.RawAttachProgram(rxAttach); err != nil {
			log.Fatalf("attaching guard_reply to the sockhash: %v", err)
		}
		if pin == "" {
			defer link.RawDetachProgram(link.RawDetachProgramOptions(rxAttach))
		}
	}

	// Then start enrolling sockets of this cgroup and everything below it.
	// With -pin, an attachment that an earlier agent left is taken over: its
	// program is swapped for this agent's in one step, without a moment in
	// which no program is attached.
	var enroll link.Link
	how := "Ctrl-C to detach and exit"
	if pin != "" {
		how = "kept under " + pin + " when the agent stops"
		if kept, err := link.LoadPinnedLink(filepath.Join(pin, enrollPin), nil); err == nil {
			if err := kept.Update(objs.EnrollSockets); err != nil {
				log.Fatalf("taking over the attachment kept under %s: %v", pin, err)
			}
			enroll, how = kept, "took over the guard kept under "+pin
		}
	}
	if enroll == nil {
		enroll, err = link.AttachCgroup(link.CgroupOptions{
			Path:    *cgroupPath,
			Program: objs.EnrollSockets,
			Attach:  ebpf.AttachCGroupSockOps,
		})
		if err != nil {
			log.Fatalf("attaching enroll_sockets to cgroup %s: %v", *cgroupPath, err)
		}
		if pin != "" {
			if err := enroll.Pin(filepath.Join(pin, enrollPin)); err != nil {
				log.Fatalf("keeping the attachment under %s: %v", pin, err)
			}
		}
	}
	defer enroll.Close()

	log.Printf("attached: mode=%s redirect=%t tables=%s port=%d cgroup=%s rules=%s (%s)", *modeName, *redirect, *tablesName, *port, *cgroupPath, rulesFrom, how)

	// Tell the readiness probe that sockets are being enrolled from now on.
	if err := os.MkdirAll(filepath.Dir(readyFile), 0o755); err == nil {
		err = os.WriteFile(readyFile, nil, 0o644)
		defer os.Remove(readyFile)
		if err != nil {
			log.Printf("cannot write %s: %v; the readiness probe will fail", readyFile, err)
		}
	}

	if *metricsAddr != "" {
		go serveMetrics(*metricsAddr, objs, *timing)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	last := ""
	for {
		loader.poll()
		line := readStats(objs.Stats, statNames)
		if objs.RxStats != nil {
			line += " " + readStats(objs.RxStats, rxStatNames)
		}
		line += loader.hits()
		if *timing {
			line += guardTiming(objs.GuardPrompt)
		}
		if line != last {
			log.Print(line)
			last = line
		}
		select {
		case <-stop:
			if pin != "" {
				log.Printf("stopping; the guard stays attached, kept under %s", pin)
			} else {
				log.Print("detaching")
			}
			return
		case <-rulesChanged:
		case <-tick.C:
		}
	}
}

// ruleLoader keeps the kernel's rule tables in step with the rule files.
type ruleLoader struct {
	source  func() (rules []Rule, seen string, err error) // where the rules come from
	objs    *guard
	seen    string   // what the rule files looked like at the last attempt
	names   []string // names of the loaded rules; index = rule id - 1
	version uint32   // version of the loaded tables; 0 = none
}

// readRules reads one rule per file. Files whose names begin with a dot are
// skipped: a mounted ConfigMap keeps its bookkeeping in such entries.
func readRules(dir string) (rules []Rule, seen string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", err
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		info, err := os.Stat(path) // follows the ConfigMap's symbolic links
		if err != nil || info.IsDir() {
			continue
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, "", err
		}
		if expr := strings.TrimSpace(string(content)); expr != "" {
			rules = append(rules, Rule{Name: e.Name(), Expr: expr})
		}
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Name < rules[j].Name })
	return rules, signature(rules), nil
}

// signature is a text that changes exactly when the rule list does.
func signature(rules []Rule) string {
	var sb strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&sb, "%q=%q\n", r.Name, r.Expr)
	}
	return sb.String()
}

// poll loads the rule files if they changed since the last attempt. When the
// new rules cannot be used, the rules already in the kernel stay in force.
func (l *ruleLoader) poll() {
	rules, seen, err := l.source()
	if err != nil {
		seen = "error: " + err.Error()
	}
	if seen == l.seen {
		return
	}
	l.seen = seen
	if err != nil {
		log.Printf("rules: cannot read them: %v; keeping %d loaded rules", err, len(l.names))
		return
	}
	began := time.Now()
	tables, err := Compile(rules)
	if err != nil {
		log.Printf("rules: rejected: %v; keeping %d loaded rules", err, len(l.names))
		return
	}

	// Write the new tables into the slot the kernel is not using, then
	// switch over by publishing the new version. Versions fit in 16 bits,
	// are never 0, and alternate between odd and even.
	version := l.version + 1
	if version > 0xffff {
		version = 2 // 0xffff is odd, so the next slot is the even one
	}
	if err := l.objs.Rules.Put(version&1, marshalTables(tables)); err != nil {
		log.Printf("rules: writing tables: %v; keeping %d loaded rules", err, len(l.names))
		return
	}
	if err := l.objs.Config.Put(settingVersion, version); err != nil {
		log.Printf("rules: publishing version: %v; keeping %d loaded rules", err, len(l.names))
		return
	}
	for id := uint32(0); id <= maxRules; id++ { // rule ids have changed meaning
		l.objs.RuleHits.Put(id, uint64(0))
	}
	l.version = version
	l.names = l.names[:0]
	for _, r := range rules {
		l.names = append(l.names, r.Name)
	}
	log.Printf("rules: loaded version %d in %s: %s", version, time.Since(began).Round(time.Millisecond), summary(rules, tables))

	// Compiling needs far more memory than running. Hand it back to the
	// system now instead of keeping it for the next compile.
	tables = nil
	debug.FreeOSMemory()
}

// summary describes a compiled rule set in one line.
func summary(rules []Rule, tables *Tables) string {
	var machines, first []string
	for m := 0; m < tables.Used; m++ {
		machines = append(machines, fmt.Sprintf("%d rules/%d states", len(tables.M[m].Rules), tables.M[m].NumStates))
	}
	for i, r := range rules {
		if tables.First[i+1] {
			first = append(first, r.Name)
		}
	}
	s := fmt.Sprintf("%d rules [%s]; state machines: %s; %d byte classes", len(rules), describe(rules), strings.Join(machines, ", "), tables.NumCls)
	if len(first) > 0 {
		s += "; first candidate wins: " + strings.Join(first, ", ")
	}
	return s
}

// hits reports how often each rule matched.
func (l *ruleLoader) hits() string {
	var parts []string
	for i, name := range l.names {
		var value uint64
		if err := l.objs.RuleHits.Lookup(uint32(i+1), &value); err == nil && value > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", name, value))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " hits: " + strings.Join(parts, " ")
}

func readStats(m *ebpf.Map, names []string) string {
	parts := make([]string, 0, len(names))
	for i, name := range names {
		var value uint64
		if err := m.Lookup(uint32(i), &value); err != nil {
			return fmt.Sprintf("reading stats: %v", err)
		}
		parts = append(parts, fmt.Sprintf("%s=%d", name, value))
	}
	return strings.Join(parts, " ")
}

// guardTiming reports how many times guard_prompt ran and its average run time.
func guardTiming(p *ebpf.Program) string {
	stats, err := p.Stats()
	if err != nil {
		return fmt.Sprintf(" guard_stats_error=%q", err.Error())
	}
	if stats.RunCount == 0 {
		return " guard_runs=0"
	}
	return fmt.Sprintf(" guard_runs=%d guard_avg_ns=%d", stats.RunCount, stats.Runtime.Nanoseconds()/int64(stats.RunCount))
}

// serveMetrics answers every HTTP request with the counters, one "name value"
// per line. They are read from the kernel at the moment of the request, so a
// caller can read them before and after a piece of work and subtract.
// dlp_guard_run_ns is the time the kernel spent inside guard_prompt; it is
// only present when the agent runs with -stats.
func serveMetrics(addr string, objs *guard, timing bool) {
	handler := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for i, name := range statNames {
			var value uint64
			if err := objs.Stats.Lookup(uint32(i), &value); err == nil {
				fmt.Fprintf(w, "dlp_%s %d\n", name, value)
			}
		}
		if objs.RxStats != nil {
			for i, name := range rxStatNames {
				var value uint64
				if err := objs.RxStats.Lookup(uint32(i), &value); err == nil {
					fmt.Fprintf(w, "dlp_%s %d\n", name, value)
				}
			}
		}
		if timing {
			if stats, err := objs.GuardPrompt.Stats(); err == nil {
				fmt.Fprintf(w, "dlp_guard_runs %d\ndlp_guard_run_ns %d\n", stats.RunCount, stats.Runtime.Nanoseconds())
			}
		}
	}
	server := &http.Server{Addr: addr, Handler: http.HandlerFunc(handler), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("serving counters on %s", addr)
	if err := server.ListenAndServe(); err != nil {
		log.Printf("counters are not served: %v", err)
	}
}
