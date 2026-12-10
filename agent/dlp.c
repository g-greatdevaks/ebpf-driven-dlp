//go:build ignore

// Kernel side of the prompt guard.
//
//   enroll_sockets (sockops): adds TCP sockets of the guarded port to a sockhash.
//
//   guard_prompt   (sk_msg):  runs on every sendmsg() of an enrolled socket.
//                             It walks the bytes through rule tables that the
//                             node agent compiled from the rule files and,
//                             depending on the mode, counts matches, masks
//                             them in place or refuses the message.
//
// How a whole message is covered. Each run sees one directly readable piece
// of the message. The guard scans that piece, tells the kernel to apply the
// verdict to exactly the scanned bytes, and the kernel runs the guard again on
// what is left. If a possible match is still in progress at the end of a
// piece, the guard stops at the last point where nothing was in progress, and
// on the next run joins the bytes it held back with the bytes behind them, so
// that the match is seen whole. What the scanner was in the middle of is also
// remembered per socket, so a match that continues in the next sendmsg() is
// still found; in that case the first part has already left and only the
// rest can be masked.
//
// The matching logic mirrors simulate.go step for step.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET     2
#define AF_INET6    10

#define MACHINES    4     /* must match numMachines in compile.go */
/* Two builds of this file exist, one per table layout; see SetLayout in
 * compile.go. An entry of a table is a state number shifted left by
 * STATE_SHIFT; an entry shifted left by ROW_SHIFT is where that state's row
 * begins. */
#ifdef LARGE_TABLES
#define STATES      8192  /* states per machine; power of two */
#define STATE_SHIFT 3
#define ROW_SHIFT   3
#else
#define STATES      2048
#define STATE_SHIFT 5
#define ROW_SHIFT   1
#endif
#define NCLS        64    /* must match numClasses in compile.go; power of two */
#define NCLS_SHIFT  6
#define MAX_RULES   31    /* must match maxRules in compile.go; also used as a bit mask */
#define NEXT_LEN    (STATES * NCLS + 256) /* must match tableLen in compile.go */
#define RUN_MAX     32768 /* bytes scanned per run; power of two */
#define HOLD_MAX    4096  /* longest tail that is held back for the next run */
#define PULL_AHEAD  4096  /* bytes joined to a held tail */
#define MAX_RANGES  8     /* masked ranges per run; power of two */
#define BLOCK       16    /* bytes scanned between two loop bookkeeping steps */

enum mode {
	MODE_OBSERVE = 0, /* count matches, change nothing */
	MODE_MASK    = 1, /* overwrite matches with '*' */
	MODE_DROP    = 2, /* refuse a message that contains a match */
};

enum setting {
	SETTING_MODE     = 0, /* one of enum mode */
	SETTING_REDIRECT = 1, /* 1 = hand messages to a same-node peer socket */
	SETTING_VERSION  = 2, /* rule tables version; 0 = none loaded; low bit = slot */
	SETTING_PORT     = 3, /* only sockets talking to this TCP port are enrolled */
	SETTING_MAX      = 4,
};

enum stat {
	STAT_ENROLLED   = 0,  /* sockets added to the sockhash */
	STAT_RUNS       = 1,  /* guard runs */
	STAT_NO_DATA    = 2,  /* runs whose bytes could not be read */
	STAT_MATCHES    = 3,  /* matches found */
	STAT_MASKED     = 4,  /* matches overwritten */
	STAT_DROPPED    = 5,  /* messages refused */
	STAT_REDIRECTED = 6,  /* runs handed straight to the peer socket */
	STAT_STRADDLED  = 7,  /* matches that began in an earlier piece */
	STAT_BYTES      = 8,  /* bytes scanned */
	STAT_HELD       = 9,  /* runs that held back a tail */
	STAT_PULLED     = 10, /* runs that joined a held tail with the bytes behind it */
	STAT_REPLAYED   = 11, /* runs over bytes the application had to send again */
	STAT_MAX        = 12,
};

char __license[] SEC("license") = "Dual MIT/GPL";

struct sock_key {
	__u32 local_ip4;   /* network byte order */
	__u32 remote_ip4;  /* network byte order */
	__u32 local_port;  /* host byte order */
	__u32 remote_port; /* host byte order */
};

/* One state machine. Filled in by the node agent; see compile.go.
 *
 * An entry of `next` is the next state's number shifted left by STATE_SHIFT,
 * and an entry shifted left by ROW_SHIFT is where that state's row begins in
 * `next`. This form is chosen so that the scan loop needs no bit masks: an
 * entry is 16 bits wide and a byte class 8 bits, so the verifier can see
 * without help that (entry << ROW_SHIFT) + class stays inside the table,
 * which is 256 entries longer than its rows for that purpose.
 *
 * States are numbered so that the label follows from the number: entries below
 * idle_below are idle states, entries from accept_from on are accepting. */
struct machine {
	__u16 next[NEXT_LEN]; /* [state][class] -> next state << STATE_SHIFT */
	__u8  rule[STATES];   /* the rule that matches in an accepting state */
	__u16 init;           /* entry value at the start of a stream */
	__u16 pad;
	__u32 idle_below;
	__u32 accept_from;
};

struct rule_tables {
	struct machine m[MACHINES];
	__u8  cls[256]; /* class of each byte, shared by all machines */
	__u32 used;     /* machines that hold rules */
};

struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__uint(max_entries, 65535);
	__type(key, struct sock_key);
	__type(value, __u64);
} sock_hash SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, SETTING_MAX);
	__type(key, __u32);
	__type(value, __u32);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} stats SEC(".maps");

/* Two slots, so that a new rule set can be written while the old one is in use. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct rule_tables);
} rules SEC(".maps");

/* How often each rule matched, by rule id. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_RULES + 1);
	__type(key, __u32);
	__type(value, __u64);
} rule_hits SEC(".maps");

/* The one field of the kernel's TCP socket that the guard reads. The loader
 * fills in where the field really is in the running kernel. */
struct tcp_sock {
	__u32 write_seq; /* sequence number after the last byte queued for sending */
} __attribute__((preserve_access_index));

/* What the guard remembers about a socket between runs. */
struct conn_state {
	__u16 st[MACHINES]; /* state of every machine after the last byte seen */
	__u16 version;      /* rule tables version that st belongs to */
	__u8  pending;      /* a match was still open when the last run ended */
	__u8  rule;         /* rule of that open match */
	__u8  decided;      /* redirect: this connection has chosen its path */
	__u8  redirect;     /* redirect: 1 = peer socket, 0 = TCP */
	__u8  seq_valid;    /* seq_end and the ranges below describe the last run */
	__u8  n_ranges;     /* ranges masked by the last run */
	__u16 pad;
	__u32 seq_end;                 /* write_seq once all bytes of the last run are queued */
	__u32 range_start[MAX_RANGES]; /* first masked byte, as a sequence number */
	__u32 range_end[MAX_RANGES];   /* last masked byte, as a sequence number */

	/* Working values of the run in progress. They are kept here, and marked
	 * volatile, instead of in local variables for two reasons: the scan loop
	 * keeps the processor's registers for what it needs on every byte, and
	 * the verifier, which cannot follow values through this record, sees
	 * every pass of the loop as the same and accepts the loop. */
	volatile __u32 pos;                /* bytes scanned so far in this run */
	volatile __s32 last_idle;          /* first byte after the last idle state; below zero: none yet */
	volatile __s32 last_end;           /* last matching byte of the open match; -1: none open;
					    * -2: one is open from an earlier run */
	volatile __u32 start;              /* first byte of the open match */
	volatile __u32 straddles;          /* the open match began before this run */
	volatile __u16 idle_st[MACHINES];  /* machine states at the last idle point */
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct conn_state);
} conn_states SEC(".maps");

static __always_inline void count_n(__u32 idx, __u64 n)
{
	__u64 *value = bpf_map_lookup_elem(&stats, &idx);

	if (value)
		__sync_fetch_and_add(value, n);
}

static __always_inline __u32 setting(__u32 idx)
{
	__u32 *value = bpf_map_lookup_elem(&config, &idx);

	return value ? *value : 0;
}

SEC("sockops")
int enroll_sockets(struct bpf_sock_ops *skops)
{
	struct sock_key key = {};
	__u32 local_port, remote_port, port;

	if (skops->family == AF_INET6) {
		/* Many servers listen on one socket for IPv6 and IPv4 together.
		 * An IPv4 connection accepted on such a socket is an IPv6 socket
		 * whose addresses have the form ::ffff:a.b.c.d. Those are
		 * enrolled; connections between real IPv6 addresses are not. */
		if (skops->remote_ip6[0] || skops->remote_ip6[1] || skops->remote_ip6[2] != bpf_htonl(0xffff))
			return 0;
	} else if (skops->family != AF_INET) {
		return 0;
	}

	switch (skops->op) {
	case BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB:  /* we connected out */
	case BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB: /* we accepted a connection */
		local_port = skops->local_port;
		remote_port = bpf_ntohl(skops->remote_port);
		port = setting(SETTING_PORT);
		if (local_port != port && remote_port != port)
			return 0;

		key.local_ip4 = skops->local_ip4;
		key.remote_ip4 = skops->remote_ip4;
		key.local_port = local_port;
		key.remote_port = remote_port;
		if (bpf_sock_hash_update(skops, &sock_hash, &key, BPF_NOEXIST) == 0)
			count_n(STAT_ENROLLED, 1);
		break;
	}

	return 0;
}

/* Sends the judged bytes on this socket's own TCP connection.
 *
 * The plain SK_PASS verdict has a trap. When the socket's send buffer is full
 * and the application does not wait (most do not), the kernel throws away the
 * bytes it could not queue, the application sends them again, and the kernel
 * lets the first of those bytes through on the strength of the old verdict,
 * without running this program: tcp_bpf_send_verdict() only clears the verdict
 * after a successful send. Those bytes would leave unmasked.
 *
 * The redirect verdict does not have that trap: the kernel clears it before it
 * sends. So the guard "redirects" the bytes to the send side of the very
 * socket they came from, which takes the same TCP path as SK_PASS. */
static __always_inline int pass_tcp(struct sk_msg_md *msg)
{
	struct sock_key self = {};

#ifdef KERNEL_TLS
	/* The build for ports whose connections use kernel TLS. There the kernel
	 * encrypts a message only on a pass verdict (tls_push_record); a
	 * redirected message is written to the connection as it is, unencrypted,
	 * which breaks the TLS stream. So this build passes. */
	return SK_PASS;
#endif

	self.local_ip4 = msg->local_ip4;
	self.remote_ip4 = msg->remote_ip4;
	self.local_port = msg->local_port;
	self.remote_port = bpf_ntohl(msg->remote_port);
	bpf_msg_redirect_hash(msg, &sock_hash, &self, 0);

	return SK_PASS;
}

/* Lets the message through. With redirect on, it is placed directly on the
 * receive queue of the peer socket if that socket is in the sockhash, which
 * means both ends are on this node. Otherwise it takes the normal TCP path.
 * Once a connection has used TCP it stays on TCP, so bytes cannot overtake
 * each other on two paths. */
static __always_inline int pass(struct sk_msg_md *msg, struct conn_state *state)
{
	struct sock_key peer = {};

	if (!setting(SETTING_REDIRECT))
		return pass_tcp(msg);
	if (state->decided && !state->redirect)
		return pass_tcp(msg);

	/* The peer's key is this socket's key with local and remote swapped. */
	peer.local_ip4 = msg->remote_ip4;
	peer.remote_ip4 = msg->local_ip4;
	peer.local_port = bpf_ntohl(msg->remote_port);
	peer.remote_port = msg->local_port;

	state->decided = 1;
	if (bpf_msg_redirect_hash(msg, &sock_hash, &peer, BPF_F_INGRESS) == SK_PASS) {
		state->redirect = 1;
		count_n(STAT_REDIRECTED, 1);
		return SK_PASS;
	}

	return pass_tcp(msg);
}

/* Overwrites bytes from..to (inclusive) with '*'. */
static __always_inline void mask_range(unsigned char *data, unsigned char *data_end, __u32 from, __u32 to)
{
	int q;

	bpf_for(q, 0, RUN_MAX) {
		__u32 pos = from + q;
		unsigned char *p;

		if (pos > to)
			break;
		pos &= RUN_MAX - 1;
		p = data + pos;
		if (p + 1 > data_end)
			break;
		*p = '*';
	}
}

/* One table step: n is a machine's table, s its state, c the byte's class. */
#define STEP(n, s, c) (s = (n)[((s) << ROW_SHIFT) + (c)])

/* Bookkeeping when some rule matches up to the byte at pos. `which` gives the
 * rule's number. */
#define ON_ACCEPT(pos, which)                                                  \
	{                                                                      \
		__s32 open = state->last_end;                                  \
                                                                               \
		if (open < 0) {                                                \
			__s32 idle = state->last_idle;                         \
                                                                               \
			if (idle < 0) {                                        \
				state->start = 0;                              \
				state->straddles = 1;                          \
			} else {                                               \
				state->start = idle;                           \
				state->straddles = 0;                          \
			}                                                      \
			if (open != -2)                                        \
				state->rule = (which);                         \
		}                                                              \
		state->last_end = (pos);                                       \
	}

/* Bookkeeping when nothing is in progress after the byte at pos, which is
 * byte k of its block. `break` leaves the block when a match is complete. */
#define ON_IDLE(pos, k)                                                        \
	{                                                                      \
		__s32 open = state->last_end;                                  \
                                                                               \
		state->last_idle = (pos) + 1;                                  \
		if ((__s32)((pos) - snap_from) >= 0) {                         \
			state->idle_st[0] = s0;                                \
			state->idle_st[1] = s1;                                \
			state->idle_st[2] = s2;                                \
			state->idle_st[3] = s3;                                \
		}                                                              \
		if (open >= 0) {                                               \
			done = (k) + 1;                                        \
			complete = 1;                                          \
			break;                                                 \
		}                                                              \
		if (open == -2)                                                \
			state->last_end = -1;                                  \
	}

/* How the two label tests are written, and why. "Some machine is in an
 * accepting state" means s >= accept_from for some machine. Written as
 * comparisons, each test would teach the verifier something new about the
 * two numbers compared, differently on every path, and it would then have to
 * follow every combination of paths through a block separately, which is more
 * than it accepts. Written as arithmetic, (accept_from - 1 - s) is negative
 * exactly when s >= accept_from, the OR of such terms is negative when any of
 * them is, and the verifier follows one path. The idle test is the same idea
 * with AND: (s - idle_below) is negative when the machine is idle. */

/* What the guard does with one byte when only the first two machines hold
 * rules. This is the path that matters for speed: per byte it costs one class
 * lookup, two table lookups and two tests. */
#define SCAN_BYTE_2(pos, byte, k)                                              \
	{                                                                      \
		__u64 c = cls[byte];                                           \
                                                                               \
		STEP(n0, s0, c);                                               \
		STEP(n1, s1, c);                                               \
		if ((__s64)((a0 - s0) | (a1 - s1)) < 0) {                      \
			ON_ACCEPT(pos, (__s64)(a0 - s0) < 0 ? t->m[0].rule[(s0 >> STATE_SHIFT) & (STATES - 1)] \
							    : t->m[1].rule[(s1 >> STATE_SHIFT) & (STATES - 1)]) \
		} else if ((__s64)((s0 - d0) & (s1 - d1)) < 0) {               \
			ON_IDLE(pos, k)                                        \
		}                                                              \
	}

/* The same for any number of machines. */
#define SCAN_BYTE_4(pos, byte, k)                                              \
	{                                                                      \
		__u64 c = cls[byte];                                           \
                                                                               \
		STEP(n0, s0, c);                                               \
		STEP(n1, s1, c);                                               \
		STEP(n2, s2, c);                                               \
		STEP(n3, s3, c);                                               \
		if ((__s64)((a0 - s0) | (a1 - s1) | (a2 - s2) | (a3 - s3)) < 0) { \
			ON_ACCEPT(pos, (__s64)(a0 - s0) < 0 ? t->m[0].rule[(s0 >> STATE_SHIFT) & (STATES - 1)] \
				     : (__s64)(a1 - s1) < 0 ? t->m[1].rule[(s1 >> STATE_SHIFT) & (STATES - 1)] \
				     : (__s64)(a2 - s2) < 0 ? t->m[2].rule[(s2 >> STATE_SHIFT) & (STATES - 1)] \
							    : t->m[3].rule[(s3 >> STATE_SHIFT) & (STATES - 1)]) \
		} else if ((__s64)((s0 - d0) & (s1 - d1) & (s2 - d2) & (s3 - d3)) < 0) { \
			ON_IDLE(pos, k)                                        \
		}                                                              \
	}

/* The fastest form, for the common stretch of traffic in which no match is
 * open: one byte for two machines without a branch that depends on the data.
 * Whether the byte left everything idle is not acted on here; it is noted as
 * one bit in `bits` (newest byte in the lowest bit) and worked out later, only
 * if it is needed. A processor guesses the outcome of every branch in advance,
 * and "is this the end of a word" is a guess it gets wrong about once per
 * word, which cost more than the table lookups themselves. The one branch left
 * is "some rule matches here", which is almost never taken and so is guessed
 * right; it ends the block after this byte. */
#define FAST_BYTE_2(pos, byte, k)                                              \
	{                                                                      \
		__u64 c = cls[byte];                                           \
                                                                               \
		STEP(n0, s0, c);                                               \
		STEP(n1, s1, c);                                               \
		if ((__s64)((a0 - s0) | (a1 - s1)) < 0) {                      \
			done = (k) + 1;                                        \
			hit = 1;                                               \
			break;                                                 \
		}                                                              \
		bits = (bits << 1) | (((s0 - d0) & (s1 - d1)) >> 63);          \
	}

/* The same when only the first machine holds rules: one table lookup per
 * byte. The second machine's terms stay in the two tests although they never
 * change; they cost nothing, and with them the tests keep the arithmetic form
 * explained above. */
#define FAST_BYTE_1(pos, byte, k)                                              \
	{                                                                      \
		__u64 c = cls[byte];                                           \
                                                                               \
		STEP(n0, s0, c);                                               \
		if ((__s64)((a0 - s0) | (a1 - s1)) < 0) {                      \
			done = (k) + 1;                                        \
			hit = 1;                                               \
			break;                                                 \
		}                                                              \
		bits = (bits << 1) | (((s0 - d0) & (s1 - d1)) >> 63);          \
	}

/* Works out where the last idle point was from the bits noted by the fast
 * form: `seen` bytes of the block at `from` have been noted in `noted`. */
#define LAST_IDLE_FROM(from, seen, noted)                                      \
	{                                                                      \
		__u32 back;                                                    \
                                                                               \
		for (back = 0; back < BLOCK; back++)                           \
			if ((noted) & (1ULL << back))                          \
				break;                                         \
		state->last_idle = (from) + (seen) - back;                     \
	}

/* Sixteen bytes in a row, written out so that every byte is read at a fixed
 * place in the block and the loop needs no counter. */
#define BLOCK_OF(SCAN)                                                         \
	do {                                                                   \
		SCAN(base + 0, p[0], 0)   SCAN(base + 1, p[1], 1)              \
		SCAN(base + 2, p[2], 2)   SCAN(base + 3, p[3], 3)              \
		SCAN(base + 4, p[4], 4)   SCAN(base + 5, p[5], 5)              \
		SCAN(base + 6, p[6], 6)   SCAN(base + 7, p[7], 7)              \
		SCAN(base + 8, p[8], 8)   SCAN(base + 9, p[9], 9)              \
		SCAN(base + 10, p[10], 10) SCAN(base + 11, p[11], 11)          \
		SCAN(base + 12, p[12], 12) SCAN(base + 13, p[13], 13)          \
		SCAN(base + 14, p[14], 14) SCAN(base + 15, p[15], 15)          \
	} while (0)

/* The open match is complete: count it and act on it. Returns 1 when the
 * message must be refused. */
static __always_inline int flush(struct conn_state *state, unsigned char *data, unsigned char *data_end,
				 __u32 mode, __u32 write_seq)
{
	__u32 id = state->rule & MAX_RULES;
	__u64 *hits = bpf_map_lookup_elem(&rule_hits, &id);
	__u32 k = state->n_ranges;
	__u32 start = state->start;
	__u32 end = state->last_end;

	if (hits)
		__sync_fetch_and_add(hits, 1);
	count_n(STAT_MATCHES, 1);
	if (state->straddles)
		count_n(STAT_STRADDLED, 1);
	if (k < MAX_RANGES) {
		state->range_start[k & (MAX_RANGES - 1)] = write_seq + start;
		state->range_end[k & (MAX_RANGES - 1)] = write_seq + end;
		state->n_ranges = k + 1;
	}
	if (mode == MODE_MASK) {
		mask_range(data, data_end, start, end);
		count_n(STAT_MASKED, 1);
	}
	return mode == MODE_DROP;
}

SEC("sk_msg")
int guard_prompt(struct sk_msg_md *msg)
{
	unsigned char *data, *data_end;
	__u32 mode = setting(SETTING_MODE);
	__u32 version = setting(SETTING_VERSION);
	__u32 slot = version & 1;
	__u64 s0, s1, s2, s3; /* machine states, as table entries */
	__u64 a0, a1, a2, a3; /* entries above this are accepting states */
	__u64 d0, d1, d2, d3; /* entries below here are idle states */
	__u16 *n0, *n1, *n2, *n3;
	__u8 *cls;
	__u64 lb_bits = 0;  /* idle bits of the last fast block that had any, not yet worked out */
	__u32 lb_base = 0;  /* where that block began */
	__u32 used, size, len, write_seq, processed, drop = 0;
	__s32 last_idle, snap_from;
	struct rule_tables *t;
	struct conn_state *state;
	struct tcp_sock *tp;
	struct bpf_sock *sk;
	int blk, ret;

	count_n(STAT_RUNS, 1);

	sk = msg->sk;
	if (!sk)
		return SK_PASS;
	state = bpf_sk_storage_get(&conn_states, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
	if (!state)
		return SK_PASS;

	t = bpf_map_lookup_elem(&rules, &slot);
	if (!t || version == 0) { /* no rules loaded */
		bpf_msg_apply_bytes(msg, msg->size);
		return pass(msg, state);
	}

	/* A new socket, or a new rule set: start the scanner afresh. */
	if (state->version != (__u16)version) {
		state->st[0] = t->m[0].init;
		state->st[1] = t->m[1].init;
		state->st[2] = t->m[2].init;
		state->st[3] = t->m[3].init;
		state->pending = 0;
		state->rule = 0;
		state->version = (__u16)version;
	}

	data = (unsigned char *)(long)msg->data;
	data_end = (unsigned char *)(long)msg->data_end;
	size = msg->size;
	len = data_end - data;

	/* A short first piece with more behind it is a tail that the last run
	 * held back (or data the kernel does not let us read in place): join it
	 * with the bytes behind it. */
	if (len <= HOLD_MAX && size > len) {
		__u32 want = len + PULL_AHEAD;

		if (want > size)
			want = size;
		if (bpf_msg_pull_data(msg, 0, want, 0) == 0)
			count_n(STAT_PULLED, 1);
		data = (unsigned char *)(long)msg->data;
		data_end = (unsigned char *)(long)msg->data_end;
	}
	if (data == data_end) {
		count_n(STAT_NO_DATA, 1);
		bpf_msg_apply_bytes(msg, size);
		return pass(msg, state);
	}

	/* An application whose socket does not wait can be told that only part
	 * of its data was taken; the kernel then throws away the rest of what
	 * the guard has already judged, and the application sends those bytes
	 * again. The guard notices this because the socket's write position is
	 * short of where the last run should have left it. The bytes that come
	 * again get the verdict they got the first time, and are neither
	 * scanned nor counted again. */
	tp = bpf_skc_to_tcp_sock(sk);
	write_seq = tp ? tp->write_seq : 0;
	if (tp && state->seq_valid) {
		__s32 again = (__s32)(state->seq_end - write_seq);

		if (again > 0 && again <= RUN_MAX) {
			__s32 n = again, k;

			len = data_end - data;
			if (n > (__s32)len)
				n = len;
			if (mode == MODE_MASK) {
				for (k = 0; k < MAX_RANGES; k++) {
					__s32 a = (__s32)(state->range_start[k] - write_seq);
					__s32 b = (__s32)(state->range_end[k] - write_seq);

					if (k >= state->n_ranges)
						break;
					if (a < 0)
						a = 0;
					if (b > n - 1)
						b = n - 1;
					if (a <= b)
						mask_range(data, data_end, a, b);
				}
			}
			count_n(STAT_REPLAYED, 1);
			bpf_msg_apply_bytes(msg, n);
			return pass_tcp(msg);
		}
	}
	state->seq_valid = 0;
	state->n_ranges = 0;

	used = t->used;
	s0 = state->st[0];
	s1 = state->st[1];
	s2 = state->st[2];
	s3 = state->st[3];
	state->idle_st[0] = s0;
	state->idle_st[1] = s1;
	state->idle_st[2] = s2;
	state->idle_st[3] = s3;
	state->pos = 0;
	state->last_end = state->pending ? -2 : -1;
	state->start = 0;
	state->straddles = 0;
	n0 = t->m[0].next;
	n1 = t->m[1].next;
	n2 = t->m[2].next;
	n3 = t->m[3].next;
	cls = t->cls;
	a0 = (__u64)t->m[0].accept_from - 1;
	a1 = (__u64)t->m[1].accept_from - 1;
	a2 = (__u64)t->m[2].accept_from - 1;
	a3 = (__u64)t->m[3].accept_from - 1;
	d0 = t->m[0].idle_below;
	d1 = t->m[1].idle_below;
	d2 = t->m[2].idle_below;
	d3 = t->m[3].idle_below;
	state->last_idle = (__s64)((s0 - d0) & (s1 - d1) & (s2 - d2) & (s3 - d3)) < 0 ? 0 : -1;

	/* The machine states at an idle point are only needed if the run ends
	 * within HOLD_MAX bytes after it, so they are only written down near
	 * the end of what this run can scan. */
	len = data_end - data;
	snap_from = (__s32)(len < RUN_MAX ? len : RUN_MAX) - HOLD_MAX - 2 * BLOCK;

	/* Scan: one table step per machine per byte, BLOCK bytes between two
	 * bookkeeping steps of the loop. A block ends early when a match is
	 * complete, so that the slower work on it happens outside the block. */
	bpf_for(blk, 0, RUN_MAX / BLOCK + MAX_RANGES + 1) {
		__u32 base = state->pos;
		__u32 done = BLOCK, complete = 0, end = 0;
		unsigned char *p;
		int j;

		if (base > RUN_MAX - BLOCK)
			break;
		p = data + base;
		if (p + BLOCK <= data_end && used <= 2 && state->last_end == -1 &&
		    (__s32)(base + BLOCK - snap_from) <= 0) {
			/* No match is open and the end of the run is far: fast form. */
			__u64 bits = 0;
			__u32 hit = 0;

			if (used <= 1)
				BLOCK_OF(FAST_BYTE_1);
			else
				BLOCK_OF(FAST_BYTE_2);
			state->pos = base + done;
			if (hit) {
				__u32 k = done - 1;

				if (bits) {
					LAST_IDLE_FROM(base, k, bits)
					lb_bits = 0;
				} else if (lb_bits) {
					LAST_IDLE_FROM(lb_base, BLOCK, lb_bits)
					lb_bits = 0;
				}
				ON_ACCEPT(base + k, (__s64)(a0 - s0) < 0 ? t->m[0].rule[(s0 >> STATE_SHIFT) & (STATES - 1)]
								     : t->m[1].rule[(s1 >> STATE_SHIFT) & (STATES - 1)])
			} else if (bits) {
				lb_base = base;
				lb_bits = bits;
			}
			continue;
		}
		if (lb_bits) {
			LAST_IDLE_FROM(lb_base, BLOCK, lb_bits)
			lb_bits = 0;
		}
		if (p + BLOCK <= data_end) { /* a whole block is readable: no check per byte */
			if (used <= 2)
				BLOCK_OF(SCAN_BYTE_2);
			else
				BLOCK_OF(SCAN_BYTE_4);
		} else {
			for (j = 0; j < BLOCK; j++) {
				if (p + j + 1 > data_end) {
					done = j;
					end = 1;
					break;
				}
				SCAN_BYTE_4(base + j, p[j], j)
			}
		}
		state->pos = base + done;
		if (complete) {
			drop = flush(state, data, data_end, mode, write_seq);
			state->last_end = -1;
			if (drop || state->n_ranges >= MAX_RANGES) /* the rest waits for the next run */
				break;
		}
		if (end)
			break;
	}

	if (lb_bits)
		LAST_IDLE_FROM(lb_base, BLOCK, lb_bits)

	processed = state->pos;
	if (processed > RUN_MAX)
		processed = RUN_MAX;
	last_idle = state->last_idle;

	if (!drop && processed < size && last_idle > 0 && (__u32)last_idle < processed &&
	    processed - last_idle <= HOLD_MAX) {
		/* More of this message follows and a possible match is in
		 * progress: stop at the last idle point, so that the next run
		 * sees it whole. */
		count_n(STAT_HELD, 1);
		s0 = state->idle_st[0];
		s1 = state->idle_st[1];
		s2 = state->idle_st[2];
		s3 = state->idle_st[3];
		state->pending = 0;
		processed = last_idle;
	} else {
		if (!drop && state->last_end >= 0)
			drop = flush(state, data, data_end, mode, write_seq);
		state->pending = state->last_end != -1;
	}

	count_n(STAT_BYTES, processed);

	if (drop) {
		/* The kernel discards what is left of this message. */
		state->st[0] = t->m[0].init;
		state->st[1] = t->m[1].init;
		state->st[2] = t->m[2].init;
		state->st[3] = t->m[3].init;
		state->pending = 0;
		count_n(STAT_DROPPED, 1);
		bpf_msg_apply_bytes(msg, size);
		return SK_DROP;
	}

	state->st[0] = s0;
	state->st[1] = s1;
	state->st[2] = s2;
	state->st[3] = s3;

	/* Tell the kernel how many bytes this verdict covers; it runs the guard
	 * again on the rest. This must be said on every run, also when the
	 * verdict covers everything: the kernel keeps the number from the
	 * previous run of the same message otherwise, applies the verdict to
	 * that many bytes only, and carries what is left of the number over to
	 * the next message, whose first bytes then pass without a run. */
	bpf_msg_apply_bytes(msg, processed);

	ret = pass(msg, state);
	if (tp && !state->redirect) {
		/* Where the write position must be once these bytes are queued. */
		state->seq_end = write_seq + processed;
		state->seq_valid = 1;
	}
	return ret;
}

#ifdef KERNEL_TLS
/* ------------------------------------------------------------------------
 * Receive side. Exists only in the build for kernel TLS ports (-kernel-tls).
 *
 *   guard_reply (sk_skb stream verdict): runs on what an enrolled socket
 *                                        RECEIVES; decides whether it is a
 *                                        record that the kernel decrypted.
 *   scan_reply  (entered from guard_reply): applies the same rule tables as
 *                                        guard_prompt to such a record.
 *
 * guard_reply is attached to the sockhash, so every enrolled socket gets it.
 *
 * Where the kernel runs guard_reply (net/core/skmsg.c, net/tls/tls_sw.c):
 *
 *   a. Socket with kernel TLS receive: tls_sw_recvmsg() decrypts one TLS
 *      record and hands it to guard_reply (sk_psock_tls_strp_read) before it
 *      copies the record to the application. guard_reply sees plaintext and
 *      what it overwrites is what the application reads.
 *   b. Any other socket (no TLS, or TLS done by the application): the bytes
 *      come straight from TCP (sk_psock_verdict_recv). With TLS done by the
 *      application these bytes are ciphertext or handshake messages;
 *      changing one byte breaks the connection.
 *
 * guard_reply therefore touches nothing unless the socket has a kernel TLS
 * receive context. That is the test by which the kernel itself chooses
 * between a and b (tls_sw_has_ctx_rx in sk_psock_verdict_data_ready), and
 * both happen under the socket's lock. As a second, independent check the
 * buffer must look like a decrypted record: its control block must say
 * "application data" and name a plaintext range that lies inside the buffer.
 * Other TLS records (session tickets, key updates, alerts) are left alone.
 *
 * No stream parser program is attached next to guard_reply. With one, the
 * kernel takes case b through its stream parser, and in the loopback test a
 * connection then stopped delivering data after about 1 MiB had arrived that
 * way (three runs out of three; none without the parser).
 *
 * One record is at most 16,384 bytes of plaintext and is scanned whole, from
 * a private copy read 64 bytes at a time, so data is never changed except
 * where a match is overwritten. The scanner's position in the rule tables is
 * remembered per socket from one record to the next. A match cut in two by a
 * record boundary is therefore still found, but its first part has already
 * been given to the application: only the part in the later record is
 * overwritten (counted as rx_straddled).
 *
 * Why two programs. A program that writes into a buffer directly gets an
 * entry sequence from the kernel that first makes a private copy of a shared
 * buffer and, if there is no memory for that, drops the data. Buffers that
 * come straight from TCP (case b) can be shared, so in one program every
 * ordinary connection on the port could pay for that copy and could lose
 * data. guard_reply therefore never writes; only scan_reply does, and it is
 * entered for decrypted records only. The helper bpf_skb_store_bytes is not
 * an alternative: it recomputes data pointers into the buffer's control block
 * at bytes 32-47 (bpf_compute_data_pointers), and in a TLS record's buffer
 * byte 36 is the record type; with it, replies of 16 KiB records failed in
 * the loopback test with a record layer error at the client.
 *
 * Modes: observe counts only. mask and drop both overwrite: a record cannot
 * be refused without leaving a hole in the stream the application reads.
 * ------------------------------------------------------------------------ */

#include <bpf/bpf_core_read.h>

#define RX_SCAN_MAX 24576      /* longest record plaintext that is scanned; a TLS record carries at most 16,384 */
#define RX_OFF_MAX  8191       /* largest offset of the plaintext within the buffer that is handled */
#define RX_CHUNK    64         /* bytes copied out of the record at a time; power of two */
#define RX_TLS_DATA 23         /* TLS record type "application data" */

enum rx_stat {
	RX_RUNS      = 0,  /* runs of guard_reply */
	RX_NOT_KTLS  = 1,  /* runs on a socket without kernel TLS receive: data left alone */
	RX_SPLIT     = 2,  /* socket with kernel TLS receive, but the buffer did not look like a decrypted record: left alone */
	RX_CONTROL   = 3,  /* kernel TLS records that are not application data: left alone */
	RX_RECORDS   = 4,  /* application-data records scanned */
	RX_BYTES     = 5,  /* bytes scanned */
	RX_UNSCANNED = 6,  /* bytes of application-data records that could not be scanned */
	RX_MATCHES   = 7,  /* matches found */
	RX_MASKED    = 8,  /* matches overwritten */
	RX_STRADDLED = 9,  /* matches that began in an earlier record */
	RX_UNMASKED  = 10, /* matches that could not be overwritten */
	RX_STAT_MAX  = 11,
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, RX_STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} rx_stats SEC(".maps");

/* What guard_reply remembers about a socket between records. */
struct rx_state {
	__u16 st[MACHINES]; /* state of every machine after the last byte scanned */
	__u16 version;      /* rule tables version that st belongs to; 0: start afresh */
	__u8  pending;      /* a match was still open when the last record ended */
	__u8  rule;         /* rule of that open match */

	/* Working values of the record in progress; kept here for the same
	 * reason as in struct conn_state. Positions count from the first
	 * plaintext byte of the record. */
	volatile __u32 pos;       /* bytes scanned so far */
	volatile __s32 last_idle; /* first byte after the last idle state; below zero: none yet */
	volatile __s32 last_end;  /* last matching byte of the open match; below zero: none open */
	volatile __u32 start;     /* first byte of the open match */
	volatile __u32 straddles; /* the open match began in an earlier record */
};

/* Programs of this kind cannot use socket storage, so the state is kept by
 * socket cookie, a number the kernel gives every socket once and never again.
 * Entries of closed sockets are pushed out by new ones. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct rx_state);
} rx_states SEC(".maps");

/* Holds scan_reply, for guard_reply to enter it. The node agent puts it in. */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} rx_progs SEC(".maps");

/* The kernel fields the receive side reads. The loader fills in where each
 * really is in the running kernel; the part of a name from "___" on is not
 * part of the kernel's name. */
struct tcp_ulp_ops___rx {
	char name[16];
} __attribute__((preserve_access_index));

struct inet_connection_sock___rx {
	const struct tcp_ulp_ops___rx *icsk_ulp_ops; /* "tls" when kernel TLS is set up on the socket */
	void *icsk_ulp_data;                         /* then: its struct tls_context */
} __attribute__((preserve_access_index));

struct tcp_sock___rx {
	struct inet_connection_sock___rx inet_conn;
} __attribute__((preserve_access_index));

struct tls_context___rx {
	void *priv_ctx_rx; /* set while the kernel decrypts what the socket receives */
} __attribute__((preserve_access_index));

struct strp_msg___rx {
	int full_len; /* length of the record's plaintext */
	int offset;   /* where it begins in the buffer */
} __attribute__((preserve_access_index));

struct _strp_msg___rx {
	struct strp_msg___rx strp;
} __attribute__((preserve_access_index));

struct tls_msg___rx {
	__u8 control; /* TLS record type */
} __attribute__((preserve_access_index));

struct sk_skb_cb___rx {
	struct _strp_msg___rx strp;
	struct tls_msg___rx tls;
} __attribute__((preserve_access_index));

struct sk_buff___rx {
	char cb[48];
} __attribute__((preserve_access_index));

extern void *bpf_cast_to_kern_ctx(void *obj) __ksym;
extern void *bpf_rdonly_cast(const void *obj__ign, __u32 btf_id__k) __ksym;

/* Keeps the compiler from reasoning across this point about a value, so that
 * the range checks written before it are still there for the verifier. */
#define rx_barrier(var) asm volatile("" : "+r"(var))

static __always_inline void rx_count(__u32 idx, __u64 n)
{
	__u64 *value = bpf_map_lookup_elem(&rx_stats, &idx);

	if (value)
		__sync_fetch_and_add(value, n);
}

/* Does the kernel decrypt what this socket receives? The same test as the
 * kernel's tls_sw_has_ctx_rx(): the socket's upper-layer protocol is "tls"
 * and its TLS context has a receive part. */
static __always_inline int rx_kernel_tls(struct __sk_buff *skb)
{
	const struct tcp_ulp_ops___rx *ops;
	struct tls_context___rx *ctx;
	struct bpf_sock *sk = skb->sk;
	struct tcp_sock___rx *tp;
	void *ulp;

	if (!sk)
		return 0;
	tp = (struct tcp_sock___rx *)bpf_skc_to_tcp_sock(sk);
	if (!tp)
		return 0;
	ops = tp->inet_conn.icsk_ulp_ops;
	if (!ops)
		return 0;
	if (ops->name[0] != 't' || ops->name[1] != 'l' || ops->name[2] != 's' || ops->name[3] != 0)
		return 0;
	ulp = tp->inet_conn.icsk_ulp_data;
	if (!ulp)
		return 0;
	ctx = bpf_rdonly_cast(ulp, bpf_core_type_id_kernel(struct tls_context___rx));
	return ctx->priv_ctx_rx != 0;
}

/* Overwrites bytes from..to (inclusive, counted from the start of the buffer)
 * with '*'. `end` is where the record's plaintext ends in the buffer. Returns
 * 1 if the kernel could not make the bytes writable. */
static __always_inline int rx_mask(struct __sk_buff *skb, __u32 from, __u32 to, __u32 end)
{
	unsigned char *data, *data_end;
	int q;

	if (from > to || to > 0x7fff) /* cannot happen: RX_OFF_MAX + RX_SCAN_MAX is below that */
		return 1;
	/* Bring the record into one writable piece; after the first match of
	 * a record this finds nothing left to do. If there is no memory for
	 * the whole record, try for the part up to this match. */
	if (bpf_skb_pull_data(skb, end) && bpf_skb_pull_data(skb, to + 1))
		return 1;
	data = (unsigned char *)(long)skb->data;
	data_end = (unsigned char *)(long)skb->data_end;
	bpf_for(q, 0, RX_SCAN_MAX) {
		__u32 at = from + q;
		unsigned char *p;

		if (at > to)
			break;
		at &= 0x7fff;
		p = data + at;
		if (p + 1 > data_end)
			return 1;
		*p = '*';
	}
	return 0;
}

/* The open match is complete: count it and act on it. `off` is where the
 * record's plaintext begins in the buffer, `len` how long it is. */
static __always_inline void rx_flush(struct __sk_buff *skb, struct rx_state *state, __u32 off, __u32 len, __u32 mode)
{
	__u32 id = state->rule & MAX_RULES;
	__u64 *hits = bpf_map_lookup_elem(&rule_hits, &id);

	if (hits)
		__sync_fetch_and_add(hits, 1);
	rx_count(RX_MATCHES, 1);
	if (state->straddles)
		rx_count(RX_STRADDLED, 1);
	if (mode == MODE_OBSERVE)
		return;
	if (rx_mask(skb, off + state->start, off + state->last_end, off + len))
		rx_count(RX_UNMASKED, 1);
	else
		rx_count(RX_MASKED, 1);
}

SEC("sk_skb/stream_verdict")
int guard_reply(struct __sk_buff *skb)
{
	struct sk_skb_cb___rx *cb;
	struct sk_buff___rx *kskb;
	__s32 full, offset;

	rx_count(RX_RUNS, 1);

	if (!rx_kernel_tls(skb)) {
		rx_count(RX_NOT_KTLS, 1);
		return SK_PASS;
	}

	/* A decrypted TLS record. The kernel keeps its type and where its
	 * plaintext lies in the buffer's control block. */
	kskb = bpf_cast_to_kern_ctx(skb);
	cb = (struct sk_skb_cb___rx *)&kskb->cb[0];
	full = cb->strp.strp.full_len;
	offset = cb->strp.strp.offset;
	if (cb->tls.control != RX_TLS_DATA) {
		rx_count(RX_CONTROL, 1);
		return SK_PASS;
	}
	if (full < 0 || offset < 0 || (__u32)full > skb->len || (__u32)offset > skb->len || (__u32)offset + (__u32)full > skb->len) {
		rx_count(RX_SPLIT, 1);
		return SK_PASS;
	}
	if (full == 0)
		return SK_PASS;

	bpf_tail_call(skb, &rx_progs, 0);

	/* Only reached when scan_reply is not in place. */
	rx_count(RX_UNSCANNED, full);
	return SK_PASS;
}

/* Entered from guard_reply, for an application-data record that the kernel
 * decrypted. */
SEC("sk_skb/stream_verdict")
int scan_reply(struct __sk_buff *skb)
{
	__u64 s0, s1, s2, s3; /* machine states, as table entries */
	__u64 a0, a1, a2, a3; /* entries above this are accepting states */
	__u64 d0, d1, d2, d3; /* entries below here are idle states */
	__u16 *n0, *n1, *n2, *n3;
	__u8 *cls;
	unsigned char buf[RX_CHUNK];
	__u32 mode, version, slot, len, off, scanned;
	struct sk_skb_cb___rx *cb;
	struct sk_buff___rx *kskb;
	struct rule_tables *t;
	struct rx_state *state;
	__s32 full, offset;
	__u64 cookie;
	int i;

	kskb = bpf_cast_to_kern_ctx(skb);
	cb = (struct sk_skb_cb___rx *)&kskb->cb[0];
	full = cb->strp.strp.full_len;
	offset = cb->strp.strp.offset;
	if (full <= 0)
		return SK_PASS;
	len = full;

	version = setting(SETTING_VERSION);
	slot = version & 1;
	t = bpf_map_lookup_elem(&rules, &slot);
	if (!t || version == 0) /* no rules loaded */
		return SK_PASS;
	mode = setting(SETTING_MODE);

	cookie = bpf_get_socket_cookie(skb);
	state = bpf_map_lookup_elem(&rx_states, &cookie);
	if (!state) {
		struct rx_state fresh = {};

		bpf_map_update_elem(&rx_states, &cookie, &fresh, BPF_NOEXIST);
		state = bpf_map_lookup_elem(&rx_states, &cookie);
	}
	if (!state || offset < 0 || offset > RX_OFF_MAX || len > RX_SCAN_MAX) {
		rx_count(RX_UNSCANNED, len);
		if (state)
			state->version = 0;
		return SK_PASS;
	}
	off = offset;

	/* A new socket, a new rule set, or a gap in what was scanned: start
	 * the scanner afresh. */
	if (state->version != (__u16)version) {
		state->st[0] = t->m[0].init;
		state->st[1] = t->m[1].init;
		state->st[2] = t->m[2].init;
		state->st[3] = t->m[3].init;
		state->pending = 0;
		state->rule = 0;
		state->version = (__u16)version;
	}

	s0 = state->st[0];
	s1 = state->st[1];
	s2 = state->st[2];
	s3 = state->st[3];
	n0 = t->m[0].next;
	n1 = t->m[1].next;
	n2 = t->m[2].next;
	n3 = t->m[3].next;
	cls = t->cls;
	a0 = (__u64)t->m[0].accept_from - 1;
	a1 = (__u64)t->m[1].accept_from - 1;
	a2 = (__u64)t->m[2].accept_from - 1;
	a3 = (__u64)t->m[3].accept_from - 1;
	d0 = t->m[0].idle_below;
	d1 = t->m[1].idle_below;
	d2 = t->m[2].idle_below;
	d3 = t->m[3].idle_below;
	state->pos = 0;
	state->last_idle = (__s64)((s0 - d0) & (s1 - d1) & (s2 - d2) & (s3 - d3)) < 0 ? 0 : -1;
	state->last_end = -1;
	state->start = 0;
	state->straddles = 0;
	__builtin_memset(buf, 0, sizeof(buf));

	/* One byte per pass, the steps of runOnce in simulate.go. */
	bpf_for(i, 0, RX_SCAN_MAX) {
		__u32 at = i & (RX_CHUNK - 1);
		__u64 c;

		if ((__u32)i >= len)
			break;
		if (at == 0) { /* copy the next piece of the record */
			__u32 n = len - i - 1; /* one less than the bytes left, so that the verifier sees the count is never zero */

			if (n > RX_CHUNK - 1)
				n = RX_CHUNK - 1;
			rx_barrier(n);
			if (bpf_skb_load_bytes(skb, off + i, buf, n + 1))
				break;
		}
		c = cls[buf[at]];
		STEP(n0, s0, c);
		STEP(n1, s1, c);
		STEP(n2, s2, c);
		STEP(n3, s3, c);
		state->pos = i + 1;
		if ((__s64)((a0 - s0) | (a1 - s1) | (a2 - s2) | (a3 - s3)) < 0) {
			/* some rule matches up to here */
			if (state->last_end < 0) {
				__s32 idle = state->last_idle;

				if (idle < 0) {
					state->start = 0;
					state->straddles = 1;
				} else {
					state->start = idle;
					state->straddles = 0;
				}
				if (!state->pending)
					state->rule = (__s64)(a0 - s0) < 0 ? t->m[0].rule[(s0 >> STATE_SHIFT) & (STATES - 1)]
						    : (__s64)(a1 - s1) < 0 ? t->m[1].rule[(s1 >> STATE_SHIFT) & (STATES - 1)]
						    : (__s64)(a2 - s2) < 0 ? t->m[2].rule[(s2 >> STATE_SHIFT) & (STATES - 1)]
									   : t->m[3].rule[(s3 >> STATE_SHIFT) & (STATES - 1)];
			}
			state->pending = 1;
			state->last_end = i;
		} else if ((__s64)((s0 - d0) & (s1 - d1) & (s2 - d2) & (s3 - d3)) < 0) {
			/* nothing is in progress */
			if (state->last_end >= 0)
				rx_flush(skb, state, off, len, mode);
			state->pending = 0;
			state->last_end = -1;
			state->last_idle = i + 1;
		}
	}

	if (state->last_end >= 0)
		rx_flush(skb, state, off, len, mode);

	state->st[0] = s0;
	state->st[1] = s1;
	state->st[2] = s2;
	state->st[3] = s3;

	scanned = state->pos;
	if (scanned > len)
		scanned = len;
	rx_count(RX_RECORDS, 1);
	rx_count(RX_BYTES, scanned);
	if (scanned < len) {
		/* The rest of this record was not seen: what follows does not
		 * continue what the scanner was in the middle of. */
		rx_count(RX_UNSCANNED, len - scanned);
		state->version = 0;
	}
	return SK_PASS;
}
#endif /* KERNEL_TLS */
