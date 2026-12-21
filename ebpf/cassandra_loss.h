/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Per-agent loss accounting and fair-share rate limiting, shared by both BPF objects.
 *
 * Include after the `ctl` map is defined. Two things live here:
 *
 *  - agent_loss: every event that could not be delivered is charged to the agent (root pid) that caused
 *    it, by cause. The loader reports the counters; the userspace freezes an agent whose events were lost
 *    (a lost event can be a missed trip), instead of carrying on as if nothing happened.
 *  - agent_rate: a token bucket per agent (CTL_RATE events/s, burst of one second) applied ONLY to bulk
 *    events: read-only opens, payload inspection, TLS. Under buffer pressure (see pressure() below) bulk events are
 *    shed first and ordinary writes after, with every agent held to a tenth (then a hundredth) of its share. Execs, connects, writes, deletes, renames, privilege
 *    changes and every deny-list hit are never limited, and the deny list is enforced before any of this.
 *    One noisy agent therefore cannot starve the ring buffer for the others, and cannot use the limiter
 *    to hide an action that matters. The bucket is approximate (no locking across CPUs).
 */
#ifndef CASSANDRA_LOSS_H
#define CASSANDRA_LOSS_H

struct cass_bucket {
	u64 last_ns;
	u64 tokens;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, struct cass_loss);
} agent_loss SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, struct cass_bucket);
} agent_rate SEC(".maps");

/* Charge one lost event to `root`. ringfull: the buffer was full; otherwise the agent hit its rate. */
static __always_inline void loss_note(u32 root, int ringfull)
{
	struct cass_loss *l = bpf_map_lookup_elem(&agent_loss, &root);
	if (!l) {
		struct cass_loss zero = {};
		bpf_map_update_elem(&agent_loss, &root, &zero, BPF_NOEXIST);
		l = bpf_map_lookup_elem(&agent_loss, &root);
		if (!l)
			return;
	}
	if (ringfull)
		__sync_fetch_and_add(&l->ringfull, 1);
	else
		__sync_fetch_and_add(&l->limited, 1);
}

/* Take one token from `key`'s bucket of `rate` events per second (burst: one second). */
static __always_inline int bucket_take(u32 key, u64 rate)
{
	u64 now = bpf_ktime_get_ns();
	struct cass_bucket *b = bpf_map_lookup_elem(&agent_rate, &key);
	if (!b) {
		struct cass_bucket nb = { .last_ns = now, .tokens = rate - 1 };
		bpf_map_update_elem(&agent_rate, &key, &nb, BPF_ANY);
		return 1;
	}
	u64 elapsed = now - b->last_ns;
	if (elapsed > 1000000000ULL)
		elapsed = 1000000000ULL;
	u64 add = elapsed * rate / 1000000000ULL;
	u64 tokens = b->tokens;
	if (add) { /* advance the clock only when whole tokens were earned, so slow rates accumulate */
		tokens += add;
		if (tokens > rate)
			tokens = rate;
		b->last_ns = now;
	}
	if (!tokens) {
		b->tokens = 0;
		return 0;
	}
	b->tokens = tokens - 1;
	return 1;
}

/* May this agent emit one more rate-limited event now? `slow` divides the rate: under buffer pressure a noisy
 * agent is held to a fraction of its share while a quiet one, whose bucket is full, is unaffected. */
static __always_inline int rate_allow(u32 root, u32 slow)
{
	u32 which = CTL_RATE;
	u32 *r = bpf_map_lookup_elem(&ctl, &which);
	u64 rate = r ? *r : 0;
	if (!rate) {
		if (slow == 1)
			return 1; /* unlimited, and the buffer is not under pressure */
		rate = 20000; /* unlimited still sheds under pressure, or the buffer would overflow */
	}
	rate /= slow;
	if (!rate)
		rate = 1;
	return bucket_take(root, rate);
}

/* The ring buffer is shared by every agent. How full is it? 0: fine, 1: over a quarter (shed bulk), 2: over
 * half (shed ordinary writes too). Critical events are never shed: they are what the other half is for. */
#define RB_BYTES (8 * 1024 * 1024)
static __always_inline int pressure(void)
{
	u64 avail = bpf_ringbuf_query(&rb, BPF_RB_AVAIL_DATA);
	return avail > RB_BYTES / 2 ? 2 : avail > RB_BYTES / 4 ? 1 : 0;
}

/* Event classes: 0 critical (exec, connect, privilege, anything refused: always emitted), 1 normal (writes,
 * deletes, renames, binds, sends: shed only under heavy pressure), 2 bulk (reads, payload and TLS events: rate
 * limited, and shed under any pressure). */
#define CLS_CRITICAL 0
#define CLS_NORMAL 1
#define CLS_BULK 2
static __always_inline int admit(u32 root, int cls)
{
	if (cls == CLS_CRITICAL)
		return 1;
	int p = pressure();
	if (cls == CLS_BULK)
		return rate_allow(root, p >= 2 ? 100 : p ? 10 : 1);
	return p >= 2 ? rate_allow(root, 100) : 1;
}

/* Node-wide mode (CTL_NODE = events/s): processes that are not guarded agents may report the few security
 * relevant events (exec, privilege, injection, namespace, module, mount, connect...) so the guard sees the whole
 * host. These are observe-only and always the first thing shed: nothing here may cost an agent an event. The
 * bucket is keyed 0, which no agent pid is. */
static __always_inline int node_admit(void)
{
	u32 which = CTL_NODE;
	u32 *r = bpf_map_lookup_elem(&ctl, &which);
	if (!r || !*r || pressure() >= 1)
		return 0;
	return bucket_take(0, *r);
}

/* A reserve() failed: count it globally and against the agent that lost the event. */
#define RING_FULL(root) do { bump(STAT_DROPPED); loss_note((root), 1); } while (0)

#endif
