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
 *    events: read-only opens, payload inspection, TLS. Execs, connects, writes, deletes, renames, privilege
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

/* May this agent emit one more bulk event now? */
static __always_inline int rate_allow(u32 root)
{
	u32 which = CTL_RATE;
	u32 *r = bpf_map_lookup_elem(&ctl, &which);
	u64 rate = r ? *r : 0;
	if (!rate)
		return 1;
	u64 now = bpf_ktime_get_ns();
	struct cass_bucket *b = bpf_map_lookup_elem(&agent_rate, &root);
	if (!b) {
		struct cass_bucket nb = { .last_ns = now, .tokens = rate - 1 };
		bpf_map_update_elem(&agent_rate, &root, &nb, BPF_ANY);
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

/* A reserve() failed: count it globally and against the agent that lost the event. */
#define RING_FULL(root) do { bump(STAT_DROPPED); loss_note((root), 1); } while (0)

#endif
