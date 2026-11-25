/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Copyright (c) 2026 eunomia-bpf org. */
#ifndef __CAPABILITY_BPF_H
#define __CAPABILITY_BPF_H

/*
 * Minimal runtime admission path for policy deltas.
 *
 * User space can enqueue cap_delta_request records into cap_req. The kernel
 * drains them from a dedicated getpid tracepoint tick, checks only
 * masks/scope/target, and applies accepted monotonic deltas to cap_state. No
 * DSL/YAML/roles live here.
 */

#define AUTH_TARGET_SELF  (1ULL << 0)
#define AUTH_TARGET_CHILD (1ULL << 1)

#define AUTH_ADD_RESTRICTION (1ULL << 0)
#define AUTH_ADD_LABEL       (1ULL << 1)
#define AUTH_REQUIRE_GATE    (1ULL << 2)
#define AUTH_NARROW_SCOPE    (1ULL << 3)
#define AUTH_BIND_RULE       (1ULL << 4)
#define AUTH_DECLASSIFY      (1ULL << 5)
#define AUTH_DELEGATE        (1ULL << 6)
#define AUTH_REPLACE_SNAPSHOT (1ULL << 7)
#define AUTH_PATCH_RULE       (1ULL << 8)

#define CAP_STAT_ACCEPT 0
#define CAP_STAT_REJECT 1
#define CAP_STAT_DRAIN  2
#define CAP_STAT_DROP   3
#ifdef ACTPLANE_LEGACY_KERNEL
#define CAP_DOMAIN_DEPTH 1
#else
#define CAP_DOMAIN_DEPTH 8
#endif

#ifndef TE_POLICY_PATH_CONTAINS
#define TE_POLICY_PATH_CONTAINS (1U << 0)
#define TE_POLICY_PATH_SUFFIX   (1U << 1)
#define TE_POLICY_OPEN_RULES    (1U << 2)
#define TE_POLICY_WRITE_RULES   (1U << 3)
#define TE_POLICY_CONNECT       (1U << 4)
#define TE_POLICY_RECV          (1U << 5)
#define TE_POLICY_FILE_FLOW     (1U << 6)
#define TE_POLICY_BLOCK_EXEC    (1U << 7)
#define TE_POLICY_BLOCK_FILE    (1U << 8)
#define TE_POLICY_BLOCK_CONNECT (1U << 9)
#endif

struct cap_state {
	__u32 parent;
	__u32 scope_id;
	__u64 labels;
	__u64 authority_mask;
	__u64 target_mask;
	__u64 restrict_mask;
	__u64 gate_mask;
	__u64 label_mask;
};

struct cap_policy_mask {
	__u64 lo;
	__u64 hi;
};

struct cap_delta_request {
	pid_t caller_pid;
	__u32 target_id;
	__u32 new_scope_id;
	__u64 required_mask;
	__u64 add_restrict_mask;
	__u64 add_label_mask;
	__u64 add_gate_mask;
};

#ifdef ACTPLANE_LEGACY_KERNEL
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
	__type(key, __u32); __type(value, __u32);
} cap_req SEC(".maps");
#else
struct {
	__uint(type, BPF_MAP_TYPE_USER_RINGBUF);
	__uint(max_entries, 64 * 1024);
} cap_req SEC(".maps");
#endif

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct cap_state);
} cap_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, pid_t);
	__type(value, __u32);
} cap_task SEC(".maps");

#ifndef ACTPLANE_LEGACY_KERNEL
/*
 * Namespace PID -> initial-namespace PID aliases used by the trusted runtime
 * bootstrap.  Userspace configures the PID namespace identity in the array
 * below; the kernel derives both sides of the alias when that process enters
 * kill(2), so no userspace-supplied PID is trusted as the map value.
 */
struct cap_pidns_config {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cap_pidns_config);
} cap_pidns_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, pid_t);
	__type(value, pid_t);
} cap_pid_alias SEC(".maps");
#endif

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct cap_policy_mask);
} cap_policy SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} cap_stats SEC(".maps");

#ifndef ACTPLANE_LEGACY_KERNEL
/* Last immutable-snapshot admission result. This is diagnostic evidence only;
 * authority and CAS decisions remain in the kernel path above. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} cap_snapshot_status SEC(".maps");

static __always_inline void cap_snapshot_set_status(__u32 status)
{
	__u32 key = 0;
	bpf_map_update_elem(&cap_snapshot_status, &key, &status, BPF_ANY);
}
#endif

static __always_inline void cap_count(__u32 slot)
{
	__u64 *v = bpf_map_lookup_elem(&cap_stats, &slot);
	if (v)
		(*v)++;
}

static __always_inline __u64
cap_required_mask_fields(__u64 required_mask, __u64 add_restrict_mask,
			 __u64 add_label_mask, __u64 del_label_mask,
			 __u64 add_gate_mask, __u32 new_scope_id)
{
	__u64 mask = required_mask;

	if (add_restrict_mask)
		mask |= AUTH_ADD_RESTRICTION;
	if (add_label_mask)
		mask |= AUTH_ADD_LABEL;
	if (del_label_mask)
		mask |= AUTH_DECLASSIFY;
	if (add_gate_mask)
		mask |= AUTH_REQUIRE_GATE;
	if (new_scope_id)
		mask |= AUTH_NARROW_SCOPE;
	return mask;
}

static __always_inline __u64 cap_required_mask(const struct cap_delta_request *r)
{
	return cap_required_mask_fields(r->required_mask, r->add_restrict_mask,
					r->add_label_mask, 0, r->add_gate_mask,
					r->new_scope_id);
}

static __always_inline int cap_scope_subset(__u32 new_scope, __u32 old_scope)
{
	if (!new_scope)
		return 1;
	if (!old_scope)
		return 1;
	return new_scope >= old_scope;
}

static __always_inline __u64
cap_target_mask(__u32 caller, __u32 target, const struct cap_state *dst)
{
	__u64 mask = 0;

	if (caller == target)
		mask |= AUTH_TARGET_SELF;
	if (dst->parent == caller)
		mask |= AUTH_TARGET_CHILD;
	return mask;
}

static __always_inline int
cap_check_fields(pid_t caller_pid, __u32 target_id, __u32 new_scope_id,
		 __u64 required_mask, __u64 add_restrict_mask,
		 __u64 add_label_mask, __u64 del_label_mask,
		 __u64 add_gate_mask)
{
	__u32 *caller = bpf_map_lookup_elem(&cap_task, &caller_pid);
	if (!caller)
		return -1;

	struct cap_state *src = bpf_map_lookup_elem(&cap_state, caller);
	struct cap_state *dst = bpf_map_lookup_elem(&cap_state, &target_id);
	if (!src || !dst)
		return -1;

	__u64 target_mask = cap_target_mask(*caller, target_id, dst);
	if (!(target_mask & src->target_mask))
		return -1;
	if (cap_required_mask_fields(required_mask, add_restrict_mask,
				     add_label_mask, del_label_mask, add_gate_mask,
				     new_scope_id) & ~src->authority_mask)
		return -1;
	if ((add_label_mask | del_label_mask) & ~src->label_mask)
		return -1;
	if (!cap_scope_subset(new_scope_id, dst->scope_id))
		return -1;
	return 0;
}

static __always_inline int cap_check_request(const struct cap_delta_request *r)
{
	return cap_check_fields(r->caller_pid, r->target_id, r->new_scope_id,
				r->required_mask, r->add_restrict_mask,
				r->add_label_mask, 0, r->add_gate_mask);
}

static __always_inline int cap_path_match_supported(unsigned char match)
{
	if (match == TAINT_MATCH_CONTAINS &&
	    !(policy_features & TE_POLICY_PATH_CONTAINS))
		return 0;
	if (match == TAINT_MATCH_SUFFIX &&
	    !(policy_features & TE_POLICY_PATH_SUFFIX))
		return 0;
	return 1;
}

static __always_inline int cap_policy_mask_has(const struct cap_policy_mask *m,
					       __u32 idx)
{
	if (!m || idx >= MAX_TAINT_RULES)
		return 0;
	if (idx < 64)
		return (m->lo & (1ULL << idx)) != 0;
	return (m->hi & (1ULL << (idx - 64))) != 0;
}

static __always_inline int cap_policy_rule_bound(__u32 domain_id, __u32 idx)
{
	struct cap_policy_mask *m = bpf_map_lookup_elem(&cap_policy, &domain_id);

	return cap_policy_mask_has(m, idx);
}

static __always_inline int cap_policy_bind_rule(__u32 domain_id, __u32 idx)
{
	if (idx >= MAX_TAINT_RULES)
		return -1;

	struct cap_policy_mask next = {};
	struct cap_policy_mask *cur = bpf_map_lookup_elem(&cap_policy, &domain_id);
	if (cur)
		next = *cur;
	if (idx < 64)
		next.lo |= 1ULL << idx;
	else
		next.hi |= 1ULL << (idx - 64);
	return bpf_map_update_elem(&cap_policy, &domain_id, &next, BPF_ANY);
}

static __always_inline void cap_policy_clear_domain(__u32 domain_id)
{
	bpf_map_delete_elem(&cap_policy, &domain_id);
}

static __always_inline int cap_update_supported(const struct taint_update *u)
{
	if (u->op == TOP_OPEN || u->op == TOP_WRITE || u->op == TOP_UNLINK) {
		if (!(policy_features & TE_POLICY_FILE_FLOW))
			return 0;
		return cap_path_match_supported(u->match);
	}
	if (u->op == TOP_CONNECT && !(policy_features & TE_POLICY_CONNECT))
		return 0;
	if (u->op == TOP_RECV && !(policy_features & TE_POLICY_RECV))
		return 0;
	return 1;
}

static __always_inline int cap_rule_supported(const struct taint_rule *r)
{
	if (r->cond_kind == TCOND_TARGET_ONE_OF &&
	    ((r->op != TOP_OPEN && r->op != TOP_WRITE && r->op != TOP_UNLINK && r->op != TOP_EXEC &&
	      r->op != TOP_CONNECT && r->op != TOP_RECV) ||
	     r->cond_match != TAINT_MATCH_EXACT ||
	     r->cond_count < 2 || r->cond_count > MAX_TAINT_TARGET_SET))
		return 0;
	if (r->effect == TEFFECT_BLOCK) {
		if (r->op == TOP_EXEC && r->arg[0] == '\0' &&
		    !(policy_features & TE_POLICY_BLOCK_EXEC))
			return 0;
		if ((r->op == TOP_OPEN || r->op == TOP_WRITE ||
		     r->op == TOP_UNLINK) &&
		    !(policy_features & TE_POLICY_BLOCK_FILE))
			return 0;
		if (r->op == TOP_CONNECT &&
		    !(policy_features & TE_POLICY_BLOCK_CONNECT))
			return 0;
	}
	if (r->op == TOP_OPEN) {
		if (!(policy_features & TE_POLICY_OPEN_RULES))
			return 0;
		if (!cap_path_match_supported(r->match))
			return 0;
		if (r->cond_kind == TCOND_TARGET &&
		    !cap_path_match_supported(r->cond_match))
			return 0;
	}
	if (r->op == TOP_WRITE) {
		if (!(policy_features & TE_POLICY_WRITE_RULES))
			return 0;
		if (!cap_path_match_supported(r->match))
			return 0;
		if (r->cond_kind == TCOND_TARGET &&
		    !cap_path_match_supported(r->cond_match))
			return 0;
	}
	if (r->op == TOP_UNLINK) {
		if (!(policy_features & TE_POLICY_UNLINK_RULES))
			return 0;
		if (!cap_path_match_supported(r->match))
			return 0;
		if (r->cond_kind == TCOND_TARGET &&
		    !cap_path_match_supported(r->cond_match))
			return 0;
	}
	if (r->op == TOP_CONNECT && !(policy_features & TE_POLICY_CONNECT))
		return 0;
	if (r->op == TOP_RECV && !(policy_features & TE_POLICY_RECV))
		return 0;
	return 1;
}

static __always_inline int cap_apply_request(const struct cap_delta_request *r)
{
	if (cap_check_request(r) != 0)
		return -1;

	struct cap_state *dst = bpf_map_lookup_elem(&cap_state, &r->target_id);
	if (!dst)
		return -1;

	struct cap_state next = *dst;
	next.restrict_mask |= r->add_restrict_mask;
	next.labels |= r->add_label_mask;
	next.gate_mask |= r->add_gate_mask;
	if (r->new_scope_id)
		next.scope_id = r->new_scope_id;
	bpf_map_update_elem(&cap_state, &r->target_id, &next, BPF_EXIST);
	return 0;
}

/* Runtime policy deltas use negative tags so they cannot be confused with
 * capability updates, whose first field is always a positive caller pid.
 */
#define CAP_REQ_APPEND_UPDATE  (-4)
#define CAP_REQ_APPEND_RULE    (-5)
#define CAP_REQ_COMMIT_SNAPSHOT (-6)
#define CAP_REQ_PATCH_RULE     (-7)

struct cap_append_update {
	__s32 tag;
	pid_t caller_pid;
	__u32 target_id;
	__u32 new_scope_id;
	__u64 required_mask;
	struct taint_update entry;
};

struct cap_append_rule {
	__s32 tag;
	pid_t caller_pid;
	__u32 target_id;
	__u32 new_scope_id;
	__u64 required_mask;
	struct taint_rule entry;
};

/* Keep expanded policy ABI entries off the eBPF stack. The user-ringbuf
 * callback copies one admitted entry into per-CPU scratch before setting the
 * trusted runtime domain and updating the policy maps. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct taint_update);
} cap_update_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct taint_rule);
} cap_rule_scratch SEC(".maps");

#ifndef ACTPLANE_LEGACY_KERNEL
struct cap_commit_snapshot {
	__s32 tag;
	pid_t caller_pid;
	__u32 target_id;
	__u32 _pad;
	__u64 snapshot_id;
	__u64 expected_snapshot_id;
	__u64 expected_epoch;
	__u32 expected_append_rule_head;
	__u32 expected_append_update_head;
};

struct cap_patch_rule {
	__s32 tag;
	pid_t caller_pid;
	__u32 target_id;
	__u32 _pad;
	__u64 patch_id;
	__u64 expected_snapshot_id;
	__u64 expected_revision;
	__u64 expected_rule_digest;
};

static __always_inline int
cap_rule_patch_bundle_supported(const struct te_rule_patch_bundle *bundle,
					__u32 target_id)
{
	if (!bundle || bundle->source_rule_id == 0 ||
	    bundle->source_rule_slot >= MAX_TAINT_RULES)
		return 0;
	if (bundle->state == TE_RULE_PATCH_DELETED)
		return bundle->rule_count == 0;
	if (bundle->state != TE_RULE_PATCH_ACTIVE || bundle->rule_count == 0 ||
	    bundle->rule_count > TE_MAX_RULE_PATCH_CLAUSES)
		return 0;
#pragma unroll
	for (int i = 0; i < TE_MAX_RULE_PATCH_CLAUSES; i++) {
		if (i >= bundle->rule_count)
			continue;
		const struct taint_rule *rule = &bundle->rules[i];
		if (rule->domain_id != target_id ||
		    rule->source_rule_id != bundle->source_rule_id ||
		    rule->source_rule_slot != bundle->source_rule_slot ||
		    rule->source_rule_ordinal != i ||
		    rule->source_rule_digest != bundle->rule_digest ||
		    !cap_rule_supported(rule))
			return 0;
	}
	return 1;
}

static __always_inline int
cap_patch_rule_admit(const struct cap_patch_rule *r, pid_t current_pid)
{
	(void)current_pid;
	if (!r->target_id || !r->patch_id || !r->expected_snapshot_id)
		return -1;
	if (cap_check_fields(r->caller_pid, r->target_id, 0,
			     AUTH_PATCH_RULE, 0, 0, 0, 0) != 0)
		return -1;

	struct te_snapshot_desc *active =
		bpf_map_lookup_elem(&te_active_snapshots, &r->target_id);
	if (!active || active->snapshot_id != r->expected_snapshot_id)
		return -1;

	struct te_staged_rule_patch_key staged_key = {
		.patch_id = r->patch_id,
		.domain_id = r->target_id,
	};
	struct te_rule_patch_bundle *staged =
		bpf_map_lookup_elem(&te_staged_rule_patches, &staged_key);
	if (!cap_rule_patch_bundle_supported(staged, r->target_id) ||
	    staged->snapshot_id != r->expected_snapshot_id ||
	    staged->revision != r->expected_revision + 1)
		return -1;

	struct te_snapshot_entry_key base_key = {
		.snapshot_id = r->expected_snapshot_id,
		.domain_id = r->target_id,
		.index = staged->source_rule_slot,
	};
	struct taint_rule *base = bpf_map_lookup_elem(&te_snapshot_rules, &base_key);
	if (!base || base->source_rule_ordinal != 0 ||
	    base->source_rule_id != staged->source_rule_id ||
	    base->source_rule_slot != staged->source_rule_slot)
		return -1;

	struct te_rule_patch_key patch_key = {
		.snapshot_id = r->expected_snapshot_id,
		.domain_id = r->target_id,
		.source_rule_slot = staged->source_rule_slot,
	};
	struct te_snapshot_key mask_key = {
		.snapshot_id = r->expected_snapshot_id,
		.domain_id = r->target_id,
	};
	struct te_rule_patch_mask *mask =
		bpf_map_lookup_elem(&te_active_rule_patch_masks, &mask_key);
	int already_patched = 0;
	if (mask) {
		if (staged->source_rule_slot < 64)
			already_patched = (mask->lo & (1ULL << staged->source_rule_slot)) != 0;
		else
			already_patched = (mask->hi & (1ULL << (staged->source_rule_slot - 64))) != 0;
	}
	if (already_patched) {
		struct te_rule_patch_bundle *current =
			bpf_map_lookup_elem(&te_active_rule_patches, &patch_key);
		if (!current || current->revision != r->expected_revision ||
		    current->rule_digest != r->expected_rule_digest)
			return -1;
	} else if (r->expected_revision != 0 ||
		   base->source_rule_digest != r->expected_rule_digest) {
		return -1;
	}

	if (bpf_map_update_elem(&te_active_rule_patches, &patch_key, staged,
				BPF_ANY) != 0)
		return -1;
	if (!already_patched) {
		struct te_rule_patch_mask next = {};
		if (mask)
			next = *mask;
		if (staged->source_rule_slot < 64)
			next.lo |= 1ULL << staged->source_rule_slot;
		else
			next.hi |= 1ULL << (staged->source_rule_slot - 64);
		if (bpf_map_update_elem(&te_active_rule_patch_masks, &mask_key, &next,
					BPF_ANY) != 0) {
			bpf_map_delete_elem(&te_active_rule_patches, &patch_key);
			return -1;
		}
	}
	return 0;
}

static __always_inline int
cap_commit_snapshot_admit(const struct cap_commit_snapshot *r, pid_t current_pid)
{
	(void)current_pid;
	if (!r->target_id) {
		cap_snapshot_set_status(11);
		return -1;
	}
	if (!r->snapshot_id) {
		cap_snapshot_set_status(12);
		return -1;
	}
	/* The user-ringbuf can be drained by an unrelated process that happens to
	 * hit the getpid tracepoint first. The map FD is held only by the trusted
	 * control anchor, so admission is bound to the claimed caller's kernel
	 * cap_state below, not to the incidental drain trigger. */
	if (cap_check_fields(r->caller_pid, r->target_id, 0,
			     AUTH_REPLACE_SNAPSHOT, 0, 0, 0, 0) != 0) {
		cap_snapshot_set_status(2);
		return -1;
	}

	struct te_snapshot_key staged_key = {
		.snapshot_id = r->snapshot_id,
		.domain_id = r->target_id,
	};
	struct te_snapshot_desc *staged =
		bpf_map_lookup_elem(&te_staged_snapshots, &staged_key);
	if (!staged || !staged->sealed) {
		cap_snapshot_set_status(3);
		return -1;
	}
	if (staged->append_rule_head != r->expected_append_rule_head ||
	    staged->append_update_head != r->expected_append_update_head) {
		cap_snapshot_set_status(4);
		return -1;
	}

	__u32 rule_slot = 0, update_slot = 1;
	__u32 *rules = bpf_map_lookup_elem(&ts_counts, &rule_slot);
	__u32 *updates = bpf_map_lookup_elem(&ts_counts, &update_slot);
	if (!rules || !updates || *rules != r->expected_append_rule_head ||
	    *updates != r->expected_append_update_head) {
		cap_snapshot_set_status(5);
		return -1;
	}

	struct te_snapshot_desc *active =
		bpf_map_lookup_elem(&te_active_snapshots, &r->target_id);
	if (active) {
		if (active->snapshot_id != r->expected_snapshot_id ||
		    active->epoch != r->expected_epoch) {
			cap_snapshot_set_status(6);
			return -1;
		}
	} else if (r->expected_snapshot_id || r->expected_epoch) {
		cap_snapshot_set_status(6);
		return -1;
	}

	struct te_snapshot_desc next = *staged;
	next.epoch = r->expected_epoch + 1;
	int rc = bpf_map_update_elem(&te_active_snapshots, &r->target_id,
				     &next, BPF_ANY);
	cap_snapshot_set_status(rc ? 7 : 0);
	return rc;
}
#endif

struct cap_drain_ctx {
	pid_t current_pid;
};

static __always_inline int
cap_append_update_admit(const struct cap_append_update *r, pid_t current_pid)
{
	/* An unrelated process may win the race to the global getpid tracepoint
	 * and drain cap_req.  The drain trigger is therefore not the submitting
	 * principal.  The user-ringbuf FD is held by the trusted control anchor;
	 * bind admission to the claimed caller's kernel cap_state below, just as
	 * snapshot commit does. */
	(void)current_pid;
	if (!cap_update_supported(&r->entry))
		return -1;

	return cap_check_fields(r->caller_pid, r->target_id, r->new_scope_id,
				r->required_mask, 0, r->entry.add, r->entry.del,
				r->entry.gates | r->entry.invals);
}

static __always_inline int
cap_append_rule_admit(const struct cap_append_rule *r, pid_t current_pid)
{
	/* See cap_append_update_admit: current_pid is only the incidental drain
	 * trigger, while caller_pid is the principal checked by cap_check_fields. */
	(void)current_pid;
	if (!cap_rule_supported(&r->entry))
		return -1;

	return cap_check_fields(r->caller_pid, r->target_id, r->new_scope_id,
				r->required_mask | AUTH_BIND_RULE,
				0, 0, 0, 0);
}

static __always_inline int cap_append_update_entry(const struct cap_append_update *r)
{
	__u32 slot = 1;
	__u32 *count = bpf_map_lookup_elem(&ts_counts, &slot);
	__u32 scratch_key = 0;
	struct taint_update *entry =
		bpf_map_lookup_elem(&cap_update_scratch, &scratch_key);
	if (!count || !entry || *count >= MAX_TAINT_UPDATES)
		return -1;

	TE_COPY(entry, sizeof(*entry), &r->entry);
	entry->domain_id = r->target_id;
	__u32 idx = *count;
	if (bpf_map_update_elem(&ts_updates, &idx, entry, BPF_ANY) != 0)
		return -1;
	idx++;
	bpf_map_update_elem(&ts_counts, &slot, &idx, BPF_ANY);
	return 0;
}

static __always_inline int cap_append_rule_entry(const struct cap_append_rule *r)
{
	__u32 slot = 0;
	__u32 *count = bpf_map_lookup_elem(&ts_counts, &slot);
	__u32 scratch_key = 0;
	struct taint_rule *entry =
		bpf_map_lookup_elem(&cap_rule_scratch, &scratch_key);
	if (!count || !entry || *count >= MAX_TAINT_RULES)
		return -1;

	TE_COPY(entry, sizeof(*entry), &r->entry);
	entry->domain_id = r->target_id;
	__u32 idx = *count;
	if (bpf_map_update_elem(&ts_rules, &idx, entry, BPF_ANY) != 0)
		return -1;
	if (cap_policy_bind_rule(r->target_id, idx) != 0)
		return -1;
	idx++;
	bpf_map_update_elem(&ts_counts, &slot, &idx, BPF_ANY);
	return 0;
}

#ifndef ACTPLANE_LEGACY_KERNEL
static long cap_request_cb(struct bpf_dynptr *dynptr, void *data)
{
	const __s32 *tag = bpf_dynptr_data(dynptr, 0, sizeof(__s32));
	if (!tag) {
		cap_count(CAP_STAT_DROP);
		return 0;
	}

	if (*tag == CAP_REQ_APPEND_UPDATE) {
		const struct cap_append_update *r =
			bpf_dynptr_data(dynptr, 0, sizeof(*r));
		struct cap_drain_ctx *ctx = data;
		if (!r || cap_append_update_admit(r, ctx->current_pid) != 0 ||
		    cap_append_update_entry(r) != 0) {
			cap_count(CAP_STAT_REJECT);
			return 0;
		}
		cap_count(CAP_STAT_ACCEPT);
		return 0;
	}
	if (*tag == CAP_REQ_APPEND_RULE) {
		const struct cap_append_rule *r =
			bpf_dynptr_data(dynptr, 0, sizeof(*r));
		struct cap_drain_ctx *ctx = data;
		if (!r || cap_append_rule_admit(r, ctx->current_pid) != 0 ||
		    cap_append_rule_entry(r) != 0) {
			cap_count(CAP_STAT_REJECT);
			return 0;
		}
		cap_count(CAP_STAT_ACCEPT);
		return 0;
	}
	if (*tag == CAP_REQ_COMMIT_SNAPSHOT) {
		const struct cap_commit_snapshot *r =
			bpf_dynptr_data(dynptr, 0, sizeof(*r));
		struct cap_drain_ctx *ctx = data;
		if (!r || cap_commit_snapshot_admit(r, ctx->current_pid) != 0) {
			cap_count(CAP_STAT_REJECT);
			return 0;
		}
		cap_count(CAP_STAT_ACCEPT);
		return 0;
	}
	if (*tag == CAP_REQ_PATCH_RULE) {
		const struct cap_patch_rule *r =
			bpf_dynptr_data(dynptr, 0, sizeof(*r));
		struct cap_drain_ctx *ctx = data;
		if (!r || cap_patch_rule_admit(r, ctx->current_pid) != 0) {
			cap_count(CAP_STAT_REJECT);
			return 0;
		}
		cap_count(CAP_STAT_ACCEPT);
		return 0;
	}

	/* Normal capability delta request (caller_pid > 0). */
	{
		const struct cap_delta_request *r;
		struct cap_drain_ctx *ctx = data;

		r = bpf_dynptr_data(dynptr, 0, sizeof(*r));
		if (!r) {
			cap_count(CAP_STAT_DROP);
			return 0;
		}
		if (r->caller_pid != ctx->current_pid) {
			cap_count(CAP_STAT_DROP);
			return 0;
		}
		if (cap_apply_request(r) == 0)
			cap_count(CAP_STAT_ACCEPT);
		else
			cap_count(CAP_STAT_REJECT);
	}
	return 0;
}

static __always_inline void cap_drain_current(void)
{
	struct cap_drain_ctx ctx = {
		.current_pid = bpf_get_current_pid_tgid() >> 32,
	};
	/* Publish the initial-namespace PID observed by BPF so a trusted control
	 * anchor running inside a PID namespace can bind the correct map key. */
	cap_snapshot_set_status((__u32)ctx.current_pid);
	bpf_user_ringbuf_drain(&cap_req, cap_request_cb, &ctx, 0);
	cap_count(CAP_STAT_DRAIN);
}

static __always_inline void cap_publish_pid_alias(void)
{
	__u32 key = 0;
	struct cap_pidns_config *cfg =
		bpf_map_lookup_elem(&cap_pidns_config, &key);
	if (!cfg || !cfg->dev || !cfg->ino)
		return;

	struct bpf_pidns_info ns = {};
	if (bpf_get_ns_current_pid_tgid(cfg->dev, cfg->ino, &ns, sizeof(ns)))
		return;
	if (!ns.tgid)
		return;

	pid_t namespace_pid = (pid_t)ns.tgid;
	pid_t kernel_pid = bpf_get_current_pid_tgid() >> 32;
	bpf_map_update_elem(&cap_pid_alias, &namespace_pid, &kernel_pid, BPF_ANY);
}
#else
#define cap_drain_current() ((void)0)
#define cap_publish_pid_alias() ((void)0)
#endif

static __always_inline __u64 cap_labels_for_pid(pid_t pid)
{
	__u32 *target = bpf_map_lookup_elem(&cap_task, &pid);
	if (!target)
		return 0;
	struct cap_state *p = bpf_map_lookup_elem(&cap_state, target);
	if (!p)
		return 0;
	return p->labels | p->restrict_mask;
}

static __always_inline int cap_task_bound(pid_t pid)
{
	__u32 *target = bpf_map_lookup_elem(&cap_task, &pid);

	return target && *target != 0;
}

static __always_inline __u32 cap_domain_for_pid(pid_t pid)
{
	__u32 *target = bpf_map_lookup_elem(&cap_task, &pid);

	return target ? *target : 0;
}

static __always_inline __u32 cap_parent_domain(__u32 domain_id)
{
	if (!domain_id)
		return 0;
	struct cap_state *state = bpf_map_lookup_elem(&cap_state, &domain_id);
	if (!state)
		return 0;
	return state->parent;
}

static __always_inline int cap_domain_matches_pid(pid_t pid, __u32 domain_id)
{
	if (!domain_id)
		return 1;

	__u32 *target = bpf_map_lookup_elem(&cap_task, &pid);
	if (!target || !*target)
		return 0;

	__u32 current = *target;
	for (int i = 0; i < CAP_DOMAIN_DEPTH; i++) {
		if (current == domain_id)
			return 1;
		struct cap_state *state = bpf_map_lookup_elem(&cap_state, &current);
		if (!state || !state->parent)
			return 0;
		current = state->parent;
	}
	return 0;
}

static __always_inline __u64 cap_labels_for_pid_domain(pid_t pid, __u32 domain_id)
{
	if (!domain_id)
		return 0;
	if (!cap_domain_matches_pid(pid, domain_id))
		return 0;
	struct cap_state *p = bpf_map_lookup_elem(&cap_state, &domain_id);
	if (!p)
		return 0;
	return p->labels | p->restrict_mask;
}

static __always_inline void cap_fork(pid_t ppid, pid_t cpid)
{
	__u32 *target = bpf_map_lookup_elem(&cap_task, &ppid);
	if (target)
		bpf_map_update_elem(&cap_task, &cpid, target, BPF_ANY);
}

static __always_inline void cap_exit(pid_t pid)
{
	bpf_map_delete_elem(&cap_task, &pid);
}

#endif /* __CAPABILITY_BPF_H */
