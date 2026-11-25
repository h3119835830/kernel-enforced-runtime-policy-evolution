/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 eunomia-bpf org. */
#ifndef __TAINT_H
#define __TAINT_H

/*
 * ActPlane in-kernel taint model (full design, see docs/rule-language.md).
 *
 * Taint state is a u64 label set per node (process / file / endpoint). The
 * Rust collector compiles the DSL down to the flat tables below; the kernel
 * propagates labels and evaluates the rules. This header holds the libc/libbpf-
 * free *matching predicates* shared by the eBPF program and the unit tests
 * (test_taint.c); the map-bearing engine is taint_engine.bpf.h.
 *
 * The Rust compiler lowers DSL constructs to two kernel IR tables:
 *   - event updates: event match -> add/del labels, set gates, stamp invals
 *   - sink rules:    op + labels + target/scope/gate -> effect
 * The kernel deliberately does not know whether an update came from a source,
 * xform, gate, or since invalidator; it only applies masks.
 */

#if defined(__clang__)
/* Real backedge loops, NOT unrolled: fully unrolling these branchless matchers
 * (TAINT_PAT_LEN iterations) blew the 512-byte BPF stack via register spills.
 * As bounded loops with a plain induction index a[i] (NOT a computed/symbolic
 * offset) and no data-dependent branches, each matcher is verified once, cheaply,
 * with small stack. Symbolic-offset reads (the aligned suffix tail, the argv
 * token window) are instead fetched with a single bounded TE_COPY, not a
 * per-byte dynamic read. */
#define TAINT_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define TAINT_UNROLL
#endif
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
/* Copy `n` bytes from `src` to `dst`. In BPF a bounded helper read (lets the
 * aligned suffix tail be fetched at a runtime offset without a per-byte dynamic
 * read that would explode verifier state); in the unit tests, plain memcpy. */
#if defined(__bpf__)
#define TE_COPY(dst, n, src) bpf_probe_read_kernel((dst), (n), (src))
#else
#include <string.h>
#define TE_COPY(dst, n, src) memcpy((dst), (src), (n))
#endif
/* The individual matchers are noinline subprograms (verified once each), so the
 * force-unrolled bodies are NOT duplicated into every caller (which blew the BPF
 * stack). taint_match itself stays inline so a concrete `kind` resolves to a
 * single matcher call. */
#ifndef TAINT_NOINLINE
#define TAINT_NOINLINE __attribute__((noinline, unused))
#endif

#define TAINT_PAT_LEN     128
#define TAINT_SUF_MAX     16   /* max suffix/contains literal length; keeps path hooks verifier-cheap */
/* Text/path buffers feeding the matchers are over-allocated by TAINT_SUF_MAX so
 * taint_suffix's constant-size aligned-tail copy at any off < TAINT_PAT_LEN stays
 * in bounds. */
#define TAINT_TEXT_BUF    (TAINT_PAT_LEN + TAINT_SUF_MAX)
#define TAINT_ARG_LEN     24   /* max @arg token length / slot width */
#define TAINT_ARGV_CAP    128  /* bytes of the argv blob tokenized */
#define MAX_ARG_SLOTS     16   /* first N argv tokens kept for @arg matching */
#define TAINT_ARG_SLOTS_BUF (MAX_ARG_SLOTS * TAINT_ARG_LEN)
#define TAINT_COMM_LEN    16   /* matches TASK_COMM_LEN */
#define MAX_TAINT_LABELS  64   /* labels are a u64 bitmask */
/* Sized for 100+ rules in one policy. Table loops run via bpf_loop (callback
 * verified once), so these bounds cost memory, not verifier path count. */
#define MAX_TAINT_UPDATES 320
#define MAX_TAINT_RULES   128
#define MAX_TAINT_GATES   64
/* v2: `since` invalidators. `after exec X since Y` makes the X gate go stale
 * when a later Y-event (write/read/exec matching the invalidator) occurs in the
 * same session — the build-system "stale target" idea. Capped at 64 so the set
 * of invalidators that reset a given rule fits one u64 mask (since_mask). */
#define MAX_TAINT_INVALS  64
#define MAX_TAINT_TARGET_SET 32
#define MAX_TAINT_EXEC_TARGET_SET 64
#define TE_POLICY_EXEC_PATHS (1U << 11)
#define TAINT_LABEL_NONE  0ULL
#define TAINT_GATE_IMMEDIATE (-1)

enum taint_match {
	TAINT_MATCH_EXACT    = 0,
	TAINT_MATCH_PREFIX   = 1,
	TAINT_MATCH_SUFFIX   = 2, /* text ends with pat (dotfiles, host suffixes) */
	TAINT_MATCH_ANY      = 3, /* always matches (the bare star) */
	TAINT_MATCH_CONTAINS = 4, /* text contains pat (**/dir/** → "/dir/") */
};

/* sink operations */
enum taint_op {
	TOP_EXEC    = 0, /* exec comm */
	TOP_OPEN    = 1, /* open/read path */
	TOP_WRITE   = 2, /* write/truncate/rename path (mutation) */
	TOP_CONNECT = 3, /* connect host/ip */
	TOP_RECV    = 4, /* recv from endpoint (data ingress) */
	TOP_UNLINK  = 5, /* unlink path; distinct from ordinary writes */
};

/* unless-condition kinds */
enum taint_cond {
	TCOND_NONE    = 0,
	TCOND_LINEAGE = 1, /* allowed if gate bit set in lineage (ancestor) mask */
	TCOND_AFTER   = 2, /* allowed if gate fired; for `since`, also still fresh */
	TCOND_TARGET  = 3, /* allowed if object matches cond_pat (neg flips) */
	TCOND_TARGET_ONE_OF = 4, /* allowed if object matches one exact cond_pat */
	TCOND_EXEC_PATHS = 5, /* 1..64 literal resolved paths, 2 entries per 128-byte slot */
};

/* rule result */
enum taint_effect {
	TEFFECT_NOTIFY = 0, /* report only (notify the agent) */
	TEFFECT_BLOCK  = 1, /* deny at LSM when available */
	TEFFECT_KILL   = 2, /* send SIGKILL to the current task */
};

struct taint_update {
	unsigned char op;    /* enum taint_op */
	unsigned char match; /* enum taint_match for target; connect uses ipv4/mask */
	char target[TAINT_PAT_LEN];
	char arg[TAINT_ARG_LEN]; /* exec positional arg, "" = ignore */
	unsigned long long add;
	unsigned long long del;
	unsigned long long gates;
	unsigned long long invals;
	unsigned int ipv4;
	unsigned int ipv4_mask;
	int gate_exit_code;       /* TAINT_GATE_IMMEDIATE or 0..255 = stamp on matching exit */
	unsigned int domain_id;   /* 0 = inherited/global, else cap_state target id */
};

struct taint_rule {
	unsigned char op;         /* enum taint_op */
	unsigned char match;      /* enum taint_match (target) */
	unsigned char cond_kind;  /* enum taint_cond */
	unsigned char cond_neg;   /* for TCOND_TARGET: invert the match */
	unsigned char cond_match; /* enum taint_match for cond_pat */
	unsigned char effect;     /* enum taint_effect */
	char target[TAINT_PAT_LEN];
	char arg[TAINT_ARG_LEN];  /* exec @arg token, "" = ignore */
	char cond_pat[MAX_TAINT_TARGET_SET][TAINT_PAT_LEN];
	unsigned char cond_count; /* TCOND_TARGET_ONE_OF: populated entries, 2..64 */
	unsigned char _cond_pad[1];
	unsigned long long req;    /* all these label bits must be set */
	unsigned long long forbid; /* none of these may be set */
	unsigned long long gate;   /* gate bit for LINEAGE/AFTER */
	unsigned int rule_id;
	/* Runtime snapshot rule-patch identity. source_rule_id is stable for the
	 * logical DSL `rule` during one engine lifetime. source_rule_slot is local
	 * to the immutable snapshot, and source_rule_ordinal groups every DNF/op
	 * lowering that belongs to the same logical rule. */
	unsigned int source_rule_id;
	unsigned short source_rule_slot;
	unsigned short source_rule_ordinal;
	unsigned long long source_rule_digest;
	/* TOP_CONNECT: numeric IPv4 match (avoids in-kernel string formatting) */
	unsigned int ipv4;
	unsigned int ipv4_mask;
	unsigned int cond_ipv4[MAX_TAINT_TARGET_SET]; /* target condition addresses */
	unsigned int cond_ipv4_mask[MAX_TAINT_TARGET_SET];
	/* v2 staleness (TCOND_AFTER only). gate_idx is the gates[] slot of the X
	 * gate; since_mask is the set of invals[] slots (Y) that reset it. When
	 * since_mask == 0 the rule keeps v1 latching semantics (gate fired ever). */
	unsigned int gate_idx;
	unsigned int domain_id;   /* 0 = inherited/global, else cap_state target id */
	unsigned long long since_mask;
	/* V1 unlink path anchors are materialized by the trusted userspace stager.
	 * exact rules store the parent directory identity and basename; prefix rules
	 * store the protected/excepted directory identity. */
	unsigned long long path_anchor_ino;
	unsigned long long cond_anchor_ino[MAX_TAINT_TARGET_SET];
	/* Before path-anchor materialization, target-one-of stores the FNV-1a hash
	 * of each complete NUL-padded condition field here.  The matcher uses it to
	 * select one candidate and then performs an exact comparison.  For exact
	 * write/unlink anchors the trusted stager replaces the value with the
	 * NUL-padded basename hash; prefix anchors leave it zero. */
	unsigned long long path_anchor_name_hash;
	unsigned long long cond_anchor_name_hash[MAX_TAINT_TARGET_SET];
	unsigned int path_anchor_dev;
	unsigned int cond_anchor_dev[MAX_TAINT_TARGET_SET];
	unsigned char path_anchor_kind;
	unsigned char cond_anchor_kind[MAX_TAINT_TARGET_SET];
	unsigned char _anchor_pad[2];
};

/* Compiled policy, the ABI between the Rust DSL compiler and the eBPF engine.
 * The compiler writes exactly sizeof(struct taint_config) bytes; the Rust
 * loader validates that layout and installs its tables into BPF maps. Both
 * sides use identical field order/types/sizes. */
struct taint_config {
	unsigned int n_updates;
	unsigned int n_rules;
	struct taint_update updates[MAX_TAINT_UPDATES];
	struct taint_rule rules[MAX_TAINT_RULES];
};

_Static_assert(sizeof(struct taint_update) == 208, "taint_update ABI drift");
_Static_assert(sizeof(struct taint_rule) == 5280, "taint_rule ABI drift");
_Static_assert(sizeof(struct taint_config) == 742408, "taint_config ABI drift");

/* ---- pure matching predicates ----
 *
 * FULLY BRANCHLESS with COMPILE-TIME-CONSTANT indices (loops unrolled): no
 * control flow depends on byte data, only arithmetic + masks. Required because
 * the kernel runs these inside a bpf_loop callback where the rule index — and so
 * the pattern bytes — are symbolic; a per-byte `if` or a symbolic-offset read
 * would fork/explode verifier state. With no data branches the matchers are
 * verified once, cheaply, regardless of rule count.
 *
 * Operands are compared over the full TAINT_PAT_LEN, so callers MUST pass
 * NUL-padded buffers >= TAINT_PAT_LEN (kernel comm/path buffers are zeroed;
 * rodata patterns are zero-padded). */

/* byte nonzero -> all-ones mask, zero -> 0, branchless. */
static __always_inline long te_nzmask(unsigned char c)
{
	return -(long)(((unsigned int)c + 0xFFu) >> 8);
}
/* x == 0 -> all-ones mask, x != 0 -> 0, branchless. */
static __always_inline long te_iszero64(unsigned long x)
{
	return ((long)((x | (0UL - x)) >> 63)) - 1;
}

#ifdef __BPF__
#ifdef ACTPLANE_LEGACY_KERNEL
#define TE_MATCH_LINKAGE static __noinline
#else
/* Global, typed subprograms let the verifier check byte comparisons once. */
#define TE_MATCH_LINKAGE __noinline
#endif
TE_MATCH_LINKAGE int taint_streq(const char *a, const char *b);
TE_MATCH_LINKAGE int taint_prefix(const char *text, const char *pre);
#else
/* Exact C-string comparison. Bytes after the shared NUL are not semantic. */
static TAINT_NOINLINE int taint_streq(const char *a, const char *b)
{
	TAINT_UNROLL
	for (int i = 0; i < TAINT_PAT_LEN; i++) {
		unsigned char ac = (unsigned char)a[i];
		unsigned char bc = (unsigned char)b[i];
		if (ac != bc)
			return 0;
		if (!ac)
			return 1;
	}
	return 1;
}

/* does `text` start with non-empty `pre`? Only the leading nonzero bytes of
 * `pre` must match; empty `pre` never matches. */
static TAINT_NOINLINE int taint_prefix(const char *text, const char *pre)
{
	long diff = 0, anynz = 0;
	TAINT_UNROLL
	for (int i = 0; i < TAINT_PAT_LEN; i++) {
		long m = te_nzmask((unsigned char)pre[i]);
		anynz |= m;
		diff |= m & (unsigned char)(text[i] ^ pre[i]);
	}
	return anynz != 0 && diff == 0;
}
#endif

/* does `text` end with non-empty `suf`? Compute both lengths branchlessly, then
 * compare `suf` at every start position with CONSTANT indices and keep only the
 * aligned position p == off (off = |text| - |suf|). Avoids the symbolic-offset
 * read text[off+j] that exploded verifier state. */
static TAINT_NOINLINE int taint_suffix(const char *text, const char *suf)
{
	int tn = 0, sn = 0;
	long tlive = 1, slive = 1;
	TAINT_UNROLL
	for (int i = 0; i < TAINT_PAT_LEN; i++) {
		tlive &= te_nzmask((unsigned char)text[i]) & 1;
		tn += (int)tlive;
		slive &= te_nzmask((unsigned char)suf[i]) & 1;
		sn += (int)slive;
	}
	if (sn == 0 || sn > tn || sn > TAINT_SUF_MAX)
		return 0;
	/* Keep the offset unsigned after the explicit sn <= tn check.  This gives
	 * the BPF verifier a non-negative range for map-value pointer arithmetic;
	 * a signed subtraction otherwise retains an impossible INT_MIN branch. */
	unsigned int off = (unsigned int)tn - (unsigned int)sn;
	/* Fetch the aligned tail (text[off .. off+sn)) with ONE bounded copy, then
	 * compare statically. Avoids both the per-byte symbolic-offset read (verifier
	 * state explosion) and a 64xSUF scan-all (BPF stack overflow). The explicit
	 * clamps tell the verifier off and off+cn stay within [0, TAINT_PAT_LEN). */
	char tail[TAINT_SUF_MAX] = {};
	/* Constant-size copy (verifier-friendly: no variable length). off is clamped
	 * to [0, TAINT_PAT_LEN); callers pass TAINT_TEXT_BUF-sized buffers so reading
	 * TAINT_SUF_MAX bytes at off stays in bounds. The compare below only honors
	 * the first `sn` bytes, so the extra bytes are ignored. */
	if (off > TAINT_PAT_LEN - 1)
		return 0;
	TE_COPY(tail, TAINT_SUF_MAX, text + off);
	long diff = 0;
	TAINT_UNROLL
	for (int j = 0; j < TAINT_SUF_MAX; j++) {
		long jm = -(long)(j < sn);
		diff |= jm & (unsigned char)(tail[j] ^ (unsigned char)suf[j]);
	}
	return diff == 0;
}

/* taint_contains is implemented in taint_engine.bpf.h (needs bpf_loop).
 * In non-BPF contexts (test_taint.c), fall back to a simple strstr.
 * In BPF contexts, forward-declare; the real body is in taint_engine.bpf.h. */
#ifdef __BPF__
static __noinline int taint_contains(const char *text, const char *pat);
#else
static TAINT_NOINLINE int taint_contains(const char *text, const char *pat)
{
	int pn = 0;
	for (int i = 0; i < TAINT_PAT_LEN && pat[i]; i++) pn++;
	if (pn == 0) return 0;
	int tn = 0;
	for (int i = 0; i < TAINT_PAT_LEN && text[i]; i++) tn++;
	for (int p = 0; p <= tn - pn; p++) {
		int match = 1;
		for (int j = 0; j < pn; j++)
			if (text[p + j] != pat[j]) { match = 0; break; }
		if (match) return 1;
	}
	return 0;
}
#endif

static __always_inline int taint_match(unsigned int kind, const char *text,
				       const char *pat)
{
	switch (kind) {
	case TAINT_MATCH_PREFIX:   return taint_prefix(text, pat);
	case TAINT_MATCH_SUFFIX:   return taint_suffix(text, pat);
	case TAINT_MATCH_ANY:      return 1;
	case TAINT_MATCH_CONTAINS: return taint_contains(text, pat);
	default:                   return taint_streq(text, pat);
	}
}

/* Exec-side patterns are matched against comm or argv[0] as supplied by the
 * exec hooks. Keep suffix out of exec verifier paths: taint_suffix is more
 * expensive because it supports path/host suffix globs for file/network rules. */
static __always_inline int taint_exec_match(unsigned int kind, const char *text,
					    const char *pat)
{
	switch (kind) {
	case TAINT_MATCH_PREFIX: return taint_prefix(text, pat);
	case TAINT_MATCH_ANY:    return 1;
	default:                 return taint_streq(text, pat);
	}
}

/* boolean label predicate: required bits all set, forbidden bits all clear */
static __always_inline int taint_mask_ok(unsigned long long labels,
					 unsigned long long req,
					 unsigned long long forbid)
{
	return (labels & req) == req && (labels & forbid) == 0ULL;
}

/* @arg matching is done against PRE-TOKENIZED argv: the loader/exec hook splits
 * the argv blob into MAX_ARG_SLOTS fixed-width NUL-padded slots (te_tokenize_args
 * below), so matching a rule's @arg token is just an equality test against each
 * slot. In BPF contexts the implementation lives in taint_engine.bpf.h because
 * it uses bpf_loop() to keep the verifier from simulating every slot compare. */
#ifdef __BPF__
static __noinline int taint_arg_match(const char *slots, const char *tok);
#else
static TAINT_NOINLINE int taint_arg_match(const char *slots, const char *tok)
{
	long found = te_iszero64((unsigned char)tok[0]);     /* "" matches */

	TAINT_UNROLL
	for (int s = 0; s < MAX_ARG_SLOTS; s++) {
		long diff = 0;
		const char *slot = slots + s * TAINT_ARG_LEN;
		TAINT_UNROLL
		for (int j = 0; j < TAINT_ARG_LEN; j++)
			diff |= (unsigned char)(slot[j] ^ tok[j]);
		found |= te_iszero64((unsigned long)diff);
	}
	return found != 0;
}
#endif

/* Split a NUL-separated argv blob (`blob`, `len` bytes) into MAX_ARG_SLOTS
 * fixed-width NUL-padded slots. Done once per exec, NOT per rule. */
static __always_inline void te_tokenize_args(const char *blob, int len,
					     char *slots)
{
	int si = 0, pj = 0;

	if (len > TAINT_ARGV_CAP)
		len = TAINT_ARGV_CAP;
	for (int i = 0; i < TAINT_ARGV_CAP; i++) {
		if (i >= len)
			break;
		char c = blob[i];
		if (c == '\0') {
			si++;
			pj = 0;
			if (si >= MAX_ARG_SLOTS)
				break;
			continue;
		}
		if (si < MAX_ARG_SLOTS && pj < TAINT_ARG_LEN - 1) {
			int idx = si * TAINT_ARG_LEN + pj;
			if (idx >= 0 && idx < MAX_ARG_SLOTS * TAINT_ARG_LEN)
				slots[idx] = c;
			pj++;
		}
	}
}

#endif /* __TAINT_H */
