/*
 * A HOST'S PACKED LOG SEGMENTS AS BUCKET ITEMS: the logs kind of
 * `node/buckets.h`, project.md sec 571. POSIX, built with FZN_LOG_PACK.
 *
 * AN ITEM is one packed segment whole, its name in front so whoever keeps
 * it keeps it as itself: [name length][name][the .zst file's bytes]. Its
 * SUBJECT is the host whose log it is, and its MONTH the UTC month of the
 * segment's closing time, read from its name. A segment is at most 64 MiB,
 * as a log copy is (sec 483), so it is one of the layer's large items: the
 * row names the file, and this module reads, stages and keeps the bytes.
 *
 * THIS HOST'S OWN SEGMENTS are taken by a scan of its log directory, `o/`
 * and the name being their ref; a file is hashed only when its ref is new
 * or its length moved. ANOTHER HOST'S are kept as copies, where sec 483
 * keeps them -- `copy/HOSTHEX/` under the log directory -- and their ref is
 * `c/HOSTHEX/NAME`. One of this host's own coming back from a peer is kept
 * there too, under its own key, and never written into the live log.
 *
 * A SEGMENT IS KEPT ONLY SIGNED BY ITS SUBJECT, the host whose log it is,
 * as a pulled copy always was: it is written beside the copies, checked --
 * it decompresses, its trailer verifies from the prev it names, and its
 * signature holds and is the subject's -- and only then renamed into place
 * and taken into its bucket. Its chain to the segment before is not asked:
 * a month arrives in any order, so whether a copy's chain is whole is
 * `fzn_log_pack_check`'s to report, not a gate on taking it.
 *
 * WANTED, before a segment is fetched, by the rules that reach this node:
 * the copy rules and the log policy for another host's, its own rules for
 * this host's. A bucket is not one program's, so only what does not
 * depend on the program is asked -- a policy, an age prune naming every
 * program, and an age keep of any program, which protects. A count or size
 * rule is not weighed: it needs the segments newer than this one, and a
 * month refused that the trim would keep is lost, where one fetched and
 * then trimmed costs a fetch.
 */
#ifndef FZN_NODE_LOG_BUCKETS_H
#define FZN_NODE_LOG_BUCKETS_H

#include <stddef.h>
#include <stdint.h>

#include "buckets.h"
#include "reconcile.h"
#include "../log/retain.h"
#include "../log/entry.h"
#include "../log/pack.h"

/* The longest segment name an item carries. */
#define FZN_LOG_BUCKETS_NAME_MAX 200u

#define FZN_LOG_BUCKETS_SWEEP_MOST 2000u

typedef struct fzn_log_buckets {
	const fzn_buckets_t *b;
	/* The log directory: this host's segments, and `copy/` below it. */
	char dir[512];
	/* WHERE THIS HOST'S ARCHIVED SEGMENTS ARE, sec 588, or empty: an own
	 * segment moved there, or a copy moved under its `copy/HOSTHEX/` (sec
	 * 590), is still held -- read, served and counted from there -- rather
	 * than let go as a file gone. Empty after init. */
	char archive[512];
	const fzn_hash_ops_t *hash;
	const fzn_sign_ops_t *sign;
	uint8_t self[32];
	/* THE RULES A FETCH ASKS, the caller's to gather: this host's own log
	 * rules, and the copy rules -- each with the log policies that reach
	 * here -- and the time. */
	const fzn_retain_rule_t *own_rules;
	size_t n_own;
	const fzn_retain_rule_t *copy_rules;
	size_t n_copy;
	uint64_t now_us;
	/* KEPT BY ANOTHER PROGRAM, sec 1945, 1993: 1 where another daemon on the
	 * same log directory holds its upkeep claim. This one then takes none
	 * of the directory's segments as its host's -- the keeper offers them,
	 * under its own key, which signed them -- and lands and wants no copy,
	 * which the keeper lands. What it holds already is still read and let
	 * go as its file goes. 0 after init. */
	int kept_elsewhere;
	/* ITEMS ASKED AFTER A SCAN, whether their files are there still, sec 2264: as many as
	 * FZN_LOG_BUCKETS_SWEEP_MOST after init, 0 for all; where the last scan stopped; and which
	 * are let go of, so that they are not read again. */
	size_t sweep_most;
	uint8_t sweep_subject[32];
	uint32_t sweep_month;
	uint64_t sweep_at;
	fzn_buckets_let_go_memo_t let_go;
	/* HOW FAR A COPY MAY UNPACK, sec 750: a copy of `subject`'s is checked
	 * within the larger of `segment_of`'s answer -- the size `subject`
	 * rotates its log at, 0 when not known -- and `copy_floor`, plus a line
	 * and a trailer (`fzn_log_buckets_copy_max`). NULL asks nothing; init
	 * sets the floor to FZN_LOG_BUCKETS_COPY_FLOOR. */
	uint64_t (*segment_of)(void *ctx, const uint8_t subject[32]);
	void *segment_ctx;
	uint64_t copy_floor;
	/* A COPY BEING VERIFIED IN STEPS, sec 751: one that did not finish
	 * within `verify_step`, on disk beside its name and
	 * answered WAITING, carried on by `fzn_log_buckets_verify_step`. */
	int parked;
	uint64_t verify_step; /* FZN_LOG_BUCKETS_VERIFY_STEP after init */
	fzn_log_pack_verifying_t verifying;
	uint8_t parked_subject[32], parked_id[FZN_BUCKETS_ID_LEN];
	uint32_t parked_month;
	uint64_t parked_len;
	char parked_tmp[1032], parked_path[1032], parked_ref[FZN_BUCKETS_REF_MAX + 1u];
	/* A segment being fetched or pushed here, held whole until checked. */
	uint8_t *staging;
	size_t staging_cap, staged;
	uint64_t stage_total;
	uint8_t stage_id[FZN_BUCKETS_ID_LEN];
} fzn_log_buckets_t;

/* Point `lb` at its store, its log directory and this host's key. All
 * borrowed but the directory's name, which is copied. 0 for a name that
 * does not fit. */
int fzn_log_buckets_init(fzn_log_buckets_t *lb, const fzn_buckets_t *b, const char *dir,
                         const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                         const uint8_t self[32]);

/* THE FLOOR OF A COPY'S BOUND, sec 750: as far as this host reads its own
 * segments whole for retention. It covers the default segment size, one
 * set by a flag no other host can see, and segments rotated larger before
 * a setting shrank, all up to 64 MiB. */
#define FZN_LOG_BUCKETS_COPY_FLOOR FZN_LOG_PACK_RETAIN_READ_MAX

/* THE LARGEST SEGMENT SIZE A HOST MAY STATE: `log/segment`'s bound in
 * `node/schema.c`, 1 TiB. */
#define FZN_LOG_BUCKETS_STATED_MAX 1099511627776ull

/* HOW FAR A COPY OF `subject`'s MAY UNPACK: the larger of its stated
 * segment size and the floor, plus one line -- a segment rotates before a
 * line that would take it past its size, unless it is empty -- and a
 * trailer. */
uint64_t fzn_log_buckets_copy_max(const fzn_log_buckets_t *lb, const uint8_t subject[32]);

/* HOW MUCH OF A COPY ONE STEP UNPACKS AND HASHES, sec 751: a copy within
 * it is kept in the call that brought it, as every copy at the default
 * segment size is; a larger one goes on in steps. */
#define FZN_LOG_BUCKETS_VERIFY_STEP (8u * 1024u * 1024u)

/*
 * THE COPY BEING VERIFIED, one step further, sec 751: kept once its check
 * holds -- renamed into place and taken into its bucket -- or let go when
 * it does not. 1 while one is still being verified, so a loop knows to
 * come back without waiting; 0 when none is. `*outcome` (may be NULL) is
 * APPLIED or REFUSED or NOT_SAVED on the step that ended one, and WAITING
 * otherwise.
 */
int fzn_log_buckets_verify_step(fzn_log_buckets_t *lb, fzn_node_apply_outcome_t *outcome);

/* THE RULE THAT HOLDS `subject`'s MONTH HERE, sec 2068, as the fetch judges
 * it: of the rules that reach `subject` -- this host's own, or the copy rules
 * naming no source or naming it -- the first keep that covers the month, else
 * a log policy that keeps; into `*rule`, 1. 0 where no rule does and the
 * month is held by default, or is not held at all. What a copy costs is then
 * that rule's, or the default's. */
int fzn_log_buckets_holder(const fzn_log_buckets_t *lb, const uint8_t subject[32], uint32_t month,
                           fzn_retain_rule_t *rule);

/* Let go of the staging memory, and of a copy being verified, its file
 * removed. */
void fzn_log_buckets_close(fzn_log_buckets_t *lb);

/* THIS HOST'S PACKED SEGMENTS, taken into its buckets: each new one, or
 * one whose length moved, read, hashed and taken -- the length moved, its
 * old id let go first. Then every item whose file is gone, this host's own
 * or a copy, let go (sec 572). `*taken` and `*let_go` (each may be NULL)
 * how many; 0 when the directory would not read or a store refused. */
int fzn_log_buckets_scan(fzn_log_buckets_t *lb, size_t *taken, size_t *let_go);

/* The filer the reconcile exchange takes, reads and serves this kind
 * through. */
void fzn_log_buckets_filer(fzn_log_buckets_t *lb, fzn_reconcile_filer_t *out);

#endif /* FZN_NODE_LOG_BUCKETS_H */
