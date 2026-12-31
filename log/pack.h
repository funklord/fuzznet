/* Packing closed log segments: compressed with zstd, each closed by a
 * hash-chain trailer. sec 459, the second half of step 3 in sec 456's
 * order, and the third of sec 428's formats. Built with FZN_LOG_PACK,
 * which links libzstd -- the holder's choice over running the zstd tool.
 *
 * PACKED IS ZSTD SO THAT `zstdgrep` STILL SEARCHES IT (sec 428). A packed
 * segment is `PROGRAM.TIME.PID.log.zst`: the closed segment's bytes and a
 * trailer line, one zstd frame with its content checksum on, so `zstdcat`
 * gives back the classic lines and the trailer, and a flipped bit is found
 * by zstd before anything here reads it.
 *
 * THE TRAILER CHAINS EACH SEGMENT TO THE ONE BEFORE (sec 428), a program's
 * segments in the order they were closed:
 *
 *     #fuzznet-log-trailer 1 prev=HEX hash=HEX
 *
 * `hash` is over the segment's bytes, chained from `prev`, the trailer
 * before it -- 32 zero bytes for a program's first:
 *
 *     state = prev
 *     for each 64 KiB chunk c of the segment:  state = H(state || c)
 *     hash = state
 *
 * with H the caller's 32-byte hash. A chunked chain rather than one hash
 * of the whole, because `fzn_hash_ops_t` is one-shot and a segment is
 * megabytes. Removing, reordering or editing a segment breaks the chain at
 * the next one; the trailer is what a host's key can later sign (sec 428).
 * The chain's last hash is kept in `PROGRAM.chain`.
 *
 * A SEGMENT REPACKED WITHOUT SOME OF ITS LINES (sec 474, the prune and
 * keep rules over entries) carries a version-2 trailer:
 *
 *     #fuzznet-log-trailer 2 prev=HEX hash=HEX was=HEX dropped=N
 *
 * `hash` is the chain over what is left, from the same `prev`; `was` is the
 * hash it was first packed with, which the next segment's `prev` names, so
 * the chain runs on through it; `dropped` counts the lines taken out, over
 * every repack. A reader verifies the bytes against `hash` and carries
 * `was` forward. What a repack costs is said plainly: the lines dropped are
 * gone, and only their count and the old hash witness that there were any.
 *
 * A TRAILER MAY BE SIGNED (sec 482), by the key of the node that packed or
 * repacked it, as a suffix on the line:
 *
 *     ... hash=HEX [was=HEX dropped=N] key=HEX sig=HEX
 *
 * over `fuzznet.log.trailer\0` and the line before ` key=`. An unsigned
 * trailer is still a trailer, so segments packed before signing read as
 * they did. A signed one whose signature does not hold is refused: a
 * changed signed line is what signing exists to show.
 *
 * WHOSE PLACE A SEGMENT IS IN IS SIGNED WITH IT (sec 2210). Its last line, before the
 * trailer and under the chain's hash as every other, says the name it was packed as:
 *
 *     #fuzznet-log-name PROGRAM.TIME.PID.log.zst
 *
 * so one of a host's segments, true and signed, is not taken for another of its. It is
 * a line and no field of the trailer, because a build from before reads a trailer it
 * does not know as a broken one and a line beginning `#` as no entry. A segment packed
 * before says no name, and is held to none.
 *
 * TAMPER EVIDENCE, NOT PREVENTION: whoever can write the directory can
 * rewrite the whole chain. What it gives is that a rewrite must be of
 * everything after the change, which a signed trailer later pins.
 *
 * PACKING ORDER AND ITS RACE. Segments are packed oldest first, under a
 * POSIX record lock on `PROGRAM.chain`, so two instances never interleave
 * the chain; one finding it locked packs nothing and leaves it to the
 * other. A segment is packed only once it has been closed for `settle_us`:
 * an instance that checked its file just before another rotated it may
 * still write one line into the closed segment, and that line must land
 * before the trailer. The packed file is written as `.zst.new` and renamed;
 * only then is the segment removed.
 */

#ifndef FZN_LOG_PACK_H
#define FZN_LOG_PACK_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../session/commitment.h"
#include "retain.h"

#define FZN_LOG_PACK_HASH_LEN 32u
/* The chunk the chain folds: 64 KiB. */
#define FZN_LOG_PACK_CHUNK (64u * 1024u)
/* A segment closed this long ago is settled: 10 seconds. */
#define FZN_LOG_PACK_SETTLE_DEFAULT (10u * 1000000u)

typedef enum fzn_log_pack_err {
	FZN_LOG_PACK_OK = 0,
	FZN_LOG_PACK_ERR_MALFORMED = -1, /* a null, a name that is not a segment's */
	FZN_LOG_PACK_ERR_FILE = -2,      /* a file would not read, write or rename */
	FZN_LOG_PACK_ERR_ZSTD = -3,      /* zstd refused, or the packed bytes are not a frame */
	FZN_LOG_PACK_ERR_CHAIN = -4,     /* the trailer is missing or does not verify */
	FZN_LOG_PACK_ERR_SIGNATURE = -5, /* a signature would not sign, or does not hold */
	FZN_LOG_PACK_ERR_TOO_LARGE = -6  /* it unpacks past the bound it was checked within */
} fzn_log_pack_err_t;

const char *fzn_log_pack_err_str(fzn_log_pack_err_t err);

/* WHO SIGNS, sec 482: the node's key and its signer. NULL where a call
 * takes one: unsigned, as before. */
typedef struct fzn_log_pack_signer {
	uint8_t key[FZN_LOG_PACK_HASH_LEN];
	const fzn_sign_ops_t *sign;
} fzn_log_pack_signer_t;

/* The segment at `log_path` packed into `zst_path`, its trailer chained
 * from `prev` and signed by `signer` when given; the segment's hash in
 * `hash_out`. The segment is not removed here. */
fzn_log_pack_err_t fzn_log_pack_segment(const char *log_path, const char *zst_path,
                                        const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                        const fzn_hash_ops_t *hash,
                                        const fzn_log_pack_signer_t *signer,
                                        uint8_t hash_out[FZN_LOG_PACK_HASH_LEN]);

/* A packed segment checked: it decompresses, ends in one trailer, the
 * trailer's prev is `prev` and its hash is the chain over the bytes before
 * it. The hash in `hash_out`, so a reader walks a chain segment by segment. */
fzn_log_pack_err_t fzn_log_pack_verify(const char *zst_path,
                                       const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                       const fzn_hash_ops_t *hash,
                                       uint8_t hash_out[FZN_LOG_PACK_HASH_LEN]);

/* As `fzn_log_pack_verify`, and the signature too: `*is_signed` 1 and its
 * key in `signer_out` when the trailer is signed and the signature holds,
 * 0 when it is unsigned; SIGNATURE when it is signed and does not hold. */
fzn_log_pack_err_t fzn_log_pack_verify_signed(const char *zst_path,
                                              const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                              const fzn_hash_ops_t *hash,
                                              const fzn_sign_ops_t *sign,
                                              uint8_t hash_out[FZN_LOG_PACK_HASH_LEN],
                                              int *is_signed,
                                              uint8_t signer_out[FZN_LOG_PACK_HASH_LEN]);

/* THE LONGEST TRAILER LINE a packed segment ends in, its newline included. */
#define FZN_LOG_PACK_TRAILER_MAX 576u
/* A segment's name with its end, and the longest last lines: the one that says it, the trailer. */
#define FZN_LOG_PACK_NAME_MAX 256u
#define FZN_LOG_PACK_TAIL_MAX (FZN_LOG_PACK_TRAILER_MAX + 32u + FZN_LOG_PACK_NAME_MAX)

/* As `fzn_log_pack_verify_signed`, refused TOO_LARGE as soon as the segment
 * unpacks past `unpacked_max` bytes, its trailer included (sec 750): a
 * copy from another host is checked within what its host could have
 * written, so a small frame that unpacks without end is stopped early
 * rather than hashed on. */
fzn_log_pack_err_t fzn_log_pack_verify_signed_within(const char *zst_path,
                                                     const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                                     const fzn_hash_ops_t *hash,
                                                     const fzn_sign_ops_t *sign,
                                                     uint64_t unpacked_max,
                                                     uint8_t hash_out[FZN_LOG_PACK_HASH_LEN],
                                                     int *is_signed,
                                                     uint8_t signer_out[FZN_LOG_PACK_HASH_LEN]);

/*
 * THE SAME CHECK IN STEPS, sec 751, for a caller with a loop to keep
 * turning: a copy of a host that rotates at hundreds of MiB is verified a
 * step at a time rather than in one call. BEGIN opens `zst_path`; each STEP
 * unpacks at most `budget` more bytes,
 * and sets `*done` once the frame has ended or a check failed -- then its
 * answer is the whole check's, as `fzn_log_pack_verify_signed_within`
 * gives it (`sign` NULL reads no signature, as `fzn_log_pack_verify`), and
 * the file is closed. END lets a verification go part way; it may be called
 * again, and after a step that set `*done`. The struct is large: keep it
 * where it lives long.
 */
typedef struct fzn_log_pack_verifying {
	void *in; /* the FILE, while open */
	void *dc; /* the zstd stream, while open */
	const fzn_hash_ops_t *hash;
	const fzn_sign_ops_t *sign;
	uint64_t unpacked_max, unpacked;
	uint8_t prev[FZN_LOG_PACK_HASH_LEN], state[FZN_LOG_PACK_HASH_LEN];
	size_t have, last, in_pos, in_size;
	int folded, ended, out_full;
	/* THE NAME IT WAS PACKED AS, sec 2210, once the check is done and held; empty for a
	 * segment that says none. The caller compares it with the one it is offered under. */
	char named[FZN_LOG_PACK_NAME_MAX];
	/* Everything above is cleared by BEGIN; the buffers need not be. */
	uint8_t inbuf[1u << 16];
	uint8_t pending[FZN_LOG_PACK_CHUNK + FZN_LOG_PACK_TAIL_MAX];
} fzn_log_pack_verifying_t;

fzn_log_pack_err_t fzn_log_pack_verify_begin(fzn_log_pack_verifying_t *v, const char *zst_path,
                                             const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                             const fzn_hash_ops_t *hash,
                                             const fzn_sign_ops_t *sign, uint64_t unpacked_max);
fzn_log_pack_err_t fzn_log_pack_verify_step(fzn_log_pack_verifying_t *v, uint64_t budget,
                                            int *done, uint8_t hash_out[FZN_LOG_PACK_HASH_LEN],
                                            int *is_signed,
                                            uint8_t signer_out[FZN_LOG_PACK_HASH_LEN]);
void fzn_log_pack_verify_end(fzn_log_pack_verifying_t *v);

/* The prev a packed segment's own trailer names: where a chain held from
 * this segment on starts, for one whose older segments are not here. */
fzn_log_pack_err_t fzn_log_pack_trailer_prev(const char *zst_path,
                                             uint8_t prev[FZN_LOG_PACK_HASH_LEN]);

/* What `fzn_log_pack_check` found. */
typedef struct fzn_log_pack_report {
	size_t segments;      /* packed segments whose chain held */
	size_t signed_count;  /* of them, signed with a signature that held */
	uint8_t signer[FZN_LOG_PACK_HASH_LEN]; /* the first signer met */
	int signers_differ;   /* a second key signed some */
	char broken[256];     /* the segment the walk stopped at, or "" */
} fzn_log_pack_report_t;

/* THE CHAIN OF A DIRECTORY, sec 482: every packed segment of `program`,
 * oldest first, each verified against the one before -- the oldest from
 * the prev its own trailer names, since older ones may have been pruned --
 * and each signature checked. CHAIN, SIGNATURE or ZSTD at the first that
 * fails, named in `report->broken`. */
fzn_log_pack_err_t fzn_log_pack_check(const char *dir, const char *program,
                                      const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                                      fzn_log_pack_report_t *report);

/* THE PRUNE AND KEEP RULES OVER ENTRIES, sec 474: `program`'s closed
 * segments in `dir`, packed or not, walked newest first through
 * `log/retain.h`'s marks and entry walk. A segment every line of which goes
 * is removed; a PACKED one some of whose lines go is repacked without them,
 * under a version-2 trailer, written beside it and renamed over it; a plain
 * one is left whole until it is packed, its lines still counted. A line
 * that will not read as an entry, and a segment's header, go only with the
 * whole segment. With no rule selecting entries this is
 * `fzn_logger_retain`'s whole-segment plan exactly. Under the chain's lock,
 * as packing is; another instance holding it is not an error. A packed
 * segment past FZN_LOG_PACK_RETAIN_READ_MAX, or one whose own trailer does
 * not verify, is kept whole and its lines not counted. `*removed` and
 * `*repacked` count segments. */
#define FZN_LOG_PACK_RETAIN_READ_MAX (64u * 1024u * 1024u)
fzn_log_pack_err_t fzn_log_pack_retain(const char *dir, const char *program,
                                       const fzn_retain_rule_t *rules, size_t n_rules,
                                       const fzn_hash_ops_t *hash,
                                       const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                       size_t *removed, size_t *repacked);

/* WHETHER A SEGMENT THE RULES REMOVE MAY GO, sec 592: 1 to let it go. */
typedef int (*fzn_log_pack_may_go_t)(void *ctx, const char *name);

/* `fzn_log_pack_retain` with `may_go` (NULL for every one) asked of each
 * segment the plan removes whole, by its name; one it refuses stays. The
 * archive's replicas are its use: a fossil held by fewer hosts than the
 * estate asks is not pruned here. */
fzn_log_pack_err_t fzn_log_pack_retain_held(const char *dir, const char *program,
                                            const fzn_retain_rule_t *rules, size_t n_rules,
                                            const fzn_hash_ops_t *hash,
                                            const fzn_log_pack_signer_t *signer,
                                            uint64_t now_us, fzn_log_pack_may_go_t may_go,
                                            void *may_go_ctx, size_t *removed,
                                            size_t *repacked);

/*
 * THE SAME PASS IN STEPS, AND ONLY WHERE SOMETHING IS DUE, sec 2219, for a
 * daemon that applies its rules every minute: with a rule over entries each
 * closed segment was read, unpacked, hashed and judged in one call, 64 MiB of
 * them holding the loop for near a second, every round, with nothing to go.
 *
 * JUDGED is what one directory's passes have found, kept by the caller
 * between them: of each segment, by its name, size and time, when a line of
 * it is next to be judged. A segment whose time has not come is not read; one
 * that is new, has changed, or whose marks or the program's rules have, is.
 * Where a rule goes by the number or bytes of entries the segments hang
 * together, and all are read when one is to be. So a line goes up to
 * FZN_RETAIN_LAG (log/retain.h) after its age. NULL for a pass that reads
 * all of them.
 *
 * BEGIN takes the chain's lock and plans, reading no segment; each STEP does
 * about `budget` bytes of reading, hashing, judging, packing or checking, and
 * sets `*done` once every segment is through or one failed, its answer the
 * pass's. `*report` counts so far. END lets go of a pass, done or not, and of
 * its memory: what it had judged is then forgotten if it was not done. The
 * rules and `may_go`'s context are the caller's until END; and as with
 * packing in steps no other call of this file is to be made on the program
 * meanwhile.
 */
typedef struct fzn_log_pack_judged fzn_log_pack_judged_t;
typedef struct fzn_log_pack_retaining fzn_log_pack_retaining_t;

typedef struct fzn_log_pack_retained {
	size_t removed;  /* segments gone whole */
	size_t repacked; /* packed again without some of their lines */
	size_t read;     /* read and judged, of those that stay or go */
	size_t passed;   /* not read, nothing in them being due */
} fzn_log_pack_retained_t;

fzn_log_pack_judged_t *fzn_log_pack_judged_new(void); /* NULL when memory is short */
void fzn_log_pack_judged_free(fzn_log_pack_judged_t *judged);

/* `*out` is the pass, NULL unless OK. */
fzn_log_pack_err_t fzn_log_pack_retain_begin(fzn_log_pack_retaining_t **out, const char *dir,
                                             const char *program, const fzn_retain_rule_t *rules,
                                             size_t n_rules, const fzn_hash_ops_t *hash,
                                             const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                             fzn_log_pack_may_go_t may_go, void *may_go_ctx,
                                             fzn_log_pack_judged_t *judged);
fzn_log_pack_err_t fzn_log_pack_retain_step(fzn_log_pack_retaining_t *pass, uint64_t budget,
                                            int *done, fzn_log_pack_retained_t *report);
void fzn_log_pack_retain_end(fzn_log_pack_retaining_t *pass);

/* THE SEGMENTS THE RULES WOULD REMOVE WHOLE from `program` in `dir`, sec
 * 592, by name into `names` (at most `max`), `*count` of them: the
 * segment plan, nothing read and nothing removed. */
fzn_log_pack_err_t fzn_log_pack_plan(const char *dir, const char *program,
                                     const fzn_retain_rule_t *rules, size_t n_rules,
                                     uint64_t now_us, char (*names)[FZN_LOG_PACK_NAME_MAX],
                                     size_t max, size_t *count);

/* THE FOSSIL CLASS, sec 588: every PACKED segment of `program` in `dir`
 * that an archive rule marks and no keep rule keeps (`log/retain.h`),
 * moved into the directory `archive` -- made 0700 when absent -- under its
 * own name. A packed segment is compressed, chained and signed already, so
 * the archive verifies with `fzn_log_pack_check` and nothing else: no
 * journal, no store. A rename, or across filesystems a copy written beside
 * its name, synced and renamed into place before the original goes, so a
 * fossil under its name is always whole. A plain segment marked waits
 * until it is packed. Under the chain's lock, as packing and retention
 * are; another instance holding it is not an error. `*archived` counts. */
fzn_log_pack_err_t fzn_log_pack_archive(const char *dir, const char *program,
                                        const fzn_retain_rule_t *rules, size_t n_rules,
                                        const char *archive, uint64_t now_us,
                                        size_t *archived);

/* EVERY SETTLED SEGMENT of `program` in `dir`, oldest first: packed,
 * chained, and removed once packed. `*packed` counts them. OK with nothing
 * packed when another instance holds the chain. */
fzn_log_pack_err_t fzn_log_pack_dir(const char *dir, const char *program,
                                    const fzn_hash_ops_t *hash,
                                    const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                    uint64_t settle_us, size_t *packed);

/*
 * THE SAME PASS IN STEPS, sec 2085, for a caller with a loop to keep
 * turning: a segment of megabytes is read, compressed, hashed and checked
 * again unpacked, which held a daemon's loop for seconds at the end of a
 * round when it ran in one call. BEGIN takes the chain's lock and lists the
 * settled segments, as `fzn_log_pack_dir` does; each STEP does at most
 * `budget` more bytes of that work -- read to pack, or unpacked to check,
 * a 64 KiB chunk at a time, so a step runs over by less than one -- and
 * sets `*done` once every segment listed is packed or one failed: then its
 * answer is the pass's, `*packed` counts the segments it packed, and the
 * lock is let go. A pass that finds the chain locked by another instance
 * is done at its first step, with nothing packed. END lets a pass go part
 * way: the segment under way stays unpacked, its part-written file removed,
 * and is packed whole by a later pass. Between steps the chain's file stays
 * open and locked, so a caller must not run another call of this file on
 * the same program meanwhile -- closing any descriptor of the chain's file
 * would let the lock go. The struct is large: keep it where it lives long.
 *
 * A PASS CUT SHORT between the packed file's renaming and the segment's
 * removal, or whose removal failed, leaves both, sec 2219. The next takes a
 * packed file that verifies, under its own trailer's prev, for what it is:
 * the chain is moved on to it where it had not been, the segment removed and
 * `found` counted. Packed again, it named itself as the one before it.
 */
typedef struct fzn_log_pack_stepping {
	int on;      /* a pass is under way, BEGIN to its last STEP or END */
	int fd;      /* the chain's file, locked, while `on` and not `idle` */
	int idle;    /* nothing to pack, or another instance packs */
	int phase;   /* 0 the next segment, 1 packing it, 2 checking it, 3 checking one found packed */
	int unsound; /* the one found did not hold: it is packed again */
	const fzn_hash_ops_t *hash;
	fzn_log_pack_signer_t signer;
	int has_signer;
	char dir[512];
	char (*names)[256]; /* the settled segments, oldest first */
	size_t n, at, cap, packed;
	size_t found; /* found packed already, and their segments removed */
	void *in, *out, *cc; /* the segment under way, while `phase` is 1 */
	uint8_t prev[FZN_LOG_PACK_HASH_LEN], state[FZN_LOG_PACK_HASH_LEN];
	uint8_t next[FZN_LOG_PACK_HASH_LEN];
	fzn_log_pack_verifying_t check;
} fzn_log_pack_stepping_t;

fzn_log_pack_err_t fzn_log_pack_dir_begin(fzn_log_pack_stepping_t *s, const char *dir,
                                          const char *program, const fzn_hash_ops_t *hash,
                                          const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                          uint64_t settle_us);
fzn_log_pack_err_t fzn_log_pack_dir_step(fzn_log_pack_stepping_t *s, uint64_t budget, int *done,
                                         size_t *packed);
void fzn_log_pack_dir_end(fzn_log_pack_stepping_t *s);

#endif /* FZN_LOG_PACK_H */
