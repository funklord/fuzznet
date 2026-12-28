/* What this host has received from each issuer, and what it has applied.
 *
 * Reception and finalisation are different questions and this file keeps them
 * apart, because every distributed configuration bug lives in the gap between
 * them. "I have the record" and "I have acted on it" diverge whenever applying
 * can fail, be deferred, or need a reboot -- and a system that tracks only the
 * first cannot tell a sibling that is behind from one that is broken.
 *
 * A POSITION IS PER (ISSUER, STREAM), NOT PER ISSUER. One sequence space per
 * issuer cannot serve recipients with different entitlements: a recipient not
 * allowed to see some records develops holes it may never fill, and a journal
 * that refuses gaps -- correctly -- then leaves it asking for ever for
 * something nobody will send. See `record/record.h` on the `stream` field.
 *
 * ORDER COMES FROM SEQUENCES, NOT CLOCKS. Each issuer numbers each of its own
 * streams from 1 upwards. Per issuer rather than globally because a global sequence
 * needs consensus and this design has none: two hosts that never speak must
 * still be able to issue. `issued_at` exists for display and policy and is
 * never consulted here, because clocks disagree and sequences do not.
 *
 * A GAP IS NOT AN ERROR, IT IS AN INSTRUCTION. `FZN_JOURNAL_ERR_GAP` means a
 * record arrived that is real, in order, and too far ahead -- so something in
 * between exists and has not been seen. That is exactly the condition a
 * distribution layer acts on, by asking for what is missing. It is reported
 * rather than papered over, and `fzn_journal_next` says what to ask for. A
 * journal that silently accepted the jump would leave a hole nobody could
 * later detect, which is how a permission that was revoked comes back.
 *
 * WHAT IT DOES NOT DO. It does not verify signatures -- `record.h` does. It
 * does not decide whether an issuer may say a thing -- a capability does. It
 * does not store records: it stores the two numbers that say what is needed
 * next, so that a consumer may hold the bodies wherever it likes, in memory,
 * on disk, or not at all.
 */

#ifndef FZN_JOURNAL_H
#define FZN_JOURNAL_H

#include "record.h"

#include <stddef.h>
#include <stdint.h>

typedef enum fzn_journal_err {
	FZN_JOURNAL_OK = 0,
	FZN_JOURNAL_ERR_MALFORMED = -1,
	/* Seen before. Not a fault: a distribution layer that asks two
	 * siblings for the same range gets one of these, and dropping it
	 * quietly is correct. Distinguished from OK so a caller can tell a new
	 * statement from an echo without storing it twice. */
	FZN_JOURNAL_ERR_DUPLICATE = -2,
	/* Ahead of what is held. Something in between exists. See the header
	 * comment: this is the distribution layer's cue, not a refusal to be
	 * retried unchanged. */
	FZN_JOURNAL_ERR_GAP = -3,
	/* No room to track another issuer.
	 *
	 * REFUSED RATHER THAN EVICTED, for the reason `frame/freshness.h`
	 * refuses a full replay window: dropping an issuer to make room forgets
	 * what was seen from it, and the next record from that issuer is then
	 * accepted at any sequence -- which readmits everything it ever sent.
	 * A visible refusal a consumer can alarm on is the smaller harm. */
	FZN_JOURNAL_ERR_FULL = -4,
	/* Nothing has been received from this issuer, so there is nothing to
	 * confirm applied. */
	FZN_JOURNAL_ERR_UNKNOWN_ISSUER = -5,
	/* Confirming further than was received. A consumer claiming to have
	 * applied a record it never got is a bug worth naming rather than
	 * clamping, because the alternative is a sibling reporting itself up to
	 * date on records nobody sent it. */
	FZN_JOURNAL_ERR_NOT_RECEIVED = -6,
	/* A record that does not extend the chain this journal holds, sec 500:
	 * its `prev` is not the id of the record at the head, or it is a second,
	 * different record at the head's own sequence. Two records from one
	 * issuer with one predecessor is a key used in two places -- what a
	 * stolen key looks like -- and the second is refused rather than
	 * followed, so what a host holds is one line whichever copy came first. */
	FZN_JOURNAL_ERR_FORK = -7,
	/* A record its caller would not learn (`refuse` below), sec 1781: a
	 * restored device's own, put aside, offered back by a device that took
	 * it before the device was mended. */
	FZN_JOURNAL_ERR_REFUSED = -8,
} fzn_journal_err_t;

/* One issuer's position. `received` is the highest CONTIGUOUS sequence held:
 * contiguous, so that it doubles as "everything up to here is present". */
typedef struct fzn_journal_entry {
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t received;
	uint64_t applied;
	/* THE ID OF THE RECORD AT `received`, sec 500, kept by
	 * `fzn_journal_admit_chained`: what the next record's `prev` must name.
	 * `has_head` is 0 while it is not known -- a stream anchored part way,
	 * whose first record is then taken on its word -- and 1 from the start
	 * of a stream followed from the beginning, whose head is all-zero. */
	uint8_t head[FZN_RECORD_ID_LEN];
	int has_head;
	/* A FORK SEEN, sec 506: set when `fzn_journal_admit_chained` refused a
	 * record as a second branch, and never cleared. The branch held stays
	 * held; what the mark says is that its issuer's key signed in two
	 * places, so nothing may treat the held branch's head as the issuer's
	 * last word. */
	int forked;
} fzn_journal_entry_t;

/* Declared, not included. sec 209. */
struct flog_t;

typedef struct fzn_journal {
	fzn_journal_entry_t *entries;
	size_t capacity;
	size_t used;
	/* Where this journal says what happened, or NULL for silence. */
	struct flog_t *log;
	/* AN INDEX, sec 1048, the caller's: each slot 0 or an entry's place plus
	 * one, found by its stream and issuer, `index_cap` a power of two at least
	 * twice `capacity`. NULL for none, when a stream is found by a scan. */
	uint32_t *index;
	size_t index_cap;
	/* A RECORD NOT TO BE LEARNT, sec 1781: asked of each chained record before
	 * it is admitted, nonzero refusing it with FZN_JOURNAL_ERR_REFUSED. NULL,
	 * as `fzn_journal_init` leaves it, asks nothing. */
	int (*refuse)(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
	              const uint8_t id[FZN_RECORD_ID_LEN]);
	void *refuse_ctx;
	/* WHETHER A RECORD OF THE STORE IS OFFERED to another host, NULL for every one: 0 for
	 * one that was changed there, which the other refuses by its signature, and with it
	 * what the answer carries after it. */
	int (*offers)(void *ctx, fzn_record_t rec);
	void *offers_ctx;
	/* ONE THAT SAYS NOTHING IS HERE WAS TAKEN IN, sec 2178 (`fzn_record_nothing`), for whoever
	 * asks another host for the record. NULL for nobody. */
	void (*lost)(void *ctx, fzn_record_t rec);
	void *lost_ctx;
} fzn_journal_t;

/*
 * Give this journal somewhere to say what happened, or NULL to silence it.
 *
 * sec 212. Two things it knows that no return value carries. A GAP says
 * records were missed and not HOW MANY -- the distance between what arrived
 * and what was expected is the difference between one lost datagram and a
 * peer that has been unreachable for an hour. And FULL means this host can no
 * longer track a new issuer at all, which this module refuses rather than
 * evicting because "forgetting an issuer readmits everything it ever sent".
 *
 * Subsystem `record/journal`. The log is borrowed and must outlive the
 * journal.
 */
void fzn_journal_set_log(fzn_journal_t *journal, struct flog_t *log);

/* Point a journal at caller-owned entries. */
fzn_journal_err_t fzn_journal_init(fzn_journal_t *journal, fzn_journal_entry_t *entries,
                                    size_t capacity);

/* LARGER ENTRIES OF THE CALLER'S, sec 704: the journal moved onto `entries`
 * of `capacity`, which must outlive it, what it follows copied over.
 * MALFORMED for room smaller than what it follows. */
fzn_journal_err_t fzn_journal_use(fzn_journal_t *journal, fzn_journal_entry_t *entries,
                                   size_t capacity);

/* AN INDEX OF THE CALLER'S, sec 1048: `slots` of `cap`, which must outlive it,
 * filled from what the journal follows. Without one a stream is found by a scan
 * of every entry, so following N streams cost N squared -- 7.5 minutes for
 * 70000 (sec 1047). `cap` a power of two at least twice the capacity, else
 * MALFORMED; a later `fzn_journal_use` past half of it drops the index, which
 * the caller gives again. */
fzn_journal_err_t fzn_journal_index(fzn_journal_t *journal, uint32_t *slots, size_t cap);

/* Offer a record's position. Advances `received` by exactly one on success.
 *
 * ADMITTING DOES NOT ADOPT. A stream this journal is not already following is
 * refused with `FZN_JOURNAL_ERR_UNKNOWN_ISSUER`, whatever sequence the record
 * carries -- 1 included. Following a stream is `fzn_journal_anchor`, and it is
 * a decision rather than a consequence of receiving something.
 *
 * This used to open a stream implicitly at sequence 1, which was safe when a
 * position was per ISSUER: the key space was the set of keys an attacker
 * holds. `stream` is a uint32 the issuer picks freely, and adding it
 * multiplied that space by 2^32. One authorised key could then fill a journal
 * with streams nobody chose, and no other issuer could ever be followed again
 * -- permanently, since there is no forget and the section above says why
 * there cannot be one.
 *
 * `record/sync.h` already claimed this protection whole. It refuses to ASK a
 * peer about a stranger, on the reasoning that "record/journal.h already makes
 * adopting an issuer deliberate"; a PUSHED record was adopted anyway, and
 * `fzn_sync_plan_offer` means unsolicited pushes are part of the design.
 *
 * The record itself is not stored and not verified here; a caller that admits
 * an unverified record has skipped a step this module cannot see. */
fzn_journal_err_t fzn_journal_admit(fzn_journal_t *journal,
                                     const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                                     uint64_t seq);

/* ADMIT A RECORD AS A LINK IN ITS STREAM'S CHAIN. sec 500.
 *
 * `fzn_journal_admit`, plus the chain: the record must name the held head as
 * its `prev`, and its `id` -- the hash of its whole bytes -- becomes the head.
 * FORK for a record whose `prev` is not the head, and for a second, different
 * record at the head's own sequence; neither moves anything. A stream whose
 * head is not known (anchored part way) takes its first record's word.
 *
 * AN ID NOT KNOWN (`record/record.h`), which only a record that says nothing is here has
 * or names, is no fork: the next is then taken at its word, as after an anchor.
 *
 * WHAT THIS CANNOT SEE is a different record at a sequence below the head:
 * the journal keeps one id, not the stream. Holding the records is
 * `record/store.h`'s, which is where a cut is judged too
 * (`fzn_record_store_stands`). */
fzn_journal_err_t fzn_journal_admit_chained(fzn_journal_t *journal,
                                            const uint8_t issuer[FZN_PUBKEY_LEN],
                                            uint32_t stream, uint64_t seq,
                                            const uint8_t prev[FZN_RECORD_ID_LEN],
                                            const uint8_t id[FZN_RECORD_ID_LEN]);

/* Start following an issuer from `seq`, deliberately.
 *
 * A new issuer's first record is a decision rather than a fact: accepting
 * whatever sequence arrives lets a stranger start at a large number and
 * suppress everything real that follows, while insisting on 1 makes it
 * impossible to join a stream already in progress. So the choice is the
 * caller's and it is explicit -- which is also what makes a deliberate
 * re-anchor after a restore distinguishable from a gap.
 *
 * `seq` of ZERO means "follow this issuer from the beginning": an entry with
 * nothing received yet. That is what the reservation of sequence zero is for,
 * and it is what a host does when it decides to care about an issuer it has
 * heard of but never received from -- which `record/sync.h` requires before
 * it will fetch anything, deliberately. Anchoring at zero twice is a
 * duplicate rather than a rewind. */
fzn_journal_err_t fzn_journal_anchor(fzn_journal_t *journal,
                                      const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                                      uint64_t seq);

/* Record that everything up to `seq` from this issuer has been APPLIED.
 *
 * Separate from admission because that is the whole point of the file: a
 * sibling that has received a rule and not yet applied it is in a different
 * state from one that has, and only the second is safe to depend on. */
fzn_journal_err_t fzn_journal_confirm(fzn_journal_t *journal,
                                      const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                                      uint64_t seq);

/* THE ENTRY OF `issuer`'s `stream`, found by the index where the journal
 * has one, or NULL where it follows no such stream. sec 2075: a caller's own
 * scan of the entries, `node/journal.c`'s, was 41 per cent of a member's work
 * at 300 hosts, a cut of every stream finding each by a scan. */
fzn_journal_entry_t *fzn_journal_entry(const fzn_journal_t *journal,
                                       const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream);

/* The sequence this host wants next from `issuer`, which is what a
 * distribution layer asks for. Returns 1 for an issuer never seen.
 *
 * Never returns zero, which is reserved. A stream that has run to
 * UINT64_MAX is exhausted and answers UINT64_MAX: there is no next
 * sequence, and `fzn_journal_admit` refuses that value as a duplicate. */
uint64_t fzn_journal_next(const fzn_journal_t *journal,
                          const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream);

/* How far behind applying is: received minus applied, zero when settled. */
uint64_t fzn_journal_pending(const fzn_journal_t *journal,
                             const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream);

/* A short name for `fzn_journal_err_t`. Never NULL. */
const char *fzn_journal_err_str(fzn_journal_err_t err);

#endif /* FZN_JOURNAL_H */
