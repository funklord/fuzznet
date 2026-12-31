/* The estate's trusted set as a node keeps it: the records it has heard, the one in force,
 * and what a person's change to it is to say. project.md sec 1868; the records and how
 * they are judged are `chain/trusted_set.h`, sec 1863.
 *
 * A NODE'S ROOTS HOLD ONE (`node/roots.h`), and once its founding is here they answer by
 * it: who stands, and which acts of one who went still count. Before that, and on an
 * estate whose first device went before there was one, they answer by the root log.
 *
 * WHICH FOUNDING: the estate's first device's, and nobody else's. Its key is what every
 * host and contact knows the estate by already, so nobody has to be told a new name.
 *
 * A RECORD IS KEPT ONCE, with every signature that came for it. Each signer logs it
 * carrying their own signature alone, so that the act has one id whoever works it out
 * (`fzn_node_trusted_act`), which is what a line drawn in their acts is asked about.
 *
 * ALLOCATES, and says nothing: node/roots.c keeps the records on disk, sends them and
 * logs what was decided.
 */
#ifndef FZN_NODE_TRUSTED_H
#define FZN_NODE_TRUSTED_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/revocation.h"
#include "../chain/trusted_set.h"

/* THE LONGEST RECORD KEPT: some thirty members with ten signatures. A row of the store and
 * an object reconciled are read whole into a buffer, and this is what those hold. */
#define FZN_NODE_TRUSTED_MAX 3900u

/* HOW LONG UNTIL WHAT A NODE LET STAND is not gone back on: long enough for somebody on
 * holiday to find a device missing, and short enough that the keys of one sold last year
 * say nothing. */
#define FZN_NODE_TRUSTED_SETTLES_US (30ull * 24u * 3600u * 1000000u)

/* HOW LONG A DEVICE PUT IN CHARGE WAITS for its say, where somebody with a say who did not
 * sign could still object: sec 1862's step 4, the holder's "not everything can be rolled
 * back, keep it for now" (2026-12-22, sec 1936). */
#define FZN_NODE_TRUSTED_WAITS_US (30ull * 1000000u)
/* HOW LONG WHAT FALLBACKS ALONE SIGN WAITS, sec 1939: a week, for a person to answer it. */
#define FZN_NODE_TRUSTED_FALLBACK_US (7ull * 24u * 3600u * 1000000u)

/* NO WAIT AT ALL, for a judge asked who is in charge and not when. */
#define FZN_NODE_TRUSTED_NO_WAIT UINT64_MAX

typedef struct fzn_node_trusted_row {
	uint8_t *bytes;
	size_t len;
	uint64_t heard_us; /* when it first came here; 0 where no clock said */
	int settled;
} fzn_node_trusted_row_t;

/* ZEROED TO BEGIN WITH. */
typedef struct fzn_node_trusted {
	fzn_node_trusted_row_t *rows;
	/* EACH ROW READ, as it counts here: without the signatures of a key marked lost
	 * whose act it was after the line. Its bytes are the row's, or `kept`'s. */
	fzn_trusted_set_record_t *records;
	uint8_t **kept;
	size_t count, room;
	const fzn_trusted_set_record_t *now; /* in force; NULL before a founding */
	int in_doubt;
	/* HOW LONG UNTIL SETTLED here, 0 for FZN_NODE_TRUSTED_SETTLES_US: a test's, shorter. */
	uint64_t settles_us;
	/* THE CLOCK a week is measured by, for fallbacks (sec 1939); NULL: none is ever a week old. */
	uint64_t (*clock_us)(void);
} fzn_node_trusted_t;

/* AS MANY RECORDS OF ONE SIGNER as are taken in while none of them is settled, sec 2220: a set
 * changes a few times a year, and whoever has a key can sign a new change of it as fast as it
 * writes. One settled is not counted, and what a settled one has left behind is counted apart. */
#define FZN_NODE_TRUSTED_EACH_MAX 256u

/* WHAT TAKING ONE CAME TO. */
typedef enum fzn_node_trusted_took {
	FZN_NODE_TRUSTED_KEPT = 0,	/* new here, or with a signature that was: to be saved */
	FZN_NODE_TRUSTED_HELD = 1,	/* held already, every signature of it */
	FZN_NODE_TRUSTED_REFUSED = 2,	/* no record, or a founding that is not `genesis`'s */
	FZN_NODE_TRUSTED_ROOM = 3	/* no memory for it, or past FZN_NODE_TRUSTED_MAX */
} fzn_node_trusted_took_t;

/* WHETHER THERE IS ROOM for `r`, by who signed it, so nobody's is spent by another. */
typedef enum fzn_node_trusted_many {
	FZN_NODE_TRUSTED_FEW = 0,
	/* every one who signed it has as many here already: it is to be offered again */
	FZN_NODE_TRUSTED_WAITS = 1,
	/* as many of theirs are here that what is settled left behind, and it is another: it
	 * can never be in force, and nothing is lost with it */
	FZN_NODE_TRUSTED_NEVER = 2
} fzn_node_trusted_many_t;

/* FOR A CALLER TO ASK before it takes one from outside; one held already is always `FEW`. */
fzn_node_trusted_many_t fzn_node_trusted_many(const fzn_node_trusted_t *t, const fzn_trusted_set_record_t *r);

/* TAKE a record, its signatures checked; `*at` its row where it is held then. The set is
 * judged again by `fzn_node_trusted_judge`, once all there are have been taken. */
fzn_node_trusted_took_t fzn_node_trusted_take(fzn_node_trusted_t *t, const uint8_t genesis[FZN_PUBKEY_LEN], const uint8_t *bytes,
                                              size_t len, const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash, size_t *at);

/* JUDGE what is held. `lost` the keys marked lost here and their lines, `acts` who says
 * whether an act lies under one (NULL: none does). 0 without the memory, and then what was
 * in force is. */
struct fzn_root_hand;
int fzn_node_trusted_judge(fzn_node_trusted_t *t, const struct fzn_root_hand *lost, size_t lost_count, const fzn_act_log_ops_t *acts,
                           const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash);

/* WHETHER `key` IS IN CHARGE ONLY BY A RECORD FIRST HELD HERE under `waits_us` ago (0 for
 * FZN_NODE_TRUSTED_WAITS_US), where the set before it had somebody with a say who did not
 * sign it, and so could object: 1 with the moment it ends in `until_us` (NULL: not wanted).
 * `waits_us` FZN_NODE_TRUSTED_NO_WAIT: never.
 * A founding waits for nothing, nor a change all its members signed: one device making a
 * second, or two of two. */
int fzn_node_trusted_waiting(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN], uint64_t now_us, uint64_t waits_us,
                             uint64_t *until_us);
/* WHETHER A RECORD AFTER THE ONE IN FORCE may yet stand a week, where the set has fallbacks: judged
 * again as time passes, sec 1939. With `until_us` (NULL: not wanted) the soonest moment one of
 * them would stand, by when it was first held here; 0 where no clock said. */
int fzn_node_trusted_slow_pending(const fzn_node_trusted_t *t, uint64_t *until_us);

/* A MEMBER NOW, and no fight leaves it without a say. */
int fzn_node_trusted_stands(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN]);
/* A MEMBER NOW OR EVER, as the records in force have it. */
int fzn_node_trusted_member(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN]);
/* WHETHER AN ACT OF `key`'s COUNTS: all of one who stands, those under its line of one who
 * went or is suspended, and none of anybody else's. */
int fzn_node_trusted_counts(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t act[FZN_REVOCATION_ID_LEN],
                            const fzn_act_log_ops_t *acts);

/* WHO LET `key` IN, or with `gone` took it out, as the records in force have it: the first
 * to have signed that. 1 with them, 0 where it is not so. */
int fzn_node_trusted_by(const fzn_node_trusted_t *t, const uint8_t key[FZN_PUBKEY_LEN], int gone, uint8_t by[FZN_PUBKEY_LEN]);

/* HOW MANY MORE OF THOSE IN CHARGE must sign to take `subject` out, sec 2026: where a record
 * held here asks it out of the set in force, or of one before it, the k of the set it follows
 * less those of that set's members, fallbacks aside, who signed it -- the fewest of any such
 * record, and 1 at least while `subject` is in charge. 0 where `subject` is not in charge, or
 * no record held asks it out. `*by_signed` (NULL: not wanted) whether `by` (NULL: nobody) signed
 * one of them. */
size_t fzn_node_trusted_out_wants(const fzn_node_trusted_t *t, const uint8_t subject[FZN_PUBKEY_LEN], const uint8_t *by,
                                  int *by_signed);

/* AND HOW MANY MORE TO PUT `subject` IN, sec 2034: of the records held that follow the set in
 * force with `subject` in charge, the k of that set less its members, fallbacks aside, who signed
 * it -- the fewest, and 1 at least. 0 where `subject` is in the set in force, or nothing held
 * asks it in. */
size_t fzn_node_trusted_in_wants(const fzn_node_trusted_t *t, const uint8_t subject[FZN_PUBKEY_LEN]);

/* THE ID OF `signer`'s act in signing the record of row `at`. 0 where it did not. */
int fzn_node_trusted_act(const fzn_node_trusted_t *t, size_t at, const uint8_t signer[FZN_PUBKEY_LEN], const fzn_hash_ops_t *hash,
                         uint8_t act[FZN_TRUSTED_SET_ID_LEN]);

/* WHAT A PERSON'S CHANGE COMES TO. */
typedef enum fzn_node_trusted_made {
	FZN_NODE_TRUSTED_MADE = 0,
	FZN_NODE_TRUSTED_ALREADY = 1,	/* it is so already, or this key has said so */
	FZN_NODE_TRUSTED_NOT_ONE = 2,	/* `by` has no say, nor had when `subject` was one */
	FZN_NODE_TRUSTED_WAS_ONE = 3,	/* `subject` went before, and one that went stays out */
	FZN_NODE_TRUSTED_LAST = 4,	/* it would leave nobody */
	FZN_NODE_TRUSTED_FAILED = 5	/* no room for it, or the signer would not run */
} fzn_node_trusted_made_t;

/* `subject` PUT IN AS A FALLBACK, sec 1939: a machine's own key in an estate's set, which by
 * itself changes the set only a week on and only unanswered. As `fzn_node_trusted_make`. */
fzn_node_trusted_made_t fzn_node_trusted_make_fallback(const fzn_node_trusted_t *t, const uint8_t subject[FZN_PUBKEY_LEN],
                                                       const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                                       const fzn_hash_ops_t *hash, uint8_t *out, size_t *len);

/* k MADE `k`, the members as they are, signed by `by` (sec 1937): beside one asked for
 * already. It counts with the signatures of k as it was, so raising it takes no more than
 * any change, and lowering it no less. ALREADY where it is so; NOT_ONE for one with no say,
 * or under a halt; FAILED for a k of none or past the members. */
fzn_node_trusted_made_t fzn_node_trusted_k(const fzn_node_trusted_t *t, uint8_t k, const uint8_t by[FZN_PUBKEY_LEN],
                                           const fzn_sign_ops_t *sign, uint8_t *out, size_t *len);

/* WRITE into `out` (FZN_NODE_TRUSTED_MAX) the record that lets `subject` in, or with
 * `remove` takes it out at `cut` (NULL: none of its acts kept), signed by `by`.
 *
 * ONE ASKED FOR ALREADY IS SIGNED, rather than a second made beside it: that is how the
 * others outnumber a thief.
 *
 * A REMOVAL GOES BEFORE WHAT IT UNDOES and not on top of it: from the set as it was before
 * the first change `subject` signed past `cut`, so whoever a thief let in is not in what
 * they are answered with, and the set as it was when `by` was last in it, so one who was
 * put out can answer at all. Never from before what is settled. What somebody else changed
 * meanwhile goes too, and their host asks for it again (`fzn_node_roots_tend`). */
fzn_node_trusted_made_t fzn_node_trusted_make(const fzn_node_trusted_t *t, int remove, const uint8_t subject[FZN_PUBKEY_LEN],
                                              const uint8_t *cut, const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                              const fzn_hash_ops_t *hash, const fzn_act_log_ops_t *acts, uint8_t *out,
                                              size_t *len);

/* A HALT, sec 1931: the record that keeps the set in force as it is, each member's acts kept to
 * the cut `gone` gives it (`gone_count` of them, put in order here), signed by `by`, a member
 * of it. While it stands nobody has a say, and only a lift follows: a change signed by more
 * than one device can give, or `fzn_node_trusted_unhalt` by everybody who pressed it. ALREADY
 * where `by` pressed one on this record. ONE PRESSED ALREADY IS SIGNED, the one that stands or
 * else the one `fzn_node_trusted_halt_wants` counts, with its cuts, rather than a second made
 * beside it (sec 2034): at k above one, that is how it comes to stand. */
fzn_node_trusted_made_t fzn_node_trusted_halt(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN], fzn_trusted_gone_t *gone,
                                              size_t gone_count, const fzn_sign_ops_t *sign, uint8_t *out, size_t *len);
/* AND TAKEN BACK by one who pressed it: the set as it was, signed by `by`. NOT_ONE where `by`
 * pressed no halt that stands. */
fzn_node_trusted_made_t fzn_node_trusted_unhalt(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                                                uint8_t *out, size_t *len);
/* HOW MANY MORE OF THOSE IN CHARGE must press the halt asked for before it stands, sec 2034: k
 * less those of the set in force who signed the one each press signs (the most signed, of two
 * alike the lower id). 0 where one stands, or none is asked. `*by_signed` (NULL: not wanted)
 * whether `by` (NULL: nobody) signed it. */
size_t fzn_node_trusted_halt_wants(const fzn_node_trusted_t *t, const uint8_t *by, int *by_signed);
/* WHETHER `by` SIGNED A HALT pressed on the set in force, whichever. */
int fzn_node_trusted_pressed(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN]);
/* AND HOW MANY MORE the lift `by` (NULL: anybody) signed wants before the halt is lifted: of
 * those who pressed it, or toward more than one device can give, the fewer. 0 where none stands,
 * or no lift `by` signed is asked. */
size_t fzn_node_trusted_unhalt_wants(const fzn_node_trusted_t *t, const uint8_t *by);
/* THE HALT THAT STANDS, the first, or NULL. */
const fzn_trusted_set_record_t *fzn_node_trusted_halted(const fzn_node_trusted_t *t);

/* WHAT `by`, PUT OUT, SIGNS BESIDE, sec 2032: a record held that takes out a key which
 * itself put `by` out -- signed by that key, `by` in the set it follows and not in its own --
 * where `by` is in the set the record follows, is not taken out by it, and has not signed it.
 * A stolen device that took the others out while they were off, and was taken out by one of
 * them, is two in charge each leaving out the other, which nobody with neither's hand judges
 * (sec 1868's fight); a third that the thief put out is on one side, and says so. A thief can
 * make nobody sign against a key that never put them out. None that follows a halted set, sec
 * 2175: that would lift the halt with one person's act. The first such record's row, or -1;
 * `fzn_node_trusted_sign_beside` signs it. */
long fzn_node_trusted_put_out_answer(const fzn_node_trusted_t *t, const uint8_t by[FZN_PUBKEY_LEN]);
fzn_node_trusted_made_t fzn_node_trusted_sign_beside(const fzn_node_trusted_t *t, size_t at, const uint8_t by[FZN_PUBKEY_LEN],
                                                     const fzn_sign_ops_t *sign, uint8_t *out, size_t *len);

/* WHAT HAS STOOD HERE LONG ENOUGH is settled: the rows whose mark is new into `fresh`
 * by calling `saved`, which answers 0 where it could not keep one and it is then not. */
size_t fzn_node_trusted_settle(fzn_node_trusted_t *t, uint64_t now_us, int (*saved)(void *ctx, size_t row), void *ctx);

/* SETTLED ON THE WORD OF THE HOST THAT LET THIS ONE IN, sec 1930: the record `id` and every one
 * before it, where `id` is held, as `fzn_node_trusted_settle` marks them; how many were new.
 * Judge again after, as the set in force may be another then. */
size_t fzn_node_trusted_settle_to(fzn_node_trusted_t *t, const uint8_t id[FZN_TRUSTED_SET_ID_LEN],
                                  int (*saved)(void *ctx, size_t row), void *ctx);

/* THE NEWEST SETTLED HERE of the set in force: 1 with its id. */
int fzn_node_trusted_settled_id(const fzn_node_trusted_t *t, uint8_t id[FZN_TRUSTED_SET_ID_LEN]);

void fzn_node_trusted_free(fzn_node_trusted_t *t);

#endif /* FZN_NODE_TRUSTED_H */
