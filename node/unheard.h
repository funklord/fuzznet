/*
 * WHAT THIS HOST HAS NOT HEARD YET, sec 2331.
 *
 * A device taken back -- by this person, or by a contact -- is refused by what each host
 * has been told of it. A host that just JOINED has been told nothing, and one PUT BACK FROM
 * A BACKUP only what was so when that was made: each let in by a grant, or served as the
 * contact's, a phone stolen since. So until it has heard, such a host decides about no key
 * and serves no contact: it says to ask again, which takes it a few seconds.
 *
 * KEPT IN A FILE of the state's core directory and not in the run alone: both start again
 * on the way, and a start would have forgotten it.
 *
 * OVER, as a contact pass ends:
 *   joined     another device of this person's answered the whole of it, in a pass begun once
 *              the journal was level with one; or each other it knew of has been taken out since.
 *              NOT FOR KNOWING OF NONE: whoever let it in was there, and it knows of that one only
 *              once the journal has brought it, so a join whose other went off at once ended its
 *              wait having heard nobody, and let a stolen device's key in. Nor for the wait's
 *              length, whatever it is asked.
 *   restored   two rounds past the start, and then the same; or, its catching up being over
 *              and nobody having answered, or only such as have yet to hear themselves, a pass
 *              that asked the contacts themselves: the others may be gone for good, or put back
 *              with it. THE TWO ROUNDS as no answer proves itself here: a device the backup
 *              knows may be the one stolen since, and answer first, before the one that took
 *              it back. Whoever joined after the backup shows itself (`node/newcomer.h`), and is
 *              asked, but its word ends nothing here.
 *
 * CONTACTS ARE SERVED SOONER by one put back, `told`, as the same comes true without the two
 * rounds: their own hosts are asked in that pass. What it holds is the backup's, which
 * whoever was taken back since had too.
 */
#ifndef FZN_NODE_UNHEARD_H
#define FZN_NODE_UNHEARD_H

#include <stddef.h>

#define FZN_NODE_UNHEARD_FILE ".unheard"

typedef enum fzn_node_unheard_why {
	FZN_NODE_UNHEARD_NONE = 0,
	FZN_NODE_UNHEARD_JOINED = 1,
	FZN_NODE_UNHEARD_RESTORED = 2
} fzn_node_unheard_why_t;

typedef struct fzn_node_unheard {
	fzn_node_unheard_why_t why;
	unsigned pulls;             /* journal pulls another device answered, this run */
	int level;                  /* and whether one is known to have brought the rest */
	int level_then, caught_then; /* as the pass under way began */
	int told;                   /* contacts may be served, and no key let in yet */
} fzn_node_unheard_t;

/* NOTED IN `core` that this host has joined, or was put back: 0 where it would not be. */
int fzn_node_unheard_mark(const char *core, fzn_node_unheard_why_t why);

/* AS A RUN BEGINS: what `core` says, or RESTORED where `restored`, which is then noted.
 * `*noted` 0 where that would not be, and the run goes by it all the same. */
void fzn_node_unheard_begin(fzn_node_unheard_t *u, const char *core, int restored, int *noted);

/* A ROUND'S JOURNAL: whether another device answered, and what that brought. Level with one
 * once nothing came, or at the second that answered: in an estate that writes all day there
 * is always something. */
void fzn_node_unheard_pulled(fzn_node_unheard_t *u, int answered, size_t lacked);

/* A CONTACT PASS BEGINS, `catching_up` whether this host still is (sec 1761). */
void fzn_node_unheard_round(fzn_node_unheard_t *u, int catching_up);

/* THE OTHER DEVICES of this person's, as far as this host knows. */
typedef enum fzn_node_unheard_others {
	FZN_NODE_UNHEARD_OTHERS_UNKNOWN = 0, /* none has been known here */
	FZN_NODE_UNHEARD_OTHERS_THERE = 1,
	FZN_NODE_UNHEARD_OTHERS_OUT = 2 /* each that was known is taken out */
} fzn_node_unheard_others_t;

/* AND ENDS: `others` of this person's devices, `members` how many of them
 * answered the whole of it, `unheard` how many that they have yet to hear it, `two_rounds`
 * whether that long has passed since the start. 1 where the wait ends by this, and `core` no
 * longer says it. */
int fzn_node_unheard_settled(fzn_node_unheard_t *u, const char *core, fzn_node_unheard_others_t others, size_t members,
                             size_t unheard, int two_rounds);

#endif /* FZN_NODE_UNHEARD_H */
