/*
 * A RESTORED HOST'S OWN STREAMS MENDED, sec 1764. A device restored from a
 * backup (`node/backup_file.h`) waits for another of the user's to tell it what
 * it wrote after the backup was made. Where none answers in time it goes on,
 * and what it writes then takes sequence numbers that another, only asleep,
 * holds other records under. The two lines never meet again: each refuses the
 * other's as a fork, and what the restored device does is heard by nobody.
 *
 * SO WHERE EACH OWN STREAM ENDED IS NOTED before it goes on. Should a fork of
 * one be met with another device, what was written since is put aside, the
 * stream taken back to there, the true line learnt from the other, and what
 * was put aside written again after it. The records are new; what they say is
 * not, and the rows they made are there already.
 *
 * AT A START, as everything that follows a stream by its numbers reads it from
 * its base then: the fork is marked, and the node starts again in place. Every
 * step leaves the state directory such that the next start goes on from it.
 *
 * THE NOTE IS KEPT once made (sec 1776). That no fork was met says little: two
 * lines as long as each other are offered to nobody, and the device that answers
 * may be one that lacks the true line too. It ends when the streams' history here
 * begins past it, so that nothing could be taken back; when three mendings have
 * taught nothing, the fork being one that no taking back mends; or with no other
 * device to meet.
 *
 * IN THE STATE DIRECTORY: `.mend`, lines of text -- the state and how many
 * mendings taught nothing, then STREAM AFTER LAST FROM a stream, LAST 0 until
 * something is put aside -- and the
 * records put aside as a record store of their own in `.mend-aside`. Neither
 * is in a backup.
 *
 * WHAT CANNOT BE READ IS SAID TO BE LOST, sec 2178, and never signed anew as genuine: a
 * record gone from the disk before it was put aside, or there. Where nothing came between it
 * is said under its own number, and else at the end with the number it had: either way the
 * stream itself has it, and it is asked after as any that is lost (`node/journal_lost.h`).
 */
#ifndef FZN_NODE_MEND_H
#define FZN_NODE_MEND_H

#include "journal.h"

#define FZN_MEND_NOTES ".mend"
#define FZN_MEND_NOTES_NEW ".mend-new"
#define FZN_MEND_ASIDE ".mend-aside"

typedef struct fzn_mend {
	const char *core; /* the state directory */
	fzn_node_journal_t *journal;
	const uint8_t *self;
	const fzn_sign_ops_t *sign;
} fzn_mend_t;

typedef enum fzn_mend_state {
	FZN_MEND_NONE = 0,
	FZN_MEND_NOTED = 1,  /* going on, where each stream ended known */
	FZN_MEND_FORKED = 2, /* a fork met: `fzn_mend_take_back` at the next start */
	FZN_MEND_TAKEN = 3,  /* taken back, and to be put again once caught up */
	FZN_MEND_PUTTING = 4, /* being put again: `fzn_mend_put_again` goes on */
	FZN_MEND_TAKING = 5, /* all of it aside, and not all of it taken back: `fzn_mend_take_back` goes on */
} fzn_mend_state_t;

fzn_mend_state_t fzn_mend_state(const char *core);

/* NOTE where this node's own streams end now: 1, or 0 when it would not keep. */
int fzn_mend_note(const fzn_mend_t *m);

/* AND ONE STREAM NOTED to have ended at `after`, or lower where it was noted so: it went
 * another way from there (`fzn_node_journal_t.parted`), with no restore. 1, or 0. */
int fzn_mend_note_at(const char *core, uint32_t stream, uint64_t after);

/* A FORK MET: 1 marked, 0 with nothing noted, or no more to be gained by it -- the
 * note gone then -- or a mark that would not keep. */
int fzn_mend_fork(const fzn_mend_t *m);

/* WHAT WAS WRITTEN SINCE PUT ASIDE, and the streams taken back: 1 with `*n`
 * records aside, 0 when it would not go, the streams as they were. Asked again
 * after a start cut short, it goes on. TAKEN from then: what is learnt after is
 * the true line, and is not to be put aside.
 *
 * NOTHING OF THIS HOST'S OWN IS WRITTEN WHILE TAKING OR TAKEN (`journal->catching_up`): it would be
 * in neither line. */
int fzn_mend_take_back(const fzn_mend_t *m, size_t *n);

/* WHAT WAS PUT ASIDE WRITTEN AGAIN after what each stream holds now, each with the time it had,
 * `*n` of them this time: 1 when none is left and all are on the disk, each stream noted
 * from where the true line ended. Where a stream taught nothing they are the very records
 * they were, sec 2184, which another may hold by now. `*lost` of all of them cannot be read
 * and are said to be lost. 0 cut short, PUTTING from then on, and called again it goes on,
 * however far it had got and whatever else was written since. */
int fzn_mend_put_again(const fzn_mend_t *m, size_t *n, size_t *lost);

/* WHETHER TO REFUSE A RECORD OFFERED, sec 1781, for `fzn_journal_t.refuse` while
 * TAKEN: 1 for one of this node's own that is the one put aside at that place --
 * a device that took what this one wrote alone offering it back, which is not
 * the true line and would be learnt as it and written again after itself. */
int fzn_mend_refuses(const fzn_mend_t *m, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                     const uint8_t id[FZN_RECORD_ID_LEN]);

/* The marks gone: nothing to mend. */
void fzn_mend_over(const char *core);

#endif /* FZN_NODE_MEND_H */
