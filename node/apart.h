/*
 * A HOST'S STORE SET ASIDE FOR ANOTHER, project.md sec 1883: how a machine's
 * host leaves its person's estate for one of the machines' own, and how it
 * comes back.
 *
 * ONE KEY, ONE ESTATE. A host that left under its own key would be a stranger
 * and a member by the same name, and everybody who knew it would have to be
 * told which. So it goes on as a new host, with a key of its own, and the old
 * one's whole store is kept beside it, unopened, in `apart-old`: put back, the
 * host is who it was and nothing happened; let go, the machine holds nothing
 * of its person's.
 *
 * ONLY AT A START, before anything is opened, as a backup is put in place (sec
 * 1761), and each step moves names within one directory. What is under way is
 * one word in the file `apart`, written before the first move, so a start cut
 * short is gone on with at the next.
 *
 *     leaving     all there is, into apart-old
 *     arriving    apart-new's, the new host's, into place
 *     apart       the new host, with the old one's store beside it
 *     returning   the new host's, into apart-new
 *     restoring   apart-old's, into place
 *     ending      apart-old's let go, with no way back any more
 *
 * WHAT THE NEW HOST IS TO BE TOLD is `carry`, requests a line each as a client
 * writes them, done one at a time once it serves, and each struck out when it
 * has been.
 */
#ifndef FZN_NODE_APART_H
#define FZN_NODE_APART_H

#include <stddef.h>

#define FZN_APART_OLD "apart-old"
#define FZN_APART_NEW "apart-new"
#define FZN_APART_MARK "apart"
#define FZN_APART_CARRY "carry"
#define FZN_APART_CARD "carry-card"

typedef enum fzn_apart {
	FZN_APART_NONE = 0,
	FZN_APART_LEAVING = 1,
	FZN_APART_ARRIVING = 2,
	FZN_APART_IS = 3,
	FZN_APART_RETURNING = 4,
	FZN_APART_RESTORING = 5,
	FZN_APART_ENDING = 6
} fzn_apart_t;

/* WHERE IT STANDS in the state directory `core`. A mark that does not read is
 * -1, and nothing is moved by one. */
int fzn_apart_state(const char *core);

/* THE DIRECTORY A NEW HOST'S STORE IS MADE IN, under `core`, made empty and
 * 0700: 1 with it in `path`, or 0 with `*why`. Refused while one is set
 * aside already. */
int fzn_apart_prepare(const char *core, char *path, size_t cap, const char **why);

/* LEAVE at the next start: 1 once that is on the disk. `store` is the bulk
 * store's directory where it is another, or NULL, here and below. */
int fzn_apart_leave(const char *core, const char *store, const char **why);

/* COME BACK at the next start. */
int fzn_apart_return(const char *core, const char *store, const char **why);

/* AT A START, before anything is opened: what is under way, done. 1 when
 * something was, 0 when nothing is, -1 with `*why` where it would not go, to
 * be started again. ONLY BY WHO HOLDS THE CLAIM on the state directory, sec
 * 2219. */
int fzn_apart_settle(const char *core, const char *store, const char **why);

/* WHETHER `fzn_apart_settle` HAS ANYTHING TO DO, or would refuse: 1, and the
 * state is not to be read by anybody else. Nothing is touched. */
int fzn_apart_pending(const char *core);

/* TO LET THE OLD HOST'S STORE GO, with no way back from here: 1 once that is on
 * the disk, the files still to go by `fzn_apart_let_go`. The caller has asked
 * whoever it must. */
int fzn_apart_end(const char *core, const char **why);

/* UP TO `most` OF ITS FILES emptied and removed, `*files` of them: 1 when the
 * last is gone and nothing is set aside any more, 0 for more to do, -1 with
 * `*why` where one would not go, to be asked again. What a start finds under
 * way is gone on with so too, as it may be a great many. */
int fzn_apart_let_go(const char *core, const char *store, size_t most, size_t *files, const char **why);

/* ---- what the new host is told --------------------------------------------- */

/* THE NEXT LINE into `line`, NUL-ended, and how many are left with it: 0 for
 * none. One longer than `cap` is struck out and passed over. */
size_t fzn_apart_carry_next(const char *core, char *line, size_t cap);

/* THAT ONE STRUCK OUT: 1, or 0 where the disk would not. With the last of them
 * the file goes, and the card beside it. */
int fzn_apart_carry_done(const char *core);

/* THAT ONE MOVED TO THE LAST, sec 2440, to be come to again after the others: 1, or
 * 0 where it is the only one or the disk would not. */
int fzn_apart_carry_later(const char *core);

#endif /* FZN_NODE_APART_H */
