/*
 * TWO HOSTS RUNNING AS ONE, project.md sec 1967.
 *
 * A device restored from its backup (`node/backup_file.h`, sec 1761) while the
 * one it came from is still on, or is switched on again later: both sign as
 * one key, each writes its own line of that key's streams, and the hosts that
 * hear both keep the one they had first and refuse the other as a fork, round
 * after round. Nothing else says so: both go on as one, a friend's lines reach
 * one of them, and what the other does is heard by nobody.
 *
 * WHAT TELLS IT FROM A RESTORE'S OWN FORK is that both lines go on. A restored
 * device meets the line the lost one wrote after its backup once, and mends
 * (`node/mend.h`); a third device follows the mended line (`node/fork_follow.h`)
 * and the fork is over. A line refused again, minutes later, that has grown
 * meanwhile, is a key signing in two places now.
 *
 * SO EACH MEETING IS NOTED: the key, the end of the other line as read, and
 * when. A key is judged two hosts once the other line has moved on between
 * meetings at least `apart_ms` apart, and stays judged until nothing has been
 * met of it for `hold_ms`. A fork followed is a fork over, and forgets it.
 *
 * Grown as keys are met, on the heap: no cap of its own (the holder, sec 703).
 */
#ifndef FZN_NODE_TWIN_H
#define FZN_NODE_TWIN_H

#include <stddef.h>
#include <stdint.h>

#include "../record/record.h"
#include "../chain/chain.h"

/* AT LEAST THIS FAR APART, two meetings of one key's two lines, the other
 * line moved on between them: longer than a restore's mending takes. */
#define FZN_TWIN_APART_MS (3u * 60000u)
/* AND JUDGED until nothing is met of it for this long. */
#define FZN_TWIN_HOLD_MS (30u * 60000u)

typedef struct fzn_twin_row {
	uint8_t key[FZN_PUBKEY_LEN];
	uint8_t line[FZN_RECORD_ID_LEN]; /* the other line's end when first met */
	uint64_t first_ms;              /* when first met */
	uint64_t moved_ms;              /* when met with the other line moved on; 0 not yet */
	uint64_t last_ms;               /* when last met */
} fzn_twin_row_t;

typedef struct fzn_twin {
	fzn_twin_row_t *rows;
	size_t used, cap;
} fzn_twin_t;

/* A FORK OF `key`'S STREAM MET, the other line ending at `line`: 1 noted, 0
 * with no memory to note it. */
int fzn_twin_met(fzn_twin_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t line[FZN_RECORD_ID_LEN],
                 uint64_t now_ms);

/* THE FORK OF `key` OVER, followed: forgotten. */
void fzn_twin_over(fzn_twin_t *t, const uint8_t key[FZN_PUBKEY_LEN]);

/* WHETHER ROW `i` IS TWO HOSTS NOW, by the rule above. */
int fzn_twin_judged(const fzn_twin_t *t, size_t i, uint64_t now_ms, uint64_t apart_ms, uint64_t hold_ms);

/* ROWS NOT MET FOR `hold_ms` let go. */
void fzn_twin_forget(fzn_twin_t *t, uint64_t now_ms, uint64_t hold_ms);

void fzn_twin_free(fzn_twin_t *t);

/*
 * A FRIEND THE ONLY THIRD, sec 2064. A person with one device restores its
 * backup on another while the first still runs -- stolen, or found and
 * switched on again. No device of theirs holds the line the two fork
 * against, so nothing above meets them. A friend's host does: both copies
 * talk to it, each as that key. It reaches only one of them -- its target
 * for the key is one address -- so it judges by what they show it.
 *
 * SO EACH HOST SHOWS EACH CONTACT ITS OWN HEAD, whole and signed, every
 * round, and is shown back the head last shown there as its key
 * (`fzn_twin_shown_swap`). One device holds what it showed last time. A copy
 * shown a record of its own key it never held says so to the friend; a
 * restore alone is shown its old line's end once, and its own ever after.
 * So "not held", met again at least `apart_ms` after it was first met,
 * means the other copy showed itself in between: two hosts, judged on both
 * sides (`fzn_twin_apart_*`) while it was met within `hold_ms`.
 */
typedef struct fzn_twin_shown_row {
	uint8_t key[FZN_PUBKEY_LEN];
	uint8_t *record; /* the head last shown as `key`, whole, on the heap */
	size_t len;
} fzn_twin_shown_row_t;

typedef struct fzn_twin_shown {
	fzn_twin_shown_row_t *rows;
	size_t used, cap;
} fzn_twin_shown_t;

/* `key` SHOWS ITS HEAD `record`: the one shown before as `key` copied into
 * `prev` (`cap` bytes) and its length into `*prev_len`, 0 for none; then
 * `record` kept in its place. 1, or 0 with no memory and nothing changed. */
int fzn_twin_shown_swap(fzn_twin_shown_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t *record, size_t len,
                        uint8_t *prev, size_t cap, size_t *prev_len);

void fzn_twin_shown_free(fzn_twin_shown_t *t);

typedef struct fzn_twin_apart_row {
	uint8_t key[FZN_PUBKEY_LEN];
	uint8_t whose[FZN_PUBKEY_LEN]; /* the friend, or the contact the key is a device of */
	uint64_t first_ms, last_ms;
} fzn_twin_apart_row_t;

typedef struct fzn_twin_apart {
	fzn_twin_apart_row_t *rows;
	size_t used, cap;
} fzn_twin_apart_t;

/* A HEAD OF `key`'S NOT HELD by the copy it was shown to, `whose` the
 * other side: 1 noted, 0 with no memory to note it. */
int fzn_twin_apart_met(fzn_twin_apart_t *t, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t whose[FZN_PUBKEY_LEN],
                       uint64_t now_ms);

/* WHETHER ROW `i` IS TWO HOSTS NOW: met again at least `apart_ms` after it
 * was first met, and last within `hold_ms`. */
int fzn_twin_apart_judged(const fzn_twin_apart_t *t, size_t i, uint64_t now_ms, uint64_t apart_ms, uint64_t hold_ms);

/* ROWS NOT MET FOR `hold_ms` let go: met again after, they begin anew. */
void fzn_twin_apart_forget(fzn_twin_apart_t *t, uint64_t now_ms, uint64_t hold_ms);

void fzn_twin_apart_free(fzn_twin_apart_t *t);

#endif /* FZN_NODE_TWIN_H */
