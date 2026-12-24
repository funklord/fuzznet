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

#endif /* FZN_NODE_TWIN_H */
