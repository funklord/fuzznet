/*
 * A DEVICE OF THIS PERSON'S THAT THIS HOST DOES NOT KNOW, sec 2380.
 *
 * A phone is backed up, a laptop joins, the phone is lost and its backup put on another: the
 * one put back never heard of the laptop, dropped what it sent, and the two never spoke again
 * unless a third was about that knew both. So a member that one of its own estate leaves
 * unanswered SHOWS WHO IT IS: its contact card, in the request that a contact sends one that may
 * have forgotten it (sec 2192), here with this estate's own key as its owner.
 *
 * WHAT IS SHOWN PROVES ITSELF, to a host that holds no more than its backup: each grant of the
 * chain is signed by who gave it, the first by one in charge here, and none of them is taken
 * back as far as is known here. Judged whole before anything is kept, so what fails leaves
 * nothing behind. Then the grants and the prekey are taken through the door by which they come
 * in a round (`fzn_node_apply_object`), and the newcomer is a member like another.
 *
 * AND WHAT IT DOES NOT PROVE is that it was not taken out since the backup: a thief's laptop
 * shows the same. So for a time it is ASKED AND NOT SERVED, and given nothing: what it says is
 * signed by whom it is of, and another device that knows better has its turn. `waits`.
 *
 * PURE but for the store that `ap` writes: times are the caller's.
 */
#ifndef FZN_NODE_NEWCOMER_H
#define FZN_NODE_NEWCOMER_H

#include <stddef.h>
#include <stdint.h>

#include "apply.h"
#include "../prekey/prekey.h"

typedef enum fzn_node_newcomer_verdict {
	FZN_NODE_NEWCOMER_TAKEN = 0,
	/* Its chain does not hold here: of nobody in charge, of another capability, run out, or
	 * a key in it taken back. Nothing was kept. */
	FZN_NODE_NEWCOMER_REFUSED = 1,
	/* It holds, and the store or the index would not take it: shown again, it may. */
	FZN_NODE_NEWCOMER_NOT_KEPT = 2
} fzn_node_newcomer_verdict_t;

/* THE DEVICE `record` NAMES, by its chain of `hop_count` hops from the root: judged, and then
 * kept. The chain's signatures are at most FZN_CHAIN_MAX_HOPS, the record's one more. */
fzn_node_newcomer_verdict_t fzn_node_newcomer_take(fzn_node_apply_t *ap, const uint8_t (*hops)[FZN_HOP_LEN],
                                                   size_t hop_count, const uint8_t record[FZN_PREKEY_LEN_TOTAL]);

/* THOSE TAKEN SO IN THIS RUN and not yet served, each since when. */
typedef struct fzn_node_newcomer {
	uint8_t key[FZN_PUBKEY_LEN];
	uint64_t since_ms;
} fzn_node_newcomer_t;

/* AS MANY AT ONCE: a person's devices joined since a backup. Only who shows a chain that holds
 * comes here, and a stolen device that may let others in can make as many as it likes. */
#define FZN_NODE_NEWCOMERS_MAX 32u

typedef struct fzn_node_newcomers {
	fzn_node_newcomer_t at[FZN_NODE_NEWCOMERS_MAX];
	size_t n;
} fzn_node_newcomers_t;

/* NOTED at `now_ms`, or already: 1, or 0 with no room. */
int fzn_node_newcomers_note(fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN], uint64_t now_ms);
const fzn_node_newcomer_t *fzn_node_newcomers_find(const fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN]);
/* Served now, or taken out. */
void fzn_node_newcomers_drop(fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN]);

/* WHETHER `key`, one of the estate's, is asked and not served yet. `served` where this host
 * serves it already, which a newcomer's arrival changes nothing of. `restored`: this host was put
 * back from a backup and has not heard yet what was taken back since (sec 2331), so whoever it
 * does not serve is new to it, however it came to know of them and whatever start came between;
 * else until `wait_ms` past its being taken. */
int fzn_node_newcomer_waits(const fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN], int served, int restored,
                            uint64_t now_ms, uint64_t wait_ms);

#endif /* FZN_NODE_NEWCOMER_H */
