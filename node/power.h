/* TOLD WHO HAS A SAY, sec 1874: the estate's devices, which are in charge, and its rules,
 * as this host last saw them, and each change until the person here has seen it.
 *
 * A device in other hands lets another in, puts it in charge or writes itself a rule, and
 * every record of that is in order. What it cannot be is unseen: sec 1862 has every act
 * that gives power told to its person always, and as it always is, it tips nobody off.
 *
 * BY WHAT IS AND NOT BY WHAT WAS DONE: what there is, gone through at a pass and held
 * against the last. So no path by which a device may come in needs a hook of its own, and
 * one switched off for a month is told on its return.
 *
 * SEEN IS THIS HOST'S ALONE and goes to no other: a thief's device would say it for all.
 * What was done on this host itself is seen as it is done. AS IT WAS FOUND is no change:
 * what a host new to the estate learns in its first `settle_s`.
 *
 * ITS KEEPER'S BY ONE THREAD. The rows are its own copy of what the store has. */
#ifndef FZN_NODE_POWER_H
#define FZN_NODE_POWER_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../persist/persist.h"
#include "../session/commitment.h"

typedef enum fzn_power_kind {
	FZN_POWER_ESTATE = 0, /* the estate itself, no change of anything */
	FZN_POWER_DEVICE = 1,
	FZN_POWER_CHARGE = 2,
	FZN_POWER_RULE = 3
} fzn_power_kind_t;

#define FZN_POWER_TEXT_MAX 200u
/* ONE GONE AND SEEN is forgotten after this long. */
#define FZN_POWER_KEPT_S (90u * 24u * 3600u)

typedef struct fzn_power {
	uint8_t kind;
	uint8_t present, seen;
	uint8_t met; /* in the pass going on */
	uint64_t at_s; /* 0 for as it was found */
	uint8_t key[FZN_PUBKEY_LEN];
	uint8_t by[FZN_PUBKEY_LEN]; /* all zero for not known */
	char text[FZN_POWER_TEXT_MAX + 1u];
} fzn_power_t;

/* ZEROED TO BEGIN WITH. */
typedef struct fzn_node_power {
	fzn_power_t *rows;
	size_t count, room;
	size_t next; /* where the one met next was */
	uint8_t estate[FZN_PUBKEY_LEN];
	uint64_t since_s; /* 0 for not read yet */
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	uint64_t now_s;
	int passing, short_of; /* a pass that met no room changes nothing */
} fzn_node_power_t;

/* A PASS over what there is now, of `estate`: begun, each met, ended. 0 where none can
 * be: no clock, or no store. The rows of another estate, left behind, go. */
int fzn_node_power_begin(fzn_node_power_t *p, const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                         const uint8_t estate[FZN_PUBKEY_LEN], uint64_t now_s);
/* `text` a rule's line, NULL for none: one whose line is another than it was has changed.
 * Met in one order from pass to pass, each is found at once. */
void fzn_node_power_met(fzn_node_power_t *p, fzn_power_kind_t kind, const uint8_t key[FZN_PUBKEY_LEN], const char *text);
/* WHO DID IT, asked of a change alone, `gone` for one taken out: 1, or 0 for not known. */
typedef int (*fzn_power_who_t)(void *ctx, fzn_power_kind_t kind, const uint8_t key[FZN_PUBKEY_LEN], int gone,
                               uint8_t by[FZN_PUBKEY_LEN]);
/* WHAT CHANGED, kept: how many of them the person here is to be told, `self` this host,
 * whose own acts they know of. `who` may be NULL. */
size_t fzn_node_power_end(fzn_node_power_t *p, const uint8_t self[FZN_PUBKEY_LEN], uint64_t settle_s, fzn_power_who_t who, void *ctx);

/* HOW MANY CHANGES in the `span_s` up to `now_s`, this host's own among them: what halting by
 * count (secs 1859, 1932) would go by. */
size_t fzn_node_power_within(const fzn_node_power_t *p, uint64_t now_s, uint64_t span_s);

/* THE CHANGES, the last first: the `i`th, NULL past them. */
const fzn_power_t *fzn_node_power_change(const fzn_node_power_t *p, size_t i);
size_t fzn_node_power_unseen(const fzn_node_power_t *p);
/* EVERY CHANGE UP TO `at_s` SEEN: how many that was news of. One that comes while the
 * person reads is not among them. */
size_t fzn_node_power_see(fzn_node_power_t *p, uint64_t at_s);

void fzn_node_power_free(fzn_node_power_t *p);

#endif /* FZN_NODE_POWER_H */
