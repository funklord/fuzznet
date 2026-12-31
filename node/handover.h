/*
 * WHETHER ANOTHER HOST HAS EVERYTHING A PERSON HAS HERE, project.md sec 1883:
 * asked before a machine's host leaves its person's estate for one of the
 * machines' own (`node/apart.h`), since what it gives up there is let go.
 *
 * Hosts of one estate file a person's data under the same subjects, so one can
 * ask another for rows by slot and subject, with the hash of each, whatever
 * they are: a note, a line, a key, a vote. Files and texts are asked by root.
 * What is compared is therefore what is on the disk and not what a round said,
 * and a line another host's rules let go is found gone.
 *
 * EVERY SLOT IS SORTED, in `handover.c`'s one table, which a test holds to the
 * slots there are: one a person would miss is asked of the other, and the rest
 * are this host's own, or made again from those.
 */
#ifndef FZN_NODE_HANDOVER_H
#define FZN_NODE_HANDOVER_H

#include <stddef.h>
#include <stdint.h>

#include "reconcile.h"

#define FZN_HANDOVER_ROWS_MAX 32u
#define FZN_HANDOVER_ROW_LEN 64u
#define FZN_HANDOVER_OFFER_MAX 2048u
/* The most one row holds. One longer cannot be read here, and counts as not
 * had, so nothing is let go for want of reading it. */
#define FZN_HANDOVER_VALUE_MAX 131072u

/* NOT A SLOT: files and texts held whole. */
#define FZN_HANDOVER_BLOBS 0u

typedef enum fzn_handover_rule {
	/* Not in the table: a slot added and not sorted. Never let go unasked. */
	FZN_HANDOVER_UNSORTED = 0,
	/* This host's, or made again from what is asked. */
	FZN_HANDOVER_OWN = 1,
	/* Wanted there, of whatever bytes: a row each host words for itself. */
	FZN_HANDOVER_THERE = 2,
	/* Wanted there just as it is here. */
	FZN_HANDOVER_SAME = 3
} fzn_handover_rule_t;

fzn_handover_rule_t fzn_handover_rule(unsigned slot);

/* What a person would call what `slot` holds, "notes"; "" for one not asked. */
const char *fzn_handover_word(unsigned slot);

/* WHAT A DEVICE IN CHARGE SAYS to a host of its estate that is to leave it:
 * `node/reconcile_wire.situ`'s fzn_reconcile_leaves. */
typedef enum fzn_handover_leaves {
	FZN_HANDOVER_LEAVES_OUT = 0,
	FZN_HANDOVER_LEAVES_WAITS = 1,
	FZN_HANDOVER_LEAVES_NOT_MINE = 2
} fzn_handover_leaves_t;

/* ---- answering ------------------------------------------------------------- */

typedef struct fzn_handover_server {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	/* A file or text of `root` held whole here. NULL holds none. */
	int (*blob)(void *ctx, const uint8_t root[32]);
	/* THIS HOST'S CONTACT CARD into `out`: its length, or 0 for none. NULL
	 * gives none. */
	size_t (*card)(void *ctx, uint8_t *out, size_t cap);
	/* ONE THING OF `slot` OFFERED, which this host was asked for and had not:
	 * judged and filed as one that came any other way, and 1 where it is held
	 * now. NULL takes none. */
	int (*take)(void *ctx, unsigned slot, const uint8_t *bytes, size_t len);
	/* THE HOST ASKING IS TO LEAVE, sec 2256, and is to be taken out: how that
	 * went, `*more` the others whose word it waits for. NULL takes nobody out. */
	fzn_handover_leaves_t (*leave)(void *ctx, unsigned *more);
	void *ctx;
} fzn_handover_server_t;

/* One HELD_QUERY, CARD_QUERY, ROW_PUT or LEAVE_QUERY of a host of this estate, answered; 0 for any
 * other message, and for a slot that is nobody's to ask about. */
size_t fzn_handover_answer(const fzn_handover_server_t *srv, const uint8_t *request, size_t request_len,
                           uint8_t *reply, size_t reply_cap);

/* ---- asking ---------------------------------------------------------------- */

/* Zeroed, then `store`, `hash`, `blobs` and `ctx` set; a walk begun with
 * `fzn_handover_begin` and gone on with a step at a time. */
typedef struct fzn_handover {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	/* EVERY FILE AND TEXT something here still names, each to `fn`: 1, or 0
	 * where they would not be listed. NULL holds none. */
	int (*blobs)(void *ctx, int (*fn)(void *arg, const uint8_t root[32]), void *arg);
	/* A ROW THAT IS THIS HOST'S ALONE though its slot's are not, as what it says the
	 * other knows without it: nonzero and it is not asked about. NULL for none. */
	int (*own)(void *ctx, unsigned slot, const uint8_t subject[32]);
	/* WHAT TO OFFER of a row not had there, into `out`: its length, or 0 for one
	 * that comes by itself or that only the person can do something about. NULL
	 * offers none. */
	size_t (*offer)(void *ctx, unsigned slot, const uint8_t subject[32], uint8_t *out, size_t cap);
	/* TOLD of each row or file not had there, or NULL. */
	void (*lacked)(void *ctx, unsigned slot, const uint8_t subject[32]);
	void *ctx;

	unsigned slot;      /* the one under way */
	uint8_t *subjects;  /* its rows still to ask, 32 bytes each */
	size_t n, cap, at;
	int under_way;
	size_t asked;                           /* rows and files asked about */
	size_t lacking[FZN_PERSIST_SLOT_END];   /* of each slot, not had there */
	size_t lacking_all;
} fzn_handover_t;

typedef enum fzn_handover_err {
	FZN_HANDOVER_DONE = 0,
	/* NO ERROR EITHER: ask on. */
	FZN_HANDOVER_MORE = -1,
	FZN_HANDOVER_ERR_MALFORMED = -2,
	FZN_HANDOVER_ERR_NO_ANSWER = -3,
	/* It answered nothing this reads: a host of before this. */
	FZN_HANDOVER_ERR_SHAPE = -4,
	/* This host's own store would not be read: nothing is known of it. */
	FZN_HANDOVER_ERR_STORE = -5
} fzn_handover_err_t;

const char *fzn_handover_err_str(fzn_handover_err_t err);

/* FROM THE START, with nothing counted. */
void fzn_handover_begin(fzn_handover_t *h);

/* ONE ASK, of at most FZN_HANDOVER_ROWS_MAX rows. MORE while there are more;
 * DONE with `lacking_all` 0 where the other has every one. An error leaves the
 * walk where it was, to be gone on with. */
fzn_handover_err_t fzn_handover_step(fzn_handover_t *h, fzn_reconcile_ask_t ask, void *ask_ctx,
                                     uint8_t *reply, size_t reply_cap);

/* ITS CONTACT CARD, asked: into `out`, `*len` bytes of at most `cap`. */
fzn_handover_err_t fzn_handover_card(fzn_reconcile_ask_t ask, void *ask_ctx, uint8_t *out, size_t cap,
                                     size_t *len, uint8_t *reply, size_t reply_cap);

/* THIS HOST'S OWN GOING, asked of a device in charge, sec 2256: `*said`, and `*more` where it
 * waits. ERR_SHAPE from a host of before this. Asked again it is answered the same. */
fzn_handover_err_t fzn_handover_leave(fzn_reconcile_ask_t ask, void *ask_ctx, fzn_handover_leaves_t *said,
                                      unsigned *more, uint8_t *reply, size_t reply_cap);

/* The walk's memory given back. */
void fzn_handover_free(fzn_handover_t *h);

#endif /* FZN_NODE_HANDOVER_H */
