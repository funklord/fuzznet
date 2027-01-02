/*
 * THE FILES A CONVERSATION SENT, and the attachment rules over them, sec
 * 795: the holder's `prune|keep attachments ...` of sec 793 applied.
 *
 * TAKEN AS LINES ARE: each line whose text is an attachment's reference
 * (`messages/attachment.h`), in or out, is noted once in its
 * conversation's index -- its month, the size its reference claims and
 * its file's root -- and holds that file (`node/file_holds.h`) by an id
 * drawn from the conversation, the direction and the line's id. A line
 * told again changes nothing.
 *
 * TRIMMED AS MESSAGES ARE, BY THE MONTH (sec 531): newest first, a month
 * goes when every attachment of it would, and the current month never
 * does. Each, one contact's, all together and a default are weighed as
 * sec 793 weighs messages, every contact's together over the attachments
 * this index holds. A MONTH GONE RELEASES ITS HOLDS: a file whose last
 * hold that was, and that neither the catalogue nor a saved sticker pack
 * names (`held_elsewhere`), is removed first and its hold released after;
 * one held otherwise is released and kept. A removal that cannot run now
 * -- the file in a transfer -- leaves the entry for the next trim.
 *
 * Persist slot FZN_PERSIST_ATTACHMENT, bulk: each entry a row keyed by a
 * hash of its conversation and its place, each conversation's count, and
 * the list of conversations.
 */
#ifndef FZN_NODE_ATTACHMENTS_H
#define FZN_NODE_ATTACHMENTS_H

#include <stddef.h>
#include <stdint.h>

#include "../log/retain.h"
#include "../messages/attachment.h"
#include "file_holds.h"

typedef struct fzn_attachments {
	const fzn_persist_ops_t *store;
	const fzn_hash_ops_t *hash;
	/* EACH FILE A TRIM REMOVED, sec 2136: its size, and the rule that had
	 * it go. NULL for none. */
	fzn_retain_gone_fn on_gone;
	void *on_gone_ctx;
} fzn_attachments_t;

/* THE ATTACHMENT `att` A LINE OF `contact`'s CONVERSATION SENT, line `id`
 * of month `epoch` going `direction`: noted and its file held. `*added` 1
 * when it is new here. 1 on success. */
int fzn_attachments_take(const fzn_attachments_t *a, const uint8_t contact[32], uint8_t direction,
                         const uint8_t id[16], uint32_t epoch, const fzn_attachment_t *att,
                         int *added);

/* THE NAME A LINE GAVE A FILE, sec 1574: the first line to send `root`,
 * in or out (sec 1576), keeps its name and its conversation -- a
 * contact's key or a group's id -- in `conversation`, so the file enters
 * the library catalogue by that name where it is held. 1 when a line
 * did; a file sent before this was kept and not yet told again (sec 796)
 * has none. */
int fzn_attachments_received(const fzn_attachments_t *a, const uint8_t root[32],
                             uint8_t conversation[32], char name[FZN_ATTACHMENT_NAME_MAX + 1u],
                             size_t *name_len);

/* WHETHER `root` WENT IN `contact`'s CONVERSATION, either way, and no rule let it go
 * since: what lets any of the sender's devices serve it, sec 1885. */
int fzn_attachments_in(const fzn_attachments_t *a, const uint8_t contact[32], const uint8_t root[32]);

/* How many attachments `contact`'s conversation has noted. */
uint64_t fzn_attachments_count(const fzn_attachments_t *a, const uint8_t contact[32]);

/* THE INDEX READ A PIECE AT A TIME, sec 2301: the `i`-th conversation noted, 0
 * past the last; and of `contact`'s the `i`-th file, in the order noted. 0 where it
 * does not read. */
typedef struct fzn_attachments_entry {
	uint8_t root[32];
	uint64_t size;
	uint32_t epoch;
	int released;
} fzn_attachments_entry_t;
int fzn_attachments_conversation(const fzn_attachments_t *a, uint64_t i, uint8_t contact[32]);
int fzn_attachments_entry(const fzn_attachments_t *a, const uint8_t contact[32], uint64_t i,
                          fzn_attachments_entry_t *out);

/* WHETHER A FILE OF MONTH `epoch`, `counted` of them and `bytes` newer than it,
 * is within rule `r` at `now_us`, as the trim weighs it. */
int fzn_attachments_within(const fzn_retain_rule_t *r, uint32_t epoch, uint64_t counted, uint64_t bytes,
                           uint64_t now_us);

/* THE LINES KEPT BEFORE THIS INDEX, sec 796: the caller tells every line
 * kept to `fzn_attachments_take` once, then ends it here. Each file a line
 * then holds lets go of the hold it had from before the record of holds
 * began (LEGACY), so the rules reach it, and the index is marked told.
 * `*released` counts the holds let go. A file no kept line names keeps its
 * hold from before. Until it is told, the caller trims nothing: a file
 * two lines sent may be noted for one and not yet the other. */
int fzn_attachments_backfilled(const fzn_attachments_t *a);
int fzn_attachments_backfill_end(const fzn_attachments_t *a, size_t *released);

typedef struct fzn_attachments_tally {
	size_t months;   /* conversation months whose attachments went */
	size_t released; /* holds released */
	size_t removed;  /* files removed, their last hold released */
	size_t waiting;  /* removals that could not run now */
	size_t passed;   /* entries whose rows are damaged, passed by, their files kept (sec 2440) */
} fzn_attachments_tally_t;

/* TRIM BY THE RULES (`rules`, the attachment rules that reach this node)
 * at `now_ms`. `held_elsewhere` says a file another holder names, which is
 * never removed; `remove` removes one, 1 when it is gone. */
int fzn_attachments_trim(const fzn_attachments_t *a, const fzn_retain_rule_t *rules,
                         size_t n_rules, uint64_t now_ms,
                         int (*held_elsewhere)(void *ctx, const uint8_t root[32]),
                         int (*remove)(void *ctx, const uint8_t root[32]), void *ctx,
                         fzn_attachments_tally_t *tally);

/* ONE LINE'S FILE LET GO, sec 2158, its line let go: line `id` of `contact`'s
 * conversation going `direction` sent `root`. Its hold is released, and the file
 * removed where that was the last and nothing else names it, as a trim does. 1, or 0
 * where it cannot be done now. */
int fzn_attachments_line_gone(const fzn_attachments_t *a, const uint8_t contact[32], uint8_t direction,
                              const uint8_t id[16], const uint8_t root[32],
                              int (*held_elsewhere)(void *ctx, const uint8_t root[32]),
                              int (*remove)(void *ctx, const uint8_t root[32]), void *ctx, int *removed);

/* EVERY FILE OF EVERY CONVERSATION HELD, told a conversation at a time with
 * its size, sec 2138: `id` the contact, newest noted first, a month's spread
 * over it as `fzn_messages_each_line` spreads lines. 1, or 0 where the index would
 * not read. */
int fzn_attachments_held(const fzn_attachments_t *a, uint64_t now_ms, fzn_retain_held_fn fn, void *ctx);

#endif /* FZN_NODE_ATTACHMENTS_H */
