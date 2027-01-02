/* Conversations: the lines a user's devices sent and received. project.md
 * secs 526 to 528 and 536, the move of fuzzypickles' message storage into
 * this tree; `messages/line.h` is the format.
 *
 * HOW LINES TRAVEL. Each device writes the lines it sent or received as
 * records of its own FZN_MESSAGE_STREAM, so the user's other devices hold
 * them by the journal sync every other act already rides, direction and
 * all. A line is shown once however many devices wrote it.
 *
 * WHERE LINES LIVE, sec 536: in the store, not the journal, which keeps
 * them only for its window (sec 535). A line taken in -- written here, or
 * absorbed from another device -- is kept as a row of
 * FZN_PERSIST_MESSAGE_LINE, and every listing reads rows and the index
 * alone. KEPT OPENED, sec 539: the holder's rule is that data is stored
 * decrypted unless staying sealed buys something, and a row is never
 * retransmitted. A line whose key is not here yet waits in its row sealed,
 * and is opened when `fzn_messages_key_take` brings the key.
 *
 * NOTHING IS DELETED BY DEFAULT, and nothing bounds storage: the holder,
 * 2026-10-08, "custom rules delete/trim data. Definitely no default deletion
 * of messages." In the journal, text is sealed under a key per conversation,
 * month and writing device -- per device, so two never claim one key's row
 * when keys travel between them -- kept in persist slot
 * FZN_PERSIST_CONVERSATION_KEY and never in the journal. A rule trims a
 * month (`fzn_messages_forget_epoch`, sec 531) by destroying those keys,
 * which leaves the journal's records as shells, and by letting go of the
 * month's text in the rows, which keep their heads and list as shells. Keys travel
 * between a user's devices through `node/messages.h` (sec 527); another
 * device's lines are shells here until its key arrives.
 *
 * A LINE'S STATE is the latest mark on it -- delivered, settled, handed
 * over, not delivered -- which may be written later and by another device.
 * AN OUT LINE WITH NO MARK IS STILL BEING SENT: 0 from `fzn_messages_state`
 * is "sending" for a line this user wrote, and NOT_DELIVERED is the one
 * state that says it never will be. FZN_PERSIST_MESSAGE_STATE holds the
 * latest per line, so a reader need not find the marks.
 *
 * WHAT IS DERIVED, sec 528, in FZN_PERSIST_MESSAGE_INDEX: each
 * conversation's lines in the order this store learned of them, so one
 * conversation pages, is searched and counts unread without reading any
 * other; each conversation's read position; and how far each device's
 * stream has been taken in. `fzn_messages_absorb` keeps them, a write
 * here keeps them for its own line at once, and `fzn_messages_reindex`
 * rebuilds them all from the journal.
 *
 * READ STATE TRAVELS (the holder, 2026-10-08): a conversation's read
 * position is a record too, the newest wins wherever it was written, so
 * reading on one device clears unread on every other.
 *
 * SEC 521, a hand-off given up on: the device that hands a message to
 * another of the user's devices writes it as its own OUT line and marks it
 * HANDED_OVER; when no device could send it, it marks it NOT_DELIVERED. The
 * text stays in the conversation either way.
 */

#ifndef FZN_MESSAGES_H
#define FZN_MESSAGES_H

#include <stddef.h>
#include <stdint.h>

#include "line.h"
#include "reply.h"
#include "../log/retain.h"
#include "../node/journal.h"
#include "../persist/persist.h"
#include "../session/random.h"

/* THE CORE'S OWN ROOM for merging devices, not a limit: this one and the
 * user's others, as many as the caller gives working room for (`work`
 * below). sec 704: it was a bound of 32, past which every listing and every
 * absorb was refused. */
#define FZN_MESSAGES_DEVICES_MAX 32u

/* WHAT AN ABSORB KEEPS PER DEVICE while it merges them: how far the
 * device's stream is held, where it was absorbed to, and when its next
 * record was issued. The caller's, one per device. */
typedef struct fzn_messages_work {
	uint64_t to, done, start, issued;
	int loaded;
	/* HOW FAR `device` WAS TAKEN IN, as the store has it, sec 2278: asked of a file for each of an
	 * estate's hundreds of devices, twice, at every record that came. */
	int known;
	uint64_t cursor;
	uint8_t device[FZN_PUBKEY_LEN];
} fzn_messages_work_t;
/* The most lines a page holds; and the most lines seen a count holds
 * (`fzn_messages_unread`), and as far as some callers look back. */
#define FZN_MESSAGES_PAGE_MAX 20u
#define FZN_MESSAGES_WALK_MAX 4096u
/* A conversation's index is kept this many lines to a row. */
#define FZN_MESSAGES_INDEX_CHUNK 16u

typedef enum fzn_messages_err {
	FZN_MESSAGES_OK = 0,
	FZN_MESSAGES_ERR_MALFORMED = -1, /* a null, or a direction or state out of range */
	FZN_MESSAGES_ERR_TEXT = -2,      /* longer than FZN_MESSAGE_TEXT_MAX */
	FZN_MESSAGES_ERR_JOURNAL = -3,   /* a record would not chain, or will not read */
	FZN_MESSAGES_ERR_BACKEND = -4,   /* the store refused, or cannot list */
	FZN_MESSAGES_ERR_SEAL = -5,      /* the randomness or the seal refused */
	FZN_MESSAGES_ERR_DEEP = -6,      /* past FZN_MESSAGES_WALK_MAX: answered no more (sec 2006) */
	FZN_MESSAGES_ERR_EQUIVOCATION = -7, /* as many other keys as are kept are held for that place */
	FZN_MESSAGES_ERR_GONE = -8,     /* that conversation's month was trimmed */
	FZN_MESSAGES_ERR_WINDOW = -9,   /* a stream is held from part way: no rebuild */
	FZN_MESSAGES_ERR_REFUSED = -10  /* an item not a line one of the devices signed */
} fzn_messages_err_t;

const char *fzn_messages_err_str(fzn_messages_err_t err);

/* WHERE A LINE'S SIGNED RECORDS ARE KEPT TO BE HANDED ON, sec 564: the
 * caller's (`node/buckets.h`, by conversation and month). ADD takes a
 * line's item -- see `fzn_messages_file` for its shape -- each time a line
 * is taken, another device's copy of a line already held included, so two
 * devices holding the same items agree; nonzero when kept, or when its
 * month was let go there. DROP lets a trimmed month's items go. */
typedef struct fzn_messages_items {
	int (*add)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
	           const uint8_t *item, size_t len);
	int (*drop)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch);
	void *ctx;
	/* THE ITEMS OF LINES LET GO, sec 2158: each of the month's, those kept for
	 * handing on or -- `aside` -- those set aside, given to `judge`, which
	 * answers 1 for one that stays. The others go: nowhere, or set aside, or
	 * back among those handed on. 1, or 0 where the store failed. NULL, as
	 * `months`, for a caller that keeps no items to take out. */
	int (*sweep)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
	             int (*judge)(void *judge_ctx, const uint8_t id[32], const uint8_t *item, size_t len),
	             void *judge_ctx);
	/* The months `contact` has items in, kept or set aside, into `*months`,
	 * which the caller frees. */
	int (*months)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t **months, size_t *n);
	/* AS `sweep`, about `most` items a call, sec 2170: `*at` UINT64_MAX at first and
	 * as this leaves it from then on, 0 when all were judged. NULL for whole months. */
	int (*sweep_part)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
	                  int (*judge)(void *judge_ctx, const uint8_t id[32], const uint8_t *item, size_t len),
	                  void *judge_ctx, uint64_t *at, uint64_t most);
} fzn_messages_items_t;

#define FZN_MESSAGES_ITEMS_AWAY 0
#define FZN_MESSAGES_ITEMS_ASIDE 1
#define FZN_MESSAGES_ITEMS_BACK 2

/* HOW LONG WHAT ANOTHER OF THIS USER'S DEVICES LET GO IS KEPT, hidden, before
 * it is erased here, sec 2158: a week, for a device taken by somebody to be
 * noticed gone and marked lost, which brings back what it let go. */
#define FZN_MESSAGES_HOLD_MS (7u * 24u * 60u * 60u * 1000u)

/* A line's item: its parts' count, then each record as its device signed
 * it, a 16-bit length before each. */
#define FZN_MESSAGES_ITEM_MAX (1u + 2u * (2u + FZN_RECORD_MAX_LEN))

/* Everything the store needs. All borrowed. */
typedef struct fzn_messages {
	/* Conversation keys, line states, and the index. */
	const fzn_persist_ops_t *store;
	/* Where lines are chained, and read: it must follow FZN_MESSAGE_STREAM
	 * of every device below. */
	fzn_node_journal_t *journal;
	/* This device's key, which signs its lines. */
	const uint8_t *issuer;
	const fzn_sign_ops_t *sign;
	const fzn_random_ops_t *rng;
	const fzn_aead_ops_t *aead;
	const fzn_hash_ops_t *hash;
	uint64_t (*now)(void);
	/* The devices whose lines a listing merges, this one among them. */
	const uint8_t (*devices)[FZN_PUBKEY_LEN];
	size_t device_count;
	/* WORKING ROOM for as many devices, sec 704: `work` and `work_at`,
	 * `work_cap` of each, the caller's. NULL for the core's own
	 * FZN_MESSAGES_DEVICES_MAX. */
	fzn_messages_work_t *work;
	uint64_t *work_at;
	size_t work_cap;
	/* NULL keeps no items: lines are then handed on by the journal alone,
	 * for its window. */
	const fzn_messages_items_t *items;
	/* EACH LINE'S TEXT AS IT IS KEPT OPEN, sec 682: the conversation, the
	 * direction, the line's id and month (sec 795) and the plaintext, every
	 * way a line arrives -- delivered, absorbed from a device of this
	 * user's, or opened once its month's key came. A line kept again is
	 * told again, so what it does must be idempotent. NULL for none. */
	void (*on_text)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
	                const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, const uint8_t *text,
	                size_t len);
	void *on_text_ctx;
	/* A CHANGE WHOSE LINE IS GONE FROM HERE, let go or taken back, whose words are let go as
	 * it is kept and told to nobody else: for what is kept of the line apart (sec 2185). */
	void (*on_late_edit)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
	                     const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime, const uint8_t *text, size_t len);
	void *on_late_edit_ctx;
	/* A LINE of `device`'s, record `seq`, is under `contact`'s key of `epoch`, sec 2178:
	 * told of each as the journal is read, whether the key is held or the line kept. */
	void (*placed)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
	               const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq);
	void *placed_ctx;
	/* WHETHER THIS HOST KEEPS `contact`'S LINES, sec 886: a sibling's line of
	 * a conversation it does not is passed by as the journal is read. NULL
	 * keeps every one. */
	int (*keeps)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *keeps_ctx;
	/* A CONVERSATION A TRIM LET A MONTH GO FROM, sec 2012: told once a
	 * conversation per trim, after its months went, so a host can tell its
	 * clients the lines ended. NULL for none. */
	void (*on_trimmed)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *on_trimmed_ctx;
	/* EACH MONTH A TRIM LET GO, sec 2136: its lines' bytes and the rule that
	 * had them go. NULL for none. */
	fzn_retain_gone_fn on_gone;
	void *on_gone_ctx;
	/* WHETHER `contact`'S LINES EVER SETTLE, sec 2007: a group's never do,
	 * delivered once sealed (sec 629), so they are not put among the lines
	 * still to settle (sec 1989) -- where 1500 of them were let go at the
	 * next reading of the set, 0.8 s in which nothing was answered. NULL:
	 * every conversation's do. */
	int (*settles)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *settles_ctx;
	/* THE ID OTHERS NAME A LINE OF THIS USER'S BY, sec 1285: in a group, the
	 * hash of the host that wrote it (`device`) and its id, into `out`, 1;
	 * 0 where `contact`'s lines are named by their own ids, one to one --
	 * the same answer for every line of a conversation. So an edit naming
	 * a group line taken back is let go with it (sec 2080). NULL: own ids. */
	int (*shared_id)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t device[FZN_PUBKEY_LEN],
	                 const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t out[FZN_MESSAGE_ID_LEN]);
	void *shared_id_ctx;
	/* A LINE'S TEXT ABOUT TO BE ERASED, sec 2158, whoever let it go: what it
	 * named that nothing else does may go with it -- a file it sent. 0 where
	 * that cannot be done now: the line is erased later. NULL for nothing. */
	int (*on_let_go)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
	                 const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, const uint8_t *text, size_t len);
	void *on_let_go_ctx;
	/* WORDS KEPT APART FROM THEIR CONVERSATION, sec 2185, as they are read here for the
	 * first time, or after a change (`stands` 1), and as they are about to be erased (0):
	 * a file they name is held as long as they stand. Told again for the same words, so
	 * it must be idempotent. NULL for none. */
	void (*on_slip)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t what, uint8_t direction,
	                 const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *text, size_t len, int stands);
	void *on_slip_ctx;
	/* WHETHER A LINE THAT CAME IN `contact`'S CONVERSATION is of somebody this user has blocked,
	 * sec 2293: kept and listed, and counted unread and told of by nobody. NULL for none. */
	int (*unheard)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN]);
	void *unheard_ctx;
	/* FZN_MESSAGES_HOLD_MS where 0. */
	uint64_t hold_ms;
	/* WHETHER `device` IS IN SOMEBODY ELSE'S HANDS, sec 2158: what it lets go is
	 * not taken in, from its own stream or as an item another host kept. NULL
	 * for none. */
	int (*lost)(void *ctx, const uint8_t device[FZN_PUBKEY_LEN]);
	void *lost_ctx;
	/* A LINE KEPT WHERE IT WAS FILED, sec 2221, its stamp `ahead_ms` after that: so that a
	 * host can say whose clock is wrong. NULL for nobody. */
	void (*on_ahead)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction, uint64_t ahead_ms);
	void *on_ahead_ctx;
} fzn_messages_t;

/* WHEN A LINE COUNTS AS WRITTEN, sec 2221: its writer's stamp, `stime`, unless that is more than
 * FZN_MESSAGE_AHEAD_MAX_MS after `written_at`, when a host of this user's filed it. No line is
 * filed before it is written, so such a stamp is a clock that is wrong, and the line stands
 * where it was filed: put by its stamp, it was the conversation's newest until that time came,
 * every later line above it was read already, and the list showed none of them. The earliest,
 * where more than one filed it: the same on all of them once each has the others' records. */
uint64_t fzn_message_placed(uint64_t stime, uint64_t written_at);

/* One line as a listing gives it. */
typedef struct fzn_message {
	uint8_t contact[FZN_PUBKEY_LEN];
	/* The device that wrote it. */
	uint8_t device[FZN_PUBKEY_LEN];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint8_t direction;
	/* The latest mark, 0 for none: for an OUT line, still being sent. */
	uint8_t state;
	/* The sender's time, and when the device wrote it: the earliest of those that did,
	 * for a line stamped far ahead. */
	uint64_t stime;
	uint64_t written_at;
	/* Where the device's stream holds its last part: with `device`, the
	 * line's place (`fzn_messages_line_item`). */
	uint64_t seq;
	/* 0 when its month's key is gone or not here: a shell, `text` empty. */
	int readable;
	char text[FZN_MESSAGE_TEXT_MAX + 1u];
	size_t text_len;
} fzn_message_t;

/*
 * WRITE A LINE: `text` (`len` bytes, at most FZN_MESSAGE_TEXT_MAX) to or
 * from `contact`, with the caller's `id` and the sender's time, as this
 * device's record or records. A month's key is drawn when its first line is
 * written. A text of two parts is two records; a write that fails between
 * them leaves the first, which no listing shows.
 */
fzn_messages_err_t fzn_messages_write(const fzn_messages_t *m,
                                      const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime,
                                      const char *text, size_t len);

/*
 * IMPORT A LINE held before the move: written as `fzn_messages_write`
 * writes, unless `contact`'s conversation already holds (`direction`,
 * `id`) -- written by any device -- when nothing is written. `*written`
 * says which. What was absorbed is what is checked, so absorb first --
 * and this device's own lines written past its cursor too, which a crash
 * between a record and its index leaves (sec 748).
 */
fzn_messages_err_t fzn_messages_import(const fzn_messages_t *m,
                                       const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                       const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime,
                                       const char *text, size_t len, int *written);

/* A LINE TAKEN BACK BY ITS SENDER, sec 1284: marked UNSENT, as a record the
 * user's other devices take in and do the same with, and its text let go
 * here -- the row keeps its head and lists as a shell; no later mark moves
 * it. Its sealed record stays in the journal for the journal's window, as
 * every record does, under its month's key. OK as well for a line held
 * already unsent, and for one not kept here, whose mark waits for it.
 * EVERY EDIT OF IT IN THE SAME DIRECTION goes with it, sec 2080 -- its row
 * keeps `fzn:edit/ID` alone and is listed nowhere -- and one kept after,
 * however it comes, is kept so at once. */
fzn_messages_err_t fzn_messages_unsend(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/*
 * A LINE LET GO FOR THIS USER ALONE, sec 2158, on every host of theirs: hidden
 * at once wherever a listing, a count or a search would show it, and then
 * erased, with its edits and the reactions to it. Told to the user's other
 * hosts by a record that names the line and not its words, kept beside the
 * month's lines, so that a host away for longer than the journal goes back, or
 * put back from a backup, lets it go too when it next meets one that has. The
 * other person's copy is theirs and is not touched. MALFORMED for a line not
 * kept here.
 *
 * ERASED HERE by `fzn_messages_let_go_step`, soon; ON ANOTHER HOST only after
 * `hold_ms`, for what a device in somebody else's hands let go to be brought
 * back (`fzn_messages_let_go_undo`).
 *
 * A LINE NOT YET SENT is still sent: letting go is not taking back.
 */
fzn_messages_err_t fzn_messages_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* A CONVERSATION CLEARED UP TO NOW, sec 2159, for this user alone, on every host
 * of theirs, by a record of one size however many lines there are: how far the
 * stream each line was written on had come here. A line that comes after, or one
 * another host of theirs took in that had not reached this one, stays. Calls
 * that ended before go too. `sealed`, `n`: for a group, how far the lines of each
 * member's host have been read here (FZN_MESSAGE_PLACE_SEALER), which this
 * module does not know. Erased as a line let go is. */
fzn_messages_err_t fzn_messages_clear(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                      const fzn_message_place_t *sealed, size_t n);

/* Whether the line (`contact`, `direction`, `id`) was let go by this user. */
int fzn_messages_let_go_is(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                           const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* Whether the `seq`th line `host` sealed for `group` is one a clear let go: not to
 * be taken in from the sealed lines again. */
int fzn_messages_sealed_cleared(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN],
                                const uint8_t host[FZN_PUBKEY_LEN], uint64_t seq);

/* A STEP OF WHAT IS STILL TO DO about lines let go, bounded: call it again at
 * once while it answers 1, and otherwise at `*next` (ms, UINT64_MAX for never).
 * A step that has nothing due reads nothing. */
int fzn_messages_let_go_step(const fzn_messages_t *m, uint64_t *next);

/* WHAT `device` LET GO AND IS STILL HELD, BROUGHT BACK, sec 2158: it was taken by
 * somebody. `*undone` how many acts; what this host has erased stays erased. */
fzn_messages_err_t fzn_messages_let_go_undo(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN],
                                            size_t *undone);

/*
 * A CONVERSATION'S LINES GO AFTER THE TIME THIS USER SAID, sec 2160: `t`, `n` as
 * `fzn_message_terms_read` gives them. A line of this user's goes that long after it was
 * written; one that came, that long after it was both written and filed on a device of
 * theirs, so a line that was a day on its way is there a day after it came. Erased as a
 * line let go is, and no record of it kept: every host reads the same terms and does the
 * same. A line `fzn:fade/` stays. ONE STILL TO BE SENT waits for that, a week at most.
 *
 * A bounded piece: 1, call again at once; 0, done for now; -1, the store failed.
 * `*gone` how many went. A term this host first saw when lines under it were past their
 * time already holds those `hold_ms` more.
 */
int fzn_messages_fade(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_term_t *t,
                      size_t n, size_t *gone);

/* WHAT EACH SIDE LAST SAID by a line, sec 2160: seconds and when, `*_at` 0 for never. */
void fzn_messages_fade_said(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t *theirs,
                            uint64_t *theirs_at, uint32_t *ours, uint64_t *ours_at);

/* THE LINE PINNED for everybody in the conversation, sec 2277, by the newest line `fzn:pin/`
 * of anybody in it: 1 with its direction, its own id here, the id everybody knows it by and
 * when it was pinned, ms, or 0 -- none is, or the line is not here, let go of or taken back. */
int fzn_messages_pinned(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t *direction,
                        uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t named[FZN_MESSAGE_ID_LEN], uint64_t *at);

/*
 * A LINE KEPT, sec 2185: its words are kept apart from its conversation until this user
 * lets them go, on every device of theirs, told to nobody else. So no rule that lets a
 * month go reaches them, nor a conversation cleared; only the line's sender taking the
 * line back does, or this user letting the line itself go.
 *
 * What each device keeps of them is one row a line, listed from memory: a list of
 * thousands is read from the store once, and again after a change.
 */
typedef struct fzn_message_slip {
	uint8_t contact[FZN_PUBKEY_LEN];
	uint8_t what, state, direction;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	/* The line's own time, ms, and its month. */
	uint64_t at;
	uint32_t epoch;
	/* Who sent it, where it came into a group; the device that wrote it, where it is this
	 * user's own; zero otherwise. */
	uint8_t who[FZN_PUBKEY_LEN];
	/* When it was kept, ms, and on which device. */
	uint64_t written;
	uint8_t signer[FZN_PUBKEY_LEN];
	uint64_t ended;
	uint8_t ender[FZN_PUBKEY_LEN];
	uint64_t erase_at;
	/* 0 while its key is not here. */
	uint8_t opened;
	uint16_t text_len;
} fzn_message_slip_t;

/* KEEP the line `id` of `contact`'s going `direction`, which says `text` now and was
 * sent by `who` (NULL where the conversation says it, or it is this user's): MALFORMED for a
 * line not here or one that says nothing any more. Kept already, OK, and nothing is said. */
fzn_messages_err_t fzn_messages_keep(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                     const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *who, const char *text,
                                     size_t len);

/* AND LET GO: OK for one not kept. */
fzn_messages_err_t fzn_messages_keep_no_more(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                             uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* WHAT IS KEPT OF ONE LINE, standing: 1 with `*out` and, where `text` is given (room for
 * FZN_MESSAGE_TEXT_MAX), its words. */
int fzn_messages_slip_get(const fzn_messages_t *m, uint8_t what, const uint8_t contact[FZN_PUBKEY_LEN],
                           uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], fzn_message_slip_t *out, char *text);

/* EVERY LINE KEPT, newest kept first, `*n` of them: this module's own, good until
 * anything is kept, let go or taken in. NULL with `*n` 0 for none. Those written for later
 * (sec 2186) by when they are to go, those not sent among them. */
const fzn_message_slip_t *fzn_messages_slip_list(const fzn_messages_t *m, uint8_t what, size_t *n);

/* A LINE WRITTEN NOW, TO BE SENT AT `at` (estate ms), sec 2186, under the `id` it will be
 * sent with: whichever of this user's devices sends it, its reader has one line. Said again
 * under its id, the newer words and time stand. MALFORMED for one sent already. */
fzn_messages_err_t fzn_messages_later(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t at, const char *text, size_t len);

/* AND ENDED: withdrawn (FZN_MESSAGE_SLIP_BY_PERSON), sent, or not sent and why (GONE,
 * BARRED, DEVICE_OUT), which leaves its words. Sent stands whatever another device says
 * after. OK for one that is not here. */
fzn_messages_err_t fzn_messages_later_end(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                          const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t how);

/* WHICH DEVICE SENT THE LINE `id`, written for later: of two that did, the first to say so,
 * so that all of this user's devices come to name the same one. 1, or 0 where none has. */
int fzn_messages_later_by(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                          uint8_t device[FZN_PUBKEY_LEN]);

/* EVERY ROW'S HEAD, whatever became of it, in no order: `fzn_messages_slip_list`'s rules
 * for how long it is good. */
const fzn_message_slip_t *fzn_messages_slip_heads(const fzn_messages_t *m, size_t *n);

/* THE LINE KEPT WAS CHANGED BY ITS SENDER, and says `text` now: this device's copy says
 * so too. 1, or 0 where the store failed; a line not kept is nothing to change. */
int fzn_messages_slip_say(const fzn_messages_t *m, uint8_t what, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                           const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *text, size_t len);

/* WHAT ANOTHER DEVICE LET GO AND THIS ONE STILL HIDES (FZN_MESSAGES_HOLD_MS), erased once
 * its time is up: how many. */
size_t fzn_messages_slip_step(const fzn_messages_t *m);

/* WHAT THE LINE `id` SAYS NOW: its words, or those its writer changed them to within the
 * time there is for it (FZN_MESSAGE_EDIT_WINDOW_MS), an answer's head before either. `id`
 * its own or the one a group knows it by; its own into `own`. `same` whether a change is of
 * the line's own writer, asked where a group's member could be another; NULL for one to one.
 * 0 for a line not here, taken back, or not opened. */
int fzn_messages_line_now(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                          const uint8_t id[FZN_MESSAGE_ID_LEN],
                          int (*same)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN],
                                      const uint8_t line[FZN_MESSAGE_ID_LEN], const uint8_t edit[FZN_MESSAGE_ID_LEN]),
                          void *ctx, uint8_t own[FZN_MESSAGE_ID_LEN], char text[FZN_MESSAGE_TEXT_MAX], size_t *len);
/* WHETHER A CHANGE LATER THAN `at_ms` of the line `own`, or `also`, going `direction` is
 * here, its words gone or not. `same` says whether the line `edit` is by who wrote it, NULL
 * for yes. */
int fzn_messages_edit_newer(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                            const uint8_t own[FZN_MESSAGE_ID_LEN], const uint8_t also[FZN_MESSAGE_ID_LEN], uint64_t at_ms,
                            int (*same)(void *ctx, const uint8_t edit[FZN_MESSAGE_ID_LEN]), void *ctx);

/* WHETHER THE LINE `id` GOES AFTER A TIME under the terms `t`, sec 2160: such a line is
 * not kept, the other side having been told that it goes. */
int fzn_messages_fades(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_term_t *t, size_t n,
                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* THE SENDER'S TIME of the line (`contact`, `direction`, `id`), as kept: 1
 * with `*stime`, 0 for a line not kept here. */
int fzn_messages_line_stime(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                            uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *stime);

/* THE TAKING BACK THE INCOMING LINE `id` IS HALF OF, sec 2340: where it is an unsend whose line is
 * held here, or a line an unsend held names, sent within FZN_MESSAGE_UNSEND_WINDOW_MS of it: 1,
 * with the unsend in `by` and the line in `line`. 0 for neither. Whichever of the two came
 * first; whether they are one writer's is the caller's to say. */
int fzn_messages_unsend_of(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                           const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t by[FZN_MESSAGE_ID_LEN],
                           uint8_t line[FZN_MESSAGE_ID_LEN]);

/* Whether `contact`'s conversation holds (`direction`, `id`), as absorbed. */
int fzn_messages_held(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* A LINE ASKED AGAIN, sec 2027: whether (`direction`, `id`) is among
 * `contact`'s newest FZN_MESSAGES_REPEAT_WINDOW lines, or written here and
 * not yet indexed. A client that waited out its answer asks again within
 * seconds, so the newest lines are where it is; the whole conversation is
 * not walked for every line sent. */
#define FZN_MESSAGES_REPEAT_WINDOW 256u
int fzn_messages_written_lately(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* A VOICE MESSAGE HEARD, sec 2360: that this user has listened to the line `id` that came in,
 * on every device of theirs and told to nobody else. Heard once it stays so: OK, and nothing is
 * said, for one heard already. MALFORMED for a line not listed here. Whether the line has a sound
 * to hear is the caller's to ask. */
fzn_messages_err_t fzn_messages_hear(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                     const uint8_t id[FZN_MESSAGE_ID_LEN]);
/* WHETHER IT WAS, on any of them, as far as is known here. */
int fzn_messages_heard(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* WHO WROTE THE LINE (`contact`, `direction`, `id`) as kept here, and whether its text is
 * open here: 1 with them, 0 for a line not kept. */
int fzn_messages_line_writer(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                             const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t device[FZN_PUBKEY_LEN], int *readable);

/* A SHELL OPENED WITH TEXT TOLD, sec 2043: a line kept here whose month's key never came --
 * a device's taken out, its record taken in before it was -- kept open with the text a
 * contact who has it told. A line open already, or of a trimmed month, keeps what it has, OK.
 * MALFORMED for a line not kept. The text is the teller's word, as the line is marked. */
fzn_messages_err_t fzn_messages_line_open(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                          const uint8_t id[FZN_MESSAGE_ID_LEN], const char *text, size_t len);

/* MARK the line (`contact`, `direction`, `id`) with `state`, as a record,
 * and make it the line's state here. */
fzn_messages_err_t fzn_messages_mark(const fzn_messages_t *m,
                                     const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                     const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t state);

/* A line's state: its latest mark, or 0. */
uint8_t fzn_messages_state(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                           uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* READ `contact`'s conversation up to the line `id`, as a record, and make
 * it the read position here. At the position already held, nothing: no
 * record, OK (sec 1084). */
fzn_messages_err_t fzn_messages_read_up_to(const fzn_messages_t *m,
                                           const uint8_t contact[FZN_PUBKEY_LEN],
                                           const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* A READING NAMING A TIME this much after it is told, ms, counts as told of that moment, sec 2221;
 * less is this user's own hosts' clocks apart, which the daemon warns of from the same. */
#define FZN_MESSAGE_SEEN_AHEAD_MS 60000u

/* THE CONTACT READ UP TO A LINE, sec 1269: told by the contact's node,
 * written as a record the user's other devices take in, and kept as the
 * conversation's seen position -- the newest by the line's time wins, so a
 * late or repeated telling moves nothing back. A line this user sent at or
 * before it reads as read. 1 kept or held already, as a status. */
fzn_messages_err_t fzn_messages_seen(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                     const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime);
/* The seen position: 1 with the line's time, 0 where the contact has said none. */
int fzn_messages_seen_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t *stime);

/* A GROUP'S MEMBER READ UP TO `stime`, sec 1273: told by the member's
 * read mark among the group's lines, written as a record the user's other
 * devices take in, and kept in the group's row of who read how far -- the
 * newest FZN_MESSAGES_READERS_MAX members by their key's first 8 bytes, a
 * member's later time replacing an earlier, the oldest dropped when full.
 * `fzn_messages_read_by` counts the members at or past `stime`. As many as one
 * row of 4096 bytes holds, which persist/cache.h keeps: it is read for each line
 * of this user's that a page lists. */
#define FZN_MESSAGES_READERS_MAX 170u
/* ONE OF THEM, sec 2157: READER their key's first 8 bytes, STIME the line they
 * have read up to, TOLD this host's clock when it was told of the reading that
 * passed this user's newest line before STIME -- by when they had read that line
 * -- or 0 where a program from before kept none. */
typedef struct fzn_messages_reader {
	uint8_t reader[8];
	uint64_t stime, told;
} fzn_messages_reader_t;
/* THE GROUP'S, or a contact's own one, into `out`: how many. One who tells
 * nothing of their reading is not among them, which is no word that they have
 * not read. */
size_t fzn_messages_readers(const fzn_messages_t *m, const uint8_t conversation[FZN_PUBKEY_LEN],
                            fzn_messages_reader_t out[FZN_MESSAGES_READERS_MAX]);
fzn_messages_err_t fzn_messages_member_seen(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN],
                                            const uint8_t member[FZN_PUBKEY_LEN], uint64_t stime);
size_t fzn_messages_read_by(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN], uint64_t stime);

/* WHAT THIS USER TOLD THE CONTACT OF ITS OWN READING, sec 1269: the line
 * last told, for the node not to tell it twice. A row of this device's,
 * not a record: each device tells for itself. */
int fzn_messages_told_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                         uint8_t id[FZN_MESSAGE_ID_LEN]);
int fzn_messages_told(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* A CALL THAT ENDED, sec 1255: written as a record, which the user's other
 * devices take in as they take lines, and kept in `contact`'s call
 * history -- the newest FZN_MESSAGES_CALLS_MAX, one a call: where two hosts
 * of this user each wrote one for the same call, an answered one wins, and
 * otherwise the first held. Never a line: not counted unread, never sent
 * to the contact. */
#define FZN_MESSAGES_CALLS_MAX 20u
fzn_messages_err_t fzn_messages_call(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                     const fzn_message_call_t *call);

/* `contact`'s call history, newest first by when each was rung: `*count`
 * of them, at most `cap`. */
fzn_messages_err_t fzn_messages_calls(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                      fzn_message_call_t *out, size_t cap, size_t *count);

/* The read position: nonzero, and the line's id, when there is one. */
int fzn_messages_read_position(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                               uint8_t id[FZN_MESSAGE_ID_LEN]);

/* HOW MANY IN LINES are newer than the read position -- all of them when
 * there is none -- counted down to FZN_MESSAGES_WALK_MAX lines, past which
 * `*more` is set and the count is a floor. */
fzn_messages_err_t fzn_messages_unread(const fzn_messages_t *m,
                                       const uint8_t contact[FZN_PUBKEY_LEN], size_t *count,
                                       int *more);

/* EACH LINE `fzn_messages_unread` COUNTS whose text is `least` bytes or more,
 * newest first, sec 2156: found from the index, a shorter one never read. */
fzn_messages_err_t fzn_messages_unread_lines(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                             size_t least,
                                             void (*each)(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN],
                                                          uint64_t stime, const char *text, size_t len),
                                             void *ctx);

/* WHEN THE NEWEST LINE FROM ANOTHER WAS WRITTEN, by its writer's clock, sec
 * 2168: this user's own lines are passed over, and what is no line of its own,
 * as in the unread count -- a reaction, an edit, one taking a line back. Nor one
 * let go (sec 2180): a host that never held it could not count it, and the user's
 * hosts are to have one answer. 0 for none, and for none before FZN_MESSAGES_WALK_MAX
 * let go. By the index, so it costs the entries since it. */
fzn_messages_err_t fzn_messages_said_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                        uint64_t *stime);

/*
 * THE LINES FROM ANOTHER WRITTEN AFTER ONE TIME, sec 2168, oldest first and read or not,
 * until one `each` wants: 1 in `*found` where it answered nonzero of one, which is then
 * where the next asking begins. Those counted in `fzn_messages_unread` alone, with
 * `least` bytes of text or more and not let go.
 *
 * `from->after` is the time, set by the caller with the rest zeroed, and `from` kept
 * from one asking to the next: a line is read once, and all of them again only where one
 * was put in among those looked at. AN ASKING LOOKS AT FZN_MESSAGES_WALK_MAX lines and
 * reads some hundreds; `*more` where it stopped at that, to go on at the next.
 */
typedef struct fzn_messages_from {
	uint64_t after, at;
	uint8_t below[FZN_MESSAGE_ID_LEN];
	/* One up from the first line passed by whose key was not here, 0 for none, and what
	 * had been opened late by then: from there again once more has (sec 2209). */
	uint64_t sealed, opened;
} fzn_messages_from_t;
fzn_messages_err_t fzn_messages_said_after(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                           fzn_messages_from_t *from, size_t least,
                                           int (*each)(void *ctx, const char *text, size_t len), void *ctx, int *found,
                                           int *more);

/*
 * A PAGE, newest first, from the store alone: lines with `contact`, from
 * that conversation's index, in the order this store learned of them; or
 * with anyone for NULL, every line in the order it was learned, which an
 * absorb makes the order the devices wrote them in. Past the first
 * `offset`, at most `cap` (FZN_MESSAGES_PAGE_MAX), `*count` of them, `*more`
 * nonzero when another follows. One conversation pages at any depth, a
 * page costing its own lines where its index is clean (sec 790);
 * everyone's at any depth too, walked to `offset` a page at a time (sec
 * 2006), which costs the lines passed: `fzn_messages_page_after` costs a
 * page's own.
 */
fzn_messages_err_t fzn_messages_page(const fzn_messages_t *m,
                                     const uint8_t *contact, size_t offset, fzn_message_t *out,
                                     size_t cap, size_t *count, int *more);

/*
 * WHERE A PAGE ENDED, sec 2006: the last line given, by its place -- in
 * the conversation's index, or in every line's order -- and by the line
 * itself, its writing device and sequence, which no move changes. BEGUN 0
 * asks from the newest, 1 after the line named, 2 past the oldest: nothing
 * follows. The caller's to keep and hand back; nothing in it is a secret.
 */
typedef struct fzn_messages_place {
	int begun;
	uint64_t at;
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t seq;
} fzn_messages_place_t;

/*
 * THE PAGE AFTER `*place`, sec 2006: as `fzn_messages_page` lists them,
 * newest first, but from the line a place names rather than an offset, so
 * a page costs its own lines at any depth -- one conversation's and
 * everyone's alike -- however many pages came before it. `*place` is left
 * at the last line given, for the next page; `*more` nonzero when another
 * follows. A line put in below the place since, in its written place (sec
 * 1987), moves the place's line up, and the line is found there; a place
 * whose line is no longer held is read as where it was. Everyone's lines
 * are each shown once within a page; an entry a crash doubled (sec 1987)
 * may show on two. `cap` 1 to FZN_MESSAGES_PAGE_MAX.
 */
fzn_messages_err_t fzn_messages_page_after(const fzn_messages_t *m, const uint8_t *contact,
                                           fzn_messages_place_t *place, fzn_message_t *out, size_t cap,
                                           size_t *count, int *more);

/* THE PLACE `offset` LINES FROM THE NEWEST, as `fzn_messages_page` counts
 * them, for `fzn_messages_page_after` to go on from: what a caller given an
 * offset pages on with. Costs the lines passed, but where one
 * conversation's index is clean (sec 790), where it is a place. */
fzn_messages_err_t fzn_messages_place_past(const fzn_messages_t *m, const uint8_t *contact, size_t offset,
                                           fzn_messages_place_t *place);

/* THE CONVERSATION AT `i`, sec 2006, in the order this store first held a
 * line of each: 1 with its key in `contact`, 0 past the last, -1 for one whose row
 * will not read, which the walk goes past (sec 2440). */
int fzn_messages_conversation(const fzn_messages_t *m, uint64_t i, uint8_t contact[FZN_PUBKEY_LEN]);

/*
 * THE LINES SOMETHING IS STILL TO BE DONE ABOUT, secs 613 and 2170: `contact`'s, oldest
 * first, however deep the conversation, that `what` asks for:
 *
 *   _SEND      sent to nobody yet
 *   _SETTLE    those, and those delivered and not known settled
 *   _GIVE_UP   sent to nobody yet, or handed over to another
 *   _FILED     a contact's, filed by this device and not settled
 *
 * From `*at`, 0 to begin, at most `cap` (FZN_MESSAGES_PAGE_MAX), `*count` of them;
 * `*at` is left past the last place looked at, and `*more` nonzero when the walk
 * stopped full, or had looked at a few hundred lines, and should be called again from
 * there -- with none found yet, perhaps.
 *
 * WHAT IT COSTS is the lines that answer and those beside them in the index, not the
 * conversation: which chunks of the index hold none is kept in the store, once to each
 * question, so a line is looked at once after it comes and again when its state
 * changes back. A walk that finds nothing reads one row for 8192 lines.
 */
#define FZN_MESSAGES_OWED_SEND 0u
#define FZN_MESSAGES_OWED_SETTLE 1u
#define FZN_MESSAGES_OWED_GIVE_UP 2u
#define FZN_MESSAGES_OWED_FILED 3u
#define FZN_MESSAGES_OWED_KINDS 4u
fzn_messages_err_t fzn_messages_owed(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t what,
                                     uint64_t *at, fzn_message_t *out, size_t cap, size_t *count, int *more);

/*
 * THIS USER'S LINES NOT YET SETTLED, sec 1989: every line this user sent,
 * in any conversation, whose state is not SETTLED -- none yet, delivered,
 * handed over, given up, taken back -- handed to `each`, newest written
 * first, ties by id. Read from a set of them kept apart as states change,
 * so the answer costs the lines in it and not the lines kept; a store
 * from before the set is walked for it once, at the first ask. `each`
 * answers 0 for a line that is not owed settling where it is -- a group's,
 * which never settles -- and that line is taken out of the set.
 */
fzn_messages_err_t fzn_messages_unsettled(const fzn_messages_t *m,
                                          int (*each)(void *ctx, const fzn_message_t *line), void *ctx);

/*
 * TELL `contact`'s LINES AGAIN, sec 796: each line kept open, oldest first,
 * handed to `each` as `on_text` is handed it, from place `*at` (0 to
 * begin), at most `budget` places looked at. `*at` is left past the last
 * place looked at, and `*more` nonzero when the walk stopped at its budget
 * and should be called again from there. A shell, its month's text let
 * go, tells nothing. What a caller that began noting something after lines
 * were kept walks them with, once, in steps however deep.
 */
fzn_messages_err_t fzn_messages_retell(const fzn_messages_t *m,
                                       const uint8_t contact[FZN_PUBKEY_LEN], uint64_t *at,
                                       size_t budget,
                                       void (*each)(void *ctx,
                                                    const uint8_t contact[FZN_PUBKEY_LEN],
                                                    uint8_t direction,
                                                    const uint8_t id[FZN_MESSAGE_ID_LEN],
                                                    uint32_t epoch, const uint8_t *text,
                                                    size_t len),
                                       void *ctx, int *more);

/* THE PLACE OF THE NEWEST LINE `device` wrote to `contact` in `direction`
 * that carries a mark, searched back from the newest, however deep (sec
 * 789): nonzero, and `*place` its place in the index, when there is one. A
 * place, as `fzn_messages_owed` takes one. */
int fzn_messages_last_marked(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                             const uint8_t device[FZN_PUBKEY_LEN], uint8_t direction,
                             uint64_t *place);

/* `device`'s `nth` key for `contact` and `epoch`, held here: nonzero when it is. From 0
 * without a gap, and one as a rule; a device put back from a backup made before the
 * month's first line has drawn another (sec 2184). */
#define FZN_MESSAGES_KEYS_A_PLACE 4u
int fzn_messages_key_get(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                         uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN], size_t nth,
                         uint8_t key[FZN_CONVERSATION_KEY_LEN]);

/* KEEP `device`'s key for `contact` and `epoch`, carried from another of
 * the user's devices. WHAT IS HELD STANDS: the same key again is OK, and a
 * different one is kept beside it (sec 2184), EQUIVOCATION where
 * FZN_MESSAGES_KEYS_A_PLACE are; so a gift can neither replace a key nor bring
 * back one a rule destroyed. `was_new`, where asked for: it was not held. */
fzn_messages_err_t fzn_messages_key_take(const fzn_messages_t *m,
                                         const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                                         const uint8_t device[FZN_PUBKEY_LEN],
                                         const uint8_t key[FZN_CONVERSATION_KEY_LEN], int *was_new);

/* WHETHER A LINE KEPT HERE by `device`, of `contact` and `epoch`, is sealed under a key
 * not held: its conversation's index is walked. */
int fzn_messages_key_wanted(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                            const uint8_t device[FZN_PUBKEY_LEN]);

/* A line's key, seen by `fzn_messages_absorb`: `held` nonzero when this
 * store holds one that opens it. */
typedef void (*fzn_messages_seen_fn)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN],
                                     uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN],
                                     int held);

/* `seen` TOLD OF ONE KEY that `placed` was, as of a line under it read now. */
void fzn_messages_key_note(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                           const uint8_t device[FZN_PUBKEY_LEN], fzn_messages_seen_fn seen, void *ctx);

/*
 * THE KEYS OF LINES ALREADY TAKEN IN, sec 2170, reported to `seen` as `absorb` reports
 * those it takes in: a start knows of no key lacking until it has read the lines the
 * journal still holds, which is up to its window of them. From past `*at` through `to`
 * of `device`'s stream, `cap` records at most, `*at` moved past each: so it is done
 * between other work, and what is new is taken in without waiting for it.
 * `fzn_messages_taken_in` is how far a stream has been taken in, over all runs.
 */
fzn_messages_err_t fzn_messages_keys_note(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t *at,
                                          uint64_t to, size_t cap, fzn_messages_seen_fn seen, void *ctx);
uint64_t fzn_messages_taken_in(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN]);

/* `device`'S STREAM WAS TAKEN BACK to end at `to` (`fzn_node_journal_take_back`), sec
 * 2184: what comes after it is other records under the numbers of those that went, to be
 * taken in as new. The lines that went stay kept -- a mending brings each again, and
 * finds it kept -- and where another line comes under the number of one, both are. */
fzn_messages_err_t fzn_messages_taken_back(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to);

/* THE SAME IN PARTS, for a loop: noted first, BEFORE the journal is taken back, so that a
 * stop anywhere between is taken up at the next start -- a place left past records that
 * went would pass over as many of those that come. Then `lines` of them a step until it
 * answers 0; 1 is more to do, -1 a store that refused. Until then nothing is taken in, by
 * `fzn_messages_absorb` or as an act. `fzn_messages_backs` says whether any is left. */
int fzn_messages_back_note(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to);
int fzn_messages_back_step(const fzn_messages_t *m, size_t lines);
int fzn_messages_backs(const fzn_messages_t *m);

/* RECORD `seq` OF `device`'S STREAM, which was lost, GIVEN BACK (`fzn_node_journal_fill`), sec 2178:
 * taken in where it was passed over, or kept as a line with nothing in it. */
fzn_messages_err_t fzn_messages_given(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq);

/* Whether the line that record `seq` of `device`'s stream is, or is the first part of, is in this
 * store, whatever became of the record. */
int fzn_messages_has(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq);

/*
 * ABSORB what every device's stream gained since `at` -- one entry per
 * device, parallel to `devices`, 0 to read from the beginning -- merged
 * oldest first by when each record was written. Every line's key is
 * reported to `seen` (may be NULL), held or not, so a caller learns which
 * keys to ask for and which of its own to give. Past how far the store had
 * already taken each stream in, a line joins its conversation's index, a
 * mark becomes its line's state when it is the newest, and a read position
 * becomes the conversation's when it is. `at` moves past every record
 * read, and stays below one that will not read (sec 2440), the other devices'
 * taken in all the same; `*marks` (may be NULL) counts the marks taken in.
 */
fzn_messages_err_t fzn_messages_absorb(const fzn_messages_t *m, uint64_t *at,
                                       fzn_messages_seen_fn seen, void *ctx, size_t *marks);


/* FILE A LINE THAT ARRIVED AS AN ITEM, sec 564 -- reconciled from a peer,
 * not read from the journal. Each record is checked as the journal would:
 * signed by one of the devices, on FZN_MESSAGE_STREAM, a line's parts in
 * order under one subject. Then kept as a line taken in is, and its item
 * kept with it; no cursor moves. `contact` and `epoch` (both may be NULL)
 * say where it belongs, and `*waiting` (may be NULL) is 1 when its key is
 * not here: the key is remembered as wanted, and handed to the next
 * absorb's `seen`. REFUSED for an item that is none of that, GONE for a
 * month trimmed here. */
fzn_messages_err_t fzn_messages_file(const fzn_messages_t *m, const uint8_t *item, size_t len,
                                     uint8_t contact[FZN_PUBKEY_LEN], uint32_t *epoch,
                                     int *waiting);

/* THE ITEMS OF LINES TAKEN BEFORE ITEMS WERE KEPT, sec 564, from what the
 * journal still holds of each device's stream; `*added` how many. Once:
 * a store that has run it says so, and a second run adds nothing. */
fzn_messages_err_t fzn_messages_items_backfill(const fzn_messages_t *m, size_t *added);

/* REBUILD the indexes, line states, read positions and how far each stream
 * was taken in -- and each line's row -- from what the journal holds, every
 * device's records merged in the order they were written. What a lost or
 * doubted index is replaced with, WHILE THE JOURNAL HOLDS EVERY LINE: once
 * a device's stream is held from part way -- cut to its window (sec 548) or
 * moved up to a peer's base (sec 552) -- the journal holds the window's
 * lines only and the index is the one record of the rest, so this refuses
 * with WINDOW before clearing anything (sec 560). A trimmed month's rows
 * are rebuilt without their parts. `*marks` (may be NULL) counts marks. */
fzn_messages_err_t fzn_messages_reindex(const fzn_messages_t *m, size_t *marks);

/* WHETHER RECORDS OF THIS DEVICE'S OWN ARE NOT TAKEN IN: a crash fell between one
 * and its index, and until the next absorb that line, and each written after it,
 * is answered as kept and listed nowhere (sec 1848). */
int fzn_messages_behind(const fzn_messages_t *m);

/* BRING A STORE TO THIS LAYOUT, sec 536: a store whose lines predate their
 * rows is rebuilt once by `fzn_messages_reindex`, from the journal, which
 * holds every line until it is kept as a window; `*rebuilt` says whether it
 * held any conversation to rebuild. Call it with every device listed, before anything lists lines. */
fzn_messages_err_t fzn_messages_upgrade(const fzn_messages_t *m, int *rebuilt);

/* A STEP OF THE UPGRADE, sec 2022: up to `chunks` of every line's order
 * read from the shape before sec 1987 -- at layout 2, or what a build from
 * before it wrote into a store at this layout -- a chunk 16 lines. `*left`
 * says the chunks still to read, 0 once done or when there was nothing to,
 * and `*total` (may be NULL) the chunks of the reading under way. A store
 * so read lists everyone's lines meanwhile, the newest of them first, and a
 * start ended part way goes on from where it got. Then `fzn_messages_upgrade`,
 * which finishes what is left in one go. */
fzn_messages_err_t fzn_messages_upgrade_step(const fzn_messages_t *m, size_t chunks, uint64_t *left,
                                             uint64_t *total);

/* DESTROY `contact`'s keys for `epoch`, this device's and every listed
 * device's, and let go of that month's text in the rows -- each removed and
 * its head saved again -- so that month's lines are shells here. What a
 * trimming rule calls (sec 531); nothing calls it by default. */
fzn_messages_err_t fzn_messages_forget_epoch(const fzn_messages_t *m,
                                             const uint8_t contact[FZN_PUBKEY_LEN],
                                             uint32_t epoch);

typedef struct fzn_messages_trim_tally {
	size_t conversations; /* conversations a month went from */
	size_t months;        /* months trimmed, all conversations together */
	size_t passed;        /* entries whose rows are damaged, passed by (sec 2440) */
} fzn_messages_trim_tally_t;

/*
 * TRIM BY THE RULES, sec 531: the message rules of `rules` (`log/retain.h`,
 * those of data MESSAGES; the caller has chosen the ones that reach this
 * node) over every conversation held, newest first, at `now_ms`. A line goes
 * when a prune rule marks it and no keep rule protects it; age is by the
 * month, a line within when any of its month is. A MONTH IS TRIMMED when
 * every line of it goes and it is not the current month: its keys are
 * destroyed, every listed device's, and the month marked GONE here, so no
 * key for it is taken again or asked for. Its lines stay listed as shells.
 * No rule, no trim: nothing is trimmed by default.
 */
/* WHETHER `contact`'s month `epoch` was trimmed here, by a rule (sec 531):
 * what a store kept beside the messages -- a group's sealed lines, sec
 * 664 -- is trimmed by. */
int fzn_messages_month_gone(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                            uint32_t epoch);

fzn_messages_err_t fzn_messages_trim(const fzn_messages_t *m, const fzn_retain_rule_t *rules,
                                     size_t n_rules, uint64_t now_ms,
                                     fzn_messages_trim_tally_t *tally);

/* WHETHER THIS DEVICE WOULD HOLD `contact`'S MONTH `epoch` were it here,
 * by `rules` (message rules and policies already selected for where they
 * reach), sec 566: what a reconciler asks before fetching a month it
 * lacks. Not a month let go here; always the current month; otherwise
 * kept when the month's newest line would be, counted against the lines
 * held of later months -- an estimate that errs toward fetching, since a
 * month fetched and then trimmed costs a fetch, and one refused that the
 * trim would keep is lost. */
fzn_messages_err_t fzn_messages_wanted(const fzn_messages_t *m, const fzn_retain_rule_t *rules,
                                       size_t n_rules, uint64_t now_ms,
                                       const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                                       int *wanted);

/* EVERY LINE HELD, TOLD, sec 2138, for a rule's weighing: a conversation at
 * a time, `id` its contact, newest first, with the bytes its index counts --
 * its text, as a size rule counts them. The index names a line's month and
 * not its moment, so a month's lines are told spread over it, and the
 * current one's over its days so far. A month trimmed away is passed over.
 * 1, or 0 where the index would not read. */
int fzn_messages_each_line(const fzn_messages_t *m, uint64_t now_ms, fzn_retain_held_fn fn, void *ctx);

/* THE RULE THAT HOLDS `contact`'S MONTH `epoch` HERE, sec 2136, among
 * `rules` (selected as above), into `*rule`: 1; 0 where none does -- no
 * message rule reaches it, and it is held because nothing lets it go. The
 * first keep reaching it, an age held against the month's end; else the
 * keep policy. A size or a count holds a month as far as it is asked here:
 * which of a conversation's months a count still reaches is the trim's walk
 * of its lines, and what is fetched is what `wanted` let through. */
int fzn_messages_holder(const fzn_retain_rule_t *rules, size_t n_rules, uint64_t now_ms,
                        const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, fzn_retain_rule_t *rule);

/* A LINE'S ITEM, sec 615: the line `device` wrote ending at `seq` (a
 * listing's `device` and `seq`), as its device signed it -- the bytes
 * whose hash is its id among the messages' bucket items -- into `out`
 * (FZN_MESSAGES_ITEM_MAX), `*len` bytes. WINDOW when its records are no
 * longer in the journal here; MALFORMED when no such line is held. */
fzn_messages_err_t fzn_messages_line_item(const fzn_messages_t *m,
                                          const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                                          uint8_t *out, size_t cap, size_t *len);

/* WHETHER THIS DEVICE KEEPS `contact`'S LINES AT ALL, by `rules` (already
 * selected for where they reach), sec 613: what a host asks before taking a
 * line a contact delivers. Kept unless the messages policy is drop and no
 * keep rule reaches that conversation -- the host fuzzypickles' DECLINE
 * names, which a sender passes over for the next. No rule keeps. */
int fzn_messages_keeps(const fzn_retain_rule_t *rules, size_t n_rules,
                       const uint8_t contact[FZN_PUBKEY_LEN]);

#endif /* FZN_MESSAGES_H */
