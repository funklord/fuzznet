/* A node's conversations: `messages/messages.h` behind the daemon's verbs,
 * its devices' streams followed, and conversation keys carried between the
 * user's devices. project.md sec 527, phase 2 of the message move.
 *
 * THE DEVICES are this node and the estate's other nodes -- the user's
 * devices -- whose FZN_MESSAGE_STREAM the journal follows here, so the
 * journal's own pull and push carry their lines and marks both ways. A
 * listing merges them.
 *
 * WHAT A PULL BRINGS IS ABSORBED (`fzn_node_messages_absorb`) from where the
 * last absorb left each device's stream, from the beginning at start: marks
 * become line states, and each line's key is noted -- a key this node lacks
 * is asked for, and one this node drew is given.
 *
 * KEYS TRAVEL MEMBER TO MEMBER, over the authenticated remote hop, in the
 * four messages of `messages/keys_wire.situ`: GIVE (a device's own keys, which is
 * how a hub that pulls from nobody comes by them), GIVEN, WANT (keys for
 * lines this node holds and cannot open) and KEYS. A key given is taken only
 * as the giver's own; the first key held stands. A contact's request never
 * reaches here.
 *
 * NOTHING IS DELETED BY DEFAULT, as sec 526 records the holder deciding:
 * there is no verb that removes a line, and only a retention rule the user
 * set trims one (sec 531).
 *
 * HOSTING IT IN-PROCESS, without fuzznetd (sec 530), is this order, and
 * `node/test/messages_test`'s two-host case runs it end to end over two
 * stores joined only by the exchange:
 *
 *   start   fzn_node_journal_init over the host's store; fzn_node_messages_init;
 *           fzn_node_messages_devices with the user's other devices; then
 *           `fzn_messages_upgrade` on `.m`, once, which keeps a store from
 *           before sec 536 in rows.
 *   serve   a member's request to `fzn_node_journal_answer` first, then to
 *           `fzn_node_messages_remote`; after an answered PUSH, absorb
 *           (`fzn_node_messages_absorb`), or a hub never sees what its
 *           members push.
 *   round   with each device it pulls from: `fzn_node_journal_pull`,
 *           `fzn_node_journal_push`, `fzn_node_messages_absorb`, then
 *           `fzn_node_messages_round`. Run one straight after a write to
 *           send it at once; fuzznetd does on `fresh`.
 *
 * The transport is the host's: `ask` is whatever carries a request to the
 * other device and its answer back.
 */

#ifndef FZN_NODE_MESSAGES_H
#define FZN_NODE_MESSAGES_H

#include "../wire/cmd.h"
#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h"
#include "../local/vocabulary.h"
#include "../messages/messages.h"
#include "buckets.h"
#include "message_keys.h"

/* `messages/keys_wire.situ`: notes-sync's version byte, types after notes' 22. */
#define FZN_NODE_MESSAGES_GIVE 23u
#define FZN_NODE_MESSAGES_GIVEN 24u
#define FZN_NODE_MESSAGES_WANT 25u
#define FZN_NODE_MESSAGES_KEYS 26u
/* DELIVERY TO A CONTACT, sec 613, `messages/deliver_wire.situ`: DELIVER carries
 * one line, DELIVERED answers it HELD or REFUSED. */
#define FZN_NODE_MESSAGES_DELIVER 27u
#define FZN_NODE_MESSAGES_DELIVERED 28u
#define FZN_NODE_MESSAGES_DELIVER_HEAD_LEN (2u + FZN_MESSAGE_ID_LEN + 8u + 2u)
#define FZN_NODE_MESSAGES_DELIVER_MAX (FZN_NODE_MESSAGES_DELIVER_HEAD_LEN + FZN_MESSAGE_TEXT_MAX)
#define FZN_NODE_MESSAGES_DELIVERED_LEN (2u + FZN_MESSAGE_ID_LEN + 1u)
#define FZN_NODE_MESSAGES_REFUSED 0u
#define FZN_NODE_MESSAGES_HELD 1u
/* HELD, and by every device of the recipient that keeps messages, sec
 * 615: the line is settled. */
#define FZN_NODE_MESSAGES_SETTLED 2u
/* SETTLEMENT BETWEEN MEMBERS, sec 615, `messages/deliver_wire.situ`: HOLDS asks
 * a member whether it holds a line's item; HOLDING answers LACKS, HOLDS
 * or DECLINES -- it keeps none of that conversation's lines. */
/* A READ MARK, sec 1269: this user read the contact's lines up to ID,
 * whose sender's time is STIME; the answer TAKEN 1 kept, 0 not. */
#define FZN_NODE_MESSAGES_READ 35u
#define FZN_NODE_MESSAGES_READ_TAKEN 36u
#define FZN_NODE_MESSAGES_READ_LEN (2u + FZN_MESSAGE_ID_LEN + 8u)
#define FZN_NODE_MESSAGES_READ_TAKEN_LEN (2u + FZN_MESSAGE_ID_LEN + 1u)
/* TYPING, sec 1785, `messages/deliver_wire.situ`: this user is typing to the
 * contact, 1, or stopped, 0. Said in a session and never answered or kept:
 * a client that goes on typing says it again every FZN_NODE_MESSAGES_TYPING_AGAIN_S,
 * and the receiving host forgets it FZN_NODE_MESSAGES_TYPING_HEARD_S after
 * the last it heard, so a lost STOPPED or a sender gone costs seconds. */
#define FZN_NODE_MESSAGES_TYPING 37u
#define FZN_NODE_MESSAGES_TYPING_LEN 3u
#define FZN_NODE_MESSAGES_TYPING_AGAIN_S 10u /* local/rpc.h's FZN_RPC_TYPING_AGAIN_S */
#define FZN_NODE_MESSAGES_TYPING_HEARD_S 15u
#define FZN_NODE_MESSAGES_HOLDS 33u
#define FZN_NODE_MESSAGES_HOLDING 34u
#define FZN_NODE_MESSAGES_HOLDS_LEN (2u + FZN_PUBKEY_LEN + FZN_BUCKETS_ID_LEN)
#define FZN_NODE_MESSAGES_HOLDING_LEN (2u + FZN_BUCKETS_ID_LEN + 1u)
#define FZN_NODE_MESSAGES_LACKS 0u
#define FZN_NODE_MESSAGES_HOLDS_IT 1u
#define FZN_NODE_MESSAGES_DECLINES 2u
#define FZN_NODE_MESSAGES_PER 8u
#define FZN_NODE_MESSAGES_HEAD_LEN 3u
#define FZN_NODE_MESSAGES_GIVEN_LEN 4u
#define FZN_NODE_MESSAGES_ENTRY_LEN (FZN_PUBKEY_LEN + 4u + FZN_PUBKEY_LEN)
#define FZN_NODE_MESSAGES_HELD_LEN (FZN_NODE_MESSAGES_ENTRY_LEN + FZN_CONVERSATION_KEY_LEN)
#define FZN_NODE_MESSAGES_REQUEST_MAX                                                          \
	(FZN_NODE_MESSAGES_HEAD_LEN + FZN_NODE_MESSAGES_PER * FZN_NODE_MESSAGES_ENTRY_LEN)
#define FZN_NODE_MESSAGES_REPLY_MAX                                                            \
	(FZN_NODE_MESSAGES_HEAD_LEN + FZN_NODE_MESSAGES_PER * FZN_NODE_MESSAGES_HELD_LEN)

/* THE KEYS REMEMBERED BETWEEN ABSORBS, lacked and this node's own to give:
 * the struct's own room until the caller gives more
 * (`fzn_node_messages_use_keys`), told by `keys_wanted`. Past it they were
 * learned again only at the next start, and a line whose key was dropped
 * stayed unreadable until then. sec 704. Also the most a keys round asks
 * for at once: the rest are asked in the rounds after. */
#define FZN_NODE_MESSAGES_KEYS_MAX 64u

/* One conversation key's place: whose lines, which month, which device. */
typedef struct fzn_node_message_key {
	uint8_t contact[FZN_PUBKEY_LEN];
	uint32_t epoch;
	uint8_t device[FZN_PUBKEY_LEN];
} fzn_node_message_key_t;

/* Where a device's stream was last absorbed to; and, of the lines taken in before this
 * run, whose keys are still to be noted: past `noted`, through `upto` (sec 2170). */
typedef struct fzn_node_message_cursor {
	uint8_t key[FZN_PUBKEY_LEN];
	uint64_t at, noted, upto;
} fzn_node_message_cursor_t;

/* A MONTH HELD BACK, sec 792: a conversation's month a peer holds that
 * this node's retention rules declined to fetch, and how many lines the
 * peer holds of it. */
typedef struct fzn_node_message_held_back {
	uint8_t contact[FZN_PUBKEY_LEN];
	uint32_t month;
	uint64_t lines;
} fzn_node_message_held_back_t;

typedef struct fzn_node_messages {
	fzn_messages_t m;
	/* THE DEVICES, sec 704: this node and the user's others, each with a
	 * cursor, an absorb's position and the core's working room -- four
	 * tables of `devices_cap`, the struct's own until the caller gives
	 * more (`fzn_node_messages_use_devices`). `devices_wanted` is how many
	 * a listing or a cursor found no room for, 0 when none did. They were
	 * 32, and the 33rd device was left out of every listing unsaid. */
	uint8_t (*devices)[FZN_PUBKEY_LEN];
	fzn_node_message_cursor_t *cursors;
	uint64_t *at;
	fzn_messages_work_t *work;
	size_t devices_cap, n_cursors, devices_wanted;
	/* THE KEYS, lacked and to give: `keys_cap` each. */
	fzn_node_message_key_t *lacks, *gives;
	size_t keys_cap, n_lacks, n_gives, keys_wanted;
	/* Keys noted past the room above. */
	size_t dropped;
	/* WHICH KEYS THE JOURNAL'S LINES WANT, sec 2178, as a start before this one left it
	 * and as this one reads on: NULL reads them all. Set before the first absorb, by
	 * `fzn_node_messages_use_keys_kept`. */
	fzn_message_keys_t *kept;
	/* SET BY A WRITE THROUGH THE VERBS, sec 528, so the daemon pushes it
	 * now rather than at its next round; the daemon clears it. */
	int fresh;
	/* THE LINE A CONTACT'S DELIVERY LAST FILED HERE NEW, sec 2043: `filed_new` set with its id,
	 * for the daemon to note which device of theirs delivered it; the daemon clears it. */
	uint8_t filed[16];
	int filed_new;
	/* EACH LINE'S ITEM, by conversation and month (sec 564): kept as lines
	 * are taken, so a device away past the journal's window is handed them
	 * by `fzn_reconcile_buckets`. `m.items` points here. */
	fzn_buckets_t buckets;
	fzn_messages_items_t items;
	/* WHETHER THIS HOST KEEPS `contact`'S LINES, sec 615, by its own rules
	 * -- asked when a member asks whether it holds a line, since only this
	 * host knows the rules that reach it. NULL keeps every conversation. */
	int (*keeps)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *keeps_ctx;
	/* WHETHER THIS DEVICE SENDS A LINE ANOTHER DEVICE WROTE, sec 616: its
	 * writer is gone, and this device is the one of the user's devices
	 * left to take over. The caller holds the roster and when each device
	 * was last heard from. NULL: every device sends only its own. */
	int (*takes_over)(void *ctx, const uint8_t writer[FZN_PUBKEY_LEN],
	                  const uint8_t id[FZN_MESSAGE_ID_LEN]);
	void *takes_over_ctx;
	/* WHETHER THIS USER TELLS `contact` OF ITS READING, sec 1269: the
	 * host's, from its settings; NULL tells nobody. */
	int (*tells_read)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *tells_read_ctx;
	/* TOLD WHERE A KEY THAT CAME OPENED LINES of `contact` that had waited for it, sec 2305: what
	 * is heard of a line when it is filed is then no longer how it reads. NULL for nobody. */
	void (*opened)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *opened_ctx;
	/* WHETHER `contact` IS ONE HERE, sec 2289: the lines of somebody removed are kept and counted
	 * in no list of what is unread, which no client shows them in. A group held is always one.
	 * NULL counts every conversation. */
	int (*stands)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *stands_ctx;
	/* THIS USER'S ROOT KEY, sec 2156, whom a group's line may name; NULL, or
	 * pointing at NULL, on a node with none, which no line names. */
	const uint8_t *const *user;
	/* WHETHER THIS USER IS TOLD OF A LINE NAMING THEM IN `group` though it is
	 * muted, sec 2156: the host's, from its settings; NULL tells of each. */
	int (*tells_named)(void *ctx, const uint8_t group[FZN_PUBKEY_LEN]);
	void *tells_named_ctx;
	/* WHETHER A CONVERSATION IS KEPT QUIET NOW, sec 2288, whatever it says: asked with NULL
	 * once before the others of one listing, to read what there is. NULL for none. */
	int (*quiet)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]);
	void *quiet_ctx;
	/* A LINE OF `contact` IS ABOUT TO BE LET GO, or all of them, for this user (sec
	 * 2180). NULL for nobody to tell. */
	void (*letting_go)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *letting_go_ctx;
	/* WHETHER THIS USER HAS UNSEND ON, sec 1284: the holder's, off unless
	 * chosen. On, this user may take back a line of its own within an hour
	 * (`remove message`), and its node honours a contact's taking back of
	 * theirs; off, neither. NULL is off. */
	/* HOW LONG `contact`'S LINES STAY on this user's devices, sec 2160: read, 1 with the terms
	 * said, 0 for none; and written, NULL or why not. NULL, both: refused. */
	int (*fade_get)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX],
	                size_t *n);
	const char *(*fade_put)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_term_t *t, size_t n);
	/* Whether this user is an admin of `group`, and so speaks for it. */
	int (*fade_speaks)(void *ctx, const uint8_t group[FZN_PUBKEY_LEN]);
	void *fade_ctx;
	/* The least seconds taken; 0 for FZN_MESSAGE_FADE_MIN_S. */
	uint32_t fade_min;
	int (*unsends)(void *ctx);
	void *unsends_ctx;
	/* A LINE SENT IN THIS USER'S NAME FROM A DEVICE THEY TOOK OUT, which they say was not
	 * theirs, sec 2062: `conversation` a contact's, or a group's where `group`, `id` the line's
	 * own. The daemon asks the contact, or each member who is a contact, to mark it so, and
	 * says how many it asks; -1 where it could not keep the asking. NULL: refused. */
	long (*disown)(void *ctx, const uint8_t conversation[32], int group, const uint8_t id[16]);
	void *disown_ctx;
	/* THE MONTHS HELD BACK at the last conversations pass, sec 792, the
	 * caller's table: `get message held-back` reads them, so a client can
	 * say how much older history the rules kept off this device and offer
	 * to change them. NULL and 0 for none. */
	const fzn_node_message_held_back_t *held_back;
	size_t n_held_back;
	/* A FILE THIS NODE HOLDS, by its root, sec 794: its key and length,
	 * for `add message ... attach`, which writes the reference. The caller
	 * holds the files; NULL holds none. 1 when held. */
	int (*file_of)(void *ctx, const uint8_t root[32], uint8_t key[32], uint64_t *length);
	void *file_of_ctx;
	/* WHY THIS USER MAY NOT WRITE TO `contact` NOW, sec 1985, or NULL when it
	 * may: a group this user was taken out of, or left, said so -- the line
	 * was taken, "sent", and went nowhere. Asked of every line this user
	 * writes, by `add message` and the binary send; the text the caller's, held
	 * until the next ask. NULL refuses nothing. */
	const char *(*refuses)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN]);
	void *refuses_ctx;
	/* ONE WRITTEN FOR LATER WAITS FOR THE CLOCK, sec 2186: its time is here by a clock that was
	 * just moved. Set by `fzn_node_messages_later_step`, said by a listing. */
	int later_unsure;
	/* THE TIME THE LAST ONE THAT WENT WAS GIVEN, ms, and how many that would not go the next
	 * step passes over first, so that they do not keep the rest. */
	uint64_t later_stamp;
	size_t later_passed;
	/* THE OWN ROOM the tables above start on. */
	uint8_t own_devices[FZN_MESSAGES_DEVICES_MAX][FZN_PUBKEY_LEN];
	fzn_node_message_cursor_t own_cursors[FZN_MESSAGES_DEVICES_MAX];
	uint64_t own_at[FZN_MESSAGES_DEVICES_MAX];
	fzn_messages_work_t own_work[FZN_MESSAGES_DEVICES_MAX];
	fzn_node_message_key_t own_lacks[FZN_NODE_MESSAGES_KEYS_MAX];
	fzn_node_message_key_t own_gives[FZN_NODE_MESSAGES_KEYS_MAX];
} fzn_node_messages_t;

typedef struct fzn_node_messages_tally {
	size_t marks;    /* marks absorbed */
	size_t given;    /* keys a peer took */
	size_t refused;  /* keys a peer refused, another being held there */
	size_t taken;    /* keys taken from a peer */
	size_t lacking;  /* keys still lacked */
	size_t read;     /* other devices whose stream gained records this absorb (secs 609,
	                  * 876): this node's own were told by the verb that wrote them */
	size_t broken;   /* streams stopped at a record that will not read (sec 2440), and
	                  * set back to before it, the last in `broke` */
	fzn_node_journal_broken_t broke;
} fzn_node_messages_tally_t;

/* Point `nm` at its store, journal and this node's key. All borrowed. */
fzn_messages_err_t fzn_node_messages_init(fzn_node_messages_t *nm,
                                          const fzn_persist_ops_t *store,
                                          fzn_node_journal_t *journal, const uint8_t *issuer,
                                          const fzn_sign_ops_t *sign,
                                          const fzn_random_ops_t *rng,
                                          const fzn_aead_ops_t *aead,
                                          const fzn_hash_ops_t *hash, uint64_t (*now)(void));

/* LARGER TABLES OF THE CALLER'S, sec 704, what is held copied over; each
 * must outlive `nm`. For the devices: `devices`, `cursors`, `at` and `work`,
 * `cap` of each. For the keys: `lacks` and `gives`, `cap` of each. 0 for
 * room smaller than what is held. */
int fzn_node_messages_use_devices(fzn_node_messages_t *nm, uint8_t (*devices)[FZN_PUBKEY_LEN],
                                  fzn_node_message_cursor_t *cursors, uint64_t *at,
                                  fzn_messages_work_t *work, size_t cap);
int fzn_node_messages_use_keys(fzn_node_messages_t *nm, fzn_node_message_key_t *lacks,
                               fzn_node_message_key_t *gives, size_t cap);

/* THE DEVICES: this node first, then `keys` (`n` of them) not already
 * listed, each one's FZN_MESSAGE_STREAM followed in the journal. How many
 * are listed; one past `devices_cap` is left out and `devices_wanted` set,
 * and one the journal has no room to follow is left out. */
size_t fzn_node_messages_devices(fzn_node_messages_t *nm, const uint8_t (*keys)[FZN_PUBKEY_LEN],
                                 size_t n);

/* ABSORB every device's stream from where it was last absorbed. */
fzn_messages_err_t fzn_node_messages_absorb(fzn_node_messages_t *nm,
                                            fzn_node_messages_tally_t *tally);

/* THE KEYS OF LINES TAKEN IN BEFORE THIS RUN, noted again a step at a time, sec 2170: an
 * absorb does one step, and whoever runs the loop the rest, while `_left`. A step reads
 * so many records, a millisecond or two. */
#define FZN_NODE_MESSAGES_KEYS_STEP 128u
int fzn_node_messages_keys_left(const fzn_node_messages_t *nm);
fzn_messages_err_t fzn_node_messages_keys_step(fzn_node_messages_t *nm);

/* `kept`, loaded or empty, for the start to go by and to be kept up with what is read. */
void fzn_node_messages_use_keys_kept(fzn_node_messages_t *nm, fzn_message_keys_t *kept);

/* IT SAVED at `path`, as far as each device's lines are looked through: 1, or 0. */
int fzn_node_messages_keys_save(fzn_node_messages_t *nm, const char *path);

/* A LINE GIVEN UP ON, secs 607 and 616: every OUT line still HANDED_OVER
 * in the conversation of a contact that no longer stands, and every one
 * still being sent -- no mark -- to a contact that was REMOVED -- `stands`
 * and `removed` say, for the caller holds the contact list and the roster;
 * a key that was never a contact is not removed, and its lines wait --
 * marked NOT_DELIVERED, so every device of the user
 * reads, through the journal, that no device will send it (fuzzypickles'
 * sec 196, recorded in sec 510). The one way a line stops short of being
 * delivered: the delivery itself never gives up (sec 610). Conversations
 * are found by their buckets, so one whose contact was removed is among
 * them. Every line is reached, however deep, by `fzn_messages_owed`.
 * `*marked` counts. */
fzn_messages_err_t fzn_node_messages_give_up(fzn_node_messages_t *nm,
                                             int (*stands)(void *ctx,
                                                           const uint8_t contact[FZN_PUBKEY_LEN]),
                                             int (*removed)(void *ctx,
                                                            const uint8_t contact[FZN_PUBKEY_LEN]),
                                             void *ctx, size_t *marked);

/* EVERY CONVERSATION'S LINES TOLD AGAIN, sec 796, in steps: each
 * conversation found by its buckets, ascending by contact, its lines
 * walked by `fzn_messages_retell` and handed to `each`. A walk zeroed to
 * begin; each call looks at about `budget` lines, and `*done` is 1 once
 * every conversation has been walked. A conversation begun between steps
 * is reached in its place; one begun behind the walk was told as it came. */
typedef struct fzn_node_messages_retelling {
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t at;
	int begun;
} fzn_node_messages_retelling_t;

fzn_messages_err_t fzn_node_messages_retell(fzn_node_messages_t *nm,
                                            fzn_node_messages_retelling_t *r, size_t budget,
                                            void (*each)(void *ctx,
                                                         const uint8_t contact[FZN_PUBKEY_LEN],
                                                         uint8_t direction,
                                                         const uint8_t id[FZN_MESSAGE_ID_LEN],
                                                         uint32_t epoch, const uint8_t *text,
                                                         size_t len),
                                            void *ctx, int *done);

/* PAST A GAP: `device`'s stream moved up to `to` under a peer's base
 * (sec 552), so its cursor is moved there too, never back. */
void fzn_node_messages_skip(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN],
                            uint64_t to);

/* `device`'s STREAM TAKEN BACK to end at `to`, sec 2184: what comes after it is taken in
 * from there, over all runs, once `fzn_messages_back_step` has its lines off their numbers.
 * 1, or 0 where the store would not say so. */
int fzn_node_messages_back(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to);

/* WHERE `device`'S CONVERSATIONS STREAM MAY BE CUT, sec 548: below the first
 * record issued at or after `older_than_ms`, no further than this run has
 * absorbed, and never between a line's parts -- a line's first part is read
 * back from the journal when its last is taken in. The stream's base when
 * nothing may go. */
uint64_t fzn_node_messages_cut_point(fzn_node_messages_t *nm, const uint8_t device[FZN_PUBKEY_LEN],
                                     uint64_t older_than_ms);

/* A LINE RECONCILED, sec 564: an item of conversation `contact`'s month
 * `epoch`, filed by `fzn_messages_file`. REFUSED for one that belongs to
 * another bucket than it came from. A line whose key is not here sets
 * `*waiting` (may be NULL), and its key is lacked and asked for. */
fzn_messages_err_t fzn_node_messages_file(fzn_node_messages_t *nm,
                                          const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                                          const uint8_t *item, size_t len, int *waiting);

/* A LINE THIS NODE PUSHED, sec 569, and the peer kept: an item as
 * `fzn_messages_file` reads it. When this device wrote it, its month's key
 * is noted to give at the next round -- the peer holds no stream of this
 * node's to learn the line from, and so no want of its own to ask with. A
 * line another device wrote is that device's key to give. */
void fzn_node_messages_pushed(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN],
                              uint32_t epoch, const uint8_t *item, size_t len);

/* How a node asks a member: send `request`, fill `reply`. Nonzero on an
 * answer. */
typedef int (*fzn_node_messages_ask_t)(void *ctx, const uint8_t *request, size_t request_len,
                                       uint8_t *reply, size_t reply_cap, size_t *reply_len);

/* ONE ROUND WITH A MEMBER: give it this node's keys, and ask it for those
 * lacked. A key it takes or refuses is given no more; one it supplies is
 * lacked no more. 0 when it would not answer. */
int fzn_node_messages_round(fzn_node_messages_t *nm, fzn_node_messages_ask_t ask, void *ctx,
                            fzn_node_messages_tally_t *tally);

/* THE SAME ROUND WITH ONE MEMBER AS STEPS, sec 636: begin writes the first
 * request, or sets `*done` with nothing to give or ask; each step takes its
 * answer -- NULL for none -- and writes the next, or sets `*done`. 0 from
 * either when the member would not answer, which ends it, as above.
 * `request` is the caller's, at least FZN_NODE_MESSAGES_REQUEST_MAX, held
 * between steps: a give's keys are written into it and wiped by the step
 * its answer comes to. An answer's keys are the caller's to wipe once the
 * step has taken them. The tally is the struct's. */
typedef struct fzn_node_messages_rounding {
	fzn_node_messages_t *nm;
	int phase;
	size_t n, sent;  /* the batch asked, and a give's length */
	size_t asks;     /* requests made, bounded */
	size_t i, total; /* the wants, from a copy of what is lacked */
	fzn_node_message_key_t asked[FZN_NODE_MESSAGES_KEYS_MAX];
	fzn_node_messages_tally_t tally;
} fzn_node_messages_rounding_t;

int fzn_node_messages_round_begin(fzn_node_messages_rounding_t *r, fzn_node_messages_t *nm,
                                  uint8_t *request, size_t cap, size_t *request_len, int *done);

int fzn_node_messages_round_step(fzn_node_messages_rounding_t *r, const uint8_t *reply,
                                 size_t reply_len, uint8_t *request, size_t cap,
                                 size_t *request_len, int *done);

/* A MEMBER'S GIVE or WANT, answered; 0 for anything else, so a caller
 * dispatching on the first bytes falls through. `sender` is the member. */
size_t fzn_node_messages_remote(void *ctx, const uint8_t *sender, const uint8_t *request,
                                size_t request_len, uint8_t *reply, size_t reply_cap);

/* HOW A DELIVERY WENT, sec 613. */
typedef struct fzn_node_messages_delivery {
	size_t sent;      /* lines offered */
	size_t delivered; /* answered held, and marked delivered here */
	size_t settled;   /* answered settled, and marked settled here (sec 615) */
	size_t refused;   /* the host keeps no messages: the rest wait for another */
	size_t unanswered;
} fzn_node_messages_delivery_t;

/*
 * DELIVER TO `contact`, sec 613: every OUT line of that conversation still
 * being sent -- no mark -- that THIS device wrote, or takes over from a
 * writer gone (`takes_over`, sec 616), and can read, offered one
 * at a time through `ask`, the contact's host; with `settle`, also every
 * one DELIVERED and not yet settled (sec 615). A line answered HELD is
 * marked DELIVERED, one answered SETTLED is marked SETTLED, which the
 * user's other devices learn by the journal.
 * Stops at the first line refused, since the host refuses for every line
 * alike, and at the first unanswered, since a host that does not answer
 * one will not answer the next. Every line still owed is reached, oldest
 * first, however deep (`fzn_messages_owed`, sec 613).
 */
fzn_messages_err_t fzn_node_messages_deliver(fzn_node_messages_t *nm,
                                             const uint8_t contact[FZN_PUBKEY_LEN], int settle,
                                             fzn_node_messages_ask_t ask, void *ctx,
                                             fzn_node_messages_delivery_t *tally);

/* THE SAME DELIVERY AS STEPS, sec 636: begin writes the first line's offer,
 * or sets `*done` with none to offer; each step takes its answer -- NULL for
 * none -- and writes the next offer, or sets `*done` once a line is refused
 * or unanswered, or none is left. `request` is the caller's, at least
 * FZN_NODE_MESSAGES_DELIVER_MAX. Its place is held between steps and its
 * page read again each step, so it keeps no page of lines. The tally is the
 * struct's. */
typedef struct fzn_node_messages_delivering {
	fzn_node_messages_t *nm;
	uint8_t contact[FZN_PUBKEY_LEN];
	int settle, live;
	uint64_t at;                   /* the index place to look from */
	uint8_t id[FZN_MESSAGE_ID_LEN]; /* the line offered, and its state then */
	uint8_t state;
	fzn_node_messages_delivery_t tally;
	/* THE READ MARK, once the lines are offered (sec 1269): sent, and
	 * awaiting its answer. */
	int telling, told;
} fzn_node_messages_delivering_t;

fzn_messages_err_t fzn_node_messages_deliver_begin(fzn_node_messages_delivering_t *d,
                                                   fzn_node_messages_t *nm,
                                                   const uint8_t contact[FZN_PUBKEY_LEN],
                                                   int settle, uint8_t *request, size_t cap,
                                                   size_t *request_len, int *done);

fzn_messages_err_t fzn_node_messages_deliver_step(fzn_node_messages_delivering_t *d,
                                                  const uint8_t *reply, size_t reply_len,
                                                  uint8_t *request, size_t cap,
                                                  size_t *request_len, int *done);

/*
 * A CONTACT'S DELIVERY, answered, sec 613; 0 for anything else. `contact`
 * is the conversation the line is filed under -- the sender, as the
 * caller resolved it -- and `keeps` whether this host keeps that
 * conversation's lines (`fzn_messages_keeps`). Kept: filed as an IN line
 * unless held already, and answered HELD either way -- SETTLED once the
 * line is marked settled here (sec 615) -- so a re-offer is idempotent on
 * the line's id. Not kept: answered REFUSED, nothing filed.
 */
size_t fzn_node_messages_contact(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN],
                                 int keeps, const uint8_t *request, size_t request_len,
                                 uint8_t *reply, size_t reply_cap);

/*
 * A LINE SENT IN THIS USER'S NAME FROM A DEVICE TAKEN OUT, sec 2043, told by the contact
 * `contact` that filed it: kept in that conversation as an OUT line marked TAKEN_OUT -- the
 * mark written first, so the line is never owed, delivered, read or listed as this user's
 * own, and the user's other devices take both by the journal. `keeps` as for a delivery.
 * FZN_NODE_MESSAGES_TOLD_FILED when kept now; _OWN when a line of this user's holds that id
 * already, which stands; _MARKED when held already so marked; _REFUSED when this host keeps
 * none of that conversation, or the store would not keep it. ONE `device` WROTE AND THIS HOST
 * TOOK IN before it was out, its key never come, is a shell nobody here could read: marked
 * so and opened with the text told, FILED.
 */
#define FZN_NODE_MESSAGES_TOLD_REFUSED 0u
#define FZN_NODE_MESSAGES_TOLD_FILED 1u
#define FZN_NODE_MESSAGES_TOLD_OWN 2u
#define FZN_NODE_MESSAGES_TOLD_MARKED 3u
uint8_t fzn_node_messages_taken_out(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], int keeps,
                                    const uint8_t device[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                                    uint64_t stime, const char *text, size_t len);

/* ONE MEMBER A SETTLEMENT ASKS, sec 615: its key, and how to reach it --
 * `ask` NULL for a member this node cannot reach, which never answers. */
typedef struct fzn_node_messages_member {
	const uint8_t *key;
	fzn_node_messages_ask_t ask;
	void *ctx;
} fzn_node_messages_member_t;

typedef struct fzn_node_messages_settlement {
	size_t weighed;  /* lines this node filed IN and not yet settled */
	size_t settled;  /* marked settled this pass */
	size_t waiting;  /* a member lacks it, or did not answer */
} fzn_node_messages_settlement_t;

/*
 * SETTLE, sec 615: every IN line THIS node wrote -- a contact's line it
 * filed -- and not yet marked settled, at most `cap` of them a pass: its
 * item asked of each of `members` (the estate's other devices), and marked
 * SETTLED once every one answers that it holds it or keeps none of that
 * conversation. A member that lacks it or does not answer leaves it for a
 * later pass. The mark reaches the user's other devices by the journal,
 * and any of them answers a re-offer SETTLED from then.
 */
fzn_messages_err_t fzn_node_messages_settle(fzn_node_messages_t *nm,
                                            const fzn_node_messages_member_t *members,
                                            size_t n_members, size_t cap,
                                            fzn_node_messages_settlement_t *tally);

/*
 * THE VERBS, for this node's own user only; 0 for what is not one. WHO is a
 * contact's name or its key in hex, ID 32 hex digits, the text the rest of
 * the line with %XX undone (so a newline is %0a) or `file PATH`:
 *
 *   add message WHO out|in ID [at MS] TEXT | file PATH | attach ROOT NAME [reply LINE]
 *                                     [words WORDS | words-file PATH]
 *       TEXT one escaped word, a space as %20; PATH absolute (sec 651);
 *       ROOT a file this node holds, sent as an attachment: the line's
 *       text is its reference, `messages/attachment.h`, written here with
 *       its key and length, and NAME, one escaped word, what it is called
 *       (sec 794); WORDS, escaped or in a file, what is said with it, at
 *       most FZN_ATTACHMENT_WORDS_MAX bytes (sec 2290)
 *   set message WHO out|in ID delivered|settled|handed-over|not-delivered
 *   set message WHO read ID
 *   get message WHO unread
 *   get message owed            `ok HELD DELIVERED MORE`, this host's lines to
 *                               contacts not yet delivered, and delivered
 *                               and not settled (sec 661)
 *   get message [WHO] held-back `ok MONTHS LINES NEWEST`, the months of
 *                               older history this node's retention rules
 *                               declined to fetch at the last conversations
 *                               pass -- every conversation's, or WHO's --
 *                               the lines a peer holds of them, and the
 *                               newest of those months (months since 1970,
 *                               `fzn_message_epoch_of`), 0 for none (sec 792)
 *   list message [WHO] [FROM]
 *
 * `get message WHO unread` answers `ok COUNT MORE`, MORE 1 when the count
 * is a floor. A listing answers `ok FROM SHOWN MORE` then each line as
 * KEY,NAME,ID,DIRECTION,STATE,STIME,WRITTEN,READABLE,TEXT -- NAME `-` for a
 * key no contact holds, STATE `-` for none or a word (`taken-out` for a line sent in this
 * user's name from a device taken out, sec 2043), TEXT escaped -- as many as fit;
 * the next page is asked FROM + SHOWN. In a listing a word of digits
 * alone is FROM, unless it is a whole key's 64 hex digits, which is WHO.
 */
size_t fzn_node_messages_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                               char *reply, size_t reply_cap);

/* EVERY CONVERSATION'S NEWEST LINE, as `list message newest` says it (sec
 * 1136), walked whole for the binary listing (sec 1155). KIND none with
 * STIME 0 for a conversation with no line yet; SENDER a group member who
 * wrote an incoming line, by this user's contact name or their key's first
 * eight bytes in hex, else empty; TEXT the most a list shows. SENDER and
 * TEXT are good only during the call. */
enum {
	FZN_NODE_NEWEST_NONE = 0,
	FZN_NODE_NEWEST_TEXT = 1,
	FZN_NODE_NEWEST_FILE = 2,
	FZN_NODE_NEWEST_STICKER = 3,
	FZN_NODE_NEWEST_SHELL = 4,
	FZN_NODE_NEWEST_CALL = 5, /* a call newer than any line, sec 1270 */
	FZN_NODE_NEWEST_UNSENT = 6, /* taken back by its sender, sec 1284 */
	FZN_NODE_NEWEST_TAKEN_OUT = 7 /* sent from a device taken out, told back, sec 2043 */
};
typedef struct fzn_node_newest {
	const uint8_t *key;
	uint64_t stime_ms;
	int outgoing;
	int kind;
	const char *sender;
	size_t sender_len;
	const char *text;
	size_t text_len;
	/* WITH KIND CALL: line.h's outcome, kinds and seconds up; 0 otherwise. */
	unsigned call_outcome, call_kinds;
	uint32_t call_seconds;
} fzn_node_newest_t;
/* 1 once every conversation was handed to `each`, newest first; 0 when a
 * list or a line did not read. */
int fzn_node_messages_newest_each(fzn_node_messages_t *nm,
                                  void (*each)(void *ctx, const fzn_node_newest_t *line), void *ctx);
/* EVERY CONVERSATION'S PAST CALLS TOGETHER, sec 2155, newest first by when each
 * was rung: MOST of them past the FROM newest handed to `each`, WHOSE a
 * contact's root key, or a group's id where GROUP. *TOTAL how many there are:
 * of each conversation the FZN_MESSAGES_CALLS_MAX its history keeps. 1, or 0
 * when a list did not read or there was no room. */
int fzn_node_messages_calls_each(fzn_node_messages_t *nm, size_t from, size_t most, size_t *total,
                                 void (*each)(void *ctx, const uint8_t whose[FZN_PUBKEY_LEN], int group,
                                              const fzn_message_call_t *call),
                                 void *ctx);
/* EVERY CONVERSATION'S UNREAD COUNT, as `list message unread` says it (sec
 * 1084): MORE 1 when the count is a floor. 1, or 0 when one did not read. */
/* EACH CONVERSATION this host has lines of, once; 0 where they did not read. */
int fzn_node_messages_conversations_each(fzn_node_messages_t *nm, void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN]), void *ctx);
int fzn_node_messages_unread_each(fzn_node_messages_t *nm,
                                  void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                               size_t count, int more),
                                  void *ctx);
/* THE LINE PINNED for everybody in `conversation`, sec 2277, as it reads now: 1 with it, `len`
 * 0 where its words have not come to this host yet, or 0 where none is. */
typedef struct fzn_node_pinned {
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint8_t direction;
	uint64_t at; /* when it was pinned, ms */
	char text[FZN_MESSAGE_TEXT_MAX];
	size_t len;
} fzn_node_pinned_t;
int fzn_node_messages_pinned(fzn_node_messages_t *nm, const uint8_t conversation[FZN_PUBKEY_LEN], fzn_node_pinned_t *out);

/* WHO HAS READ `conversation`, sec 2157, as `list message readers` says them:
 * each who tells this user of their reading, by their key's first 8 bytes, the
 * line's time they have read up to, by when (0 not known), and this user's name
 * for them, of no length for one who is no contact. */
void fzn_node_messages_readers_each(fzn_node_messages_t *nm, const uint8_t conversation[FZN_PUBKEY_LEN],
                                    void (*each)(void *ctx, const fzn_messages_reader_t *r, const char *name,
                                                 size_t name_len),
                                    void *ctx);
/* A LINE THIS USER KEEPS, sec 2185: as `fzn_node_line_t` says one, `kept_ms` when it was
 * kept and `here` 1 while its conversation still holds it. `id` is the one the
 * conversation lists it by; `name` of no length where neither contact nor group is held
 * any more. */
typedef struct fzn_node_kept {
	const uint8_t *key;
	const uint8_t *id;
	int group, outgoing, readable, here;
	uint64_t stime_ms, kept_ms;
	const char *name;
	size_t name_len;
	const char *sender;
	size_t sender_len;
	const char *text;
	size_t text_len;
} fzn_node_kept_t;
/* EVERY LINE KEPT from the `from`th, newest kept first, at most `max` (0 for all): each
 * good until the next, while `each` answers 1. How many are kept in all. */
size_t fzn_node_messages_kept_each(fzn_node_messages_t *nm, size_t from, size_t max,
                                   int (*each)(void *ctx, const fzn_node_kept_t *k), void *ctx);
/* WHICH of `conversation`'s are kept, newest kept first, by the id it lists each by. */
void fzn_node_messages_kept_in(fzn_node_messages_t *nm, const uint8_t conversation[FZN_PUBKEY_LEN],
                               void (*each)(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN], int outgoing, uint64_t kept_ms),
                               void *ctx);
/* HOW MANY of `conversation`'s are kept, or of every one's for NULL. */
size_t fzn_node_messages_kept_count(fzn_node_messages_t *nm, const uint8_t *conversation);
/*
 * A LINE WRITTEN NOW, SENT AT ITS TIME, sec 2186. Every device of its writer's holds it, and
 * whichever is on sends it: the one it was written on when its time comes, another a while
 * after (`grace_ms`), so that as a rule one does. Each would send it under the id it was
 * written with, so where two did, not hearing of each other, its reader keeps one.
 */
typedef enum fzn_node_later_state {
	FZN_NODE_LATER_WAITING = 1,   /* its time is to come, or another device's to send it */
	FZN_NODE_LATER_CLOCK = 2,     /* its time is here by a clock just moved, and is not gone by yet */
	FZN_NODE_LATER_GONE = 3,      /* not sent: whom it was for is no contact or group here now */
	FZN_NODE_LATER_BARRED = 4,    /* not sent: this user may not write there any more */
	FZN_NODE_LATER_TAKEN_OUT = 5, /* not sent: the device it was written on was taken out */
	FZN_NODE_LATER_LATE = 6       /* sent, FZN_NODE_LATER_LATE_MS or more after its time */
} fzn_node_later_state_t;
#define FZN_NODE_LATER_LATE_MS 120000u

typedef struct fzn_node_later {
	const uint8_t *key;
	const uint8_t *id;
	int group, readable;
	fzn_node_later_state_t state;
	uint64_t due_ms, went_ms; /* estate time; 0 for not sent */
	const char *name;
	size_t name_len;
	const char *text;
	size_t text_len;
} fzn_node_later_t;
/* EVERY ONE WAITING OR NOT SENT, the first to go first, from the `from`th, while `each`
 * answers 1: how many there are. `conversation` for its own alone, and after them those of
 * it that went late, without their words, which it lists as lines; NULL for every one's. */
size_t fzn_node_messages_later_each(fzn_node_messages_t *nm, const uint8_t *conversation, size_t from,
                                    int (*each)(void *ctx, const fzn_node_later_t *l), void *ctx);

/* WHAT THIS DEVICE DOES NOW of those whose time has come. */
typedef struct fzn_node_later_turn {
	/* How long after its time this device sends one written on another; 0 at once. */
	uint64_t grace_ms;
	/* How far the clock may be ahead of the true time, which each waits for as well. */
	uint64_t ahead_ms;
	/* Whether a device of this user's was taken out: one written there is not sent. NULL
	 * says none was. */
	int (*taken_out)(void *ctx, const uint8_t device[FZN_PUBKEY_LEN]);
	void *ctx;
} fzn_node_later_turn_t;
typedef struct fzn_node_later_tally {
	size_t sent, late;          /* `late` of `sent` */
	size_t already;             /* another device's had come: ended without a second line */
	size_t gone, barred, out;   /* not sent, and said so */
	size_t unsure, failed;      /* left to the next step */
	size_t closed;              /* whose time has come and whose words are not opened here yet: the key is asked for */
	size_t others;              /* that cannot go from here, for the device it was written on to say */
	size_t refused;             /* that say what no line for later may */
	uint64_t latest_ms;         /* how late the latest of `late` was */
	uint64_t next_ms;           /* when the next is this device's to send, estate time, 0 for none */
} fzn_node_later_tally_t;
int fzn_node_messages_later_step(fzn_node_messages_t *nm, const fzn_node_later_turn_t *turn, fzn_node_later_tally_t *tally);

/* WRITTEN, CHANGED OR MOVED: `at_ms` estate time, to come. 1; 0 refused, `*why` saying; -1
 * for what is no such request. `attach` and `root` as `fzn_node_messages_send`'s. */
int fzn_node_messages_later(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                            uint64_t at_ms, int attach, const uint8_t *root, const char *text, size_t len, const char **why);

/* ONE THAT WAITS, OR WAS NOT SENT: sent now, to go at `at_ms`, or not to go. As above. */
typedef enum fzn_node_later_act {
	FZN_NODE_LATER_MOVE = 1,
	FZN_NODE_LATER_NOW = 2,
	FZN_NODE_LATER_WITHDRAW = 3
} fzn_node_later_act_t;
int fzn_node_messages_later_do(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                               fzn_node_later_act_t what, uint64_t at_ms, const char **why);

/* A LINE'S TEXT CAME, sec 2185: where it changes a line this user keeps, the words kept
 * are changed with it. */
void fzn_node_messages_kept_changed(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                    const uint8_t *text, size_t len);
/* THE LINES UNREAD THAT NAME THIS USER, sec 2156, as `list message named` says
 * them: in every group, a contact's never, newest first within one. TELL 1
 * where this user is to be told of it though the group is muted. 1, or 0 when
 * a conversation did not read. */
int fzn_node_messages_named_each(fzn_node_messages_t *nm,
                                 void (*each)(void *ctx, const uint8_t key[FZN_PUBKEY_LEN],
                                              const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime_ms, int tell),
                                 void *ctx);
/* WHETHER A LINE FROM ANOTHER WRITTEN AFTER `from->after` NAMES THIS USER in `group`, read
 * or not, sec 2168, where they are told of such a line though the group is muted:
 * nonzero, or 0 -- also for a contact, and while a long one is still gone through, which
 * the next asking goes on with. `from` as `fzn_messages_said_after` keeps it. */
int fzn_node_messages_named_after(fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN], fzn_messages_from_t *from);
/* A CONVERSATION'S LINES, as `list message [WHO] [FROM]` says them, sec
 * 1159: KEY's -- a contact's root key or a group's id -- or everyone's when
 * KEY is NULL, newest first, FROM skipped, at most MAX handed to `each`.
 * GROUP 1 for a group's line; NAME this user's for the conversation, the
 * contact's or the group's, empty for neither; SENDER a group member who wrote an incoming
 * one, as the newest listing names them; STATE the mark on this user's own
 * line (messages/line.h), 0 for none; READABLE 0 a shell, TEXT then empty.
 * Pointers good only during the call. 1 once handed, 0 when a page did not
 * read, -1 when KEY is neither a contact nor a group. */
/* A READ MARK AMONG A GROUP'S LINES, sec 1273: a sealed group line whose
 * text is `fzn:read/STIME`, STIME the decimal time in ms of the line its
 * member read up to. A node takes one as that member's reading, never as a
 * line; this user's own goes out at the group's sealing pass and is never
 * written to its own conversation. `_parse` 1 with the time for exactly
 * that text; `_write` the text's length, 0 where `cap` is too small. */
#define FZN_NODE_READ_MARK_PREFIX "fzn:read/"
/* THE TYPING WORD, sec 1785: written into `out`, FZN_NODE_MESSAGES_TYPING_LEN
 * bytes, or 0; read as its schema says, 1 with `*typing` set, 0 for bytes
 * that are not one. */
size_t fzn_node_messages_typing_write(int typing, uint8_t *out, size_t cap);
int fzn_node_messages_typing_read(const uint8_t *bytes, size_t len, int *typing);
int fzn_node_messages_read_mark_parse(const char *text, size_t len, uint64_t *stime);
size_t fzn_node_messages_read_mark_write(uint64_t stime, char *out, size_t cap);
/* WHETHER THIS USER'S READING OF `contact` -- a contact or a group -- is due
 * to be told, sec 1269 and 1273: it tells that conversation, has read
 * further than this device last told, and the line read up to is found:
 * 1 with its id and its sender's time. */
int fzn_node_messages_read_due(fzn_node_messages_t *nm, const uint8_t contact[FZN_PUBKEY_LEN],
                               uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *stime);

typedef struct fzn_node_line {
	const uint8_t *key;
	const uint8_t *id;
	int group;
	int outgoing;
	unsigned state;
	int readable;
	uint64_t stime_ms;
	uint64_t written_ms;
	const char *name;
	size_t name_len;
	const char *sender;
	size_t sender_len;
	const char *text;
	size_t text_len;
	/* A GROUP'S MEMBERS WHO READ this user's line, sec 1273; 0 otherwise. */
	unsigned read_by;
	/* WHOSE KEY WROTE a group's line that came in, sec 2411; `writer_known` 0 for any other, and
	 * for one whose writer is not known here yet. */
	uint8_t writer[FZN_PUBKEY_LEN];
	int writer_known;
} fzn_node_line_t;
/* THE ID A LINE IS KNOWN BY ON EVERY HOST, sec 1285: a group's line this
 * user wrote, the hash of its writing device and its id; any other, its id.
 * `group` 1 for a group's conversation. Into `out` where computed. */
const uint8_t *fzn_node_messages_shared_id(const fzn_node_messages_t *nm, const fzn_message_t *p, int group,
                                          uint8_t out[FZN_MESSAGE_ID_LEN]);
/* `id`, said by another in `group`, made the one this user's line is listed under, where that
 * is of a line two of this user's devices sent (sec 2186): 1, or 0 with it as it was. */
int fzn_node_messages_named_here(const fzn_node_messages_t *nm, const uint8_t group[FZN_PUBKEY_LEN],
                                 uint8_t id[FZN_MESSAGE_ID_LEN]);
int fzn_node_messages_lines_each(fzn_node_messages_t *nm, const uint8_t *key, size_t from, size_t max,
                                 void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx);
/* THE SAME FROM A PLACE, sec 2006: at most MAX lines after `*place` --
 * begun 0 for the newest -- the place left at the last given and `*more` 1
 * where another follows, so a reader pages on from the line it was last
 * given and a page costs its own lines at any depth. 1, 0 when a page
 * would not read, -1 for no such conversation. */
int fzn_node_messages_lines_after(fzn_node_messages_t *nm, const uint8_t *key, fzn_messages_place_t *place,
                                  size_t max, void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx,
                                  int *more);
/* THE SAME BY A WHO, as `list message` takes one -- a contact's name, `@NAME`
 * for a group, or a key in hex; none for everyone's -- refused in its words
 * (`*why`) with -1. */
int fzn_node_messages_lines_after_who(fzn_node_messages_t *nm, const uint8_t *who, size_t who_len,
                                      fzn_messages_place_t *place, size_t max,
                                      void (*each)(void *ctx, const fzn_node_line_t *line), void *ctx, int *more,
                                      const char **why);
/* A WHO AS THE VERBS TAKE IT, sec 2007 -- a contact's name, `@NAME` for a
 * group, or a key in hex -- made the conversation's key: 1, or 0 for a name
 * shared by two contacts, a group not held here or nobody by it, which the
 * verb says in its own words. */
int fzn_node_messages_who(const fzn_node_messages_t *nm, const char *who, size_t who_len,
                          uint8_t key[FZN_PUBKEY_LEN]);
/* THIS USER'S LINES TO A CONTACT NOT YET SETTLED, sec 1989: each as
 * `fzn_node_messages_lines_each` lists it, newest written first, read from
 * the lines still to settle (`fzn_messages_unsettled`) and not from every
 * line kept; a group's line, never settled, is left out and let go of
 * there. 1 when they read, 0 when they did not. */
int fzn_node_messages_unsettled_each(fzn_node_messages_t *nm, void (*each)(void *ctx, const fzn_node_line_t *line),
                                     void *ctx);
struct fzn_sticker_ref; /* sticker/pack.h */
/* THE STICKERS THIS USER SENT LATELY, sec 1317: of the newest LOOK lines
 * of every conversation, this user's own that are a sticker's reference,
 * newest first and each sticker once (by its pack's root and id), at most
 * MAX into OUT -- the words a line gave it dropped, so one sticker sent
 * with two sayings is one. Lines are journaled on every host of the user,
 * so every host says the same. The count, or 0 when none or a page did not
 * read. */
size_t fzn_node_messages_stickers_sent(fzn_node_messages_t *nm, size_t look, struct fzn_sticker_ref *out,
                                       size_t max);
/* THIS USER'S LINE WRITTEN to KEY -- a contact's root key or a group's id
 * -- as `add message KEY out ID TEXT` writes it, sec 1161, at this host's
 * time: TEXT raw, or with ATTACH the name of the file held here whose root
 * is ROOT, sent as an attachment, and after a newline the words it goes with (sec 2290). 1 written; 0 refused and -1 malformed,
 * each with the words why in *WHY. */
int fzn_node_messages_send(fzn_node_messages_t *nm, const uint8_t key[FZN_PUBKEY_LEN],
                           const uint8_t id[FZN_MESSAGE_ID_LEN], int attach, const uint8_t *root,
                           const char *text, size_t len, const char **why);

#endif /* FZN_NODE_MESSAGES_H */
