/* See messages.h. */

#include "messages.h"
#include "../wire/generated/line_record.h"
#include "../wire/generated/line_record_build.h"
#include "reply.h"

#include "../wire/bytes.h"

#include <stdlib.h>
#include <string.h>

const char *fzn_messages_err_str(fzn_messages_err_t err)
{
	switch (err) {
	case FZN_MESSAGES_OK:
		return "ok";
	case FZN_MESSAGES_ERR_MALFORMED:
		return "malformed";
	case FZN_MESSAGES_ERR_TEXT:
		return "text too long";
	case FZN_MESSAGES_ERR_JOURNAL:
		return "the journal refused";
	case FZN_MESSAGES_ERR_BACKEND:
		return "the store refused";
	case FZN_MESSAGES_ERR_SEAL:
		return "the seal refused";
	case FZN_MESSAGES_ERR_DEEP:
		return "deeper than a listing walks";
	case FZN_MESSAGES_ERR_EQUIVOCATION:
		return "as many keys as are kept are held for that conversation and month";
	case FZN_MESSAGES_ERR_GONE:
		return "that conversation's month was trimmed";
	case FZN_MESSAGES_ERR_WINDOW:
		return "a stream is held from part way, and its lines below are in no journal";
	case FZN_MESSAGES_ERR_REFUSED:
		return "not a line one of the user's devices signed";
	}
	return "unknown";
}

/* A state row: the state, then the time of the mark that set it. */
#define STATE_LEN 9u

static int record_at(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                     uint8_t *buf, size_t cap, fzn_record_t *rec);
static int lost_at(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq);
static uint64_t cursor_of(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN]);
static int set_cursor(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN],
                      uint64_t seq);
static int index_append(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                        const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint64_t stime,
                        uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch,
                        size_t size);
static int is_gone(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                   uint32_t epoch);
/* One index entry, read. */
typedef struct entry {
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t seq;
	uint8_t direction;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint32_t epoch;
	uint16_t size;
	/* This user let the line go, by itself and not by a clear (sec 2158). */
	uint8_t let_go;
} entry_t;
static int index_entry(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t i,
                       entry_t *e);
static int index_insert(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p, uint64_t n,
                        const entry_t *e, int fresh);
static int ahead_settle(const fzn_messages_t *m);
static void near_end(void);
static uint64_t count_of(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN]);
static int keep_line(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint64_t written_at,
                     const fzn_message_part_t *last, const uint8_t *const body[2],
                     const size_t body_len[2], size_t held, int yields);
static int set_read(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                    const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t at);
static uint64_t read_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN]);
static int open_waiting(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                        uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN], size_t *sealed);
static int let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch);
static int let_go_one(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN]);
static int let_go_edits(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                        const uint8_t named[FZN_MESSAGE_ID_LEN]);
static int item_keep(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                     uint8_t parts);
static int waits_replay(const fzn_messages_t *m, fzn_messages_seen_fn seen, void *ctx);
static int wait_add(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                    const uint8_t device[FZN_PUBKEY_LEN]);
static int owed_take(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     const uint8_t id[FZN_MESSAGE_ID_LEN]);
static int owed_again(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t id[FZN_MESSAGE_ID_LEN]);

/* Lines let go, secs 2158 and 2159: at the end of this file. */
struct entry;
struct stored;
static int entry_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const struct entry *e);
static int stored_let_go(const fzn_messages_t *m, const struct stored *s);
static int let_go_marked(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                         const uint8_t id[FZN_MESSAGE_ID_LEN]);
static int any_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN]);
static int let_go_mark(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *act);
static int cleared_act(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                       const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint8_t act[8]);
static uint64_t cleared_floor(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN]);
static uint64_t cleared_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN]);
static int cleared_floor_lower(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p);
static void walk_shifted(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p);
static void walk_end(void);
static int lacks_is(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                    const uint8_t device[FZN_PUBKEY_LEN]);
static void lacks_add(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                      const uint8_t device[FZN_PUBKEY_LEN]);
static void lacks_drop(const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN]);
static int letgo_number_save(const fzn_messages_t *m, const char *what, const uint8_t key[FZN_PUBKEY_LEN], uint64_t v);
static int places_lowered(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to);
static int item_apart(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, fzn_record_t rec);
static uint64_t backs_of(const fzn_messages_t *m);
static int own_back_done(const fzn_messages_t *m);
/* Lines an absorb looks at before it leaves the rest to the next. */
#define BACK_STEP 64u
static int copy_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                       const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, const fzn_message_part_t *p);
static int is_act(uint32_t kind);
static int hear_take(const fzn_messages_t *m, fzn_record_t rec, uint32_t *epoch);
static int hear_forget(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN]);
static int fade_heard(const fzn_messages_t *m, const struct stored *s);
static int pin_heard(const fzn_messages_t *m, const struct stored *s);
static int fading_now(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN]);
static int fading_floor_lower(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p);
static int act_take(const fzn_messages_t *m, fzn_record_t rec, uint32_t *epoch);
static int is_slip(uint32_t kind);
static int slip_take(const fzn_messages_t *m, const fzn_record_t *rec, size_t parts);
static size_t slip_records(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, fzn_record_t last,
                            fzn_record_t rec[2]);
static int slip_taken_back(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                            const uint8_t id[FZN_MESSAGE_ID_LEN]);
static int slip_open_waiting(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                              const uint8_t device[FZN_PUBKEY_LEN], size_t *sealed);
static int slip_opens(const fzn_messages_t *m, fzn_record_t rec);
static int slip_undo(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], size_t *undone);
static int taken_back_items(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                            const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t signer[FZN_PUBKEY_LEN]);
static fzn_messages_err_t act_write(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t kind,
                                    const uint8_t *body, size_t len, uint64_t at);

static int ready(const fzn_messages_t *m)
{
	return m && m->store && m->store->load && m->store->save && m->journal && m->issuer
	       && m->sign && m->rng && m->rng->fill && m->aead && m->hash && m->hash->hash
	       && m->now;
}

static int direction_ok(uint8_t d)
{
	return d == FZN_MESSAGE_OUT || d == FZN_MESSAGE_IN;
}

/* ---- the rows beside the journal ------------------------------------ */

/* A KEY PER WRITING DEVICE, so two devices that each draw one for the same
 * conversation and month never claim one row when keys travel between them:
 * a line opens under the key of the device that wrote it.
 *
 * AND MORE THAN ONE, sec 2184, `nth` from 0, FZN_MESSAGES_KEYS_A_PLACE at most:
 * a device put back from a backup made before the month's first line draws a
 * second, and its lines are under the one or the other. */
static int key_row(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                   uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN], size_t nth,
                   uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.key";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 4u + FZN_PUBKEY_LEN + 1u];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, contact, FZN_PUBKEY_LEN);
	at += FZN_PUBKEY_LEN;
	fzn_put_be32(in + at, epoch);
	memcpy(in + at + 4u, device, FZN_PUBKEY_LEN);
	/* THE FIRST where the only one always was. */
	in[sizeof(in) - 1u] = (uint8_t)nth;
	return m->hash->hash(m->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in) - (nth ? 0u : 1u));
}

static int state_row(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN],
                     uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.state";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 1u + FZN_MESSAGE_ID_LEN];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, contact, FZN_PUBKEY_LEN);
	at += FZN_PUBKEY_LEN;
	in[at++] = direction;
	memcpy(in + at, id, FZN_MESSAGE_ID_LEN);
	return m->hash->hash(m->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* `device`'s `nth` key for `contact` and `epoch`, held here. */
static int key_of(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                  const uint8_t device[FZN_PUBKEY_LEN], size_t nth, uint8_t key[FZN_CONVERSATION_KEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0;

	return key_row(m, contact, epoch, device, nth, row)
	       && m->store->load(m->store->ctx, FZN_PERSIST_CONVERSATION_KEY, row, key,
	                         FZN_CONVERSATION_KEY_LEN, &len)
	       && len == FZN_CONVERSATION_KEY_LEN;
}

/* WHETHER A KEY HELD HERE OPENS `p`, a part of a line of `contact`'s by `device`. */
static int part_opens(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t device[FZN_PUBKEY_LEN], const fzn_message_part_t *p)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN], text[FZN_MESSAGE_TEXT_MAX];
	size_t nth, n = 0;
	int opens = 0;

	for (nth = 0; nth < FZN_MESSAGES_KEYS_A_PLACE && !opens && key_of(m, contact, p->epoch, device, nth, key); nth++)
		opens = fzn_message_line_open(m->aead, key, contact, p, text, sizeof(text), &n);
	memset(key, 0, sizeof(key));
	memset(text, 0, sizeof(text));
	return opens;
}

/* EVERY KEY OF A PLACE DESTROYED. */
static int keys_destroyed(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                          const uint8_t device[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t nth;

	for (nth = 0; nth < FZN_MESSAGES_KEYS_A_PLACE; nth++)
		if (!key_row(m, contact, epoch, device, nth, row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_CONVERSATION_KEY, row))
			return 0;
	return 1;
}

static int passed_again(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                        const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t from, uint8_t to);
static int entry_find(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *place, struct entry *e);

/* WHETHER A LINE IS OWED NO MORE to its contact (sec 1989): settled, or taken back -- the
 * unsend may still be on its way, but nobody waits for the line (fuzzypickles, 2026-12-24). */
static int owed_none(uint8_t state)
{
	return state == FZN_MESSAGE_SETTLED || state == FZN_MESSAGE_UNSENT || state == FZN_MESSAGE_TAKEN_OUT;
}

/* THE STATES NO MARK MOVES A LINE FROM. TAKEN BACK, sec 1284: a delivery marked by another
 * device after must not bring it back. SENT FROM A DEVICE TAKEN OUT, sec 2043: no mark makes it
 * this user's own. DISOWNED, sec 2062: its writer's person said it was not theirs, and nothing
 * they or anyone sends after makes it theirs again. */
static int state_stays(uint8_t state)
{
	return state == FZN_MESSAGE_UNSENT || state == FZN_MESSAGE_TAKEN_OUT || state == FZN_MESSAGE_DISOWNED;
}

/* SET A LINE'S STATE when this mark is at least as new as the one held, or is of one that stays. */
static int set_state(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t state,
                     uint64_t at)
{
	uint8_t row[FZN_PUBKEY_LEN], held[STATE_LEN], bytes[STATE_LEN];
	size_t len = 0;

	if (!state_row(m, contact, direction, id, row))
		return 0;
	if (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_STATE, row, held, sizeof(held), &len))
		len = 0;
	/* ONE THAT STAYS, and the first of them: no later mark moves it, nor an older one. */
	if (len == STATE_LEN && state_stays(held[0]))
		return 1;
	/* AND ONE THAT STAYS IS TAKEN HOWEVER LATE IT COMES, sec 2340: another device had marked the
	 * line delivered after it was taken back, not having heard of that. By the stamps alone the
	 * taking back was lost on that device for good, which went on showing the words. */
	if (len == STATE_LEN && !state_stays(state) && fzn_get_be64(held + 1u) > at)
		return 1;
	/* A LINE OWED AGAIN after it was done -- a give-up raced by a delivery
	 * marked later -- is in a chunk passed, which is read again (sec 2170). */
	if (len == STATE_LEN && !passed_again(m, contact, direction, id, held[0], state))
		return 0;
	bytes[0] = state;
	fzn_put_be64(bytes + 1u, at);
	if (!m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_STATE, row, bytes, sizeof(bytes)))
		return 0;
	/* AND WHAT THIS USER KEPT OF IT, sec 2185: its sender's words are theirs to take back. */
	if (state == FZN_MESSAGE_UNSENT && !slip_taken_back(m, contact, direction, id))
		return 0;
	/* THE LINES STILL TO SETTLE, sec 1989: one of this user's settling is
	 * taken out of them, and one settled and owed again -- a give-up raced,
	 * a mark made later -- put back. Any other mark leaves them as they
	 * are: a line is put in as it is kept, before any mark but its own. */
	if (direction != FZN_MESSAGE_OUT)
		return 1;
	if (owed_none(state))
		return owed_take(m, contact, id);
	return len != STATE_LEN || !owed_none(held[0]) || owed_again(m, contact, id);
}

/* THE STAMP A CONVERSATION'S HELD STATE ROW CARRIES for that line, 0 for
 * none: what a mark made here must pass (`past_held`). */
static uint64_t state_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                         uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], held[STATE_LEN];
	size_t len = 0;

	if (!state_row(m, contact, direction, id, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_STATE, row, held, sizeof(held),
	                       &len)
	    || len != STATE_LEN)
		return 0;
	return fzn_get_be64(held + 1u);
}

/* A MARK MADE HERE, ONE PAST THE ONE HELD when the clock is not, as a
 * setting's version is one past every version held for its cell
 * (`node/settings.c`): the newest stamp wins, and the clock may step back
 * -- estate time does, when a device that was ahead learns it (sec 719
 * stage 4) -- so a later mark of this device's own must not lose to its
 * earlier one. */
static uint64_t past_held(uint64_t now, uint64_t held)
{
	return held >= now && held < UINT64_MAX ? held + 1u : now;
}

uint8_t fzn_messages_state(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                           uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], held[STATE_LEN];
	size_t len = 0;

	if (!ready(m) || !contact || !id || !state_row(m, contact, direction, id, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_STATE, row, held, sizeof(held),
	                       &len)
	    || len != STATE_LEN)
		return 0u;
	return held[0];
}

/* ---- a line as the store keeps it, secs 536 and 539 ---------------------- */

/* `line_record.situ`'s fzn_message_stored, version 2: a head; the line's text,
 * OPENED, when its key has been held here (sec 539: data is kept decrypted
 * unless staying sealed buys something); and its parts still sealed, as the
 * line records' bodies were written, only while it waits for its key.
 * Written through situ's edit layer and read through its view and
 * `validate` (sec 1381); the offsets below are only for STORED_MAX. */
#define STORED_VERSION 2u
#define STORED_CONTACT 1u
#define STORED_DEVICE (STORED_CONTACT + FZN_PUBKEY_LEN)
#define STORED_SEQ (STORED_DEVICE + FZN_PUBKEY_LEN)
#define STORED_WRITTEN (STORED_SEQ + 8u)
#define STORED_STIME (STORED_WRITTEN + 8u)
#define STORED_DIRECTION (STORED_STIME + 8u)
#define STORED_ID (STORED_DIRECTION + 1u)
#define STORED_EPOCH (STORED_ID + FZN_MESSAGE_ID_LEN)
#define STORED_PARTS (STORED_EPOCH + 4u)
#define STORED_OPENED (STORED_PARTS + 1u)
#define STORED_TEXT_LEN (STORED_OPENED + 1u)
#define STORED_TEXT (STORED_TEXT_LEN + 2u)
#define STORED_MAX (STORED_TEXT + FZN_MESSAGE_TEXT_MAX + 1u + 2u * (2u + FZN_RECORD_BODY_MAX))

/* One stored line, read: its text and parts point into the buffer it was
 * read into. OPENED, a row holds its text and no parts; not, no text and
 * either every part (waiting for its key) or none (let go by a trim). */
typedef struct stored {
	uint8_t contact[FZN_PUBKEY_LEN];
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t seq;
	uint64_t written_at;
	uint64_t stime;
	uint8_t direction;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	uint32_t epoch;
	uint8_t parts;
	uint8_t opened;
	const uint8_t *text;
	size_t text_len;
	uint8_t held;
	const uint8_t *body[2];
	size_t body_len[2];
} stored_t;

/* A line's row: the device that wrote it and its last part's sequence,
 * which is what its index entry names. */
static int line_row(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                    uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.line";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 8u];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, device, FZN_PUBKEY_LEN);
	fzn_put_be64(in + at + FZN_PUBKEY_LEN, seq);
	return m->hash->hash(m->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* Whether a row's three parts agree: opened with no parts, or not opened
 * with no text and every part or none. */
static int stored_shape_ok(const stored_t *s)
{
	if (s->parts < 1u || s->parts > 2u || s->opened > 1u || s->text_len > FZN_MESSAGE_TEXT_MAX)
		return 0;
	if (s->opened)
		return s->held == 0u;
	return s->text_len == 0u && (s->held == 0u || s->held == s->parts);
}

static int stored_save(const fzn_messages_t *m, const stored_t *s)
{
	uint8_t row[FZN_PUBKEY_LEN], b[STORED_MAX];
	size_t at, i;
	situ_msg_t msg;
	situ_view_t v, part;
	int ok;

	if (!stored_shape_ok(s) || !line_row(m, s->device, s->seq, row))
		return 0;
	/* THE WHOLE ROW'S LENGTH FIRST, then every field in order -- each
	 * run's length before its bytes, so the edit layer finds every place
	 * after it. */
	at = STORED_TEXT + s->text_len + 1u;
	for (i = 0; i < s->held; i++) {
		if (s->body_len[i] < FZN_MESSAGE_LINE_HEAD || s->body_len[i] > FZN_RECORD_BODY_MAX)
			return 0;
		at += 2u + s->body_len[i];
	}
	memset(b, 0, at);
	situ_msg_init(&msg, b, (uint32_t)at);
	if (fzn_line_record_fzn_message_stored_view(&msg, 0u, (uint32_t)at, &v) != SITU_OK)
		return 0;
	fzn_line_record_fzn_message_stored_version_set(v, STORED_VERSION);
	memcpy(fzn_line_record_fzn_message_stored_contact_ptr(v), s->contact, FZN_PUBKEY_LEN);
	memcpy(fzn_line_record_fzn_message_stored_device_ptr(v), s->device, FZN_PUBKEY_LEN);
	fzn_line_record_fzn_message_stored_seq_set(v, s->seq);
	fzn_line_record_fzn_message_stored_written_at_set(v, s->written_at);
	fzn_line_record_fzn_message_stored_stime_set(v, s->stime);
	fzn_line_record_fzn_message_stored_direction_set(v, (fzn_line_record_fzn_message_direction_t)s->direction);
	memcpy(fzn_line_record_fzn_message_stored_id_ptr(v), s->id, FZN_MESSAGE_ID_LEN);
	fzn_line_record_fzn_message_stored_epoch_set(v, s->epoch);
	fzn_line_record_fzn_message_stored_parts_set(v, s->parts);
	fzn_line_record_fzn_message_stored_opened_set(v, s->opened);
	fzn_line_record_fzn_message_stored_text_len_set(&msg, v, (uint16_t)s->text_len);
	if (s->text_len)
		memcpy(fzn_line_record_fzn_message_stored_text_ptr(v), s->text, s->text_len);
	fzn_line_record_fzn_message_stored_held_set(&msg, v, s->held);
	for (i = 0; i < s->held; i++) {
		if (fzn_line_record_fzn_message_stored_sealed_at(v, (uint32_t)i, &part) != SITU_OK) {
			memset(b, 0, at);
			return 0;
		}
		fzn_line_record_fzn_message_stored_part_len_set(&msg, part, (uint16_t)s->body_len[i]);
		memcpy(fzn_line_record_fzn_message_stored_part_body_ptr(part), s->body[i], s->body_len[i]);
	}
	ok = m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_LINE, row, b, at);
	memset(b, 0, at);
	return ok;
}

/* The line `device` wrote ending at `seq`, into `buf` (STORED_MAX bytes):
 * zero when no row is held or it does not read whole. */
static int stored_load(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                       uint8_t *buf, stored_t *s)
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0, i;
	situ_msg_t msg;
	situ_view_t v, part;
	uint32_t need = 0;

	if (!line_row(m, device, seq, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_LINE, row, buf, STORED_MAX, &len))
		return 0;
	/* READ AS THE SCHEMA SAYS, sec 1381: version, direction, parts, the
	 * opened flag, a text of at most 512 bytes, at most two sealed parts
	 * of 72 to 512 bytes each, and every byte accounted for the generated
	 * code's; that the three agree is `stored_shape_ok`'s. */
	if (len > STORED_MAX || fzn_line_record_fzn_message_stored_required(buf, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return 0;
	situ_msg_init(&msg, buf, (uint32_t)len);
	if (fzn_line_record_fzn_message_stored_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_line_record_fzn_message_stored_validate(v) != SITU_OK)
		return 0;
	memcpy(s->contact, fzn_line_record_fzn_message_stored_contact_ptr(v), FZN_PUBKEY_LEN);
	memcpy(s->device, fzn_line_record_fzn_message_stored_device_ptr(v), FZN_PUBKEY_LEN);
	s->seq = fzn_line_record_fzn_message_stored_seq_get(v);
	s->written_at = fzn_line_record_fzn_message_stored_written_at_get(v);
	s->stime = fzn_line_record_fzn_message_stored_stime_get(v);
	s->direction = (uint8_t)fzn_line_record_fzn_message_stored_direction_get(v);
	memcpy(s->id, fzn_line_record_fzn_message_stored_id_ptr(v), FZN_MESSAGE_ID_LEN);
	s->epoch = fzn_line_record_fzn_message_stored_epoch_get(v);
	s->parts = fzn_line_record_fzn_message_stored_parts_get(v);
	s->opened = fzn_line_record_fzn_message_stored_opened_get(v);
	s->text_len = fzn_line_record_fzn_message_stored_text_len_get(v);
	s->text = fzn_line_record_fzn_message_stored_text_ptr(v);
	s->held = fzn_line_record_fzn_message_stored_held_get(v);
	/* WHAT IT SAYS IT IS, where it was looked for: a row under another
	 * line's place is not that line. */
	if (memcmp(s->device, device, FZN_PUBKEY_LEN) != 0 || s->seq != seq || !stored_shape_ok(s))
		return 0;
	for (i = 0; i < s->held; i++) {
		if (fzn_line_record_fzn_message_stored_sealed_at(v, (uint32_t)i, &part) != SITU_OK)
			return 0;
		s->body_len[i] = fzn_line_record_fzn_message_stored_part_len_get(part);
		s->body[i] = fzn_line_record_fzn_message_stored_part_body_ptr(part);
	}
	return 1;
}

/* OPEN a line's sealed parts under `device`'s key for its month, into
 * `text` (FZN_MESSAGE_TEXT_MAX bytes), `*len` of them: nonzero when the key
 * is held and every part opens and is of this line. */
static int open_parts(const fzn_messages_t *m, const stored_t *s, uint8_t *text, size_t *len)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	fzn_message_part_t p;
	size_t at = 0, n = 0, nth;
	uint8_t i = 0;

	*len = 0;
	if (s->held != s->parts)
		return 0;
	/* UNDER WHICHEVER of the device's keys it is, all its parts under one. */
	for (nth = 0; nth < FZN_MESSAGES_KEYS_A_PLACE && key_of(m, s->contact, s->epoch, s->device, nth, key); nth++) {
		for (at = 0, i = 0; i < s->parts; i++) {
			if (!fzn_message_line_read(s->body[i], s->body_len[i], &p) || p.part != i
			    || p.parts != s->parts || p.direction != s->direction || p.epoch != s->epoch
			    || memcmp(p.id, s->id, FZN_MESSAGE_ID_LEN) != 0
			    || !fzn_message_line_open(m->aead, key, s->contact, &p, text + at,
			                              FZN_MESSAGE_TEXT_MAX - at, &n))
				break;
			at += n;
		}
		if (i == s->parts)
			break;
	}
	memset(key, 0, sizeof(key));
	if (!s->parts || i != s->parts) {
		memset(text, 0, FZN_MESSAGE_TEXT_MAX);
		return 0;
	}
	*len = at;
	return 1;
}

/* AN EDIT LET GO WITH THE LINE IT CHANGED, sec 2080: its head alone,
 * `fzn:edit/ID` -- the edit's head without its space -- kept opened, so
 * the row still says what it was and every listing and count passes it by. */
#define EDIT_GONE_LEN (FZN_MESSAGE_EDIT_HEAD_LEN - 1u)

static int edit_gone(const stored_t *s);
static int edit_of_unsent(const fzn_messages_t *m, const stored_t *s);

/* HOW MANY ROWS were opened after they were kept sealed, sec 2209: a reader that passed a
 * sealed one by looks again once this has moved. */
static uint64_t opened_late;

/* SAVE `s` OPENED when its key is here, sealed when it is not: the parts
 * are let go once the text is kept. */
static int stored_keep(const fzn_messages_t *m, stored_t *s)
{
	uint8_t text[FZN_MESSAGE_TEXT_MAX];
	size_t n = 0;
	int ok, late = 0;

	if (!s->opened && s->held && open_parts(m, s, text, &n)) {
		s->opened = 1u;
		s->text = text;
		s->text_len = n;
		s->held = 0u;
		late = 1;
	}
	/* AN EDIT OF A LINE TAKEN BACK, sec 2080, kept after it -- delivered
	 * late, from another device's stream, or opened once its key came: its
	 * words let go before they are ever kept. */
	if (s->opened && s->text && edit_of_unsent(m, s)) {
		if (m->on_late_edit)
			m->on_late_edit(m->on_late_edit_ctx, s->contact, s->direction, s->id, s->stime, s->text, s->text_len);
		if (s->text != text)
			memcpy(text, s->text, EDIT_GONE_LEN);
		s->text = text;
		s->text_len = EDIT_GONE_LEN;
	}
	/* AND WHAT A SIDE SAYS OF HOW LONG LINES STAY, sec 2160, heard wherever a line is. */
	ok = stored_save(m, s) && fade_heard(m, s) && pin_heard(m, s);
	opened_late += (uint64_t)late;
	if (ok && m->on_text && s->opened && s->text && s->text_len && !edit_gone(s))
		m->on_text(m->on_text_ctx, s->contact, s->direction, s->id, s->epoch, s->text,
		           s->text_len);
	memset(text, 0, sizeof(text));
	/* NOT LEFT POINTING HERE: `text` is this frame's, wiped above, and `s`
	 * is the caller's (cppcheck). No caller reads it after, today. */
	if (s->text == text) {
		s->text = NULL;
		s->text_len = 0;
	}
	return ok;
}

/* ---- writing --------------------------------------------------------- */

/* How far this device's own stream reaches now. */
static uint64_t own_head(const fzn_messages_t *m)
{
	return fzn_node_journal_received(m->journal, m->issuer, FZN_MESSAGE_STREAM);
}

/* A RECORD WRITTEN HERE IS TAKEN IN AT ONCE when the store had taken in all
 * of this device's stream before it, `before`: then nothing is skipped by
 * moving the cursor past it. Otherwise the next absorb takes it in. */
static int took_own(const fzn_messages_t *m, uint64_t before)
{
	return cursor_of(m, m->issuer) == before;
}

fzn_messages_err_t fzn_messages_write(const fzn_messages_t *m,
                                      const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime,
                                      const char *text, size_t len)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN], row[FZN_PUBKEY_LEN], nonce[FZN_AEAD_NONCE_LEN];
	uint8_t bodies[2][FZN_RECORD_BODY_MAX];
	const uint8_t *body[2] = { bodies[0], bodies[1] };
	size_t body_len[2] = { 0, 0 };
	fzn_message_part_t last;
	uint64_t now, before;
	uint32_t epoch;
	size_t parts;
	uint8_t part;

	if (!ready(m) || !contact || !id || (!text && len) || !direction_ok(direction))
		return FZN_MESSAGES_ERR_MALFORMED;
	parts = fzn_message_parts_for(len);
	if (parts == 0u)
		return FZN_MESSAGES_ERR_TEXT;
	if (!own_back_done(m))
		return FZN_MESSAGES_ERR_BACKEND;
	now = m->now();
	epoch = fzn_message_epoch_of(now);
	/* THE MONTH'S KEY, drawn by its first line and kept before anything is
	 * sealed under it, so no record names a key this store never held. */
	if (!key_of(m, contact, epoch, m->issuer, 0u, key)) {
		if (!key_row(m, contact, epoch, m->issuer, 0u, row)
		    || !m->rng->fill(m->rng->ctx, key, sizeof(key)))
			return FZN_MESSAGES_ERR_SEAL;
		if (!m->store->save(m->store->ctx, FZN_PERSIST_CONVERSATION_KEY, row, key,
		                    sizeof(key)))
			return FZN_MESSAGES_ERR_BACKEND;
	}
	before = own_head(m);
	for (part = 0; part < parts; part++) {
		if (!fzn_nonce_next(m->rng, nonce)
		    || !fzn_message_line_seal(m->aead, key, contact, direction, id, stime, epoch,
		                              nonce, (const uint8_t *)text, len, part, (uint8_t)parts,
		                              bodies[part], &body_len[part])) {
			memset(key, 0, sizeof(key));
			return FZN_MESSAGES_ERR_SEAL;
		}
		if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign,
		                               FZN_MESSAGE_LINE_KIND, contact, bodies[part],
		                               body_len[part], now, NULL)
		    != FZN_NODE_JOURNAL_OK) {
			memset(key, 0, sizeof(key));
			return FZN_MESSAGES_ERR_JOURNAL;
		}
	}
	memset(key, 0, sizeof(key));
	/* ITS OWN LINE KEPT AND INDEXED NOW, so its conversation lists it
	 * without an absorb between. */
	if (took_own(m, before)
	    && (!fzn_message_line_read(bodies[parts - 1u], body_len[parts - 1u], &last)
	        || !keep_line(m, contact, m->issuer, own_head(m), now, &last, body, body_len, parts, 0)
	        || !item_keep(m, contact, epoch, m->issuer, own_head(m), (uint8_t)parts)
	        || !set_cursor(m, m->issuer, own_head(m))))
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

static int record_at(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                     uint8_t *buf, size_t cap, fzn_record_t *rec);

/* WRITTEN HERE AND NOT YET INDEXED, sec 748: a line of this device's past
 * its cursor, which a crash between the record and its index leaves, and
 * the next absorb takes in. The index cannot say it is held until then, so
 * a contact's re-offer after a restart would file it twice. Nonzero when
 * one of `contact`'s lines in `direction` with `id` is there. */
static int written_unindexed(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                             uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint64_t seq = cursor_of(m, m->issuer), head = own_head(m),
	         base = fzn_node_journal_base(m->journal, m->issuer, FZN_MESSAGE_STREAM);

	for (seq = seq + 1u > base ? seq + 1u : base; seq <= head; seq++) {
		fzn_message_part_t p;
		fzn_record_t rec;

		if (record_at(m, m->issuer, seq, buf, sizeof(buf), &rec)
		    && fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND
		    && memcmp(fzn_record_subject(rec), contact, FZN_PUBKEY_LEN) == 0
		    && fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p)
		    && p.direction == direction && memcmp(p.id, id, FZN_MESSAGE_ID_LEN) == 0)
			return 1;
	}
	return 0;
}

int fzn_messages_behind(const fzn_messages_t *m)
{
	return ready(m) && cursor_of(m, m->issuer) < own_head(m);
}

fzn_messages_err_t fzn_messages_import(const fzn_messages_t *m,
                                       const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                       const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime,
                                       const char *text, size_t len, int *written)
{
	fzn_messages_err_t err;

	if (!written)
		return FZN_MESSAGES_ERR_MALFORMED;
	*written = 0;
	if (!ready(m) || !contact || !id || !direction_ok(direction))
		return FZN_MESSAGES_ERR_MALFORMED;
	if (!own_back_done(m))
		return FZN_MESSAGES_ERR_BACKEND;
	/* HELD ALREADY, BY ANY DEVICE: the import writes nothing, so a line the
	 * user's devices each held before the move is kept once. NOR FOR ONE LET
	 * GO, sec 2158, held here or not: whoever gives it again is told it was
	 * taken, which it was. */
	if (let_go_marked(m, contact, direction, id) || fzn_messages_held(m, contact, direction, id)
	    || written_unindexed(m, contact, direction, id))
		return FZN_MESSAGES_OK;
	err = fzn_messages_write(m, contact, direction, id, stime, text, len);
	if (err == FZN_MESSAGES_OK)
		*written = 1;
	return err;
}

fzn_messages_err_t fzn_messages_read_up_to(const fzn_messages_t *m,
                                           const uint8_t contact[FZN_PUBKEY_LEN],
                                           const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t body[FZN_MESSAGE_READ_LEN], held[FZN_MESSAGE_ID_LEN];
	uint64_t now, before;

	if (!ready(m) || !contact || !id || !fzn_message_position_write(id, body))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* THE POSITION ALREADY HELD, sec 1084: no record, so nothing is carried to the
	 * user's other hosts and nothing changes -- a window marking a conversation
	 * read each time it is shown wrote one each time. */
	if (fzn_messages_read_position(m, contact, held) && memcmp(held, id, FZN_MESSAGE_ID_LEN) == 0)
		return FZN_MESSAGES_OK;
	now = past_held(m->now(), read_at(m, contact));
	before = own_head(m);
	/* THE RECORD FIRST, as a mark's: the row is derived from it. */
	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign,
	                               FZN_MESSAGE_READ_KIND, contact, body, sizeof(body), now,
	                               NULL)
	    != FZN_NODE_JOURNAL_OK)
		return FZN_MESSAGES_ERR_JOURNAL;
	if (!set_read(m, contact, id, now)
	    || (took_own(m, before) && !set_cursor(m, m->issuer, own_head(m))))
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_mark(const fzn_messages_t *m,
                                     const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                     const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t state)
{
	fzn_message_mark_t mark;
	uint8_t body[FZN_MESSAGE_MARK_LEN];
	uint64_t now, before;

	if (!ready(m) || !contact || !id)
		return FZN_MESSAGES_ERR_MALFORMED;
	mark.direction = direction;
	mark.state = state;
	memcpy(mark.id, id, FZN_MESSAGE_ID_LEN);
	if (!fzn_message_mark_write(&mark, body))
		return FZN_MESSAGES_ERR_MALFORMED;
	now = past_held(m->now(), state_at(m, contact, direction, id));
	before = own_head(m);
	/* THE RECORD FIRST: the state row is derived from it, and a row with no
	 * record behind it would not survive a reindex. */
	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign,
	                               FZN_MESSAGE_MARK_KIND, contact, body, sizeof(body), now,
	                               NULL)
	    != FZN_NODE_JOURNAL_OK)
		return FZN_MESSAGES_ERR_JOURNAL;
	if (!set_state(m, contact, direction, id, state, now)
	    || (took_own(m, before) && !set_cursor(m, m->issuer, own_head(m))))
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_unsend(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t body[FZN_MESSAGE_LET_GO_LEN];
	fzn_message_let_go_t g;
	fzn_messages_err_t err;
	entry_t e;
	uint64_t place;

	if (!ready(m) || !contact || !id || !direction_ok(direction))
		return FZN_MESSAGES_ERR_MALFORMED;
	if (fzn_messages_state(m, contact, direction, id) == FZN_MESSAGE_UNSENT)
		return FZN_MESSAGES_OK;
	/* DISOWNED BY ITS WRITER'S PERSON, sec 2062: an unsend -- from the device they took out, as
	 * a rule -- lets nothing go; what to do with the line is this user's own choice. */
	if (fzn_messages_state(m, contact, direction, id) == FZN_MESSAGE_DISOWNED)
		return FZN_MESSAGES_OK;
	/* A LINE KEPT HERE, its month known: told beside that month's lines too (sec
	 * 2158), so a host the journal no longer reaches back to learns of it, and
	 * what the line said goes from what is handed on. */
	if (entry_find(m, contact, direction, id, &place, &e)) {
		g.by = FZN_MESSAGE_LET_GO_SENDER;
		g.direction = direction;
		memcpy(g.id, id, FZN_MESSAGE_ID_LEN);
		g.epoch = e.epoch;
		if (!fzn_message_let_go_write(&g, body))
			return FZN_MESSAGES_ERR_MALFORMED;
		return act_write(m, contact, FZN_MESSAGE_LET_GO_KIND, body, sizeof(body),
		                 past_held(m->now(), state_at(m, contact, direction, id)));
	}
	if ((err = fzn_messages_mark(m, contact, direction, id, FZN_MESSAGE_UNSENT)) != FZN_MESSAGES_OK)
		return err;
	return let_go_one(m, contact, direction, id) && let_go_edits(m, contact, direction, id)
	               ? FZN_MESSAGES_OK
	               : FZN_MESSAGES_ERR_BACKEND;
}

fzn_messages_err_t fzn_messages_forget_epoch(const fzn_messages_t *m,
                                             const uint8_t contact[FZN_PUBKEY_LEN],
                                             uint32_t epoch)
{
	size_t d;

	if (!ready(m) || !contact || !m->store->remove || !m->devices)
		return FZN_MESSAGES_ERR_MALFORMED;
	/* EVERY DEVICE'S KEY FOR THE MONTH, this one's whether or not it is
	 * listed among them. */
	if (!keys_destroyed(m, contact, epoch, m->issuer))
		return FZN_MESSAGES_ERR_BACKEND;
	for (d = 0; d < m->device_count; d++)
		if (!keys_destroyed(m, contact, epoch, m->devices[d]))
			return FZN_MESSAGES_ERR_BACKEND;
	/* AND THE ROWS' TEXT, sec 539: a row is kept opened, so destroying
	 * keys reaches only the journal's sealed copies. Then the month's items
	 * (sec 564), so no peer is handed what this device let go. */
	if (!let_go(m, contact, epoch)
	    || (m->items && m->items->drop && !m->items->drop(m->items->ctx, contact, epoch)))
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

/* ---- keys between devices --------------------------------------------- */

int fzn_messages_key_get(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                         uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN], size_t nth,
                         uint8_t key[FZN_CONVERSATION_KEY_LEN])
{
	return ready(m) && contact && device && key && nth < FZN_MESSAGES_KEYS_A_PLACE
	       && key_of(m, contact, epoch, device, nth, key);
}

fzn_messages_err_t fzn_messages_key_take(const fzn_messages_t *m,
                                         const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                                         const uint8_t device[FZN_PUBKEY_LEN],
                                         const uint8_t key[FZN_CONVERSATION_KEY_LEN], int *was_new)
{
	static const uint8_t NONE[FZN_CONVERSATION_KEY_LEN];
	uint8_t held[FZN_CONVERSATION_KEY_LEN], row[FZN_PUBKEY_LEN];
	size_t nth, sealed = 0;
	int same = 0;

	if (was_new)
		*was_new = 0;
	/* ZEROS ARE WHAT A GIVER SENDS for a key it no longer holds. */
	if (!ready(m) || !contact || !device || !key || !memcmp(key, NONE, sizeof(NONE)))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* A TRIMMED MONTH TAKES NO KEY BACK, sec 531: a member still holding
	 * one would otherwise undo the trim at the next round. */
	if (is_gone(m, contact, epoch))
		return FZN_MESSAGES_ERR_GONE;
	for (nth = 0; nth < FZN_MESSAGES_KEYS_A_PLACE && !same && key_of(m, contact, epoch, device, nth, held); nth++)
		same = memcmp(held, key, sizeof(held)) == 0;
	memset(held, 0, sizeof(held));
	if (same)
		return FZN_MESSAGES_OK;
	if (nth == FZN_MESSAGES_KEYS_A_PLACE)
		return FZN_MESSAGES_ERR_EQUIVOCATION;
	if (!key_row(m, contact, epoch, device, nth, row))
		return FZN_MESSAGES_ERR_SEAL;
	lacks_drop(contact, epoch, device);
	/* KEPT, THEN EVERY ROW IT OPENS OPENED, sec 539: a line that arrived
	 * before its key has waited sealed for it. */
	if (!m->store->save(m->store->ctx, FZN_PERSIST_CONVERSATION_KEY, row, key, FZN_CONVERSATION_KEY_LEN)
	    || !open_waiting(m, contact, epoch, device, &sealed)
	    || (sealed && !wait_add(m, contact, epoch, device))) /* another's, still wanted */
		return FZN_MESSAGES_ERR_BACKEND;
	if (was_new)
		*was_new = 1;
	return FZN_MESSAGES_OK;
}

int fzn_messages_key_wanted(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                            const uint8_t device[FZN_PUBKEY_LEN])
{
	size_t sealed = 0;

	if (!ready(m) || !contact || !device || is_gone(m, contact, epoch))
		return 0;
	if (lacks_is(m, contact, epoch, device))
		return 1;
	if (!open_waiting(m, contact, epoch, device, &sealed) || !sealed)
		return 0;
	lacks_add(m, contact, epoch, device);
	return 1;
}

/* ---- what is derived: indexes, read positions, cursors ---------------------- */

/* An index entry: the device that wrote the line, its last part's sequence
 * there, and the line's direction and id -- so a conversation is searched
 * by reading its index, not its records. */
#define ENTRY_SEQ FZN_PUBKEY_LEN
#define ENTRY_DIRECTION (ENTRY_SEQ + 8u)
#define ENTRY_ID (ENTRY_DIRECTION + 1u)
/* And its month and its text's size, sec 531, so the rules weigh a
 * conversation from its index alone. */
#define ENTRY_EPOCH (ENTRY_ID + FZN_MESSAGE_ID_LEN)
#define ENTRY_SIZE (ENTRY_EPOCH + 4u)
#define ENTRY_LEN (ENTRY_SIZE + 2u)
/* Set in the direction's byte of a line let go by itself, sec 2158. */
#define ENTRY_LET_GO 0x80u
/* The conversations held, sec 531: a list of contact keys, chunked so. */
#define CONVERSATIONS_CHUNK 16u
/* How far back an absorb looks for the same line already indexed: a line
 * two devices both wrote is written by both at about the same time. */
#define RECENT_ENTRIES 64u
#define CHUNK_BYTES (FZN_MESSAGES_INDEX_CHUNK * ENTRY_LEN)
/* A read position's row: the line's id, then when it was written. */
#define READ_ROW_LEN (FZN_MESSAGE_ID_LEN + 8u)

/* A derived row's place in FZN_PERSIST_MESSAGE_INDEX: what it is (at most
 * eight letters), whose (a contact or a device), and a number. */
static int index_row(const fzn_messages_t *m, const char *what,
                     const uint8_t key[FZN_PUBKEY_LEN], uint32_t n, uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.";
	uint8_t in[sizeof(DOMAIN) - 1u + 8u + FZN_PUBKEY_LEN + 4u];
	size_t at = sizeof(DOMAIN) - 1u, w = strlen(what);

	memset(in, 0, sizeof(in));
	memcpy(in, DOMAIN, at);
	memcpy(in + at, what, w > 8u ? 8u : w);
	at += 8u;
	memcpy(in + at, key, FZN_PUBKEY_LEN);
	fzn_put_be32(in + at + FZN_PUBKEY_LEN, n);
	return m->hash->hash(m->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

static uint64_t load_number(const fzn_messages_t *m, const char *what,
                            const uint8_t key[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];
	size_t len = 0;

	if (!index_row(m, what, key, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	    || len != sizeof(b))
		return 0u;
	return fzn_get_be64(b);
}

static int save_number(const fzn_messages_t *m, const char *what,
                       const uint8_t key[FZN_PUBKEY_LEN], uint64_t v)
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];

	fzn_put_be64(b, v);
	return index_row(m, what, key, 0u, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b));
}

/* How far `device`'s stream has been taken in, and how many lines a
 * conversation's index holds. */
/* WHERE `device`'S IS HELD, in the working room the caller keeps, by its place among the devices;
 * NULL with no such room, or for a device that is not among them. */
static fzn_messages_work_t *cursor_held(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN])
{
	static size_t next;
	size_t k;

	if (!m->work || !m->devices || m->device_count > m->work_cap)
		return NULL;
	/* THE NEXT AFTER THE LAST FOUND FIRST: they are mostly gone through in order. */
	for (k = 0; k < m->device_count; k++) {
		const size_t d = (next + k) % m->device_count;

		if (memcmp(m->devices[d], device, FZN_PUBKEY_LEN) == 0) {
			next = d + 1u;
			return &m->work[d];
		}
	}
	return NULL;
}

static uint64_t cursor_of(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN])
{
	fzn_messages_work_t *const w = cursor_held(m, device);

	if (!w)
		return load_number(m, "cursor", device);
	if (!w->known || memcmp(w->device, device, FZN_PUBKEY_LEN) != 0) {
		w->cursor = load_number(m, "cursor", device);
		memcpy(w->device, device, FZN_PUBKEY_LEN);
		w->known = 1;
	}
	return w->cursor;
}

static int set_cursor(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN],
                      uint64_t seq)
{
	fzn_messages_work_t *const w = cursor_held(m, device);

	/* READ AGAIN, so that what is held is never more than the store has. */
	if (w)
		w->known = 0;
	return save_number(m, "cursor", device, seq);
}

static uint64_t count_of(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	return load_number(m, "count", contact);
}

/* THE OWED FLOOR, sec 613: a place in a conversation's index below which no line is
 * owed anything -- every one settled, given up, or gone. Raised no more since sec
 * 2170, whose rows begin from it in a store from before, and still lowered by a line
 * put in below it. */
static uint64_t owed_floor(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	uint64_t floor = load_number(m, "owed", contact), n = count_of(m, contact);

	return floor < n ? floor : n;
}

/* ---- where a walk for what is owed has nothing to find, sec 2170 --------- */

/* FOUR QUESTIONS ARE ASKED OF EVERY CONVERSATION each round (FZN_MESSAGES_OWED_*), each
 * answered by a few lines of it, and each walked every line above the floor of sec 613,
 * a state's row read for each: 25 us a line, 2.5 s a walk at a hundred thousand lines
 * with one of the first still waiting, which is one line to a contact who never came
 * back. So each question keeps which chunks of the index hold no line answering it,
 * a bit each, and a walk reads the chunks that may. What a chunk holds changes by a
 * line put in it (`passed_shift`) and by a line's state (`passed_again`), and both
 * say so here BEFORE they do it, so that a crash between leaves a chunk read again
 * and never one passed that should not be. */
#define PASSED_CHUNKS 512u
#define PASSED_LEN (1u + 8u + PASSED_CHUNKS / 8u)

typedef struct passed {
	uint64_t upto;
	uint8_t chunk[PASSED_CHUNKS / 8u];
} passed_t;

static const char *const PASSED_ROW[FZN_MESSAGES_OWED_KINDS] = { "pass0", "pass1", "pass2", "pass3" };

/* WHETHER A LINE IN `state` IS ONE `what` ASKS FOR. */
static int owed_state(uint8_t what, uint8_t state)
{
	return state == 0u || (what == FZN_MESSAGES_OWED_SETTLE && state == FZN_MESSAGE_DELIVERED)
	       || (what == FZN_MESSAGES_OWED_GIVE_UP && state == FZN_MESSAGE_HANDED_OVER);
}

static uint8_t owed_direction(uint8_t what)
{
	return what == FZN_MESSAGES_OWED_FILED ? FZN_MESSAGE_IN : FZN_MESSAGE_OUT;
}

/* 1 with a row held, 0 with none: nothing passed yet, but what the floor of sec 613 --
 * no longer raised -- says of a store from before. */
static int passed_load(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t what, uint32_t block,
                       passed_t *p)
{
	uint8_t row[FZN_PUBKEY_LEN], b[PASSED_LEN];
	uint64_t floor, c;
	situ_msg_t msg;
	situ_view_t v;
	size_t len = 0;

	memset(p, 0, sizeof(*p));
	if (index_row(m, PASSED_ROW[what], contact, block, row)
	    && m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len) && len == sizeof(b)) {
		situ_msg_init(&msg, b, (uint32_t)len);
		if (fzn_line_record_fzn_message_passed_view(&msg, 0u, &v) == SITU_OK
		    && fzn_line_record_fzn_message_passed_validate(v) == SITU_OK) {
			p->upto = fzn_line_record_fzn_message_passed_upto_get(v);
			memcpy(p->chunk, fzn_line_record_fzn_message_passed_chunk_ptr(v), sizeof(p->chunk));
			return 1;
		}
	}
	floor = owed_floor(m, contact);
	for (c = 0; c < PASSED_CHUNKS && ((uint64_t)block * PASSED_CHUNKS + c + 1u) * FZN_MESSAGES_INDEX_CHUNK <= floor; c++)
		p->chunk[c / 8u] |= (uint8_t)(1u << (c % 8u));
	p->upto = floor;
	return 0;
}

static int passed_save(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t what, uint32_t block,
                       const passed_t *p)
{
	uint8_t row[FZN_PUBKEY_LEN], b[PASSED_LEN];
	uint32_t wrote = 0;

	return fzn_line_record_fzn_message_passed_build(b, (uint32_t)sizeof(b), FZN_MESSAGE_VERSION, p->upto, p->chunk, &wrote)
	               == SITU_OK
	       && index_row(m, PASSED_ROW[what], contact, block, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, wrote);
}

static int passed_is(const passed_t *p, uint64_t c)
{
	return (p->chunk[(c % PASSED_CHUNKS) / 8u] >> (c % 8u)) & 1u;
}

static void passed_set(passed_t *p, uint64_t c, int on)
{
	const uint8_t bit = (uint8_t)(1u << (c % 8u));

	if (on)
		p->chunk[(c % PASSED_CHUNKS) / 8u] |= bit;
	else
		p->chunk[(c % PASSED_CHUNKS) / 8u] &= (uint8_t)~bit;
}

/* No longer said of the lines from `place` on. */
static void passed_below(passed_t *p, uint64_t place)
{
	if (p->upto > place)
		p->upto = p->upto / FZN_MESSAGES_INDEX_CHUNK == place / FZN_MESSAGES_INDEX_CHUNK ? place : 0u;
}

/* A LINE IS TO GO IN AT `p` of `n`: its chunk is read again, and each above it takes the
 * last line of the one below, so stays passed where both were. True of the index as it
 * is and as it will be, and of any part of the way. */
static int passed_shift(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p, uint64_t n)
{
	const uint64_t first = p / FZN_MESSAGES_INDEX_CHUNK, last = n / FZN_MESSAGES_INDEX_CHUNK;
	uint8_t what;

	for (what = 0; what < FZN_MESSAGES_OWED_KINDS; what++) {
		int below = 0; /* whether the chunk under this one was passed; the first is read again */
		uint64_t c = first;

		while (c <= last) {
			const uint32_t block = (uint32_t)(c / PASSED_CHUNKS);
			passed_t was, now;

			(void)passed_load(m, contact, what, block, &was);
			now = was;
			for (; c <= last && c / PASSED_CHUNKS == block; c++) {
				passed_set(&now, c, below && passed_is(&was, c));
				below = passed_is(&was, c);
			}
			passed_below(&now, p);
			if (memcmp(&now, &was, sizeof(now)) != 0 && !passed_save(m, contact, what, block, &now))
				return 0;
		}
	}
	return 1;
}

/* THE LINE'S STATE IS TO CHANGE from one a question passes to one it asks for: its chunk
 * is read again. One not in the index yet is above all that is passed. */
static int passed_again(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                        const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t from, uint8_t to)
{
	uint64_t place = 0;
	int found = -1;
	uint8_t what;
	passed_t p;
	entry_t e;

	for (what = 0; what < FZN_MESSAGES_OWED_KINDS; what++) {
		uint32_t block;

		if (direction != owed_direction(what) || owed_state(what, from) || !owed_state(what, to))
			continue;
		if (found < 0)
			found = entry_find(m, contact, direction, id, &place, &e);
		if (!found)
			return 1;
		block = (uint32_t)(place / FZN_MESSAGES_INDEX_CHUNK / PASSED_CHUNKS);
		(void)passed_load(m, contact, what, block, &p);
		passed_set(&p, place / FZN_MESSAGES_INDEX_CHUNK, 0);
		passed_below(&p, place);
		if (!passed_save(m, contact, what, block, &p))
			return 0;
	}
	return 1;
}

/* ---- every conversation's months together, sec 793 -------------------- */

/* THE KEY OF A ROW THAT IS NOBODY'S: the store's own counts. */
static const uint8_t NOBODY[FZN_PUBKEY_LEN];


/* EACH MONTH'S LINES AND BYTES, summed over every conversation, kept as
 * lines are indexed, so a rule over every contact together (`contact=all`)
 * is weighed without walking every line. A month's two rows are keyed by
 * its number; `monlow` and `monhigh` bound the months held, `monhigh` 0
 * for none. Shells count, as a trim counts them. A crash between an entry
 * and its sum leaves the sum short, which errs toward keeping. */
static uint64_t number_at(const fzn_messages_t *m, const char *what, uint32_t n)
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];
	size_t len = 0;

	if (!index_row(m, what, NOBODY, n, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	    || len != sizeof(b))
		return 0u;
	return fzn_get_be64(b);
}

static int number_at_save(const fzn_messages_t *m, const char *what, uint32_t n, uint64_t v)
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];

	fzn_put_be64(b, v);
	return index_row(m, what, NOBODY, n, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b));
}

static int month_total_add(const fzn_messages_t *m, uint32_t epoch, size_t size)
{
	uint64_t low = load_number(m, "monlow", NOBODY), high = load_number(m, "monhigh", NOBODY);

	if (!number_at_save(m, "monbytes", epoch, number_at(m, "monbytes", epoch) + size)
	    || !number_at_save(m, "monlines", epoch, number_at(m, "monlines", epoch) + 1u))
		return 0;
	/* THE BOUNDS, the month numbered one past so 0 says none. */
	if ((high == 0u || epoch < low) && !save_number(m, "monlow", NOBODY, epoch))
		return 0;
	return (uint64_t)epoch + 1u <= high || save_number(m, "monhigh", NOBODY, (uint64_t)epoch + 1u);
}

static int month_totals_clear(const fzn_messages_t *m)
{
	uint64_t low = load_number(m, "monlow", NOBODY), high = load_number(m, "monhigh", NOBODY), e;
	uint8_t row[FZN_PUBKEY_LEN];

	for (e = low; high && e < high; e++)
		if (!index_row(m, "monbytes", NOBODY, (uint32_t)e, row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row)
		    || !index_row(m, "monlines", NOBODY, (uint32_t)e, row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
			return 0;
	return save_number(m, "monlow", NOBODY, 0u) && save_number(m, "monhigh", NOBODY, 0u);
}

/* WHAT IS NEWER THAN EACH MONTH, every conversation's together: for month
 * `low + k`, the bytes and lines of all later months. Built once a trim,
 * or once a `wanted` that needs it; freed by the caller. */
typedef struct totals {
	uint32_t low, high; /* months low to high - 1 */
	uint64_t *bytes_newer, *lines_newer;
	uint64_t bytes_all, lines_all;
} totals_t;

/* Months spanned past which the sums are not built and `contact=all`
 * weighs nothing: a span of months that wide is a stamp gone wrong. */
#define TOTALS_SPAN_MAX 65536u

static int totals_load(const fzn_messages_t *m, totals_t *t)
{
	uint64_t low = load_number(m, "monlow", NOBODY), high = load_number(m, "monhigh", NOBODY);
	uint64_t bytes = 0, lines = 0;
	size_t k, span;

	memset(t, 0, sizeof(*t));
	if (high == 0u || high <= low || high - low > TOTALS_SPAN_MAX)
		return 0;
	span = (size_t)(high - low);
	t->bytes_newer = malloc(span * sizeof(uint64_t));
	t->lines_newer = malloc(span * sizeof(uint64_t));
	if (!t->bytes_newer || !t->lines_newer) {
		free(t->bytes_newer);
		free(t->lines_newer);
		memset(t, 0, sizeof(*t));
		return 0;
	}
	t->low = (uint32_t)low;
	t->high = (uint32_t)high;
	for (k = span; k-- > 0;) {
		t->bytes_newer[k] = bytes;
		t->lines_newer[k] = lines;
		bytes += number_at(m, "monbytes", (uint32_t)(low + k));
		lines += number_at(m, "monlines", (uint32_t)(low + k));
	}
	t->bytes_all = bytes;
	t->lines_all = lines;
	return 1;
}

static void totals_free(totals_t *t)
{
	free(t->bytes_newer);
	free(t->lines_newer);
	memset(t, 0, sizeof(*t));
}

/* WHETHER MONTH `epoch` IS WITHIN rule `r` over every contact together: a
 * size or count over the lines of later months, every conversation's; age
 * as a rule of one conversation weighs it. No sums: within, so nothing is
 * trimmed for want of them. */
static int all_within(const fzn_retain_rule_t *r, const totals_t *t, uint32_t epoch,
                      uint64_t now_us)
{
	uint64_t bytes, lines;

	if (r->limit == FZN_RETAIN_AGE) {
		uint64_t end_us = fzn_message_epoch_start(epoch + 1u) * 1000u;

		return end_us >= now_us || now_us - end_us <= r->value;
	}
	if (!t->bytes_newer)
		return 1;
	if (epoch >= t->high) {
		bytes = lines = 0u;
	} else if (epoch < t->low) {
		bytes = t->bytes_all;
		lines = t->lines_all;
	} else {
		bytes = t->bytes_newer[epoch - t->low];
		lines = t->lines_newer[epoch - t->low];
	}
	return r->limit == FZN_RETAIN_SIZE ? bytes < r->value : lines < r->value;
}

/* WHETHER ANY RULE weighs every contact together by size or count, which
 * needs the sums. */
static int needs_totals(const fzn_retain_rule_t *rules, size_t n, fzn_retain_data_t data)
{
	size_t r;

	for (r = 0; r < n; r++)
		if (rules[r].data == data && rules[r].kind != FZN_RETAIN_POLICY
		    && rules[r].all_contacts && rules[r].limit != FZN_RETAIN_AGE)
			return 1;
	return 0;
}

/* ONE CHUNK OF ONE INDEX, held, since a listing reads its entries in turn.
 * Of one store, sec 744: two in a process -- two devices in a test -- took
 * each other's entries, keyed by contact and chunk alone, and a listing of
 * one named the other's lines. */
static struct {
	int valid;
	const fzn_persist_ops_t *store;
	uint8_t contact[FZN_PUBKEY_LEN];
	uint32_t chunk;
	size_t len;
	uint8_t bytes[CHUNK_BYTES];
} chunk_held;
static int row_failed;

/* ADD `contact` to the conversations held: once, when its index gains its
 * first line. */
static int conversation_add(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[CONVERSATIONS_CHUNK * FZN_PUBKEY_LEN];
	uint64_t n = load_number(m, "convs", NOBODY);
	size_t in_chunk = (size_t)(n % CONVERSATIONS_CHUNK), len = 0;

	if (!index_row(m, "convchnk", NOBODY, (uint32_t)(n / CONVERSATIONS_CHUNK), row))
		return 0;
	/* AT LEAST THE COUNT'S ENTRIES, and past them a stale one from a save
	 * the count never followed, written over now (sec 733). */
	if (in_chunk
	    && (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk),
	                        &len)
	        || len < in_chunk * FZN_PUBKEY_LEN))
		return 0;
	memcpy(chunk + in_chunk * FZN_PUBKEY_LEN, contact, FZN_PUBKEY_LEN);
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk,
	                      (in_chunk + 1u) * FZN_PUBKEY_LEN)
	       && save_number(m, "convs", NOBODY, n + 1u);
}

/* Conversation `i`'s contact. */
static int conversation_at(const fzn_messages_t *m, uint64_t i, uint8_t contact[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[CONVERSATIONS_CHUNK * FZN_PUBKEY_LEN];
	size_t k = (size_t)(i % CONVERSATIONS_CHUNK), len = 0;

	row_failed = 0;
	if (!index_row(m, "convchnk", NOBODY, (uint32_t)(i / CONVERSATIONS_CHUNK), row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk),
	                       &len)
	    || (k + 1u) * FZN_PUBKEY_LEN > len) {
		row_failed = len == FZN_PERSIST_LOAD_FAILED;
		return 0;
	}
	memcpy(contact, chunk + k * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
	return 1;
}

static int conversations_clear(const fzn_messages_t *m)
{
	uint8_t row[FZN_PUBKEY_LEN];
	uint64_t n = load_number(m, "convs", NOBODY), c;

	for (c = 0; c * CONVERSATIONS_CHUNK < n; c++)
		if (!index_row(m, "convchnk", NOBODY, (uint32_t)c, row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
			return 0;
	return index_row(m, "convs", NOBODY, 0u, row)
	       && m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row);
}

/* EVERY LINE IN THE ORDER IT WAS LEARNED, across conversations, sec 536:
 * each entry the line itself, the device that wrote it and its sequence
 * there, which is what its row is kept under, so a listing of everyone's
 * lines reads the store and not the journal.
 *
 * BY THE LINE, NOT BY ITS PLACE, sec 1987. An entry named a conversation and
 * a place in it until then, so a line put in its written place moved every
 * entry naming a later place of that conversation, found by walking back
 * over everyone's order -- 4096 entries at most, past which the line was
 * not put in its place at all. A line keeps its device and sequence
 * wherever it goes, so nothing here moves. The rows are new names, `allsl`
 * and `allslchk`: a store of the old shape is read through once by
 * `fzn_messages_upgrade` (`LAYOUT_LINES`). */
#define ALL_ENTRY_LEN (FZN_PUBKEY_LEN + 8u)
#define ALL_CHUNK_BYTES (FZN_MESSAGES_INDEX_CHUNK * ALL_ENTRY_LEN)

/* The store's layout: 1 once lines are kept in rows (sec 536), 2 once those
 * rows are kept opened (sec 539), 3 once every line's order names lines and
 * not places (sec 1987). */
#define LAYOUT_ROWS 2u
#define LAYOUT_LINES 3u

/* A CHUNK OF EITHER SHAPE held, by its name: the reading below takes the
 * old shape's chunks while it writes the new's, of the same numbers. */
static struct {
	int valid;
	const fzn_persist_ops_t *store;
	const char *name;
	uint32_t chunk;
	size_t len;
	uint8_t bytes[ALL_CHUNK_BYTES];
} all_held;

static int all_begin(const fzn_messages_t *m);
static int all_settle(const fzn_messages_t *m);
static int all_mark_clear(const fzn_messages_t *m);

/* WHERE EACH LINE STANDS IN EVERY LINE'S ORDER, by its device and number, sec 2184: made by
 * one reading of the order when several are to be found, kept while they are. Found one by
 * one from the newest, fifty thousand taken back cost the square of that. A spot is a
 * place in the order plus one, 0 for none, and what stands there says whether it is the
 * line: one that moved leaves its old spot behind. */
#define SPOTS_AFTER 8u
static struct {
	const fzn_persist_ops_t *store;
	struct spot {
		uint32_t h, k;
	} *at;
	size_t room, n;
	int built, used;
	unsigned asked;
} spots;

static int all_entry(const fzn_messages_t *m, uint64_t k, uint8_t device[FZN_PUBKEY_LEN], uint64_t *seq);

static void spots_end(void)
{
	free(spots.at);
	memset(&spots, 0, sizeof(spots));
}

static uint32_t spot_of(const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	uint64_t h = fzn_get_be64(device) ^ (seq * 0x9e3779b97f4a7c15u);

	h = (h ^ (h >> 32)) * 0xd6e8feb86659fd93u;
	return (uint32_t)(h ^ (h >> 32));
}

static int spot_add(uint32_t h, uint32_t k)
{
	size_t i, j;

	if (2u * (spots.n + 1u) > spots.room) {
		const size_t was = spots.room, room = was ? 2u * was : 1024u;
		struct spot *fresh = calloc(room, sizeof(*fresh));

		if (!fresh) {
			spots_end();
			return 0;
		}
		for (i = 0; i < was; i++) {
			if (!spots.at[i].k)
				continue;
			for (j = spots.at[i].h & (room - 1u); fresh[j].k; j = (j + 1u) & (room - 1u))
				;
			fresh[j] = spots.at[i];
		}
		free(spots.at);
		spots.at = fresh;
		spots.room = room;
	}
	for (i = h & (spots.room - 1u); spots.at[i].k; i = (i + 1u) & (spots.room - 1u))
		;
	spots.at[i].h = h;
	spots.at[i].k = k + 1u;
	spots.n++;
	return 1;
}

/* The whole order read into them: 0 for no room, and each is looked for as ever. */
static int spots_built(const fzn_messages_t *m)
{
	const uint64_t n = load_number(m, "allsl", NOBODY);
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t k, seq = 0;

	if (spots.built && spots.store == m->store)
		return 1;
	spots_end();
	if (n >= UINT32_MAX)
		return 0;
	for (k = 0; k < n; k++)
		if (all_entry(m, k, device, &seq) && seq && !spot_add(spot_of(device, seq), (uint32_t)k))
			return 0;
	spots.store = m->store;
	spots.built = 1;
	return 1;
}

static int all_append(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[ALL_CHUNK_BYTES];
	uint64_t n;
	size_t in_chunk, len = 0;

	/* A READING OF THE OLD SHAPE BEGUN FIRST, sec 2022, so its place is
	 * kept below this line and a begin after cannot clear the line out. */
	if (!all_begin(m))
		return 0;
	n = load_number(m, "allsl", NOBODY);
	in_chunk = (size_t)(n % FZN_MESSAGES_INDEX_CHUNK);
	all_held.valid = 0;
	if (n / FZN_MESSAGES_INDEX_CHUNK > UINT32_MAX
	    || !index_row(m, "allslchk", NOBODY, (uint32_t)(n / FZN_MESSAGES_INDEX_CHUNK), row))
		return 0;
	/* At least the count's entries, as `conversation_add`'s (sec 733). */
	if (in_chunk
	    && (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk),
	                        &len)
	        || len < in_chunk * ALL_ENTRY_LEN))
		return 0;
	memcpy(chunk + in_chunk * ALL_ENTRY_LEN, device, FZN_PUBKEY_LEN);
	fzn_put_be64(chunk + in_chunk * ALL_ENTRY_LEN + FZN_PUBKEY_LEN, seq);
	if (spots.built && spots.store == m->store)
		(void)spot_add(spot_of(device, seq), (uint32_t)n);
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk,
	                      (in_chunk + 1u) * ALL_ENTRY_LEN)
	       && save_number(m, "allsl", NOBODY, n + 1u);
}

/* Entry `k` of every line's order, in the rows named `count` and `chunk`:
 * 40 bytes, a key and a number, in either shape. */
static int all_bytes(const fzn_messages_t *m, const char *chunk_name, uint64_t k,
                     uint8_t key[FZN_PUBKEY_LEN], uint64_t *number)
{
	uint32_t c = (uint32_t)(k / FZN_MESSAGES_INDEX_CHUNK);
	size_t at = (size_t)(k % FZN_MESSAGES_INDEX_CHUNK) * ALL_ENTRY_LEN;

	if (!all_held.valid || all_held.store != m->store || all_held.chunk != c || strcmp(all_held.name, chunk_name) != 0) {
		uint8_t row[FZN_PUBKEY_LEN];

		all_held.valid = 0;
		if (!index_row(m, chunk_name, NOBODY, c, row)
		    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, all_held.bytes,
		                       sizeof(all_held.bytes), &all_held.len))
			return 0;
		all_held.store = m->store;
		all_held.name = chunk_name;
		all_held.chunk = c;
		all_held.valid = 1;
	}
	if (at + ALL_ENTRY_LEN > all_held.len)
		return 0;
	memcpy(key, all_held.bytes + at, FZN_PUBKEY_LEN);
	*number = fzn_get_be64(all_held.bytes + at + FZN_PUBKEY_LEN);
	return 1;
}

/* Entry `k` of every line's order: the line's device and its sequence. */
static int all_entry(const fzn_messages_t *m, uint64_t k, uint8_t device[FZN_PUBKEY_LEN],
                     uint64_t *seq)
{
	return all_bytes(m, "allslchk", k, device, seq);
}

/* Every line's order gone, in the shape named. */
static int all_clear_named(const fzn_messages_t *m, const char *count_name, const char *chunk_name)
{
	uint8_t row[FZN_PUBKEY_LEN];
	uint64_t n = load_number(m, count_name, NOBODY), c;

	all_held.valid = 0;
	spots_end();
	for (c = 0; c * FZN_MESSAGES_INDEX_CHUNK < n; c++)
		if (!index_row(m, chunk_name, NOBODY, (uint32_t)c, row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
			return 0;
	return index_row(m, count_name, NOBODY, 0u, row)
	       && m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row);
}

static int all_clear(const fzn_messages_t *m)
{
	return all_clear_named(m, "allsl", "allslchk") && all_clear_named(m, "alls", "allchnk");
}

/* A TRIMMED MONTH, sec 531: its keys destroyed, and marked so none is taken
 * back. Not derived: nothing in the journal says it, so a reindex keeps it. */
static int is_gone(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                   uint32_t epoch)
{
	uint8_t row[FZN_PUBKEY_LEN], b[1];
	size_t len = 0;

	return index_row(m, "gone", contact, epoch, row)
	       && m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	       && len == 1u;
}

int fzn_messages_month_gone(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                            uint32_t epoch)
{
	return m && m->store && contact && is_gone(m, contact, epoch);
}

static int set_gone(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                    uint32_t epoch)
{
	uint8_t row[FZN_PUBKEY_LEN], b[1] = { 1u };

	return index_row(m, "gone", contact, epoch, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b));
}


/* Whether (`direction`, `id`) is among `contact`'s last RECENT_ENTRIES, and its entry. */
static int recently_indexed(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                            uint64_t n, uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], entry_t *e)
{
	uint64_t i;

	for (i = n; i > 0u && n - i < RECENT_ENTRIES; i--)
		if (index_entry(m, contact, i - 1u, e) && e->direction == direction
		    && memcmp(e->id, id, FZN_MESSAGE_ID_LEN) == 0)
			return 1;
	return 0;
}

/* A LINE'S MARK, sec 575: one row per line indexed, keyed by its
 * conversation, direction and id, so the same line written by another
 * device is found at once however long ago the first copy came -- where
 * `recently_indexed` looks back only RECENT_ENTRIES. */
static int line_row_of(const fzn_messages_t *m, const char *what, const uint8_t contact[FZN_PUBKEY_LEN],
                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN],
                       uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.lineid";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + 1u + FZN_MESSAGE_ID_LEN];
	uint8_t key[FZN_PUBKEY_LEN];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, contact, FZN_PUBKEY_LEN);
	in[at + FZN_PUBKEY_LEN] = direction;
	memcpy(in + at + FZN_PUBKEY_LEN + 1u, id, FZN_MESSAGE_ID_LEN);
	return m->hash->hash(m->hash->ctx, key, sizeof(key), in, sizeof(in))
	       && index_row(m, what, key, 0u, row);
}

static int line_mark_row(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                         const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t row[FZN_PUBKEY_LEN])
{
	return line_row_of(m, "lineid", contact, direction, id, row);
}

/* WHAT A MARK SAYS, sec 2170, `messages/line_record.situ`'s fzn_message_known: that the
 * line is kept, or let go -- then with the first of the clear that let it go before
 * this host had it, zeros for one let go by itself, sec 2158 -- and the row that keeps
 * it. `seq` 0 where that is not known: a mark from before, which was 1 byte, or 9
 * with the clear. */
#define KNOWN_LEN 49u
#define KNOWN_KEPT_BEFORE 1u
#define KNOWN_LET_GO_BEFORE 9u

typedef struct known {
	uint8_t what, act[8], device[FZN_PUBKEY_LEN];
	uint64_t seq;
} known_t;

#define LINE_KEPT 1u
#define LINE_LET_GO 2u

static int known_load(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], known_t *k)
{
	uint8_t row[FZN_PUBKEY_LEN], b[KNOWN_LEN];
	situ_msg_t msg;
	situ_view_t v;
	size_t len = 0;

	memset(k, 0, sizeof(*k));
	if (!line_mark_row(m, contact, direction, id, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len))
		return 0;
	if (len == KNOWN_KEPT_BEFORE) {
		k->what = LINE_KEPT;
		return 1;
	}
	if (len == KNOWN_LET_GO_BEFORE) {
		k->what = LINE_LET_GO;
		memcpy(k->act, b + 1u, sizeof(k->act));
		return b[0] == LINE_LET_GO;
	}
	situ_msg_init(&msg, b, (uint32_t)len);
	if (len != KNOWN_LEN || fzn_line_record_fzn_message_known_view(&msg, 0u, &v) != SITU_OK
	    || fzn_line_record_fzn_message_known_validate(v) != SITU_OK)
		return 0;
	k->what = (uint8_t)fzn_line_record_fzn_message_known_what_get(v);
	memcpy(k->act, fzn_line_record_fzn_message_known_act_ptr(v), sizeof(k->act));
	memcpy(k->device, fzn_line_record_fzn_message_known_device_ptr(v), FZN_PUBKEY_LEN);
	k->seq = fzn_line_record_fzn_message_known_seq_get(v);
	return 1;
}

static int known_save(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], const known_t *k)
{
	uint8_t row[FZN_PUBKEY_LEN], b[KNOWN_LEN];
	uint32_t wrote = 0;

	return fzn_line_record_fzn_message_known_build(b, (uint32_t)sizeof(b), (fzn_line_record_fzn_message_line_what_t)k->what,
	                                               k->act, k->device, k->seq, &wrote)
	               == SITU_OK
	       && line_mark_row(m, contact, direction, id, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, wrote);
}

static int line_marked(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	known_t k;

	/* OR LET GO, sec 2158: known here, and not to be kept again. */
	return known_load(m, contact, direction, id, &k)
	       && (k.what == LINE_KEPT || let_go_marked(m, contact, direction, id));
}

/* THE LINE MARKED KEPT, by the row `device` wrote at `seq`. */
static int line_mark(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                     const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	known_t k;

	memset(&k, 0, sizeof(k));
	k.what = LINE_KEPT;
	memcpy(k.device, device, FZN_PUBKEY_LEN);
	k.seq = seq;
	return known_save(m, contact, direction, id, &k);
}

static int line_unmark(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];

	return line_mark_row(m, contact, direction, id, row)
	       && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row));
}

/* APPEND a line to `contact`'s index, and mark it. Its one caller,
 * `keep_line`, has asked whether the line is indexed already -- marked, or
 * among the recent entries for a store from before marks -- so a copy
 * another device wrote never reaches here. */
static int index_at_end(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                        const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint8_t direction,
                        const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, size_t size)
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[CHUNK_BYTES];
	uint64_t n = count_of(m, contact);
	size_t in_chunk = (size_t)(n % FZN_MESSAGES_INDEX_CHUNK), len = 0;

	/* A NEW INDEX IS CLEAN: no entry in it twice (`fzn_messages_page`). */
	if (n == 0u && (!conversation_add(m, contact) || !save_number(m, "clean", contact, 1u)))
		return 0;
	chunk_held.valid = 0;
	if (n / FZN_MESSAGES_INDEX_CHUNK > UINT32_MAX
	    || !index_row(m, "chunk", contact, (uint32_t)(n / FZN_MESSAGES_INDEX_CHUNK), row))
		return 0;
	/* AT LEAST THE COUNT'S ENTRIES: a crash between the entry and the count
	 * below leaves the chunk one longer, and an exact length here refused
	 * every append to the conversation after it (sec 733). */
	if (in_chunk
	    && (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk),
	                        &len)
	        || len < in_chunk * ENTRY_LEN))
		return 0;
	memcpy(chunk + in_chunk * ENTRY_LEN, device, FZN_PUBKEY_LEN);
	fzn_put_be64(chunk + in_chunk * ENTRY_LEN + ENTRY_SEQ, seq);
	chunk[in_chunk * ENTRY_LEN + ENTRY_DIRECTION] = direction;
	memcpy(chunk + in_chunk * ENTRY_LEN + ENTRY_ID, id, FZN_MESSAGE_ID_LEN);
	fzn_put_be32(chunk + in_chunk * ENTRY_LEN + ENTRY_EPOCH, epoch);
	chunk[in_chunk * ENTRY_LEN + ENTRY_SIZE] = (uint8_t)(size >> 8);
	chunk[in_chunk * ENTRY_LEN + ENTRY_SIZE + 1u] = (uint8_t)size;
	/* THE ENTRY, ITS PLACE IN EVERY LINE'S ORDER, THEN THE COUNT: a crash
	 * before the count leaves an entry the count does not reach, which the
	 * line, taken in again, writes over, and every line's order naming it
	 * twice, which a listing shows once. With the count before every line's
	 * order, as until sec 1987, a crash between left the line in its
	 * conversation and out of everyone's listing until a reindex: found
	 * among the recent entries, it was not taken in again. */
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk,
	                      (in_chunk + 1u) * ENTRY_LEN)
	       && all_append(m, device, seq) && save_number(m, "count", contact, n + 1u)
	       && line_mark(m, contact, direction, id, device, seq);
}
/* ---- a conversation in the order it was written, sec 725 ----------------- */

/* An entry put at place `i`: below the count, or at it for the slot past
 * the end. The chunk cache is let go. */
static int entry_put(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t i,
                     const uint8_t bytes[ENTRY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[CHUNK_BYTES];
	size_t k = (size_t)(i % FZN_MESSAGES_INDEX_CHUNK), len = 0;

	chunk_held.valid = 0;
	if (i / FZN_MESSAGES_INDEX_CHUNK > UINT32_MAX
	    || !index_row(m, "chunk", contact, (uint32_t)(i / FZN_MESSAGES_INDEX_CHUNK), row))
		return 0;
	if (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk),
	                    &len))
		len = 0;
	if (k * ENTRY_LEN > len)
		return 0;
	memcpy(chunk + k * ENTRY_LEN, bytes, ENTRY_LEN);
	if ((k + 1u) * ENTRY_LEN > len)
		len = (k + 1u) * ENTRY_LEN;
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, len);
}

/* `e` written at place `i`, whole. */
static int entry_write(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t i, const entry_t *e)
{
	uint8_t b[ENTRY_LEN];

	memcpy(b, e->device, FZN_PUBKEY_LEN);
	fzn_put_be64(b + ENTRY_SEQ, e->seq);
	b[ENTRY_DIRECTION] = (uint8_t)(e->direction | (e->let_go ? ENTRY_LET_GO : 0u));
	memcpy(b + ENTRY_ID, e->id, FZN_MESSAGE_ID_LEN);
	fzn_put_be32(b + ENTRY_EPOCH, e->epoch);
	b[ENTRY_SIZE] = (uint8_t)(e->size >> 8);
	b[ENTRY_SIZE + 1u] = (uint8_t)e->size;
	return entry_put(m, contact, i, b);
}

/* WHERE A LINE WRITTEN `at` GOES, its writer's stamp, ordered by (that stamp,
 * its direction, its id): what the line itself carries, so the same on
 * every host. 1 when it goes before the line `b`.
 *
 * NOT ITS RECORD'S, sec 744. That was (when the record was written, the
 * recording device's key, its sequence), and a contact's line is recorded
 * by whichever of the user's hosts it reached: two hosts that took the
 * same two lines in opposite orders each ordered them as they had filed
 * them, the other's copy of each kept once and not placed again.
 *
 * BUT FOR A STAMP FAR AHEAD, sec 2221 (`fzn_message_placed`), which says nothing of when
 * the line was written: then by the earliest record of it, `filed_sooner` putting it
 * back where a copy filed before the one held comes. */
uint64_t fzn_message_placed(uint64_t stime, uint64_t written_at)
{
	return stime > written_at && stime - written_at > FZN_MESSAGE_AHEAD_MAX_MS ? written_at : stime;
}

static uint64_t placed(const stored_t *s)
{
	return fzn_message_placed(s->stime, s->written_at);
}

static int written_before(uint64_t at, uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN],
                          const stored_t *b)
{
	const uint64_t b_at = placed(b);
	int c;

	if (at != b_at)
		return at < b_at;
	if (direction != b->direction)
		return direction < b->direction;
	c = memcmp(id, b->id, FZN_MESSAGE_ID_LEN);
	return c < 0;
}

/* WHETHER THE LINE AT PLACE `j` WAS WRITTEN AFTER the one being placed. A
 * place whose row will not read counts as written before, so the line goes
 * after it: a fault is not a reason to move every line above it. */
static int after_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t j,
                    uint64_t at, uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[STORED_MAX];
	entry_t e;
	stored_t s;

	return index_entry(m, contact, j, &e) && stored_load(m, e.device, e.seq, buf, &s)
	       && written_before(at, direction, id, &s);
}

/* THE FIRST ENTRY of the first `n`, which are in order, written after the line; `n` for none. */
static uint64_t place_for(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t n, uint64_t at,
                          uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint64_t lo = 0u, mid;

	if (n == 0u || !after_at(m, contact, n - 1u, at, direction, id))
		return n;
	for (n--; lo < n;) {
		mid = lo + (n - lo) / 2u;
		if (after_at(m, contact, mid, at, direction, id))
			n = mid;
		else
			lo = mid + 1u;
	}
	return lo;
}

/* EVERY ENTRY FROM `p` ON, ONE PLACE LATER, a chunk at a time from the end
 * down, each taking its predecessor's last entry in front. Each chunk is
 * saved once, so a shift costs a save a FZN_MESSAGES_INDEX_CHUNK entries
 * moved, where it loaded and saved a chunk an entry. A crash between two
 * saves leaves one entry in two neighbouring places, which a listing shows
 * once: what a chunk gives up is in the one above it already. */
static int shift_up(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p,
                    uint64_t n)
{
	static uint8_t chunk[CHUNK_BYTES], down[CHUNK_BYTES];
	uint8_t row[FZN_PUBKEY_LEN], below[FZN_PUBKEY_LEN];
	const uint64_t first = p / FZN_MESSAGES_INDEX_CHUNK, last = n / FZN_MESSAGES_INDEX_CHUNK;
	uint64_t c;
	size_t len, down_len, from, end;

	chunk_held.valid = 0;
	if (last > UINT32_MAX)
		return 0;
	for (c = last + 1u; c-- > first;) {
		/* This chunk's entries below the count, [0, end), and where the
		 * move starts in it. Every chunk below the last is full. */
		from = c == first ? (size_t)(p % FZN_MESSAGES_INDEX_CHUNK) : 0u;
		end = c == last ? (size_t)(n % FZN_MESSAGES_INDEX_CHUNK) : FZN_MESSAGES_INDEX_CHUNK;
		len = 0;
		if (!index_row(m, "chunk", contact, (uint32_t)c, row))
			return 0;
		if (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk),
		                    &len))
			len = 0;
		if (len < end * ENTRY_LEN)
			return 0;
		/* Up by one within the chunk; a full chunk's last went up with the
		 * chunk above, which took it in front. */
		memmove(chunk + (from + 1u) * ENTRY_LEN, chunk + from * ENTRY_LEN,
		        (end - from - (end == FZN_MESSAGES_INDEX_CHUNK ? 1u : 0u)) * ENTRY_LEN);
		if (c == last && len < (end + 1u) * ENTRY_LEN)
			len = (end + 1u) * ENTRY_LEN;
		if (c > first) {
			down_len = 0;
			if (!index_row(m, "chunk", contact, (uint32_t)(c - 1u), below)
			    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, below, down,
			                       sizeof(down), &down_len)
			    || down_len < CHUNK_BYTES)
				return 0;
			memcpy(chunk, down + (FZN_MESSAGES_INDEX_CHUNK - 1u) * ENTRY_LEN, ENTRY_LEN);
		}
		if (!m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, len))
			return 0;
	}
	return 1;
}

/* WHETHER THE LAST OF `n` ENTRIES is a line stamped far ahead that may stand by its stamp. */
static int ahead_last(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t n)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	entry_t e;

	return n > 0u && load_number(m, "aheadv", NOBODY) != 1u && index_entry(m, contact, n - 1u, &e)
	       && stored_load(m, e.device, e.seq, buf, &s) && placed(&s) != s.stime;
}

/* A LINE PUT IN ITS WRITTEN PLACE, sec 725, the holder's decision: every
 * host orders a conversation by when each line was written, its writer's
 * stamp, ties by its direction and id (`written_before`), so a read mark
 * -- which names a line -- means the same everywhere. Each store learned lines in its own
 * order, and two lines sent 13 ms apart were filed either way round, so
 * "read through X" read everything on one host and almost nothing on
 * another.
 *
 * HOWEVER FAR BACK, sec 1987. The place was looked for over the
 * conversation's last 64 only, and a line written before all of those was
 * appended, newest, for good. A backlog comes a sender at a time, so every
 * line past a sender's 64th was out of place, and a read mark then meant
 * another line on each host. Now the place is found by halving, over the
 * whole index, which is in written order: a row loaded a halving, and the
 * newest first, so a line written last -- the usual one -- costs one. The
 * conversation's entries from there move up a chunk at a time
 * (`shift_up`), and nothing else moves: every line's order names lines,
 * not places. */
static int index_append(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                        const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint64_t at,
                        uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch,
                        size_t size)
{
	uint64_t n = count_of(m, contact), p;
	entry_t e;

	/* ITS PLACE: the first entry written after it. In a store from before sec
	 * 2221 the rest are put in order first, but for a line after a last one
	 * that is in its place. */
	p = place_for(m, contact, n, at, direction, id);
	if (p != n || ahead_last(m, contact, n)) {
		if (!ahead_settle(m))
			return 0;
		n = count_of(m, contact);
		p = place_for(m, contact, n, at, direction, id);
	}
	if (p == n)
		return index_at_end(m, contact, device, seq, direction, id, epoch, size);
	memset(&e, 0, sizeof(e));
	memcpy(e.device, device, FZN_PUBKEY_LEN);
	e.seq = seq;
	e.direction = direction;
	memcpy(e.id, id, FZN_MESSAGE_ID_LEN);
	e.epoch = epoch;
	e.size = (uint16_t)size;
	return index_insert(m, contact, p, n, &e, 1) && line_mark(m, contact, direction, id, device, seq);
}

/* `e` PUT IN AT PLACE `p` of `n`, all from there one place later; `fresh` for a line in no
 * order yet, put in every line's too. */
static int index_insert(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p, uint64_t n,
                        const entry_t *e, int fresh)
{
	int was_clean;
	entry_t last;

	/* THE LAST ENTRY ONCE MORE past the end, then the count, then the shift, then the
	 * line in its place. A crash part way leaves an entry twice, the two side by side, which
	 * a listing shows once and the next reindex sets right, and loses nothing. With the
	 * shift before the count, until sec 2184, a cut between them left the last entry past
	 * the count, and the line put in again wrote over it: listed nowhere for good.
	 *
	 * THE COUNT BEFORE THE LINE, sec 746. With the line put first, a crash
	 * before the count left the entry at `p` -- moved, but its new place
	 * past the count -- written over, and that line was listed nowhere:
	 * its mark says it is kept, so a retry does not index it again. Found by
	 * live_faults' phase o once its in line, stamped earlier, was put in
	 * its place rather than appended (sec 744).
	 *
	 * NOT CLEAN WHILE IT MOVES, sec 790: a crash part way leaves the doubled
	 * entry until a reindex, so a page no longer reads an offset as a
	 * place. Said before the first entry moves, and said again once the
	 * line is in, where it was clean before: a whole shift doubles nothing. */
	was_clean = load_number(m, "clean", contact) != 0u;
	/* A READING OF EVERY LINE'S OLD ORDER finished first, sec 2022: its
	 * entries name places, which the shift moves. */
	if (!all_settle(m) || (was_clean && !save_number(m, "clean", contact, 0u)))
		return 0;
	walk_shifted(m, contact, p);
	if (!passed_shift(m, contact, p, n) || !index_entry(m, contact, n - 1u, &last) || !entry_write(m, contact, n, &last)
	    || !save_number(m, "count", contact, n + 1u) || !shift_up(m, contact, p, n)
	    || (fresh && !all_append(m, e->device, e->seq)))
		return 0;
	/* PUT IN BELOW THE FLOOR, it may be owed: the floor comes down to it. And
	 * below the one a clear left, sec 2159: it is not among the cleared. */
	if ((load_number(m, "owed", contact) > p && !save_number(m, "owed", contact, p))
	    || !cleared_floor_lower(m, contact, p) || !fading_floor_lower(m, contact, p))
		return 0;
	return entry_write(m, contact, p, e) && (!was_clean || save_number(m, "clean", contact, 1u));
}

static int same_line(const entry_t *a, const entry_t *b)
{
	return a->direction == b->direction && memcmp(a->id, b->id, FZN_MESSAGE_ID_LEN) == 0;
}

/* THE LINE AT PLACE `q` PUT WHERE ONE WRITTEN `at` GOES, sec 2221, which is before it: in at its
 * place, and then the entry it had made the one before it again, two side by side, which a
 * listing shows once, as after a crash. In that order, so that a cut leaves the line in both
 * places and the next to ask finds it at the lower and does the rest. 1 also where it is there. */
static int entry_back(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t q, uint64_t at)
{
	uint64_t p;
	entry_t e, there;

	if (!index_entry(m, contact, q, &e))
		return 0;
	p = place_for(m, contact, q, at, e.direction, e.id);
	near_end();
	if (p == q)
		return 1;
	/* THERE ALREADY, by a cut: at `p` while its row says what it did, and just before once not. */
	if (!(index_entry(m, contact, p, &there) && same_line(&there, &e))
	    && !(p > 0u && index_entry(m, contact, p - 1u, &there) && same_line(&there, &e))) {
		if (!index_insert(m, contact, p, count_of(m, contact), &e, 0))
			return 0;
		q++;
	}
	return save_number(m, "clean", contact, 0u) && index_entry(m, contact, q - 1u, &there)
	       && entry_write(m, contact, q, &there);
}

/* A COPY OF A LINE STAMPED FAR AHEAD, filed at `written_at` by another of this user's hosts: the
 * line held stands where the first of them filed it, so on each host in the same place
 * whichever copy came first. Its row last, so that a cut has it asked again. */
static int filed_sooner(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                        const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t written_at)
{
	static uint8_t buf[STORED_MAX];
	uint64_t place;
	stored_t s;
	known_t k;
	entry_t e;

	if (!known_load(m, contact, direction, id, &k) || k.what != LINE_KEPT)
		return 1;
	if (!k.seq) {
		if (!entry_find(m, contact, direction, id, &place, &e))
			return 1;
		memcpy(k.device, e.device, FZN_PUBKEY_LEN);
		k.seq = e.seq;
	}
	if (!stored_load(m, k.device, k.seq, buf, &s) || written_at >= s.written_at
	    || fzn_message_placed(s.stime, written_at) == s.stime)
		return 1;
	if (!ahead_settle(m))
		return 0;
	if (entry_find(m, contact, direction, id, &place, &e) && !entry_back(m, contact, place, written_at))
		return 0;
	s.written_at = written_at;
	return stored_save(m, &s);
}

/* EVERY LINE HELD LOOKED AT ONCE, sec 2221, `lines` of them a call, in a store from before it: one
 * stamped far ahead stood by its stamp, and is put where it was filed. From the oldest up,
 * so that those before it are in order. By its own row's time: where another host filed it
 * first, the record that says so may be long gone, and the two may then differ about
 * where that one line stands. `*left` 0 once done, else 1. */
static int ahead_step(const fzn_messages_t *m, size_t lines, uint64_t *left)
{
	static uint8_t buf[STORED_MAX];
	static struct {
		const fzn_persist_ops_t *store;
		uint64_t conv, at;
	} where;
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t n_conv;
	stored_t s;
	entry_t e;

	*left = 0u;
	if (load_number(m, "aheadv", NOBODY) == 1u)
		return 1;
	if (where.store != m->store) {
		memset(&where, 0, sizeof(where));
		where.store = m->store;
	}
	n_conv = load_number(m, "convs", NOBODY);
	for (; where.conv < n_conv; where.conv++, where.at = 0u) {
		if (!conversation_at(m, where.conv, contact)) {
			if (row_failed)
				return 0;
			continue;
		}
		for (; where.at < count_of(m, contact); where.at++) {
			if (!lines--) {
				*left = 1u;
				return 1;
			}
			if (index_entry(m, contact, where.at, &e) && stored_load(m, e.device, e.seq, buf, &s)
			    && placed(&s) != s.stime && !entry_back(m, contact, where.at, placed(&s)))
				return 0;
		}
	}
	where.store = NULL;
	return save_number(m, "aheadv", NOBODY, 1u);
}

/* WHAT IS LEFT OF IT, in one go: before a line is put in among the others. */
static int ahead_settle(const fzn_messages_t *m)
{
	uint64_t left = 0;

	return load_number(m, "aheadv", NOBODY) == 1u || (all_settle(m) && ahead_step(m, SIZE_MAX, &left));
}

/* THE PLACES KNOWN TO LACK A KEY, sec 2184: told by a walk of the conversation, which was
 * made at every absorb for as long as nobody had the key -- ten thousand rows read, each
 * time, for one line. A key that comes to the place, and a row that lets go of what it
 * held, has it asked again. */
static struct {
	const fzn_persist_ops_t *store;
	uint64_t *at;
	size_t n, room;
} lacks;

static uint64_t lacks_sum(const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN])
{
	uint64_t h = 14695981039346656037u ^ epoch;
	size_t i;

	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		h = (h ^ contact[i]) * 1099511628211u;
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		h = (h ^ device[i]) * 1099511628211u;
	return h;
}

static int lacks_is(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                    const uint8_t device[FZN_PUBKEY_LEN])
{
	const uint64_t h = lacks_sum(contact, epoch, device);
	size_t i;

	if (lacks.store != m->store)
		lacks.n = 0;
	for (i = 0; i < lacks.n; i++)
		if (lacks.at[i] == h)
			return 1;
	return 0;
}

static void lacks_add(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                      const uint8_t device[FZN_PUBKEY_LEN])
{
	if (lacks_is(m, contact, epoch, device))
		return;
	if (lacks.n == lacks.room) {
		const size_t want = lacks.room ? 2u * lacks.room : 32u;
		uint64_t *more = realloc(lacks.at, want * sizeof(*more));

		if (!more)
			return; /* asked by a walk again */
		lacks.at = more;
		lacks.room = want;
	}
	lacks.store = m->store;
	lacks.at[lacks.n++] = lacks_sum(contact, epoch, device);
}

static void lacks_drop(const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN])
{
	const uint64_t h = lacks_sum(contact, epoch, device);
	size_t i;

	for (i = 0; i < lacks.n; i++)
		if (lacks.at[i] == h)
			lacks.at[i--] = lacks.at[--lacks.n];
}

/* OPEN THE ROWS WAITING FOR A KEY: `contact`'s lines of `epoch` that
 * `device` wrote and that are kept sealed, now `device`'s key is here. The
 * conversation's index is walked, as rarely as keys arrive. `sealed`, where asked for,
 * is told how many stay so, another key's. */
static int open_waiting(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                        uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN], size_t *sealed)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	entry_t e;
	uint64_t i;

	/* WORDS KEPT APART are of no month, and in no conversation's index. */
	if (epoch == FZN_MESSAGE_SLIP_EPOCH)
		return slip_open_waiting(m, contact, device, sealed);
	for (i = count_of(m, contact); i > 0u; i--) {
		/* A ROW DAMAGED is passed by, sec 2440: the lines past it open with the
		 * key that came, and were left sealed for good. */
		if (!index_entry(m, contact, i - 1u, &e)) {
			if (row_failed)
				return 0;
			continue;
		}
		if (e.epoch != epoch || memcmp(e.device, device, FZN_PUBKEY_LEN) != 0
		    || !stored_load(m, e.device, e.seq, buf, &s) || s.opened || s.held == 0u)
			continue;
		if (!stored_keep(m, &s))
			return 0;
		if (sealed)
			*sealed += !s.opened;
	}
	return 1;
}

/* `e`'s head, from its line's last record: no text and no parts, as a
 * trimmed month's line is kept. 1 when made, or when there is nothing to
 * make it from -- a journal that no longer holds the record. */
static int head_again(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const entry_t *e)
{
	static uint8_t rbuf[FZN_RECORD_MAX_LEN];
	fzn_message_part_t p;
	fzn_record_t rec;
	stored_t s;

	if (!record_at(m, e->device, e->seq, rbuf, sizeof(rbuf), &rec)
	    || fzn_record_kind(rec) != FZN_MESSAGE_LINE_KIND
	    || !fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p)
	    || p.part + 1u != p.parts || p.direction != e->direction
	    || memcmp(p.id, e->id, FZN_MESSAGE_ID_LEN) != 0)
		return 1;
	memset(&s, 0, sizeof(s));
	memcpy(s.contact, contact, FZN_PUBKEY_LEN);
	memcpy(s.device, e->device, FZN_PUBKEY_LEN);
	s.seq = e->seq;
	s.written_at = fzn_record_issued_at(rec);
	s.stime = p.stime;
	s.direction = p.direction;
	memcpy(s.id, p.id, FZN_MESSAGE_ID_LEN);
	s.epoch = p.epoch;
	s.parts = p.parts;
	return stored_save(m, &s);
}

/* A ROW SAVED WITH LESS IN IT THAN IT HELD: removed, then saved. A removal is what
 * erases a row's history from an operation journal (sec 523), where a rewrite would
 * leave the text it held. */
static int stored_again(const fzn_messages_t *m, const stored_t *s)
{
	uint8_t row[FZN_PUBKEY_LEN];

	lacks.n = 0;
	return line_row(m, s->device, s->seq, row)
	       && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_LINE, row))
	       && stored_save(m, s);
}

/* LET GO OF A MONTH'S TEXT: each of `contact`'s rows of `epoch` keeps its
 * head and holds neither text nor sealed parts (`stored_again`). */
static int let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	entry_t e;
	uint64_t i;

	for (i = count_of(m, contact); i > 0u; i--) {
		if (!index_entry(m, contact, i - 1u, &e)) {
			if (row_failed)
				return 0;
			continue;
		}
		if (e.epoch != epoch)
			continue;
		/* A HEAD LOST TO A CUT between the removal below and its save, sec
		 * 746: made again from its record, as a trimmed month's line is
		 * kept. The entry stood with no row, and a listing skips one. */
		if (!stored_load(m, e.device, e.seq, buf, &s)) {
			if (!head_again(m, contact, &e))
				return 0;
			continue;
		}
		if (!s.opened && s.held == 0u)
			continue;
		s.opened = 0u;
		s.text_len = 0;
		s.held = 0u;
		if (!hear_forget(m, contact, e.direction, e.id) || !stored_again(m, &s))
			return 0;
	}
	return 1;
}

/* WHERE THE LAST LINE LOOKED FOR WAS: a stream taken back, or coming again, asks for one
 * beside it, and then for the one beside that. */
static struct {
	const fzn_persist_ops_t *store;
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t place;
} near;

static void near_end(void)
{
	near.store = NULL;
}

static int entry_near(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t n, uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *place, entry_t *e)
{
	uint64_t i = near.place > 2u ? near.place - 2u : 0u;
	const uint64_t end = near.place + 3u < n ? near.place + 3u : n;
	int found = 0;
	entry_t one;

	if (near.store != m->store || memcmp(near.contact, contact, FZN_PUBKEY_LEN) != 0)
		return 0;
	/* THE NEWEST OF THEM where a crash doubled one, the two side by side. */
	for (; i < end || (found && i < n); i++) {
		if (index_entry(m, contact, i, &one) && one.direction == direction
		    && memcmp(one.id, id, FZN_MESSAGE_ID_LEN) == 0) {
			*e = one;
			*place = near.place = i;
			found = 1;
		} else if (found) {
			break;
		}
	}
	return found;
}

/* A LINE'S PLACE IN ITS CONVERSATION'S INDEX, by its id, sec 2170: 1 with its place and
 * its entry -- the newest of them, where a crash doubled one -- or 0 where it has none.
 *
 * BY ITS MARK, which names its row, and its row its stamp, in whose order the index is:
 * the place is found by halving, some twenty rows at a hundred thousand lines, where
 * the index was walked from its newest. A mark that names no row, from before, or one
 * the order does not bear out, is walked for as ever, and then names it. */
static int entry_find(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *place, entry_t *e)
{
	static uint8_t buf[STORED_MAX];
	const uint64_t n = count_of(m, contact);
	uint64_t lo = 0, hi = n, mid;
	stored_t s, at;
	known_t k;

	if (!known_load(m, contact, direction, id, &k)) {
		if (load_number(m, "lineids", NOBODY) == 1u)
			return 0;
	} else if (entry_near(m, contact, n, direction, id, place, e)) {
		return 1;
	} else if (k.seq && stored_load(m, k.device, k.seq, buf, &s)) {
		while (lo < hi) {
			mid = lo + (hi - lo) / 2u;
			/* A ROW THAT WILL NOT READ counts as before, as `after_at` has it. */
			if (!index_entry(m, contact, mid, e) || !stored_load(m, e->device, e->seq, buf, &at)
			    || !written_before(placed(&s), direction, id, &at))
				lo = mid + 1u;
			else
				hi = mid;
		}
		/* THE ONE BEFORE the first written after it. */
		if (lo && index_entry(m, contact, lo - 1u, e) && e->direction == direction
		    && memcmp(e->id, id, FZN_MESSAGE_ID_LEN) == 0) {
			*place = near.place = lo - 1u;
			near.store = m->store;
			memcpy(near.contact, contact, FZN_PUBKEY_LEN);
			return 1;
		}
	}
	for (lo = n; lo > 0u; lo--)
		if (index_entry(m, contact, lo - 1u, e) && e->direction == direction
		    && memcmp(e->id, id, FZN_MESSAGE_ID_LEN) == 0) {
			*place = lo - 1u;
			if (k.what && !k.seq) {
				memcpy(k.device, e->device, FZN_PUBKEY_LEN);
				k.seq = e->seq;
				(void)known_save(m, contact, direction, id, &k);
			}
			return 1;
		}
	return 0;
}

int fzn_messages_line_stime(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                            uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *stime)
{
	static uint8_t buf[STORED_MAX];
	uint64_t place;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !id || !stime || !entry_find(m, contact, direction, id, &place, &e)
	    || !stored_load(m, e.device, e.seq, buf, &s))
		return 0;
	*stime = s.stime;
	return 1;
}

/* AN UNSEND, which is never listed or counted as a line, sec 1284: told
 * from the index by its length -- every one is FZN_MESSAGE_UNSEND_LEN
 * bytes -- and only then read to be sure. */
static int hidden(const fzn_messages_t *m, const entry_t *e)
{
	static uint8_t buf[STORED_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	stored_t s;

	return e->size == FZN_MESSAGE_UNSEND_LEN && stored_load(m, e->device, e->seq, buf, &s) && s.opened
	       && fzn_message_unsend_parse((const char *)s.text, s.text_len, id);
}

static int in_window(uint64_t line, uint64_t unsend)
{
	return unsend >= line && unsend - line <= FZN_MESSAGE_UNSEND_WINDOW_MS;
}

int fzn_messages_unsend_of(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                           const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t by[FZN_MESSAGE_ID_LEN],
                           uint8_t line[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[STORED_MAX];
	uint64_t place, n, stime, other = 0;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !id || !by || !line || !entry_find(m, contact, FZN_MESSAGE_IN, id, &place, &e)
	    || !stored_load(m, e.device, e.seq, buf, &s))
		return 0;
	stime = s.stime;
	if (s.opened && fzn_message_unsend_parse((const char *)s.text, s.text_len, line)) {
		memcpy(by, id, FZN_MESSAGE_ID_LEN);
		return fzn_messages_line_stime(m, contact, FZN_MESSAGE_IN, line, &other) && in_window(other, stime);
	}
	/* A LINE: what names it stands after it, as both are placed by their writer's time. The
	 * usual one is the newest, with nothing after it. */
	n = count_of(m, contact);
	for (place++; place < n; place++) {
		const int may = index_entry(m, contact, place, &e) && e.size == FZN_MESSAGE_UNSEND_LEN && e.direction == FZN_MESSAGE_IN;

		/* A ROW READ where it may be one, and each so often to see that the hour is over. */
		if ((!may && place % FZN_MESSAGES_INDEX_CHUNK) || !stored_load(m, e.device, e.seq, buf, &s))
			continue;
		if (may && s.opened && fzn_message_unsend_parse((const char *)s.text, s.text_len, line)
		    && !memcmp(line, id, FZN_MESSAGE_ID_LEN) && in_window(stime, s.stime)) {
			memcpy(by, s.id, FZN_MESSAGE_ID_LEN);
			return 1;
		}
		if (placed(&s) > stime && !in_window(stime, placed(&s)))
			break;
	}
	return 0;
}

/* ONE LINE'S TEXT LET GO, sec 1284, as a trimmed month's is: its row a head
 * alone, listed as a shell. A line not kept here is nothing to let go. */
static int let_go_one(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[STORED_MAX];
	uint64_t place;
	stored_t s;
	entry_t e;

	if (!entry_find(m, contact, direction, id, &place, &e) || !stored_load(m, e.device, e.seq, buf, &s)
	    || (!s.opened && s.held == 0u))
		return 1;
	/* THE FILE THIS USER SENT BY IT, if it did, goes with it (sec 2158); one
	 * that cannot go now stays, held until its month goes. NOT ONE THAT CAME:
	 * its sender takes back their words, and nothing this user has. */
	if (m->on_let_go && direction == FZN_MESSAGE_OUT && s.opened && s.text_len)
		(void)m->on_let_go(m->on_let_go_ctx, contact, direction, id, s.epoch, s.text, s.text_len);
	s.opened = 0u;
	s.text_len = 0;
	s.held = 0u;
	return stored_again(m, &s);
}

/* ---- an edit of a line taken back, sec 2080 ------------------------------ */

static int edit_gone(const stored_t *s)
{
	return s->opened && s->text_len == EDIT_GONE_LEN
	       && memcmp(s->text, FZN_MESSAGE_EDIT_SCHEME, sizeof(FZN_MESSAGE_EDIT_SCHEME) - 1u) == 0;
}

/* The line an edit names, its words still kept: 1 with `named`, or 0. */
static int edit_of(const stored_t *s, uint8_t named[FZN_MESSAGE_ID_LEN])
{
	size_t at = 0;

	return s->opened && s->text && fzn_message_edit_parse((const char *)s->text, s->text_len, named, &at);
}

/* AN EDIT'S WORDS LET GO: its row saved with its head alone, its old bytes erased
 * from an operation journal as any line's let go are (sec 2170). */
static int edit_let_go(const fzn_messages_t *m, stored_t *s)
{
	uint8_t head[EDIT_GONE_LEN];
	int ok;

	memcpy(head, s->text, EDIT_GONE_LEN);
	s->text = head;
	s->text_len = EDIT_GONE_LEN;
	ok = stored_again(m, s);
	s->text = NULL;
	s->text_len = 0;
	return ok;
}

/* THE LINE (`direction`, `named`) IN `contact`'S INDEX, by its own id or --
 * a line of this user's in a group -- by the id the others name it by
 * (`shared_id`, sec 1285): 1 with its place, its own id, and its shared id
 * where it has one. By its own id at once (`entry_find`); by a shared one,
 * walked from the newest: a line is taken back within the hour and changed
 * within the day. */
static int line_named(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t named[FZN_MESSAGE_ID_LEN], uint64_t *place, uint8_t own[FZN_MESSAGE_ID_LEN],
                      uint8_t shared[FZN_MESSAGE_ID_LEN], int *has_shared)
{
	int shares = direction == FZN_MESSAGE_OUT && m->shared_id != NULL;
	uint8_t h[FZN_MESSAGE_ID_LEN];
	entry_t e;
	uint64_t i;

	*has_shared = 0;
	if (!entry_find(m, contact, direction, named, place, &e)) {
		/* ONE TO ONE, no line has another id: asked once. */
		for (i = shares ? count_of(m, contact) : 0u; i > 0u; i--) {
			if (!index_entry(m, contact, i - 1u, &e) || e.direction != direction)
				continue;
			if (!m->shared_id(m->shared_id_ctx, contact, e.device, e.id, h))
				return 0;
			if (memcmp(h, named, FZN_MESSAGE_ID_LEN) == 0)
				break;
		}
		if (i == 0u)
			return 0;
		*place = i - 1u;
	}
	memcpy(own, e.id, FZN_MESSAGE_ID_LEN);
	*has_shared = shares && m->shared_id(m->shared_id_ctx, contact, e.device, e.id, shared);
	return 1;
}

static int edit_of_unsent(const fzn_messages_t *m, const stored_t *s)
{
	uint8_t named[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN], shared[FZN_MESSAGE_ID_LEN];
	uint64_t place = 0;
	int has_shared = 0;
	entry_t e;

	if (!edit_of(s, named))
		return 0;
	if (fzn_messages_state(m, s->contact, s->direction, named) == FZN_MESSAGE_UNSENT)
		return 1;
	/* OR OF ONE THIS USER LET GO, sec 2158, or cleared: its new words go the
	 * way of its first. Or of one going now, its time being up, sec 2160: its
	 * edits were looked for already. `any_let_go` is said as its pass begins. */
	if (let_go_marked(m, s->contact, s->direction, named))
		return 1;
	if (any_let_go(m, s->contact)
	    && line_named(m, s->contact, s->direction, named, &place, own, shared, &has_shared)
	    && index_entry(m, s->contact, place, &e)
	    && (entry_let_go(m, s->contact, &e) || fading_now(m, s->contact, s->direction, own)))
		return 1;
	/* THIS USER'S OWN, IN A GROUP: named by the shared id, kept by its own. */
	return s->direction == FZN_MESSAGE_OUT && m->shared_id
	       && m->shared_id(m->shared_id_ctx, s->contact, m->issuer, named, shared)
	       && line_named(m, s->contact, FZN_MESSAGE_OUT, named, &place, own, shared, &has_shared)
	       && fzn_messages_state(m, s->contact, FZN_MESSAGE_OUT, own) == FZN_MESSAGE_UNSENT;
}

/* EVERY EDIT OF THE LINE (`direction`, `named`) LET GO, sec 2080: the line
 * is taken back, and its new words with it -- those of its writer, the
 * edits in its own direction; this user's edit of a contact's line was
 * never honoured and is not its writer's to take. In a group every
 * member's lines come in, so another member's edit of it goes too, which
 * no client ever showed. Walked from the newest down to the line, and past
 * it only over lines stamped as it was; where the line is not kept here
 * yet, the whole conversation. */
static int let_go_edits(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                        const uint8_t named[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[STORED_MAX];
	uint8_t own[FZN_MESSAGE_ID_LEN], shared[FZN_MESSAGE_ID_LEN], names[FZN_MESSAGE_ID_LEN];
	uint64_t place = 0, stime = 0, i;
	int has_shared = 0, held;
	stored_t s;
	entry_t e;

	held = line_named(m, contact, direction, named, &place, own, shared, &has_shared);
	if (!held)
		memcpy(own, named, FZN_MESSAGE_ID_LEN);
	else if (index_entry(m, contact, place, &e) && stored_load(m, e.device, e.seq, buf, &s))
		stime = placed(&s);
	for (i = count_of(m, contact); i > 0u; i--) {
		int below = held && i - 1u < place;

		if ((held && i - 1u == place) || !index_entry(m, contact, i - 1u, &e)
		    || (!below && e.direction != direction) || !stored_load(m, e.device, e.seq, buf, &s))
			continue;
		if (below && placed(&s) < stime)
			break;
		if (s.direction == direction && edit_of(&s, names)
		    && (memcmp(names, own, FZN_MESSAGE_ID_LEN) == 0
		        || (has_shared && memcmp(names, shared, FZN_MESSAGE_ID_LEN) == 0))
		    && !edit_let_go(m, &s))
			return 0;
	}
	return 1;
}

/* EDITS OF LINES TAKEN BACK BEFORE sec 2080, let go once: each line taken
 * back is found by the unsend kept after it, told from the index by its
 * length, and an unsend not honoured here names a line still kept, whose
 * edits stay. */
static fzn_messages_err_t mend_unsent_edits(const fzn_messages_t *m)
{
	static uint8_t buf[STORED_MAX];
	uint8_t contact[FZN_PUBKEY_LEN], named[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN],
	        shared[FZN_MESSAGE_ID_LEN];
	uint64_t n_conv, c, i, place = 0;
	int has_shared = 0;
	stored_t s;
	entry_t e;

	if (load_number(m, "uedits", NOBODY) == 1u)
		return FZN_MESSAGES_OK;
	n_conv = load_number(m, "convs", NOBODY);
	for (c = 0; c < n_conv; c++) {
		if (!conversation_at(m, c, contact)) {
			if (row_failed)
				return FZN_MESSAGES_ERR_BACKEND;
			continue;
		}
		for (i = count_of(m, contact); i > 0u; i--) {
			if (!index_entry(m, contact, i - 1u, &e) || e.size != FZN_MESSAGE_UNSEND_LEN
			    || !stored_load(m, e.device, e.seq, buf, &s) || !s.opened
			    || !fzn_message_unsend_parse((const char *)s.text, s.text_len, named)
			    || !line_named(m, contact, e.direction, named, &place, own, shared, &has_shared)
			    || fzn_messages_state(m, contact, e.direction, own) != FZN_MESSAGE_UNSENT)
				continue;
			if (!let_go_edits(m, contact, e.direction, named))
				return FZN_MESSAGES_ERR_BACKEND;
		}
	}
	return save_number(m, "uedits", NOBODY, 1u) ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
}

/* ---- this user's lines still to settle, kept apart, sec 1989 ------------- */

/* THE LINES STILL TO SETTLE: every line this user sent whose state is not
 * SETTLED -- none yet, delivered, handed over, given up, taken back -- in a
 * set of their own, so that what is owed is read from them alone. It was
 * read from every line kept, which took seconds at 4000 lines and was
 * refused past the newest 4096, no other request answered meanwhile
 * (fuzzypickles, 2026-12-24). An entry names the line and the row that
 * keeps it; entries are chunked, and beside each line
 * its place in the set is kept, so a line that settles is taken out by
 * moving the last entry into its place. A conversation's lines are not
 * told apart here: a group's line, which never settles, is taken out by
 * the caller that knows it for one (`fzn_messages_unsettled`). */
#define OWED_DEVICE FZN_PUBKEY_LEN
#define OWED_SEQ (OWED_DEVICE + FZN_PUBKEY_LEN)
#define OWED_ID (OWED_SEQ + 8u)
#define OWED_ENTRY_LEN (OWED_ID + FZN_MESSAGE_ID_LEN)
/* Eight entries a chunk, 704 bytes: an index's chunk is 1008. */
#define OWED_CHUNK 8u
#define OWED_CHUNK_BYTES (OWED_CHUNK * OWED_ENTRY_LEN)

/* A line's place in the set: its row, keyed by its conversation and id. */
static int owed_place_row(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                          const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.owedid";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_PUBKEY_LEN + FZN_MESSAGE_ID_LEN];
	uint8_t key[FZN_PUBKEY_LEN];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, contact, FZN_PUBKEY_LEN);
	memcpy(in + at + FZN_PUBKEY_LEN, id, FZN_MESSAGE_ID_LEN);
	return m->hash->hash(m->hash->ctx, key, sizeof(key), in, sizeof(in))
	       && index_row(m, "owedid", key, 0u, row);
}

/* Entry `p` of the set, read and put. */
static int owed_entry(const fzn_messages_t *m, uint64_t p, uint8_t e[OWED_ENTRY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[OWED_CHUNK_BYTES];
	size_t k = (size_t)(p % OWED_CHUNK), len = 0;

	if (p / OWED_CHUNK > UINT32_MAX
	    || !index_row(m, "owedchnk", NOBODY, (uint32_t)(p / OWED_CHUNK), row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk), &len)
	    || (k + 1u) * OWED_ENTRY_LEN > len)
		return 0;
	memcpy(e, chunk + k * OWED_ENTRY_LEN, OWED_ENTRY_LEN);
	return 1;
}

static int owed_entry_put(const fzn_messages_t *m, uint64_t p, const uint8_t e[OWED_ENTRY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[OWED_CHUNK_BYTES];
	size_t k = (size_t)(p % OWED_CHUNK), len = 0;

	if (p / OWED_CHUNK > UINT32_MAX
	    || !index_row(m, "owedchnk", NOBODY, (uint32_t)(p / OWED_CHUNK), row))
		return 0;
	/* THE CHUNK AS HELD, the entries past it kept -- a slot let go is
	 * written over in the middle -- and at least the entries before it, as
	 * an index's chunk is (sec 733). */
	if (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk), &len))
		len = 0;
	if (len < k * OWED_ENTRY_LEN)
		return 0;
	memcpy(chunk + k * OWED_ENTRY_LEN, e, OWED_ENTRY_LEN);
	if ((k + 1u) * OWED_ENTRY_LEN > len)
		len = (k + 1u) * OWED_ENTRY_LEN;
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, len);
}

/* THE PLACE `contact`'s line `id` HOLDS: 1 with it in `*p` only where the
 * place is below the count and its entry names that line -- a crash
 * between an entry and its place leaves a place naming another line,
 * which is no place. */
static int owed_place(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t *p)
{
	uint8_t row[FZN_PUBKEY_LEN], b[8], e[OWED_ENTRY_LEN];
	size_t len = 0;

	if (!owed_place_row(m, contact, id, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	    || len != sizeof(b))
		return 0;
	*p = fzn_get_be64(b);
	return *p < load_number(m, "owedn", NOBODY) && owed_entry(m, *p, e)
	       && memcmp(e, contact, FZN_PUBKEY_LEN) == 0 && memcmp(e + OWED_ID, id, FZN_MESSAGE_ID_LEN) == 0;
}

static int owed_place_save(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                           const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t p)
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];

	fzn_put_be64(b, p);
	return owed_place_row(m, contact, id, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b));
}

/* PUT IN, once: the entry, then the count, then its place. A crash before
 * the count leaves an entry the next one writes over; before its place, an
 * entry twice when the line is put in again, which a read of the set
 * drops, its place naming the other (`fzn_messages_unsettled`). */
static int owed_add(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                    const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                    const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t e[OWED_ENTRY_LEN];
	uint64_t n, p;

	if (owed_place(m, contact, id, &p))
		return 1;
	n = load_number(m, "owedn", NOBODY);
	memcpy(e, contact, FZN_PUBKEY_LEN);
	memcpy(e + OWED_DEVICE, device, FZN_PUBKEY_LEN);
	fzn_put_be64(e + OWED_SEQ, seq);
	memcpy(e + OWED_ID, id, FZN_MESSAGE_ID_LEN);
	return owed_entry_put(m, n, e) && save_number(m, "owedn", NOBODY, n + 1u)
	       && owed_place_save(m, contact, id, n);
}

/* SLOT `p` LET GO: the last entry moved into it, and the moved line's place
 * with it where that place was the last. */
static int owed_drop(const fzn_messages_t *m, uint64_t p)
{
	uint8_t e[OWED_ENTRY_LEN], b[8], row[FZN_PUBKEY_LEN];
	uint64_t n = load_number(m, "owedn", NOBODY), last;
	size_t len = 0;

	if (p >= n)
		return 1;
	last = n - 1u;
	if (p != last) {
		if (!owed_entry(m, last, e) || !owed_entry_put(m, p, e) || !owed_place_row(m, e, e + OWED_ID, row))
			return 0;
		if (m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
		    && len == sizeof(b) && fzn_get_be64(b) == last && !owed_place_save(m, e, e + OWED_ID, p))
			return 0;
	}
	return save_number(m, "owedn", NOBODY, last);
}

/* TAKEN OUT: its slot let go, then its place. */
static int owed_take(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	uint64_t p;

	if (!owed_place(m, contact, id, &p))
		return 1;
	return owed_drop(m, p) && owed_place_row(m, contact, id, row)
	       && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row));
}

/* OWED AGAIN after it settled: put back, found in its conversation's index
 * (`entry_find`). A line not kept yet is put in when it is. */
static int owed_again(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint64_t place;
	entry_t e;

	return !entry_find(m, contact, FZN_MESSAGE_OUT, id, &place, &e) || owed_add(m, contact, e.device, e.seq, id);
}

/* THE SET STANDS FOR EVERY LINE once "owedv" is 1: from a store's first
 * line, or once a store from before the set has been walked for it. */
static int owed_built(const fzn_messages_t *m)
{
	return load_number(m, "owedv", NOBODY) == 1u;
}

/* ---- a line whose number another record took, sec 2184 -------------------- */

/* A DEVICE PUT BACK FROM A BACKUP writes under numbers it had used before, and once
 * it is mended (`node/mend.h`) those are the lines of before again: so one number is
 * two lines, and a line's row is kept by its number. The one there goes to a place no
 * record can have, past all of these, whatever then takes the number. */
#define ROW_MOVED (UINT64_C(1) << 63)

static int all_put(const fzn_messages_t *m, uint64_t k, uint64_t to)
{
	const uint32_t c = (uint32_t)(k / FZN_MESSAGES_INDEX_CHUNK);
	uint8_t row[FZN_PUBKEY_LEN], its[FZN_PUBKEY_LEN];
	uint64_t was = 0;

	/* THE CHUNK IT IS IN is the one held once its entry is read. */
	if (!all_entry(m, k, its, &was) || !index_row(m, "allslchk", NOBODY, c, row))
		return 0;
	fzn_put_be64(all_held.bytes + (size_t)(k % FZN_MESSAGES_INDEX_CHUNK) * ALL_ENTRY_LEN + FZN_PUBKEY_LEN, to);
	if (m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, all_held.bytes, all_held.len))
		return 1;
	all_held.valid = 0;
	return 0;
}

/* EVERY LINE'S ORDER, `device`'s line at `seq` said to be at `to`, each time it is there, as
 * a crash may have put it in twice. One not there is one its append never came to. The
 * first few from the newest, as what a mending moves is of late, and any more by
 * `spots`. */
static int all_moved(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint64_t to)
{
	uint8_t its[FZN_PUBKEY_LEN];
	uint64_t k, held = 0;
	int found = 0;
	size_t i;

	spots.used = 1;
	if (((spots.built && spots.store == m->store) || ++spots.asked > SPOTS_AFTER) && spots_built(m)) {
		const uint32_t h = spot_of(device, seq), h_to = spot_of(device, to);

		for (;;) {
			for (i = h & (spots.room - 1u); spots.room && spots.at[i].k; i = (i + 1u) & (spots.room - 1u))
				if (spots.at[i].h == h && all_entry(m, spots.at[i].k - 1u, its, &held) && held == seq
				    && memcmp(its, device, FZN_PUBKEY_LEN) == 0)
					break;
			if (!spots.room || !(k = spots.at[i].k))
				return 1;
			if (!all_put(m, k - 1u, to))
				return 0;
			if (!spot_add(h_to, (uint32_t)(k - 1u)))
				break; /* no room for them: looked for as ever */
		}
	}
	for (k = load_number(m, "allsl", NOBODY); k > 0u; k--) {
		if (!all_entry(m, k - 1u, its, &held) || held != seq || memcmp(its, device, FZN_PUBKEY_LEN) != 0) {
			if (found)
				break;
			continue;
		}
		found = 1;
		if (!all_put(m, k - 1u, to))
			return 0;
	}
	return 1;
}

/* `s`, KEPT AT `device`'s `seq`, KEPT AT `to` INSTEAD, its text and all that names it. The row
 * first and the line's mark last, which is what finds it, so a crash between is taken up
 * again by the next to ask. The old row goes then: a line let go later is to be in none. */
static int row_move(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint64_t to,
                    stored_t *s)
{
	uint8_t act[8], owed[OWED_ENTRY_LEN], row[FZN_PUBKEY_LEN];
	uint64_t place, p;
	known_t k;
	entry_t e;
	int let = 0;

	s->seq = to;
	if (!stored_save(m, s) || !all_moved(m, device, seq, to))
		return 0;
	if (entry_find(m, s->contact, s->direction, s->id, &place, &e)) {
		/* CLEARED WITH ALL UP TO A NUMBER, sec 2159, which this one no longer
		 * says: let go by name. */
		if (cleared_act(m, s->contact, device, seq, act)) {
			if (!let_go_mark(m, s->contact, s->direction, s->id, act)
			    || !letgo_number_save(m, "lines", s->contact, 1u))
				return 0;
			let = 1;
		}
		/* EVERY PLACE NAMING IT, as a crash may have doubled one (`index_append`): with one of
		 * two left, that one named a row that is gone and hid the other as its repeat. */
		do {
			e.seq = to;
			e.let_go = e.let_go || let;
			if (!entry_write(m, s->contact, place, &e))
				return 0;
		} while (place-- > 0u && index_entry(m, s->contact, place, &e) && e.direction == s->direction
		         && memcmp(e.id, s->id, FZN_MESSAGE_ID_LEN) == 0);
	}
	if (s->direction == FZN_MESSAGE_OUT && owed_place(m, s->contact, s->id, &p)) {
		if (!owed_entry(m, p, owed))
			return 0;
		fzn_put_be64(owed + OWED_SEQ, to);
		if (!owed_entry_put(m, p, owed))
			return 0;
	}
	(void)known_load(m, s->contact, s->direction, s->id, &k);
	memcpy(k.device, device, FZN_PUBKEY_LEN);
	k.seq = to;
	return known_save(m, s->contact, s->direction, s->id, &k) && line_row(m, device, seq, row)
	       && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_LINE, row));
}

/* THE LINE (`contact`, `direction`, `id`) IS THE ONE IN `s`. */
static int row_of(const stored_t *s, const uint8_t *contact, uint8_t direction, const uint8_t *id)
{
	return s->direction == direction && memcmp(s->id, id, FZN_MESSAGE_ID_LEN) == 0
	       && memcmp(s->contact, contact, FZN_PUBKEY_LEN) == 0;
}

/* A PLACE IN `device`'s STREAM NO RECORD HAS, for a line that is not to have its number: made
 * of what the line is, so that as many as there are each have their own, and the next one
 * where another's is there. */
static uint64_t row_beside(const fzn_messages_t *m, const uint8_t *contact, const uint8_t device[FZN_PUBKEY_LEN],
                           uint8_t direction, const uint8_t *id)
{
	static uint8_t buf[STORED_MAX];
	uint8_t key[FZN_PUBKEY_LEN];
	stored_t s;
	uint64_t to;

	if (!line_mark_row(m, contact, direction, id, key))
		return 0u;
	for (to = fzn_get_be64(key) | ROW_MOVED; stored_load(m, device, to, buf, &s) && !row_of(&s, contact, direction, id);)
		to = (to + 1u) | ROW_MOVED;
	return to;
}

/* THE ROW AT `device`'s `seq` LEFT FREE for the line (`contact`, `direction`, `id`), or
 * for whatever comes with `contact` NULL: another line's there moved. */
static int row_freed(const fzn_messages_t *m, const uint8_t *contact, const uint8_t device[FZN_PUBKEY_LEN],
                     uint64_t seq, uint8_t direction, const uint8_t *id)
{
	static uint8_t buf[STORED_MAX];
	uint8_t row[FZN_PUBKEY_LEN];
	uint64_t to;
	stored_t s;
	known_t k;

	if (!stored_load(m, device, seq, buf, &s) || (contact && row_of(&s, contact, direction, id)))
		return 1;
	to = row_beside(m, s.contact, device, s.direction, s.id);
	/* NOTHING NAMES IT HERE any more, or it was moved when a crash came: its mark says. What
	 * was only left behind then goes. */
	if (!known_load(m, s.contact, s.direction, s.id, &k)
	    || (k.seq && (k.seq != seq || memcmp(k.device, device, FZN_PUBKEY_LEN) != 0)))
		return k.seq != to || memcmp(k.device, device, FZN_PUBKEY_LEN) != 0
		       || (line_row(m, device, seq, row)
		           && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_LINE, row)));
	return to && row_move(m, device, seq, to, &s);
}

/* A MOVED LINE COMES AGAIN, its device having written it under `seq` once it was mended:
 * there from now on, as on this user's other hosts, so what is said of the conversation up
 * to a number means the same lines on each. */
static int row_settled(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                       const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN], int yields)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	known_t k;

	if (yields && stored_load(m, device, seq, buf, &s) && !row_of(&s, contact, direction, id))
		return 1;
	if (!known_load(m, contact, direction, id, &k) || !(k.seq & ROW_MOVED)
	    || memcmp(k.device, device, FZN_PUBKEY_LEN) != 0 || !stored_load(m, device, k.seq, buf, &s))
		return 1;
	return row_freed(m, contact, device, seq, direction, id) && row_move(m, device, k.seq, seq, &s);
}

/* KEEP A LINE: its row, then its index entry, once -- a line another device
 * wrote first is already kept, under that device's place. `held` of its
 * parts are given in `body`, all of them or none; a trimmed month's line
 * keeps its head alone, its parts let go with its keys.
 *
 * ONE NUMBER IS THE LINE'S THE JOURNAL HAS under it, sec 2184: one read there takes it
 * from another. One that comes by itself, `yields`, may be of a line since let go, and is
 * kept beside the other. */
static int keep_line(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint64_t written_at,
                     const fzn_message_part_t *last, const uint8_t *const body[2],
                     const size_t body_len[2], size_t held, int yields)
{
	static uint8_t there[STORED_MAX];
	stored_t s;
	entry_t e;
	size_t i;

	if (line_marked(m, contact, last->direction, last->id))
		return filed_sooner(m, contact, last->direction, last->id, written_at)
		       && row_settled(m, contact, device, seq, last->direction, last->id, yields);
	/* INDEXED AND NOT MARKED: a cut between the two, or a store from before marks. Marked
	 * now, as a line is found by its mark (sec 2170). */
	if (recently_indexed(m, contact, count_of(m, contact), last->direction, last->id, &e))
		return line_mark(m, contact, last->direction, last->id, e.device, e.seq);
	if (yields && stored_load(m, device, seq, there, &s) && !row_of(&s, contact, last->direction, last->id)
	    && !(seq = row_beside(m, contact, device, last->direction, last->id)))
		return 0;
	memcpy(s.contact, contact, FZN_PUBKEY_LEN);
	memcpy(s.device, device, FZN_PUBKEY_LEN);
	s.seq = seq;
	s.written_at = written_at;
	s.stime = last->stime;
	s.direction = last->direction;
	memcpy(s.id, last->id, FZN_MESSAGE_ID_LEN);
	s.epoch = last->epoch;
	s.parts = last->parts;
	s.opened = 0u;
	s.text = NULL;
	s.text_len = 0;
	s.held = (uint8_t)(held == last->parts && !is_gone(m, contact, last->epoch) ? held : 0u);
	/* TAKEN BACK BEFORE IT WAS KEPT, sec 1284: its mark came first, from
	 * another device's stream, so its head alone is kept. */
	if (fzn_messages_state(m, contact, last->direction, last->id) == FZN_MESSAGE_UNSENT)
		s.held = 0u;
	for (i = 0; i < s.held; i++) {
		s.body[i] = body[i];
		s.body_len[i] = body_len[i];
	}
	/* THE ROW, OPENED WHEN ITS KEY IS HERE, THEN THE ENTRY: an entry never
	 * names a line nothing keeps. Between them, one of this user's lines
	 * not settled is put among those still to settle (sec 1989) -- and a
	 * store's first line says the set stands for every line from here. */
	if (!row_freed(m, contact, device, seq, last->direction, last->id) || !stored_keep(m, &s))
		return 0;
	if (!owed_built(m) && load_number(m, "convs", NOBODY) == 0u
	    && (!save_number(m, "owedv", NOBODY, 1u) || !save_number(m, "lineids", NOBODY, 1u)
	        || !save_number(m, "passv", NOBODY, 1u) || !save_number(m, "aheadv", NOBODY, 1u)))
		return 0;
	if (last->direction == FZN_MESSAGE_OUT && (!m->settles || m->settles(m->settles_ctx, contact))
	    && !owed_none(fzn_messages_state(m, contact, last->direction, last->id))
	    && !owed_add(m, contact, device, seq, last->id))
		return 0;
	if (m->on_ahead && placed(&s) != s.stime)
		m->on_ahead(m->on_ahead_ctx, contact, s.direction, s.stime - placed(&s));
	return index_append(m, contact, device, seq, placed(&s), last->direction, last->id,
	                    last->epoch,
	                    last->text_len + (last->parts == 2u ? FZN_MESSAGE_PART_MAX : 0u))
	       && month_total_add(m, last->epoch,
	                          last->text_len + (last->parts == 2u ? FZN_MESSAGE_PART_MAX : 0u));
}

/* Entry `i` of `contact`'s index. WHERE IT DOES NOT COME, `row_failed` says whether the store
 * could not be read just now, sec 2440: else its row is damaged, and will be the next time,
 * so a walk over many lines passes it by where it used to end there, for ever. */
static int index_entry(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t i,
                       entry_t *e)
{
	uint32_t c = (uint32_t)(i / FZN_MESSAGES_INDEX_CHUNK);
	size_t k = (size_t)(i % FZN_MESSAGES_INDEX_CHUNK);

	if (!chunk_held.valid || chunk_held.store != m->store || chunk_held.chunk != c
	    || memcmp(chunk_held.contact, contact, FZN_PUBKEY_LEN) != 0) {
		uint8_t row[FZN_PUBKEY_LEN];

		chunk_held.valid = 0;
		chunk_held.len = 0;
		row_failed = 0;
		if (!index_row(m, "chunk", contact, c, row)
		    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk_held.bytes,
		                       sizeof(chunk_held.bytes), &chunk_held.len)) {
			row_failed = chunk_held.len == FZN_PERSIST_LOAD_FAILED;
			return 0;
		}
		chunk_held.store = m->store;
		memcpy(chunk_held.contact, contact, FZN_PUBKEY_LEN);
		chunk_held.chunk = c;
		chunk_held.valid = 1;
	}
	if ((k + 1u) * ENTRY_LEN > chunk_held.len) {
		row_failed = 0;
		return 0;
	}
	memcpy(e->device, chunk_held.bytes + k * ENTRY_LEN, FZN_PUBKEY_LEN);
	e->seq = fzn_get_be64(chunk_held.bytes + k * ENTRY_LEN + ENTRY_SEQ);
	e->direction = chunk_held.bytes[k * ENTRY_LEN + ENTRY_DIRECTION] & (uint8_t)~ENTRY_LET_GO;
	e->let_go = (chunk_held.bytes[k * ENTRY_LEN + ENTRY_DIRECTION] & ENTRY_LET_GO) != 0u;
	memcpy(e->id, chunk_held.bytes + k * ENTRY_LEN + ENTRY_ID, FZN_MESSAGE_ID_LEN);
	e->epoch = fzn_get_be32(chunk_held.bytes + k * ENTRY_LEN + ENTRY_EPOCH);
	e->size = (uint16_t)((chunk_held.bytes[k * ENTRY_LEN + ENTRY_SIZE] << 8)
	                     | chunk_held.bytes[k * ENTRY_LEN + ENTRY_SIZE + 1u]);
	return 1;
}

/* Every row of `contact`'s index, gone. */
static int index_clear(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], what;
	uint64_t n = count_of(m, contact), c, i;

	/* EACH ENTRY'S MARK FIRST, sec 575, or the rebuild would find every
	 * line marked and index none. */
	for (i = 0; i < n; i++) {
		entry_t e;

		/* ONE LET GO STAYS SAID SO: the act that says it may be in no journal. */
		if (!index_entry(m, contact, i, &e)) {
			if (row_failed)
				return 0;
			continue;
		}
		if (!e.let_go && !line_unmark(m, contact, e.direction, e.id))
			return 0;
	}
	chunk_held.valid = 0;
	/* EVERY PLACE SAID OF THE OLD INDEX: the floors, which left at what they were would
	 * pass over the lines built again below them, and a clear's walk, begun again. */
	walk_end();
	if (!fading_floor_lower(m, contact, 0u) || !cleared_floor_lower(m, contact, 0u))
		return 0;
	for (c = 0; c * FZN_MESSAGES_INDEX_CHUNK < n; c++)
		if (!index_row(m, "chunk", contact, (uint32_t)c, row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
			return 0;
	for (what = 0; what < FZN_MESSAGES_OWED_KINDS; what++)
		for (c = 0; c * FZN_MESSAGES_INDEX_CHUNK * PASSED_CHUNKS < n; c++)
			if (!index_row(m, PASSED_ROW[what], contact, (uint32_t)c, row)
			    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
				return 0;
	return index_row(m, "owed", contact, 0u, row)
	       && m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row)
	       && index_row(m, "count", contact, 0u, row)
	       && m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row);
}

/* SET A CONVERSATION'S READ POSITION when it is at least as new as the one
 * held. */
/* The stamp the held read row carries, 0 for none. */
static uint64_t read_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], held[READ_ROW_LEN];
	size_t len = 0;

	if (!index_row(m, "read", contact, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, sizeof(held),
	                       &len)
	    || len != READ_ROW_LEN)
		return 0;
	return fzn_get_be64(held + FZN_MESSAGE_ID_LEN);
}

static int set_read(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                    const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t at)
{
	uint8_t row[FZN_PUBKEY_LEN], held[READ_ROW_LEN], bytes[READ_ROW_LEN];
	size_t len = 0;

	if (!index_row(m, "read", contact, 0u, row))
		return 0;
	if (m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, sizeof(held), &len)
	    && len == READ_ROW_LEN && fzn_get_be64(held + FZN_MESSAGE_ID_LEN) > at)
		return 1;
	memcpy(bytes, id, FZN_MESSAGE_ID_LEN);
	fzn_put_be64(bytes + FZN_MESSAGE_ID_LEN, at);
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, bytes, sizeof(bytes));
}

/* ---- the contact's reading, sec 1269 -------------------------------- */

/* The line's id and its time, and since sec 2157 when that was told. */
#define SEEN_ROW_OLD (FZN_MESSAGE_ID_LEN + 8u)
#define SEEN_ROW_LEN (SEEN_ROW_OLD + 8u)
/* How far back a line of this user's is looked for between two readings. */
#define TOLD_WALK 128u

/* WHEN A READING NOW AT `stime`, told at `now`, IS SAID TO HAVE BEEN TOLD, sec
 * 2157: `was`, kept from one at `before`, while it passes no line of this user's
 * besides -- somebody who goes on reading the others read this user's no later
 * for that, nor is a reaction of this user's a line, nor one let go, which nobody
 * asks after -- and else now. The newest lines alone looked through: past them it
 * is now, by when they had read it too. */
static int folded(const fzn_messages_t *m, const entry_t *e);

static uint64_t told_when(const fzn_messages_t *m, const uint8_t conversation[FZN_PUBKEY_LEN], uint64_t before,
                          uint64_t was, uint64_t stime, uint64_t now)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	entry_t e;
	uint64_t i, walked = 0;

	if (!was)
		return now;
	for (i = count_of(m, conversation); i > 0u && walked < TOLD_WALK; i--, walked++) {
		if (!index_entry(m, conversation, i - 1u, &e) || e.direction != FZN_MESSAGE_OUT || folded(m, &e)
		    || entry_let_go(m, conversation, &e) || !stored_load(m, e.device, e.seq, buf, &s) || s.stime > stime)
			continue;
		return s.stime > before ? now : was;
	}
	return i ? now : was;
}

/* A READING OF A TIME NOT COME, told at `told`, counts as up to then, sec 2221, as a group's
 * member's does (sec 2203): what a contact read is a line of this user's, written by now.
 * Kept as said, one a year ahead had every line written to them until then read. */
static uint64_t seen_by(uint64_t stime, uint64_t told)
{
	return stime > told && stime - told > FZN_MESSAGE_SEEN_AHEAD_MS ? told : stime;
}

/* KEPT where newer by the line's time than the one held. */
static int keep_seen(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime, uint64_t now)
{
	uint8_t row[FZN_PUBKEY_LEN], held[SEEN_ROW_LEN], bytes[SEEN_ROW_LEN];
	uint64_t before = 0, was = 0;
	size_t len = 0;

	stime = seen_by(stime, now);
	if (!index_row(m, "seen", contact, 0u, row))
		return 0;
	if (m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, sizeof(held), &len)
	    && (len == SEEN_ROW_LEN || len == SEEN_ROW_OLD)) {
		before = fzn_get_be64(held + FZN_MESSAGE_ID_LEN);
		was = len == SEEN_ROW_LEN ? fzn_get_be64(held + SEEN_ROW_OLD) : 0u;
		/* AS KEPT BY A PROGRAM FROM BEFORE, of a time not come yet: up to when it was told,
		 * and none where that is not said. */
		if (seen_by(before, now) != before)
			before = was;
		if (before >= stime)
			return 1;
	}
	memcpy(bytes, id, FZN_MESSAGE_ID_LEN);
	fzn_put_be64(bytes + FZN_MESSAGE_ID_LEN, stime);
	fzn_put_be64(bytes + SEEN_ROW_OLD, told_when(m, contact, before, was, stime, now));
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, bytes, sizeof(bytes));
}

/* THE CONTACT'S SEEN ROW: 1 with the line's time and when it was told. */
static int seen_row(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t *stime, uint64_t *told)
{
	uint8_t row[FZN_PUBKEY_LEN], held[SEEN_ROW_LEN];
	size_t len = 0;

	if (!ready(m) || !contact || !stime || !index_row(m, "seen", contact, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, sizeof(held), &len)
	    || (len != SEEN_ROW_LEN && len != SEEN_ROW_OLD))
		return 0;
	*stime = fzn_get_be64(held + FZN_MESSAGE_ID_LEN);
	*told = len == SEEN_ROW_LEN ? fzn_get_be64(held + SEEN_ROW_OLD) : 0u;
	if (seen_by(*stime, m->now()) != *stime)
		*stime = *told;
	return *stime != 0u;
}

int fzn_messages_seen_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t *stime)
{
	uint64_t told = 0;

	return seen_row(m, contact, stime, &told);
}

fzn_messages_err_t fzn_messages_seen(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                     const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime)
{
	uint8_t body[FZN_MESSAGE_SEEN_LEN];
	uint64_t before, held = 0, now;

	if (!ready(m) || !contact || !id)
		return FZN_MESSAGES_ERR_MALFORMED;
	now = m->now();
	stime = seen_by(stime, now);
	if (!fzn_message_seen_write(id, stime, body))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* HELD ALREADY, or a later one: no record for what moves nothing. */
	if (fzn_messages_seen_at(m, contact, &held) && held >= stime)
		return FZN_MESSAGES_OK;
	before = own_head(m);
	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign, FZN_MESSAGE_SEEN_KIND,
	                               contact, body, sizeof(body), now, NULL)
	    != FZN_NODE_JOURNAL_OK)
		return FZN_MESSAGES_ERR_JOURNAL;
	if (!keep_seen(m, contact, id, stime, now) || (took_own(m, before) && !set_cursor(m, m->issuer, own_head(m))))
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

/* ---- a group's members' reading, sec 1273 -------------------------- */

#define READER_LEN (8u + 8u + 8u)
#define READER_OLD (8u + 8u)
#define READERS_LEN (FZN_MESSAGES_READERS_MAX * READER_LEN)

/* THE GROUP'S ROW OF READERS, `gread`: each member's key's first 8 bytes, the
 * time read up to and when that was told. Where there is none, the row a program
 * from before sec 2157 kept, `gseen`, which has no last. How many. */
static size_t readers_load(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN], uint8_t held[READERS_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0, i;

	if (index_row(m, "gread", group, 0u, row)
	    && m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, READERS_LEN, &len))
		return len % READER_LEN ? 0u : len / READER_LEN;
	if (!index_row(m, "gseen", group, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, READERS_LEN, &len) || len % READER_OLD)
		return 0;
	/* SPREAD FROM THE LAST, each to its longer place. */
	for (i = len / READER_OLD > FZN_MESSAGES_READERS_MAX ? FZN_MESSAGES_READERS_MAX : len / READER_OLD, len = i; i > 0u; i--) {
		memmove(held + (i - 1u) * READER_LEN, held + (i - 1u) * READER_OLD, READER_OLD);
		fzn_put_be64(held + (i - 1u) * READER_LEN + READER_OLD, 0u);
	}
	return len;
}

/* A MEMBER'S READING KEPT: a later time replaces an earlier, and when the row is
 * full the oldest time gives way. Derived from the records. */
static int keep_member_seen(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN],
                            const uint8_t member[FZN_PUBKEY_LEN], uint64_t stime, uint64_t now)
{
	uint8_t row[FZN_PUBKEY_LEN], held[READERS_LEN];
	size_t n = readers_load(m, group, held), i, at = SIZE_MAX, oldest = 0;
	uint64_t before = 0, was = 0;

	if (!index_row(m, "gread", group, 0u, row))
		return 0;
	for (i = 0; i < n; i++) {
		if (!memcmp(held + i * READER_LEN, member, 8u))
			at = i;
		if (fzn_get_be64(held + i * READER_LEN + 8u) < fzn_get_be64(held + oldest * READER_LEN + 8u))
			oldest = i;
	}
	if (at != SIZE_MAX) {
		before = fzn_get_be64(held + at * READER_LEN + 8u);
		was = fzn_get_be64(held + at * READER_LEN + 16u);
		if (before >= stime)
			return 1;
	} else if (n < FZN_MESSAGES_READERS_MAX) {
		at = n++;
	} else {
		if (fzn_get_be64(held + oldest * READER_LEN + 8u) >= stime)
			return 1;
		at = oldest;
	}
	memcpy(held + at * READER_LEN, member, 8u);
	fzn_put_be64(held + at * READER_LEN + 8u, stime);
	fzn_put_be64(held + at * READER_LEN + 16u, told_when(m, group, before, was, stime, now));
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, n * READER_LEN);
}

size_t fzn_messages_read_by(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN], uint64_t stime)
{
	uint8_t held[READERS_LEN];
	size_t i, n, count = 0;

	if (!ready(m) || !group)
		return 0;
	n = readers_load(m, group, held);
	for (i = 0; i < n; i++)
		count += fzn_get_be64(held + i * READER_LEN + 8u) >= stime;
	return count;
}

size_t fzn_messages_readers(const fzn_messages_t *m, const uint8_t conversation[FZN_PUBKEY_LEN],
                            fzn_messages_reader_t out[FZN_MESSAGES_READERS_MAX])
{
	uint8_t held[READERS_LEN];
	size_t i, n;

	if (!ready(m) || !conversation || !out)
		return 0;
	/* A CONTACT'S OWN READING, where they are who the conversation is with. */
	if (seen_row(m, conversation, &out[0].stime, &out[0].told)) {
		memcpy(out[0].reader, conversation, sizeof(out[0].reader));
		return 1;
	}
	n = readers_load(m, conversation, held);
	for (i = 0; i < n; i++) {
		memcpy(out[i].reader, held + i * READER_LEN, sizeof(out[i].reader));
		out[i].stime = fzn_get_be64(held + i * READER_LEN + 8u);
		out[i].told = fzn_get_be64(held + i * READER_LEN + 16u);
	}
	return n;
}

fzn_messages_err_t fzn_messages_member_seen(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN],
                                            const uint8_t member[FZN_PUBKEY_LEN], uint64_t stime)
{
	uint8_t body[FZN_MESSAGE_MEMBER_SEEN_LEN], held[READERS_LEN];
	size_t n, i;
	uint64_t before;

	if (!ready(m) || !group || !member || !fzn_message_member_seen_write(member, stime, body))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* HELD ALREADY: no record for what moves nothing. */
	n = readers_load(m, group, held);
	for (i = 0; i < n; i++)
		if (!memcmp(held + i * READER_LEN, member, 8u) && fzn_get_be64(held + i * READER_LEN + 8u) >= stime)
			return FZN_MESSAGES_OK;
	before = own_head(m);
	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign,
	                               FZN_MESSAGE_MEMBER_SEEN_KIND, group, body, sizeof(body), m->now(), NULL)
	    != FZN_NODE_JOURNAL_OK)
		return FZN_MESSAGES_ERR_JOURNAL;
	if (!keep_member_seen(m, group, member, stime, m->now())
	    || (took_own(m, before) && !set_cursor(m, m->issuer, own_head(m))))
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

int fzn_messages_told_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                         uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0;

	return ready(m) && contact && id && index_row(m, "told", contact, 0u, row)
	       && m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, id, FZN_MESSAGE_ID_LEN, &len)
	       && len == FZN_MESSAGE_ID_LEN;
}

int fzn_messages_told(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];

	return ready(m) && contact && id && index_row(m, "told", contact, 0u, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, id, FZN_MESSAGE_ID_LEN);
}

/* ---- a conversation's calls, sec 1255 ------------------------------- */

/* THE HISTORY ROW: the bodies of up to FZN_MESSAGES_CALLS_MAX calls, newest
 * first by when each was rung. Derived from the records, so a reindex
 * clears it and the absorb that follows writes it again. Each body of
 * either version, walked by its version byte (sec 2054): a row written
 * before version 2 holds version 1 bodies only, and is read as it was. */
static size_t calls_load(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                         fzn_message_call_t out[FZN_MESSAGES_CALLS_MAX])
{
	uint8_t row[FZN_PUBKEY_LEN], held[FZN_MESSAGES_CALLS_MAX * FZN_MESSAGE_CALL_MAX_LEN];
	size_t len = 0, n = 0, at, one;

	if (!index_row(m, "calls", contact, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, sizeof(held), &len))
		return 0;
	/* A BODY OF NO VERSION KNOWN ends the walk: the next one's start
	 * cannot be found past it. The row is rewritten whole at the next
	 * call kept, and a reindex writes it again from the records. */
	for (at = 0; at < len && n < FZN_MESSAGES_CALLS_MAX && (one = fzn_message_call_len(held + at, len - at)) != 0;
	     at += one)
		if (fzn_message_call_read(held + at, one, &out[n]))
			n++;
	return n;
}

/* THE CALLS A CLEAR LEFT, sec 2159, of `n`: those that had not ended when it was
 * made. */
static size_t calls_standing(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], fzn_message_call_t *c,
                             size_t n)
{
	const uint64_t at = cleared_at(m, contact);
	size_t i, k = 0;

	for (i = 0; i < n; i++)
		if ((c[i].started + c[i].seconds) * 1000u > at)
			c[k++] = c[i];
	return k;
}

static int calls_save(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_call_t *c,
                      size_t n)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[FZN_MESSAGES_CALLS_MAX * FZN_MESSAGE_CALL_MAX_LEN];
	size_t i, len = 0, one;

	for (i = 0; i < n; i++, len += one)
		if (!(one = fzn_message_call_write(&c[i], bytes + len, sizeof(bytes) - len)))
			return 0;
	return index_row(m, "calls", contact, 0u, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, bytes, len);
}

/* AND THE OTHERS OUT OF THE ROW, once a clear erases. */
static int calls_cleared(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	fzn_message_call_t held[FZN_MESSAGES_CALLS_MAX];
	const size_t n = calls_load(m, contact, held), left = calls_standing(m, contact, held, n);

	return left == n || calls_save(m, contact, held, left);
}

/* ONE CALL KEPT: in its place by when it was rung, the oldest let go past
 * the most; for a call already held, an answered one wins over any other,
 * of two answered the longer, and otherwise the first stays -- each host of this user that rang for a
 * call may write one. */
static int keep_call(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_call_t *c)
{
	fzn_message_call_t held[FZN_MESSAGES_CALLS_MAX + 1u];
	size_t n = calls_load(m, contact, held), i, at;

	for (i = 0; i < n; i++)
		if (memcmp(held[i].id, c->id, FZN_MESSAGE_CALL_ID_LEN) == 0) {
			/* LEFT AND TAKEN UP AGAIN, sec 2350: written at each leaving, the last
			 * with all the time this user was in it. */
			if (c->outcome != FZN_MESSAGE_CALL_ANSWERED
			    || (held[i].outcome == FZN_MESSAGE_CALL_ANSWERED && c->seconds <= held[i].seconds))
				return 1;
			memmove(&held[i], &held[i + 1u], (n - i - 1u) * sizeof(held[0]));
			n--;
			break;
		}
	/* AHEAD OF ONE RUNG THE SAME SECOND: the later written is the newer. */
	for (at = 0; at < n && held[at].started > c->started; at++)
		;
	if (at >= FZN_MESSAGES_CALLS_MAX)
		return 1;
	memmove(&held[at + 1u], &held[at], (n - at) * sizeof(held[0]));
	held[at] = *c;
	if (++n > FZN_MESSAGES_CALLS_MAX)
		n = FZN_MESSAGES_CALLS_MAX;
	return calls_save(m, contact, held, n);
}

fzn_messages_err_t fzn_messages_call(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                     const fzn_message_call_t *call)
{
	uint8_t body[FZN_MESSAGE_CALL_MAX_LEN];
	uint64_t before;
	size_t len;

	if (!ready(m) || !contact || !call || !(len = fzn_message_call_write(call, body, sizeof(body))))
		return FZN_MESSAGES_ERR_MALFORMED;
	before = own_head(m);
	/* THE RECORD FIRST, as a mark's: the row is derived from it. */
	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign, FZN_MESSAGE_CALL_KIND,
	                               contact, body, len, m->now(), NULL)
	    != FZN_NODE_JOURNAL_OK)
		return FZN_MESSAGES_ERR_JOURNAL;
	if (!keep_call(m, contact, call) || (took_own(m, before) && !set_cursor(m, m->issuer, own_head(m))))
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_calls(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                      fzn_message_call_t *out, size_t cap, size_t *count)
{
	fzn_message_call_t held[FZN_MESSAGES_CALLS_MAX];
	size_t n;

	if (!ready(m) || !contact || !count || (cap && !out))
		return FZN_MESSAGES_ERR_MALFORMED;
	n = calls_load(m, contact, held);
	/* BUT FOR THOSE A CLEAR LET GO, sec 2159. */
	n = calls_standing(m, contact, held, n);
	*count = n < cap ? n : cap;
	memcpy(out, held, *count * sizeof(held[0]));
	return FZN_MESSAGES_OK;
}

int fzn_messages_read_position(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                               uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], held[READ_ROW_LEN];
	size_t len = 0;

	if (!ready(m) || !contact || !id || !index_row(m, "read", contact, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, held, sizeof(held),
	                       &len)
	    || len != READ_ROW_LEN)
		return 0;
	memcpy(id, held, FZN_MESSAGE_ID_LEN);
	return 1;
}

/* ---- taking streams in ---------------------------------------------------- */

/* A LINE'S PARTS, from the journal, ending at `rec` (`seq`, parsed as
 * `last`): nonzero with every part's body when each is there and of this
 * line. Read while the journal still holds them, which is when a line is
 * taken in. */
static int parts_of(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                    fzn_record_t rec, const fzn_message_part_t *last, const uint8_t *body[2],
                    size_t body_len[2])
{
	static uint8_t earlier[FZN_RECORD_MAX_LEN];
	fzn_message_part_t p;
	fzn_record_t prev;

	body[last->parts - 1u] = fzn_record_body(rec);
	body_len[last->parts - 1u] = fzn_record_body_len(rec);
	if (last->parts == 1u)
		return 1;
	if (seq < 2u || !record_at(m, device, seq - 1u, earlier, sizeof(earlier), &prev)
	    || fzn_record_kind(prev) != FZN_MESSAGE_LINE_KIND
	    || memcmp(fzn_record_subject(prev), fzn_record_subject(rec), FZN_PUBKEY_LEN) != 0
	    || !fzn_message_line_read(fzn_record_body(prev), fzn_record_body_len(prev), &p)
	    || p.part != 0u || p.parts != last->parts || p.direction != last->direction
	    || p.epoch != last->epoch || memcmp(p.id, last->id, FZN_MESSAGE_ID_LEN) != 0)
		return 0;
	body[0] = fzn_record_body(prev);
	body_len[0] = fzn_record_body_len(prev);
	return 1;
}

/* THE KEY OF A LINE'S RECORD REPORTED: `opens` whether one held opens it. UNDER ANOTHER THAN THOSE
 * HELD (sec 2184) it is written down as a want, as a start that reads no line of it (sec 2178)
 * knows only that a key is held. */
static void key_seen(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], const uint8_t *contact,
                     uint32_t epoch, int opens, fzn_messages_seen_fn seen, void *ctx)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];

	/* A TRIMMED MONTH'S LINE is reported to nobody: its key is not to
	 * be asked for, nor given. */
	if (is_gone(m, contact, epoch))
		return;
	if (!opens && epoch != FZN_MESSAGE_SLIP_EPOCH && key_of(m, contact, epoch, device, 0u, key))
		(void)wait_add(m, contact, epoch, device);
	memset(key, 0, sizeof(key));
	seen(ctx, contact, epoch, device, opens);
}

/* A SIBLING'S LINE OF A CONVERSATION THIS HOST KEEPS NONE OF, sec 886: passed by, as a
 * delivery of it would be refused. This device's own are its own. */
static int passed_by(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], const uint8_t *contact)
{
	return m->keeps && memcmp(device, m->issuer, FZN_PUBKEY_LEN) != 0 && !m->keeps(m->keeps_ctx, contact);
}

/* ONE RECORD TAKEN IN: its key reported whatever `done` says, and past
 * `*done` everything else -- the line indexed, the mark or the read position
 * applied -- with `*done` moved to it. */
static fzn_messages_err_t take_in(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN],
                                  uint64_t seq, fzn_record_t rec, uint64_t *done,
                                  fzn_messages_seen_fn seen, void *ctx, size_t *marks)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];
	fzn_message_mark_t mark;
	fzn_message_part_t p;
	const uint8_t *contact = fzn_record_subject(rec);
	int fresh = seq > *done;

	if (fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND
	    && fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p)
	    && p.part + 1u == p.parts) {
		const int passed = passed_by(m, device, contact);

		if (seen && m->placed)
			m->placed(m->placed_ctx, contact, p.epoch, device, seq);
		if (seen && !passed)
			key_seen(m, device, contact, p.epoch, part_opens(m, contact, device, &p), seen, ctx);
		/* KEPT, THEN THE CURSOR MOVED, at once: an index entry is the one
		 * thing taken in twice that would show twice. */
		if (fresh) {
			const uint8_t *body[2] = { NULL, NULL };
			size_t body_len[2] = { 0, 0 };
			size_t held = parts_of(m, device, seq, rec, &p, body, body_len) ? p.parts : 0u;

			if (passed || copy_let_go(m, contact, device, seq, &p)) {
				if (!set_cursor(m, device, seq))
					return FZN_MESSAGES_ERR_BACKEND;
			} else if (!keep_line(m, contact, device, seq, fzn_record_issued_at(rec), &p, body,
			                      body_len, held, 0)
			           || (held && fzn_messages_state(m, contact, p.direction, p.id) != FZN_MESSAGE_UNSENT
			               && !item_keep(m, contact, p.epoch, device, seq, p.parts))
			           || !set_cursor(m, device, seq)) {
				return FZN_MESSAGES_ERR_BACKEND;
			}
		}
	} else if (is_slip(fzn_record_kind(rec))) {
		/* WORDS KEPT APART, OR ENDED, on another of this user's devices, sec 2185. */
		fzn_record_t part[2];
		size_t n;

		if (passed_by(m, device, contact) || (m->lost && m->lost(m->lost_ctx, device)))
			n = 0;
		else
			n = slip_records(m, device, seq, rec, part);
		if (seen && n && fzn_record_kind(rec) == FZN_MESSAGE_SLIP_RECORD_KIND) {
			if (m->placed)
				m->placed(m->placed_ctx, contact, FZN_MESSAGE_SLIP_EPOCH, device, seq);
			key_seen(m, device, contact, FZN_MESSAGE_SLIP_EPOCH, slip_opens(m, rec), seen, ctx);
		}
		if (fresh && n) {
			(*marks)++;
			if (!slip_take(m, part, n))
				return FZN_MESSAGES_ERR_BACKEND;
		}
	} else if (fresh && fzn_record_kind(rec) == FZN_MESSAGE_MARK_KIND
	           && fzn_message_mark_read(fzn_record_body(rec), fzn_record_body_len(rec), &mark)) {
		(*marks)++;
		if (!set_state(m, contact, mark.direction, mark.id, mark.state,
		               fzn_record_issued_at(rec))
		    || (mark.state == FZN_MESSAGE_UNSENT
		        /* NOT ONE DISOWNED, whose words stay. */
		        && fzn_messages_state(m, contact, mark.direction, mark.id) == FZN_MESSAGE_UNSENT
		        && (!let_go_edits(m, contact, mark.direction, mark.id)
		            || !let_go_one(m, contact, mark.direction, mark.id)
		            || !taken_back_items(m, contact, mark.direction, mark.id, device))))
			return FZN_MESSAGES_ERR_BACKEND;
	} else if (fresh && is_act(fzn_record_kind(rec))) {
		/* A LINE LET GO, OR A CONVERSATION CLEARED, on another of this user's
		 * hosts, secs 2158 and 2159; nothing to one that keeps none of it. */
		(*marks)++;
		if (!(m->lost && m->lost(m->lost_ctx, device))
		    && (!m->keeps || memcmp(device, m->issuer, FZN_PUBKEY_LEN) == 0 || m->keeps(m->keeps_ctx, contact))
		    && !act_take(m, rec, NULL))
			return FZN_MESSAGES_ERR_BACKEND;
	} else if (fresh && fzn_record_kind(rec) == FZN_MESSAGE_HEARD_KIND) {
		/* A VOICE MESSAGE HEARD on another of this user's devices, sec 2360: counted as a
		 * mark is, for whoever shows the conversation to be told. One since taken from them
		 * too: what was heard on it was heard, and nothing is lost by its word. */
		(*marks)++;
		if (!passed_by(m, device, contact) && !hear_take(m, rec, NULL))
			return FZN_MESSAGES_ERR_BACKEND;
	} else if (fresh && fzn_record_kind(rec) == FZN_MESSAGE_READ_KIND
	           && fzn_message_position_read(fzn_record_body(rec), fzn_record_body_len(rec), id)) {
		if (!set_read(m, contact, id, fzn_record_issued_at(rec)))
			return FZN_MESSAGES_ERR_BACKEND;
	} else if (fresh && fzn_record_kind(rec) == FZN_MESSAGE_SEEN_KIND) {
		/* THE CONTACT'S READING, told another device of this user's. */
		uint64_t stime = 0;

		if (fzn_message_seen_read(fzn_record_body(rec), fzn_record_body_len(rec), id, &stime)
		    && !keep_seen(m, contact, id, stime, fzn_record_issued_at(rec)))
			return FZN_MESSAGES_ERR_BACKEND;
	} else if (fresh && fzn_record_kind(rec) == FZN_MESSAGE_MEMBER_SEEN_KIND) {
		/* A MEMBER'S READING, told another device of this user's (sec 1273). */
		uint8_t member[FZN_PUBKEY_LEN];
		uint64_t stime = 0;

		if (fzn_message_member_seen_read(fzn_record_body(rec), fzn_record_body_len(rec), member, &stime)
		    && !keep_member_seen(m, contact, member, stime, fzn_record_issued_at(rec)))
			return FZN_MESSAGES_ERR_BACKEND;
	} else if (fresh && fzn_record_kind(rec) == FZN_MESSAGE_CALL_KIND) {
		/* ANOTHER DEVICE'S CALL, sec 1255: into the history as its own are. */
		fzn_message_call_t call;

		if (fzn_message_call_read(fzn_record_body(rec), fzn_record_body_len(rec), &call)
		    && !keep_call(m, contact, &call))
			return FZN_MESSAGES_ERR_BACKEND;
	}
	if (fresh)
		*done = seq;
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_absorb(const fzn_messages_t *m, uint64_t *at,
                                       fzn_messages_seen_fn seen, void *ctx, size_t *marks)
{
	static fzn_messages_work_t own[FZN_MESSAGES_DEVICES_MAX];
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_messages_work_t *w = m && m->work ? m->work : own;
	size_t cap = m && m->work ? m->work_cap : FZN_MESSAGES_DEVICES_MAX;
	fzn_record_t head;
	size_t d, read = 0;
	uint64_t base;
	fzn_messages_err_t err;

	if (!ready(m) || !at || !m->devices || m->device_count > cap)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (seen && !waits_replay(m, seen, ctx))
		return FZN_MESSAGES_ERR_BACKEND;
	/* A STREAM THAT ENDS BELOW where it was taken in to, with nobody having said so: the disk
	 * lost its last records as the power went, or a build that said it only after was
	 * stopped between. */
	for (d = 0; d < m->device_count; d++) {
		const uint64_t to = fzn_node_journal_received(m->journal, m->devices[d], FZN_MESSAGE_STREAM);

		if (to < cursor_of(m, m->devices[d]) && fzn_journal_entry(&m->journal->journal, m->devices[d], FZN_MESSAGE_STREAM)
		    && !fzn_messages_back_note(m, m->devices[d], to))
			return FZN_MESSAGES_ERR_BACKEND;
	}
	/* NOTHING IS TAKEN IN while lines of a stream taken back still have their numbers. */
	if (backs_of(m)) {
		const int more = fzn_messages_back_step(m, BACK_STEP);

		if (more) {
			if (marks)
				*marks = 0;
			return more < 0 ? FZN_MESSAGES_ERR_BACKEND : FZN_MESSAGES_OK;
		}
	}
	spots.used = 0;
	spots.asked = 0;
	for (d = 0; d < m->device_count; d++) {
		w[d].to = fzn_node_journal_received(m->journal, m->devices[d], FZN_MESSAGE_STREAM);
		w[d].done = w[d].start = cursor_of(m, m->devices[d]);
		/* FROM WHERE A STREAM TAKEN BACK ENDS, whatever the caller had read of it. */
		if (at[d] > w[d].done)
			at[d] = w[d].done;
		/* BUT NO LOWER THAN THE JOURNAL BEGINS: a device that joined after the first records
		 * went by their age has none of them, and never will. */
		base = fzn_node_journal_base(m->journal, m->devices[d], FZN_MESSAGE_STREAM);
		if (at[d] + 1u < base)
			at[d] = base - 1u;
		w[d].loaded = 0;
	}
	/* OLDEST FIRST ACROSS THE DEVICES, so a conversation's index follows
	 * the order its lines were written in as far as this store has them.
	 * Each device's next record is read once for when it was issued, and
	 * the one taken read again: one record's room, not one per device. */
	for (;;) {
		size_t best = m->device_count;
		uint64_t seq;

		for (d = 0; d < m->device_count; d++) {
			if (at[d] >= w[d].to)
				continue;
			if (!w[d].loaded) {
				/* ONE THAT WILL NOT READ ends its own device's, sec 2440, and not
				 * the lines of all the others: `at` stays below it. */
				if (!record_at(m, m->devices[d], at[d] + 1u, buf, sizeof(buf), &head)) {
					w[d].to = at[d];
					continue;
				}
				w[d].issued = fzn_record_issued_at(head);
				w[d].loaded = 1;
			}
			/* TIES BY THE WRITING DEVICE'S KEY, sec 725, as an insertion
			 * orders them: the first in this host's own device list was
			 * the tie-break, and that list differs from host to host. */
			if (best == m->device_count || w[d].issued < w[best].issued
			    || (w[d].issued == w[best].issued
			        && memcmp(m->devices[d], m->devices[best], FZN_PUBKEY_LEN) < 0))
				best = d;
		}
		if (best == m->device_count)
			break;
		seq = ++at[best];
		w[best].loaded = 0;
		if (!record_at(m, m->devices[best], seq, buf, sizeof(buf), &head)) {
			w[best].to = --at[best];
			continue;
		}
		err = take_in(m, m->devices[best], seq, head, &w[best].done, seen, ctx, &read);
		if (err != FZN_MESSAGES_OK)
			return err;
	}
	for (d = 0; d < m->device_count; d++)
		if (w[d].done != w[d].start && !set_cursor(m, m->devices[d], w[d].done))
			return FZN_MESSAGES_ERR_BACKEND;
	/* THE SPOTS STAY while lines of a stream taken back come again. */
	if (!spots.used)
		spots_end();
	if (marks)
		*marks = read;
	return FZN_MESSAGES_OK;
}

uint64_t fzn_messages_taken_in(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN])
{
	return ready(m) && device ? cursor_of(m, device) : 0u;
}

/* ---- a stream taken back, a few lines at a time, sec 2184 ----------------------- */

/* A STREAM TAKEN BACK AND NOT DONE WITH: rows 0 to "backs" of "back", `messages/
 * line_record.situ`'s fzn_message_back. */
#define BACK_LEN 49u

typedef struct back {
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t to, at;
} back_t;

/* How many there are, asked at every absorb. */
static struct {
	const fzn_persist_ops_t *store;
	uint64_t n;
} backs_held;

static uint64_t backs_of(const fzn_messages_t *m)
{
	if (backs_held.store != m->store) {
		backs_held.n = load_number(m, "backs", NOBODY);
		backs_held.store = m->store;
	}
	return backs_held.n;
}

static int backs_save(const fzn_messages_t *m, uint64_t n)
{
	backs_held.store = NULL;
	return save_number(m, "backs", NOBODY, n);
}

static int back_load(const fzn_messages_t *m, uint32_t k, back_t *b)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[BACK_LEN];
	situ_msg_t msg;
	situ_view_t v;
	size_t len = 0;

	if (!index_row(m, "back", NOBODY, k, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, bytes, sizeof(bytes), &len) || len != BACK_LEN)
		return 0;
	situ_msg_init(&msg, bytes, BACK_LEN);
	if (fzn_line_record_fzn_message_back_view(&msg, 0u, &v) != SITU_OK
	    || fzn_line_record_fzn_message_back_validate(v) != SITU_OK)
		return 0;
	memcpy(b->device, fzn_line_record_fzn_message_back_device_ptr(v), FZN_PUBKEY_LEN);
	b->to = fzn_line_record_fzn_message_back_to_get(v);
	b->at = fzn_line_record_fzn_message_back_at_get(v);
	return 1;
}

static int back_save(const fzn_messages_t *m, uint32_t k, const back_t *b)
{
	uint8_t row[FZN_PUBKEY_LEN], bytes[BACK_LEN];
	uint32_t wrote = 0;

	return fzn_line_record_fzn_message_back_build(bytes, BACK_LEN, FZN_MESSAGE_VERSION, b->device, b->to, b->at, &wrote)
	               == SITU_OK
	       && index_row(m, "back", NOBODY, k, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, bytes, wrote);
}

static int back_drop(const fzn_messages_t *m, uint32_t k)
{
	const uint64_t n = backs_of(m);
	uint8_t row[FZN_PUBKEY_LEN];
	back_t last;

	if (k + 1u < n && back_load(m, (uint32_t)(n - 1u), &last) && !back_save(m, k, &last))
		return 0;
	return backs_save(m, n - 1u) && index_row(m, "back", NOBODY, (uint32_t)(n - 1u), row)
	       && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row));
}

int fzn_messages_backs(const fzn_messages_t *m)
{
	return ready(m) && backs_of(m) != 0u;
}

int fzn_messages_back_note(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to)
{
	uint64_t n, k;
	back_t b;

	if (!ready(m) || !device)
		return 0;
	n = backs_of(m);
	for (k = 0; k < n; k++)
		if (back_load(m, (uint32_t)k, &b) && memcmp(b.device, device, FZN_PUBKEY_LEN) == 0) {
			if (b.to <= to)
				return 1;
			b.to = to;
			return back_save(m, (uint32_t)k, &b);
		}
	memcpy(b.device, device, FZN_PUBKEY_LEN);
	b.to = to;
	b.at = cursor_of(m, device);
	return b.at <= to || (n < UINT32_MAX && back_save(m, (uint32_t)n, &b) && backs_save(m, n + 1u));
}

int fzn_messages_back_step(const fzn_messages_t *m, size_t lines)
{
	uint64_t k;
	back_t b;

	if (!ready(m))
		return -1;
	/* THE LINES THAT WENT OFF THEIR NUMBERS FIRST, all of them: what is said of a
	 * conversation up to a number, by a host that has the other records under those, is
	 * not said of these. Then the clears said of them. The place last, so a crash between
	 * begins again. */
	while ((k = backs_of(m)) != 0u) {
		k--;
		if (!back_load(m, (uint32_t)k, &b)) {
			if (!back_drop(m, (uint32_t)k)) /* one that will not read says nothing */
				return -1;
			continue;
		}
		for (; b.at > b.to && lines; b.at--, lines--)
			if (!row_freed(m, NULL, b.device, b.at, 0u, NULL)) {
				(void)back_save(m, (uint32_t)k, &b);
				return -1;
			}
		if (b.at > b.to)
			return back_save(m, (uint32_t)k, &b) ? 1 : -1;
		if (!places_lowered(m, b.device, b.to) || (cursor_of(m, b.device) > b.to && !set_cursor(m, b.device, b.to))
		    || !back_drop(m, (uint32_t)k))
			return -1;
	}
	return 0;
}

/* THIS DEVICE'S OWN STREAM TAKEN BACK is done with before a line is written: one written
 * would have a number that another line here still has, and be listed only once that was
 * off it. While a mending goes on nothing is written, so there is seldom any left. */
static int own_back_done(const fzn_messages_t *m)
{
	const uint64_t n = backs_of(m);
	uint64_t k;
	back_t b;

	for (k = 0; k < n; k++)
		if (back_load(m, (uint32_t)k, &b) && memcmp(b.device, m->issuer, FZN_PUBKEY_LEN) == 0)
			return fzn_messages_back_step(m, SIZE_MAX) == 0;
	return 1;
}

fzn_messages_err_t fzn_messages_taken_back(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to)
{
	if (!ready(m) || !device)
		return FZN_MESSAGES_ERR_MALFORMED;
	return fzn_messages_back_note(m, device, to) && fzn_messages_back_step(m, SIZE_MAX) == 0 ? FZN_MESSAGES_OK
	                                                                                         : FZN_MESSAGES_ERR_BACKEND;
}

fzn_messages_err_t fzn_messages_given(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN], there[STORED_MAX];
	const uint8_t *body[2] = { NULL, NULL }, *contact;
	size_t body_len[2] = { 0, 0 }, held, marks = 0;
	fzn_message_part_t p;
	fzn_record_t rec;
	uint64_t done;
	stored_t s;
	known_t k;
	uint8_t i;

	if (!ready(m) || !device)
		return FZN_MESSAGES_ERR_MALFORMED;
	/* PAST WHAT WAS TAKEN IN, the next absorb comes to it. A LINE IS ITS LAST PART'S: a
	 * first part that comes back is looked at with the one after it. */
	if (seq > cursor_of(m, device))
		return FZN_MESSAGES_OK;
	if (!record_at(m, device, seq, buf, sizeof(buf), &rec))
		return FZN_MESSAGES_ERR_JOURNAL;
	if (fzn_record_kind(rec) != FZN_MESSAGE_LINE_KIND) {
		fzn_messages_err_t err;

		done = seq - 1u;
		err = take_in(m, device, seq, rec, &done, NULL, NULL, &marks);
		/* AND THE ONE AFTER, which may have been taken in as the last part of this: twice
		 * is the same as once, for all that is not a line. */
		if (err != FZN_MESSAGES_OK || ++seq > cursor_of(m, device)
		    || !record_at(m, device, seq, buf, sizeof(buf), &rec) || fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND)
			return err;
		done = seq - 1u;
		return take_in(m, device, seq, rec, &done, NULL, NULL, &marks);
	}
	if (!fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p))
		return FZN_MESSAGES_OK;
	if (p.part + 1u < p.parts
	    && (++seq > cursor_of(m, device) || !record_at(m, device, seq, buf, sizeof(buf), &rec)
	        || fzn_record_kind(rec) != FZN_MESSAGE_LINE_KIND
	        || !fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p) || p.part + 1u != p.parts))
		return FZN_MESSAGES_OK;
	contact = fzn_record_subject(rec);
	held = parts_of(m, device, seq, rec, &p, body, body_len) ? p.parts : 0u;
	if (copy_let_go(m, contact, device, seq, &p))
		return FZN_MESSAGES_OK;
	if (!keep_line(m, contact, device, seq, fzn_record_issued_at(rec), &p, body, body_len, held, 0))
		return FZN_MESSAGES_ERR_BACKEND;
	if (!held || is_gone(m, contact, p.epoch) || fzn_messages_state(m, contact, p.direction, p.id) == FZN_MESSAGE_UNSENT)
		return FZN_MESSAGES_OK;
	/* LISTED WITH NOTHING IN IT, as its first part was the one that broke. */
	if (known_load(m, contact, p.direction, p.id, &k) && k.seq == seq
	    && memcmp(k.device, device, FZN_PUBKEY_LEN) == 0 && stored_load(m, device, seq, there, &s) && !s.opened
	    && !s.held) {
		s.held = (uint8_t)held;
		for (i = 0; i < held; i++) {
			s.body[i] = body[i];
			s.body_len[i] = body_len[i];
		}
		if (!stored_keep(m, &s))
			return FZN_MESSAGES_ERR_BACKEND;
	}
	return item_keep(m, contact, p.epoch, device, seq, p.parts) ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
}

fzn_messages_err_t fzn_messages_keys_note(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t *at,
                                          uint64_t to, size_t cap, fzn_messages_seen_fn seen, void *ctx)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t last[FZN_PUBKEY_LEN];
	uint32_t last_epoch = 0;
	fzn_message_part_t p;
	fzn_record_t rec;
	uint64_t base;
	int any = 0, last_opens = 0, opens;

	if (!ready(m) || !device || !at || !seen)
		return FZN_MESSAGES_ERR_MALFORMED;
	/* CUT SINCE: what went is nobody's to ask for. */
	base = fzn_node_journal_base(m->journal, device, FZN_MESSAGE_STREAM);
	if (*at + 1u < base)
		*at = base - 1u;
	for (; *at < to && cap; cap--) {
		if (!record_at(m, device, *at + 1u, buf, sizeof(buf), &rec))
			return FZN_MESSAGES_ERR_JOURNAL;
		++*at;
		if (fzn_record_kind(rec) == FZN_MESSAGE_SLIP_RECORD_KIND)
			p.epoch = FZN_MESSAGE_SLIP_EPOCH;
		else if (fzn_record_kind(rec) != FZN_MESSAGE_LINE_KIND
		         || !fzn_message_line_read(fzn_record_body(rec), fzn_record_body_len(rec), &p)
		         || p.part + 1u != p.parts)
			continue;
		opens = p.epoch == FZN_MESSAGE_SLIP_EPOCH ? slip_opens(m, rec) : part_opens(m, fzn_record_subject(rec), device, &p);
		if (m->placed)
			m->placed(m->placed_ctx, fzn_record_subject(rec), p.epoch, device, *at);
		/* THE LINE BEFORE IT, as a rule, had the same one, and it is said once -- while
		 * it opens what comes: one under the device's other key is said too (sec 2184). */
		if (any && p.epoch == last_epoch && memcmp(last, fzn_record_subject(rec), FZN_PUBKEY_LEN) == 0
		    && (is_gone(m, last, p.epoch) || opens == last_opens))
			continue;
		any = 1;
		last_opens = opens;
		last_epoch = p.epoch;
		memcpy(last, fzn_record_subject(rec), FZN_PUBKEY_LEN);
		if (!passed_by(m, device, last))
			key_seen(m, device, last, p.epoch, opens, seen, ctx);
	}
	return FZN_MESSAGES_OK;
}

void fzn_messages_key_note(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                           const uint8_t device[FZN_PUBKEY_LEN], fzn_messages_seen_fn seen, void *ctx)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	int held;

	if (!ready(m) || !contact || !device || !seen || passed_by(m, device, contact) || is_gone(m, contact, epoch))
		return;
	held = key_of(m, contact, epoch, device, 0u, key) != 0;
	memset(key, 0, sizeof(key));
	seen(ctx, contact, epoch, device, held);
}

/* ---- items: a line as its device signed it, sec 564 ---------------------- */

/* A LINE'S ITEM from the journal: the `parts` records ending at `seq` of
 * `device`'s stream, into `out` (FZN_MESSAGES_ITEM_MAX). */
static int item_from_journal(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN],
                             uint64_t seq, uint8_t parts, uint8_t *out, size_t *len)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t r;
	size_t at = 1u;
	uint8_t i;

	if (parts < 1u || parts > 2u || seq < parts)
		return 0;
	out[0] = parts;
	for (i = 0; i < parts; i++) {
		if (!record_at(m, device, seq - parts + 1u + i, buf, sizeof(buf), &r)
		    || r.len > FZN_RECORD_MAX_LEN)
			return 0;
		fzn_put_be16(out + at, (uint16_t)r.len);
		memcpy(out + at + 2u, r.base, r.len);
		at += 2u + r.len;
	}
	*len = at;
	return 1;
}

/* KEEP A LINE'S ITEM, read back from the journal it was just taken from,
 * where the store keeps items at all. */
static int item_keep(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                     uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                     uint8_t parts)
{
	static uint8_t item[FZN_MESSAGES_ITEM_MAX];
	size_t len = 0;

	if (!m->items || !m->items->add)
		return 1;
	return item_from_journal(m, device, seq, parts, item, &len)
	       && m->items->add(m->items->ctx, contact, epoch, item, len);
}

/* KEYS WANTED FOR LINES FILED FROM ITEMS: each a conversation, a month and
 * a device. A line read from the journal has its key noted again at every
 * start, by the absorb that walks the stream from its base; a line filed
 * from an item was in no stream here, so its want is kept in a row and
 * handed to every absorb's `seen` until the key is here or the month
 * gone. */
#define WAIT_LEN (FZN_PUBKEY_LEN + 4u + FZN_PUBKEY_LEN)
/* WANTS TO A ROW, in as many rows as there are wants: row `k` of "waits",
 * and "waitsn" how many rows. sec 704: they were one row of 256, and the
 * 257th want was never kept -- its line a shell until its key came some
 * other way. A row takes WAITS_ROW; one from before, up to WAITS_LEGACY,
 * still reads whole as row 0 and takes no more. */
#define WAITS_ROW 16u
#define WAITS_LEGACY 256u

static uint8_t waits[WAITS_LEGACY * WAIT_LEN];

static uint64_t waits_rows(const fzn_messages_t *m)
{
	uint64_t n = load_number(m, "waitsn", NOBODY);

	return n ? n : 1u;
}

static int waits_load(const fzn_messages_t *m, uint32_t k, size_t *n)
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0;

	*n = 0;
	if (!index_row(m, "waits", NOBODY, k, row))
		return 0;
	if (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, waits, sizeof(waits),
	                    &len))
		return 1;
	if (len % WAIT_LEN != 0u)
		return 0;
	*n = len / WAIT_LEN;
	return 1;
}

static int waits_save(const fzn_messages_t *m, uint32_t k, size_t n)
{
	uint8_t row[FZN_PUBKEY_LEN];

	if (!index_row(m, "waits", NOBODY, k, row))
		return 0;
	if (n == 0u)
		return !m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row);
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, waits, n * WAIT_LEN);
}

/* NOTE A WANT once, in the first row with room, or a row of its own. */
static int wait_add(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                    uint32_t epoch, const uint8_t device[FZN_PUBKEY_LEN])
{
	uint8_t e[WAIT_LEN];
	uint64_t rows = waits_rows(m), k, room = UINT64_MAX;
	size_t n, i;

	memcpy(e, contact, FZN_PUBKEY_LEN);
	fzn_put_be32(e + FZN_PUBKEY_LEN, epoch);
	memcpy(e + FZN_PUBKEY_LEN + 4u, device, FZN_PUBKEY_LEN);
	for (k = 0; k < rows; k++) {
		if (!waits_load(m, (uint32_t)k, &n))
			return 0;
		for (i = 0; i < n; i++)
			if (memcmp(waits + i * WAIT_LEN, e, WAIT_LEN) == 0)
				return 1;
		if (n < WAITS_ROW && room == UINT64_MAX)
			room = k;
	}
	if (room == UINT64_MAX) {
		if (rows >= UINT32_MAX)
			return 0;
		room = rows;
		if (!save_number(m, "waitsn", NOBODY, rows + 1u))
			return 0;
	}
	if (!waits_load(m, (uint32_t)room, &n))
		return 0;
	memcpy(waits + n * WAIT_LEN, e, WAIT_LEN);
	return waits_save(m, (uint32_t)room, n + 1u);
}

/* EVERY WANT TO `seen`, row by row, and those whose key is here, or whose
 * month is gone, let go; empty rows past the first dropped. */
static int waits_replay(const fzn_messages_t *m, fzn_messages_seen_fn seen, void *ctx)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	uint64_t rows = waits_rows(m), k, last = 0;
	size_t n, i, kept;

	for (k = 0; k < rows; k++) {
		if (!waits_load(m, (uint32_t)k, &n))
			return 0;
		kept = 0;
		for (i = 0; i < n; i++) {
			const uint8_t *e = waits + i * WAIT_LEN;
			uint32_t epoch = fzn_get_be32(e + FZN_PUBKEY_LEN);
			int held, gone = is_gone(m, e, epoch);

			/* A KEY HERE, and none of its lines another's (sec 2184). */
			held = !gone && key_of(m, e, epoch, e + FZN_PUBKEY_LEN + 4u, 0u, key)
			       && !fzn_messages_key_wanted(m, e, epoch, e + FZN_PUBKEY_LEN + 4u);
			memset(key, 0, sizeof(key));
			if (!gone)
				seen(ctx, e, epoch, e + FZN_PUBKEY_LEN + 4u, held);
			if (!gone && !held) {
				if (kept != i)
					memmove(waits + kept * WAIT_LEN, e, WAIT_LEN);
				kept++;
			}
		}
		if (kept != n && !waits_save(m, (uint32_t)k, kept))
			return 0;
		if (kept)
			last = k;
	}
	return rows <= 1u || last + 1u == rows || save_number(m, "waitsn", NOBODY, last + 1u);
}

static int is_device(const fzn_messages_t *m, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t d;

	if (memcmp(key, m->issuer, FZN_PUBKEY_LEN) == 0)
		return 1;
	for (d = 0; d < m->device_count; d++)
		if (memcmp(key, m->devices[d], FZN_PUBKEY_LEN) == 0)
			return 1;
	return 0;
}

fzn_messages_err_t fzn_messages_file(const fzn_messages_t *m, const uint8_t *item, size_t len,
                                     uint8_t contact_out[FZN_PUBKEY_LEN], uint32_t *epoch_out,
                                     int *waiting)
{
	static uint8_t buf[STORED_MAX];
	fzn_record_t rec[2];
	fzn_message_part_t p[2];
	const uint8_t *body[2] = { NULL, NULL };
	size_t body_len[2] = { 0, 0 };
	const uint8_t *device, *contact;
	size_t at = 1u;
	uint64_t seq;
	uint32_t epoch;
	uint8_t parts, i;
	stored_t s;
	int held;

	if (waiting)
		*waiting = 0;
	if (!ready(m) || !item || !m->devices)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (len < 1u || len > FZN_MESSAGES_ITEM_MAX || (parts = item[0]) < 1u || parts > 2u)
		return FZN_MESSAGES_ERR_REFUSED;
	for (i = 0; i < parts; i++) {
		size_t n;

		if (len - at < 2u)
			return FZN_MESSAGES_ERR_REFUSED;
		n = fzn_get_be16(item + at);
		at += 2u;
		if (len - at < n || fzn_record_open(item + at, n, &rec[i]) != FZN_RECORD_OK)
			return FZN_MESSAGES_ERR_REFUSED;
		at += n;
	}
	if (at != len)
		return FZN_MESSAGES_ERR_REFUSED;
	device = fzn_record_issuer(rec[0]);
	contact = fzn_record_subject(rec[0]);
	seq = fzn_record_seq(rec[parts - 1u]);
	/* AS THE JOURNAL WOULD HAVE IT: one of the user's devices signed every
	 * part, on its conversations stream, one line's parts in sequence. */
	if (!is_device(m, device) || seq < parts)
		return FZN_MESSAGES_ERR_REFUSED;
	/* WHAT WAS LET GO, beside the lines, secs 2158 and 2159: one record. */
	if (parts == 1u && is_act(fzn_record_kind(rec[0]))) {
		if (fzn_record_verify(rec[0], m->sign) != FZN_RECORD_OK || fzn_record_stream(rec[0]) != FZN_MESSAGE_STREAM)
			return FZN_MESSAGES_ERR_REFUSED;
		if (m->lost && m->lost(m->lost_ctx, device))
			return FZN_MESSAGES_ERR_REFUSED;
		/* WHAT IT SAYS BY NUMBER is of the lines that are on theirs. */
		if (backs_of(m) && fzn_messages_back_step(m, SIZE_MAX) != 0)
			return FZN_MESSAGES_ERR_BACKEND;
		(void)item_apart(m, contact, device, seq, rec[0]);
		epoch = 0u;
		i = (uint8_t)act_take(m, rec[0], &epoch);
		if (contact_out)
			memcpy(contact_out, contact, FZN_PUBKEY_LEN);
		if (epoch_out)
			*epoch_out = epoch;
		return i ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
	}
	/* A VOICE MESSAGE HEARD, sec 2360, beside the lines of its month. */
	if (parts == 1u && fzn_record_kind(rec[0]) == FZN_MESSAGE_HEARD_KIND) {
		int took;

		if (fzn_record_verify(rec[0], m->sign) != FZN_RECORD_OK || fzn_record_stream(rec[0]) != FZN_MESSAGE_STREAM)
			return FZN_MESSAGES_ERR_REFUSED;
		epoch = 0u;
		if (!(took = hear_take(m, rec[0], &epoch)))
			return FZN_MESSAGES_ERR_BACKEND;
		if (contact_out)
			memcpy(contact_out, contact, FZN_PUBKEY_LEN);
		if (epoch_out)
			*epoch_out = epoch;
		return took > 0 ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_GONE;
	}
	/* AND WORDS KEPT APART, OR ENDED, sec 2185: of no month. */
	if (is_slip(fzn_record_kind(rec[0]))) {
		const int said = fzn_record_kind(rec[0]) == FZN_MESSAGE_SLIP_RECORD_KIND;
		int took;

		for (i = 0; i < parts; i++)
			if (fzn_record_verify(rec[i], m->sign) != FZN_RECORD_OK || fzn_record_stream(rec[i]) != FZN_MESSAGE_STREAM
			    || memcmp(fzn_record_issuer(rec[i]), device, FZN_PUBKEY_LEN) != 0
			    || memcmp(fzn_record_subject(rec[i]), contact, FZN_PUBKEY_LEN) != 0
			    || fzn_record_kind(rec[i]) != fzn_record_kind(rec[0]) || fzn_record_seq(rec[i]) != seq - parts + 1u + i)
				return FZN_MESSAGES_ERR_REFUSED;
		if (m->lost && m->lost(m->lost_ctx, device))
			return FZN_MESSAGES_ERR_REFUSED;
		if (contact_out)
			memcpy(contact_out, contact, FZN_PUBKEY_LEN);
		if (epoch_out)
			*epoch_out = FZN_MESSAGE_SLIP_EPOCH;
		if (!(took = slip_take(m, rec, parts)))
			return FZN_MESSAGES_ERR_BACKEND;
		if (took < 0)
			return FZN_MESSAGES_ERR_GONE;
		held = !said || slip_opens(m, rec[0]);
		if (!held && !wait_add(m, contact, FZN_MESSAGE_SLIP_EPOCH, device))
			return FZN_MESSAGES_ERR_BACKEND;
		if (waiting)
			*waiting = !held;
		return FZN_MESSAGES_OK;
	}
	for (i = 0; i < parts; i++) {
		if (fzn_record_verify(rec[i], m->sign) != FZN_RECORD_OK
		    || memcmp(fzn_record_issuer(rec[i]), device, FZN_PUBKEY_LEN) != 0
		    || fzn_record_stream(rec[i]) != FZN_MESSAGE_STREAM
		    || fzn_record_kind(rec[i]) != FZN_MESSAGE_LINE_KIND
		    || memcmp(fzn_record_subject(rec[i]), contact, FZN_PUBKEY_LEN) != 0
		    || fzn_record_seq(rec[i]) != seq - parts + 1u + i
		    || !fzn_message_line_read(fzn_record_body(rec[i]), fzn_record_body_len(rec[i]), &p[i])
		    || p[i].part != i || p[i].parts != parts || p[i].direction != p[0].direction
		    || p[i].epoch != p[0].epoch || memcmp(p[i].id, p[0].id, FZN_MESSAGE_ID_LEN) != 0)
			return FZN_MESSAGES_ERR_REFUSED;
		body[i] = fzn_record_body(rec[i]);
		body_len[i] = fzn_record_body_len(rec[i]);
	}
	epoch = p[0].epoch;
	if (contact_out)
		memcpy(contact_out, contact, FZN_PUBKEY_LEN);
	if (epoch_out)
		*epoch_out = epoch;
	/* LET GO BY THIS USER, sec 2158: it is not kept again, whoever still has it --
	 * a host that was away, or one put back from a backup. */
	if (is_gone(m, contact, epoch)
	    || (item_apart(m, contact, device, seq, rec[parts - 1u])
	                ? let_go_marked(m, contact, p[0].direction, p[0].id) || fading_now(m, contact, p[0].direction, p[0].id)
	                : copy_let_go(m, contact, device, seq, &p[parts - 1u])))
		return FZN_MESSAGES_ERR_GONE;
	/* KEPT ALREADY under this place needs only its item. The same line
	 * another device wrote is found as the journal's absorb finds it, among
	 * the conversation's recent lines; one found nowhere is kept -- another
	 * line's under this place is not it (sec 2184). */
	if ((!stored_load(m, device, seq, buf, &s) || s.direction != p[0].direction
	     || memcmp(s.id, p[0].id, FZN_MESSAGE_ID_LEN) != 0 || memcmp(s.contact, contact, FZN_PUBKEY_LEN) != 0)
	    && !keep_line(m, contact, device, seq, fzn_record_issued_at(rec[parts - 1u]),
	                  &p[parts - 1u], body, body_len, parts, 1))
		return FZN_MESSAGES_ERR_BACKEND;
	/* TAKEN BACK BY ITS SENDER: its head is kept, and what it said is handed on no
	 * more. */
	if (fzn_messages_state(m, contact, p[0].direction, p[0].id) == FZN_MESSAGE_UNSENT)
		return FZN_MESSAGES_ERR_GONE;
	if (m->items && m->items->add && !m->items->add(m->items->ctx, contact, epoch, item, len))
		return FZN_MESSAGES_ERR_BACKEND;
	held = part_opens(m, contact, device, &p[parts - 1u]);
	if (!held && !wait_add(m, contact, epoch, device))
		return FZN_MESSAGES_ERR_BACKEND;
	if (waiting)
		*waiting = !held;
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_items_backfill(const fzn_messages_t *m, size_t *added)
{
	static uint8_t rbuf[FZN_RECORD_MAX_LEN], item[FZN_MESSAGES_ITEM_MAX];
	size_t d, n = 0;

	if (added)
		*added = 0;
	if (!ready(m) || !m->devices)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (!m->items || !m->items->add || load_number(m, "itemsbf", NOBODY) == 1u)
		return FZN_MESSAGES_OK;
	for (d = 0; d < m->device_count; d++) {
		const uint8_t *device = m->devices[d];
		uint64_t base = fzn_node_journal_base(m->journal, device, FZN_MESSAGE_STREAM);
		uint64_t to = fzn_node_journal_received(m->journal, device, FZN_MESSAGE_STREAM), seq;

		for (seq = base; seq <= to && seq > 0u; seq++) {
			fzn_message_part_t p;
			fzn_record_t r;
			size_t len = 0;

			if (!record_at(m, device, seq, rbuf, sizeof(rbuf), &r))
				return FZN_MESSAGES_ERR_JOURNAL;
			/* A LINE WHOLE IN THE WINDOW, and none whose first part is lost
			 * (sec 2178): its first part may sit below the
			 * base only if the cut split it, which it never does (sec 548). */
			if (fzn_record_kind(r) != FZN_MESSAGE_LINE_KIND
			    || !fzn_message_line_read(fzn_record_body(r), fzn_record_body_len(r), &p)
			    || p.part + 1u != p.parts || seq < base + p.parts - 1u
			    || (p.parts == 2u && lost_at(m, device, seq - 1u)))
				continue;
			if (is_gone(m, fzn_record_subject(r), p.epoch)
			    || copy_let_go(m, fzn_record_subject(r), device, seq, &p))
				continue;
			if (!item_from_journal(m, device, seq, p.parts, item, &len))
				return FZN_MESSAGES_ERR_JOURNAL;
			if (!m->items->add(m->items->ctx, fzn_record_subject(r), p.epoch, item, len))
				return FZN_MESSAGES_ERR_BACKEND;
			n++;
		}
	}
	if (!save_number(m, "itemsbf", NOBODY, 1u))
		return FZN_MESSAGES_ERR_BACKEND;
	if (added)
		*added = n;
	return FZN_MESSAGES_OK;
}

/* ---- reading --------------------------------------------------------- */

/* Record `seq` of `device`'s stream, into `buf`. */
static int record_at(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                     uint8_t *buf, size_t cap, fzn_record_t *rec)
{
	return fzn_node_journal_read(m->journal, device, FZN_MESSAGE_STREAM, seq, buf, cap, rec)
	       == FZN_RECORD_STORE_OK;
}

/* Whether record `seq` of `device`'s is one that says it is lost (sec 2178). */
static int lost_at(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t rec;

	return record_at(m, device, seq, buf, sizeof(buf), &rec) && fzn_record_nothing(rec);
}

/* What a walk has seen: each line once, by direction and id. */
static struct {
	uint8_t direction;
	uint8_t contact[FZN_PUBKEY_LEN];
	uint8_t id[FZN_MESSAGE_ID_LEN];
} seen[FZN_MESSAGES_WALK_MAX];

/* AND A TABLE OF THEM BY HASH, sec 2007: looked for one by one, the walk
 * cost its square -- 4096 lines unread compared 8 million times, which was
 * most of a year's unread counts. A slot holds a place in `seen` and the
 * walk it was put in by; a walk begins where a line is seen at place 0. */
#define SEEN_SLOTS (2u * FZN_MESSAGES_WALK_MAX)
static uint32_t seen_place[SEEN_SLOTS], seen_walk_of[SEEN_SLOTS], seen_walk;

static size_t seen_hash(uint8_t direction, const uint8_t contact[FZN_PUBKEY_LEN],
                        const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint32_t h = 2166136261u ^ direction;
	size_t i;

	for (i = 0; i < FZN_MESSAGE_ID_LEN; i++)
		h = (h ^ id[i]) * 16777619u;
	for (i = 0; i < 4u; i++)
		h = (h ^ contact[i]) * 16777619u;
	return h & (SEEN_SLOTS - 1u);
}

static int seen_before(size_t n, uint8_t direction, const uint8_t contact[FZN_PUBKEY_LEN],
                       const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	size_t slot, i;

	if (!n)
		return 0;
	for (slot = seen_hash(direction, contact, id); seen_walk_of[slot] == seen_walk;
	     slot = (slot + 1u) & (SEEN_SLOTS - 1u)) {
		i = seen_place[slot];
		if (i < n && seen[i].direction == direction
		    && memcmp(seen[i].id, id, FZN_MESSAGE_ID_LEN) == 0
		    && memcmp(seen[i].contact, contact, FZN_PUBKEY_LEN) == 0)
			return 1;
	}
	return 0;
}

static void see(size_t *n, uint8_t direction, const uint8_t contact[FZN_PUBKEY_LEN],
                const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	size_t slot;

	if (*n == 0u && ++seen_walk == 0u) {
		memset(seen_walk_of, 0, sizeof(seen_walk_of));
		seen_walk = 1u;
	}
	seen[*n].direction = direction;
	memcpy(seen[*n].contact, contact, FZN_PUBKEY_LEN);
	memcpy(seen[*n].id, id, FZN_MESSAGE_ID_LEN);
	for (slot = seen_hash(direction, contact, id); seen_walk_of[slot] == seen_walk;
	     slot = (slot + 1u) & (SEEN_SLOTS - 1u))
		;
	seen_walk_of[slot] = seen_walk;
	seen_place[slot] = (uint32_t)*n;
	(*n)++;
}

/* WHETHER THE LINE IS KEPT, answered by its mark, sec 2170: every line kept has one
 * (`mark_lines`), so a line held and a line new here cost one row, however long the
 * conversation. The index was walked from its newest, the whole of it for a line not
 * held, which is every line filed: 100000 lines filed one at a time walked ten
 * thousand million entries. A line let go is held while its entry is. */
int fzn_messages_held(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint64_t place;
	entry_t e;
	known_t k;

	if (!ready(m) || !contact || !id)
		return 0;
	if (known_load(m, contact, direction, id, &k) ? k.what == LINE_KEPT : load_number(m, "lineids", NOBODY) == 1u)
		return k.what == LINE_KEPT;
	return entry_find(m, contact, direction, id, &place, &e);
}

int fzn_messages_written_lately(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	entry_t e;
	uint64_t i, n, last;
	known_t k;

	if (!ready(m) || !contact || !id)
		return 0;
	/* A NEW LINE HAS NO MARK, sec 2170, which is one row and not the window's. */
	if (!known_load(m, contact, direction, id, &k) && load_number(m, "lineids", NOBODY) == 1u)
		return written_unindexed(m, contact, direction, id);
	n = count_of(m, contact);
	last = n > FZN_MESSAGES_REPEAT_WINDOW ? n - FZN_MESSAGES_REPEAT_WINDOW : 0u;
	for (i = n; i > last; i--)
		if (index_entry(m, contact, i - 1u, &e) && e.direction == direction
		    && memcmp(e.id, id, FZN_MESSAGE_ID_LEN) == 0)
			return 1;
	return written_unindexed(m, contact, direction, id);
}

int fzn_messages_line_writer(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                             const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t device[FZN_PUBKEY_LEN], int *readable)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	entry_t e;
	uint64_t place;

	if (!ready(m) || !contact || !id || !device || !readable)
		return 0;
	if (!entry_find(m, contact, direction, id, &place, &e) || !stored_load(m, e.device, e.seq, buf, &s))
		return 0;
	memcpy(device, s.device, FZN_PUBKEY_LEN);
	*readable = s.opened != 0;
	return 1;
}

fzn_messages_err_t fzn_messages_line_open(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                          const uint8_t id[FZN_MESSAGE_ID_LEN], const char *text, size_t len)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	entry_t e;
	uint64_t place;

	if (!ready(m) || !contact || !id || (!text && len) || len > FZN_MESSAGE_TEXT_MAX)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (!entry_find(m, contact, direction, id, &place, &e) || !stored_load(m, e.device, e.seq, buf, &s))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* OPEN ALREADY, or a trimmed month's head: its own text, or none, stands. */
	if (s.opened || is_gone(m, contact, s.epoch))
		return FZN_MESSAGES_OK;
	s.opened = 1u;
	s.text = (const uint8_t *)text;
	s.text_len = len;
	s.held = 0u;
	return stored_keep(m, &s) ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
}

/* NOT A LINE OF ITS OWN, to count unread: an unsend, a reaction, an edit, a vote or a poll's end,
 * each of which a client folds into the line it names -- counted, a line
 * edited once read as two unread (fuzzypickles, 2026-12-12). Listed all the
 * same, but an unsend, for the clients to fold. Told from the index by its
 * length first: every one is at least FOLDED_MIN bytes, a vote's taken back, the
 * shortest; a longer line's row is read to be sure. */
#define FOLDED_MIN (sizeof(FZN_MESSAGE_VOTE_SCHEME) - 1u + 2u * FZN_MESSAGE_ID_LEN)
static int folded(const fzn_messages_t *m, const entry_t *e)
{
	static uint8_t buf[STORED_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN];
	stored_t s;

	if (e->size < FOLDED_MIN || !stored_load(m, e->device, e->seq, buf, &s) || !s.opened)
		return 0;
	return fzn_message_unsend_parse((const char *)s.text, s.text_len, id)
	       || fzn_message_folded((const char *)s.text, s.text_len) || edit_gone(&s);
}

/* THE LINES NEWER THAN THE READ POSITION, each once: counted, and each of
 * `least` bytes handed to `each` where there is one. */
static fzn_messages_err_t unread_walk(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], size_t *count,
                                      int *more, size_t least,
                                      void (*each)(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t stime,
                                                   const char *text, size_t len),
                                      void *ctx)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	uint8_t read_id[FZN_MESSAGE_ID_LEN];
	entry_t e;
	uint64_t i, floor;
	size_t n_seen = 0;
	int has_read;

	if (!ready(m) || !contact || !count || !more)
		return FZN_MESSAGES_ERR_MALFORMED;
	*count = 0;
	*more = 0;
	has_read = fzn_messages_read_position(m, contact, read_id);
	/* COUNTED FROM THE INDEX, which names each line's direction and id, down to
	 * where a clear left nothing (sec 2159). */
	for (i = count_of(m, contact), floor = cleared_floor(m, contact); i > floor; i--) {
		if (!index_entry(m, contact, i - 1u, &e))
			continue;
		/* THE READ POSITION ENDS THE COUNT, whichever way its line went. */
		if (has_read && memcmp(e.id, read_id, FZN_MESSAGE_ID_LEN) == 0)
			return FZN_MESSAGES_OK;
		if (entry_let_go(m, contact, &e) || seen_before(n_seen, e.direction, contact, e.id))
			continue;
		if (n_seen >= FZN_MESSAGES_WALK_MAX) {
			*more = 1;
			return FZN_MESSAGES_OK;
		}
		see(&n_seen, e.direction, contact, e.id);
		if (e.direction != FZN_MESSAGE_IN || folded(m, &e) || (m->unheard && m->unheard(m->unheard_ctx, contact, e.id)))
			continue;
		(*count)++;
		if (each && e.size >= least && stored_load(m, e.device, e.seq, buf, &s) && s.opened)
			each(ctx, s.id, s.stime, (const char *)s.text, s.text_len);
	}
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_unread(const fzn_messages_t *m,
                                       const uint8_t contact[FZN_PUBKEY_LEN], size_t *count,
                                       int *more)
{
	return unread_walk(m, contact, count, more, 0, NULL, NULL);
}

fzn_messages_err_t fzn_messages_unread_lines(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                             size_t least,
                                             void (*each)(void *ctx, const uint8_t id[FZN_MESSAGE_ID_LEN],
                                                          uint64_t stime, const char *text, size_t len),
                                             void *ctx)
{
	size_t count = 0;
	int more = 0;

	return each ? unread_walk(m, contact, &count, &more, least, each, ctx) : FZN_MESSAGES_ERR_MALFORMED;
}

fzn_messages_err_t fzn_messages_said_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                        uint64_t *stime)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;
	entry_t e;
	uint64_t i, gone = 0;

	if (!ready(m) || !contact || !stime)
		return FZN_MESSAGES_ERR_MALFORMED;
	*stime = 0;
	for (i = count_of(m, contact); i > 0u && gone < FZN_MESSAGES_WALK_MAX; i--) {
		if (!index_entry(m, contact, i - 1u, &e))
			continue;
		if (entry_let_go(m, contact, &e)) {
			gone++;
			continue;
		}
		if (e.direction == FZN_MESSAGE_IN && !folded(m, &e) && stored_load(m, e.device, e.seq, buf, &s)) {
			*stime = placed(&s);
			break;
		}
	}
	return FZN_MESSAGES_OK;
}

/* The most texts one asking reads: 25 us each. */
#define SAID_READ 512u

fzn_messages_err_t fzn_messages_said_after(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                           fzn_messages_from_t *from, size_t least,
                                           int (*each)(void *ctx, const char *text, size_t len), void *ctx, int *found,
                                           int *more)
{
	static uint8_t buf[STORED_MAX];
	uint64_t n, looked = 0, texts = 0;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !from || !each || !found || !more)
		return FZN_MESSAGES_ERR_MALFORMED;
	*found = *more = 0;
	n = count_of(m, contact);
	/* WHERE THE LAST ASKING LEFT IT, while the line under that place is the one that was:
	 * a late one is put in its written place, and moves all above it. */
	if (from->at > n
	    || (from->at && (!index_entry(m, contact, from->at - 1u, &e) || memcmp(e.id, from->below, sizeof(from->below)) != 0)))
		from->at = from->sealed = 0;
	/* A LINE PASSED BY WITHOUT ITS KEY, sec 2209, is looked at once a key opened one: the
	 * place under it is the one that was, as all below where the last asking stopped are. */
	if (from->sealed && from->opened != opened_late)
		from->at = from->sealed - 1u;
	from->opened = opened_late;
	if (from->at < from->sealed)
		from->sealed = 0;
	/* ELSE THE FIRST WRITTEN AFTER, by halving: the index is in that order. A row that
	 * will not read counts as before, as `after_at` has it. */
	if (!from->at) {
		uint64_t hi = n;

		while (from->at < hi) {
			const uint64_t mid = from->at + (hi - from->at) / 2u;

			if (index_entry(m, contact, mid, &e) && stored_load(m, e.device, e.seq, buf, &s) && placed(&s) > from->after)
				hi = mid;
			else
				from->at = mid + 1u;
		}
	}
	for (; from->at < n; from->at++) {
		if (looked++ == FZN_MESSAGES_WALK_MAX || texts == SAID_READ) {
			*more = 1;
			break;
		}
		if (!index_entry(m, contact, from->at, &e) || e.direction != FZN_MESSAGE_IN || e.size < least || folded(m, &e)
		    || entry_let_go(m, contact, &e))
			continue;
		texts++;
		if (!stored_load(m, e.device, e.seq, buf, &s))
			continue;
		if (!s.opened && s.held && !from->sealed)
			from->sealed = from->at + 1u;
		if (s.opened && each(ctx, (const char *)s.text, s.text_len)) {
			*found = 1;
			break;
		}
	}
	if (from->at) {
		if (!index_entry(m, contact, from->at - 1u, &e))
			from->at = 0;
		else
			memcpy(from->below, e.id, sizeof(from->below));
	}
	return FZN_MESSAGES_OK;
}

/* A listing's line, from its stored row. */
static void fill(const fzn_messages_t *m, const stored_t *s, fzn_message_t *o)
{
	memcpy(o->contact, s->contact, FZN_PUBKEY_LEN);
	memcpy(o->device, s->device, FZN_PUBKEY_LEN);
	memcpy(o->id, s->id, FZN_MESSAGE_ID_LEN);
	o->direction = s->direction;
	o->stime = s->stime;
	o->written_at = s->written_at;
	o->seq = s->seq;
	o->state = fzn_messages_state(m, o->contact, o->direction, o->id);
	/* KEPT OPENED or not readable here: a line waiting for its key is a
	 * shell until the key arrives and opens its row. */
	o->readable = s->opened;
	o->text_len = s->opened ? s->text_len : 0u;
	if (o->text_len)
		memcpy(o->text, s->text, o->text_len);
	o->text[o->text_len] = '\0';
}

/* THE LINE `device` WROTE AT `seq` AS A PAGE'S LINE, unless seen before: 1
 * shown or skipped, 0 passed over, -1 when the page is full. A line whose
 * row will not read is passed over, as one whose record would not read
 * was. Every line's order names the line (sec 1987), so its row says what
 * is skipped or seen before. */
static int page_line(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                     size_t offset, fzn_message_t *out, size_t cap, size_t *count,
                     size_t *n_seen, size_t *skipped)
{
	static uint8_t buf[STORED_MAX];
	uint8_t unsent[FZN_MESSAGE_ID_LEN];
	stored_t s;

	if (!stored_load(m, device, seq, buf, &s) || seen_before(*n_seen, s.direction, s.contact, s.id)
	    || (s.opened && s.text_len == FZN_MESSAGE_UNSEND_LEN
	        && fzn_message_unsend_parse((const char *)s.text, s.text_len, unsent))
	    || edit_gone(&s) || stored_let_go(m, &s))
		return 0;
	if (*count == cap)
		return -1;
	see(n_seen, s.direction, s.contact, s.id);
	if (*skipped < offset) {
		(*skipped)++;
		return 1;
	}
	fill(m, &s, &out[(*count)++]);
	return 1;
}

/* THE SAME ENTRY TWICE, side by side: what a crash part way through a shift
 * leaves (`index_append`), shown once. */
static int entry_repeats(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                         uint64_t i, const entry_t *e)
{
	entry_t before;

	return i > 0u && index_entry(m, contact, i - 1u, &before)
	       && before.direction == e->direction
	       && memcmp(before.id, e->id, FZN_MESSAGE_ID_LEN) == 0;
}

/* ONE CONVERSATION'S PAGE, from the place below `i` down: `skip` distinct
 * lines passed first, then at most `cap` shown, a doubled entry once. A
 * line whose row will not read is passed over, as ever. */
static void page_places(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t i,
                        size_t skip, fzn_message_t *out, size_t cap, size_t *count, int *more)
{
	static uint8_t buf[STORED_MAX];
	const uint64_t floor = cleared_floor(m, contact);
	stored_t s;
	entry_t e;

	for (; i > floor; i--) {
		int loaded;

		if (!index_entry(m, contact, i - 1u, &e) || entry_let_go(m, contact, &e)
		    || entry_repeats(m, contact, i - 1u, &e) || hidden(m, &e))
			continue;
		/* AN EDIT LET GO WITH ITS LINE, sec 2080, is no line at all. */
		loaded = stored_load(m, e.device, e.seq, buf, &s);
		if (loaded && edit_gone(&s))
			continue;
		if (*count == cap) {
			*more = 1;
			return;
		}
		if (skip) {
			skip--;
			continue;
		}
		if (loaded && memcmp(s.contact, contact, FZN_PUBKEY_LEN) == 0)
			fill(m, &s, &out[(*count)++]);
	}
}

fzn_messages_err_t fzn_messages_page(const fzn_messages_t *m, const uint8_t *contact,
                                     size_t offset, fzn_message_t *out, size_t cap,
                                     size_t *count, int *more)
{
	uint64_t n;

	if (!ready(m) || !out || !count || !more || !m->devices || m->device_count == 0u
	    || cap > FZN_MESSAGES_PAGE_MAX)
		return FZN_MESSAGES_ERR_MALFORMED;
	*count = 0;
	*more = 0;
	/* ONE CONVERSATION, from its index, at any depth (sec 790). The only
	 * entry an index holds twice is one a crash part way through a shift
	 * left beside its copy, so a CLEAN index -- one no shift has touched
	 * since it began or was rebuilt -- holds none, and an offset is a
	 * place: a page costs its own lines however deep. Any other is
	 * walked from the newest, its doubles passed. */
	if (contact) {
		n = count_of(m, contact);
		/* LINES LET GO, sec 2158, are places an offset does not count. */
		if (!load_number(m, "clean", contact) || any_let_go(m, contact))
			page_places(m, contact, n, offset, out, cap, count, more);
		else if (offset < n)
			page_places(m, contact, n - offset, 0u, out, cap, count, more);
		return FZN_MESSAGES_OK;
	}
	/* EVERYONE'S, AT ANY DEPTH, sec 2006: the lines before `offset` passed a
	 * page at a time from the place each page ended, then the page. It was
	 * walked from the newest with every line seen held to show it once, and
	 * refused past FZN_MESSAGES_WALK_MAX -- so everybody's listing was an
	 * error past its 4096th line (fuzzypickles' year, 2026-12-24). */
	{
		static fzn_message_t one[1];
		fzn_messages_place_t place;
		size_t got = 0;
		fzn_messages_err_t err = fzn_messages_place_past(m, NULL, offset, &place);

		if (err != FZN_MESSAGES_OK)
			return err;
		/* A PAGE OF NONE says only whether one follows, as it did. */
		if (cap == 0u) {
			err = fzn_messages_page_after(m, NULL, &place, one, 1u, &got, more);
			*more = err == FZN_MESSAGES_OK && got > 0u;
			return err;
		}
		return fzn_messages_page_after(m, NULL, &place, out, cap, count, more);
	}
}

fzn_messages_err_t fzn_messages_place_past(const fzn_messages_t *m, const uint8_t *contact, size_t offset,
                                           fzn_messages_place_t *place)
{
	static fzn_message_t passed[FZN_MESSAGES_PAGE_MAX];
	size_t gone = 0, got = 0;
	uint64_t n;
	entry_t e;
	int on = 1;

	if (!ready(m) || !place)
		return FZN_MESSAGES_ERR_MALFORMED;
	memset(place, 0, sizeof(*place));
	if (!offset)
		return FZN_MESSAGES_OK;
	/* A CLEAN INDEX, an offset a place (sec 790): the line `offset` below
	 * the newest's end is the last passed. */
	if (contact && load_number(m, "clean", contact) && !any_let_go(m, contact)) {
		n = count_of(m, contact);
		place->begun = 2;
		if (offset < n && index_entry(m, contact, n - offset, &e)) {
			place->begun = 1;
			place->at = n - offset;
			memcpy(place->device, e.device, FZN_PUBKEY_LEN);
			place->seq = e.seq;
		}
		return FZN_MESSAGES_OK;
	}
	while (gone < offset) {
		const size_t want = offset - gone < FZN_MESSAGES_PAGE_MAX ? offset - gone : FZN_MESSAGES_PAGE_MAX;
		fzn_messages_err_t err = fzn_messages_page_after(m, contact, place, passed, want, &got, &on);

		if (err != FZN_MESSAGES_OK)
			return err;
		gone += got;
		if (gone < offset && (!on || !got)) {
			place->begun = 2;
			return FZN_MESSAGES_OK;
		}
	}
	return FZN_MESSAGES_OK;
}

/* WHETHER PLACE `j` HOLDS THE LINE `p` NAMES: of `contact`'s index, or of
 * every line's order for NULL. */
static int place_holds(const fzn_messages_t *m, const uint8_t *contact, uint64_t j,
                       const fzn_messages_place_t *p)
{
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t seq = 0;
	entry_t e;

	if (contact) {
		if (!index_entry(m, contact, j, &e))
			return 0;
		memcpy(device, e.device, FZN_PUBKEY_LEN);
		seq = e.seq;
	} else if (!all_entry(m, j, device, &seq)) {
		return 0;
	}
	return seq == p->seq && memcmp(device, p->device, FZN_PUBKEY_LEN) == 0;
}

/* WHERE THE LINE `p` NAMES IS NOW, among `n` places: where it was; else
 * higher, as a line put in below it in its written place moves it up (sec
 * 1987), the nearest first; else lower, for an index rebuilt since. 1 with
 * `*at`, 0 for a line held nowhere. */
static int place_find(const fzn_messages_t *m, const uint8_t *contact, const fzn_messages_place_t *p, uint64_t n,
                      uint64_t *at)
{
	uint64_t j;

	for (j = p->at; j < n; j++)
		if (place_holds(m, contact, j, p)) {
			*at = j;
			return 1;
		}
	for (j = p->at < n ? p->at : n; j > 0u; j--)
		if (place_holds(m, contact, j - 1u, p)) {
			*at = j - 1u;
			return 1;
		}
	return 0;
}

fzn_messages_err_t fzn_messages_page_after(const fzn_messages_t *m, const uint8_t *contact,
                                           fzn_messages_place_t *place, fzn_message_t *out, size_t cap,
                                           size_t *count, int *more)
{
	static uint8_t buf[STORED_MAX];
	uint8_t device[FZN_PUBKEY_LEN];
	uint64_t n, i, seq, floor;
	size_t n_seen = 0, skipped = 0;
	stored_t s;
	entry_t e;
	int r;

	if (!ready(m) || !place || !out || !count || !more || !m->devices || m->device_count == 0u || cap == 0u
	    || cap > FZN_MESSAGES_PAGE_MAX)
		return FZN_MESSAGES_ERR_MALFORMED;
	*count = 0;
	*more = 0;
	if (place->begun == 2)
		return FZN_MESSAGES_OK;
	n = contact ? count_of(m, contact) : load_number(m, "allsl", NOBODY);
	/* BELOW THE LAST LINE GIVEN, wherever it is now; from the newest for a
	 * place not begun, and from where it was for a line no longer held. */
	i = n;
	if (place->begun && !place_find(m, contact, place, n, &i))
		i = place->at < n ? place->at : n;
	floor = contact ? cleared_floor(m, contact) : 0u;
	for (; i > floor; i--) {
		if (contact) {
			if (!index_entry(m, contact, i - 1u, &e) || entry_let_go(m, contact, &e)
			    || entry_repeats(m, contact, i - 1u, &e) || hidden(m, &e))
				continue;
			/* A ROW THAT WILL NOT READ is passed over, as ever, and an
			 * edit let go with its line (sec 2080), which is no line. */
			if (!stored_load(m, e.device, e.seq, buf, &s) || memcmp(s.contact, contact, FZN_PUBKEY_LEN) != 0
			    || edit_gone(&s))
				continue;
			if (*count == cap) {
				*more = 1;
				break;
			}
			fill(m, &s, &out[(*count)++]);
			memcpy(device, e.device, FZN_PUBKEY_LEN);
			seq = e.seq;
		} else {
			if (!all_entry(m, i - 1u, device, &seq))
				continue;
			/* EACH LINE ONCE IN THE PAGE: every line's order may name one
			 * twice, a crash's doing, and not side by side. */
			r = page_line(m, device, seq, 0u, out, cap, count, &n_seen, &skipped);
			if (r < 0) {
				*more = 1;
				break;
			}
			if (r == 0)
				continue;
		}
		place->begun = 1;
		place->at = i - 1u;
		memcpy(place->device, device, FZN_PUBKEY_LEN);
		place->seq = seq;
	}
	return FZN_MESSAGES_OK;
}

int fzn_messages_conversation(const fzn_messages_t *m, uint64_t i, uint8_t contact[FZN_PUBKEY_LEN])
{
	if (!ready(m) || !contact || i >= load_number(m, "convs", NOBODY))
		return 0;
	return conversation_at(m, i, contact) ? 1 : -1;
}

/* How many chunks one walk for what is owed reads, but for those passed. */
#define OWED_LOOK 16u

fzn_messages_err_t fzn_messages_owed(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t what,
                                     uint64_t *at, fzn_message_t *out, size_t cap, size_t *count, int *more)
{
	static uint8_t buf[STORED_MAX];
	uint64_t n, i, c, end, left = OWED_LOOK;
	uint32_t block = 0;
	int have = 0, dirty = 0, ok = 1;
	passed_t p;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || what >= FZN_MESSAGES_OWED_KINDS || !at || !out || !count || !more || cap == 0u
	    || cap > FZN_MESSAGES_PAGE_MAX)
		return FZN_MESSAGES_ERR_MALFORMED;
	*count = 0;
	*more = 0;
	n = count_of(m, contact);
	for (i = *at; i < n && !*more; i = end) {
		int clean;

		c = i / FZN_MESSAGES_INDEX_CHUNK;
		end = (c + 1u) * FZN_MESSAGES_INDEX_CHUNK;
		if (!have || block != (uint32_t)(c / PASSED_CHUNKS)) {
			if (dirty && !passed_save(m, contact, what, block, &p))
				return FZN_MESSAGES_ERR_BACKEND;
			dirty = 0;
			have = 1;
			block = (uint32_t)(c / PASSED_CHUNKS);
			(void)passed_load(m, contact, what, block, &p);
		}
		if (passed_is(&p, c))
			continue;
		/* ENOUGH FOR ONE GO: the caller comes again, and may do something else first. */
		if (left == 0u) {
			*more = 1;
			end = i;
			break;
		}
		left--;
		/* FROM THE CHUNK'S START, or past what is said of its first lines. */
		clean = i == c * FZN_MESSAGES_INDEX_CHUNK;
		if (p.upto / FZN_MESSAGES_INDEX_CHUNK == c && p.upto >= i) {
			clean = 1;
			i = p.upto;
		}
		for (; i < end && i < n; i++) {
			if (!index_entry(m, contact, i, &e)) {
				if (row_failed) {
					ok = 0;
					break;
				}
				clean = 0;
				continue;
			}
			/* TOLD FROM THE INDEX where it can be, the state read for the rest. */
			if (e.direction != owed_direction(what) || (what == FZN_MESSAGES_OWED_FILED && memcmp(e.device, m->issuer, FZN_PUBKEY_LEN) != 0)
			    || entry_repeats(m, contact, i, &e)
			    || !owed_state(what, fzn_messages_state(m, contact, e.direction, e.id)))
				continue;
			if (*count == cap) {
				*more = 1;
				break;
			}
			clean = 0;
			/* A ROW THAT WILL NOT READ is passed over, as a page passes it,
			 * and its chunk is not: a trimmed line stays as a shell, so this
			 * is a fault, and the line may read next time. */
			if (stored_load(m, e.device, e.seq, buf, &s) && memcmp(s.contact, contact, FZN_PUBKEY_LEN) == 0)
				fill(m, &s, &out[(*count)++]);
		}
		if (*more || !ok) {
			end = i;
			break;
		}
		if (clean && i == end) {
			passed_set(&p, c, 1);
			dirty = 1;
		} else if (clean && p.upto != i) {
			p.upto = i;
			dirty = 1;
		}
	}
	*at = i < n ? i : n;
	if ((dirty && !passed_save(m, contact, what, block, &p)) || !ok)
		return FZN_MESSAGES_ERR_BACKEND;
	return FZN_MESSAGES_OK;
}

/* THE SET BUILT ONCE for a store from before it, sec 1989: every
 * conversation's lines walked, this user's not settled put in. */
static int owed_build(const fzn_messages_t *m)
{
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t c, n = load_number(m, "convs", NOBODY), i;
	entry_t e;

	for (c = 0; c < n; c++) {
		if (!conversation_at(m, c, contact)) {
			if (row_failed)
				return 0;
			continue;
		}
		for (i = 0; i < count_of(m, contact); i++)
			if (index_entry(m, contact, i, &e) && e.direction == FZN_MESSAGE_OUT
			    && !owed_none(fzn_messages_state(m, contact, e.direction, e.id))
			    && !owed_add(m, contact, e.device, e.seq, e.id))
				return 0;
	}
	return save_number(m, "owedv", NOBODY, 1u);
}

/* Newest written first, ties by id, as `written_before` orders a
 * conversation. */
static int owed_newer_first(const void *a, const void *b)
{
	const fzn_message_t *x = a, *y = b;

	if (x->stime != y->stime)
		return x->stime > y->stime ? -1 : 1;
	return -memcmp(x->id, y->id, FZN_MESSAGE_ID_LEN);
}

fzn_messages_err_t fzn_messages_unsettled(const fzn_messages_t *m,
                                          int (*each)(void *ctx, const fzn_message_t *line), void *ctx)
{
	static uint8_t buf[STORED_MAX];
	uint8_t e[OWED_ENTRY_LEN], id[FZN_MESSAGE_ID_LEN];
	fzn_message_t *held = NULL, *grown;
	size_t n_held = 0, cap = 0, k;
	uint64_t p, at;
	stored_t s;

	if (!ready(m) || !each)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (!owed_built(m) && !owed_build(m))
		return FZN_MESSAGES_ERR_BACKEND;
	/* FROM THE LAST DOWN, so a slot let go takes an entry already read. */
	for (p = load_number(m, "owedn", NOBODY); p > 0u; p--) {
		if (!owed_entry(m, p - 1u, e))
			continue;
		/* NOT ITS LINE'S PLACE: an entry twice, from a crash between an
		 * entry and its place, let go. */
		if (!owed_place(m, e, e + OWED_ID, &at) || at != p - 1u) {
			if (!owed_drop(m, p - 1u))
				goto backend;
			continue;
		}
		/* A ROW THAT WILL NOT READ is passed over and kept, as a listing
		 * passes it: a fault, and it may read next time. */
		if (!stored_load(m, e + OWED_DEVICE, fzn_get_be64(e + OWED_SEQ), buf, &s))
			continue;
		/* NOT THE LINE IT NAMES, SETTLED after all, or AN UNSEND or an edit
		 * let go with its line (sec 2080) -- never listed as a line -- let
		 * go. */
		if (memcmp(s.contact, e, FZN_PUBKEY_LEN) != 0 || s.direction != FZN_MESSAGE_OUT
		    || memcmp(s.id, e + OWED_ID, FZN_MESSAGE_ID_LEN) != 0
		    || owed_none(fzn_messages_state(m, s.contact, s.direction, s.id))
		    || (s.opened && fzn_message_unsend_parse((const char *)s.text, s.text_len, id)) || edit_gone(&s)) {
			if (!owed_take(m, e, e + OWED_ID))
				goto backend;
			continue;
		}
		/* LET GO BY THIS USER, sec 2158: sent still, and shown no more. */
		if (stored_let_go(m, &s))
			continue;
		if (n_held == cap) {
			cap = cap ? 2u * cap : 16u;
			if (!(grown = realloc(held, cap * sizeof(*held))))
				goto backend;
			held = grown;
		}
		fill(m, &s, &held[n_held++]);
	}
	if (n_held)
		qsort(held, n_held, sizeof(*held), owed_newer_first);
	for (k = 0; k < n_held; k++)
		if (!each(ctx, &held[k]) && !owed_take(m, held[k].contact, held[k].id))
			goto backend;
	free(held);
	return FZN_MESSAGES_OK;
backend:
	free(held);
	return FZN_MESSAGES_ERR_BACKEND;
}

fzn_messages_err_t fzn_messages_retell(const fzn_messages_t *m,
                                       const uint8_t contact[FZN_PUBKEY_LEN], uint64_t *at,
                                       size_t budget,
                                       void (*each)(void *ctx,
                                                    const uint8_t contact[FZN_PUBKEY_LEN],
                                                    uint8_t direction,
                                                    const uint8_t id[FZN_MESSAGE_ID_LEN],
                                                    uint32_t epoch, const uint8_t *text,
                                                    size_t len),
                                       void *ctx, int *more)
{
	static uint8_t buf[STORED_MAX];
	uint64_t n, i;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !at || !each || !more || budget == 0u)
		return FZN_MESSAGES_ERR_MALFORMED;
	*more = 0;
	n = count_of(m, contact);
	for (i = *at; i < n; i++) {
		if (budget-- == 0u) {
			*more = 1;
			break;
		}
		/* A ROW THAT WILL NOT READ, or a shell, has nothing to tell. */
		if (!index_entry(m, contact, i, &e) || entry_let_go(m, contact, &e) || entry_repeats(m, contact, i, &e)
		    || !stored_load(m, e.device, e.seq, buf, &s)
		    || memcmp(s.contact, contact, FZN_PUBKEY_LEN) != 0 || !s.opened || !s.text
		    || !s.text_len)
			continue;
		each(ctx, s.contact, s.direction, s.id, s.epoch, s.text, s.text_len);
	}
	*at = i > *at ? i : *at;
	return FZN_MESSAGES_OK;
}

int fzn_messages_last_marked(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                             const uint8_t device[FZN_PUBKEY_LEN], uint8_t direction,
                             uint64_t *place)
{
	entry_t e;
	uint64_t i;

	if (!ready(m) || !contact || !device || !place)
		return 0;
	/* FROM THE INDEX, which names each line's writer and direction: a
	 * state is read only for a line of theirs. */
	for (i = count_of(m, contact); i > 0u; i--)
		if (index_entry(m, contact, i - 1u, &e) && e.direction == direction
		    && memcmp(e.device, device, FZN_PUBKEY_LEN) == 0
		    && fzn_messages_state(m, contact, direction, e.id) != 0u) {
			*place = i - 1u;
			return 1;
		}
	return 0;
}

/*
 * EVERYTHING DERIVED, FROM NOTHING. A first pass removes what the journal's
 * records name -- each conversation's index, each line's state, each read
 * position -- and every device's cursor; then one absorb from the
 * beginning takes every stream in again, merged in the order the records
 * were written. Listing the rows to clear them would fail past any cap,
 * since nothing bounds them. A row for something the journal holds no
 * record of is not reached, and only a store written by something else
 * could hold one.
 */
static int lost_listed(const fzn_messages_t *m);
static const uint8_t *device_of(const fzn_messages_t *m, const uint8_t key[FZN_MESSAGE_PLACE_KEY_LEN]);

fzn_messages_err_t fzn_messages_reindex(const fzn_messages_t *m, size_t *marks)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	static uint64_t own_at[FZN_MESSAGES_DEVICES_MAX];
	uint64_t *at = m && m->work_at ? m->work_at : own_at;
	fzn_messages_err_t err;
	size_t d;

	if (!ready(m) || !m->store->remove || !m->devices
	    || m->device_count > (m->work_at ? m->work_cap : FZN_MESSAGES_DEVICES_MAX))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* A STREAM HELD FROM PART WAY, and nothing is cleared: the index is the
	 * only record of the lines below its base. sec 560. */
	for (d = 0; d < m->device_count; d++)
		if (fzn_node_journal_base(m->journal, m->devices[d], FZN_MESSAGE_STREAM) > 1u)
			return FZN_MESSAGES_ERR_WINDOW;
	/* A READING UNDER WAY ENDS WITH THE ORDER IT READ INTO, sec 2022, and
	 * a store with rows is at the new shape once the absorb rebuilds it:
	 * left at layout 2, the next begin would clear what it rebuilt. */
	if (!conversations_clear(m) || !all_clear(m) || !month_totals_clear(m))
		return FZN_MESSAGES_ERR_BACKEND;
	if (!all_mark_clear(m)
	    || (load_number(m, "layout", NOBODY) == LAYOUT_ROWS && !save_number(m, "layout", NOBODY, LAYOUT_LINES)))
		return FZN_MESSAGES_ERR_BACKEND;
	for (d = 0; d < m->device_count; d++) {
		uint64_t seq, held = fzn_node_journal_received(m->journal, m->devices[d],
		                                               FZN_MESSAGE_STREAM);
		uint8_t row[FZN_PUBKEY_LEN];

		for (seq = fzn_node_journal_base(m->journal, m->devices[d], FZN_MESSAGE_STREAM);
		     seq <= held; seq++) {
			fzn_message_mark_t mark;
			fzn_record_t rec;
			const uint8_t *contact;

			if (!record_at(m, m->devices[d], seq, buf, sizeof(buf), &rec))
				return FZN_MESSAGES_ERR_JOURNAL;
			contact = fzn_record_subject(rec);
			if (fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND) {
				if (!index_clear(m, contact))
					return FZN_MESSAGES_ERR_BACKEND;
			} else if (fzn_record_kind(rec) == FZN_MESSAGE_MARK_KIND
			           && fzn_message_mark_read(fzn_record_body(rec), fzn_record_body_len(rec),
			                                    &mark)) {
				if (!state_row(m, contact, mark.direction, mark.id, row)
				    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_STATE, row))
					return FZN_MESSAGES_ERR_BACKEND;
			} else if (fzn_record_kind(rec) == FZN_MESSAGE_READ_KIND) {
				if (!index_row(m, "read", contact, 0u, row)
				    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
					return FZN_MESSAGES_ERR_BACKEND;
			} else if (fzn_record_kind(rec) == FZN_MESSAGE_SEEN_KIND) {
				if (!index_row(m, "seen", contact, 0u, row)
				    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
					return FZN_MESSAGES_ERR_BACKEND;
			} else if (fzn_record_kind(rec) == FZN_MESSAGE_MEMBER_SEEN_KIND) {
				if (!index_row(m, "gseen", contact, 0u, row)
				    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row)
				    || !index_row(m, "gread", contact, 0u, row)
				    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
					return FZN_MESSAGES_ERR_BACKEND;
			} else if (fzn_record_kind(rec) == FZN_MESSAGE_CALL_KIND) {
				if (!index_row(m, "calls", contact, 0u, row)
				    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
					return FZN_MESSAGES_ERR_BACKEND;
			}
		}
		if (!index_row(m, "cursor", m->devices[d], 0u, row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
			return FZN_MESSAGES_ERR_BACKEND;
		at[d] = 0u;
	}
	/* EVERY NUMBER IS READ AGAIN from the first: none is still to be taken back. */
	if (backs_of(m) && !backs_save(m, 0u))
		return FZN_MESSAGES_ERR_BACKEND;
	err = fzn_messages_absorb(m, at, NULL, NULL, marks);
	return err != FZN_MESSAGES_OK || lost_listed(m) ? err : FZN_MESSAGES_ERR_BACKEND;
}

/* EVERY LINE'S ORDER READ INTO ITS NEW SHAPE A CHUNK AT A TIME, sec 2022:
 * each entry of the old, a conversation and a place there, as the line that
 * place holds (sec 1987). Read in one go, an entry a time, each entry saved
 * its chunk and the count again: 22000 lines held a phone's first start 1
 * to 3 minutes, answering nobody, and a start ended part way began again
 * from nothing.
 *
 * NOW A PLACE IS KEPT FOR THEM FIRST, the old entries' number rounded up to
 * whole chunks, and the count of every line's order says so at once; a
 * line written meanwhile goes in above it. Each step writes whole chunks
 * from the newest down, so a listing meanwhile reads a beginning of what it
 * will read once done, and saves the mark once: `allsup`, where the place
 * begins, how many chunks it has and how many are still to read. A start
 * ended part way goes on from the mark; a step cut between a chunk and the
 * mark writes the same chunk again. An entry that names no line -- a crash
 * of the old shape left it doubled or out of reach -- is kept empty, which
 * a listing passes over. Done, the old rows go, a step at a time too,
 * then the layout says so, then the mark.
 *
 * A PLACE MOVES ONLY BY A LINE PUT IN BELOW IT (`shift_up`) or a rebuild,
 * so an insertion reads what is left in one go first; a line appended
 * moves nothing.
 *
 * AND WHAT AN OLDER PROGRAM WROTE INTO THE OLD SHAPE SINCE: a store at this
 * layout opened again by a build from before it -- an update undone, a node
 * of an older package left running -- kept its new lines in the old rows
 * alone, and everyone's listing never had them. Their place is kept after
 * every line's order as it stands, from the next whole chunk, and read the
 * same way. */
#define ALL_MARK_LEN 24u

typedef struct {
	uint64_t base, chunks, left;
} all_mark_t;

static int all_mark_row(const fzn_messages_t *m, uint8_t row[FZN_PUBKEY_LEN])
{
	return index_row(m, "allsup", NOBODY, 0u, row);
}

static int all_mark_load(const fzn_messages_t *m, all_mark_t *k)
{
	uint8_t row[FZN_PUBKEY_LEN], b[ALL_MARK_LEN];
	size_t len = 0;

	if (!all_mark_row(m, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	    || len != sizeof(b))
		return 0;
	k->base = fzn_get_be64(b);
	k->chunks = fzn_get_be64(b + 8u);
	k->left = fzn_get_be64(b + 16u);
	return k->left <= k->chunks;
}

static int all_mark_save(const fzn_messages_t *m, const all_mark_t *k)
{
	uint8_t row[FZN_PUBKEY_LEN], b[ALL_MARK_LEN];

	fzn_put_be64(b, k->base);
	fzn_put_be64(b + 8u, k->chunks);
	fzn_put_be64(b + 16u, k->left);
	return all_mark_row(m, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b));
}

static int all_mark_clear(const fzn_messages_t *m)
{
	uint8_t row[FZN_PUBKEY_LEN];

	return all_mark_row(m, row) && m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row);
}

/* THE LAST CHUNK OF EVERY LINE'S ORDER FILLED OUT with empty entries, so
 * the place kept begins at a chunk of its own. */
static int all_pad(const fzn_messages_t *m, uint64_t n)
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[ALL_CHUNK_BYTES];
	size_t in_chunk = (size_t)(n % FZN_MESSAGES_INDEX_CHUNK), len = 0;

	all_held.valid = 0;
	spots_end();
	if (n / FZN_MESSAGES_INDEX_CHUNK > UINT32_MAX
	    || !index_row(m, "allslchk", NOBODY, (uint32_t)(n / FZN_MESSAGES_INDEX_CHUNK), row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk), &len)
	    || len < in_chunk * ALL_ENTRY_LEN)
		return 0;
	/* PAST THE COUNT, what a crash left of an append the count never
	 * followed is emptied too, or the place kept would list it. */
	memset(chunk + in_chunk * ALL_ENTRY_LEN, 0, sizeof(chunk) - in_chunk * ALL_ENTRY_LEN);
	return m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk));
}

/* A READING BEGUN where one is wanted and none is under way: 1 also when
 * none is wanted, 0 when the store refused. */
static int all_begin(const fzn_messages_t *m)
{
	const uint64_t layout = load_number(m, "layout", NOBODY);
	uint64_t old, have;
	all_mark_t k;

	if (layout < LAYOUT_ROWS || all_mark_load(m, &k))
		return 1;
	old = load_number(m, "alls", NOBODY);
	if (layout >= LAYOUT_LINES && old == 0u)
		return 1;
	/* AT LAYOUT 2 what the new rows hold is a reading's that a crash cut
	 * short, from before the mark: cleared. */
	if (layout == LAYOUT_ROWS && !all_clear_named(m, "allsl", "allslchk"))
		return 0;
	have = layout == LAYOUT_ROWS ? 0u : load_number(m, "allsl", NOBODY);
	if (have % FZN_MESSAGES_INDEX_CHUNK && !all_pad(m, have))
		return 0;
	k.base = (have + FZN_MESSAGES_INDEX_CHUNK - 1u) / FZN_MESSAGES_INDEX_CHUNK;
	k.chunks = k.left = (old + FZN_MESSAGES_INDEX_CHUNK - 1u) / FZN_MESSAGES_INDEX_CHUNK;
	if (k.base + k.chunks > UINT32_MAX)
		return 0;
	/* THE COUNT BEFORE THE MARK: cut between, the next begin keeps a place
	 * again past this one, which stays empty. */
	return save_number(m, "allsl", NOBODY, (k.base + k.chunks) * FZN_MESSAGES_INDEX_CHUNK)
	       && all_mark_save(m, &k);
}

/* UP TO `chunks` OF THE READING UNDER WAY, and `*left` what is left of it:
 * the chunks still to read, 1 while only old rows are left to remove, 0
 * once done and when none was under way. 0 when the store refused. */
static int all_step(const fzn_messages_t *m, uint64_t chunks, uint64_t *left)
{
	uint8_t row[FZN_PUBKEY_LEN], chunk[ALL_CHUNK_BYTES], contact[FZN_PUBKEY_LEN];
	uint64_t old, j, i, at;
	all_mark_t k;
	entry_t e;
	int reading;

	*left = 0u;
	if (!all_mark_load(m, &k))
		return 1;
	old = load_number(m, "alls", NOBODY);
	reading = k.left > 0u;
	for (; k.left > 0u && chunks > 0u; k.left--, chunks--) {
		j = k.left - 1u;
		memset(chunk, 0, sizeof(chunk));
		for (i = 0; i < FZN_MESSAGES_INDEX_CHUNK && j * FZN_MESSAGES_INDEX_CHUNK + i < old; i++) {
			if (!all_bytes(m, "allchnk", j * FZN_MESSAGES_INDEX_CHUNK + i, contact, &at)
			    || !index_entry(m, contact, at, &e))
				continue;
			memcpy(chunk + i * ALL_ENTRY_LEN, e.device, FZN_PUBKEY_LEN);
			fzn_put_be64(chunk + i * ALL_ENTRY_LEN + FZN_PUBKEY_LEN, e.seq);
		}
		all_held.valid = 0;
		spots_end();
		if (!index_row(m, "allslchk", NOBODY, (uint32_t)(k.base + j), row)
		    || !m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, chunk, sizeof(chunk)))
			return 0;
	}
	if (k.left > 0u) {
		*left = k.left;
		return all_mark_save(m, &k);
	}
	/* THE READING SAID DONE BEFORE AN OLD ROW GOES: with the mark left
	 * where the step began, the next read those chunks again from rows
	 * gone, and 96 of 22000 lines were listed nowhere. */
	if (reading && !all_mark_save(m, &k))
		return 0;
	/* THE OLD ROWS GO A STEP AT A TIME TOO, the newest first, the count
	 * following: 1375 removed in one go held the loop 2 s at load. A
	 * removal costs no sync, so a step takes 16 for each chunk it reads. */
	chunks = chunks > UINT64_MAX / 16u ? UINT64_MAX : chunks * 16u;
	for (old = (old + FZN_MESSAGES_INDEX_CHUNK - 1u) / FZN_MESSAGES_INDEX_CHUNK; old > 0u && chunks > 0u;
	     old--, chunks--)
		if (!index_row(m, "allchnk", NOBODY, (uint32_t)(old - 1u), row)
		    || !m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row))
			return 0;
	if (old > 0u) {
		*left = 1u;
		return save_number(m, "alls", NOBODY, old * FZN_MESSAGES_INDEX_CHUNK);
	}
	return all_clear_named(m, "alls", "allchnk") && save_number(m, "layout", NOBODY, LAYOUT_LINES)
	       && all_mark_clear(m);
}

/* WHAT IS LEFT OF A READING, read in one go. */
static int all_settle(const fzn_messages_t *m)
{
	uint64_t left = 0;

	return all_begin(m) && all_step(m, UINT64_MAX, &left);
}

/* EVERY LINE INDEXED BEFORE MARKS, marked, once, sec 575: a store whose
 * lines came before marks would otherwise find an old line's other copy
 * only among the recent entries. */
static fzn_messages_err_t mark_lines(const fzn_messages_t *m)
{
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t n_conv, c, i, n;

	if (load_number(m, "lineids", NOBODY) == 1u)
		return FZN_MESSAGES_OK;
	n_conv = load_number(m, "convs", NOBODY);
	for (c = 0; c < n_conv; c++) {
		if (!conversation_at(m, c, contact)) {
			if (row_failed)
				return FZN_MESSAGES_ERR_BACKEND;
			continue;
		}
		n = count_of(m, contact);
		for (i = 0; i < n; i++) {
			entry_t e;

			if (index_entry(m, contact, i, &e) ? !line_mark(m, contact, e.direction, e.id, e.device, e.seq) : row_failed)
				return FZN_MESSAGES_ERR_BACKEND;
		}
	}
	return save_number(m, "lineids", NOBODY, 1u) ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
}

/* EVERY MONTH'S LINES AND BYTES SUMMED, once, sec 793, for a store whose
 * lines came before the sums were kept: cleared first, so a build cut
 * short is begun again rather than counted twice. */
static fzn_messages_err_t sum_months(const fzn_messages_t *m)
{
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t n_conv, c, i, n;

	if (load_number(m, "totals", NOBODY) == 1u)
		return FZN_MESSAGES_OK;
	if (!month_totals_clear(m))
		return FZN_MESSAGES_ERR_BACKEND;
	n_conv = load_number(m, "convs", NOBODY);
	for (c = 0; c < n_conv; c++) {
		if (!conversation_at(m, c, contact)) {
			if (row_failed)
				return FZN_MESSAGES_ERR_BACKEND;
			continue;
		}
		n = count_of(m, contact);
		for (i = 0; i < n; i++) {
			entry_t e;

			if (index_entry(m, contact, i, &e)
			            ? !entry_repeats(m, contact, i, &e) && !month_total_add(m, e.epoch, e.size) : row_failed)
				return FZN_MESSAGES_ERR_BACKEND;
		}
	}
	return save_number(m, "totals", NOBODY, 1u) ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
}

/* EVERY LINE LOOKED AT for what is owed, once, a walk's worth a call, sec 2170: a store
 * from before had one floor to a conversation, and the first round after it was opened
 * would look at all that is above it. `*left` 0 once done, else 1. Begun again by a
 * start that ends part way, over what is not passed yet. */
static fzn_messages_err_t owed_look(const fzn_messages_t *m, uint64_t *left)
{
	static fzn_message_t page[FZN_MESSAGES_PAGE_MAX];
	static struct {
		const fzn_persist_ops_t *store;
		uint64_t conv, at;
		uint8_t what;
	} where;
	uint8_t contact[FZN_PUBKEY_LEN];
	fzn_messages_err_t err;
	size_t count = 0;
	int more = 0;

	*left = 0u;
	if (load_number(m, "passv", NOBODY) == 1u)
		return FZN_MESSAGES_OK;
	if (where.store != m->store) {
		memset(&where, 0, sizeof(where));
		where.store = m->store;
	}
	if (where.conv >= load_number(m, "convs", NOBODY)) {
		where.store = NULL;
		return save_number(m, "passv", NOBODY, 1u) ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
	}
	*left = 1u;
	if (!conversation_at(m, where.conv, contact)) {
		if (row_failed)
			return FZN_MESSAGES_ERR_BACKEND;
		where.conv++;
		return FZN_MESSAGES_OK;
	}
	err = fzn_messages_owed(m, contact, where.what, &where.at, page, FZN_MESSAGES_PAGE_MAX, &count, &more);
	if (err != FZN_MESSAGES_OK || more)
		return err;
	where.at = 0;
	if (++where.what == FZN_MESSAGES_OWED_KINDS) {
		where.what = 0;
		where.conv++;
	}
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_upgrade_step(const fzn_messages_t *m, size_t chunks, uint64_t *left,
                                             uint64_t *total)
{
	all_mark_t k;

	if (!left)
		return FZN_MESSAGES_ERR_MALFORMED;
	*left = 0u;
	if (total)
		*total = 0u;
	if (!ready(m))
		return FZN_MESSAGES_ERR_MALFORMED;
	if (!all_begin(m))
		return FZN_MESSAGES_ERR_BACKEND;
	if (total && all_mark_load(m, &k))
		*total = k.chunks;
	if (!all_step(m, chunks, left))
		return FZN_MESSAGES_ERR_BACKEND;
	if (*left)
		return FZN_MESSAGES_OK;
	if (!ahead_step(m, chunks > SIZE_MAX / FZN_MESSAGES_INDEX_CHUNK ? SIZE_MAX : chunks * FZN_MESSAGES_INDEX_CHUNK, left))
		return FZN_MESSAGES_ERR_BACKEND;
	return *left ? FZN_MESSAGES_OK : owed_look(m, left);
}

/* WHAT AN UPGRADE ENDS WITH, whichever way it came. */
static fzn_messages_err_t upgrade_done(const fzn_messages_t *m)
{
	fzn_messages_err_t err = mark_lines(m);

	if (err == FZN_MESSAGES_OK && !ahead_settle(m))
		err = FZN_MESSAGES_ERR_BACKEND;
	if (err == FZN_MESSAGES_OK)
		err = sum_months(m);
	return err == FZN_MESSAGES_OK ? mend_unsent_edits(m) : err;
}

fzn_messages_err_t fzn_messages_upgrade(const fzn_messages_t *m, int *rebuilt)
{
	fzn_messages_err_t err;

	if (!rebuilt)
		return FZN_MESSAGES_ERR_MALFORMED;
	*rebuilt = 0;
	if (!ready(m))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* AT THIS LAYOUT, what an older program wrote since read in, sec 2022. */
	if (load_number(m, "layout", NOBODY) >= LAYOUT_LINES)
		return all_settle(m) ? upgrade_done(m) : FZN_MESSAGES_ERR_BACKEND;
	/* ROWS KEPT, EVERY LINE'S ORDER BY PLACE: read into its new shape, the
	 * journal not asked, since it may hold a window only -- what is left of
	 * it, in one go; `fzn_messages_upgrade_step` reads it a step at a time. */
	if (load_number(m, "layout", NOBODY) == LAYOUT_ROWS)
		return all_settle(m) ? upgrade_done(m) : FZN_MESSAGES_ERR_BACKEND;
	err = fzn_messages_reindex(m, NULL);
	if (err != FZN_MESSAGES_OK)
		return err;
	if (!save_number(m, "layout", NOBODY, LAYOUT_LINES))
		return FZN_MESSAGES_ERR_BACKEND;
	/* A NEW STORE has nothing to rebuild, and says so. */
	*rebuilt = load_number(m, "convs", NOBODY) > 0u;
	return upgrade_done(m);
}

/* ---- trimming, by the rules, sec 531 ------------------------------------- */

/* Months one conversation's walk keeps account of; a conversation spanning
 * more has its older months stay, never trimmed for want of room. */
#define TRIM_MONTHS 512u

/* Whether entry `e`, the rule's `counted`th line with `bytes` before it, is
 * within the rule's limit at `now_us`. AGE IS BY THE MONTH: a line is within
 * when any of its month is, so a prune takes only months wholly older, and
 * a keep protects every month it touches. */
static int trim_within(const fzn_retain_rule_t *r, const entry_t *e, uint64_t counted, uint64_t bytes,
                       uint64_t now_us)
{
	uint64_t end_us;

	switch (r->limit) {
	case FZN_RETAIN_AGE:
		end_us = fzn_message_epoch_start(e->epoch + 1u) * 1000u;
		return end_us >= now_us || now_us - end_us <= r->value;
	case FZN_RETAIN_SIZE:
		return bytes < r->value;
	case FZN_RETAIN_COUNT:
		return counted < r->value;
	}
	return 1;
}

/* ONE CONVERSATION OF A TRIM, the `c`th; `counted` and `bytes` the
 * trim's room, a count per rule. */
static fzn_messages_err_t trim_one(const fzn_messages_t *m, const fzn_retain_rule_t *rules,
                                   size_t n_rules, const totals_t *totals, uint64_t c, int drops,
                                   uint32_t current, uint64_t now_us, uint64_t *counted,
                                   uint64_t *bytes, fzn_messages_trim_tally_t *tally)
{
	static struct {
		uint32_t epoch;
		int stays;
		uint64_t bytes;
		/* THE RULE that had its newest line go, for `on_gone`. */
		const fzn_retain_rule_t *by;
	} months[TRIM_MONTHS];
	uint8_t contact[FZN_PUBKEY_LEN];
	int applies[FZN_RETAIN_RULES_MAX], any = 0, trimmed = 0;
	size_t n_months = 0, k, r;
	uint64_t i;

	if (!conversation_at(m, c, contact)) {
		tally->passed += (size_t)!row_failed;
		return row_failed ? FZN_MESSAGES_ERR_BACKEND : FZN_MESSAGES_OK;
	}
	/* WHICH RULES REACH IT, sec 793: one naming it, each or all, or a
	 * default where none names it. */
	for (r = 0; r < n_rules; r++) {
		applies[r] = fzn_retain_applies_to(rules, n_rules, r, FZN_RETAIN_MESSAGES, contact);
		any |= applies[r];
		counted[r] = bytes[r] = 0u;
	}
	if (!any && !drops)
		return FZN_MESSAGES_OK;
	/* NEWEST FIRST: a line goes when a prune rule marks it and no keep
	 * rule protects it, and a MONTH goes when every line of it goes. Its
	 * key is the unit: no part of a month is deleted. */
	for (i = count_of(m, contact); i > 0u; i--) {
		entry_t e;
		int pruned = 0, kept = 0, shown;
		const fzn_retain_rule_t *by = NULL;

		/* ONE WHOSE ROW IS DAMAGED is counted as none, sec 2440: what is kept so is a line
		 * too many, where the whole store was trimmed no more. */
		if (!index_entry(m, contact, i - 1u, &e)) {
			if (row_failed)
				return FZN_MESSAGES_ERR_BACKEND;
			tally->passed++;
			continue;
		}
		shown = !entry_let_go(m, contact, &e);
		for (r = 0; r < n_rules; r++) {
			int within;

			if (!applies[r])
				continue;
			within = rules[r].all_contacts
			                 ? all_within(&rules[r], totals, e.epoch, now_us)
			                 : trim_within(&rules[r], &e, counted[r], bytes[r], now_us);
			if (rules[r].kind == FZN_RETAIN_PRUNE && !within) {
				if (!pruned)
					by = &rules[r];
				pruned = 1;
			}
			if (rules[r].kind == FZN_RETAIN_KEEP && within)
				kept = 1;
			/* ONE THIS USER LET GO, sec 2158, is nothing a rule counts. */
			counted[r] += (uint64_t)shown;
			bytes[r] += shown ? e.size : 0u;
		}
		for (k = 0; k < n_months && months[k].epoch != e.epoch; k++)
			;
		if (k == n_months) {
			if (n_months == TRIM_MONTHS)
				continue;
			months[n_months].epoch = e.epoch;
			months[n_months].stays = 0;
			months[n_months].bytes = 0;
			months[n_months].by = by;
			n_months++;
		}
		months[k].bytes += shown ? e.size : 0u;
		if (kept || (!pruned && !drops))
			months[k].stays = 1;
	}
	/* THE CURRENT MONTH IS NEVER TRIMMED, as a log's open file is never
	 * pruned: its key is the one new lines are sealed under. */
	for (k = 0; k < n_months; k++) {
		fzn_messages_err_t err;

		if (months[k].stays || months[k].epoch >= current
		    || is_gone(m, contact, months[k].epoch))
			continue;
		err = fzn_messages_forget_epoch(m, contact, months[k].epoch);
		if (err != FZN_MESSAGES_OK)
			return err;
		if (!set_gone(m, contact, months[k].epoch))
			return FZN_MESSAGES_ERR_BACKEND;
		tally->months++;
		trimmed = 1;
		if (m->on_gone)
			m->on_gone(m->on_gone_ctx,
			           months[k].by ? months[k].by : fzn_retain_drop_of(rules, n_rules, FZN_RETAIN_MESSAGES),
			           months[k].bytes);
	}
	tally->conversations += (size_t)trimmed;
	/* TOLD, sec 2012: the lines are shells now, and a list kept open shows
	 * them as they were until something else moves. */
	if (trimmed && m->on_trimmed)
		m->on_trimmed(m->on_trimmed_ctx, contact);
	return FZN_MESSAGES_OK;
}

fzn_messages_err_t fzn_messages_trim(const fzn_messages_t *m, const fzn_retain_rule_t *rules,
                                     size_t n_rules, uint64_t now_ms,
                                     fzn_messages_trim_tally_t *tally)
{
	uint64_t counted[FZN_RETAIN_RULES_MAX], bytes[FZN_RETAIN_RULES_MAX];
	uint64_t n_conv, c;
	totals_t totals;
	fzn_messages_err_t err = FZN_MESSAGES_OK;
	int drops;

	if (!ready(m) || (!rules && n_rules) || n_rules > FZN_RETAIN_RULES_MAX || !tally)
		return FZN_MESSAGES_ERR_MALFORMED;
	memset(tally, 0, sizeof(*tally));
	if (!n_rules)
		return FZN_MESSAGES_OK;
	/* UNDER A DROP POLICY a month stays only where a keep rule covers a
	 * line of it, sec 566. */
	drops = fzn_retain_policy_drops(rules, n_rules, FZN_RETAIN_MESSAGES);
	n_conv = load_number(m, "convs", NOBODY);
	/* EVERY CONTACT'S TOGETHER, sec 793, summed once for the trim. */
	memset(&totals, 0, sizeof(totals));
	if (needs_totals(rules, n_rules, FZN_RETAIN_MESSAGES))
		(void)totals_load(m, &totals);
	/* EACH TRIED, sec 2440, whatever came of the one before it. */
	for (c = 0; c < n_conv; c++) {
		const fzn_messages_err_t one = trim_one(m, rules, n_rules, &totals, c, drops, fzn_message_epoch_of(now_ms),
		                                        now_ms * 1000u, counted, bytes, tally);

		if (err == FZN_MESSAGES_OK)
			err = one;
	}
	totals_free(&totals);
	return err;
}

fzn_messages_err_t fzn_messages_wanted(const fzn_messages_t *m, const fzn_retain_rule_t *rules,
                                       size_t n_rules, uint64_t now_ms,
                                       const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                                       int *wanted)
{
	uint64_t counted[FZN_RETAIN_RULES_MAX], bytes[FZN_RETAIN_RULES_MAX], i;
	int applies[FZN_RETAIN_RULES_MAX], any = 0, pruned = 0, kept = 0, drops;
	totals_t totals;
	entry_t month;
	size_t r;

	if (!ready(m) || !contact || !wanted || (!rules && n_rules)
	    || n_rules > FZN_RETAIN_RULES_MAX)
		return FZN_MESSAGES_ERR_MALFORMED;
	*wanted = 0;
	if (is_gone(m, contact, epoch))
		return FZN_MESSAGES_OK;
	*wanted = 1;
	drops = fzn_retain_policy_drops(rules, n_rules, FZN_RETAIN_MESSAGES);
	/* A HOST THAT KEEPS NONE OF THIS CONVERSATION wants none of it, this
	 * month's least of all, sec 886: a delivery is refused by the same
	 * answer (sec 613), and a sibling's copy must not bring in what the
	 * refusal kept out. */
	if (drops && !fzn_messages_keeps(rules, n_rules, contact)) {
		*wanted = 0;
		return FZN_MESSAGES_OK;
	}
	/* THE CURRENT MONTH IS NEVER TRIMMED, so it is always wanted; and what this user
	 * keeps is of no month (sec 2185), which no rule lets go. */
	if (epoch >= fzn_message_epoch_of(now_ms) || epoch == FZN_MESSAGE_SLIP_EPOCH)
		return FZN_MESSAGES_OK;
	for (r = 0; r < n_rules; r++) {
		applies[r] = fzn_retain_applies_to(rules, n_rules, r, FZN_RETAIN_MESSAGES, contact);
		any |= applies[r];
		counted[r] = bytes[r] = 0u;
	}
	if (!any && !drops)
		return FZN_MESSAGES_OK;
	/* WHAT IS NEWER, as the trim would have counted it before the month's
	 * newest line: the lines held of later months. Lines of the month
	 * itself that are newer than its newest are none, and lines of later
	 * months not held here yet are not counted, so this errs toward
	 * fetching -- never refusing a month the trim would keep. */
	for (i = count_of(m, contact); i > 0u; i--) {
		entry_t e;

		if (!index_entry(m, contact, i - 1u, &e)) {
			if (row_failed)
				return FZN_MESSAGES_ERR_BACKEND;
			continue;
		}
		if (e.epoch <= epoch)
			continue;
		for (r = 0; r < n_rules; r++)
			if (applies[r]) {
				counted[r]++;
				bytes[r] += e.size;
			}
	}
	/* THE MONTH'S NEWEST LINE, at the month's end: it stays when any line
	 * of the month would, and so does the month. */
	memset(&month, 0, sizeof(month));
	month.epoch = epoch;
	/* EVERY CONTACT'S TOGETHER, sec 793, from the sums of the months held:
	 * those not here yet are not counted, as above. */
	memset(&totals, 0, sizeof(totals));
	if (needs_totals(rules, n_rules, FZN_RETAIN_MESSAGES))
		(void)totals_load(m, &totals);
	for (r = 0; r < n_rules; r++) {
		int within;

		if (!applies[r])
			continue;
		within = rules[r].all_contacts
		                 ? all_within(&rules[r], &totals, epoch, now_ms * 1000u)
		                 : trim_within(&rules[r], &month, counted[r], bytes[r], now_ms * 1000u);
		if (rules[r].kind == FZN_RETAIN_PRUNE && !within)
			pruned = 1;
		if (rules[r].kind == FZN_RETAIN_KEEP && within)
			kept = 1;
	}
	totals_free(&totals);
	*wanted = kept || (!pruned && !drops);
	return FZN_MESSAGES_OK;
}

int fzn_messages_keeps(const fzn_retain_rule_t *rules, size_t n_rules,
                       const uint8_t contact[FZN_PUBKEY_LEN])
{
	size_t r;

	if (!contact || (!rules && n_rules))
		return 0;
	if (!fzn_retain_policy_drops(rules, n_rules, FZN_RETAIN_MESSAGES))
		return 1;
	for (r = 0; r < n_rules; r++)
		if (rules[r].kind == FZN_RETAIN_KEEP
		    && fzn_retain_applies_to(rules, n_rules, r, FZN_RETAIN_MESSAGES, contact))
			return 1;
	return 0;
}

int fzn_messages_each_line(const fzn_messages_t *m, uint64_t now_ms, fzn_retain_held_fn fn, void *ctx)
{
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t n_conv, c, i, k, from, n;
	entry_t e;

	if (!ready(m) || !fn)
		return 0;
	n_conv = load_number(m, "convs", NOBODY);
	for (c = 0; c < n_conv; c++) {
		if (!conversation_at(m, c, contact)) {
			if (row_failed)
				return 0;
			continue;
		}
		/* A MONTH'S LINES TOGETHER, the newest month first: how many there are says how far
		 * apart they are told. A line written late lies where it was written (sec 725). */
		for (i = count_of(m, contact); i > 0u; i = from) {
			uint32_t epoch;
			uint64_t start, end;

			from = i - 1u;
			if (!index_entry(m, contact, i - 1u, &e)) {
				if (row_failed)
					return 0;
				continue;
			}
			epoch = e.epoch;
			for (; from > 0u; from--) {
				if (!index_entry(m, contact, from - 1u, &e)) {
					if (row_failed)
						return 0;
					break;
				}
				if (e.epoch != epoch)
					break;
			}
			if (is_gone(m, contact, epoch))
				continue;
			start = fzn_message_epoch_start(epoch);
			end = fzn_message_epoch_start(epoch + 1u);
			if (end > now_ms)
				end = now_ms > start ? now_ms : start;
			n = i - from;
			for (k = 0; k < n; k++) {
				if (!index_entry(m, contact, i - 1u - k, &e))
					return 0;
				if (entry_let_go(m, contact, &e))
					continue;
				if (!fn(ctx, contact, NULL, 0u, (end - (end - start) * k / n) * 1000u, e.size))
					return 1;
			}
		}
	}
	return 1;
}

int fzn_messages_holder(const fzn_retain_rule_t *rules, size_t n_rules, uint64_t now_ms,
                        const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, fzn_retain_rule_t *rule)
{
	const uint64_t now_us = now_ms * 1000u, end_us = fzn_message_epoch_start(epoch + 1u) * 1000u;
	const uint64_t age = now_us > end_us ? now_us - end_us : 0u;
	size_t r;

	if (!contact || !rule || (!rules && n_rules))
		return 0;
	for (r = 0; r < n_rules; r++)
		if (rules[r].kind == FZN_RETAIN_KEEP
		    && fzn_retain_applies_to(rules, n_rules, r, FZN_RETAIN_MESSAGES, contact)
		    && (rules[r].limit != FZN_RETAIN_AGE || age <= rules[r].value)) {
			*rule = rules[r];
			return 1;
		}
	for (r = 0; r < n_rules; r++)
		if (rules[r].kind == FZN_RETAIN_POLICY && rules[r].data == FZN_RETAIN_MESSAGES && !rules[r].drop) {
			*rule = rules[r];
			return 1;
		}
	return 0;
}

fzn_messages_err_t fzn_messages_line_item(const fzn_messages_t *m,
                                          const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq,
                                          uint8_t *out, size_t cap, size_t *len)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;

	if (!ready(m) || !device || !out || !len || cap < FZN_MESSAGES_ITEM_MAX)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (!stored_load(m, device, seq, buf, &s))
		return FZN_MESSAGES_ERR_MALFORMED;
	return item_from_journal(m, device, seq, s.parts, out, len) ? FZN_MESSAGES_OK
	                                                            : FZN_MESSAGES_ERR_WINDOW;
}

/* THE LINES WHOSE RECORDS ARE LOST listed again by their rows, where a store has them: the
 * journal, which the rest is listed by, no longer says what they were. */
static int lost_listed(const fzn_messages_t *m)
{
	static uint8_t buf[STORED_MAX];
	fzn_journal_lost_t run;
	uint64_t n = 0, seq;
	stored_t s;

	memset(&run, 0, sizeof(run));
	while (fzn_node_journal_lost_next(m->journal, &run, &n)) {
		if (run.stream != FZN_MESSAGE_STREAM || run.gone || !device_of(m, run.key))
			continue;
		for (seq = run.at; seq < run.at + n; seq++)
			if (stored_load(m, run.key, seq, buf, &s) && !line_marked(m, s.contact, s.direction, s.id)
			    && (!index_append(m, s.contact, run.key, seq, placed(&s), s.direction, s.id, s.epoch, s.text_len)
			        || !month_total_add(m, s.epoch, s.text_len)))
				return 0;
	}
	return 1;
}

int fzn_messages_has(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;

	return ready(m) && device
	       && (stored_load(m, device, seq, buf, &s) || (stored_load(m, device, seq + 1u, buf, &s) && s.parts == 2u));
}

/* ---- lines let go, and conversations cleared, secs 2158 and 2159 --------------- */

/* EVERY WAY A LINE COMES asks here whether this user let it go: this host's own
 * listing and counting (`entry_let_go`), another of the user's hosts giving its
 * copy by the journal or by bucket (`copy_let_go`), and a contact or a group
 * giving it again (`let_go_marked`). TWO ANSWERS, for what each costs: a line let
 * go by itself is marked, one row a line; a conversation cleared is a place in
 * each stream its lines were written on, one row however many lines, and asked of
 * a line by where it was written.
 *
 * THEN IT IS ERASED, in steps (`fzn_messages_let_go_step`): a row each says what
 * is still to do, so a restart goes on with it. What another of the user's devices
 * let go is only hidden, its items set aside out of the exchange, until `hold_ms`
 * is over; `fzn_messages_let_go_undo` brings that back.
 *
 * Rows are `messages/line_record.situ`'s fzn_message_cleared and fzn_message_due. */

#define CLEARED_HEAD 75u
#define DUE_LEN 144u
/* How long until something that could not be erased is tried again, and how long a
 * line let go before it was sent is still waited for. */
#define DUE_AGAIN_MS (60u * 60u * 1000u)
#define DUE_FILE_AGAIN_MS (60u * 1000u)
#define DUE_UNSENT_MS (7u * 24u * 60u * 60u * 1000u)
/* A step's most: entries walked, rows erased, or a month's items judged. A row erased is
 * some four writes, and at 256 a step held the loop a quarter of a second (sec 2170). */
#define STEP_ENTRIES 4096u
#define STEP_ERASED 48u
#define STEP_ITEMS 256u
/* How far past a line its edits and reactions are looked for. */
#define ABOUT_MAX 4096u

/* A clear that stands. */
typedef struct cleared {
	uint8_t signer[FZN_PUBKEY_LEN], act[32];
	uint64_t issued;
	uint32_t epoch;
	size_t n;
	fzn_message_place_t places[FZN_MESSAGE_CLEAR_PLACES_MAX];
} cleared_t;

/* ONE CONVERSATION'S CLEARS, held, since a walk asks them of each line. */
static struct {
	int valid;
	const fzn_persist_ops_t *store;
	uint8_t contact[FZN_PUBKEY_LEN];
	cleared_t *c;
	size_t n, room;
	/* One of them says of a record this host has not come to. */
	int open;
} cleared_held;

typedef struct due {
	uint8_t what, stage, taken_back, contact[FZN_PUBKEY_LEN], direction, id[FZN_MESSAGE_ID_LEN];
	uint32_t epoch;
	uint8_t signer[FZN_PUBKEY_LEN], act[32];
	uint64_t taken, next;
} due_t;

#define DUE_LINE 1u
#define DUE_CLEAR 2u
#define DUE_TELL 3u
#define DUE_SET_ASIDE 1u
#define DUE_HELD 2u
#define DUE_ERASE 3u

/* WHEN THE NEXT THING IS DUE, so that a step with nothing due reads nothing. */
static struct {
	int valid;
	const fzn_persist_ops_t *store;
	uint64_t next;
} due_known;

static int is_act(uint32_t kind)
{
	return kind == FZN_MESSAGE_LET_GO_KIND || kind == FZN_MESSAGE_CLEAR_KIND;
}

static uint64_t letgo_number(const fzn_messages_t *m, const char *what, const uint8_t key[FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];
	size_t len = 0;

	if (!index_row(m, what, key, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, sizeof(b), &len) || len != sizeof(b))
		return 0u;
	return fzn_get_be64(b);
}

static int letgo_number_save(const fzn_messages_t *m, const char *what, const uint8_t key[FZN_PUBKEY_LEN], uint64_t v)
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];

	fzn_put_be64(b, v);
	return index_row(m, what, key, 0u, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, sizeof(b));
}

/* ---- the clears that stand -------------------------------------------------- */

static int cleared_load(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t k, cleared_t *c)
{
	uint8_t row[FZN_PUBKEY_LEN], b[CLEARED_HEAD + FZN_RECORD_BODY_MAX];
	uint32_t need = 0;
	situ_msg_t msg;
	situ_view_t v;
	size_t len = 0;

	if (!index_row(m, "clear", contact, k, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, sizeof(b), &len) || len > sizeof(b)
	    || fzn_line_record_fzn_message_cleared_required(b, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&msg, b, (uint32_t)len);
	if (fzn_line_record_fzn_message_cleared_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_line_record_fzn_message_cleared_validate(v) != SITU_OK)
		return 0;
	memcpy(c->signer, fzn_line_record_fzn_message_cleared_signer_ptr(v), FZN_PUBKEY_LEN);
	memcpy(c->act, fzn_line_record_fzn_message_cleared_act_ptr(v), 32u);
	c->issued = fzn_line_record_fzn_message_cleared_issued_get(v);
	return fzn_message_clear_read(fzn_line_record_fzn_message_cleared_body_ptr(v),
	                              fzn_line_record_fzn_message_cleared_len_get(v), &c->epoch, c->places, &c->n);
}

static int cleared_save(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t k, const cleared_t *c)
{
	uint8_t row[FZN_PUBKEY_LEN], b[CLEARED_HEAD + FZN_RECORD_BODY_MAX], body[FZN_RECORD_BODY_MAX];
	const size_t n = fzn_message_clear_write(c->epoch, c->places, c->n, body, sizeof(body));
	uint32_t wrote = 0;

	cleared_held.valid = 0;
	return n
	       && fzn_line_record_fzn_message_cleared_build(b, (uint32_t)sizeof(b), FZN_MESSAGE_VERSION, c->signer, c->act,
	                                                    c->issued, body, (uint32_t)n, &wrote)
	                  == SITU_OK
	       && index_row(m, "clear", contact, k, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, wrote);
}

/* WHICH OF A STREAM'S TWO HISTORIES A PLACE IS IN, sec 2184. A device put back from a backup
 * writes other lines under the numbers of those it lost, and a clear made by a host that had
 * the ones let go of the others, which nobody had seen. So a place says the record it is
 * at, and here:
 *  - the same one is there: it is of this history, and from then on goes by its number;
 *  - another is there: it says nothing of what is here. The host that cleared says it anew
 *    once it has this history too (`tell_step`);
 *  - none is there yet: what it may let go is hidden, and kept, until one is. */
static const uint8_t NO_HEAD[FZN_MESSAGE_PLACE_KEY_LEN];

static int place_open(const fzn_message_place_t *p)
{
	return p->upto && memcmp(p->head, NO_HEAD, sizeof(NO_HEAD)) != 0;
}

/* The device of this user's whose key begins so, or NULL. */
static const uint8_t *device_of(const fzn_messages_t *m, const uint8_t key[FZN_MESSAGE_PLACE_KEY_LEN])
{
	size_t d;

	if (memcmp(m->issuer, key, FZN_MESSAGE_PLACE_KEY_LEN) == 0)
		return m->issuer;
	for (d = 0; m->devices && d < m->device_count; d++)
		if (memcmp(m->devices[d], key, FZN_MESSAGE_PLACE_KEY_LEN) == 0)
			return m->devices[d];
	return NULL;
}

/* The record a place is at, by the first of its id: 1, or 0 where this host cannot say. */
static int place_head(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t upto,
                      uint8_t head[FZN_MESSAGE_PLACE_KEY_LEN])
{
	uint8_t id[FZN_RECORD_ID_LEN];

	if (!fzn_node_journal_id_at(m->journal, device, FZN_MESSAGE_STREAM, upto, id))
		return 0;
	memcpy(head, id, FZN_MESSAGE_PLACE_KEY_LEN);
	return 1;
}

/* EACH OPEN PLACE OF `c` JUDGED that can be: 1 where any was. `*apart` where one says nothing
 * of what is here. One of a device nobody lists any more, or of a record since cut away, is
 * taken at its word. */
static int places_judged(const fzn_messages_t *m, cleared_t *c, int *apart)
{
	uint8_t head[FZN_MESSAGE_PLACE_KEY_LEN];
	const uint8_t *device;
	int any = 0;
	size_t i;

	for (i = 0; i < c->n; i++) {
		fzn_message_place_t *p = &c->places[i];

		if (p->of != FZN_MESSAGE_PLACE_DEVICE || !place_open(p))
			continue;
		if (!(device = device_of(m, p->key))) {
			if (!m->device_count)
				continue; /* not told of them yet */
		} else if (fzn_node_journal_received(m->journal, device, FZN_MESSAGE_STREAM) < p->upto) {
			continue;
		} else if (place_head(m, device, p->upto, head) && memcmp(head, p->head, sizeof(head)) != 0) {
			p->upto = 0;
			*apart = 1;
		}
		memset(p->head, 0, sizeof(p->head));
		any = 1;
	}
	return any;
}

/* Whether an open place of those held can be judged now. */
static int cleared_ripe(const fzn_messages_t *m)
{
	const uint8_t *device;
	size_t k, i;

	for (k = 0; k < cleared_held.n; k++)
		for (i = 0; i < cleared_held.c[k].n; i++) {
			const fzn_message_place_t *p = &cleared_held.c[k].places[i];

			if (place_open(p) && (device = device_of(m, p->key)) != NULL
			    && fzn_node_journal_received(m->journal, device, FZN_MESSAGE_STREAM) >= p->upto)
				return 1;
		}
	return 0;
}

/* How many clears of `contact` stand, held in `cleared_held`. */
static size_t cleared_of(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	uint64_t n, k;
	int apart = 0;
	size_t i;

	if (cleared_held.valid && cleared_held.store == m->store
	    && memcmp(cleared_held.contact, contact, FZN_PUBKEY_LEN) == 0 && (!cleared_held.open || !cleared_ripe(m)))
		return cleared_held.n;
	cleared_held.valid = 0;
	cleared_held.n = 0;
	n = letgo_number(m, "clears", contact);
	if (n > cleared_held.room) {
		cleared_t *more = n < 65536u ? realloc(cleared_held.c, (size_t)n * sizeof(*more)) : NULL;

		if (!more)
			return 0;
		cleared_held.c = more;
		cleared_held.room = (size_t)n;
	}
	cleared_held.open = 0;
	for (k = 0; k < n; k++) {
		cleared_t *c = &cleared_held.c[cleared_held.n];

		if (!cleared_load(m, contact, (uint32_t)k, c))
			continue;
		if (places_judged(m, c, &apart))
			(void)cleared_save(m, contact, (uint32_t)k, c);
		for (i = 0; i < c->n; i++)
			cleared_held.open = cleared_held.open || place_open(&c->places[i]);
		cleared_held.n++;
	}
	/* WHAT IT HID is listed again: nothing of it was let go of. */
	if (apart) {
		(void)letgo_number_save(m, "floor", contact, 0u);
		(void)fading_floor_lower(m, contact, 0u);
	}
	cleared_held.store = m->store;
	memcpy(cleared_held.contact, contact, FZN_PUBKEY_LEN);
	cleared_held.valid = 1;
	return cleared_held.n;
}

/* WHETHER WHAT ENDS WITH THE RECORD `rec`, come by itself, is of another history of
 * `device`'s stream than the journal has, sec 2184: 1, and no clear by number is of it.
 * Where the journal has not come that far, a clear that names this very record is settled. */
static int item_apart(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                      const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, fzn_record_t rec)
{
	uint8_t id[FZN_RECORD_ID_LEN], head[FZN_MESSAGE_PLACE_KEY_LEN];
	size_t k, i, n;

	if (!m->hash->hash(m->hash->ctx, id, sizeof(id), rec.base, rec.len))
		return 0;
	if (fzn_node_journal_received(m->journal, device, FZN_MESSAGE_STREAM) >= seq)
		return place_head(m, device, seq, head) && memcmp(head, id, sizeof(head)) != 0;
	n = cleared_of(m, contact);
	for (k = 0; k < n; k++)
		for (i = 0; i < cleared_held.c[k].n; i++) {
			fzn_message_place_t *p = &cleared_held.c[k].places[i];

			if (p->of != FZN_MESSAGE_PLACE_DEVICE || p->upto != seq || !place_open(p)
			    || memcmp(p->key, device, FZN_MESSAGE_PLACE_KEY_LEN) != 0 || memcmp(p->head, id, sizeof(p->head)) != 0)
				continue;
			memset(p->head, 0, sizeof(p->head));
			(void)cleared_save(m, contact, (uint32_t)k, &cleared_held.c[k]);
		}
	return 0;
}

/* Whether `c` lets go what `key` wrote at `seq`: COVERS_OPEN where that is not known yet. */
#define COVERS 1
#define COVERS_OPEN 2
static int covers(const cleared_t *c, uint8_t of, const uint8_t key[FZN_PUBKEY_LEN], uint64_t seq)
{
	size_t i;

	for (i = 0; i < c->n; i++)
		if (c->places[i].of == of && seq <= c->places[i].upto
		    && memcmp(c->places[i].key, key, FZN_MESSAGE_PLACE_KEY_LEN) == 0)
			return place_open(&c->places[i]) ? COVERS_OPEN : COVERS;
	return 0;
}

/* The clear that let go what `key` wrote at `seq` and is known to be of it, or NULL. */
static const cleared_t *cleared_sure(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t of,
                                     const uint8_t key[FZN_PUBKEY_LEN], uint64_t seq)
{
	const size_t n = cleared_of(m, contact);
	size_t k;

	for (k = 0; k < n; k++)
		if (covers(&cleared_held.c[k], of, key, seq) == COVERS)
			return &cleared_held.c[k];
	return NULL;
}

/* The clear that let go what `key` wrote at `seq`, or may have, or NULL. */
static const cleared_t *cleared_by(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t of,
                                   const uint8_t key[FZN_PUBKEY_LEN], uint64_t seq)
{
	const size_t n = cleared_of(m, contact);
	size_t k;

	for (k = 0; k < n; k++)
		if (covers(&cleared_held.c[k], of, key, seq))
			return &cleared_held.c[k];
	return NULL;
}

/* THE FIRST OF THE CLEAR that let go what `device` wrote at `seq`: 1, or 0 with none. */
static int cleared_act(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                       const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, uint8_t act[8])
{
	const cleared_t *c = cleared_sure(m, contact, FZN_MESSAGE_PLACE_DEVICE, device, seq);

	if (c)
		memcpy(act, c->act, 8u);
	return c != NULL;
}

/* WHEN `contact` WAS LAST CLEARED, ms: calls that ended by then went too. */
static uint64_t cleared_at(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	const size_t n = cleared_of(m, contact);
	uint64_t at = 0;
	size_t k;

	for (k = 0; k < n; k++)
		if (cleared_held.c[k].issued > at)
			at = cleared_held.c[k].issued;
	return at;
}

/* THE CLEARED FLOOR, sec 2159: a place below which every line is let go, so a
 * listing of a conversation cleared at a hundred thousand lines reads those since.
 * Raised once every line has been looked at, lowered by a line put in below it. */
static uint64_t cleared_floor(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	return cleared_of(m, contact) ? letgo_number(m, "floor", contact) : 0u;
}

/* A walk of a conversation's index for a clear, across steps (`clear_step`). */
static struct {
	int on;
	const fzn_persist_ops_t *store;
	uint8_t act[32], contact[FZN_PUBKEY_LEN];
	int phase;
	/* `top` is how many lines there were when it began: what came since is above, and
	 * was not looked at. `moved` where one was put in below. */
	uint64_t at, top, lowest;
	int moved;
	uint32_t *months;
	size_t n_months, month;
	size_t left;
	/* The lines it did not let go, by which copy is listed: another copy of
	 * one may be among those it did. */
	struct loose {
		uint8_t direction, id[FZN_MESSAGE_ID_LEN];
		uint32_t epoch;
	} *loose;
	size_t n_loose, loose_room;
	uint8_t (*let)[1u + FZN_MESSAGE_ID_LEN];
	size_t n_let, let_room;
	/* A MONTH'S ITEMS PART WAY, sec 2170: how far, and whether those set aside. */
	uint64_t part;
	int aside;
} walk;

static int cleared_floor_lower(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p)
{
	return !cleared_of(m, contact) || letgo_number(m, "floor", contact) <= p || letgo_number_save(m, "floor", contact, p);
}

/* HOW FAR a clear's lines have been said by name, from the newest: gone at a restart, which
 * says them again. */
static struct {
	const fzn_persist_ops_t *store;
	uint8_t act[32], contact[FZN_PUBKEY_LEN];
	uint64_t at;
} telling;

/* A LINE IS TO GO IN AT `p`, and every place from there on is one more: a walk that has
 * not come that far down has one more to look at, or the line on its boundary, moved up
 * past it, was never erased and nothing was due for it. So with a telling, sec 2209, whose
 * line there was never said by name, and stays on the other hosts. */
static void walk_shifted(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p)
{
	if (telling.store == m->store && memcmp(telling.contact, contact, FZN_PUBKEY_LEN) == 0 && p < telling.at)
		telling.at++;
	if (!walk.on || walk.store != m->store || memcmp(walk.contact, contact, FZN_PUBKEY_LEN) != 0)
		return;
	walk.moved = 1;
	if (walk.phase == 0 && p < walk.at)
		walk.at++;
}

/* ---- whether a line is let go ------------------------------------------------ */

/* A CLEAR BROUGHT BACK, by the first of its act: what `let_go_marked` asks, since one that
 * no longer stands may as well have been taken over by a later (`clear_done`). */
static int clear_undone(const fzn_messages_t *m, const uint8_t act[8], int say)
{
	uint8_t key[FZN_PUBKEY_LEN];

	memset(key, 0, sizeof(key));
	memcpy(key, act, 8u);
	return say < 0 ? letgo_number(m, "undone", key) != 0u : letgo_number_save(m, "undone", key, (uint64_t)say);
}

static int let_go_marked(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                         const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static const uint8_t alone[8];
	known_t known;

	if (!known_load(m, contact, direction, id, &known) || known.what != LINE_LET_GO)
		return 0;
	/* BY ITSELF, or by a clear that was not undone. */
	return memcmp(known.act, alone, sizeof(alone)) == 0 || !clear_undone(m, known.act, -1);
}

/* THE LINE MARKED LET GO, where its row is kept said still. */
static int let_go_mark(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *act)
{
	known_t k;

	(void)known_load(m, contact, direction, id, &k);
	k.what = LINE_LET_GO;
	memset(k.act, 0, sizeof(k.act));
	if (act)
		memcpy(k.act, act, sizeof(k.act));
	return known_save(m, contact, direction, id, &k);
}

/* Whether the clear `act` let the line go by its name, off its number as it was. */
static int named_by(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                    const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t act[32])
{
	known_t known;

	return known_load(m, contact, direction, id, &known) && known.what == LINE_LET_GO
	       && memcmp(known.act, act, sizeof(known.act)) == 0;
}

static int entry_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const struct entry *e)
{
	return e->let_go || cleared_by(m, contact, FZN_MESSAGE_PLACE_DEVICE, e->device, e->seq) != NULL;
}

static int stored_let_go(const fzn_messages_t *m, const struct stored *s)
{
	return cleared_by(m, s->contact, FZN_MESSAGE_PLACE_DEVICE, s->device, s->seq) != NULL
	       || let_go_marked(m, s->contact, s->direction, s->id);
}

static int any_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	return cleared_of(m, contact) != 0u || letgo_number(m, "lines", contact) != 0u;
}

/* THE CLEAR THAT LET GO the copy of a line LISTED HERE, or NULL. What is below the
 * cleared floor is let go without being looked through; by which clear, where
 * several stand, any of them says as well. */
static const cleared_t *listed_cleared(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	const uint64_t floor = cleared_floor(m, contact);
	uint64_t place;
	entry_t e;

	if (!cleared_of(m, contact) || !line_marked(m, contact, direction, id))
		return NULL;
	if (entry_find(m, contact, direction, id, &place, &e) && place >= floor)
		return cleared_sure(m, contact, FZN_MESSAGE_PLACE_DEVICE, e.device, e.seq);
	return floor ? &cleared_held.c[cleared_of(m, contact) - 1u] : NULL;
}

int fzn_messages_let_go_is(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                           const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	return ready(m) && contact && id
	       && (let_go_marked(m, contact, direction, id) || listed_cleared(m, contact, direction, id) != NULL);
}

int fzn_messages_sealed_cleared(const fzn_messages_t *m, const uint8_t group[FZN_PUBKEY_LEN],
                                const uint8_t host[FZN_PUBKEY_LEN], uint64_t seq)
{
	return ready(m) && group && host && cleared_by(m, group, FZN_MESSAGE_PLACE_SEALER, host, seq) != NULL;
}

/* ---- what is still to do ------------------------------------------------------- */

static int due_load(const fzn_messages_t *m, uint32_t k, due_t *d)
{
	uint8_t row[FZN_PUBKEY_LEN], b[DUE_LEN];
	situ_msg_t msg;
	situ_view_t v;
	size_t len = 0;

	if (!index_row(m, "due", NOBODY, k, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, sizeof(b), &len) || len != DUE_LEN)
		return 0;
	situ_msg_init(&msg, b, DUE_LEN);
	if (fzn_line_record_fzn_message_due_view(&msg, 0u, &v) != SITU_OK
	    || fzn_line_record_fzn_message_due_validate(v) != SITU_OK)
		return 0;
	d->what = (uint8_t)fzn_line_record_fzn_message_due_what_get(v);
	d->stage = (uint8_t)fzn_line_record_fzn_message_due_stage_get(v);
	d->taken_back = fzn_line_record_fzn_message_due_taken_back_get(v);
	memcpy(d->contact, fzn_line_record_fzn_message_due_contact_ptr(v), FZN_PUBKEY_LEN);
	d->direction = fzn_line_record_fzn_message_due_direction_get(v);
	memcpy(d->id, fzn_line_record_fzn_message_due_id_ptr(v), FZN_MESSAGE_ID_LEN);
	d->epoch = fzn_line_record_fzn_message_due_epoch_get(v);
	memcpy(d->signer, fzn_line_record_fzn_message_due_signer_ptr(v), FZN_PUBKEY_LEN);
	memcpy(d->act, fzn_line_record_fzn_message_due_act_ptr(v), 32u);
	d->taken = fzn_line_record_fzn_message_due_taken_get(v);
	d->next = fzn_line_record_fzn_message_due_next_get(v);
	return 1;
}

static int due_save(const fzn_messages_t *m, uint32_t k, const due_t *d)
{
	uint8_t row[FZN_PUBKEY_LEN], b[DUE_LEN];
	uint32_t wrote = 0;

	due_known.valid = 0;
	return fzn_line_record_fzn_message_due_build(b, DUE_LEN, FZN_MESSAGE_VERSION,
	                                             (fzn_line_record_fzn_message_due_kind_t)d->what,
	                                             (fzn_line_record_fzn_message_due_step_t)d->stage, d->taken_back,
	                                             d->contact, d->direction, d->id, d->epoch, d->signer, d->act,
	                                             d->taken, d->next, &wrote)
	               == SITU_OK
	       && index_row(m, "due", NOBODY, k, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, DUE_LEN);
}

static int due_same(const due_t *a, const due_t *b)
{
	if (a->what != b->what || memcmp(a->contact, b->contact, FZN_PUBKEY_LEN) != 0)
		return 0;
	return a->what != DUE_LINE ? memcmp(a->act, b->act, 32u) == 0
	                            : a->direction == b->direction && memcmp(a->id, b->id, FZN_MESSAGE_ID_LEN) == 0;
}

/* `d` TO DO, once: the same line or clear by the same device is there already. */
static int due_add(const fzn_messages_t *m, const due_t *d)
{
	const uint64_t n = letgo_number(m, "dues", NOBODY);
	uint64_t k;
	due_t o;

	for (k = 0; k < n; k++)
		if (due_load(m, (uint32_t)k, &o) && due_same(&o, d) && memcmp(o.signer, d->signer, FZN_PUBKEY_LEN) == 0)
			return 1;
	return n < UINT32_MAX && due_save(m, (uint32_t)n, d) && letgo_number_save(m, "dues", NOBODY, n + 1u);
}

/* THE `k`TH DONE WITH: the last moved into its place, then the count. A crash
 * between leaves the last twice, done twice, which changes nothing. */
static int due_drop(const fzn_messages_t *m, uint32_t k)
{
	const uint64_t n = letgo_number(m, "dues", NOBODY);
	uint8_t row[FZN_PUBKEY_LEN];
	due_t last;

	due_known.valid = 0;
	if (k >= n)
		return 1;
	if (k != n - 1u && due_load(m, (uint32_t)(n - 1u), &last) && !due_save(m, k, &last))
		return 0;
	return letgo_number_save(m, "dues", NOBODY, n - 1u) && index_row(m, "due", NOBODY, (uint32_t)(n - 1u), row)
	       && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row));
}

/* ---- an act taken in ------------------------------------------------------------ */

/* ENTRY `i`, which is `e`, said let go or not. */
static int entry_say(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t i, const entry_t *e,
                     int on)
{
	entry_t said = *e;

	if (e->let_go == (on != 0))
		return 1;
	said.let_go = on != 0;
	return entry_write(m, contact, i, &said);
}

/* THE LINE'S ENTRY SAID LET GO, or not: 1 where one is, 0 where none is, -1 where
 * the store failed. Every place naming it, as a crash may have doubled one. */
static int entry_flag(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], int on)
{
	uint64_t i;
	entry_t e;

	if (!entry_find(m, contact, direction, id, &i, &e))
		return 0;
	do
		if (!entry_say(m, contact, i, &e, on))
			return -1;
	while (i-- > 0u && index_entry(m, contact, i, &e) && e.direction == direction
	       && memcmp(e.id, id, FZN_MESSAGE_ID_LEN) == 0);
	return 1;
}

/* A LINE LET GO, by `signer`'s `act`: what is to do said first, so that a crash
 * anywhere after leaves it to be done, then hidden. */
static int line_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN], uint32_t epoch, const uint8_t signer[FZN_PUBKEY_LEN],
                       const uint8_t act[32])
{
	const int own = memcmp(signer, m->issuer, FZN_PUBKEY_LEN) == 0;
	due_t d;

	memset(&d, 0, sizeof(d));
	d.what = DUE_LINE;
	d.stage = own ? DUE_ERASE : DUE_SET_ASIDE;
	memcpy(d.contact, contact, FZN_PUBKEY_LEN);
	d.direction = direction;
	memcpy(d.id, id, FZN_MESSAGE_ID_LEN);
	d.epoch = epoch;
	memcpy(d.signer, signer, FZN_PUBKEY_LEN);
	memcpy(d.act, act, 32u);
	d.taken = m->now();
	return due_add(m, &d) && letgo_number_save(m, "lines", contact, 1u) && let_go_mark(m, contact, direction, id, NULL)
	       && entry_flag(m, contact, direction, id, 1) >= 0;
}

/* WHAT A LINE ITS SENDER TOOK BACK SAID, OUT OF WHAT IS HANDED ON, sec 2158: its
 * item was kept and given to every host that asked, one put back from a backup
 * among them, which then showed the line as if nothing had been said of it. */
static int taken_back_items(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                            const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t signer[FZN_PUBKEY_LEN])
{
	uint64_t place;
	entry_t e;
	due_t d;

	if (!entry_find(m, contact, direction, id, &place, &e))
		return 1;
	memset(&d, 0, sizeof(d));
	d.what = DUE_LINE;
	d.stage = DUE_ERASE;
	d.taken_back = 1u;
	memcpy(d.contact, contact, FZN_PUBKEY_LEN);
	d.direction = direction;
	memcpy(d.id, id, FZN_MESSAGE_ID_LEN);
	d.epoch = e.epoch;
	memcpy(d.signer, signer, FZN_PUBKEY_LEN);
	d.taken = m->now();
	return due_add(m, &d);
}

/* WHETHER EVERY PLACE OF `old` is one `by` lets go as far or further. One that says which
 * record it is at still, and so is not known to be of what is here, is within none but one
 * that says the same; `read` for one as its record has it, which `by` is known of. */
static int clear_within(const cleared_t *old, const cleared_t *by, int read)
{
	size_t i, k;

	if (by->issued < old->issued)
		return 0;
	for (i = 0; i < old->n; i++) {
		if (!old->places[i].upto)
			continue;
		for (k = 0; k < by->n; k++)
			if (by->places[k].of == old->places[i].of && by->places[k].upto >= old->places[i].upto
			    && (read || memcmp(by->places[k].head, old->places[i].head, FZN_MESSAGE_PLACE_KEY_LEN) == 0)
			    && memcmp(by->places[k].key, old->places[i].key, FZN_MESSAGE_PLACE_KEY_LEN) == 0)
				break;
		if (k == by->n)
			return 0;
	}
	return 1;
}

/* THE `i`TH CLEAR OF `contact` TAKEN OUT: the last in its place, then the count. */
static int cleared_drop(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], size_t i)
{
	const size_t n = cleared_of(m, contact);
	uint8_t row[FZN_PUBKEY_LEN];
	int ok = 1;

	if (i >= n)
		return 1;
	if (i != n - 1u) {
		const cleared_t last = cleared_held.c[n - 1u];

		ok = cleared_save(m, contact, (uint32_t)i, &last);
	}
	cleared_held.valid = 0;
	return ok && letgo_number_save(m, "clears", contact, n - 1u) && index_row(m, "clear", contact, (uint32_t)(n - 1u), row)
	       && (!m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row));
}

/* `old` OVER, as `by` is of all it was: another place in one stream may be of another history
 * (sec 2184), so while either is not known to be of what is here, only the same record is. */
static int clear_over(const cleared_t *old, const cleared_t *by) { return clear_within(old, by, 0); }

/* A CONVERSATION CLEARED by `c`, beside those that stand. AN EARLIER ONE KEEPS ITS OWN
 * TIME, though this one lets go as far: taken over at once, with what was still to do for
 * it, a conversation cleared more often than `hold_ms` was erased on no other device ever,
 * and one line nobody had taken began its week again each time. This one takes its place
 * once it is carried out itself (`clear_done`). */
static int clear_take(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], cleared_t *c)
{
	const size_t n = cleared_of(m, contact);
	int apart = 0;
	size_t k;
	due_t d;

	/* NOW, while the record a place names is here to be asked. */
	(void)places_judged(m, c, &apart);
	for (k = 0; k < n; k++)
		if (memcmp(cleared_held.c[k].act, c->act, sizeof(c->act)) == 0
		    || (memcmp(cleared_held.c[k].signer, c->signer, FZN_PUBKEY_LEN) == 0 && clear_over(c, &cleared_held.c[k])))
			return 1; /* this one, or a later one, stands */
	memset(&d, 0, sizeof(d));
	d.what = DUE_CLEAR;
	d.stage = memcmp(c->signer, m->issuer, FZN_PUBKEY_LEN) == 0 ? DUE_ERASE : DUE_SET_ASIDE;
	memcpy(d.contact, contact, FZN_PUBKEY_LEN);
	memcpy(d.signer, c->signer, FZN_PUBKEY_LEN);
	memcpy(d.act, c->act, 32u);
	d.taken = m->now();
	return (!clear_undone(m, c->act, -1) || clear_undone(m, c->act, 0)) && due_add(m, &d)
	       && cleared_save(m, contact, (uint32_t)n, c) && letgo_number_save(m, "clears", contact, n + 1u);
}

/* `c` CARRIED OUT, all it let go erased: it says what the earlier clears by the same
 * device that it lets go as far as said, and they go; what one of them still had to do is
 * done, and its step finds it gone. NOT BEFORE THAT: undone, this one would leave what an
 * earlier had erased listed again, empty. ONLY THE SAME DEVICE'S, so that bringing back
 * what a device taken by somebody let go never brings back what this user did. */
static int clear_done(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const cleared_t *c)
{
	size_t k;

	for (k = cleared_of(m, contact); k > 0u; k--) {
		if (cleared_of(m, contact) < k)
			return 0;
		if (memcmp(cleared_held.c[k - 1u].act, c->act, 32u) != 0
		    && memcmp(cleared_held.c[k - 1u].signer, c->signer, FZN_PUBKEY_LEN) == 0
		    && clear_over(&cleared_held.c[k - 1u], c) && !cleared_drop(m, contact, k - 1u))
			return 0;
	}
	return 1;
}

/* `device`'S STREAM ENDS AT `to` NOW, and its lines past that are off their numbers, those a
 * clear had let go marked by name: each clear goes to there with it, or it would let go
 * what comes under those numbers. ONE OF THIS HOST'S OWN is said anew to the others
 * (`tell_step`), who cannot tell otherwise which lines it was of. */
static int places_lowered(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t to)
{
	const uint64_t convs = load_number(m, "convs", NOBODY);
	uint8_t contact[FZN_PUBKEY_LEN];
	static cleared_t c;
	uint64_t v;
	size_t k, i;
	due_t d;

	for (v = 0; v < convs; v++) {
		if (!conversation_at(m, v, contact))
			continue;
		for (k = 0; k < cleared_of(m, contact); k++) {
			int lowered = 0;

			c = cleared_held.c[k];
			for (i = 0; i < c.n; i++)
				if (c.places[i].of == FZN_MESSAGE_PLACE_DEVICE && !place_open(&c.places[i]) && c.places[i].upto > to
				    && memcmp(c.places[i].key, device, FZN_MESSAGE_PLACE_KEY_LEN) == 0) {
					c.places[i].upto = to;
					lowered = 1;
				}
			if (!lowered)
				continue;
			memset(&d, 0, sizeof(d));
			d.what = DUE_TELL;
			d.stage = DUE_SET_ASIDE;
			memcpy(d.contact, contact, FZN_PUBKEY_LEN);
			memcpy(d.signer, c.signer, FZN_PUBKEY_LEN);
			memcpy(d.act, c.act, 32u);
			d.taken = m->now();
			if ((memcmp(c.signer, m->issuer, FZN_PUBKEY_LEN) == 0 && !due_add(m, &d))
			    || !cleared_save(m, contact, (uint32_t)k, &c))
				return 0;
		}
	}
	return 1;
}

/* AN ACT TAKEN IN, from the journal, as an item, or written here: applied, and its
 * record kept beside the month's lines for the user's other hosts. Its month into
 * `*epoch`. 1, or 0 where the store failed; one that will not read is passed by. */
static int act_take(const fzn_messages_t *m, fzn_record_t rec, uint32_t *epoch)
{
	static uint8_t item[1u + 2u + FZN_RECORD_MAX_LEN];
	const uint8_t *contact = fzn_record_subject(rec), *signer = fzn_record_issuer(rec);
	const int own = memcmp(signer, m->issuer, FZN_PUBKEY_LEN) == 0;
	fzn_message_let_go_t g;
	cleared_t c;
	uint8_t act[32];
	uint32_t month;
	size_t len;
	int ok;

	if (rec.len > FZN_RECORD_MAX_LEN)
		return 1;
	item[0] = 1u;
	fzn_put_be16(item + 1u, (uint16_t)rec.len);
	memcpy(item + 3u, rec.base, rec.len);
	len = 3u + rec.len;
	if (!m->hash->hash(m->hash->ctx, act, sizeof(act), item, len))
		return 0;
	if (fzn_record_kind(rec) == FZN_MESSAGE_LET_GO_KIND) {
		if (!fzn_message_let_go_read(fzn_record_body(rec), fzn_record_body_len(rec), &g))
			return 1;
		month = g.epoch;
		if (epoch)
			*epoch = month;
		if (is_gone(m, contact, month))
			return 1;
		if (g.by == FZN_MESSAGE_LET_GO_READER)
			/* SAID LET GO ALREADY: its entry too, which a crash between the two left
			 * listed for ever, an empty line that could not be let go again. */
			ok = let_go_marked(m, contact, g.direction, g.id) && own
			     ? entry_flag(m, contact, g.direction, g.id, 1) >= 0
			     : line_let_go(m, contact, g.direction, g.id, g.epoch, signer, act);
		else
			ok = set_state(m, contact, g.direction, g.id, FZN_MESSAGE_UNSENT, fzn_record_issued_at(rec))
			     && (fzn_messages_state(m, contact, g.direction, g.id) != FZN_MESSAGE_UNSENT
			         || (let_go_edits(m, contact, g.direction, g.id) && let_go_one(m, contact, g.direction, g.id)
			             && taken_back_items(m, contact, g.direction, g.id, signer)));
	} else {
		if (!fzn_message_clear_read(fzn_record_body(rec), fzn_record_body_len(rec), &c.epoch, c.places, &c.n))
			return 1;
		month = c.epoch;
		if (epoch)
			*epoch = month;
		memcpy(c.signer, signer, FZN_PUBKEY_LEN);
		memcpy(c.act, act, sizeof(act));
		c.issued = fzn_record_issued_at(rec);
		ok = clear_take(m, contact, &c);
	}
	if (ok && !own && m->on_trimmed)
		m->on_trimmed(m->on_trimmed_ctx, contact);
	return ok && (!m->items || !m->items->add || is_gone(m, contact, month)
	              || m->items->add(m->items->ctx, contact, month, item, len));
}

/* AN ACT WRITTEN HERE, `at` its time, and taken in at once. */
static fzn_messages_err_t act_write(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t kind,
                                    const uint8_t *body, size_t len, uint64_t at)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	const uint64_t before = own_head(m);
	fzn_record_t rec;

	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign, kind, contact, body, len, at, NULL)
	            != FZN_NODE_JOURNAL_OK
	    || !record_at(m, m->issuer, own_head(m), buf, sizeof(buf), &rec))
		return FZN_MESSAGES_ERR_JOURNAL;
	return act_take(m, rec, NULL) && (!took_own(m, before) || set_cursor(m, m->issuer, own_head(m)))
	               ? FZN_MESSAGES_OK
	               : FZN_MESSAGES_ERR_BACKEND;
}

/* A COPY OF A LINE THAT CAME, `device`'s at `seq`: 1 where this user let the line
 * go, and it is not to be kept. ANY COPY LET GO LETS THE LINE GO: two hosts may
 * each have written a line, and the clear was made where only one of the copies
 * had come. */
static int copy_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                       const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, const fzn_message_part_t *p)
{
	const cleared_t *by;
	uint8_t signer[FZN_PUBKEY_LEN], act[32];

	if (let_go_marked(m, contact, p->direction, p->id) || fading_now(m, contact, p->direction, p->id))
		return 1;
	if (!(by = cleared_sure(m, contact, FZN_MESSAGE_PLACE_DEVICE, device, seq))) {
		static const uint8_t untold[32];

		/* NOT KNOWN YET whether it was: kept, and hidden until it is. */
		if (cleared_by(m, contact, FZN_MESSAGE_PLACE_DEVICE, device, seq))
			return 0;

		/* THE COPY LISTED HERE WAS CLEARED, and this one is another device's: a
		 * line that device may still list, its own copy named by no clear. The
		 * host that cleared says the line itself, once (`line_step`). */
		if (!(by = listed_cleared(m, contact, p->direction, p->id)))
			return 0;
		if (memcmp(by->signer, m->issuer, FZN_PUBKEY_LEN) == 0)
			(void)line_let_go(m, contact, p->direction, p->id, p->epoch, m->issuer, untold);
		return 1;
	}
	memcpy(signer, by->signer, sizeof(signer));
	memcpy(act, by->act, sizeof(act));
	/* THE COPY LISTED HERE is another device's: that one goes. None is: known
	 * from now on, so the other's copy is not kept either. */
	if (line_marked(m, contact, p->direction, p->id))
		(void)line_let_go(m, contact, p->direction, p->id, p->epoch, signer, act);
	else
		(void)let_go_mark(m, contact, p->direction, p->id, act);
	return 1;
}

/* ---- a voice message heard, sec 2360 --------------------------------------------- */

static int heard_row(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                     uint8_t row[FZN_PUBKEY_LEN])
{
	return line_row_of(m, "heard", contact, FZN_MESSAGE_IN, id, row);
}

int fzn_messages_heard(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN], b[FZN_MESSAGE_HEARD_LEN], of[FZN_MESSAGE_ID_LEN];
	uint32_t epoch;
	size_t len = 0;

	return ready(m) && contact && id && heard_row(m, contact, id, row)
	       && m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len)
	       && fzn_message_heard_read(b, len, of, &epoch);
}

/* WITH THE LINE'S WORDS: whether it was heard says something of it too. */
static int hear_forget(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                       const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];

	return direction != FZN_MESSAGE_IN || !m->store->remove || !fzn_messages_heard(m, contact, id)
	       || (heard_row(m, contact, id, row) && m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row));
}

/* THE RECORD THAT A LINE WAS HEARD, taken in from wherever it came: its row kept, the line here
 * yet or not, and the record beside its month's lines for the user's other devices. 1; -1 of a
 * line or a month let go, which is not kept; 0 the store failed. One that will not read is passed
 * by. */
static int hear_take(const fzn_messages_t *m, fzn_record_t rec, uint32_t *epoch)
{
	static uint8_t item[1u + 2u + FZN_RECORD_MAX_LEN];
	const uint8_t *contact = fzn_record_subject(rec);
	uint8_t id[FZN_MESSAGE_ID_LEN], row[FZN_PUBKEY_LEN];
	uint32_t month = 0;

	if (rec.len > FZN_RECORD_MAX_LEN
	    || !fzn_message_heard_read(fzn_record_body(rec), fzn_record_body_len(rec), id, &month))
		return 1;
	if (epoch)
		*epoch = month;
	if (is_gone(m, contact, month) || let_go_marked(m, contact, FZN_MESSAGE_IN, id)
	    || fading_now(m, contact, FZN_MESSAGE_IN, id) || listed_cleared(m, contact, FZN_MESSAGE_IN, id)
	    || fzn_messages_state(m, contact, FZN_MESSAGE_IN, id) == FZN_MESSAGE_UNSENT)
		return -1;
	if (!fzn_messages_heard(m, contact, id)
	    && (!heard_row(m, contact, id, row)
	        || !m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, fzn_record_body(rec), FZN_MESSAGE_HEARD_LEN)))
		return 0;
	item[0] = 1u;
	fzn_put_be16(item + 1u, (uint16_t)rec.len);
	memcpy(item + 3u, rec.base, rec.len);
	return !m->items || !m->items->add || m->items->add(m->items->ctx, contact, month, item, 3u + rec.len);
}

fzn_messages_err_t fzn_messages_hear(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                     const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t body[FZN_MESSAGE_HEARD_LEN];
	fzn_record_t rec;
	uint64_t place, before;
	entry_t e;

	if (!ready(m) || !contact || !id || !entry_find(m, contact, FZN_MESSAGE_IN, id, &place, &e)
	    || entry_let_go(m, contact, &e) || !fzn_message_heard_write(id, e.epoch, body))
		return FZN_MESSAGES_ERR_MALFORMED;
	if (fzn_messages_heard(m, contact, id) || is_gone(m, contact, e.epoch))
		return FZN_MESSAGES_OK;
	before = own_head(m);
	/* THE RECORD FIRST, as a mark's: the row is derived from it. */
	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign, FZN_MESSAGE_HEARD_KIND, contact,
	                               body, sizeof(body), m->now(), NULL)
	            != FZN_NODE_JOURNAL_OK
	    || !record_at(m, m->issuer, own_head(m), buf, sizeof(buf), &rec))
		return FZN_MESSAGES_ERR_JOURNAL;
	return hear_take(m, rec, NULL) && (!took_own(m, before) || set_cursor(m, m->issuer, own_head(m)))
	               ? FZN_MESSAGES_OK
	               : FZN_MESSAGES_ERR_BACKEND;
}

/* ---- letting go ------------------------------------------------------------------ */

fzn_messages_err_t fzn_messages_let_go(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[STORED_MAX];
	static struct {
		uint8_t direction, id[FZN_MESSAGE_ID_LEN];
		uint32_t epoch;
	} about[ABOUT_MAX];
	uint8_t body[FZN_MESSAGE_LET_GO_LEN], named[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN],
	        shared[FZN_MESSAGE_ID_LEN];
	uint64_t place = 0, i, n;
	size_t n_about = 0, k, at, len;
	uint32_t choices = 0;
	int has_shared = 0;
	fzn_message_let_go_t g;
	fzn_messages_err_t err;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !id || !direction_ok(direction)
	    || !line_named(m, contact, direction, id, &place, own, shared, &has_shared)
	    || !index_entry(m, contact, place, &e))
		return FZN_MESSAGES_ERR_MALFORMED;
	if (entry_let_go(m, contact, &e))
		return FZN_MESSAGES_OK;
	about[n_about].direction = direction;
	memcpy(about[n_about].id, own, FZN_MESSAGE_ID_LEN);
	about[n_about++].epoch = e.epoch;
	/* ITS EDITS, which say what it says, AND THE REACTIONS TO IT, anybody's, with the votes in
	 * a poll and its end. */
	for (i = place + 1u, n = count_of(m, contact); i < n && i - place < ABOUT_MAX; i++) {
		if (!index_entry(m, contact, i, &e) || e.size < FOLDED_MIN || entry_let_go(m, contact, &e)
		    || !stored_load(m, e.device, e.seq, buf, &s) || !s.opened)
			continue;
		at = len = 0;
		if (!((s.direction == direction && fzn_message_edit_parse((const char *)s.text, s.text_len, named, &at))
		      || fzn_message_reaction_parse((const char *)s.text, s.text_len, named, &at, &len)
		      || fzn_message_vote_parse((const char *)s.text, s.text_len, named, &choices)
		      || fzn_message_poll_end_parse((const char *)s.text, s.text_len, named))
		    || (memcmp(named, own, FZN_MESSAGE_ID_LEN) != 0
		        && (!has_shared || memcmp(named, shared, FZN_MESSAGE_ID_LEN) != 0)))
			continue;
		about[n_about].direction = e.direction;
		memcpy(about[n_about].id, e.id, FZN_MESSAGE_ID_LEN);
		about[n_about++].epoch = e.epoch;
	}
	/* WHAT WAS KEPT OF IT GOES FIRST, sec 2185: a line let go is not in the list of those
	 * kept, as one cleared with its conversation is. */
	if ((err = fzn_messages_keep_no_more(m, contact, direction, own)) != FZN_MESSAGES_OK)
		return err;
	/* THE LINE ITSELF LAST: a crash part way leaves it to be let go again, and
	 * what was about it already gone. */
	for (k = n_about; k-- > 0;) {
		g.by = FZN_MESSAGE_LET_GO_READER;
		g.direction = about[k].direction;
		memcpy(g.id, about[k].id, FZN_MESSAGE_ID_LEN);
		g.epoch = about[k].epoch;
		if (!fzn_message_let_go_write(&g, body))
			return FZN_MESSAGES_ERR_MALFORMED;
		if ((err = act_write(m, contact, FZN_MESSAGE_LET_GO_KIND, body, sizeof(body), m->now())) != FZN_MESSAGES_OK)
			return err;
	}
	return FZN_MESSAGES_OK;
}

/* `key`'S PLACE AMONG `*p`, `*n` of them, no lower than `upto`; 0 for no room. */
static int place_up_to(fzn_message_place_t **p, size_t *n, size_t *room, uint8_t of, const uint8_t *key, uint64_t upto)
{
	size_t i;

	for (i = *n; i > 0u; i--)
		if ((*p)[i - 1u].of == of && memcmp((*p)[i - 1u].key, key, FZN_MESSAGE_PLACE_KEY_LEN) == 0) {
			if ((*p)[i - 1u].upto < upto)
				(*p)[i - 1u].upto = upto;
			return 1;
		}
	if (!upto)
		return 1;
	if (*n == *room) {
		const size_t want = *room ? 2u * *room : 16u;
		fzn_message_place_t *more = realloc(*p, want * sizeof(*more));

		if (!more)
			return 0;
		*p = more;
		*room = want;
	}
	memset(&(*p)[*n], 0, sizeof(**p));
	(*p)[*n].of = of;
	memcpy((*p)[*n].key, key, FZN_MESSAGE_PLACE_KEY_LEN);
	(*p)[(*n)++].upto = upto;
	return 1;
}

fzn_messages_err_t fzn_messages_clear(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                      const fzn_message_place_t *sealed, size_t n_sealed)
{
	fzn_message_place_t *places = NULL;
	uint8_t body[FZN_RECORD_BODY_MAX];
	size_t n = 0, room = 0, i, len;
	fzn_messages_err_t err = FZN_MESSAGES_ERR_BACKEND;
	uint64_t k, count, now;
	const uint8_t *device;
	entry_t e;

	if (!ready(m) || !contact || !m->devices || (!sealed && n_sealed))
		return FZN_MESSAGES_ERR_MALFORMED;
	/* EVERY LINE ON ITS NUMBER, or off it, before any is let go by number. */
	if (backs_of(m) && fzn_messages_back_step(m, SIZE_MAX) != 0)
		return FZN_MESSAGES_ERR_BACKEND;
	/* AS FAR AS EACH OF THIS USER'S STREAMS HAS COME HERE, and at least to the
	 * last line listed of each -- one of a device long gone, or one that came by
	 * bucket ahead of the journal. */
	for (i = 0; i < m->device_count; i++)
		if (!place_up_to(&places, &n, &room, FZN_MESSAGE_PLACE_DEVICE, m->devices[i], cursor_of(m, m->devices[i])))
			goto done;
	/* ONE OFF ITS NUMBER, sec 2184, is at or below none until it comes again: let go by
	 * itself. Taken as a number, its place would let go all its device writes after. */
	count = count_of(m, contact);
	for (k = 0; k < count; k++)
		if (index_entry(m, contact, k, &e) && (e.seq & ROW_MOVED) && !e.let_go) {
			fzn_message_let_go_t g;

			g.by = FZN_MESSAGE_LET_GO_READER;
			g.direction = e.direction;
			memcpy(g.id, e.id, FZN_MESSAGE_ID_LEN);
			g.epoch = e.epoch;
			if (!fzn_message_let_go_write(&g, body)
			    || act_write(m, contact, FZN_MESSAGE_LET_GO_KIND, body, FZN_MESSAGE_LET_GO_LEN, m->now()) != FZN_MESSAGES_OK)
				goto done;
		}
	if (!place_up_to(&places, &n, &room, FZN_MESSAGE_PLACE_DEVICE, m->issuer, own_head(m)))
		goto done;
	for (k = 0; k < count; k++)
		if (index_entry(m, contact, k, &e) && !(e.seq & ROW_MOVED)
		    && !place_up_to(&places, &n, &room, FZN_MESSAGE_PLACE_DEVICE, e.device, e.seq))
			goto done;
	for (i = 0; i < n_sealed; i++)
		if (!place_up_to(&places, &n, &room, FZN_MESSAGE_PLACE_SEALER, sealed[i].key, sealed[i].upto))
			goto done;
	for (i = 0; i < n; i++)
		if (places[i].of == FZN_MESSAGE_PLACE_DEVICE && (device = device_of(m, places[i].key)) != NULL)
			(void)place_head(m, device, places[i].upto, places[i].head);
	now = m->now();
	for (i = 0; i == 0u || i < n; i += FZN_MESSAGE_CLEAR_HEADED_MAX) {
		len = fzn_message_clear_write(fzn_message_epoch_of(now), places + i,
		                              n - i < FZN_MESSAGE_CLEAR_HEADED_MAX ? n - i : FZN_MESSAGE_CLEAR_HEADED_MAX, body,
		                              sizeof(body));
		if (!len || (err = act_write(m, contact, FZN_MESSAGE_CLEAR_KIND, body, len, now)) != FZN_MESSAGES_OK)
			goto done;
	}
	/* EVERY LINE HERE IS AT OR BELOW ITS PLACE: nothing below is listed. */
	err = letgo_number_save(m, "floor", contact, count) ? FZN_MESSAGES_OK : FZN_MESSAGES_ERR_BACKEND;
done:
	free(places);
	return err;
}

/* ---- erasing ----------------------------------------------------------------------- */

/* WHETHER AN ITEM IS A LINE'S, or an act's: its last record read. THAT A LINE WAS HEARD, sec
 * 2360, reads as the line's own, which came in: it goes, is hidden and comes back with it. */
static int item_read(const uint8_t *item, size_t len, fzn_record_t *rec, fzn_message_part_t *p)
{
	size_t at = 1u, n;
	uint8_t i;

	if (len < 1u || item[0] < 1u || item[0] > 2u)
		return 0;
	for (i = 0; i < item[0]; i++) {
		if (len - at < 2u)
			return 0;
		n = fzn_get_be16(item + at);
		at += 2u;
		if (len - at < n || fzn_record_open(item + at, n, rec) != FZN_RECORD_OK)
			return 0;
		at += n;
	}
	if (fzn_record_kind(*rec) == FZN_MESSAGE_HEARD_KIND) {
		p->direction = FZN_MESSAGE_IN;
		return fzn_message_heard_read(fzn_record_body(*rec), fzn_record_body_len(*rec), p->id, &p->epoch);
	}
	return is_act(fzn_record_kind(*rec))
	       || (fzn_record_kind(*rec) == FZN_MESSAGE_LINE_KIND
	           && fzn_message_line_read(fzn_record_body(*rec), fzn_record_body_len(*rec), p));
}

/* A LINE OF THIS USER'S STILL TO BE SENT, for which its words are needed: neither
 * erased nor taken from the other hosts, one of which may be the one to send it. */
static int still_to_send(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                         const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t state;

	if (direction != FZN_MESSAGE_OUT)
		return 0;
	state = fzn_messages_state(m, contact, direction, id);
	return state == 0u || state == FZN_MESSAGE_HANDED_OVER;
}

struct judging {
	const fzn_messages_t *m;
	const due_t *d;
	const cleared_t *c;
	/* Wait for lines still to send. */
	int waits;
	size_t left;
};

/* THE ITEMS OF ONE LINE go: the act that let it go stays, to be told. */
static int judge_line(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	const struct judging *j = ctx;
	fzn_message_part_t p;
	fzn_record_t rec;

	(void)id;
	return !item_read(item, len, &rec, &p) || is_act(fzn_record_kind(rec)) || p.direction != j->d->direction
	       || memcmp(p.id, j->d->id, FZN_MESSAGE_ID_LEN) != 0;
}

static int let_add(uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	if (walk.n_let == walk.let_room) {
		const size_t want = walk.let_room ? 2u * walk.let_room : 256u;
		void *more = realloc(walk.let, want * sizeof(*walk.let));

		if (!more)
			return 0;
		walk.let = more;
		walk.let_room = want;
	}
	walk.let[walk.n_let][0] = direction;
	memcpy(walk.let[walk.n_let++] + 1u, id, FZN_MESSAGE_ID_LEN);
	return 1;
}

/* A CLEARED CONVERSATION'S ITEMS go, but for lines still to be sent; and, where
 * they go for good, an earlier clear by the same device that this one says too. */
static int judge_clear(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	struct judging *j = ctx;
	fzn_message_part_t p;
	fzn_record_t rec;
	cleared_t old;

	if (!item_read(item, len, &rec, &p))
		return 1;
	if (is_act(fzn_record_kind(rec))) {
		if (j->d->stage != DUE_ERASE || fzn_record_kind(rec) != FZN_MESSAGE_CLEAR_KIND
		    || memcmp(id, j->c->act, 32u) == 0
		    || memcmp(fzn_record_issuer(rec), j->c->signer, FZN_PUBKEY_LEN) != 0
		    || !fzn_message_clear_read(fzn_record_body(rec), fzn_record_body_len(rec), &old.epoch, old.places, &old.n))
			return 1;
		old.issued = fzn_record_issued_at(rec);
		/* THE SAME ONE SAID ANEW stands beside it (`tell_step`). */
		return old.issued == j->c->issued || !clear_within(&old, j->c, 1);
	}
	/* THAT A LINE WAS HEARD goes by the line, not by where that was said: said after the clear
	 * by a device that had not heard of it, or before it of a line that stays. */
	if (fzn_record_kind(rec) == FZN_MESSAGE_HEARD_KIND)
		return !let_go_marked(j->m, j->d->contact, p.direction, p.id)
		       && !listed_cleared(j->m, j->d->contact, p.direction, p.id);
	if (covers(j->c, FZN_MESSAGE_PLACE_DEVICE, fzn_record_issuer(rec), fzn_record_seq(rec)) != COVERS
	    && !named_by(j->m, j->d->contact, p.direction, p.id, j->c->act))
		return 1;
	if (walk.n_loose)
		(void)let_add(p.direction, p.id);
	if (j->waits && still_to_send(j->m, j->d->contact, p.direction, p.id)) {
		j->left++;
		return 1;
	}
	return 0;
}

static int sweep(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
                 int (*judge)(void *, const uint8_t *, const uint8_t *, size_t), void *ctx)
{
	return !m->items || !m->items->sweep || m->items->sweep(m->items->ctx, contact, epoch, aside, to, judge, ctx);
}

/* THE SAME, STEP_ITEMS OF THEM a call, from `*at` (UINT64_MAX to begin) to 0; all in one
 * where the caller's items cannot be gone through in parts. */
static int sweep_part(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch, int aside, int to,
                      int (*judge)(void *, const uint8_t *, const uint8_t *, size_t), void *ctx, uint64_t *at)
{
	if (m->items && m->items->sweep_part)
		return m->items->sweep_part(m->items->ctx, contact, epoch, aside, to, judge, ctx, at, STEP_ITEMS);
	*at = 0u;
	return sweep(m, contact, epoch, aside, to, judge, ctx);
}

/* ONE LINE'S ROW ERASED, its head kept: 1; 0 the store failed; -1 not now, the file
 * it sent being one that cannot go yet. */
static int row_erase(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const entry_t *e)
{
	static uint8_t buf[STORED_MAX];
	stored_t s;

	if (!stored_load(m, e->device, e->seq, buf, &s) || (!s.opened && !s.held))
		return 1;
	if (m->on_let_go && s.opened && s.text_len
	    && !m->on_let_go(m->on_let_go_ctx, contact, e->direction, e->id, s.epoch, s.text, s.text_len))
		return -1;
	if (!hear_forget(m, contact, e->direction, e->id))
		return 0;
	/* STILL OWED TO SOMEBODY after all this while, and nothing left to send. */
	if (still_to_send(m, contact, e->direction, e->id)
	    && (!set_state(m, contact, e->direction, e->id, FZN_MESSAGE_NOT_DELIVERED,
	                   past_held(m->now(), state_at(m, contact, e->direction, e->id)))
	        || !owed_take(m, contact, e->id)))
		return 0;
	s.opened = 0u;
	s.text_len = 0;
	s.held = 0u;
	return stored_again(m, &s);
}

/* WHERE THE ITEMS OF ONE LINE LET GO have been looked for, across the steps, sec
 * 2170: a month of three thousand was 75 ms of a loop's time, for one line. Gone at a
 * restart, which begins the month again. What comes meanwhile is no copy of it: the line
 * is let go already (`copy_let_go`). */
static struct {
	const fzn_persist_ops_t *store;
	uint8_t contact[FZN_PUBKEY_LEN], direction, id[FZN_MESSAGE_ID_LEN];
	uint64_t taken, part;
	int to, aside;
} line_walk;

/* THE ITEMS OF `d`'S LINE set aside, or gone from both places, a part a call: 1 done, -1
 * with more to do, 0 the store failed. */
static int line_items(const fzn_messages_t *m, const due_t *d, struct judging *j)
{
	const int to = d->stage == DUE_SET_ASIDE ? FZN_MESSAGES_ITEMS_ASIDE : FZN_MESSAGES_ITEMS_AWAY;

	if (line_walk.store != m->store || line_walk.to != to || line_walk.taken != d->taken
	    || line_walk.direction != d->direction || memcmp(line_walk.contact, d->contact, FZN_PUBKEY_LEN) != 0
	    || memcmp(line_walk.id, d->id, FZN_MESSAGE_ID_LEN) != 0) {
		line_walk.store = m->store;
		line_walk.to = to;
		line_walk.taken = d->taken;
		line_walk.direction = d->direction;
		memcpy(line_walk.contact, d->contact, FZN_PUBKEY_LEN);
		memcpy(line_walk.id, d->id, FZN_MESSAGE_ID_LEN);
		line_walk.aside = 0;
		line_walk.part = UINT64_MAX;
	}
	if (!sweep_part(m, d->contact, d->epoch, line_walk.aside, to, judge_line, j, &line_walk.part)) {
		line_walk.store = NULL;
		return 0;
	}
	if (line_walk.part)
		return -1;
	if (to == FZN_MESSAGES_ITEMS_AWAY && !line_walk.aside) {
		line_walk.aside = 1;
		line_walk.part = UINT64_MAX;
		return -1;
	}
	line_walk.store = NULL;
	return 1;
}

/* THE `k`TH'S LINE, whichever stage it is at. 1, or 0 where the store failed. */
static int line_step(const fzn_messages_t *m, uint32_t k, due_t *d, uint64_t now)
{
	struct judging j = { m, d, NULL, 0, 0 };
	const uint64_t hold = m->hold_ms ? m->hold_ms : FZN_MESSAGES_HOLD_MS;
	uint64_t i;
	entry_t e;
	int did;

	/* LET GO BY THIS HOST'S CLEAR AND NOT YET SAID BY ITSELF (`copy_let_go`). */
	if (!d->taken_back && memcmp(d->act, NOBODY, sizeof(d->act)) == 0) {
		uint8_t body[FZN_MESSAGE_LET_GO_LEN];
		fzn_message_let_go_t g = { FZN_MESSAGE_LET_GO_READER, d->direction, { 0 }, d->epoch };

		memcpy(g.id, d->id, FZN_MESSAGE_ID_LEN);
		memset(d->act, 0xff, sizeof(d->act));
		return fzn_message_let_go_write(&g, body)
		       && act_write(m, d->contact, FZN_MESSAGE_LET_GO_KIND, body, sizeof(body), now) == FZN_MESSAGES_OK
		       && due_save(m, k, d);
	}
	if (!d->taken_back && still_to_send(m, d->contact, d->direction, d->id) && now < d->taken + DUE_UNSENT_MS) {
		d->next = now + DUE_AGAIN_MS;
		return due_save(m, k, d);
	}
	if (d->stage == DUE_SET_ASIDE) {
		if ((did = line_items(m, d, &j)) != 1)
			return did != 0;
		d->stage = DUE_HELD;
		d->next = d->taken + hold;
		return due_save(m, k, d);
	}
	if (!d->taken_back && entry_find(m, d->contact, d->direction, d->id, &i, &e)) {
		if (!(did = row_erase(m, d->contact, &e)))
			return 0;
		if (did < 0) {
			d->stage = DUE_ERASE;
			d->next = now + DUE_FILE_AGAIN_MS;
			return due_save(m, k, d);
		}
	}
	if ((did = line_items(m, d, &j)) != 1)
		return did != 0;
	return due_drop(m, k);
}

static void walk_end(void)
{
	walk.on = 0;
	free(walk.months);
	walk.months = NULL;
	walk.n_months = walk.n_loose = walk.n_let = 0;
}

static int let_order(const void *a, const void *b)
{
	return memcmp(a, b, 1u + FZN_MESSAGE_ID_LEN);
}

/* EVERY LINE'S ORDER WITHOUT A CLEARED CONVERSATION'S: a chunk's entries that name
 * one emptied, which a listing passes over (sec 2022), so that everyone's listing
 * does not read each of them for ever. */
static int all_empty(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const cleared_t *c, uint32_t chunk)
{
	static uint8_t buf[STORED_MAX];
	uint8_t row[FZN_PUBKEY_LEN], b[ALL_CHUNK_BYTES];
	size_t len = 0, at;
	int emptied = 0;
	stored_t s;

	if (!index_row(m, "allslchk", NOBODY, chunk, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, sizeof(b), &len))
		return 1;
	for (at = 0; at + ALL_ENTRY_LEN <= len; at += ALL_ENTRY_LEN) {
		const uint64_t seq = fzn_get_be64(b + at + FZN_PUBKEY_LEN);

		if (!seq || (!(seq & ROW_MOVED) && covers(c, FZN_MESSAGE_PLACE_DEVICE, b + at, seq) != COVERS) || !stored_load(m, b + at, seq, buf, &s)
		    || memcmp(s.contact, contact, FZN_PUBKEY_LEN) != 0 || s.opened || s.held
		    || ((seq & ROW_MOVED) && !named_by(m, contact, s.direction, s.id, c->act)))
			continue;
		memset(b + at, 0, ALL_ENTRY_LEN);
		emptied = 1;
	}
	all_held.valid = 0;
	return !emptied || m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_INDEX, row, b, len);
}

/* A STEP OF THE `k`TH, A CLEAR: its lines' rows, from the newest, then its months'
 * items, then every line's order. 1, or 0 where the store failed. */
static int clear_step(const fzn_messages_t *m, uint32_t k, due_t *d, uint64_t now)
{
	struct judging j = { m, d, NULL, now < d->taken + DUE_UNSENT_MS, 0 };
	const uint64_t hold = m->hold_ms ? m->hold_ms : FZN_MESSAGES_HOLD_MS;
	static cleared_t c;
	size_t n = cleared_of(m, d->contact), i, looked, erased;
	entry_t e;

	for (i = 0; i < n && memcmp(cleared_held.c[i].act, d->act, 32u) != 0; i++)
		;
	/* TAKEN OVER BY A LATER ONE, or brought back: nothing left to do for it. */
	if (i == n)
		return due_drop(m, k);
	c = cleared_held.c[i];
	j.c = &c;
	/* NOTHING IS ERASED while a place may be of other lines than those here. After a week it
	 * is done for the rest: what that one hides stays, hidden. */
	for (i = 0; i < c.n; i++)
		if (now < d->taken + DUE_UNSENT_MS && place_open(&c.places[i])) {
			d->next = now + (now < d->taken + DUE_AGAIN_MS ? DUE_FILE_AGAIN_MS : DUE_AGAIN_MS);
			return due_save(m, k, d);
		}
	if (d->stage == DUE_HELD) {
		d->stage = DUE_ERASE;
		return due_save(m, k, d);
	}
	if (!walk.on || walk.store != m->store || memcmp(walk.act, d->act, 32u) != 0) {
		walk_end();
		walk.on = 1;
		walk.store = m->store;
		memcpy(walk.act, d->act, 32u);
		memcpy(walk.contact, d->contact, FZN_PUBKEY_LEN);
		walk.phase = 0;
		walk.at = walk.top = count_of(m, d->contact);
		walk.lowest = UINT64_MAX;
		walk.moved = 0;
		walk.left = 0;
		walk.month = 0;
		walk.part = UINT64_MAX;
		walk.aside = 0;
	}
	if (walk.phase == 0) {
		for (looked = erased = 0; walk.at > 0u && looked < STEP_ENTRIES && erased < STEP_ERASED; walk.at--, looked++) {
			if (!index_entry(m, d->contact, walk.at - 1u, &e))
				continue;
			if (covers(&c, FZN_MESSAGE_PLACE_DEVICE, e.device, e.seq) != COVERS
			    && !(e.let_go && named_by(m, d->contact, e.direction, e.id, c.act))) {
				if (!entry_let_go(m, d->contact, &e))
					walk.lowest = walk.at - 1u;
				if (walk.n_loose == walk.loose_room) {
					const size_t want = walk.loose_room ? 2u * walk.loose_room : 64u;
					struct loose *more = realloc(walk.loose, want * sizeof(*more));

					if (!more)
						return 0;
					walk.loose = more;
					walk.loose_room = want;
				}
				walk.loose[walk.n_loose].direction = e.direction;
				memcpy(walk.loose[walk.n_loose].id, e.id, FZN_MESSAGE_ID_LEN);
				walk.loose[walk.n_loose++].epoch = e.epoch;
				continue;
			}
			if (d->stage != DUE_ERASE)
				continue;
			if (j.waits && still_to_send(m, d->contact, e.direction, e.id)) {
				walk.left++;
				continue;
			}
			erased++;
			switch (row_erase(m, d->contact, &e)) {
			case 0:
				return 0;
			case -1:
				walk.left++;
				break;
			default:
				break;
			}
		}
		if (walk.at > 0u)
			return 1;
		/* EVERY ENTRY LOOKED AT, none put in below meanwhile: where the listing
		 * starts from now on. NO HIGHER THAN WHERE THE WALK BEGAN: a line that came
		 * since is above that, and was hidden for good by a floor above it. */
		if (!walk.moved && !letgo_number_save(m, "floor", d->contact, walk.lowest < walk.top ? walk.lowest : walk.top))
			return 0;
		if (m->items && m->items->months && !m->items->months(m->items->ctx, d->contact, &walk.months, &walk.n_months))
			return 0;
		walk.phase = 1;
		return 1;
	}
	if (walk.phase == 1 && walk.month < walk.n_months) {
		const uint32_t month = walk.months[walk.month];

		if (walk.part == UINT64_MAX && !walk.aside)
			walk.n_let = 0;
		if (!sweep_part(m, d->contact, month, walk.aside,
		                d->stage == DUE_ERASE ? FZN_MESSAGES_ITEMS_AWAY : FZN_MESSAGES_ITEMS_ASIDE, judge_clear, &j,
		                &walk.part))
			return 0;
		if (!walk.aside)
			walk.left += j.left;
		if (walk.part)
			return 1;
		walk.part = UINT64_MAX;
		if (d->stage == DUE_ERASE && !walk.aside) {
			walk.aside = 1;
			return 1;
		}
		walk.aside = 0;
		walk.month++;
		/* A LINE LISTED BY ANOTHER COPY, one of which the clear let go. */
		if (walk.n_let && walk.n_loose) {
			uint8_t key[1u + FZN_MESSAGE_ID_LEN];

			qsort(walk.let, walk.n_let, sizeof(*walk.let), let_order);
			for (i = 0; i < walk.n_loose; i++) {
				key[0] = walk.loose[i].direction;
				memcpy(key + 1u, walk.loose[i].id, FZN_MESSAGE_ID_LEN);
				if (bsearch(key, walk.let, walk.n_let, sizeof(*walk.let), let_order)
				    && !let_go_marked(m, d->contact, key[0], key + 1u)
				    && !line_let_go(m, d->contact, key[0], key + 1u, walk.loose[i].epoch, d->signer, d->act))
					return 0;
			}
		}
		return 1;
	}
	if (d->stage == DUE_SET_ASIDE) {
		walk_end();
		d->stage = DUE_HELD;
		d->next = d->taken + hold;
		return due_save(m, k, d);
	}
	if (walk.phase == 1) {
		walk.phase = 2;
		walk.at = (load_number(m, "allsl", NOBODY) + FZN_MESSAGES_INDEX_CHUNK - 1u) / FZN_MESSAGES_INDEX_CHUNK;
	}
	if (walk.phase == 2 && walk.at > 0u) {
		for (looked = 0; walk.at > 0u && looked < STEP_ERASED; walk.at--, looked += FZN_MESSAGES_INDEX_CHUNK)
			if (!all_empty(m, d->contact, &c, (uint32_t)(walk.at - 1u)))
				return 0;
		return 1;
	}
	/* AND THE CALLS THAT ENDED BEFORE IT, out of the row that keeps them. */
	if (!calls_cleared(m, d->contact))
		return 0;
	looked = walk.left;
	walk_end();
	if (!looked)
		return clear_done(m, d->contact, &c) && due_drop(m, k);
	d->next = now + DUE_AGAIN_MS;
	return due_save(m, k, d);
}

/* A CLEAR OF THIS HOST'S OWN SAID ANEW, sec 2184: its lines were of a stream since taken back,
 * and it went to where that ends. Its places first, as they are now and of its own time, then
 * each line that went off its number, by name. */
static int tell_step(const fzn_messages_t *m, uint32_t k, due_t *d, uint64_t now)
{
	size_t n, i, looked, said, len;
	const uint8_t *device;
	static cleared_t c;
	entry_t e;

	if (d->stage == DUE_SET_ASIDE) {
		uint8_t body[FZN_RECORD_BODY_MAX];

		n = cleared_of(m, d->contact);
		for (i = 0; i < n && memcmp(cleared_held.c[i].act, d->act, 32u) != 0; i++)
			;
		/* NOT THERE: a later one took it over, and says so itself. */
		if (i < n) {
			c = cleared_held.c[i];
			for (n = i = 0; i < c.n; i++) {
				if (!c.places[i].upto)
					continue;
				c.places[n] = c.places[i];
				if (c.places[n].of == FZN_MESSAGE_PLACE_DEVICE && !place_open(&c.places[n])
				    && (device = device_of(m, c.places[n].key)) != NULL)
					(void)place_head(m, device, c.places[n].upto, c.places[n].head);
				n++;
			}
			/* ONE OF AN OLDER BUILD may have more places than one record holds with their heads. */
			for (i = 0; i < n; i += FZN_MESSAGE_CLEAR_HEADED_MAX) {
				len = fzn_message_clear_write(c.epoch, c.places + i,
				                              n - i < FZN_MESSAGE_CLEAR_HEADED_MAX ? n - i : FZN_MESSAGE_CLEAR_HEADED_MAX,
				                              body, sizeof(body));
				if (len && act_write(m, d->contact, FZN_MESSAGE_CLEAR_KIND, body, len, c.issued) != FZN_MESSAGES_OK)
					return 0;
			}
		}
		d->stage = DUE_ERASE;
		return due_save(m, k, d);
	}
	if (telling.store != m->store || memcmp(telling.act, d->act, 32u) != 0) {
		telling.store = m->store;
		memcpy(telling.act, d->act, 32u);
		memcpy(telling.contact, d->contact, FZN_PUBKEY_LEN);
		telling.at = count_of(m, d->contact);
	}
	for (looked = said = 0; telling.at > 0u && looked < STEP_ENTRIES && said < STEP_ERASED; telling.at--, looked++) {
		uint8_t body[FZN_MESSAGE_LET_GO_LEN];
		fzn_message_let_go_t g;

		if (!index_entry(m, d->contact, telling.at - 1u, &e) || !e.let_go
		    || entry_repeats(m, d->contact, telling.at - 1u, &e)
		    || !named_by(m, d->contact, e.direction, e.id, d->act))
			continue;
		g.by = FZN_MESSAGE_LET_GO_READER;
		g.direction = e.direction;
		memcpy(g.id, e.id, FZN_MESSAGE_ID_LEN);
		g.epoch = e.epoch;
		if (!fzn_message_let_go_write(&g, body)
		    || act_write(m, d->contact, FZN_MESSAGE_LET_GO_KIND, body, sizeof(body), now) != FZN_MESSAGES_OK)
			return 0;
		said++;
	}
	if (telling.at > 0u)
		return 1;
	telling.store = NULL;
	return due_drop(m, k);
}

int fzn_messages_let_go_step(const fzn_messages_t *m, uint64_t *next)
{
	uint64_t n, k, now, soonest = UINT64_MAX;
	due_t d;

	if (next)
		*next = UINT64_MAX;
	if (!ready(m) || !next || !m->store->remove)
		return 0;
	/* NOT WHILE A STREAM IS TAKEN BACK: what is due goes by numbers that are being left. */
	if (backs_of(m))
		return 0;
	now = m->now();
	if (due_known.valid && due_known.store == m->store && now < due_known.next) {
		*next = due_known.next;
		return 0;
	}
	n = letgo_number(m, "dues", NOBODY);
	for (k = 0; k < n && k < UINT32_MAX; k++) {
		int ok;

		if (!due_load(m, (uint32_t)k, &d)) {
			/* ONE THAT WILL NOT READ is nothing that can be done. */
			if (due_drop(m, (uint32_t)k))
				return 1;
			continue;
		}
		if (d.next > now) {
			if (d.next < soonest)
				soonest = d.next;
			continue;
		}
		ok = d.what == DUE_CLEAR  ? clear_step(m, (uint32_t)k, &d, now)
		     : d.what == DUE_TELL ? tell_step(m, (uint32_t)k, &d, now)
		                          : line_step(m, (uint32_t)k, &d, now);
		if (ok)
			return 1;
		/* THE STORE FAILED: again in a while, not at once and for ever. */
		walk_end();
		due_known.valid = 0;
		*next = now + DUE_FILE_AGAIN_MS;
		return 0;
	}
	due_known.valid = 1;
	due_known.store = m->store;
	due_known.next = soonest;
	*next = soonest;
	return 0;
}

/* ---- brought back -------------------------------------------------------------------- */

struct backing {
	const fzn_messages_t *m;
	const due_t *d;
};

/* WHAT WAS SET ASIDE GOES BACK, but for what something else let go too. */
static int judge_back(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	const struct backing *b = ctx;
	fzn_message_part_t p;
	fzn_record_t rec;

	(void)id;
	if (!item_read(item, len, &rec, &p) || is_act(fzn_record_kind(rec)))
		return 1;
	if (b->d->what == DUE_LINE
	    && (p.direction != b->d->direction || memcmp(p.id, b->d->id, FZN_MESSAGE_ID_LEN) != 0))
		return 1;
	if (fzn_record_kind(rec) == FZN_MESSAGE_HEARD_KIND)
		return let_go_marked(b->m, b->d->contact, p.direction, p.id)
		       || listed_cleared(b->m, b->d->contact, p.direction, p.id) != NULL;
	return let_go_marked(b->m, b->d->contact, p.direction, p.id)
	       || cleared_by(b->m, b->d->contact, FZN_MESSAGE_PLACE_DEVICE, fzn_record_issuer(rec), fzn_record_seq(rec)) != NULL;
}

/* AND THE ACTS OF THE DEVICE THEMSELVES go: no host takes them from it any more. */
static int judge_acts(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	const struct backing *b = ctx;
	fzn_message_part_t p;
	fzn_record_t rec;

	(void)id;
	return !item_read(item, len, &rec, &p) || !is_act(fzn_record_kind(rec))
	       || memcmp(fzn_record_issuer(rec), b->d->signer, FZN_PUBKEY_LEN) != 0;
}

fzn_messages_err_t fzn_messages_let_go_undo(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN],
                                            size_t *undone)
{
	uint64_t k, o, n;
	struct backing b;
	size_t count = 0, i, stand;
	due_t d, other;
	entry_t e;

	if (undone)
		*undone = 0;
	if (!ready(m) || !device || !undone)
		return FZN_MESSAGES_ERR_MALFORMED;
	b.m = m;
	b.d = &d;
	for (k = letgo_number(m, "dues", NOBODY); k > 0u; k--) {
		uint32_t *months = NULL, one;
		size_t n_months = 1;
		int ok = 1;

		if (!due_load(m, (uint32_t)(k - 1u), &d) || d.taken_back || d.stage == DUE_ERASE || d.what == DUE_TELL
		    || memcmp(d.signer, device, FZN_PUBKEY_LEN) != 0)
			continue;
		walk_end();
		line_walk.store = NULL;
		one = d.epoch;
		if (d.what == DUE_LINE) {
			/* LET GO BY ANOTHER DEVICE TOO: it stays so. */
			for (o = 0, n = letgo_number(m, "dues", NOBODY); o < n; o++)
				if (o != k - 1u && due_load(m, (uint32_t)o, &other) && due_same(&other, &d))
					break;
			if (o == n) {
				const int was = entry_flag(m, d.contact, d.direction, d.id, 0);
				known_t known;

				(void)known_load(m, d.contact, d.direction, d.id, &known);
				ok = was >= 0
				     && (was ? line_mark(m, d.contact, d.direction, d.id, known.device, known.seq)
				             : line_unmark(m, d.contact, d.direction, d.id));
			}
		} else {
			stand = cleared_of(m, d.contact);
			for (i = 0; i < stand && memcmp(cleared_held.c[i].act, d.act, 32u) != 0; i++)
				;
			if (i < stand) {
				one = cleared_held.c[i].epoch;
				ok = clear_undone(m, d.act, 1) && cleared_drop(m, d.contact, i)
				     && letgo_number_save(m, "floor", d.contact, 0u);
				/* AND THE LINES IT LET GO BY NAME, off their numbers since. */
				for (o = count_of(m, d.contact); ok && o > 0u; o--)
					if (index_entry(m, d.contact, o - 1u, &e) && e.let_go
					    && named_by(m, d.contact, e.direction, e.id, d.act))
						ok = entry_say(m, d.contact, o - 1u, &e, 0);
			}
			cleared_held.valid = 0;
			if (ok && m->items && m->items->months)
				ok = m->items->months(m->items->ctx, d.contact, &months, &n_months);
		}
		/* WHAT IS LISTED AGAIN IS LOOKED AT AGAIN, sec 2209: a pass over those that go after
		 * a time, or a clear's, went by the line while it was let go, and began above it ever
		 * after -- so it never faded, or stayed hidden under a floor that says all below are. */
		ok = ok && cleared_floor_lower(m, d.contact, 0u) && fading_floor_lower(m, d.contact, 0u);
		for (i = 0; ok && i < n_months; i++)
			ok = sweep(m, d.contact, months ? months[i] : one, 1, FZN_MESSAGES_ITEMS_BACK, judge_back, &b);
		free(months);
		if (!ok || !sweep(m, d.contact, one, 0, FZN_MESSAGES_ITEMS_AWAY, judge_acts, &b)
		    || !due_drop(m, (uint32_t)(k - 1u)))
			return FZN_MESSAGES_ERR_BACKEND;
		count++;
		if (m->on_trimmed)
			m->on_trimmed(m->on_trimmed_ctx, d.contact);
	}
	if (!slip_undo(m, device, &count))
		return FZN_MESSAGES_ERR_BACKEND;
	*undone = count;
	return FZN_MESSAGES_OK;
}

/* ---- lines that go after a time, sec 2160 --------------------------------------------- */

#define FADING_LEN_MAX (34u + 20u * FZN_MESSAGE_TERMS_MAX)

typedef struct fading {
	uint64_t floor, theirs_at, ours_at;
	uint32_t theirs, ours;
	size_t n;
	fzn_message_term_t t[FZN_MESSAGE_TERMS_MAX];
	uint64_t seen[FZN_MESSAGE_TERMS_MAX];
} fading_t;

static int fading_load(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], fading_t *f)
{
	uint8_t row[FZN_PUBKEY_LEN], b[FADING_LEN_MAX];
	uint32_t need = 0, i;
	situ_msg_t msg;
	situ_view_t v, tv;
	size_t len = 0;

	memset(f, 0, sizeof(*f));
	if (!index_row(m, "fading", contact, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, sizeof(b), &len) || len > sizeof(b)
	    || fzn_line_record_fzn_message_fading_required(b, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&msg, b, (uint32_t)len);
	if (fzn_line_record_fzn_message_fading_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_line_record_fzn_message_fading_validate(v) != SITU_OK)
		return 0;
	f->floor = fzn_line_record_fzn_message_fading_floor_get(v);
	f->theirs_at = fzn_line_record_fzn_message_fading_theirs_at_get(v);
	f->theirs = fzn_line_record_fzn_message_fading_theirs_get(v);
	f->ours_at = fzn_line_record_fzn_message_fading_ours_at_get(v);
	f->ours = fzn_line_record_fzn_message_fading_ours_get(v);
	f->n = fzn_line_record_fzn_message_fading_count_get(v);
	for (i = 0; i < f->n; i++) {
		if (fzn_line_record_fzn_message_fading_terms_at(v, i, &tv) != SITU_OK)
			return 0;
		f->t[i].since = fzn_line_record_fzn_message_fading_term_since_get(tv);
		f->t[i].seconds = fzn_line_record_fzn_message_fading_term_seconds_get(tv);
		f->seen[i] = fzn_line_record_fzn_message_fading_term_seen_get(tv);
	}
	return 1;
}

static int fading_save(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const fading_t *f)
{
	uint8_t row[FZN_PUBKEY_LEN], b[FADING_LEN_MAX];
	situ_view_t v, tv;
	situ_msg_t msg;
	size_t i;
	const size_t len = 34u + 20u * f->n;

	memset(b, 0, sizeof(b));
	situ_msg_init(&msg, b, (uint32_t)len);
	if (f->n > FZN_MESSAGE_TERMS_MAX
	    || fzn_line_record_fzn_message_fading_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_line_record_fzn_message_fading_version_set(v, FZN_MESSAGE_VERSION);
	fzn_line_record_fzn_message_fading_floor_set(v, f->floor);
	fzn_line_record_fzn_message_fading_theirs_at_set(v, f->theirs_at);
	fzn_line_record_fzn_message_fading_theirs_set(v, f->theirs);
	fzn_line_record_fzn_message_fading_ours_at_set(v, f->ours_at);
	fzn_line_record_fzn_message_fading_ours_set(v, f->ours);
	fzn_line_record_fzn_message_fading_count_set(&msg, v, (uint8_t)f->n);
	for (i = 0; i < f->n; i++) {
		if (fzn_line_record_fzn_message_fading_terms_at(v, (uint32_t)i, &tv) != SITU_OK)
			return 0;
		fzn_line_record_fzn_message_fading_term_since_set(tv, f->t[i].since);
		fzn_line_record_fzn_message_fading_term_seconds_set(tv, f->t[i].seconds);
		fzn_line_record_fzn_message_fading_term_seen_set(tv, f->seen[i]);
	}
	return index_row(m, "fading", contact, 0u, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, len);
}

/* FROM A DEVICE ITS PERSON TOOK OUT, marked so before it is kept (sec 2043): what it says of the
 * conversation is not their word, sec 2295. */
static int not_theirs(const fzn_messages_t *m, const struct stored *s)
{
	const uint8_t state = (uint8_t)fzn_messages_state(m, s->contact, s->direction, s->id);

	return state == FZN_MESSAGE_TAKEN_OUT || state == FZN_MESSAGE_DISOWNED;
}

/* WHAT A SIDE SAYS of how long lines stay, by a line, kept once it is read: the last
 * by its writer's stamp, however late it comes. */
static int fade_heard(const fzn_messages_t *m, const struct stored *s)
{
	uint32_t seconds = 0;
	fading_t f;

	if (!s->opened || !s->text || !fzn_message_fade_parse((const char *)s->text, s->text_len, &seconds))
		return 1;
	/* ONE OF A TIME NOT COME YET is passed over, sec 2203: the last by its stamp stands, and
	 * one far ahead -- a clock years off, or a group's line sealed in an admin's name --
	 * would stand over every later word. */
	if (s->direction == FZN_MESSAGE_IN && s->stime > m->now() + FZN_MESSAGE_AHEAD_MAX_MS)
		return 1;
	if (not_theirs(m, s))
		return 1;
	(void)fading_load(m, s->contact, &f);
	if (s->stime <= (s->direction == FZN_MESSAGE_OUT ? f.ours_at : f.theirs_at))
		return 1;
	if (s->direction == FZN_MESSAGE_OUT) {
		f.ours = seconds;
		f.ours_at = s->stime;
	} else {
		f.theirs = seconds;
		f.theirs_at = s->stime;
	}
	return fading_save(m, s->contact, &f);
}

void fzn_messages_fade_said(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t *theirs,
                            uint64_t *theirs_at, uint32_t *ours, uint64_t *ours_at)
{
	fading_t f;

	memset(&f, 0, sizeof(f));
	if (ready(m) && contact)
		(void)fading_load(m, contact, &f);
	*theirs = f.theirs;
	*theirs_at = f.theirs_at;
	*ours = f.ours;
	*ours_at = f.ours_at;
}

/* ---- the line pinned for everybody, sec 2277 ------------------------------------------ */

typedef struct pinned {
	uint64_t at;
	uint8_t word[FZN_MESSAGE_ID_LEN], line[FZN_MESSAGE_ID_LEN], own[FZN_MESSAGE_ID_LEN];
	uint8_t found;
} pinned_t;

#define PINNED_LEN 58u
static const uint8_t pinned_none[FZN_MESSAGE_ID_LEN];

static int pinned_load(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], pinned_t *p)
{
	uint8_t row[FZN_PUBKEY_LEN], b[PINNED_LEN];
	situ_msg_t msg;
	situ_view_t v;
	size_t len = 0;

	memset(p, 0, sizeof(*p));
	if (!index_row(m, "pinned", contact, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, sizeof(b), &len) || len != sizeof(b))
		return 0;
	situ_msg_init(&msg, b, (uint32_t)len);
	if (fzn_line_record_fzn_message_pinned_view(&msg, 0u, &v) != SITU_OK
	    || fzn_line_record_fzn_message_pinned_validate(v) != SITU_OK)
		return 0;
	p->at = fzn_line_record_fzn_message_pinned_at_get(v);
	memcpy(p->word, fzn_line_record_fzn_message_pinned_word_ptr(v), FZN_MESSAGE_ID_LEN);
	memcpy(p->line, fzn_line_record_fzn_message_pinned_line_ptr(v), FZN_MESSAGE_ID_LEN);
	p->found = fzn_line_record_fzn_message_pinned_found_get(v);
	memcpy(p->own, fzn_line_record_fzn_message_pinned_own_ptr(v), FZN_MESSAGE_ID_LEN);
	return 1;
}

static int pinned_save(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const pinned_t *p)
{
	uint8_t row[FZN_PUBKEY_LEN], b[PINNED_LEN];
	uint32_t len = 0;

	return fzn_line_record_fzn_message_pinned_build(b, sizeof(b), FZN_MESSAGE_VERSION, p->at, p->word, p->line, p->found, p->own,
	                                                &len)
	                       == SITU_OK
	       && index_row(m, "pinned", contact, 0u, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_LETGO, row, b, len);
}

/* WHICH LINE IS PINNED, by a line, kept once it is read: the newest by its writer's stamp,
 * however late it comes, and of two of one stamp the one of the higher id, so that every
 * host shows the same. */
static int pin_heard(const fzn_messages_t *m, const struct stored *s)
{
	uint8_t named[FZN_MESSAGE_ID_LEN];
	pinned_t p;
	int is;

	if (!s->opened || !s->text || !(is = fzn_message_pin_parse((const char *)s->text, s->text_len, named)))
		return 1;
	/* ONE OF A TIME NOT COME YET would stand over every later word, as with how long lines
	 * stay (sec 2203). */
	if (s->direction == FZN_MESSAGE_IN && s->stime > m->now() + FZN_MESSAGE_AHEAD_MAX_MS)
		return 1;
	if (not_theirs(m, s))
		return 1;
	(void)pinned_load(m, s->contact, &p);
	if (s->stime < p.at || (s->stime == p.at && memcmp(s->id, p.word, FZN_MESSAGE_ID_LEN) <= 0))
		return 1;
	memset(&p, 0, sizeof(p));
	p.at = s->stime;
	memcpy(p.word, s->id, FZN_MESSAGE_ID_LEN);
	if (is == 1)
		memcpy(p.line, named, FZN_MESSAGE_ID_LEN);
	return pinned_save(m, s->contact, &p);
}

int fzn_messages_pinned(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t *direction,
                        uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t named[FZN_MESSAGE_ID_LEN], uint64_t *at)
{
	/* THE LAST SOUGHT IN VAIN: a line of a group by the name the others have for it is
	 * sought through the whole conversation, and a window asks at every line that comes. */
	static struct {
		uint8_t contact[FZN_PUBKEY_LEN], line[FZN_MESSAGE_ID_LEN];
		uint64_t count;
	} vain;
	uint8_t shared[FZN_MESSAGE_ID_LEN];
	uint64_t place = 0;
	int has_shared = 0;
	pinned_t p;
	entry_t e;

	if (!ready(m) || !contact || !direction || !id || !named || !at || !pinned_load(m, contact, &p)
	    || memcmp(p.line, pinned_none, FZN_MESSAGE_ID_LEN) == 0)
		return 0;
	if (!p.found) {
		const uint64_t count = count_of(m, contact);

		if (count == vain.count && memcmp(contact, vain.contact, FZN_PUBKEY_LEN) == 0
		    && memcmp(p.line, vain.line, FZN_MESSAGE_ID_LEN) == 0)
			return 0;
		if (line_named(m, contact, FZN_MESSAGE_IN, p.line, &place, p.own, shared, &has_shared))
			p.found = FZN_MESSAGE_IN;
		else if (line_named(m, contact, FZN_MESSAGE_OUT, p.line, &place, p.own, shared, &has_shared))
			p.found = FZN_MESSAGE_OUT;
		else {
			memcpy(vain.contact, contact, FZN_PUBKEY_LEN);
			memcpy(vain.line, p.line, FZN_MESSAGE_ID_LEN);
			vain.count = count;
			return 0;
		}
		/* NOT KEPT is found again at the next asking. */
		(void)pinned_save(m, contact, &p);
	}
	/* LET GO HERE, or taken back by its writer, it is pinned no more. */
	if (!entry_find(m, contact, p.found, p.own, &place, &e) || entry_let_go(m, contact, &e)
	    || fzn_messages_state(m, contact, p.found, p.own) == FZN_MESSAGE_UNSENT)
		return 0;
	*direction = p.found;
	memcpy(id, p.own, FZN_MESSAGE_ID_LEN);
	memcpy(named, p.line, FZN_MESSAGE_ID_LEN);
	*at = p.at;
	return 1;
}

/* Where a pass over one conversation has got to, across its pieces. */
static struct {
	int on, waiting;
	const fzn_persist_ops_t *store;
	uint8_t contact[FZN_PUBKEY_LEN];
	uint64_t at, first;
} fade_walk;

static int fading_floor_lower(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint64_t p)
{
	fading_t f;

	/* A PASS UNDER WAY is begun again: the places it had passed have moved. */
	fade_walk.on = 0;
	if (!fading_load(m, contact, &f) || f.floor <= p)
		return 1;
	f.floor = p;
	return fading_save(m, contact, &f);
}

/* THE LINES BEING LET GO, found together and gone on with over the calls: their items out
 * of what is handed on, a month and a part of it at a time (sec 2170), then their rows.
 * `key` in order, `at` as they lie in the index; good while `fade_walk` is on. */
#define FADE_AT_ONCE 256u
static struct {
	uint8_t key[FADE_AT_ONCE][1u + FZN_MESSAGE_ID_LEN];
	uint64_t at[FADE_AT_ONCE], part;
	uint32_t months[FADE_AT_ONCE];
	size_t n, n_months, month, erased;
	int aside;
	/* THE EDITS OF THEM looked for before they go: how far, or UINT64_MAX once done; the
	 * newest of the lines' stamps; and the ids the others name this user's by, in a group. */
	uint64_t ahead, newest;
	uint8_t shared[FADE_AT_ONCE][FZN_MESSAGE_ID_LEN];
	size_t n_shared;
} faded;

/* WHETHER THE LINE IS ONE OF THOSE: its items are gone or going, and another host that has
 * let it fade not yet may give one back before it is said let go here. */
static int fading_now(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	uint8_t key[1u + FZN_MESSAGE_ID_LEN];

	if (!fade_walk.on || !faded.n || fade_walk.store != m->store || memcmp(fade_walk.contact, contact, FZN_PUBKEY_LEN) != 0)
		return 0;
	key[0] = direction;
	memcpy(key + 1u, id, FZN_MESSAGE_ID_LEN);
	return bsearch(key, faded.key, faded.n, sizeof(faded.key[0]), let_order) != NULL;
}

static int judge_faded(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	uint8_t key[1u + FZN_MESSAGE_ID_LEN];
	fzn_message_part_t p;
	fzn_record_t rec;

	(void)ctx;
	(void)id;
	if (!item_read(item, len, &rec, &p) || is_act(fzn_record_kind(rec)))
		return 1;
	key[0] = p.direction;
	memcpy(key + 1u, p.id, FZN_MESSAGE_ID_LEN);
	return !bsearch(key, faded.key, faded.n, sizeof(faded.key[0]), let_order);
}

/* THE EDITS OF THE LINES BEING LET GO, sec 2160, let go with them as those of a line taken
 * back are (sec 2080): what a line said is said by its edit too, whose own time is up as
 * much later as it was written. BEFORE THE LINES, so that a pass cut or begun again finds
 * them with their lines still to go. Looked for from the first of them on, a bounded piece
 * a call, as far as an edit of the newest can have been written. 1, or 0 for the store. */
static int fade_edits(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN])
{
	static uint8_t buf[STORED_MAX];
	const uint64_t n = count_of(m, contact);
	uint8_t named[FZN_MESSAGE_ID_LEN], act[32];
	size_t looked, texts = 0, went = 0, k;
	stored_t s;
	entry_t e;

	/* NO ACT'S: nothing to tell the user's other hosts, which read the same terms. */
	memset(act, 0xff, sizeof(act));
	for (looked = 0; faded.ahead < n && looked < STEP_ENTRIES && texts < SAID_READ && went < STEP_ERASED;
	     faded.ahead++, looked++) {
		if (!index_entry(m, contact, faded.ahead, &e) || e.size < FOLDED_MIN || entry_let_go(m, contact, &e))
			continue;
		texts++;
		if (!stored_load(m, e.device, e.seq, buf, &s))
			continue;
		if (placed(&s) > faded.newest + FZN_MESSAGE_EDIT_WINDOW_MS) {
			faded.ahead = n;
			break;
		}
		if (!edit_of(&s, named))
			continue;
		for (k = 0; k < faded.n_shared && memcmp(faded.shared[k], named, sizeof(named)) != 0; k++)
			;
		if (!fading_now(m, contact, e.direction, named) && (e.direction != FZN_MESSAGE_OUT || k == faded.n_shared))
			continue;
		went++;
		if (!line_let_go(m, contact, e.direction, e.id, e.epoch, m->issuer, act))
			return 0;
	}
	if (faded.ahead >= n)
		faded.ahead = UINT64_MAX;
	return 1;
}

/* WHEN THE LINE `s` GOES, or 0 for one that stays. */
static uint64_t fade_due(const fading_t *f, const stored_t *s, uint64_t hold)
{
	uint64_t base = placed(s), due;
	uint32_t seconds = 0;
	size_t i;

	for (i = f->n; i > 0u && f->t[i - 1u].since > placed(s); i--)
		;
	/* WHAT A SIDE SAID OF IT stays, so that both can see since when. */
	if (!i || !f->t[i - 1u].seconds
	    || (s->opened && fzn_message_fade_parse((const char *)s->text, s->text_len, &seconds)))
		return 0;
	if (s->direction == FZN_MESSAGE_IN && s->written_at > base)
		base = s->written_at;
	due = base + 1000ull * f->t[i - 1u].seconds;
	return due <= f->seen[i - 1u] ? f->seen[i - 1u] + hold : due;
}

int fzn_messages_fade(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_term_t *t,
                      size_t n, size_t *gone)
{
	static uint8_t buf[STORED_MAX];
	const uint64_t hold = m && m->hold_ms ? m->hold_ms : FZN_MESSAGES_HOLD_MS;
	uint32_t shortest = UINT32_MAX;
	uint64_t now, count;
	size_t i, k, looked, had;
	fading_t f;
	entry_t e;
	stored_t s;

	if (!ready(m) || !contact || !t || !n || n > FZN_MESSAGE_TERMS_MAX || !gone || !m->store->remove)
		return -1;
	*gone = 0;
	now = m->now();
	(void)fading_load(m, contact, &f);
	/* THE TERMS AS THEY ARE NOW, each with when it was first seen. Nothing but one
	 * more after those, or the oldest gone, leaves what was looked through standing. */
	for (had = 0; had < f.n && f.t[had].since < t[0].since; had++)
		;
	for (i = 0; i < n && had + i < f.n && f.t[had + i].since == t[i].since && f.t[had + i].seconds == t[i].seconds; i++)
		;
	if (i < n || had) {
		fading_t was = f;

		if (had + i < was.n)
			f.floor = 0;
		for (i = 0; i < n; i++) {
			f.t[i] = t[i];
			f.seen[i] = now;
			for (k = 0; k < was.n; k++)
				if (was.t[k].since == t[i].since && was.t[k].seconds == t[i].seconds)
					f.seen[i] = was.seen[k];
		}
		f.n = n;
		fade_walk.on = 0;
		if (!fading_save(m, contact, &f))
			return -1;
	}
	for (i = 0; i < f.n; i++)
		if (f.t[i].seconds && f.t[i].seconds < shortest)
			shortest = f.t[i].seconds;
	if (!fade_walk.on || fade_walk.store != m->store || memcmp(fade_walk.contact, contact, FZN_PUBKEY_LEN) != 0) {
		fade_walk.on = 1;
		fade_walk.waiting = 0;
		fade_walk.store = m->store;
		memcpy(fade_walk.contact, contact, FZN_PUBKEY_LEN);
		fade_walk.at = f.floor;
		faded.n = 0;
	}
	if (faded.n)
		goto letting_go;
	faded.n_months = faded.month = faded.erased = faded.n_shared = 0;
	faded.aside = 0;
	faded.newest = 0;
	faded.part = UINT64_MAX;
	count = count_of(m, contact);
	for (looked = 0; fade_walk.at < count && looked < STEP_ENTRIES && faded.n < FADE_AT_ONCE; fade_walk.at++, looked++) {
		uint64_t due;

		if (!index_entry(m, contact, fade_walk.at, &e) || entry_let_go(m, contact, &e)
		    || !stored_load(m, e.device, e.seq, buf, &s))
			continue;
		/* IN THE ORDER WRITTEN: nothing from here on can be past its time. */
		if (shortest == UINT32_MAX || placed(&s) + 1000ull * shortest > now) {
			count = fade_walk.at;
			break;
		}
		if (!(due = fade_due(&f, &s, hold)))
			continue;
		if (now < due || (still_to_send(m, contact, e.direction, e.id) && now < due + DUE_UNSENT_MS)) {
			if (!fade_walk.waiting) {
				fade_walk.waiting = 1;
				fade_walk.first = fade_walk.at;
			}
			continue;
		}
		faded.key[faded.n][0] = e.direction;
		memcpy(faded.key[faded.n] + 1u, e.id, FZN_MESSAGE_ID_LEN);
		if (e.direction == FZN_MESSAGE_OUT && m->shared_id
		    && m->shared_id(m->shared_id_ctx, contact, e.device, e.id, faded.shared[faded.n_shared]))
			faded.n_shared++;
		if (placed(&s) > faded.newest)
			faded.newest = placed(&s);
		faded.at[faded.n++] = fade_walk.at;
		for (k = 0; k < faded.n_months && faded.months[k] != e.epoch; k++)
			;
		if (k == faded.n_months)
			faded.months[faded.n_months++] = e.epoch;
	}
	if (!faded.n) {
		if (fade_walk.at < count)
			return 1;
		f.floor = fade_walk.waiting ? fade_walk.first : fade_walk.at;
		fade_walk.on = 0;
		return fading_save(m, contact, &f) ? 0 : -1;
	}
	qsort(faded.key, faded.n, sizeof(faded.key[0]), let_order);
	faded.ahead = faded.at[0] + 1u;
	if (!letgo_number_save(m, "lines", contact, 1u))
		goto failed;
letting_go:
	if (faded.ahead != UINT64_MAX) {
		if (!fade_edits(m, contact))
			goto failed;
		return 1;
	}
	/* OUT OF WHAT IS HANDED ON FIRST, then its words, then said let go: cut anywhere,
	 * the next pass finds it still to do. */
	if (faded.month < faded.n_months) {
		if (!sweep_part(m, contact, faded.months[faded.month], faded.aside, FZN_MESSAGES_ITEMS_AWAY, judge_faded, NULL,
		                &faded.part))
			goto failed;
		if (!faded.part) {
			faded.part = UINT64_MAX;
			faded.month += faded.aside != 0;
			faded.aside = !faded.aside;
		}
		return 1;
	}
	for (looked = 0; faded.erased < faded.n && looked < STEP_ERASED; faded.erased++, looked++) {
		const uint64_t at = faded.at[faded.erased];
		int did;

		if (!index_entry(m, contact, at, &e))
			goto failed;
		/* LET GO BY THE PERSON since it was found, which erases it. */
		if (entry_let_go(m, contact, &e))
			continue;
		if (!(did = row_erase(m, contact, &e)))
			goto failed;
		if (did < 0) {
			/* THE FILE IT SENT CANNOT GO YET: this line, at the next pass. */
			if (!fade_walk.waiting || at < fade_walk.first)
				fade_walk.first = at;
			fade_walk.waiting = 1;
			continue;
		}
		if (!let_go_mark(m, contact, e.direction, e.id, NULL) || !entry_say(m, contact, at, &e, 1))
			goto failed;
		(*gone)++;
	}
	if (faded.erased == faded.n)
		faded.n = 0;
	return 1;
failed:
	fade_walk.on = 0;
	return -1;
}

/* ---- words kept apart from their conversation, sec 2185 ------------------------------- */

#define SLIP_HEAD 189u
#define SLIP_ROW_MAX (SLIP_HEAD + FZN_MESSAGE_TEXT_MAX + 2u * (2u + FZN_RECORD_BODY_MAX))
/* How many rows' names one row of the list of them holds. */
#define SLIP_CHUNK 32u

/* A row, read: its text and sealed parts point into what it was read into. */
typedef struct slip {
	fzn_message_slip_t a;
	uint8_t parts, held;
	const uint8_t *text;
	const uint8_t *body[2];
	size_t body_len[2];
} slip_t;

/* EVERY ROW'S HEAD, read once and again after a change; those of one kind that stand,
 * newest first, picked out of it for the list asked for. */
static struct {
	const fzn_persist_ops_t *store;
	int valid;
	fzn_message_slip_t *all, *list;
	size_t n, room, list_room, list_n;
	uint8_t listed; /* what `list` holds, until a row changes; 0 nothing */
} slips;

static int is_slip(uint32_t kind)
{
	return kind == FZN_MESSAGE_SLIP_RECORD_KIND || kind == FZN_MESSAGE_SLIP_END_RECORD_KIND;
}

/* ONE WRITTEN FOR LATER AND NOT SENT, sec 2186: its words stay for its person. */
static int slip_unsent(uint8_t state)
{
	return state == FZN_MESSAGE_SLIP_GONE || state == FZN_MESSAGE_SLIP_BARRED || state == FZN_MESSAGE_SLIP_DEVICE_OUT;
}

static int slip_has_words(uint8_t state)
{
	return state == FZN_MESSAGE_SLIP_STANDS || slip_unsent(state);
}

static int slip_name(const fzn_messages_t *m, uint8_t what, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.message.slip";
	uint8_t in[sizeof(DOMAIN) - 1u + 2u + FZN_PUBKEY_LEN + FZN_MESSAGE_ID_LEN];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	in[at++] = what;
	in[at++] = direction;
	memcpy(in + at, contact, FZN_PUBKEY_LEN);
	memcpy(in + at + FZN_PUBKEY_LEN, id, FZN_MESSAGE_ID_LEN);
	return m->hash->hash(m->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

static int slip_at(const fzn_messages_t *m, const uint8_t row[FZN_PUBKEY_LEN], uint8_t buf[SLIP_ROW_MAX], slip_t *x)
{
	uint32_t need = 0, i;
	situ_msg_t msg;
	situ_view_t v, part;
	size_t len = 0;

	memset(x, 0, sizeof(*x));
	if (!m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_SLIP, row, buf, SLIP_ROW_MAX, &len) || len > SLIP_ROW_MAX
	    || fzn_line_record_fzn_message_slip_row_required(buf, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&msg, buf, (uint32_t)len);
	if (fzn_line_record_fzn_message_slip_row_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_line_record_fzn_message_slip_row_validate(v) != SITU_OK)
		return 0;
	x->a.what = (uint8_t)fzn_line_record_fzn_message_slip_row_what_get(v);
	x->a.state = (uint8_t)fzn_line_record_fzn_message_slip_row_state_get(v);
	memcpy(x->a.contact, fzn_line_record_fzn_message_slip_row_contact_ptr(v), FZN_PUBKEY_LEN);
	x->a.direction = (uint8_t)fzn_line_record_fzn_message_slip_row_direction_get(v);
	memcpy(x->a.id, fzn_line_record_fzn_message_slip_row_id_ptr(v), FZN_MESSAGE_ID_LEN);
	x->a.at = fzn_line_record_fzn_message_slip_row_at_get(v);
	x->a.epoch = fzn_line_record_fzn_message_slip_row_epoch_get(v);
	memcpy(x->a.who, fzn_line_record_fzn_message_slip_row_who_ptr(v), FZN_PUBKEY_LEN);
	x->a.written = fzn_line_record_fzn_message_slip_row_written_get(v);
	memcpy(x->a.signer, fzn_line_record_fzn_message_slip_row_signer_ptr(v), FZN_PUBKEY_LEN);
	x->a.ended = fzn_line_record_fzn_message_slip_row_ended_get(v);
	memcpy(x->a.ender, fzn_line_record_fzn_message_slip_row_ender_ptr(v), FZN_PUBKEY_LEN);
	x->a.erase_at = fzn_line_record_fzn_message_slip_row_erase_at_get(v);
	x->parts = fzn_line_record_fzn_message_slip_row_parts_get(v);
	x->a.opened = fzn_line_record_fzn_message_slip_row_opened_get(v);
	x->a.text_len = fzn_line_record_fzn_message_slip_row_text_len_get(v);
	x->text = fzn_line_record_fzn_message_slip_row_text_ptr(v);
	x->held = fzn_line_record_fzn_message_slip_row_held_get(v);
	for (i = 0; i < x->held; i++) {
		if (fzn_line_record_fzn_message_slip_row_sealed_at(v, i, &part) != SITU_OK)
			return 0;
		x->body_len[i] = fzn_line_record_fzn_message_stored_part_len_get(part);
		x->body[i] = fzn_line_record_fzn_message_stored_part_body_ptr(part);
	}
	return 1;
}

static int slip_load(const fzn_messages_t *m, uint8_t what, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t buf[SLIP_ROW_MAX], slip_t *x)
{
	uint8_t row[FZN_PUBKEY_LEN];

	return slip_name(m, what, contact, direction, id, row) && slip_at(m, row, buf, x) && x->a.what == what
	       && x->a.direction == direction && memcmp(x->a.contact, contact, FZN_PUBKEY_LEN) == 0
	       && memcmp(x->a.id, id, FZN_MESSAGE_ID_LEN) == 0;
}

/* THE LIST OF ROWS, which no store lists by itself: their names, a chunk a row, and how
 * many, both in the rows' own slot. A row is named there before it is saved, so a crash
 * between leaves a name with no row, which a reading passes over. */
static uint64_t slip_count(const fzn_messages_t *m)
{
	uint8_t row[FZN_PUBKEY_LEN], b[8];
	size_t len = 0;

	if (!index_row(m, "slips", NOBODY, 0u, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_SLIP, row, b, sizeof(b), &len) || len != sizeof(b))
		return 0u;
	return fzn_get_be64(b);
}

static size_t slip_chunk(const fzn_messages_t *m, uint64_t k, uint8_t names[SLIP_CHUNK * FZN_PUBKEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];
	size_t len = 0;

	if (k >= UINT32_MAX || !index_row(m, "slipl", NOBODY, (uint32_t)k, row)
	    || !m->store->load(m->store->ctx, FZN_PERSIST_MESSAGE_SLIP, row, names, (size_t)SLIP_CHUNK * FZN_PUBKEY_LEN, &len))
		return 0;
	return len / FZN_PUBKEY_LEN;
}

static int slip_named(const fzn_messages_t *m, const uint8_t name[FZN_PUBKEY_LEN])
{
	uint8_t names[SLIP_CHUNK * FZN_PUBKEY_LEN], row[FZN_PUBKEY_LEN], b[8];
	const uint64_t n = slip_count(m);
	const size_t in = (size_t)(n % SLIP_CHUNK);

	if (in && slip_chunk(m, n / SLIP_CHUNK, names) < in)
		return 0;
	memcpy(names + in * FZN_PUBKEY_LEN, name, FZN_PUBKEY_LEN);
	fzn_put_be64(b, n + 1u);
	return n / SLIP_CHUNK < UINT32_MAX && index_row(m, "slipl", NOBODY, (uint32_t)(n / SLIP_CHUNK), row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_SLIP, row, names, (in + 1u) * FZN_PUBKEY_LEN)
	       && index_row(m, "slips", NOBODY, 0u, row)
	       && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_SLIP, row, b, sizeof(b));
}

/* ONE HEAD SAVED, put into what is held of all: thousands are not read again for one. */
static void slip_held(const fzn_message_slip_t *a)
{
	size_t i;

	for (i = 0; i < slips.n; i++)
		if (slips.all[i].what == a->what && slips.all[i].direction == a->direction
		    && memcmp(slips.all[i].id, a->id, FZN_MESSAGE_ID_LEN) == 0
		    && memcmp(slips.all[i].contact, a->contact, FZN_PUBKEY_LEN) == 0) {
			slips.all[i] = *a;
			slips.valid = 1;
		}
	if (!slips.valid && slips.n < slips.room) {
		slips.all[slips.n++] = *a;
		slips.valid = 1;
	}
	/* NO ROOM: read again at the next ask, which makes some. */
}

/* SAVE `x`; `fresh` a line's first row. Words erased are written over by a row without
 * them after the old one is removed, as a line's let go are (`stored_again`), so that an
 * operation journal does not keep them. */
static int slip_save(const fzn_messages_t *m, const slip_t *x, int fresh, int erased)
{
	static uint8_t b[SLIP_ROW_MAX];
	uint8_t row[FZN_PUBKEY_LEN];
	situ_msg_t msg;
	situ_view_t v, part;
	size_t at, i;
	int ok, held;

	held = slips.valid && slips.store == m->store;
	slips.valid = 0;
	slips.listed = 0;
	if (x->held > 2u || x->a.text_len > FZN_MESSAGE_TEXT_MAX || (x->a.text_len && !x->text)
	    || !slip_name(m, x->a.what, x->a.contact, x->a.direction, x->a.id, row))
		return 0;
	at = SLIP_HEAD + x->a.text_len;
	for (i = 0; i < x->held; i++)
		at += 2u + x->body_len[i];
	memset(b, 0, at);
	situ_msg_init(&msg, b, (uint32_t)at);
	if (fzn_line_record_fzn_message_slip_row_view(&msg, 0u, (uint32_t)at, &v) != SITU_OK)
		return 0;
	fzn_line_record_fzn_message_slip_row_version_set(v, FZN_MESSAGE_VERSION);
	fzn_line_record_fzn_message_slip_row_what_set(v, (fzn_line_record_fzn_message_slip_kind_t)x->a.what);
	fzn_line_record_fzn_message_slip_row_state_set(v, (fzn_line_record_fzn_message_slip_state_t)x->a.state);
	memcpy(fzn_line_record_fzn_message_slip_row_contact_ptr(v), x->a.contact, FZN_PUBKEY_LEN);
	fzn_line_record_fzn_message_slip_row_direction_set(v, (fzn_line_record_fzn_message_direction_t)x->a.direction);
	memcpy(fzn_line_record_fzn_message_slip_row_id_ptr(v), x->a.id, FZN_MESSAGE_ID_LEN);
	fzn_line_record_fzn_message_slip_row_at_set(v, x->a.at);
	fzn_line_record_fzn_message_slip_row_epoch_set(v, x->a.epoch);
	memcpy(fzn_line_record_fzn_message_slip_row_who_ptr(v), x->a.who, FZN_PUBKEY_LEN);
	fzn_line_record_fzn_message_slip_row_written_set(v, x->a.written);
	memcpy(fzn_line_record_fzn_message_slip_row_signer_ptr(v), x->a.signer, FZN_PUBKEY_LEN);
	fzn_line_record_fzn_message_slip_row_ended_set(v, x->a.ended);
	memcpy(fzn_line_record_fzn_message_slip_row_ender_ptr(v), x->a.ender, FZN_PUBKEY_LEN);
	fzn_line_record_fzn_message_slip_row_erase_at_set(v, x->a.erase_at);
	fzn_line_record_fzn_message_slip_row_parts_set(v, x->parts);
	fzn_line_record_fzn_message_slip_row_opened_set(v, x->a.opened);
	fzn_line_record_fzn_message_slip_row_text_len_set(&msg, v, x->a.text_len);
	if (x->a.text_len)
		memcpy(fzn_line_record_fzn_message_slip_row_text_ptr(v), x->text, x->a.text_len);
	fzn_line_record_fzn_message_slip_row_held_set(&msg, v, x->held);
	for (i = 0; i < x->held; i++) {
		if (fzn_line_record_fzn_message_slip_row_sealed_at(v, (uint32_t)i, &part) != SITU_OK)
			return 0;
		fzn_line_record_fzn_message_stored_part_len_set(&msg, part, (uint16_t)x->body_len[i]);
		memcpy(fzn_line_record_fzn_message_stored_part_body_ptr(part), x->body[i], x->body_len[i]);
	}
	ok = fzn_line_record_fzn_message_slip_row_validate(v) == SITU_OK && (!fresh || slip_named(m, row))
	     && (!erased || !m->store->remove || m->store->remove(m->store->ctx, FZN_PERSIST_MESSAGE_SLIP, row))
	     && m->store->save(m->store->ctx, FZN_PERSIST_MESSAGE_SLIP, row, b, at);
	memset(b, 0, at);
	if (ok && held)
		slip_held(&x->a);
	return ok;
}

/* ITS SEALED PARTS OPENED into `text` where the key is here: 1 opened, 0 not yet. */
static int slip_open(const fzn_messages_t *m, slip_t *x, uint8_t text[FZN_MESSAGE_TEXT_MAX])
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN];
	size_t at = 0, n = 0, i = 0, nth;

	if (x->a.opened || !x->held || x->held != x->parts)
		return x->a.opened;
	/* UNDER WHICHEVER of the device's keys it is (sec 2184), all its parts under one. */
	for (nth = 0; nth < FZN_MESSAGES_KEYS_A_PLACE && i < x->held
	              && key_of(m, x->a.contact, FZN_MESSAGE_SLIP_EPOCH, x->a.signer, nth, key); nth++)
		for (at = 0, i = 0; i < x->held; i++, at += n)
			if (!fzn_message_slip_open(m->aead, key, x->a.contact, x->body[i], x->body_len[i], text + at,
			                            FZN_MESSAGE_TEXT_MAX - at, &n))
				break;
	memset(key, 0, sizeof(key));
	if (i < x->held) {
		memset(text, 0, FZN_MESSAGE_TEXT_MAX);
		return 0;
	}
	x->a.opened = 1u;
	x->a.text_len = (uint16_t)at;
	x->text = text;
	x->held = 0;
	return 1;
}

/* WHETHER A KEY HELD HERE OPENS `rec`, a part of words kept apart. */
static int slip_opens(const fzn_messages_t *m, fzn_record_t rec)
{
	uint8_t key[FZN_CONVERSATION_KEY_LEN], text[FZN_MESSAGE_TEXT_MAX];
	size_t nth, n = 0;
	int opens = 0;

	for (nth = 0; nth < FZN_MESSAGES_KEYS_A_PLACE && !opens
	              && key_of(m, fzn_record_subject(rec), FZN_MESSAGE_SLIP_EPOCH, fzn_record_issuer(rec), nth, key); nth++)
		opens = fzn_message_slip_open(m->aead, key, fzn_record_subject(rec), fzn_record_body(rec),
		                              fzn_record_body_len(rec), text, sizeof(text), &n);
	memset(key, 0, sizeof(key));
	memset(text, 0, sizeof(text));
	return opens;
}

static void slip_tell(const fzn_messages_t *m, const slip_t *x, int stands)
{
	if (m->on_slip && x->a.opened && x->a.text_len)
		m->on_slip(m->on_slip_ctx, x->a.contact, x->a.what, x->a.direction, x->a.id, x->text, x->a.text_len, stands);
}

/* THE ITEMS OF WORDS ENDED, which go; what ended them stays, to be told. */
static int judge_slip(void *ctx, const uint8_t id[32], const uint8_t *item, size_t len)
{
	const fzn_message_slip_t *a = ctx;
	fzn_message_slip_part_t p;
	fzn_record_t rec;
	size_t n;

	(void)id;
	if (len < 3u || (n = fzn_get_be16(item + 1u)) > len - 3u || fzn_record_open(item + 3u, n, &rec) != FZN_RECORD_OK
	    || fzn_record_kind(rec) != FZN_MESSAGE_SLIP_RECORD_KIND
	    || !fzn_message_slip_read(fzn_record_body(rec), fzn_record_body_len(rec), &p))
		return 1;
	return p.what != a->what || p.direction != a->direction || memcmp(p.id, a->id, FZN_MESSAGE_ID_LEN) != 0
	       || (a->state != FZN_MESSAGE_SLIP_SENT && p.said > a->ended);
}

/* WORDS ENDED AND ERASED: out of what is handed on first, so that a crash between
 * leaves them to be erased again. */
static int slip_erase(const fzn_messages_t *m, slip_t *x)
{
	if (!sweep(m, x->a.contact, FZN_MESSAGE_SLIP_EPOCH, 0, FZN_MESSAGES_ITEMS_AWAY, judge_slip, &x->a))
		return 0;
	slip_tell(m, x, 0);
	x->a.erase_at = 0;
	x->a.opened = 0;
	x->a.text_len = 0;
	x->held = 0;
	return slip_save(m, x, 0, 1);
}

/* THE RECORDS OF WORDS, ending at `last` (`seq`): how many, 0 while more follow or one is
 * missing. */
static size_t slip_records(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq, fzn_record_t last,
                            fzn_record_t rec[2])
{
	static uint8_t earlier[FZN_RECORD_MAX_LEN];
	fzn_message_slip_part_t p;

	rec[0] = last;
	if (fzn_record_kind(last) == FZN_MESSAGE_SLIP_END_RECORD_KIND)
		return 1u;
	if (!fzn_message_slip_read(fzn_record_body(last), fzn_record_body_len(last), &p) || p.part + 1u != p.parts)
		return 0;
	if (p.parts == 1u)
		return 1u;
	rec[1] = last;
	return seq > 1u && record_at(m, device, seq - 1u, earlier, sizeof(earlier), &rec[0])
	                       && fzn_record_kind(rec[0]) == FZN_MESSAGE_SLIP_RECORD_KIND
	                       && memcmp(fzn_record_subject(rec[0]), fzn_record_subject(last), FZN_PUBKEY_LEN) == 0
	               ? 2u
	               : 0u;
}

static int slip_item(const fzn_messages_t *m, const fzn_record_t *rec, size_t parts)
{
	static uint8_t item[FZN_MESSAGES_ITEM_MAX];
	size_t at = 1u, i;

	if (!m->items || !m->items->add)
		return 1;
	item[0] = (uint8_t)parts;
	for (i = 0; i < parts; i++) {
		if (rec[i].len > FZN_RECORD_MAX_LEN)
			return 0;
		fzn_put_be16(item + at, (uint16_t)rec[i].len);
		memcpy(item + at + 2u, rec[i].base, rec[i].len);
		at += 2u + rec[i].len;
	}
	return m->items->add(m->items->ctx, fzn_record_subject(rec[0]), FZN_MESSAGE_SLIP_EPOCH, item, at);
}

/* WHICH OF TWO WORDS IS THE NEWER: by when they were said, and where that is one time by
 * the device, so that every device takes the same one. */
static int slip_after(uint64_t at, const uint8_t by[FZN_PUBKEY_LEN], uint64_t held_at, const uint8_t held_by[FZN_PUBKEY_LEN])
{
	return at > held_at || (at == held_at && memcmp(by, held_by, FZN_PUBKEY_LEN) > 0);
}

/* WORDS, OR THEIR END, TAKEN IN, from this device or another: 1; 0 the store failed; -1
 * for what is ended already, which is not to be handed on either. One that will not read
 * is passed by. */
static int slip_take(const fzn_messages_t *m, const fzn_record_t *rec, size_t parts)
{
	static uint8_t buf[SLIP_ROW_MAX], text[FZN_MESSAGE_TEXT_MAX];
	const uint8_t *contact = fzn_record_subject(rec[0]), *signer = fzn_record_issuer(rec[0]);
	/* WHEN IT WAS SAID, and not the record's own time: a mending writes that again
	 * (sec 1764), and words let go meanwhile would stand once more. */
	uint64_t issued;
	const int own = memcmp(signer, m->issuer, FZN_PUBKEY_LEN) == 0;
	fzn_message_slip_part_t p[2];
	fzn_message_slip_end_t end;
	slip_t x, was;
	size_t i;
	int had, ok;

	if (fzn_record_kind(rec[0]) == FZN_MESSAGE_SLIP_END_RECORD_KIND) {
		if (parts != 1u || !fzn_message_slip_end_read(fzn_record_body(rec[0]), fzn_record_body_len(rec[0]), &end))
			return -1;
		issued = end.said;
		had = slip_load(m, end.what, contact, end.direction, end.id, buf, &x);
		if (!had) {
			/* ENDED BEFORE IT WAS HEARD OF: its head kept, so that it is not taken after. */
			memset(&x, 0, sizeof(x));
			x.a.what = end.what;
			x.a.direction = end.direction;
			memcpy(x.a.contact, contact, FZN_PUBKEY_LEN);
			memcpy(x.a.id, end.id, FZN_MESSAGE_ID_LEN);
			x.parts = 1u;
		}
		/* ONE THAT WENT, WENT, sec 2186: a device that withdrew or changed it meanwhile, not
		 * having heard, does not undo that. Of two that sent it the first stands. */
		const int went = x.a.state == FZN_MESSAGE_SLIP_SENT;

		if (went ? end.how == FZN_MESSAGE_SLIP_SENT && slip_after(x.a.ended, x.a.ender, issued, signer)
		         : end.how == FZN_MESSAGE_SLIP_SENT
		                   || (slip_after(issued, signer, x.a.ended, x.a.ender) && !(had && issued < x.a.written))) {
			const int stood = slip_has_words(x.a.state), ends = !slip_unsent(end.how);

			x.a.state = end.how;
			x.a.ended = issued;
			memcpy(x.a.ender, signer, FZN_PUBKEY_LEN);
			/* LET GO ON ANOTHER DEVICE, which may be in somebody else's hands: hidden
			 * for as long as a line let go there is (sec 2158), then erased. */
			if (had && !own && stood && ends)
				x.a.erase_at = m->now() + (m->hold_ms ? m->hold_ms : FZN_MESSAGES_HOLD_MS);
			if (!slip_save(m, &x, !had, 0) || (had && own && ends && !went && !slip_erase(m, &x)))
				return 0;
		}
		return slip_item(m, rec, 1u);
	}
	for (i = 0; i < parts; i++)
		if (!fzn_message_slip_read(fzn_record_body(rec[i]), fzn_record_body_len(rec[i]), &p[i]) || p[i].part != i
		    || p[i].parts != parts || p[i].what != p[0].what || p[i].direction != p[0].direction || p[i].at != p[0].at
		    || p[i].epoch != p[0].epoch || p[i].said != p[0].said || memcmp(p[i].id, p[0].id, FZN_MESSAGE_ID_LEN) != 0
		    || memcmp(p[i].who, p[0].who, sizeof(p[0].who)) != 0)
			return -1;
	issued = p[0].said;
	/* FOR LATER IS THIS USER'S OWN, and nobody finds one that says otherwise. */
	if (p[0].what == FZN_MESSAGE_SLIP_LATER && p[0].direction != FZN_MESSAGE_OUT)
		return -1;
	had = slip_load(m, p[0].what, contact, p[0].direction, p[0].id, buf, &was);
	if ((had && !slip_has_words(was.a.state) && (issued <= was.a.ended || was.a.state == FZN_MESSAGE_SLIP_SENT))
	    || (p[0].what == FZN_MESSAGE_SLIP_KEPT
	        && fzn_messages_state(m, contact, p[0].direction, p[0].id) == FZN_MESSAGE_UNSENT))
		return -1;
	if (!had || slip_after(issued, signer, was.a.written, was.a.signer)) {
		memset(&x, 0, sizeof(x));
		memcpy(x.a.contact, contact, FZN_PUBKEY_LEN);
		x.a.what = p[0].what;
		x.a.direction = p[0].direction;
		memcpy(x.a.id, p[0].id, FZN_MESSAGE_ID_LEN);
		x.a.at = p[0].at;
		x.a.epoch = p[0].epoch;
		memcpy(x.a.who, p[0].who, FZN_PUBKEY_LEN);
		x.a.written = issued;
		memcpy(x.a.signer, signer, FZN_PUBKEY_LEN);
		/* THE WORDS OF ONE NOT SENT, come after the word that it was not. */
		if (had && slip_unsent(was.a.state) && issued <= was.a.ended) {
			x.a.state = was.a.state;
			x.a.ended = was.a.ended;
			memcpy(x.a.ender, was.a.ender, FZN_PUBKEY_LEN);
		}
		x.parts = x.held = (uint8_t)parts;
		for (i = 0; i < parts; i++) {
			x.body[i] = fzn_record_body(rec[i]);
			x.body_len[i] = fzn_record_body_len(rec[i]);
		}
		(void)slip_open(m, &x, text);
		ok = slip_save(m, &x, !had, 0);
		if (ok)
			slip_tell(m, &x, 1);
		memset(text, 0, sizeof(text));
		if (!ok)
			return 0;
	}
	return slip_item(m, rec, parts);
}

static int slip_taken_back(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                            const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[SLIP_ROW_MAX];
	slip_t x;

	if (!slip_load(m, FZN_MESSAGE_SLIP_KEPT, contact, direction, id, buf, &x)
	    || (x.a.state != FZN_MESSAGE_SLIP_STANDS && !x.a.erase_at))
		return 1;
	x.a.state = FZN_MESSAGE_SLIP_TAKEN_BACK;
	x.a.ended = past_held(m->now(), x.a.written);
	memcpy(x.a.ender, m->issuer, FZN_PUBKEY_LEN);
	return slip_erase(m, &x);
}

/* THE HEADS OF ALL, read from the store where they are not held: 1, or 0. */
static int slip_all(const fzn_messages_t *m)
{
	static uint8_t names[SLIP_CHUNK * FZN_PUBKEY_LEN], buf[SLIP_ROW_MAX];
	const uint64_t n = slip_count(m);
	uint64_t k;
	size_t i, in;
	slip_t x;

	if (slips.valid && slips.store == m->store)
		return 1;
	slips.valid = 0;
	slips.listed = 0;
	slips.n = 0;
	if (n + 1u > slips.room) {
		/* HALF AS MUCH AND SOME, so that those said next are added without a reading. */
		const uint64_t room = n + n / 2u + 64u;
		fzn_message_slip_t *more;

		if (n > SIZE_MAX / 4u / sizeof(*more) || !(more = realloc(slips.all, (size_t)room * sizeof(*more))))
			return 0;
		slips.all = more;
		slips.room = (size_t)room;
	}
	for (k = 0; k * SLIP_CHUNK < n; k++) {
		in = slip_chunk(m, k, names);
		for (i = 0; i < in && k * SLIP_CHUNK + i < n; i++)
			if (slip_at(m, names + i * FZN_PUBKEY_LEN, buf, &x))
				slips.all[slips.n++] = x.a;
	}
	memset(buf, 0, sizeof(buf));
	slips.store = m->store;
	slips.valid = 1;
	return 1;
}

static int slip_open_waiting(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                              const uint8_t device[FZN_PUBKEY_LEN], size_t *sealed)
{
	static uint8_t buf[SLIP_ROW_MAX], text[FZN_MESSAGE_TEXT_MAX];
	size_t i;
	slip_t x;
	int ok = slip_all(m);

	/* THOSE ENDED WAIT FOR NONE: their words go. */
	for (i = 0; ok && i < slips.n; i++) {
		const fzn_message_slip_t *a = &slips.all[i];

		if (a->opened || memcmp(a->contact, contact, FZN_PUBKEY_LEN) != 0 || memcmp(a->signer, device, FZN_PUBKEY_LEN) != 0
		    || !slip_load(m, a->what, contact, a->direction, a->id, buf, &x) || !x.held)
			continue;
		if (!slip_open(m, &x, text)) {
			if (sealed)
				*sealed += slip_has_words(x.a.state) ? 1u : 0u;
			continue;
		}
		if ((ok = slip_save(m, &x, 0, 0)) != 0 && slip_has_words(x.a.state))
			slip_tell(m, &x, 1);
	}
	memset(text, 0, sizeof(text));
	return ok;
}

/* WHAT `device` LET GO AND IS ONLY HIDDEN STANDS AGAIN, and what it said would not be sent
 * waits again: it was somebody else's hand. */
static int slip_undo(const fzn_messages_t *m, const uint8_t device[FZN_PUBKEY_LEN], size_t *undone)
{
	static uint8_t buf[SLIP_ROW_MAX];
	size_t i;
	slip_t x;
	int ok = slip_all(m);

	for (i = 0; ok && i < slips.n; i++) {
		const fzn_message_slip_t *a = &slips.all[i];

		if ((!a->erase_at && !slip_unsent(a->state)) || memcmp(a->ender, device, FZN_PUBKEY_LEN) != 0
		    || !slip_load(m, a->what, a->contact, a->direction, a->id, buf, &x))
			continue;
		x.a.state = FZN_MESSAGE_SLIP_STANDS;
		x.a.ended = 0;
		memset(x.a.ender, 0, sizeof(x.a.ender));
		x.a.erase_at = 0;
		if ((ok = slip_save(m, &x, 0, 0)) != 0)
			++*undone;
	}
	return ok;
}

size_t fzn_messages_slip_step(const fzn_messages_t *m)
{
	static uint8_t buf[SLIP_ROW_MAX];
	uint64_t now;
	size_t i, did = 0;
	slip_t x;

	if (!ready(m) || !slip_all(m))
		return 0;
	now = m->now();
	for (i = 0; i < slips.n; i++) {
		const fzn_message_slip_t *a = &slips.all[i];

		if (a->erase_at && a->erase_at <= now && slip_load(m, a->what, a->contact, a->direction, a->id, buf, &x))
			did += (size_t)(slip_erase(m, &x) != 0);
	}
	return did;
}

/* THE KEY WORDS KEPT APART ARE SEALED UNDER, this device's for `contact`, drawn by the
 * first of them and saved before anything is sealed under it, as a month's is. */
static fzn_messages_err_t slip_key(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                    uint8_t key[FZN_CONVERSATION_KEY_LEN])
{
	uint8_t row[FZN_PUBKEY_LEN];

	if (key_of(m, contact, FZN_MESSAGE_SLIP_EPOCH, m->issuer, 0u, key))
		return FZN_MESSAGES_OK;
	if (!key_row(m, contact, FZN_MESSAGE_SLIP_EPOCH, m->issuer, 0u, row)
	    || !m->rng->fill(m->rng->ctx, key, FZN_CONVERSATION_KEY_LEN))
		return FZN_MESSAGES_ERR_SEAL;
	return m->store->save(m->store->ctx, FZN_PERSIST_CONVERSATION_KEY, row, key, FZN_CONVERSATION_KEY_LEN)
	               ? FZN_MESSAGES_OK
	               : FZN_MESSAGES_ERR_BACKEND;
}

/* THE NEWEST WORD HELD OF ONE, which one said here must pass. */
static uint64_t slip_newest(const slip_t *x)
{
	return x->a.ended > x->a.written ? x->a.ended : x->a.written;
}

static fzn_messages_err_t slip_write(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                      fzn_message_slip_part_t *p)
{
	static uint8_t buf[SLIP_ROW_MAX], body[FZN_RECORD_BODY_MAX], first[FZN_RECORD_MAX_LEN], second[FZN_RECORD_MAX_LEN];
	uint8_t key[FZN_CONVERSATION_KEY_LEN], nonce[FZN_AEAD_NONCE_LEN];
	const uint64_t before = own_head(m);
	fzn_messages_err_t err;
	fzn_record_t rec[2];
	size_t len = 0;
	uint64_t now;
	slip_t x;

	if (!(p->parts = (uint8_t)fzn_message_slip_parts_for(p->text_len)))
		return FZN_MESSAGES_ERR_TEXT;
	now = m->now();
	if (slip_load(m, p->what, contact, p->direction, p->id, buf, &x))
		now = past_held(now, slip_newest(&x));
	p->said = now;
	if ((err = slip_key(m, contact, key)) != FZN_MESSAGES_OK)
		return err;
	for (p->part = 0; p->part < p->parts; p->part++) {
		if (!fzn_nonce_next(m->rng, nonce) || !fzn_message_slip_seal(m->aead, key, contact, p, nonce, body, &len)) {
			memset(key, 0, sizeof(key));
			return FZN_MESSAGES_ERR_SEAL;
		}
		if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign, FZN_MESSAGE_SLIP_RECORD_KIND,
		                               contact, body, len, now, NULL)
		            != FZN_NODE_JOURNAL_OK
		    || !record_at(m, m->issuer, own_head(m), p->part ? second : first, FZN_RECORD_MAX_LEN, &rec[p->part])) {
			memset(key, 0, sizeof(key));
			return FZN_MESSAGES_ERR_JOURNAL;
		}
	}
	memset(key, 0, sizeof(key));
	return slip_take(m, rec, p->parts) == 1 && (!took_own(m, before) || set_cursor(m, m->issuer, own_head(m)))
	               ? FZN_MESSAGES_OK
	               : FZN_MESSAGES_ERR_BACKEND;
}

static fzn_messages_err_t slip_end(const fzn_messages_t *m, uint8_t what, const uint8_t contact[FZN_PUBKEY_LEN],
                                    uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t how)
{
	static uint8_t buf[SLIP_ROW_MAX], rbuf[FZN_RECORD_MAX_LEN];
	const uint64_t before = own_head(m);
	uint8_t body[FZN_MESSAGE_SLIP_END_LEN];
	fzn_message_slip_end_t e;
	fzn_record_t rec;
	slip_t x;

	if (!slip_load(m, what, contact, direction, id, buf, &x) || !slip_has_words(x.a.state) || x.a.state == how)
		return FZN_MESSAGES_OK;
	e.what = what;
	e.direction = direction;
	e.how = how;
	memcpy(e.id, id, FZN_MESSAGE_ID_LEN);
	e.said = past_held(m->now(), slip_newest(&x));
	if (!fzn_message_slip_end_write(&e, body))
		return FZN_MESSAGES_ERR_MALFORMED;
	if (fzn_node_journal_append_on(m->journal, m->issuer, FZN_MESSAGE_STREAM, m->sign, FZN_MESSAGE_SLIP_END_RECORD_KIND,
	                               contact, body, sizeof(body), e.said, NULL)
	            != FZN_NODE_JOURNAL_OK
	    || !record_at(m, m->issuer, own_head(m), rbuf, sizeof(rbuf), &rec))
		return FZN_MESSAGES_ERR_JOURNAL;
	return slip_take(m, &rec, 1u) == 1 && (!took_own(m, before) || set_cursor(m, m->issuer, own_head(m)))
	               ? FZN_MESSAGES_OK
	               : FZN_MESSAGES_ERR_BACKEND;
}

fzn_messages_err_t fzn_messages_keep(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                                     const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *who, const char *text, size_t len)
{
	static uint8_t buf[STORED_MAX], held[SLIP_ROW_MAX];
	fzn_message_slip_part_t p;
	uint64_t place;
	slip_t was;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !id || !direction_ok(direction) || !text || !len
	    || !entry_find(m, contact, direction, id, &place, &e) || entry_let_go(m, contact, &e)
	    || fzn_messages_state(m, contact, direction, id) == FZN_MESSAGE_UNSENT || !stored_load(m, e.device, e.seq, buf, &s)
	    || !s.opened)
		return FZN_MESSAGES_ERR_MALFORMED;
	/* KEPT ALREADY, by a client asking again or on another device: said once. */
	if (slip_load(m, FZN_MESSAGE_SLIP_KEPT, contact, direction, id, held, &was) && was.a.state == FZN_MESSAGE_SLIP_STANDS)
		return FZN_MESSAGES_OK;
	memset(&p, 0, sizeof(p));
	p.what = FZN_MESSAGE_SLIP_KEPT;
	p.direction = direction;
	memcpy(p.id, id, FZN_MESSAGE_ID_LEN);
	p.at = s.stime;
	p.epoch = s.epoch;
	/* THIS USER'S OWN, the device that wrote it: what a group's shared id is of (sec 1285). */
	if (direction == FZN_MESSAGE_OUT)
		memcpy(p.who, e.device, sizeof(p.who));
	else if (who)
		memcpy(p.who, who, sizeof(p.who));
	p.text = (const uint8_t *)text;
	p.text_len = len;
	return slip_write(m, contact, &p);
}

fzn_messages_err_t fzn_messages_keep_no_more(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                             uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	if (!ready(m) || !contact || !id || !direction_ok(direction))
		return FZN_MESSAGES_ERR_MALFORMED;
	return slip_end(m, FZN_MESSAGE_SLIP_KEPT, contact, direction, id, FZN_MESSAGE_SLIP_BY_PERSON);
}

fzn_messages_err_t fzn_messages_later(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                      const uint8_t id[FZN_MESSAGE_ID_LEN], uint64_t at, const char *text, size_t len)
{
	static uint8_t held[SLIP_ROW_MAX];
	fzn_message_slip_part_t p;
	slip_t was;

	if (!ready(m) || !contact || !id || !at || !text || !len || len > FZN_MESSAGE_TEXT_MAX)
		return FZN_MESSAGES_ERR_MALFORMED;
	if (slip_load(m, FZN_MESSAGE_SLIP_LATER, contact, FZN_MESSAGE_OUT, id, held, &was)) {
		if (was.a.state == FZN_MESSAGE_SLIP_SENT)
			return FZN_MESSAGES_ERR_MALFORMED;
		/* SAID AGAIN by a client that had no answer: once. */
		if (was.a.state == FZN_MESSAGE_SLIP_STANDS && was.a.at == at && was.a.opened && was.a.text_len == len
		    && memcmp(was.text, text, len) == 0)
			return FZN_MESSAGES_OK;
	}
	/* SENT ALREADY under that id, or let go: no second line of it. */
	if (line_marked(m, contact, FZN_MESSAGE_OUT, id) || fzn_messages_written_lately(m, contact, FZN_MESSAGE_OUT, id))
		return FZN_MESSAGES_ERR_MALFORMED;
	memset(&p, 0, sizeof(p));
	p.what = FZN_MESSAGE_SLIP_LATER;
	p.direction = FZN_MESSAGE_OUT;
	memcpy(p.id, id, FZN_MESSAGE_ID_LEN);
	p.at = at;
	p.text = (const uint8_t *)text;
	p.text_len = len;
	return slip_write(m, contact, &p);
}

fzn_messages_err_t fzn_messages_later_end(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN],
                                          const uint8_t id[FZN_MESSAGE_ID_LEN], uint8_t how)
{
	if (!ready(m) || !contact || !id || (how != FZN_MESSAGE_SLIP_BY_PERSON && how < FZN_MESSAGE_SLIP_SENT)
	    || how > FZN_MESSAGE_SLIP_DEVICE_OUT)
		return FZN_MESSAGES_ERR_MALFORMED;
	return slip_end(m, FZN_MESSAGE_SLIP_LATER, contact, FZN_MESSAGE_OUT, id, how);
}

int fzn_messages_slip_get(const fzn_messages_t *m, uint8_t what, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                           const uint8_t id[FZN_MESSAGE_ID_LEN], fzn_message_slip_t *out, char *text)
{
	static uint8_t buf[SLIP_ROW_MAX];
	slip_t x;

	if (!ready(m) || !contact || !id || !out || !slip_load(m, what, contact, direction, id, buf, &x)
	    || !slip_has_words(x.a.state))
		return 0;
	*out = x.a;
	if (text && x.a.text_len)
		memcpy(text, x.text, x.a.text_len);
	return 1;
}

static int slip_order(const void *a, const void *b)
{
	const fzn_message_slip_t *x = a, *y = b;

	if (x->written != y->written)
		return x->written < y->written ? 1 : -1;
	return memcmp(x->id, y->id, FZN_MESSAGE_ID_LEN);
}

/* THOSE WRITTEN FOR LATER, the first to go first. */
static int slip_due_order(const void *a, const void *b)
{
	const fzn_message_slip_t *x = a, *y = b;

	if (x->at != y->at)
		return x->at < y->at ? -1 : 1;
	return slip_order(b, a);
}

int fzn_messages_later_by(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const uint8_t id[FZN_MESSAGE_ID_LEN],
                          uint8_t device[FZN_PUBKEY_LEN])
{
	static uint8_t buf[SLIP_ROW_MAX];
	slip_t x;

	if (!ready(m) || !contact || !id || !device || !slip_all(m) || !slips.n
	    || !slip_load(m, FZN_MESSAGE_SLIP_LATER, contact, FZN_MESSAGE_OUT, id, buf, &x) || x.a.state != FZN_MESSAGE_SLIP_SENT)
		return 0;
	memcpy(device, x.a.ender, FZN_PUBKEY_LEN);
	return 1;
}

const fzn_message_slip_t *fzn_messages_slip_heads(const fzn_messages_t *m, size_t *n)
{
	if (!n)
		return NULL;
	*n = 0;
	if (!ready(m) || !slip_all(m) || !slips.n)
		return NULL;
	*n = slips.n;
	return slips.all;
}

const fzn_message_slip_t *fzn_messages_slip_list(const fzn_messages_t *m, uint8_t what, size_t *n)
{
	size_t i, k = 0;

	if (!n)
		return NULL;
	*n = 0;
	if (!ready(m) || !slip_all(m) || !slips.n)
		return NULL;
	/* AS IT WAS LISTED, for the next page of it. */
	if (slips.listed == what) {
		*n = slips.list_n;
		return slips.list_n ? slips.list : NULL;
	}
	if (slips.n > slips.list_room) {
		fzn_message_slip_t *more = realloc(slips.list, slips.n * sizeof(*more));

		if (!more)
			return NULL;
		slips.list = more;
		slips.list_room = slips.n;
	}
	for (i = 0; i < slips.n; i++)
		if (slips.all[i].what == what && slip_has_words(slips.all[i].state))
			slips.list[k++] = slips.all[i];
	slips.listed = what;
	slips.list_n = 0;
	if (!k)
		return NULL;
	qsort(slips.list, k, sizeof(*slips.list), what == FZN_MESSAGE_SLIP_LATER ? slip_due_order : slip_order);
	/* A ROW NAMED TWICE by a crash between its name and it is one row. */
	for (i = 1u, *n = 1u; i < k; i++)
		if (memcmp(&slips.list[i], &slips.list[*n - 1u], sizeof(*slips.list)) != 0)
			slips.list[(*n)++] = slips.list[i];
	slips.list_n = *n;
	return slips.list;
}

int fzn_messages_slip_say(const fzn_messages_t *m, uint8_t what, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                           const uint8_t id[FZN_MESSAGE_ID_LEN], const uint8_t *text, size_t len)
{
	static uint8_t buf[SLIP_ROW_MAX];
	slip_t x;

	if (!ready(m) || !contact || !id || !text || !len || len > FZN_MESSAGE_TEXT_MAX)
		return 0;
	if (!slip_load(m, what, contact, direction, id, buf, &x) || x.a.state != FZN_MESSAGE_SLIP_STANDS || !x.a.opened
	    || (x.a.text_len == len && memcmp(x.text, text, len) == 0))
		return 1;
	x.text = text;
	x.a.text_len = (uint16_t)len;
	return slip_save(m, &x, 0, 1);
}

int fzn_messages_line_now(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                          const uint8_t id[FZN_MESSAGE_ID_LEN],
                          int (*same)(void *ctx, const uint8_t contact[FZN_PUBKEY_LEN],
                                      const uint8_t line[FZN_MESSAGE_ID_LEN], const uint8_t edit[FZN_MESSAGE_ID_LEN]),
                          void *ctx, uint8_t own[FZN_MESSAGE_ID_LEN], char text[FZN_MESSAGE_TEXT_MAX], size_t *len)
{
	static uint8_t buf[STORED_MAX];
	uint8_t named[FZN_MESSAGE_ID_LEN], shared[FZN_MESSAGE_ID_LEN], answered[FZN_MESSAGE_ID_LEN];
	uint64_t place = 0, i, n, until, from;
	static char now[FZN_MESSAGE_TEXT_MAX + 1u];
	size_t at = 0, head = 0, n_now;
	int has_shared = 0;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !id || !direction_ok(direction) || !own || !text || !len
	    || !line_named(m, contact, direction, id, &place, own, shared, &has_shared) || !index_entry(m, contact, place, &e)
	    || entry_let_go(m, contact, &e) || fzn_messages_state(m, contact, direction, own) == FZN_MESSAGE_UNSENT
	    || !stored_load(m, e.device, e.seq, buf, &s) || !s.opened || !s.text_len)
		return 0;
	*len = s.text_len;
	memcpy(text, s.text, s.text_len);
	/* A POLL STANDS AS IT WAS ASKED, sec 2272, and who was introduced. */
	if (fzn_message_stands(text, *len))
		return 1;
	/* AN ANSWER CHANGED ANSWERS THE SAME LINE: its head stays before the new words. */
	if (fzn_message_reply_parse(text, *len, answered, &at))
		head = at;
	from = s.stime;
	until = placed(&s) + FZN_MESSAGE_EDIT_WINDOW_MS;
	for (i = place + 1u, n = count_of(m, contact); i < n; i++) {
		if (!index_entry(m, contact, i, &e))
			continue;
		if (e.direction != direction || e.size < FOLDED_MIN || !stored_load(m, e.device, e.seq, buf, &s))
			continue;
		if (placed(&s) > until)
			break;
		/* BY THE STAMPS, one clock's: a line's far ahead and its edit's not is no edit of it. */
		if (s.stime < from || s.stime - from > FZN_MESSAGE_EDIT_WINDOW_MS)
			continue;
		if (!s.opened || !fzn_message_edit_parse((const char *)s.text, s.text_len, named, &at)
		    || (memcmp(named, own, FZN_MESSAGE_ID_LEN) != 0
		        && (!has_shared || memcmp(named, shared, FZN_MESSAGE_ID_LEN) != 0))
		    || (same && !same(ctx, contact, own, e.id)) || not_theirs(m, &s))
			continue;
		/* A FILE SENT STAYS, sec 2290, and what came with it is the edit's. */
		n_now = fzn_message_edited(text + head, *len - head, (const char *)s.text + at, s.text_len - at, now, sizeof(now));
		if (!n_now || head + n_now > FZN_MESSAGE_TEXT_MAX)
			continue;
		memcpy(text + head, now, n_now);
		*len = head + n_now;
	}
	return 1;
}

int fzn_messages_edit_newer(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], uint8_t direction,
                            const uint8_t own[FZN_MESSAGE_ID_LEN], const uint8_t also[FZN_MESSAGE_ID_LEN], uint64_t at_ms,
                            int (*same)(void *ctx, const uint8_t edit[FZN_MESSAGE_ID_LEN]), void *ctx)
{
	static uint8_t buf[STORED_MAX];
	uint8_t named[FZN_MESSAGE_ID_LEN], scratch[EDIT_GONE_LEN + 2u];
	size_t at = 0;
	stored_t s;
	entry_t e;
	uint64_t i;

	if (!ready(m) || !contact || !own || !also || !direction_ok(direction))
		return 0;
	for (i = count_of(m, contact); i-- > 0;) {
		if (!index_entry(m, contact, i, &e) || !stored_load(m, e.device, e.seq, buf, &s))
			continue;
		if (placed(&s) <= at_ms)
			return 0;
		if (e.direction != direction || !s.opened || !s.text || s.text_len < EDIT_GONE_LEN)
			continue;
		/* ITS WORDS MAY BE GONE, and its head still names the line. */
		memcpy(scratch, s.text, EDIT_GONE_LEN);
		memcpy(scratch + EDIT_GONE_LEN, " x", 2u);
		if (fzn_message_edit_parse((const char *)scratch, sizeof(scratch), named, &at)
		    && (memcmp(named, own, FZN_MESSAGE_ID_LEN) == 0 || memcmp(named, also, FZN_MESSAGE_ID_LEN) == 0)
		    && (!same || same(ctx, e.id)))
			return 1;
	}
	return 0;
}

int fzn_messages_fades(const fzn_messages_t *m, const uint8_t contact[FZN_PUBKEY_LEN], const fzn_message_term_t *t, size_t n,
                       uint8_t direction, const uint8_t id[FZN_MESSAGE_ID_LEN])
{
	static uint8_t buf[STORED_MAX];
	uint64_t place;
	fading_t f;
	stored_t s;
	entry_t e;

	if (!ready(m) || !contact || !t || n > FZN_MESSAGE_TERMS_MAX || !id
	    || !entry_find(m, contact, direction, id, &place, &e) || !stored_load(m, e.device, e.seq, buf, &s))
		return 0;
	memset(&f, 0, sizeof(f));
	f.n = n;
	memcpy(f.t, t, n * sizeof(*t));
	return fade_due(&f, &s, 1u) != 0u;
}
