/*
 * A fuzz harness for what another of the user's own devices says of their
 * conversations, sec 2430: one that is lost, and not struck off yet, signs what
 * whoever holds it likes. `line_fuzz` has a line, a mark and a position alone.
 *
 *   body      every other body `messages/line.h` reads;
 *   item      a line with its records, or words kept apart, as a store gives it
 *             by itself: `fzn_messages_file`;
 *   journal   the same records, come by the device's journal and taken in:
 *             `fzn_messages_absorb`.
 *
 * Every signature holds (`wire/test/fuzz_ops.h`), and the records are made here
 * of bodies that are not: what is not a record is refused before any of this.
 *
 * THE PROPERTIES: a body that reads is written back as exactly its bytes; what a
 * record says, the host can list its conversations after it, page by page to an
 * end, and can go on writing; and an item refused leaves nothing behind.
 */
#include "../messages.h"
#include "../../node/journal.h"
#include "../../wire/bytes.h"
#include "../../wire/test/fuzz_drive.h"
#include "../../wire/test/fuzz_ops.h"
#include "../../wire/test/fuzz_store.h"

enum { BODY, ITEM, JOURNAL, FUZZ_KINDS_N };
#define FUZZ_KINDS 3u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "body", "item", "journal" };

/* October 2026, epoch 681. */
#define THEN 1791460800000ull
#define EPOCH 681u
static const uint8_t THEIRS[32] = { 3 }, X[32] = { 7, 7 }, Y[32] = { 9, 9 };
static const uint8_t DEVICES[2][FZN_PUBKEY_LEN] = { { 2 }, { 3 } };
static const uint8_t KEY[FZN_CONVERSATION_KEY_LEN] = { 4 };
static uint64_t clock_ms;

static uint64_t now_ms(void)
{
	return clock_ms += 1000u;
}

/* ---- the bodies --------------------------------------------------------------- */

static void body(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_RECORD_BODY_MAX], text[FZN_MESSAGE_TEXT_MAX];
	static fzn_message_place_t places[FZN_MESSAGE_CLEAR_PLACES_MAX];
	uint8_t id[FZN_MESSAGE_ID_LEN], member[32];
	fzn_message_call_t call;
	fzn_message_let_go_t go;
	fzn_message_slip_part_t slip;
	fzn_message_slip_end_t end;
	uint32_t epoch;
	uint64_t at;
	size_t n, m = 0;
	const uint8_t which = len ? in[0] % 7u : 0u;

	if (!len || --len > FZN_RECORD_BODY_MAX)
		return;
	in++;
	switch (which) {
	case 0:
		if (!fzn_message_call_read(in, len, &call))
			return;
		if (fzn_message_call_len(in, len) != len)
			fuzz_fail("a call is not as long as it says");
		m = fzn_message_call_write(&call, out, sizeof(out));
		break;
	case 1:
		if (!fzn_message_seen_read(in, len, id, &at))
			return;
		m = fzn_message_seen_write(id, at, out) ? FZN_MESSAGE_SEEN_LEN : 0u;
		break;
	case 2:
		if (!fzn_message_member_seen_read(in, len, member, &at))
			return;
		m = fzn_message_member_seen_write(member, at, out) ? FZN_MESSAGE_MEMBER_SEEN_LEN : 0u;
		break;
	case 3:
		if (!fzn_message_let_go_read(in, len, &go))
			return;
		m = fzn_message_let_go_write(&go, out) ? FZN_MESSAGE_LET_GO_LEN : 0u;
		break;
	case 4:
		if (!fzn_message_clear_read(in, len, &epoch, places, &n))
			return;
		if (n > FZN_MESSAGE_CLEAR_PLACES_MAX)
			fuzz_fail("a clear names more than one may");
		m = fzn_message_clear_write(epoch, places, n, out, sizeof(out));
		break;
	case 5:
		if (!fzn_message_slip_read(in, len, &slip))
			return;
		if (slip.text < in || slip.text + slip.text_len != in + len)
			fuzz_fail("words kept apart lie outside their record");
		if (fzn_message_slip_open(&FUZZ_AEAD, KEY, X, in, len, text, sizeof(text), &n)
		    && (n != slip.text_len || memcmp(text, slip.text, n) != 0))
			fuzz_fail("words kept apart do not open to what they are");
		m = len;
		memcpy(out, in, len);
		break;
	default:
		if (!fzn_message_slip_end_read(in, len, &end))
			return;
		m = fzn_message_slip_end_write(&end, out) ? FZN_MESSAGE_SLIP_END_LEN : 0u;
		break;
	}
	fuzz_took();
	if (m != len || memcmp(out, in, len) != 0)
		fuzz_fail("a body has two spellings");
}

/* ---- a host and its store of records ----------------------------------------------- */

#define RECS 160u
static struct {
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t seq;
	size_t len;
	uint8_t bytes[FZN_RECORD_MAX_LEN];
} recs[RECS];
static size_t n_recs;

static int rec_put(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq, const uint8_t *bytes,
                   size_t len)
{
	(void)ctx;
	if (n_recs == RECS)
		return 0;
	memcpy(recs[n_recs].issuer, issuer, FZN_PUBKEY_LEN);
	recs[n_recs].stream = stream;
	recs[n_recs].seq = seq;
	recs[n_recs].len = len;
	memcpy(recs[n_recs++].bytes, bytes, len);
	return 1;
}

static int rec_get(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq, uint8_t *out, size_t cap,
                   size_t *len, int *found)
{
	size_t i;

	(void)ctx;
	*found = 0;
	for (i = 0; i < n_recs && !*found; i++)
		if (recs[i].seq == seq && recs[i].stream == stream && memcmp(recs[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			if (recs[i].len > cap)
				return 0;
			memcpy(out, recs[i].bytes, *len = recs[i].len);
			*found = 1;
		}
	return 1;
}

static const fzn_record_store_ops_t ROPS = { rec_put, rec_get, NULL, NULL };
static fzn_node_journal_t journal;
static fzn_messages_t m;

static int host_up(unsigned self)
{
	memset(&journal, 0, sizeof(journal));
	memset(&m, 0, sizeof(m));
	m.store = &FUZZ_STORE;
	m.journal = &journal;
	m.issuer = DEVICES[self];
	m.sign = &FUZZ_SIGN;
	m.rng = &FUZZ_RNG;
	m.aead = &FUZZ_AEAD;
	m.hash = &FUZZ_HASH;
	m.now = now_ms;
	m.devices = DEVICES;
	m.device_count = 2u;
	return fzn_node_journal_init_store(&journal, &ROPS, &FUZZ_SIGN, &FUZZ_HASH) == FZN_NODE_JOURNAL_OK
	       && fzn_node_journal_follow_stream(&journal, DEVICES[self], FZN_MESSAGE_STREAM, NULL) == FZN_NODE_JOURNAL_OK;
}

static void host_down(void)
{
	fzn_node_journal_close(&journal);
	fuzz_store_empty();
	n_recs = 0;
}

static fzn_messages_err_t written(const uint8_t *contact, uint8_t way, uint8_t n, const char *text)
{
	uint8_t id[FZN_MESSAGE_ID_LEN];

	memset(id, n, sizeof(id));
	return fzn_messages_write(&m, contact, way, id, clock_ms, text, strlen(text));
}

/* EVERYTHING LISTED, to an end, as a window on it would. */
static size_t listed(const uint8_t *contact)
{
	static fzn_message_t page[5];
	size_t at = 0, n = 0, i;
	int more = 1;

	while (more && at < 400u) {
		if (fzn_messages_page(&m, contact, at, page, 5u, &n, &more) != FZN_MESSAGES_OK || n > 5u) {
			fuzz_fail("a conversation cannot be listed after what a device said");
			return at;
		}
		for (i = 0; i < n; i++)
			if (page[i].text_len > FZN_MESSAGE_TEXT_MAX || (contact && memcmp(page[i].contact, contact, 32u) != 0))
				fuzz_fail("a line listed is too long, or of another conversation");
		if (!n && more)
			break;
		at += n;
	}
	if (more)
		fuzz_fail("a conversation is listed without an end");
	return at;
}

static void looked_at(void)
{
	static const uint8_t *const WHO[] = { X, Y, NULL };
	static fzn_messages_reader_t readers[FZN_MESSAGES_READERS_MAX];
	static fzn_message_call_t calls[FZN_MESSAGES_CALLS_MAX];
	fzn_messages_trim_tally_t tally;
	uint8_t way, id[FZN_MESSAGE_ID_LEN], named[FZN_MESSAGE_ID_LEN];
	uint64_t at;
	size_t i, n;
	int more;

	(void)fzn_messages_slip_step(&m);
	for (i = 0; i < 3u; i++) {
		(void)listed(WHO[i]);
		if (!WHO[i])
			break;
		if (fzn_messages_unread(&m, WHO[i], &n, &more) != FZN_MESSAGES_OK
		    || fzn_messages_calls(&m, WHO[i], calls, FZN_MESSAGES_CALLS_MAX, &n) != FZN_MESSAGES_OK || n > FZN_MESSAGES_CALLS_MAX
		    || fzn_messages_readers(&m, WHO[i], readers) > FZN_MESSAGES_READERS_MAX)
			fuzz_fail("what is unread, the calls or the readers cannot be said after what a device said");
		(void)fzn_messages_pinned(&m, WHO[i], &way, id, named, &at);
		(void)fzn_messages_seen_at(&m, WHO[i], &at);
	}
	(void)fzn_messages_slip_list(&m, FZN_MESSAGE_SLIP_KEPT, &n);
	(void)fzn_messages_slip_list(&m, FZN_MESSAGE_SLIP_LATER, &n);
	if (fzn_messages_trim(&m, NULL, 0u, clock_ms, &tally) == FZN_MESSAGES_ERR_MALFORMED)
		fuzz_fail("what is held cannot be trimmed");
}

/* THE RECORDS `in` SAYS: of a kind, a conversation and a body each, one after the other in
 * the device's stream. In a first byte's high bit, that it is one item with the one after. */
static size_t said(const uint8_t *in, size_t len, uint8_t *joined)
{
	uint8_t prev[FZN_RECORD_ID_LEN] = { 0 };
	size_t at = 0, n = 0;

	while (n < 24u && len - at > 4u) {
		const size_t want = fzn_get_be16(in + at + 2u), one = want < len - at - 4u ? want : len - at - 4u;
		static uint8_t bytes[FZN_RECORD_MAX_LEN];
		fzn_record_t rec;
		size_t wrote = 0;

		if (one > FZN_RECORD_BODY_MAX
		    || fzn_record_sign(THEIRS, in[at + 1u] & 1u ? Y : X, FZN_MESSAGE_STREAM, (in[at] & 15u) << 8 | 0x37u, n + 1u, prev,
		                       THEN + n * 1000u, in + at + 4u, one, &FUZZ_SIGN, bytes, sizeof(bytes), &wrote)
		               != FZN_RECORD_OK
		    || !rec_put(NULL, THEIRS, FZN_MESSAGE_STREAM, n + 1u, bytes, wrote)
		    || fzn_record_open(bytes, wrote, &rec) != FZN_RECORD_OK || !fzn_record_id(rec, &FUZZ_HASH, prev))
			break;
		joined[n++] = in[at] >> 7;
		at += 4u + one;
	}
	return n;
}

static void come(const uint8_t *in, size_t len, int by_journal)
{
	static uint8_t item[FZN_MESSAGES_ITEM_MAX];
	static const uint32_t EPOCHS[] = { EPOCH, EPOCH - 1u, FZN_MESSAGE_SLIP_EPOCH };
	uint8_t joined[24], contact[FZN_PUBKEY_LEN];
	uint64_t at[2] = { 0, 0 };
	size_t n, i, k, had, took = 0;
	uint32_t epoch;
	int waiting;

	clock_ms = THEN;
	if (!host_up(0u) || written(X, FZN_MESSAGE_OUT, 0xa1u, "written here") != FZN_MESSAGES_OK
	    || written(X, FZN_MESSAGE_IN, 0xa2u, "and heard here") != FZN_MESSAGES_OK) {
		fuzz_fail("fixture: a host with a conversation");
		host_down();
		return;
	}
	had = n_recs;
	n = said(in, len, joined);
	/* THEIR KEYS, but a month's that has not come yet. */
	for (i = 0; i < 6u; i++)
		(void)fzn_messages_key_take(&m, i & 1u ? Y : X, EPOCHS[i / 2u], THEIRS, KEY, NULL);
	if (by_journal) {
		fzn_node_journal_close(&journal);
		memset(&journal, 0, sizeof(journal));
		if (fzn_node_journal_init_store(&journal, &ROPS, &FUZZ_SIGN, &FUZZ_HASH) != FZN_NODE_JOURNAL_OK
		    || fzn_node_journal_follow_stream(&journal, DEVICES[0], FZN_MESSAGE_STREAM, NULL) != FZN_NODE_JOURNAL_OK
		    || fzn_node_journal_follow_stream(&journal, THEIRS, FZN_MESSAGE_STREAM, &took) != FZN_NODE_JOURNAL_OK)
			fuzz_fail("fixture: the device's journal followed");
		if (took && fzn_messages_absorb(&m, at, NULL, NULL, NULL) != FZN_MESSAGES_OK)
			fuzz_fail("a device's records are not taken in, and hold up what it says after them");
		took = took != 0u;
	} else {
		for (i = 0; i < n; i += k) {
			const size_t rows = fuzz_rows;
			size_t l = 1u, j;
			fzn_messages_err_t err;

			item[0] = (uint8_t)(k = joined[i] && i + 1u < n ? 2u : 1u);
			for (j = 0; j < k; j++) {
				fzn_put_be16(item + l, (uint16_t)recs[had + i + j].len);
				memcpy(item + l + 2u, recs[had + i + j].bytes, recs[had + i + j].len);
				l += 2u + recs[had + i + j].len;
			}
			err = fzn_messages_file(&m, item, l, contact, &epoch, &waiting);
			took += err == FZN_MESSAGES_OK;
			if (err == FZN_MESSAGES_ERR_BACKEND)
				fuzz_fail("an item is refused as if the store would not keep it");
			if (err == FZN_MESSAGES_ERR_REFUSED && fuzz_rows != rows)
				fuzz_fail("an item refused left something behind");
		}
	}
	if (took)
		fuzz_took();
	looked_at();
	if (written(Y, FZN_MESSAGE_OUT, 0xa3u, "and written after") != FZN_MESSAGES_OK)
		fuzz_fail("nothing can be written after what a device said");
	(void)listed(Y);
	host_down();
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	switch (in[0] % FUZZ_KINDS) {
	case BODY: body(in + 1, len - 1u); break;
	case ITEM: come(in + 1, len - 1u, 0); break;
	default: come(in + 1, len - 1u, 1); break;
	}
}

/* ---- the whole messages -------------------------------------------------------- */

/* A DEVICE'S OWN RECORDS of a conversation, written by the module. */
static size_t conversation(uint8_t *out, size_t cap, unsigned what)
{
	static char longer[501];
	fzn_message_call_t call;
	fzn_message_place_t place;
	uint8_t id[FZN_MESSAGE_ID_LEN];
	size_t i, n = 0;
	int ok;

	clock_ms = THEN;
	memset(longer, 'l', sizeof(longer) - 1u);
	memset(id, 0xb1, sizeof(id));
	ok = host_up(1u) && written(X, FZN_MESSAGE_OUT, 0xb1u, "hello") == FZN_MESSAGES_OK;
	switch (what) {
	case 0:
		ok = ok && written(X, FZN_MESSAGE_IN, 0xb2u, longer) == FZN_MESSAGES_OK
		     && fzn_messages_mark(&m, X, FZN_MESSAGE_OUT, id, FZN_MESSAGE_DELIVERED) == FZN_MESSAGES_OK
		     && fzn_messages_seen(&m, X, id, clock_ms) == FZN_MESSAGES_OK
		     && fzn_messages_let_go(&m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK;
		break;
	case 1:
		memset(&call, 0, sizeof(call));
		call.direction = FZN_MESSAGE_IN;
		call.kinds = 1u;
		call.outcome = FZN_MESSAGE_CALL_MISSED;
		call.started = THEN;
		memset(&place, 0, sizeof(place));
		place.of = FZN_MESSAGE_PLACE_SEALER;
		place.upto = 4u;
		ok = ok && fzn_messages_call(&m, X, &call) == FZN_MESSAGES_OK
		     && fzn_messages_member_seen(&m, Y, X, THEN) == FZN_MESSAGES_OK
		     && fzn_messages_clear(&m, X, &place, 1u) == FZN_MESSAGES_OK;
		break;
	default:
		ok = ok && fzn_messages_keep(&m, X, FZN_MESSAGE_OUT, id, NULL, longer, 500u) == FZN_MESSAGES_OK
		     && fzn_messages_keep_no_more(&m, X, FZN_MESSAGE_OUT, id) == FZN_MESSAGES_OK;
		id[0] = 1u;
		ok = ok && fzn_messages_later(&m, X, id, THEN + 86400000u, "later", 5u) == FZN_MESSAGES_OK
		     && fzn_messages_later_end(&m, X, id, FZN_MESSAGE_SLIP_SENT) == FZN_MESSAGES_OK;
		break;
	}
	for (i = 0; ok && i < n_recs; i++) {
		fzn_record_t rec;
		size_t l;
		const int opens = fzn_record_open(recs[i].bytes, recs[i].len, &rec) == FZN_RECORD_OK;

		if (!opens || n + 4u + (l = fzn_record_body_len(rec)) > cap)
			break;
		out[n] = (uint8_t)(fzn_record_kind(rec) >> 8);
		out[n + 1u] = memcmp(fzn_record_subject(rec), Y, 32u) == 0;
		if ((fzn_record_kind(rec) == FZN_MESSAGE_LINE_KIND || fzn_record_kind(rec) == FZN_MESSAGE_SLIP_RECORD_KIND)
		    && l == FZN_RECORD_BODY_MAX)
			out[n] |= 0x80u;
		fzn_put_be16(out + n + 2u, (uint16_t)l);
		memcpy(out + n + 4u, fzn_record_body(rec), l);
		n += 4u + l;
	}
	host_down();
	return ok && i ? n : 0u;
}

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	static const uint8_t ID[FZN_MESSAGE_ID_LEN] = { 5 };
	uint8_t *const p = out + 2;
	fzn_message_place_t places[2];
	fzn_message_call_t call;
	fzn_message_let_go_t go;
	fzn_message_slip_part_t slip;
	fzn_message_slip_end_t end;
	size_t n = 0;

	cap -= 2u;
	fuzz_drawn = 0;
	out[0] = BODY;
	switch (which) {
	case 0:
	case 1:
		out[1] = 0u;
		memset(&call, 0, sizeof(call));
		call.direction = FZN_MESSAGE_IN;
		call.kinds = 1u;
		call.outcome = FZN_MESSAGE_CALL_ANSWERED;
		call.started = THEN;
		call.seconds = 61u;
		call.has_caller = (uint8_t)which;
		call.caller[0] = (uint8_t)which;
		n = fzn_message_call_write(&call, p, cap);
		break;
	case 2: out[1] = 1u; n = fzn_message_seen_write(ID, THEN, p) ? FZN_MESSAGE_SEEN_LEN : 0u; break;
	case 3: out[1] = 2u; n = fzn_message_member_seen_write(X, THEN, p) ? FZN_MESSAGE_MEMBER_SEEN_LEN : 0u; break;
	case 4:
		out[1] = 3u;
		memset(&go, 0, sizeof(go));
		go.by = FZN_MESSAGE_LET_GO_READER;
		go.direction = FZN_MESSAGE_IN;
		go.epoch = EPOCH;
		n = fzn_message_let_go_write(&go, p) ? FZN_MESSAGE_LET_GO_LEN : 0u;
		break;
	case 5:
	case 6:
		out[1] = 4u;
		memset(places, 0, sizeof(places));
		places[0].of = FZN_MESSAGE_PLACE_DEVICE;
		places[1].of = FZN_MESSAGE_PLACE_SEALER;
		places[0].upto = places[1].upto = 9u;
		places[0].head[0] = which == 6u;
		n = fzn_message_clear_write(EPOCH, places, 2u, p, cap);
		break;
	case 7:
		out[1] = 5u;
		memset(&slip, 0, sizeof(slip));
		slip.what = FZN_MESSAGE_SLIP_LATER;
		slip.direction = FZN_MESSAGE_OUT;
		slip.parts = 1u;
		slip.at = slip.said = THEN;
		slip.text = (const uint8_t *)"later";
		slip.text_len = 5u;
		if (!fzn_message_slip_seal(&FUZZ_AEAD, KEY, X, &slip, KEY, p, &n))
			n = 0;
		break;
	case 8:
		out[1] = 6u;
		memset(&end, 0, sizeof(end));
		end.what = FZN_MESSAGE_SLIP_LATER;
		end.direction = FZN_MESSAGE_OUT;
		end.how = FZN_MESSAGE_SLIP_SENT;
		end.said = THEN;
		n = fzn_message_slip_end_write(&end, p) ? FZN_MESSAGE_SLIP_END_LEN : 0u;
		break;
	default:
		if (which > 14u)
			return 0;
		out[0] = which & 1u ? ITEM : JOURNAL;
		n = conversation(out + 1, cap, (which - 9u) / 2u);
		if (n)
			n--;
		break;
	}
	if (!n) {
		fprintf(stderr, "the whole message %u cannot be written\n", which);
		exit(1);
	}
	return 2u + n;
}

#include "../../wire/test/fuzz_drive.h"
