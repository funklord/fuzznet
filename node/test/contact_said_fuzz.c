/*
 * A fuzz harness for what a contact's host says to this one, sec 2430, beside
 * `estate_fuzz`, which has their estate's records: every other question and
 * answer of `node/contact_devices.h`, one contact brought together with another
 * (`node/contact_meet.h`), and a person's own name and picture.
 *
 *   asked     a question, given to everything here that answers one;
 *   devices   answers to this host's asking for their devices, page after page;
 *   said      an answer to something told them;
 *   meet      a contact brought to another, in its three words;
 *   picture   a person's picture, its news, and whether it may be shown;
 *   name      the name a person gave themselves, kept as it is here.
 *
 * THE PROPERTIES: what reads is written back as exactly its bytes, where one can
 * write it; what is handed on lies in the message, and is text that can be
 * shown where it is text; an answer is no longer than its room; each page of an
 * answer moves the asking on, or ends it; and a picture or a name refused is not
 * kept, and one kept is there when it is asked for.
 */
#include "../contact_devices.h"
#include "../contact_meet.h"
#include "../person_name.h"
#include "../person_picture.h"
#include "../../contact/contact.h"
#include "../../prekey/prekey.h"
#include "../../wire/bytes.h"
#include "../../wire/test/fuzz_drive.h"
#include "../../wire/test/fuzz_ops.h"
#include "../../wire/test/fuzz_store.h"

enum { ASKED, DEVICES, SAID, MEET, PICTURE, NAME, FUZZ_KINDS_N };
#define FUZZ_KINDS 6u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "asked", "devices", "said", "meet", "picture", "name" };

#define NOW 1000000u
static const uint8_t ROOT[32] = { 1 }, LINE[16] = { 2 };
static const uint8_t *now_in;
static size_t now_len;
static int heard;

static int within(const uint8_t *p, size_t n)
{
	return !n || (p >= now_in && n <= now_len && (size_t)(p - now_in) <= now_len - n);
}

static void handed(const void *p, size_t n)
{
	heard = 1;
	if (!within(p, n))
		fuzz_fail("what is handed on lies outside the message");
}

/* ---- a device of theirs -------------------------------------------------------- */

static int a_device(unsigned who, fzn_contact_device_t *d)
{
	uint8_t key[FZN_PUBKEY_LEN] = { 3 }, agree[FZN_PREKEY_LEN] = { 8 };

	if (who > 2u)
		return 0;
	key[1] = (uint8_t)who;
	memset(d, 0, sizeof(*d));
	memcpy(d->owner, key, sizeof(key));
	memcpy(d->address, "192.0.2.7", d->address_len = 9u);
	d->port = (uint16_t)(29300u + who);
	return fzn_prekey_issue(key, agree, NOW * 2u, &FUZZ_SIGN, d->record) == FZN_PREKEY_OK;
}

static int device_at(void *ctx, size_t i, fzn_contact_device_t *out)
{
	(void)ctx;
	return i < 3u && a_device((unsigned)i, out);
}

static int set_of(void *ctx, int whose, int first, fzn_contact_devices_set_t *out)
{
	static fzn_contact_device_t d[3];
	static uint8_t sums[3][16];

	(void)ctx;
	(void)first;
	if (whose != FZN_CONTACT_DEVICES_HOSTS || !a_device(0u, &d[0]) || !a_device(1u, &d[1]) || !a_device(2u, &d[2])
	    || !fzn_contact_devices_summed(d, 3u, &FUZZ_HASH, sums))
		return 0;
	out->at = d;
	out->sums = (const uint8_t (*)[16])sums;
	out->n = 3u;
	return 1;
}

/* ---- a question -------------------------------------------------------------- */

static int took_record(void *ctx, const uint8_t *record, size_t len)
{
	(void)ctx;
	handed(record, len);
	return 1;
}

static int took_device(void *ctx, const fzn_contact_device_t *d)
{
	(void)ctx;
	heard = 1;
	return d->address_len <= FZN_CONTACT_DEVICE_ADDRESS_MAX && strlen(d->address) == d->address_len;
}

static uint8_t told_line(void *ctx, const uint8_t device[32], const uint8_t id[16], uint64_t stime, const char *text, size_t len)
{
	(void)ctx;
	(void)stime;
	handed(device, 32u);
	handed(id, 16u);
	handed(text, len);
	if (len > 512u)
		fuzz_fail("a line told back is longer than one may be");
	return FZN_CONTACT_LINE_FILED;
}

static uint8_t told_group_line(void *ctx, const uint8_t device[32], const uint8_t group[32], const uint8_t id[16],
                               uint64_t stime, const char *text, size_t len)
{
	handed(group, 32u);
	return told_line(ctx, device, id, stime, text, len);
}

static void line_seen(void *ctx, const uint8_t *record, size_t len, uint8_t *prev, size_t cap, size_t *prev_len)
{
	(void)ctx;
	handed(record, len);
	*prev_len = len < cap ? len : cap;
	memcpy(prev, record, *prev_len);
}

static int unheld(void *ctx, const uint8_t id[32])
{
	(void)ctx;
	handed(id, 32u);
	return 1;
}

static uint8_t disown(void *ctx, const uint8_t *group, const uint8_t id[16])
{
	(void)ctx;
	if (group)
		handed(group, 32u);
	handed(id, 16u);
	return FZN_CONTACT_DISOWN_MARKED;
}

/* EVERY ANSWERER IS GIVEN IT, as each refuses what is not its own, into less room
 * each time: what it says it wrote is in the room. */
static void asked(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_CONTACT_DEVICES_LIST_IN_MAX];
	static const size_t ROOM[] = { sizeof(out), FZN_CONTACT_DEVICES_REPLY_MAX, 700u, 30u, 3u };
	size_t i, k, n, got = 0;

	now_in = in;
	now_len = len;
	for (i = 0; i < sizeof(ROOM) / sizeof(ROOM[0]); i++) {
		for (k = 0; k < 12u; k++) {
			const size_t room = ROOM[i];
			uint8_t its = 0;

			heard = 0;
			n = 0;
			switch (k) {
			case 0: n = fzn_contact_devices_told_answer(in, len, took_record, NULL, out, room); break;
			case 1: n = fzn_contact_devices_news_answer(in, len, out, room); break;
			case 2: n = fzn_contact_devices_level_answer(in, len, 3u, &its, out, room); break;
			case 3: n = fzn_contact_devices_offer_answer(in, len, took_device, NULL, out, room); break;
			case 4: n = fzn_contact_devices_query_answer(in, len, device_at, device_at, device_at, NULL, out, room); break;
			case 5: n = fzn_contact_devices_query_in_answer(in, len, set_of, NULL, out, room); break;
			case 6: n = fzn_contact_devices_line_told_answer(in, len, told_line, NULL, out, room); break;
			case 7: n = fzn_contact_devices_group_line_told_answer(in, len, told_group_line, NULL, out, room); break;
			case 8: n = fzn_contact_devices_line_show_answer(in, len, line_seen, NULL, out, room); break;
			case 9: n = fzn_contact_devices_line_unheld_answer(in, len, unheld, NULL, out, room); break;
			case 10: n = fzn_contact_devices_line_disown_answer(in, len, disown, NULL, out, room); break;
			default: n = fzn_contact_estate_k_answer(in, len, LINE, sizeof(LINE), out, room); break;
			}
			if (n > room)
				fuzz_fail("an answer past its room");
			/* WHAT WAS TAKEN IS ANSWERED, or the same is told for ever. */
			if (heard && !n && !i)
				fuzz_fail("something taken is not answered");
			got += n != 0u;
		}
	}
	if (got)
		fuzz_took();
	(void)fzn_contact_devices_query_whose(in, len);
}

/* ---- their devices, page after page ---------------------------------------------- */

static void came(void *ctx, const fzn_contact_device_t *d)
{
	(*(size_t *)ctx)++;
	if (strlen(d->address) != d->address_len)
		fuzz_fail("a device's address is not all of it");
}

static void devices(const uint8_t *in, size_t len)
{
	static uint8_t ask[FZN_CONTACT_DEVICES_QUERY_IN_MAX];
	static fzn_contact_devices_querying_t q;
	fzn_contact_devices_set_t held;
	size_t at = 1u, n = 0, count = 0;
	int done = 0;

	if (!len || !set_of(NULL, FZN_CONTACT_DEVICES_HOSTS, 1, &held))
		return;
	held.n = 1u;
	/* BY SUMS, or plainly. */
	if (!(in[0] & 1u ? fzn_contact_devices_query_in_begin(&q, FZN_CONTACT_DEVICES_HOSTS, &held, NULL, came, &count, ask,
	                                                      sizeof(ask), &n)
	                 : fzn_contact_devices_query_begin(&q, FZN_CONTACT_DEVICES_HOSTS, came, &count, ask, sizeof(ask), &n))) {
		fuzz_fail("fixture: an asking");
		return;
	}
	while (!done && len - at > 2u) {
		const size_t want = fzn_get_be16(in + at), one = want < len - at - 2u ? want : len - at - 2u;
		const size_t from = q.from, before = count;
		const uint32_t sums = q.buckets;

		if (!fzn_contact_devices_query_step(&q, in + at + 2u, one, ask, sizeof(ask), &n, &done)) {
			if (!done && q.live)
				fuzz_fail("an asking refused an answer and still waits");
			return;
		}
		fuzz_took();
		if (!done && (n > sizeof(ask) || (q.from <= from && q.buckets == sums) || (q.from > from && count == before)))
			fuzz_fail("a page does not move an asking on");
		at += 2u + one;
	}
}

/* ---- an answer to something told ----------------------------------------------------- */

static void said(const uint8_t *in, size_t len)
{
	const uint8_t *at = NULL;
	size_t n = 0;
	int got;

	now_in = in;
	now_len = len;
	got = fzn_contact_devices_level_reply(in, len) >= 0 || fzn_contact_devices_offer_reply(in, len) >= 0
	      || fzn_contact_devices_line_taken_reply(in, len, LINE) >= 0
	      || fzn_contact_devices_line_disowned_reply(in, len, LINE) >= 0;
	if (fzn_contact_devices_line_seen_reply(in, len, &at, &n)) {
		got = 1;
		handed(at, n);
	}
	if (fzn_contact_estate_k_reply(in, len, &at, &n)) {
		got = 1;
		handed(at, n);
	}
	if (got)
		fuzz_took();
}

static void meet(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_CONTACT_MEET_ASK_MAX];
	uint8_t line[FZN_CONTACT_MEET_LINE_LEN], who[FZN_PUBKEY_LEN];
	const uint8_t *request;
	size_t n, m = 0;
	int got;

	now_in = in;
	now_len = len;
	if (fzn_contact_meet_ask_read(in, len, line, who, &request, &n))
		m = fzn_contact_meet_ask(line, who, request, n, out, sizeof(out));
	else if (fzn_contact_meet_bring_read(in, len, &request, &n))
		m = fzn_contact_meet_bring(request, n, out, sizeof(out));
	else if ((got = fzn_contact_met_read(in, len)) >= 0)
		m = fzn_contact_met_write((fzn_contact_met_t)got, out, sizeof(out)), n = 0;
	else
		return;
	fuzz_took();
	if (n)
		handed(request, n);
	if (m != len || memcmp(out, in, len) != 0)
		fuzz_fail("a word of bringing two together has two spellings");
}

static void picture(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_PERSON_PICTURE_ANSWER_MAX];
	fzn_person_pictures_t t = { &FUZZ_STORE, &FUZZ_HASH, FZN_PERSIST_PERSON_PICTURE, NULL, 0, 0, 0, 0 };
	fzn_person_picture_said_t s;
	const uint8_t *hash;
	uint64_t at;
	size_t n = 0;

	now_in = in;
	now_len = len;
	if (!fzn_person_picture_refused(in, len) && !fzn_person_picture_known(in, len))
		fuzz_fail("what is no picture may be shown");
	if (fzn_person_picture_answer_read(in, len, &s)) {
		uint8_t its[32];

		fuzz_took();
		handed(s.hash, 32u);
		handed(s.bytes, s.len);
		n = fzn_person_picture_answer(&s, out, sizeof(out));
		if (n != len || memcmp(out, in, n) != 0)
			fuzz_fail("a picture's answer has two spellings");
		if (s.state != FZN_PERSON_PICTURE_SAYS_HERE)
			return;
		(void)fuzz_hash(NULL, its, sizeof(its), s.bytes, s.len);
		/* UNDER THE HASH IT CLAIMS, which is another's; then under its own. */
		if (memcmp(its, s.hash, sizeof(its)) != 0
		    && fzn_person_picture_keep(&t, ROOT, s.at, s.hash, s.bytes, s.len) >= FZN_PERSON_PICTURE_OK)
			fuzz_fail("a picture is kept under what is not its hash");
		if (fzn_person_picture_keep(&t, ROOT, s.at, its, s.bytes, s.len) != FZN_PERSON_PICTURE_OK
		    || !fzn_person_picture_bytes(&t, ROOT, out, sizeof(out), &n) || n != s.len || memcmp(out, s.bytes, n) != 0)
			fuzz_fail("a picture kept is not there");
		fzn_person_pictures_free(&t);
		fuzz_store_empty();
	} else if (fzn_person_picture_ask_read(in, len, &hash)) {
		fuzz_took();
		n = fzn_person_picture_ask(hash, out, sizeof(out));
		if (n != len || memcmp(out, in, n) != 0)
			fuzz_fail("an asking for a picture has two spellings");
	} else if (fzn_person_picture_news_read(in, len, &at, &hash)) {
		fuzz_took();
		n = fzn_person_picture_news(at, hash, out, sizeof(out));
		if (n != len || memcmp(out, in, n) != 0)
			fuzz_fail("a picture's news has two spellings");
	}
}

static void name(const uint8_t *in, size_t len)
{
	uint8_t out[FZN_PERSON_NAME_RECORD_MAX];
	fzn_person_names_t t;
	fzn_person_name_t n;
	const fzn_person_name_t *held;
	fzn_person_name_err_t err;

	if (!fzn_person_name_decode(in, len, &n))
		return;
	fuzz_took();
	if (fzn_person_name_encode(&n, out, sizeof(out)) != len || memcmp(out, in, len) != 0)
		fuzz_fail("a person's name has two spellings");
	if (strlen(n.name) != n.name_len || (n.name_len && !fzn_contact_name_ok(n.name, n.name_len)))
		fuzz_fail("what a person calls themselves cannot be shown");
	memset(&t, 0, sizeof(t));
	t.store = &FUZZ_STORE;
	err = fzn_person_name_keep(&t, &n, &FUZZ_SIGN, NOW, 0);
	held = fzn_person_name_of(&t, n.root);
	if ((err == FZN_PERSON_NAME_OK) != (held != NULL && fzn_person_name_cmp(held, &n) == 0))
		fuzz_fail("a name refused is kept, or one kept is not there");
	/* ONE OF A TIME NOT COME YET would keep every later one out. */
	if (err == FZN_PERSON_NAME_OK && n.at > NOW + FZN_PERSON_NAME_AHEAD_S)
		fuzz_fail("a name of a time not come yet is kept");
	fzn_person_names_free(&t);
	fuzz_store_empty();
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	static void (*const READ[FUZZ_KINDS])(const uint8_t *in, size_t len) = { asked, devices, said, meet, picture, name };

	READ[in[0] % FUZZ_KINDS](in + 1, len - 1u);
}

/* ---- the whole messages ------------------------------------------------------------ */

static size_t paged(uint8_t *out, size_t at, size_t n)
{
	fzn_put_be16(out + at, (uint16_t)n);
	return n ? at + 2u + n : 0u;
}

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	static const uint8_t JPEG[] = { 0xff, 0xd8, 0xff, 0xdb, 0, 4, 1, 2, 0xff, 0xda, 0, 3, 1, 9, 9, 0xff, 0, 9, 0xff, 0xd9 };
	static uint8_t ask[FZN_CONTACT_DEVICES_QUERY_IN_MAX];
	static fzn_contact_devices_querying_t q;
	static fzn_contact_device_t d;
	fzn_contact_devices_set_t held;
	fzn_person_picture_said_t s;
	fzn_person_name_t pn;
	uint8_t hash[32], *const p = out + 1;
	size_t n = 0, k = 0, count = 0;
	int ok = 1;

	cap--;
	if (!a_device(1u, &d) || !set_of(NULL, FZN_CONTACT_DEVICES_HOSTS, 1, &held))
		return 0;
	held.n = 1u;
	out[0] = ASKED;
	switch (which) {
	case 0: ok = fzn_contact_devices_told(d.record, sizeof(d.record), p, cap, &n); break;
	case 1: n = fzn_contact_devices_news(p, cap) ? FZN_CONTACT_DEVICES_NEWS_LEN : 0u; break;
	case 2: ok = fzn_contact_devices_level_ask(2u, p, cap, &n); break;
	case 3: ok = fzn_contact_devices_offer_request(&d, p, cap, &n); break;
	case 4: ok = fzn_contact_devices_query_begin(&q, FZN_CONTACT_DEVICES_HOSTS, came, &count, p, cap, &n); break;
	case 5:
		ok = fzn_contact_devices_query_in_begin(&q, FZN_CONTACT_DEVICES_HOSTS, &held, NULL, came, &count, p, cap, &n);
		break;
	case 6: ok = fzn_contact_devices_line_told(ROOT, LINE, 5u, "told back", 9u, p, cap, &n); break;
	case 7: ok = fzn_contact_devices_group_line_told(ROOT, ROOT, LINE, 5u, "told back", 9u, p, cap, &n); break;
	case 8: ok = fzn_contact_devices_line_show(d.record, sizeof(d.record), p, cap, &n); break;
	case 9: ok = fzn_contact_devices_line_unheld(ROOT, p, cap, &n); break;
	case 10: ok = fzn_contact_devices_line_disown(ROOT, LINE, p, cap, &n); break;
	case 11: ok = fzn_contact_estate_k_query(p, cap, &n); break;
	case 12: /* their devices, plainly */
	case 13: /* and by sums */
		out[0] = DEVICES;
		p[0] = (uint8_t)(which - 12u);
		ok = p[0] ? fzn_contact_devices_query_in_begin(&q, FZN_CONTACT_DEVICES_HOSTS, &held, NULL, came, &count, ask,
		                                               sizeof(ask), &k)
		          : fzn_contact_devices_query_begin(&q, FZN_CONTACT_DEVICES_HOSTS, came, &count, ask, sizeof(ask), &k);
		n = ok ? p[0] ? fzn_contact_devices_query_in_answer(ask, k, set_of, NULL, p + 3u, FZN_CONTACT_DEVICES_REPLY_MAX)
		              : fzn_contact_devices_query_answer(ask, k, device_at, device_at, device_at, NULL, p + 3u, 700u)
		       : 0u;
		n = paged(p, 1u, n);
		break;
	case 14:
		out[0] = SAID;
		ok = fzn_contact_devices_level_ask(2u, ask, sizeof(ask), &k);
		n = fzn_contact_devices_level_answer(ask, k, 3u, hash, p, cap);
		break;
	case 15:
		out[0] = SAID;
		ok = fzn_contact_devices_offer_request(&d, ask, sizeof(ask), &k);
		n = fzn_contact_devices_offer_answer(ask, k, took_device, NULL, p, cap);
		break;
	case 16:
		out[0] = SAID;
		ok = fzn_contact_devices_line_told(ROOT, LINE, 5u, "told back", 9u, ask, sizeof(ask), &k);
		now_in = ask;
		now_len = k;
		n = fzn_contact_devices_line_told_answer(ask, k, told_line, NULL, p, cap);
		break;
	case 17:
		out[0] = SAID;
		ok = fzn_contact_devices_line_disown(ROOT, LINE, ask, sizeof(ask), &k);
		now_in = ask;
		now_len = k;
		n = fzn_contact_devices_line_disown_answer(ask, k, disown, NULL, p, cap);
		break;
	case 18:
		out[0] = SAID;
		ok = fzn_contact_devices_line_show(d.record, sizeof(d.record), ask, sizeof(ask), &k);
		now_in = ask;
		now_len = k;
		n = fzn_contact_devices_line_show_answer(ask, k, line_seen, NULL, p, cap);
		break;
	case 19:
		out[0] = SAID;
		ok = fzn_contact_estate_k_query(ask, sizeof(ask), &k);
		n = fzn_contact_estate_k_answer(ask, k, LINE, sizeof(LINE), p, cap);
		break;
	case 20: out[0] = MEET; n = fzn_contact_meet_ask(LINE, ROOT, d.record, sizeof(d.record), p, cap); break;
	case 21: out[0] = MEET; n = fzn_contact_meet_bring(d.record, sizeof(d.record), p, cap); break;
	case 22: out[0] = MEET; n = fzn_contact_met_write(FZN_CONTACT_MET_HELD, p, cap); break;
	case 23:
	case 24:
		out[0] = PICTURE;
		(void)fuzz_hash(NULL, hash, sizeof(hash), JPEG, sizeof(JPEG));
		memset(&s, 0, sizeof(s));
		s.state = which == 23u ? FZN_PERSON_PICTURE_SAYS_HERE : FZN_PERSON_PICTURE_SAYS_SAME;
		s.at = NOW;
		s.hash = hash;
		s.bytes = JPEG;
		s.len = which == 23u ? sizeof(JPEG) : 0u;
		n = fzn_person_picture_answer(&s, p, cap);
		break;
	case 25: out[0] = PICTURE; n = fzn_person_picture_ask(ROOT, p, cap); break;
	case 26: out[0] = PICTURE; n = fzn_person_picture_news(NOW, ROOT, p, cap); break;
	case 27:
		out[0] = NAME;
		memset(&pn, 0, sizeof(pn));
		memcpy(pn.root, ROOT, sizeof(ROOT));
		memcpy(pn.host, ROOT, sizeof(ROOT));
		pn.at = NOW;
		memcpy(pn.name, "carol", pn.name_len = 5u);
		ok = fzn_person_name_sign(&pn, &FUZZ_SIGN);
		n = fzn_person_name_encode(&pn, p, cap);
		break;
	default: return 0;
	}
	if (!ok || !n) {
		fprintf(stderr, "the whole message %u cannot be written\n", which);
		exit(1);
	}
	return 1u + n;
}

#include "../../wire/test/fuzz_drive.h"
