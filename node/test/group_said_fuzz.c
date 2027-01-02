/*
 * A fuzz harness for what a member of a group sends this host, sec 2430, beside
 * `group_fuzz`, which has an act and a line alone.
 *
 *   acts      acts offered one after the other to a group kept here, as
 *             another member's host passes them on (`node/group_log.h`);
 *   asked     where another host's log stands, and a part of it;
 *   lines     lines of the group given with their places, and how many their
 *             host says it has written (`node/group_lines.h`);
 *   typing    who is writing, in their words;
 *   names     names members passed on, and which of them are asked for;
 *   picture   the group's picture, asked for and given, and a contact asked
 *             for in a group.
 *
 * EVERY SIGNATURE HOLDS and every seal opens (`wire/test/fuzz_ops.h`): a member
 * who means harm signs what they like, and what keeps them to what they may do is
 * the log's own rules.
 *
 * THE PROPERTIES: a group kept always has an administrator, who is a member, and
 * no more of anything than there is room for; one refused an act is as it was; and
 * the group kept is the one its own acts make when they are read again. A
 * line is held at its place only, none past what is believed of its host. What
 * reads is written back as exactly its bytes, where one can write it.
 */
#include "../group_act.h"
#include "../group_lines.h"
#include "../group_log.h"
#include "../person_name.h"
#include "../person_picture.h"
#include "../../prekey/prekey.h"
#include "../../wire/bytes.h"
#include "../../wire/test/fuzz_drive.h"
#include "../../wire/test/fuzz_ops.h"
#include "../../wire/test/fuzz_store.h"

enum { ACTS, ASKED, LINES, TYPING, NAMES, PICTURE, FUZZ_KINDS_N };
#define FUZZ_KINDS 6u
_Static_assert(FUZZ_KINDS == (unsigned)FUZZ_KINDS_N, "every reader has its name");
static const char *const fuzz_kind[FUZZ_KINDS] = { "acts", "asked", "lines", "typing", "names", "picture" };

#define NOW 1000000u
static const fzn_cap_id_t MEMBER = { { 4 } };
static const uint8_t SECRET[FZN_GROUP_SECRET_LEN] = { 5 };
static const fzn_group_log_ops_t OPS = { &FUZZ_STORE, &FUZZ_HASH, &FUZZ_SIGN, &MEMBER, NULL, NULL, NULL, NULL, NULL };
static const fzn_group_lines_t HELD = { &FUZZ_STORE, &FUZZ_HASH };

/* ---- a group with two members ---------------------------------------------------- */

static size_t an_act(const fzn_group_t *g, uint8_t kind, uint8_t user, uint8_t subject, uint8_t *out, size_t cap)
{
	static fzn_group_act_t a;
	uint8_t agree[FZN_PREKEY_LEN] = { 8 };
	size_t n = 0;

	memset(&a, 0, sizeof(a));
	a.kind = kind;
	if (g) {
		a.seq = g->seq;
		memcpy(a.group, g->id, sizeof(a.group));
		memcpy(a.prev, g->head, sizeof(a.prev));
	}
	memset(a.subject, subject, sizeof(a.subject));
	a.at = 5000u;
	if (kind == FZN_GROUP_ACT_SET) {
		a.setting = FZN_GROUP_SETTING_NAME;
		a.payload[0] = FZN_GROUP_NAME_VERSION;
		a.payload[1] = 7u;
		memcpy(a.payload + 2, "walkers", 7u);
		a.payload_len = 9u;
	}
	memset(a.signer.owner, user, sizeof(a.signer.owner));
	(void)fzn_prekey_issue(a.signer.owner, agree, NOW, &FUZZ_SIGN, a.signer.record);
	return fzn_group_act_sign(&a, &FUZZ_SIGN) == FZN_GROUP_ACT_OK && fzn_group_act_encode(&a, out, cap, &n) == FZN_GROUP_ACT_OK
	               ? n
	               : 0u;
}

static fzn_group_t *a_group(void)
{
	static fzn_group_t g;
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static uint8_t id[FZN_GROUP_ID_LEN];
	fzn_group_offer_t did;
	size_t n, dropped;
	unsigned i;

	fuzz_store_empty();
	for (i = 0; i < 2u; i++) {
		n = i ? an_act(&g, FZN_GROUP_ACT_ADD, 0x11u, 0x22u, bytes, sizeof(bytes))
		      : an_act(NULL, FZN_GROUP_ACT_CREATE, 0x11u, 0x99u, bytes, sizeof(bytes));
		if (!i)
			(void)fuzz_hash(NULL, id, sizeof(id), bytes, n);
		if (!n || fzn_group_log_offer(&OPS, bytes, n, &did, &dropped) != FZN_GROUP_LOG_OK
		    || fzn_group_log_get(&FUZZ_STORE, id, &g) != FZN_GROUP_LOG_OK)
			return NULL;
	}
	return &g;
}

static void group_whole(const fzn_group_t *g)
{
	size_t i;

	if (!g->n_admins || g->n_admins > FZN_GROUP_ADMINS_MAX || g->n_members > FZN_GROUP_MEMBERS_MAX
	    || g->n_hosts > FZN_GROUP_HOSTS_MAX || g->n_proposals > FZN_GROUP_PROPOSALS_MAX || g->name_len > FZN_GROUP_NAME_MAX)
		fuzz_fail("a group with no administrator, or more than there is room for");
	for (i = 0; i < g->n_admins && i < FZN_GROUP_ADMINS_MAX; i++)
		if (!fzn_group_is_member(g, g->admins[i]))
			fuzz_fail("an administrator who is no member");
	for (i = 0; i < g->n_hosts && i < FZN_GROUP_HOSTS_MAX; i++)
		if (!fzn_group_is_member(g, g->hosts[i].owner))
			fuzz_fail("a device in a group whose owner is not");
}

/* ACTS, each behind its length. */
static void acts(const uint8_t *in, size_t len)
{
	static fzn_group_t was, now;
	const fzn_group_t *const g = a_group();
	fzn_group_reread_t reread;
	uint32_t from;
	size_t at = 0, dropped, cut;
	unsigned k;

	if (!g) {
		fuzz_fail("fixture: a group");
		return;
	}
	for (k = 0; k < 16u && len - at > 2u; k++) {
		const size_t want = fzn_get_be16(in + at), one = want < len - at - 2u ? want : len - at - 2u;
		fzn_group_offer_t did;
		const size_t rows = fuzz_rows;
		fzn_group_log_err_t err;

		if (fzn_group_log_get(&FUZZ_STORE, g->id, &was) != FZN_GROUP_LOG_OK)
			fuzz_fail("a group kept cannot be read");
		err = fzn_group_log_offer(&OPS, in + at + 2u, one, &did, &dropped);
		at += 2u + one;
		if (fzn_group_log_get(&FUZZ_STORE, g->id, &now) != FZN_GROUP_LOG_OK) {
			fuzz_fail("a group kept cannot be read after an act");
			break;
		}
		if (err != FZN_GROUP_LOG_OK) {
			if (now.seq != was.seq || memcmp(now.head, was.head, 32u) != 0 || now.n_members != was.n_members
			    || now.epoch != was.epoch || fuzz_rows != rows)
				fuzz_fail("an act refused changed the group");
			continue;
		}
		fuzz_took();
		group_whole(&now);
	}
	if (fzn_group_log_reread(&OPS, g->id, &was, &now, &reread, &from, &cut) == FZN_GROUP_LOG_OK
	    && (reread == FZN_GROUP_REREAD_READ || reread == FZN_GROUP_REREAD_CUT)
	    && (was.seq != now.seq || was.n_members != now.n_members || was.n_hosts != now.n_hosts || was.epoch != now.epoch))
		fuzz_fail("a group is not what its acts make of it");
	fuzz_store_empty();
}

static void asked(const uint8_t *in, size_t len)
{
	static uint8_t out[FUZZ_IN_MAX];
	static fzn_group_log_ask_t ask;
	fzn_group_log_part_t part;
	size_t n;

	if (fzn_group_log_ask_read(in, len, &ask))
		n = fzn_group_log_ask_write(&ask, out, sizeof(out));
	else if (fzn_group_log_part_read(in, len, &part)) {
		if (part.acts < in || part.acts + part.acts_len != in + len)
			fuzz_fail("a part's acts lie outside it");
		n = fzn_group_log_part_write(&part, out, sizeof(out));
	} else
		return;
	fuzz_took();
	if (n != len || memcmp(out, in, n) != 0)
		fuzz_fail("a word of a group's log has two spellings");
}

/* A LINE OF THE GROUP, `i`th of host `host`, sealed. */
static size_t a_line(uint8_t host, uint8_t i, size_t text, uint8_t *out)
{
	static fzn_group_line_t l;
	size_t n = 0;

	memset(&l, 0, sizeof(l));
	memset(l.group, 7, sizeof(l.group));
	l.epoch = 1u;
	memset(l.host, host, sizeof(l.host));
	memcpy(l.sender, l.host, sizeof(l.sender));
	l.id[0] = i;
	l.stime = NOW + i;
	memset(l.text, text == 1u ? 1 : 'a', l.text_len = text);
	return fzn_group_line_seal(&l, SECRET, &FUZZ_HASH, &FUZZ_AEAD, &FUZZ_RNG, out, FZN_GROUP_LINE_MAX, &n) == FZN_GROUP_LINE_OK
	               ? n
	               : 0u;
}

/* EACH BEHIND what it is, its place and its length: a line given, first of its host's or
 * not, by its writer or not; or how many its host says it has written. */
static void lines(const uint8_t *in, size_t len)
{
	static const uint8_t SELF[32] = { 1 };
	static fzn_group_line_t l, back;
	static uint8_t out[FZN_GROUP_LINE_MAX];
	size_t at = 0, n, dropped;
	unsigned k;

	fuzz_store_empty();
	for (k = 0; k < 64u && len - at > 7u; k++) {
		const uint8_t how = in[at];
		const uint32_t place = fzn_get_be32(in + at + 1u);
		const size_t want = fzn_get_be16(in + at + 5u), one = want < len - at - 7u ? want : len - at - 7u;
		const uint8_t *const p = in + at + 7u;
		fzn_group_line_head_t was, h;
		fzn_group_last_t last;

		at += 7u + one;
		if (how & 4u) {
			if (fzn_group_lines_last_take(&HELD, p, one, &FUZZ_SIGN, SELF, &dropped) != FZN_GROUP_LINES_OK)
				continue;
			fuzz_took();
			if (!fzn_group_last_read(p, one, NULL, &last) || fzn_group_lines_head(&HELD, last.group, last.host, &h) != FZN_GROUP_LINES_OK)
				fuzz_fail("how far a host's lines go is taken and cannot be read");
			continue;
		}
		if (fzn_group_line_peek(p, one, &l) != FZN_GROUP_LINE_OK) {
			if (fzn_group_lines_given(&HELD, place, p, one, how & 1u, how >> 1 & 1u) == FZN_GROUP_LINES_OK)
				fuzz_fail("what is no line is held");
			continue;
		}
		(void)fzn_group_lines_head(&HELD, l.group, l.host, &was);
		if (fzn_group_lines_given(&HELD, place, p, one, how & 1u, how >> 1 & 1u) != FZN_GROUP_LINES_OK)
			continue;
		fuzz_took();
		if (fzn_group_lines_head(&HELD, l.group, l.host, &h) != FZN_GROUP_LINES_OK || h.have != place || h.have <= was.have
		    || h.base > h.have
		    || fzn_group_lines_get(&HELD, l.group, l.host, place, out, sizeof(out), &n) != FZN_GROUP_LINES_OK || n != one
		    || memcmp(out, p, n) != 0)
			fuzz_fail("a line held is not at its place");
		if (fzn_group_line_open(p, one, SECRET, &FUZZ_HASH, &FUZZ_AEAD, &back) != FZN_GROUP_LINE_OK
		    || back.text_len > FZN_GROUP_LINE_TEXT_MAX)
			fuzz_fail("a line held does not open");
	}
	fuzz_store_empty();
}

static void typing(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_GROUP_TYPING_MAX];
	static fzn_group_line_t l;
	fzn_group_typing_table_t t = { NULL, 0, 0 };
	uint8_t group[FZN_GROUP_ID_LEN], who[4][FZN_PUBKEY_LEN];
	const uint8_t *words;
	size_t n, i;

	if (!fzn_group_typing_read(in, len, group, &words, &n))
		return;
	fuzz_took();
	if (n > FZN_GROUP_TYPING_WORDS_MAX || fzn_group_typing_write(group, words, n, out, sizeof(out)) != len
	    || memcmp(out, in, len) != 0)
		fuzz_fail("who is writing has two spellings");
	for (i = 0; i < n && i < FZN_GROUP_TYPING_WORDS_MAX; i++)
		if (fzn_group_line_open(words + i * FZN_GROUP_TYPING_WORD_LEN, FZN_GROUP_TYPING_WORD_LEN, SECRET, &FUZZ_HASH, &FUZZ_AEAD,
		                        &l)
		    == FZN_GROUP_LINE_OK)
			(void)fzn_group_typing_take(&t, &l, words + i * FZN_GROUP_TYPING_WORD_LEN, NOW, NULL);
	if (t.n > n || fzn_group_typing_who(&t, group, NULL, NOW, who, 4u) > t.n
	    || fzn_group_typing_words(&t, group, NULL, NOW, out, FZN_GROUP_TYPING_WORDS_MAX) > t.n)
		fuzz_fail("more are writing than said so");
	fzn_group_typing_sweep(&t, NOW + 2u * FZN_GROUP_TYPING_KEPT_MS, NULL, NULL);
	if (t.n)
		fuzz_fail("somebody writes for ever");
	fzn_group_typing_free(&t);
}

static void named(void *ctx, const fzn_person_name_t *n)
{
	fzn_person_names_t *const t = ctx;

	if (strlen(n->name) != n->name_len)
		fuzz_fail("a member's name is not all of it");
	(void)fzn_person_name_keep(t, n, &FUZZ_SIGN, NOW, 0);
}

static int counts(void *ctx, const fzn_person_name_t *n)
{
	(void)ctx;
	(void)n;
	return 1;
}

static void names(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_GROUP_NAMES_ASK_MAX];
	uint8_t ours[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN], theirs[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN];
	const uint8_t *group, *sums;
	fzn_person_names_t t;
	int more = 0;

	memset(&t, 0, sizeof(t));
	t.store = &FUZZ_STORE;
	fuzz_store_empty();
	if (!fzn_group_names_each(in, len, named, &t, &more)) {
		if (t.n)
			fuzz_fail("names are kept of what is refused");
		fzn_person_names_free(&t);
		fuzz_store_empty();
		return;
	}
	fuzz_took();
	if (fzn_group_names_ask_read(in, len, &group, &sums)) {
		memcpy(theirs, sums, sizeof(theirs));
		if (!fzn_group_names_sums(&t, &FUZZ_HASH, counts, NULL, ours)
		    || fzn_group_names_answer(&t, (const uint8_t (*)[FZN_GROUP_NAMES_SUM_LEN])ours, (const uint8_t (*)[FZN_GROUP_NAMES_SUM_LEN])theirs, counts, NULL, out,
		                              sizeof(out))
		               > sizeof(out))
			fuzz_fail("an asking for names cannot be answered");
	}
	fzn_person_names_free(&t);
	fuzz_store_empty();
}

static void picture(const uint8_t *in, size_t len)
{
	static uint8_t out[FZN_PERSON_PICTURE_ANSWER_MAX];
	const uint8_t *a, *b;
	size_t n = 0;

	if (fzn_group_picture_ask_read(in, len, &a, &b))
		n = fzn_group_picture_ask(a, b, out, sizeof(out));
	else if (fzn_group_picture_answer_read(in, len, &a, &b, &n)) {
		(void)fzn_person_picture_refused(b, n);
		n = fzn_group_picture_answer(a, b, n, out, sizeof(out));
	} else if (fzn_group_contact_ask_read(in, len, &a, &n))
		n = fzn_group_contact_ask(a, n, out, sizeof(out));
	else
		return;
	fuzz_took();
	if (n != len || memcmp(out, in, n) != 0)
		fuzz_fail("a word of a group's picture has two spellings");
}

static void fuzz_one(const uint8_t *in, size_t len)
{
	static void (*const READ[FUZZ_KINDS])(const uint8_t *in, size_t len) = { acts, asked, lines, typing, names, picture };

	READ[in[0] % FUZZ_KINDS](in + 1, len - 1u);
}

/* ---- the whole messages ------------------------------------------------------------ */

static size_t line_put(uint8_t *out, uint8_t how, uint32_t place, size_t n)
{
	out[0] = how;
	fzn_put_be32(out + 1u, place);
	fzn_put_be16(out + 5u, (uint16_t)n);
	return 7u + n;
}

static size_t fuzz_seed(unsigned which, uint8_t *out, size_t cap)
{
	static const uint8_t JPEG[] = { 0xff, 0xd8, 0xff, 0xdb, 0, 4, 1, 2, 0xff, 0xd9 }, ID[32] = { 7 };
	static const struct {
		uint8_t kind, user, subject;
	} DONE[] = { { FZN_GROUP_ACT_SET, 0x11, 0 }, { FZN_GROUP_ACT_LEAVE, 0x22, 0x22 }, { FZN_GROUP_ACT_ADMIN_ADD, 0x11, 0x22 },
		{ FZN_GROUP_ACT_REMOVE, 0x11, 0x22 }, { FZN_GROUP_ACT_ADD, 0x11, 0x33 }, { FZN_GROUP_ACT_HOST, 0x22, 0x22 } };
	static uint8_t words[2u * FZN_GROUP_TYPING_WORD_LEN], sums[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN];
	static uint8_t act[FZN_GROUP_ACT_MAX];
	static fzn_group_log_ask_t ask;
	uint8_t *const p = out + 1;
	fzn_group_log_part_t part;
	fzn_group_last_t last;
	fzn_person_names_t t;
	fzn_person_name_t pn;
	const fzn_group_t *g;
	size_t n = 0, i;

	cap--;
	fuzz_drawn = 0;
	if (which < sizeof(DONE) / sizeof(DONE[0])) {
		out[0] = ACTS;
		if (!(g = a_group()))
			return 0;
		n = an_act(g, DONE[which].kind, DONE[which].user, DONE[which].subject, p + 2u, cap - 2u);
		fzn_put_be16(p, (uint16_t)n);
		fuzz_store_empty();
		return n ? 3u + n : 0u;
	}
	switch (which - (unsigned)(sizeof(DONE) / sizeof(DONE[0]))) {
	case 0:
		out[0] = ASKED;
		memset(&ask, 0, sizeof(ask));
		ask.n = 2u;
		ask.places[0].place = 9u;
		ask.places[1].place = 8u;
		n = fzn_group_log_ask_write(&ask, p, cap);
		break;
	case 1:
		out[0] = ASKED;
		memset(&part, 0, sizeof(part));
		n = an_act(NULL, FZN_GROUP_ACT_CREATE, 0x11u, 0x99u, act + 2, sizeof(act) - 2u);
		fzn_put_be16(act, (uint16_t)n);
		part.seq = 1u;
		part.n = 1u;
		part.acts = act;
		part.acts_len = 2u + n;
		n = fzn_group_log_part_write(&part, p, cap);
		break;
	case 2: /* two lines, how many there are, and a third */
		out[0] = LINES;
		for (i = 1u; i < 3u; i++)
			n += line_put(p + n, i == 1u, (uint32_t)i, a_line(3u, (uint8_t)i, 6u, p + n + 7u));
		memset(&last, 0, sizeof(last));
		memset(last.group, 7, sizeof(last.group));
		memset(last.host, 3, sizeof(last.host));
		last.last = 3u;
		last.at = NOW;
		if (!fzn_group_last_sign(&last, &FUZZ_SIGN, p + n + 7u))
			return 0;
		n += line_put(p + n, 4u, 0u, FZN_GROUP_LAST_LEN);
		n += line_put(p + n, 2u, 3u, a_line(3u, 3u, 6u, p + n + 7u));
		break;
	case 3:
		out[0] = TYPING;
		memset(act, 7, 32u);
		if (a_line(3u, 1u, 1u, words) != FZN_GROUP_TYPING_WORD_LEN
		    || a_line(4u, 2u, 1u, words + FZN_GROUP_TYPING_WORD_LEN) != FZN_GROUP_TYPING_WORD_LEN)
			return 0;
		n = fzn_group_typing_write(act, words, 2u, p, cap);
		break;
	case 4:
	case 5:
		out[0] = NAMES;
		fuzz_store_empty();
		memset(&t, 0, sizeof(t));
		t.store = &FUZZ_STORE;
		for (i = 1u; i < 3u; i++) {
			memset(&pn, 0, sizeof(pn));
			pn.root[0] = pn.host[0] = (uint8_t)i;
			pn.at = NOW;
			memcpy(pn.name, i == 1u ? "carol" : "henri", pn.name_len = 5u);
			if (!fzn_person_name_sign(&pn, &FUZZ_SIGN) || fzn_person_name_keep(&t, &pn, &FUZZ_SIGN, NOW, 0) != FZN_PERSON_NAME_OK)
				return 0;
		}
		if (which % 2u)
			n = fzn_group_names_ask(&t, ID, (const uint8_t (*)[FZN_GROUP_NAMES_SUM_LEN])sums, ID, 0u, counts, NULL, p, cap);
		else if (fzn_group_names_sums(&t, &FUZZ_HASH, counts, NULL, sums)) {
			static const uint8_t NONE[FZN_GROUP_NAMES_SUMS][FZN_GROUP_NAMES_SUM_LEN];

			n = fzn_group_names_answer(&t, (const uint8_t (*)[FZN_GROUP_NAMES_SUM_LEN])sums, NONE, counts, NULL, p, cap);
			memset(sums, 0, sizeof(sums));
		}
		fzn_person_names_free(&t);
		fuzz_store_empty();
		break;
	case 6: out[0] = PICTURE; n = fzn_group_picture_ask(ID, ID, p, cap); break;
	case 7: out[0] = PICTURE; n = fzn_group_picture_answer(ID, JPEG, sizeof(JPEG), p, cap); break;
	case 8: out[0] = PICTURE; n = fzn_group_contact_ask(JPEG, sizeof(JPEG), p, cap); break;
	default: return 0;
	}
	if (!n) {
		fprintf(stderr, "the whole message %u cannot be written\n", which);
		exit(1);
	}
	return 1u + n;
}

#include "../../wire/test/fuzz_drive.h"
