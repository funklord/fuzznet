/* See group_code.h. */

#include "group_code.h"

#include <string.h>

#include "../contact/contact.h"
#include "../wire/bytes.h"
#include "../constant_time/constant_time.h"
#include "../wire/generated/group_code_record.h"
#include "../wire/generated/group_code_record_build.h"

/* ---- the code -------------------------------------------------------------- */

static size_t card_bytes(const fzn_contact_card_t *c, uint8_t out[FZN_CONTACT_CARD_MAX])
{
	size_t n = 0;

	return fzn_contact_card_encode(c, out, FZN_CONTACT_CARD_MAX, &n) == FZN_CONTACT_CARD_OK ? n : 0u;
}

static int name_whole(const char *name, size_t len, size_t max)
{
	return len <= max && (!len || fzn_contact_name_ok(name, len));
}

/* A NAME out of a record: 1 where it is one, or none. */
static int name_read(const uint8_t *from, size_t len, char *out, size_t max, size_t *out_len)
{
	if (!name_whole((const char *)from, len, max))
		return 0;
	memcpy(out, from, len);
	out[len] = '\0';
	*out_len = len;
	return 1;
}

size_t fzn_group_code_encode(const fzn_group_code_t *c, uint8_t *out, size_t cap)
{
	static uint8_t card[FZN_CONTACT_CARD_MAX];
	uint32_t wrote = 0;
	size_t n;

	if (!c || !out || cap > UINT32_MAX || !name_whole(c->name, c->name_len, FZN_GROUP_NAME_MAX) || !(n = card_bytes(&c->card, card)))
		return 0;
	return fzn_group_code_record_fzn_group_code_build(out, (uint32_t)cap, 1u, c->group, c->secret, c->expires_at,
	                                                  (const uint8_t *)c->name, (uint32_t)c->name_len, card, (uint32_t)n, &wrote)
	                       == SITU_OK
	               ? wrote
	               : 0u;
}

int fzn_group_code_decode(const uint8_t *bytes, size_t len, fzn_group_code_t *out)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !out || len > FZN_GROUP_CODE_MAX
	    || fzn_group_code_record_fzn_group_code_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_code_record_fzn_group_code_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_group_code_record_fzn_group_code_validate(v) != SITU_OK)
		return 0;
	memset(out, 0, sizeof(*out));
	memcpy(out->group, fzn_group_code_record_fzn_group_code_group_ptr(v), FZN_GROUP_ID_LEN);
	memcpy(out->secret, fzn_group_code_record_fzn_group_code_secret_ptr(v), FZN_GROUP_CODE_SECRET_LEN);
	out->expires_at = fzn_group_code_record_fzn_group_code_expires_at_get(v);
	return name_read(fzn_group_code_record_fzn_group_code_name_ptr(v), fzn_group_code_record_fzn_group_code_name_len_get(v),
	                 out->name, FZN_GROUP_NAME_MAX, &out->name_len)
	       && fzn_contact_card_decode(fzn_group_code_record_fzn_group_code_card_ptr(v),
	                                  fzn_group_code_record_fzn_group_code_card_len_get(v), &out->card)
	                  == FZN_CONTACT_CARD_OK;
}

size_t fzn_group_code_text(const fzn_group_code_t *c, char *out, size_t cap)
{
	static uint8_t bytes[FZN_GROUP_CODE_MAX];
	const size_t n = fzn_group_code_encode(c, bytes, sizeof(bytes));

	return n ? fzn_b32_text(FZN_GROUP_CODE_TEXT_PREFIX, bytes, n, out, cap) : 0u;
}

static int blank(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

int fzn_group_code_from_text(const char *text, size_t len, fzn_group_code_t *out)
{
	static uint8_t bytes[FZN_GROUP_CODE_MAX];
	size_t n = 0;

	if (!text || !out)
		return 0;
	while (len && blank(text[0])) {
		text++;
		len--;
	}
	while (len && blank(text[len - 1u]))
		len--;
	return fzn_b32_read(FZN_GROUP_CODE_TEXT_PREFIX, text, len, bytes, sizeof(bytes), &n) && fzn_group_code_decode(bytes, n, out);
}

/* ---- the ask ----------------------------------------------------------------- */

static size_t ask_encode(const fzn_group_ask_t *a, uint8_t *out, size_t cap)
{
	static uint8_t card[FZN_CONTACT_CARD_MAX];
	uint32_t wrote = 0;
	const size_t n = card_bytes(&a->card, card);

	return n && out && cap <= UINT32_MAX
	                       && fzn_group_code_record_fzn_group_ask_build(out, (uint32_t)cap, 1u, (uint8_t)FZN_OBJECT_GROUP_ASK, a->target,
	                                                                    a->group, a->secret, a->nonce, a->asked_at, a->expires_at, card, (uint32_t)n,
	                                                                    a->sig, &wrote)
	                                  == SITU_OK
	               ? wrote
	               : 0u;
}

int fzn_group_code_kind(const uint8_t *plain, size_t len)
{
	/* AN ASK OF A LATER VERSION is one still, to be said and not passed over in silence. */
	if (!plain || len < 2u || !plain[0] || (plain[0] != 1u && plain[1] != FZN_OBJECT_GROUP_ASK))
		return 0;
	return plain[1] == FZN_OBJECT_GROUP_ASK ? 1 : plain[1] == FZN_OBJECT_GROUP_ANSWER ? 2 : 0;
}

/* SIGNED over all before the signature, which ends the `n` bytes of `out`. */
static size_t ask_signed(fzn_group_ask_t *a, const fzn_sign_ops_t *sign, uint8_t *out, size_t n)
{
	if (!n || !sign->sign(sign->ctx, a->sig, out, n - FZN_SIG_LEN))
		return 0;
	memcpy(out + n - FZN_SIG_LEN, a->sig, FZN_SIG_LEN);
	return n;
}

size_t fzn_group_ask_make(fzn_group_ask_t *a, const fzn_sign_ops_t *sign, uint8_t *out, size_t cap)
{
	if (!a || !sign || !sign->sign)
		return 0;
	memset(a->sig, 0, sizeof(a->sig));
	return ask_signed(a, sign, out, ask_encode(a, out, cap));
}

size_t fzn_group_ask_make_first(fzn_group_ask_t *a, const fzn_sign_ops_t *sign, uint8_t *out, size_t cap)
{
	static uint8_t card[FZN_CONTACT_CARD_MAX];
	uint32_t wrote = 0;
	size_t n;

	if (!a || !sign || !sign->sign || !out || cap > UINT32_MAX || !(n = card_bytes(&a->card, card)))
		return 0;
	memset(a->sig, 0, sizeof(a->sig));
	a->expires_at = a->asked_at + FZN_GROUP_ASK_FIRST_LIFE;
	if (fzn_group_code_record_fzn_group_ask_first_build(out, (uint32_t)cap, 1u, (uint8_t)FZN_OBJECT_GROUP_ASK, a->target, a->group,
	                                                    a->secret, a->nonce, a->expires_at, card, (uint32_t)n, a->sig, &wrote)
	    != SITU_OK)
		return 0;
	return ask_signed(a, sign, out, wrote);
}

int fzn_group_ask_unknown(const uint8_t *plain, size_t len)
{
	uint32_t need = 0;

	return plain && len >= 2u && len <= UINT32_MAX && plain[1] == FZN_OBJECT_GROUP_ASK
	       && (plain[0] != 1u
	           || ((fzn_group_code_record_fzn_group_ask_required(plain, (uint32_t)len, &need) != SITU_OK || need != len)
	               && (fzn_group_code_record_fzn_group_ask_first_required(plain, (uint32_t)len, &need) != SITU_OK || need != len)));
}

/* THE FIELDS of either layout, and where its card is: 0 for neither. Its length tells which. */
static int ask_fields(const uint8_t *bytes, size_t len, fzn_group_ask_t *out, const uint8_t **card, size_t *card_len)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_code_record_fzn_group_ask_required(bytes, (uint32_t)len, &need) == SITU_OK && need == len
	    && fzn_group_code_record_fzn_group_ask_view(&m, 0u, (uint32_t)len, &v) == SITU_OK
	    && fzn_group_code_record_fzn_group_ask_validate(v) == SITU_OK) {
		memcpy(out->target, fzn_group_code_record_fzn_group_ask_target_ptr(v), FZN_PUBKEY_LEN);
		memcpy(out->group, fzn_group_code_record_fzn_group_ask_group_ptr(v), FZN_GROUP_ID_LEN);
		memcpy(out->secret, fzn_group_code_record_fzn_group_ask_secret_ptr(v), FZN_GROUP_CODE_SECRET_LEN);
		memcpy(out->nonce, fzn_group_code_record_fzn_group_ask_nonce_ptr(v), FZN_GROUP_CODE_NONCE_LEN);
		out->asked_at = fzn_group_code_record_fzn_group_ask_asked_at_get(v);
		out->expires_at = fzn_group_code_record_fzn_group_ask_expires_at_get(v);
		memcpy(out->sig, fzn_group_code_record_fzn_group_ask_sig_ptr(v), FZN_SIG_LEN);
		*card = fzn_group_code_record_fzn_group_ask_card_ptr(v);
		*card_len = fzn_group_code_record_fzn_group_ask_card_len_get(v);
		return 1;
	}
	if (fzn_group_code_record_fzn_group_ask_first_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len
	    || fzn_group_code_record_fzn_group_ask_first_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_group_code_record_fzn_group_ask_first_validate(v) != SITU_OK)
		return 0;
	memcpy(out->target, fzn_group_code_record_fzn_group_ask_first_target_ptr(v), FZN_PUBKEY_LEN);
	memcpy(out->group, fzn_group_code_record_fzn_group_ask_first_group_ptr(v), FZN_GROUP_ID_LEN);
	memcpy(out->secret, fzn_group_code_record_fzn_group_ask_first_secret_ptr(v), FZN_GROUP_CODE_SECRET_LEN);
	memcpy(out->nonce, fzn_group_code_record_fzn_group_ask_first_nonce_ptr(v), FZN_GROUP_CODE_NONCE_LEN);
	out->expires_at = fzn_group_code_record_fzn_group_ask_first_expires_at_get(v);
	out->asked_at = out->expires_at > FZN_GROUP_ASK_FIRST_LIFE ? out->expires_at - FZN_GROUP_ASK_FIRST_LIFE : 0u;
	memcpy(out->sig, fzn_group_code_record_fzn_group_ask_first_sig_ptr(v), FZN_SIG_LEN);
	*card = fzn_group_code_record_fzn_group_ask_first_card_ptr(v);
	*card_len = fzn_group_code_record_fzn_group_ask_first_card_len_get(v);
	return 1;
}

int fzn_group_ask_read(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign, const fzn_cap_id_t *member,
                       const uint8_t self[FZN_PUBKEY_LEN], uint64_t now, fzn_group_ask_t *out)
{
	const uint8_t *card;
	size_t card_len;

	if (!bytes || !sign || !sign->verify || !member || !self || !out || len > FZN_GROUP_ASK_MAX)
		return 0;
	memset(out, 0, sizeof(*out));
	return ask_fields(bytes, len, out, &card, &card_len)
	       && memcmp(out->target, self, FZN_PUBKEY_LEN) == 0 && out->expires_at >= now && out->expires_at - now <= FZN_GROUP_ASK_LIFE_MAX
	       /* A PHONE AT HOME says nowhere that it is reached. */
	       && fzn_contact_card_decode_carried(card, card_len, &out->card) == FZN_CONTACT_CARD_OK
	       /* THE CARD BEFORE THE ASK'S OWN SIGNATURE: it says whose that is. */
	       && fzn_contact_card_verify_worded(&out->card, sign, member, now) == FZN_CONTACT_CARD_OK
	       && sign->verify(sign->ctx, fzn_contact_device_key(&out->card.host), bytes, len - FZN_SIG_LEN, out->sig);
}

/* ---- the answer -------------------------------------------------------------- */

/* Printable ASCII, so that what another device says is shown as it is. */
static int why_whole(const uint8_t *why, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++)
		if (why[i] < 0x20u || why[i] > 0x7eu)
			return 0;
	return len <= FZN_GROUP_ANSWER_WHY_MAX;
}

size_t fzn_group_answer_make(const fzn_group_ask_t *a, const char *why, const fzn_sign_ops_t *sign, uint8_t *out, size_t cap)
{
	uint8_t sig[FZN_SIG_LEN] = { 0 };
	const size_t len = why ? strlen(why) : 0u;
	uint32_t n = 0;

	if (!a || !sign || !sign->sign || !out || cap > UINT32_MAX || !why_whole((const uint8_t *)why, len)
	    || fzn_group_code_record_fzn_group_answer_build(out, (uint32_t)cap, 1u, (uint8_t)FZN_OBJECT_GROUP_ANSWER,
	                                                    fzn_contact_device_key(&a->card.host), a->group, a->nonce,
	                                                    len ? FZN_GROUP_CODE_RECORD_GROUP_VERDICT_REFUSED
	                                                        : FZN_GROUP_CODE_RECORD_GROUP_VERDICT_IN,
	                                                    (const uint8_t *)why, (uint32_t)len, sig, &n)
	               != SITU_OK
	    || !sign->sign(sign->ctx, sig, out, n - FZN_SIG_LEN))
		return 0;
	memcpy(out + n - FZN_SIG_LEN, sig, FZN_SIG_LEN);
	return n;
}

int fzn_group_answer_read(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign, const uint8_t host[FZN_PUBKEY_LEN],
                          const uint8_t self[FZN_PUBKEY_LEN], const uint8_t group[FZN_GROUP_ID_LEN],
                          const uint8_t nonce[FZN_GROUP_CODE_NONCE_LEN], char why[FZN_GROUP_ANSWER_WHY_MAX + 1u])
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0, n;
	int refused;

	if (!bytes || !sign || !sign->verify || !host || !self || !group || !nonce || !why || len > FZN_GROUP_ANSWER_MAX
	    || fzn_group_code_record_fzn_group_answer_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_code_record_fzn_group_answer_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_group_code_record_fzn_group_answer_validate(v) != SITU_OK
	    || memcmp(fzn_group_code_record_fzn_group_answer_target_ptr(v), self, FZN_PUBKEY_LEN) != 0
	    || memcmp(fzn_group_code_record_fzn_group_answer_group_ptr(v), group, FZN_GROUP_ID_LEN) != 0
	    || memcmp(fzn_group_code_record_fzn_group_answer_nonce_ptr(v), nonce, FZN_GROUP_CODE_NONCE_LEN) != 0
	    || !sign->verify(sign->ctx, host, bytes, len - FZN_SIG_LEN, fzn_group_code_record_fzn_group_answer_sig_ptr(v)))
		return 0;
	n = fzn_group_code_record_fzn_group_answer_why_len_get(v);
	refused = fzn_group_code_record_fzn_group_answer_verdict_get(v) == FZN_GROUP_CODE_RECORD_GROUP_VERDICT_REFUSED;
	if (!why_whole(fzn_group_code_record_fzn_group_answer_why_ptr(v), n) || refused != (n != 0u))
		return 0;
	memcpy(why, fzn_group_code_record_fzn_group_answer_why_ptr(v), n);
	why[n] = '\0';
	return refused ? 2 : 1;
}

/* ---- the code open here -------------------------------------------------------- */

int fzn_group_code_keep(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN], const fzn_group_code_open_t *o)
{
	uint8_t bytes[64];
	uint32_t n = 0;

	return store && store->save && group && o
	       && fzn_group_code_record_fzn_group_code_row_build(bytes, sizeof(bytes), 1u, o->secret, o->made_at, o->expires_at, o->used,
	                                                               o->removals, &n)
	                  == SITU_OK
	       && store->save(store->ctx, FZN_PERSIST_GROUP_CODE, group, bytes, n);
}

int fzn_group_code_get(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN], fzn_group_code_open_t *out)
{
	uint8_t bytes[64];
	situ_msg_t m;
	situ_view_t v;
	size_t n = 0;

	if (!store || !store->load || !group || !out || !store->load(store->ctx, FZN_PERSIST_GROUP_CODE, group, bytes, sizeof(bytes), &n)
	    || n != FZN_GROUP_CODE_RECORD_FZN_GROUP_CODE_ROW_SIZE_FIXED)
		return 0;
	situ_msg_init(&m, bytes, (uint32_t)n);
	if (fzn_group_code_record_fzn_group_code_row_view(&m, 0u, &v) != SITU_OK
	    || fzn_group_code_record_fzn_group_code_row_validate(v) != SITU_OK)
		return 0;
	memcpy(out->secret, fzn_group_code_record_fzn_group_code_row_secret_ptr(v), FZN_GROUP_CODE_SECRET_LEN);
	out->made_at = fzn_group_code_record_fzn_group_code_row_made_at_get(v);
	out->expires_at = fzn_group_code_record_fzn_group_code_row_expires_at_get(v);
	out->used = fzn_group_code_record_fzn_group_code_row_used_get(v);
	out->removals = fzn_group_code_record_fzn_group_code_row_removals_get(v);
	return 1;
}

int fzn_group_code_end(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN])
{
	return store && store->remove && group && store->remove(store->ctx, FZN_PERSIST_GROUP_CODE, group);
}

const char *fzn_group_code_refuses(const fzn_group_code_open_t *open, const fzn_group_ask_t *a, uint64_t now)
{
	if (!open || !a || !fzn_ct_memeq(open->secret, a->secret, FZN_GROUP_CODE_SECRET_LEN))
		return "this code lets nobody in any more: ask for a new one";
	if (now >= open->expires_at)
		return "this code has run out: ask for a new one";
	return NULL;
}

/* ---- the groups asked to join -------------------------------------------------- */

int fzn_group_join_keep(const fzn_persist_ops_t *store, const fzn_group_join_t *j)
{
	static uint8_t code[FZN_GROUP_CODE_MAX], bytes[FZN_GROUP_JOIN_ROW_MAX];
	uint32_t n = 0;
	size_t code_len;

	if (!store || !store->save || !j || !name_whole(j->self, j->self_len, FZN_CONTACT_CARD_NAME_MAX)
	    || !(code_len = fzn_group_code_encode(&j->code, code, sizeof(code))))
		return 0;
	return fzn_group_code_record_fzn_group_join_row_build(bytes, sizeof(bytes), 1u, (fzn_group_code_record_group_join_state_t)j->state,
	                                                      j->asked_at, j->until, j->nonce, (const uint8_t *)j->self,
	                                                      (uint32_t)j->self_len, (const uint8_t *)j->why, (uint32_t)strlen(j->why), code,
	                                                      (uint32_t)code_len, &n)
	               == SITU_OK
	       && store->save(store->ctx, FZN_PERSIST_GROUP_JOIN, j->code.group, bytes, n);
}

int fzn_group_join_get(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN], fzn_group_join_t *out)
{
	static uint8_t bytes[FZN_GROUP_JOIN_ROW_MAX];
	situ_msg_t m;
	situ_view_t v;
	size_t n = 0, why;

	if (!store || !store->load || !group || !out || !store->load(store->ctx, FZN_PERSIST_GROUP_JOIN, group, bytes, sizeof(bytes), &n))
		return 0;
	situ_msg_init(&m, bytes, (uint32_t)n);
	memset(out, 0, sizeof(*out));
	if (fzn_group_code_record_fzn_group_join_row_view(&m, 0u, (uint32_t)n, &v) != SITU_OK
	    || fzn_group_code_record_fzn_group_join_row_validate(v) != SITU_OK
	    || !fzn_group_code_decode(fzn_group_code_record_fzn_group_join_row_code_ptr(v),
	                              fzn_group_code_record_fzn_group_join_row_code_len_get(v), &out->code)
	    || !name_read(fzn_group_code_record_fzn_group_join_row_self_ptr(v), fzn_group_code_record_fzn_group_join_row_self_len_get(v),
	                  out->self, FZN_CONTACT_CARD_NAME_MAX, &out->self_len))
		return 0;
	out->state = (fzn_group_join_state_t)fzn_group_code_record_fzn_group_join_row_state_get(v);
	out->asked_at = fzn_group_code_record_fzn_group_join_row_asked_at_get(v);
	out->until = fzn_group_code_record_fzn_group_join_row_until_get(v);
	memcpy(out->nonce, fzn_group_code_record_fzn_group_join_row_nonce_ptr(v), FZN_GROUP_CODE_NONCE_LEN);
	why = fzn_group_code_record_fzn_group_join_row_why_len_get(v);
	memcpy(out->why, fzn_group_code_record_fzn_group_join_row_why_ptr(v), why);
	out->why[why] = '\0';
	return 1;
}

int fzn_group_join_drop(const fzn_persist_ops_t *store, const uint8_t group[FZN_GROUP_ID_LEN])
{
	return store && store->remove && group && store->remove(store->ctx, FZN_PERSIST_GROUP_JOIN, group);
}

struct each {
	const fzn_persist_ops_t *store;
	int (*fn)(void *ctx, const fzn_group_join_t *j);
	void *ctx;
};

static int each_row(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	const struct each *e = arg;
	static fzn_group_join_t j;

	return fzn_group_join_get(e->store, subject, &j) ? e->fn(e->ctx, &j) : 1;
}

int fzn_group_join_each(const fzn_persist_ops_t *store, int (*fn)(void *ctx, const fzn_group_join_t *j), void *ctx)
{
	struct each e;

	if (!store || !fn)
		return 0;
	e.store = store;
	e.fn = fn;
	e.ctx = ctx;
	return fzn_persist_each(store, FZN_PERSIST_GROUP_JOIN, each_row, &e);
}
