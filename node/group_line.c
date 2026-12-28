/* A group line in transit: project.md sec 628, and the header. */
#include "group_line.h"

#include <stdlib.h>
#include <string.h>

#include "types.h"
#include "../wire/bytes.h"
#include "../wire/cmd.h"
#include "../wire/generated/group_line_wire.h"
#include "../wire/generated/group_line_wire_build.h"

const char *fzn_group_line_err_str(fzn_group_line_err_t err)
{
	switch (err) {
	case FZN_GROUP_LINE_OK:
		return "ok";
	case FZN_GROUP_LINE_ERR_MALFORMED:
		return "malformed";
	case FZN_GROUP_LINE_ERR_SHAPE:
		return "not a group line";
	case FZN_GROUP_LINE_ERR_OPEN:
		return "not sealed under this secret, or altered";
	case FZN_GROUP_LINE_ERR_STRANGER:
		return "its sender or host is not the group's";
	case FZN_GROUP_LINE_ERR_OPS:
		return "the hash, the AEAD or the randomness refused";
	}
	return "unknown";
}

/* ONE KEY PER HOST PER EPOCH. */
static int line_key(const fzn_hash_ops_t *hash, const uint8_t *secret, const uint8_t *host,
                    uint8_t key[FZN_AEAD_KEY_LEN])
{
	static const char label[] = "fuzznet group line";
	uint8_t in[sizeof(label) - 1u + FZN_GROUP_SECRET_LEN + FZN_PUBKEY_LEN];
	int ok;

	memcpy(in, label, sizeof(label) - 1u);
	memcpy(in + sizeof(label) - 1u, secret, FZN_GROUP_SECRET_LEN);
	memcpy(in + sizeof(label) - 1u + FZN_GROUP_SECRET_LEN, host, FZN_PUBKEY_LEN);
	ok = hash->hash(hash->ctx, key, FZN_AEAD_KEY_LEN, in, sizeof(in));
	memset(in, 0, sizeof(in));
	return ok;
}

fzn_group_line_err_t fzn_group_line_seal(const fzn_group_line_t *line,
                                         const uint8_t secret[FZN_GROUP_SECRET_LEN],
                                         const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                         const fzn_random_ops_t *rng, uint8_t *out, size_t cap,
                                         size_t *len)
{
	static const uint8_t no_tag[FZN_AEAD_TAG_LEN];
	uint8_t key[FZN_AEAD_KEY_LEN], nonce[FZN_AEAD_NONCE_LEN];
	uint8_t *text;
	uint32_t wrote = 0;
	int ok;

	if (!line || !secret || !hash || !hash->hash || !aead || !aead->seal || !rng || !rng->fill
	    || !out || !len || line->text_len > FZN_GROUP_LINE_TEXT_MAX || cap > UINT32_MAX)
		return FZN_GROUP_LINE_ERR_MALFORMED;
	if (!rng->fill(rng->ctx, nonce, FZN_AEAD_NONCE_LEN))
		return FZN_GROUP_LINE_ERR_OPS;
	/* THE LINE AS THE SCHEMA LAYS IT OUT (sec 1326), its text in the clear
	 * and its tag empty; then the text sealed in place, the head -- every
	 * byte before the nonce -- its associated data. */
	if (fzn_group_line_wire_fzn_group_line_build(out, (uint32_t)cap, FZN_GROUP_LINE_VERSION, line->group,
	                                             line->epoch, line->sender, line->host, line->id, line->stime,
	                                             nonce, (const uint8_t *)line->text, (uint32_t)line->text_len,
	                                             no_tag, &wrote)
	    != SITU_OK)
		return FZN_GROUP_LINE_ERR_MALFORMED;
	text = out + FZN_GROUP_LINE_HEAD_LEN + FZN_AEAD_NONCE_LEN + 2u;
	if (!line_key(hash, secret, line->host, key))
		return FZN_GROUP_LINE_ERR_OPS;
	ok = aead->seal(aead->ctx, key, out + FZN_GROUP_LINE_HEAD_LEN, out, FZN_GROUP_LINE_HEAD_LEN, text,
	                line->text_len, text + line->text_len);
	memset(key, 0, sizeof(key));
	if (!ok)
		return FZN_GROUP_LINE_ERR_OPS;
	*len = wrote;
	return FZN_GROUP_LINE_OK;
}

/* WHAT IS SIGNED: the label, and every byte of the word before its signature. */
static const char LAST_LABEL[] = "fuzznet group last";
#define LAST_SIGNED (sizeof(LAST_LABEL) + FZN_GROUP_LAST_LEN - FZN_SIG_LEN)

static void last_signed(const uint8_t *bytes, uint8_t out[LAST_SIGNED])
{
	memcpy(out, LAST_LABEL, sizeof(LAST_LABEL));
	memcpy(out + sizeof(LAST_LABEL), bytes, FZN_GROUP_LAST_LEN - FZN_SIG_LEN);
}

int fzn_group_last_sign(const fzn_group_last_t *said, const fzn_sign_ops_t *sign, uint8_t out[FZN_GROUP_LAST_LEN])
{
	static const uint8_t unsigned_yet[FZN_SIG_LEN];
	uint8_t over[LAST_SIGNED];
	uint32_t wrote = 0;

	if (!said || !sign || !sign->sign || !out
	    || fzn_group_line_wire_fzn_group_last_build(out, FZN_GROUP_LAST_LEN, FZN_GROUP_LAST_VERSION, said->group,
	                                                said->host, said->last, said->at, unsigned_yet, &wrote)
	               != SITU_OK
	    || wrote != FZN_GROUP_LAST_LEN)
		return 0;
	last_signed(out, over);
	return sign->sign(sign->ctx, out + FZN_GROUP_LAST_LEN - FZN_SIG_LEN, over, sizeof(over)) != 0;
}

int fzn_group_last_read(const uint8_t *bytes, size_t len, const fzn_sign_ops_t *sign, fzn_group_last_t *out)
{
	uint8_t over[LAST_SIGNED];
	situ_msg_t m;
	situ_view_t v;

	if (!bytes || !out || len != FZN_GROUP_LAST_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_line_wire_fzn_group_last_view(&m, 0u, &v) != SITU_OK
	    || fzn_group_line_wire_fzn_group_last_validate(v) != SITU_OK)
		return 0;
	memcpy(out->group, fzn_group_line_wire_fzn_group_last_group_ptr(v), FZN_GROUP_ID_LEN);
	memcpy(out->host, fzn_group_line_wire_fzn_group_last_host_ptr(v), FZN_PUBKEY_LEN);
	out->last = fzn_group_line_wire_fzn_group_last_last_get(v);
	out->at = fzn_group_line_wire_fzn_group_last_at_get(v);
	if (!sign)
		return 1;
	last_signed(bytes, over);
	return sign->verify
	       && sign->verify(sign->ctx, out->host, over, sizeof(over), bytes + FZN_GROUP_LAST_LEN - FZN_SIG_LEN);
}

fzn_group_line_err_t fzn_group_line_peek(const uint8_t *bytes, size_t len,
                                         fzn_group_line_t *out)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !out)
		return FZN_GROUP_LINE_ERR_MALFORMED;
	memset(out, 0, sizeof(*out));
	/* READ AS THE SCHEMA SAYS (sec 1326), EXACTLY ITS LENGTH: its version
	 * and its text's bound the generated validate's to check. */
	if (len > UINT32_MAX || fzn_group_line_wire_fzn_group_line_required(bytes, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return FZN_GROUP_LINE_ERR_SHAPE;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_line_wire_fzn_group_line_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_group_line_wire_fzn_group_line_validate(v) != SITU_OK)
		return FZN_GROUP_LINE_ERR_SHAPE;
	memcpy(out->group, fzn_group_line_wire_fzn_group_line_group_ptr(v), FZN_GROUP_ID_LEN);
	out->epoch = fzn_group_line_wire_fzn_group_line_epoch_get(v);
	memcpy(out->sender, fzn_group_line_wire_fzn_group_line_sender_ptr(v), FZN_PUBKEY_LEN);
	memcpy(out->host, fzn_group_line_wire_fzn_group_line_host_ptr(v), FZN_PUBKEY_LEN);
	memcpy(out->id, fzn_group_line_wire_fzn_group_line_id_ptr(v), FZN_GROUP_LINE_ID_LEN);
	out->stime = fzn_group_line_wire_fzn_group_line_stime_get(v);
	return FZN_GROUP_LINE_OK;
}

fzn_group_line_err_t fzn_group_line_open(const uint8_t *bytes, size_t len,
                                         const uint8_t secret[FZN_GROUP_SECRET_LEN],
                                         const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                         fzn_group_line_t *out)
{
	uint8_t key[FZN_AEAD_KEY_LEN];
	const uint8_t *nonce;
	fzn_group_line_err_t err;
	int ok;

	if (!secret || !hash || !hash->hash || !aead || !aead->open)
		return FZN_GROUP_LINE_ERR_MALFORMED;
	err = fzn_group_line_peek(bytes, len, out);
	if (err != FZN_GROUP_LINE_OK)
		return err;
	nonce = bytes + FZN_GROUP_LINE_HEAD_LEN;
	out->text_len = fzn_get_be16(nonce + FZN_AEAD_NONCE_LEN);
	memcpy(out->text, nonce + FZN_AEAD_NONCE_LEN + 2u, out->text_len);
	if (!line_key(hash, secret, out->host, key))
		return FZN_GROUP_LINE_ERR_OPS;
	ok = aead->open(aead->ctx, key, nonce, bytes, FZN_GROUP_LINE_HEAD_LEN, out->text,
	                out->text_len, nonce + FZN_AEAD_NONCE_LEN + 2u + out->text_len);
	memset(key, 0, sizeof(key));
	if (!ok) {
		memset(out->text, 0, out->text_len);
		out->text_len = 0;
		return FZN_GROUP_LINE_ERR_OPEN;
	}
	return FZN_GROUP_LINE_OK;
}

fzn_group_line_err_t fzn_group_line_admit(const fzn_group_t *g, const fzn_group_line_t *line)
{
	const fzn_group_host_t *h;

	if (!g || !line)
		return FZN_GROUP_LINE_ERR_MALFORMED;
	if (memcmp(g->id, line->group, FZN_GROUP_ID_LEN) != 0 || line->epoch == 0u
	    || line->epoch > g->epoch)
		return FZN_GROUP_LINE_ERR_STRANGER;
	if (line->epoch < g->epoch)
		return FZN_GROUP_LINE_OK;
	h = fzn_group_host(g, line->host);
	if (!fzn_group_is_member(g, line->sender) || !h
	    || memcmp(h->owner, line->sender, FZN_PUBKEY_LEN) != 0)
		return FZN_GROUP_LINE_ERR_STRANGER;
	return FZN_GROUP_LINE_OK;
}

/* ---- a group's typing, sec 1796 ---------------------------------------- */

size_t fzn_group_typing_write(const uint8_t group[FZN_GROUP_ID_LEN], const uint8_t *words, size_t n,
                              uint8_t *out, size_t cap)
{
	uint32_t wrote = 0;

	if (!group || (n && !words) || !out || n > FZN_GROUP_TYPING_WORDS_MAX || cap > UINT32_MAX)
		return 0;
	if (fzn_group_line_wire_fzn_group_typing_build(out, (uint32_t)cap, FZN_CMD_GROUPS,
	                                               FZN_SUBCMD_GROUPS_TYPING, group, words,
	                                               (uint32_t)(n * FZN_GROUP_TYPING_WORD_LEN), &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

int fzn_group_typing_read(const uint8_t *bytes, size_t len, uint8_t group[FZN_GROUP_ID_LEN],
                          const uint8_t **words, size_t *n)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !group || !words || !n || len > UINT32_MAX
	    || fzn_group_line_wire_fzn_group_typing_required(bytes, (uint32_t)len, &need) != SITU_OK
	    || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_line_wire_fzn_group_typing_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_group_line_wire_fzn_group_typing_validate(v) != SITU_OK)
		return 0;
	memcpy(group, fzn_group_line_wire_fzn_group_typing_group_ptr(v), FZN_GROUP_ID_LEN);
	*n = fzn_group_line_wire_fzn_group_typing_words_count(v);
	*words = bytes + FZN_GROUP_TYPING_HEAD_LEN;
	return 1;
}

int fzn_group_typing_is_word(const fzn_group_line_t *line)
{
	return line && line->text_len == 1u && line->text[0] <= 1u;
}

void fzn_group_typing_free(fzn_group_typing_table_t *t)
{
	if (!t)
		return;
	free(t->held);
	memset(t, 0, sizeof(*t));
}

/* HELD AND STILL PASSED ON: inside its HEARD_MS. */
static int typing_live(const fzn_group_typing_held_t *h, uint64_t now_ms)
{
	return now_ms < h->heard_ms + FZN_GROUP_TYPING_HEARD_MS;
}

/* WHETHER `sender` IS SHOWN TYPING in `group`: a live word of 1 from any of
 * its hosts. */
static int typing_shown(const fzn_group_typing_table_t *t, const uint8_t *group, const uint8_t *sender,
                        uint64_t now_ms)
{
	size_t i;

	for (i = 0; i < t->n; i++) {
		const fzn_group_typing_held_t *h = &t->held[i];

		if (h->typing && typing_live(h, now_ms) && memcmp(h->group, group, FZN_GROUP_ID_LEN) == 0
		    && memcmp(h->sender, sender, FZN_PUBKEY_LEN) == 0)
			return 1;
	}
	return 0;
}

int fzn_group_typing_take(fzn_group_typing_table_t *t, const fzn_group_line_t *line,
                          const uint8_t *word, uint64_t now_ms, int *changed)
{
	fzn_group_typing_held_t *h = NULL;
	size_t i;
	int was;

	if (changed)
		*changed = 0;
	/* NOR ONE OF A TIME NOT COME YET, sec 2203: the newest is kept, and one said for a
	 * host by somebody else would keep that host's own out. */
	if (!t || !word || !fzn_group_typing_is_word(line) || line->stime + FZN_GROUP_TYPING_OLD_MS < now_ms
	    || line->stime > now_ms + FZN_GROUP_TYPING_OLD_MS)
		return 0;
	for (i = 0; i < t->n; i++)
		if (memcmp(t->held[i].group, line->group, FZN_GROUP_ID_LEN) == 0
		    && memcmp(t->held[i].host, line->host, FZN_PUBKEY_LEN) == 0) {
			/* ONE A HOST, its newest: a word come round again, or one
			 * overtaken, is no news. */
			if (t->held[i].stime >= line->stime)
				return 0;
			h = &t->held[i];
			break;
		}
	was = typing_shown(t, line->group, line->sender, now_ms);
	if (!h) {
		if (t->n == t->cap) {
			size_t cap = t->cap ? 2u * t->cap : 16u;
			fzn_group_typing_held_t *more;

			if (t->cap >= FZN_GROUP_TYPING_HELD_MAX
			    || !(more = realloc(t->held, cap * sizeof(*more))))
				return 0;
			t->held = more;
			t->cap = cap;
		}
		h = &t->held[t->n++];
		memcpy(h->group, line->group, FZN_GROUP_ID_LEN);
		memcpy(h->host, line->host, FZN_PUBKEY_LEN);
	}
	memcpy(h->sender, line->sender, FZN_PUBKEY_LEN);
	h->stime = line->stime;
	h->heard_ms = now_ms;
	h->typing = line->text[0];
	h->lapsed = 0;
	memcpy(h->word, word, FZN_GROUP_TYPING_WORD_LEN);
	if (changed)
		*changed = was != typing_shown(t, line->group, line->sender, now_ms);
	return 1;
}

int fzn_group_typing_drop(fzn_group_typing_table_t *t, const uint8_t group[FZN_GROUP_ID_LEN],
                          const uint8_t sender[FZN_PUBKEY_LEN], uint64_t now_ms)
{
	size_t i;
	int was;

	if (!t || !group || !sender)
		return 0;
	was = typing_shown(t, group, sender, now_ms);
	/* KEPT, so the word coming round again is still not news; no longer
	 * shown, and no longer passed on -- the line says more. */
	for (i = 0; i < t->n; i++)
		if (memcmp(t->held[i].group, group, FZN_GROUP_ID_LEN) == 0
		    && memcmp(t->held[i].sender, sender, FZN_PUBKEY_LEN) == 0 && typing_live(&t->held[i], now_ms)) {
			t->held[i].heard_ms = now_ms > FZN_GROUP_TYPING_HEARD_MS ? now_ms - FZN_GROUP_TYPING_HEARD_MS : 0;
			t->held[i].lapsed = 1;
		}
	return was;
}

void fzn_group_typing_sweep(fzn_group_typing_table_t *t, uint64_t now_ms,
                            void (*told)(void *ctx, const uint8_t *group, const uint8_t *sender),
                            void *ctx)
{
	size_t i = 0;

	if (!t)
		return;
	for (i = 0; i < t->n; i++) {
		fzn_group_typing_held_t *h = &t->held[i];

		if (h->lapsed || typing_live(h, now_ms))
			continue;
		h->lapsed = 1;
		if (h->typing && told && !typing_shown(t, h->group, h->sender, now_ms))
			told(ctx, h->group, h->sender);
	}
	i = 0;
	while (i < t->n) {
		if (now_ms >= t->held[i].heard_ms + FZN_GROUP_TYPING_KEPT_MS)
			t->held[i] = t->held[--t->n];
		else
			i++;
	}
}

size_t fzn_group_typing_words(const fzn_group_typing_table_t *t, const uint8_t group[FZN_GROUP_ID_LEN],
                              const uint8_t *except_host, uint64_t now_ms, uint8_t *out, size_t cap)
{
	size_t i, n = 0;

	if (!t || !group)
		return 0;
	for (i = 0; i < t->n && n < cap; i++) {
		const fzn_group_typing_held_t *h = &t->held[i];

		if (!typing_live(h, now_ms) || memcmp(h->group, group, FZN_GROUP_ID_LEN) != 0
		    || (except_host && memcmp(h->host, except_host, FZN_PUBKEY_LEN) == 0))
			continue;
		if (out)
			memcpy(out + n * FZN_GROUP_TYPING_WORD_LEN, h->word, FZN_GROUP_TYPING_WORD_LEN);
		n++;
	}
	return n;
}

size_t fzn_group_typing_who(const fzn_group_typing_table_t *t, const uint8_t group[FZN_GROUP_ID_LEN],
                            const uint8_t *except_sender, uint64_t now_ms, uint8_t (*out)[FZN_PUBKEY_LEN],
                            size_t cap)
{
	size_t i, k, n = 0;

	if (!t || !group)
		return 0;
	for (i = 0; i < t->n; i++) {
		const fzn_group_typing_held_t *h = &t->held[i];
		int seen = 0;

		if (!h->typing || !typing_live(h, now_ms) || memcmp(h->group, group, FZN_GROUP_ID_LEN) != 0
		    || (except_sender && memcmp(h->sender, except_sender, FZN_PUBKEY_LEN) == 0))
			continue;
		/* ONCE A SENDER, however many of its hosts said it. */
		for (k = 0; k < i && !seen; k++)
			seen = t->held[k].typing && typing_live(&t->held[k], now_ms)
			       && memcmp(t->held[k].group, group, FZN_GROUP_ID_LEN) == 0
			       && memcmp(t->held[k].sender, h->sender, FZN_PUBKEY_LEN) == 0;
		if (seen)
			continue;
		if (out && n < cap)
			memcpy(out[n], h->sender, FZN_PUBKEY_LEN);
		n++;
	}
	return n;
}

size_t fzn_group_typing_groups(const fzn_group_typing_table_t *t, const uint8_t *except_sender,
                               uint64_t now_ms, uint8_t (*out)[FZN_GROUP_ID_LEN], size_t cap)
{
	size_t i, k, n = 0;

	if (!t)
		return 0;
	for (i = 0; i < t->n; i++) {
		const fzn_group_typing_held_t *h = &t->held[i];
		int seen = 0;

		if (!h->typing || !typing_live(h, now_ms)
		    || (except_sender && memcmp(h->sender, except_sender, FZN_PUBKEY_LEN) == 0))
			continue;
		for (k = 0; k < i && !seen; k++)
			seen = t->held[k].typing && typing_live(&t->held[k], now_ms)
			       && memcmp(t->held[k].group, h->group, FZN_GROUP_ID_LEN) == 0
			       && !(except_sender && memcmp(t->held[k].sender, except_sender, FZN_PUBKEY_LEN) == 0);
		if (seen)
			continue;
		if (out && n < cap)
			memcpy(out[n], h->group, FZN_GROUP_ID_LEN);
		n++;
	}
	return n;
}
