/* A round's first questions in one message: project.md sec 2174, and the
 * header. */
#include "opening.h"

#include <stdlib.h>
#include <string.h>

#include "../wire/bytes.h"
#include "../wire/generated/opening_wire.h"
#include "../wire/generated/opening_wire_build.h"

_Static_assert(FZN_OPENING_QUERY == (unsigned)FZN_OPENING_WIRE_FZN_OPENING_TYPE_QUERY
                       && FZN_OPENING_ANSWER == (unsigned)FZN_OPENING_WIRE_FZN_OPENING_TYPE_ANSWER,
               "opening: the types are the schema's");

static int is(const uint8_t *m, size_t len, uint8_t type)
{
	return m && len >= FZN_OPENING_HEAD_LEN && len <= UINT32_MAX && m[0] == (uint8_t)FZN_CMD_OPENING && m[1] == type;
}

static uint8_t *copied(const uint8_t *bytes, size_t len)
{
	uint8_t *at = malloc(len ? len : 1u);

	if (at && len)
		memcpy(at, bytes, len);
	return at;
}

int fzn_opening_ask(fzn_opening_t *o, const uint8_t *request, size_t request_len, const uint8_t *expected,
                    size_t expected_len)
{
	struct fzn_opening_one *a;

	if (!o || o->n == FZN_OPENING_ASKS_MAX || !request || request_len < 2u || request_len > FZN_OPENING_REQUEST_MAX)
		return 0;
	a = &o->asks[o->n];
	memset(a, 0, sizeof(*a));
	if (!(a->request = copied(request, request_len)))
		return 0;
	a->request_len = request_len;
	/* NO MEMORY FOR THE GUESS is no guess: the answer comes whole. */
	if (expected && expected_len && (a->answer = copied(expected, expected_len)))
		a->answer_len = expected_len;
	o->n++;
	return 1;
}

size_t fzn_opening_query(const fzn_opening_t *o, const fzn_hash_ops_t *hash, uint8_t *out, size_t cap)
{
	size_t i, at = FZN_OPENING_HEAD_LEN;

	if (!o || !o->n || !hash || !hash->hash || !out)
		return 0;
	for (i = 0; i < o->n; i++) {
		const struct fzn_opening_one *a = &o->asks[i];

		if (at > cap || cap - at < FZN_OPENING_ASK_HEAD_LEN + a->request_len)
			return 0;
		memset(out + at, 0, FZN_OPENING_EXPECT_LEN);
		if (a->answer && !hash->hash(hash->ctx, out + at, FZN_OPENING_EXPECT_LEN, a->answer, a->answer_len))
			return 0;
		fzn_put_be16(out + at + FZN_OPENING_EXPECT_LEN, (uint16_t)a->request_len);
		memcpy(out + at + FZN_OPENING_ASK_HEAD_LEN, a->request, a->request_len);
		at += FZN_OPENING_ASK_HEAD_LEN + a->request_len;
	}
	out[0] = (uint8_t)FZN_CMD_OPENING;
	out[1] = (uint8_t)FZN_OPENING_QUERY;
	out[2] = (uint8_t)o->n;
	return at;
}

int fzn_opening_take(fzn_opening_t *o, const uint8_t *reply, size_t reply_len)
{
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v, e;
	size_t i;

	if (!o)
		return 0;
	for (i = 0; i < o->n; i++)
		o->asks[i].known = 0;
	o->same = o->differed = o->alone = 0;
	if (!is(reply, reply_len, (uint8_t)FZN_OPENING_ANSWER)
	    || fzn_opening_wire_fzn_opening_answer_required(reply, (uint32_t)reply_len, &need) != SITU_OK || need != reply_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_opening_wire_fzn_opening_answer_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_opening_wire_fzn_opening_answer_validate(v) != SITU_OK || reply[2] != o->n)
		return 0;
	for (i = 0; i < o->n; i++) {
		struct fzn_opening_one *a = &o->asks[i];
		fzn_opening_wire_fzn_opening_how_t how;
		uint32_t len;
		uint8_t *came;

		if (fzn_opening_wire_fzn_opening_answer_said_at(v, (uint32_t)i, &e) != SITU_OK)
			break;
		how = fzn_opening_wire_fzn_opening_said_how_get(e);
		len = fzn_opening_wire_fzn_opening_said_len_get(e);
		if (how == FZN_OPENING_WIRE_FZN_OPENING_HOW_SAME && a->answer) {
			a->known = 1;
			o->same++;
		} else if (how == FZN_OPENING_WIRE_FZN_OPENING_HOW_DIFFERS && len
		           && (came = copied(fzn_opening_wire_fzn_opening_said_bytes_ptr(e), len))) {
			free(a->answer);
			a->answer = came;
			a->answer_len = len;
			a->known = 1;
			o->differed++;
		} else {
			o->alone++;
		}
	}
	return 1;
}

int fzn_opening_known(fzn_opening_t *o, const uint8_t *request, size_t request_len, const uint8_t **answer,
                      size_t *answer_len)
{
	size_t i;

	if (!o || !request || !answer || !answer_len)
		return 0;
	for (i = 0; i < o->n; i++) {
		struct fzn_opening_one *a = &o->asks[i];

		if (!a->known || a->request_len != request_len || memcmp(a->request, request, request_len) != 0)
			continue;
		a->known = 0;
		*answer = a->answer;
		*answer_len = a->answer_len;
		return 1;
	}
	return 0;
}

void fzn_opening_forget(fzn_opening_t *o)
{
	size_t i;

	for (i = 0; o && i < o->n; i++)
		o->asks[i].known = 0;
}

void fzn_opening_end(fzn_opening_t *o)
{
	size_t i;

	if (!o)
		return;
	for (i = 0; i < o->n; i++) {
		free(o->asks[i].request);
		free(o->asks[i].answer);
	}
	memset(o, 0, sizeof(*o));
}

size_t fzn_opening_answer(const uint8_t *request, size_t request_len, const fzn_hash_ops_t *hash,
                          fzn_opening_serve_t serve, void *ctx, uint8_t *reply, size_t reply_cap)
{
	static const uint8_t none[FZN_OPENING_EXPECT_LEN];
	size_t i, n, at = FZN_OPENING_HEAD_LEN;
	uint32_t need = 0;
	situ_msg_t m;
	situ_view_t v, e;

	if (!is(request, request_len, (uint8_t)FZN_OPENING_QUERY) || !hash || !hash->hash || !serve || !reply
	    || fzn_opening_wire_fzn_opening_query_required(request, (uint32_t)request_len, &need) != SITU_OK
	    || need != request_len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_opening_wire_fzn_opening_query_view(&m, 0u, (uint32_t)request_len, &v) != SITU_OK
	    || fzn_opening_wire_fzn_opening_query_validate(v) != SITU_OK)
		return 0;
	n = request[2];
	/* ROOM TO SAY OF EACH that it is to be asked alone, whatever the rest take. */
	if (reply_cap < at + n * FZN_OPENING_SAID_HEAD_LEN)
		return 0;
	for (i = 0; i < n; i++) {
		const size_t rest = (n - i - 1u) * FZN_OPENING_SAID_HEAD_LEN;
		const size_t room = reply_cap - at - FZN_OPENING_SAID_HEAD_LEN - rest;
		fzn_opening_wire_fzn_opening_how_t how = FZN_OPENING_WIRE_FZN_OPENING_HOW_ALONE;
		const uint8_t *asked, *expect;
		uint8_t digest[FZN_OPENING_EXPECT_LEN];
		size_t len = 0;

		if (fzn_opening_wire_fzn_opening_query_asks_at(v, (uint32_t)i, &e) != SITU_OK)
			return 0;
		asked = fzn_opening_wire_fzn_opening_ask_request_ptr(e);
		expect = fzn_opening_wire_fzn_opening_ask_expect_ptr(e);
		if (asked[0] != (uint8_t)FZN_CMD_OPENING)
			len = serve(ctx, asked, fzn_opening_wire_fzn_opening_ask_len_get(e),
			            reply + at + FZN_OPENING_SAID_HEAD_LEN, room);
		if (len > room)
			len = 0;
		if (len) {
			how = FZN_OPENING_WIRE_FZN_OPENING_HOW_DIFFERS;
			if (memcmp(expect, none, sizeof(none)) != 0
			    && hash->hash(hash->ctx, digest, sizeof(digest), reply + at + FZN_OPENING_SAID_HEAD_LEN, len)
			    && memcmp(digest, expect, sizeof(digest)) == 0) {
				how = FZN_OPENING_WIRE_FZN_OPENING_HOW_SAME;
				len = 0;
			}
		}
		reply[at] = (uint8_t)how;
		fzn_put_be32(reply + at + 1u, (uint32_t)len);
		at += FZN_OPENING_SAID_HEAD_LEN + len;
	}
	reply[0] = (uint8_t)FZN_CMD_OPENING;
	reply[1] = (uint8_t)FZN_OPENING_ANSWER;
	reply[2] = (uint8_t)n;
	return at;
}
