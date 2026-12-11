/* Fuzznets of different ages: node/ages.h, sec 1759. */

#include "ages.h"

#include <stdio.h>
#include <string.h>

#include "../hex/hex.h"
#include "../wire/generated/age_wire.h"
#include "../wire/generated/age_wire_build.h"
#include "clocks.h"

_Static_assert(FZN_AGE_NOTICE_LEN == 3u + FZN_AGE_HEAD_LEN, "a notice is three bytes and the head");

/* The first bytes that are no frame's: a box's, a probe's, a notice's. */
#define MARKS_FROM 0xF0u

size_t fzn_age_notice(const uint8_t *frame, size_t len, uint8_t out[FZN_AGE_NOTICE_LEN])
{
	uint32_t wrote = 0;

	if (!frame || !out || len <= FZN_AGE_NOTICE_LEN || frame[0] == 0u || frame[0] >= MARKS_FROM
	    || frame[0] == FZN_WIRE_GENERATION
	    || fzn_age_wire_notice_build(out, FZN_AGE_NOTICE_LEN, FZN_AGE_MARK, 1u, FZN_WIRE_GENERATION, frame,
	                                 &wrote)
	               != SITU_OK)
		return 0;
	return wrote;
}

int fzn_node_ages_use(fzn_node_ages_t *a, fzn_node_age_t *rows, size_t cap)
{
	if (!a || !rows || cap < a->used)
		return 0;
	if (a->used && rows != a->rows)
		memcpy(rows, a->rows, a->used * sizeof(*rows));
	a->rows = rows;
	a->cap = cap;
	return 1;
}

void fzn_node_ages_asked(fzn_node_ages_t *a, const uint8_t host[FZN_PUBKEY_LEN], const uint8_t *frame,
                         size_t len)
{
	if (!a || !host || !frame || len < FZN_AGE_HEAD_LEN)
		return;
	memcpy(a->asked[a->asked_next].head, frame, FZN_AGE_HEAD_LEN);
	memcpy(a->asked[a->asked_next].host, host, FZN_PUBKEY_LEN);
	a->asked[a->asked_next].live = 1;
	a->asked_next = (a->asked_next + 1u) % FZN_AGE_ASKED_MAX;
}

int fzn_node_ages_read(const fzn_node_ages_t *a, const uint8_t *notice, size_t len,
                       uint8_t host[FZN_PUBKEY_LEN], uint8_t *speaks)
{
	uint8_t copy[FZN_AGE_NOTICE_LEN];
	situ_msg_t m;
	situ_view_t v;
	size_t i;

	if (!a || !notice || !host || !speaks || len != FZN_AGE_NOTICE_LEN)
		return 0;
	memcpy(copy, notice, len);
	situ_msg_init(&m, copy, (uint32_t)len);
	if (fzn_age_wire_notice_view(&m, 0u, &v) != SITU_OK || fzn_age_wire_notice_validate(v) != SITU_OK
	    || fzn_age_wire_notice_speaks_get(v) == FZN_WIRE_GENERATION)
		return 0;
	for (i = 0; i < FZN_AGE_ASKED_MAX; i++)
		if (a->asked[i].live
		    && !memcmp(a->asked[i].head, fzn_age_wire_notice_head_ptr(v), FZN_AGE_HEAD_LEN)) {
			memcpy(host, a->asked[i].host, FZN_PUBKEY_LEN);
			*speaks = fzn_age_wire_notice_speaks_get(v);
			return 1;
		}
	return 0;
}

static void forget_old(fzn_node_ages_t *a, uint64_t now)
{
	size_t i = 0;

	while (i < a->used) {
		if (now > a->rows[i].at && now - a->rows[i].at > FZN_NODE_CLOCKS_KEEP_S)
			a->rows[i] = a->rows[--a->used];
		else
			i++;
	}
}

fzn_node_ages_err_t fzn_node_ages_note(fzn_node_ages_t *a, const uint8_t host[FZN_PUBKEY_LEN],
                                       uint8_t speaks, uint64_t now)
{
	size_t i;

	if (!a || !host || speaks == FZN_WIRE_GENERATION)
		return FZN_NODE_AGES_MALFORMED;
	forget_old(a, now);
	for (i = 0; i < a->used; i++)
		if (!memcmp(a->rows[i].peer, host, FZN_PUBKEY_LEN)) {
			const int same = a->rows[i].speaks == speaks;

			a->rows[i].speaks = speaks;
			a->rows[i].at = now;
			return same ? FZN_NODE_AGES_OK : FZN_NODE_AGES_NEW;
		}
	if (a->used >= a->cap)
		return FZN_NODE_AGES_ROOM;
	memcpy(a->rows[a->used].peer, host, FZN_PUBKEY_LEN);
	a->rows[a->used].speaks = speaks;
	a->rows[a->used++].at = now;
	return FZN_NODE_AGES_NEW;
}

int fzn_node_ages_answered(fzn_node_ages_t *a, const uint8_t host[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; a && host && i < a->used; i++)
		if (!memcmp(a->rows[i].peer, host, FZN_PUBKEY_LEN)) {
			a->rows[i] = a->rows[--a->used];
			return 1;
		}
	return 0;
}

/* `n` digits and nothing else. */
static int from_of(const uint8_t *w, size_t n, size_t *out)
{
	size_t v = 0, i;

	if (!n || n > 9u)
		return 0;
	for (i = 0; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		v = v * 10u + (size_t)(w[i] - '0');
	}
	*out = v;
	return 1;
}

#define REPLY(words) ((size_t)snprintf(reply, cap, "%s", words))

size_t fzn_node_ages_local(fzn_node_ages_t *a, fzn_origin_t origin, const fzn_request_t *request,
                           uint64_t now, char *reply, size_t cap)
{
	static const char WORD[] = "version";
	const size_t word = sizeof(WORD) - 1u;
	const uint8_t *at = request ? request->arg : NULL;
	const size_t len = request ? request->arg_len : 0u;
	size_t from = 0, i, k, out;

	if (!at || !reply || cap < 2u || request->parsed != FZN_VERB_LIST || len < word
	    || memcmp(at, WORD, word) != 0 || (len > word && at[word] != ' '))
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return REPLY("denied what other hosts speak is this node's own user's\n");
	if (len > word && !from_of(at + word + 1u, len - word - 1u, &from))
		return REPLY("malformed list version [FROM]\n");
	if (!a)
		return REPLY("error this node keeps no versions\n");
	forget_old(a, now);
	if (from > a->used)
		from = a->used;
	out = (size_t)snprintf(reply, cap, "ok %u %zu %zu", FZN_WIRE_GENERATION, a->used, from);
	for (i = from; i < a->used; i++) {
		char row[2u * FZN_PUBKEY_LEN + 32u];
		int m;

		for (k = 0; k < FZN_PUBKEY_LEN; k++)
			fzn_hex_byte(a->rows[i].peer[k], row + 2u * k);
		m = snprintf(row + 2u * FZN_PUBKEY_LEN, sizeof(row) - 2u * FZN_PUBKEY_LEN, ",%u,%llu",
		             (unsigned)a->rows[i].speaks, (unsigned long long)a->rows[i].at);
		if (m < 0 || out + 1u + 2u * FZN_PUBKEY_LEN + (size_t)m + 1u >= cap)
			break;
		out += (size_t)snprintf(reply + out, cap - out, " %s", row);
	}
	return out + (size_t)snprintf(reply + out, cap - out, "\n");
}
