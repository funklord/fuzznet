/* Another's stream followed past a fork: node/fork_follow.h, sec 1780. */
#include "fork_follow.h"

#include "../record/exchange.h"
#include "../wire/bytes.h"
#include "../wire/generated/exchange_wire_build.h"

#include <stdlib.h>
#include <string.h>

enum { FIND = 1, READ = 2, OVER = 3 };

const char *fzn_fork_follow_result_str(fzn_fork_follow_result_t r)
{
	switch (r) {
	case FZN_FORK_FOLLOWED:
		return "followed";
	case FZN_FORK_FOLLOW_KEPT:
		return "kept";
	case FZN_FORK_FOLLOW_UNKNOWN:
		return "not known";
	case FZN_FORK_TEACHES:
		return "teaches";
	case FZN_FORK_FOLLOW_BELOW:
		return "parted below what is held";
	case FZN_FORK_FOLLOW_NONE:
		return "not over";
	}
	return "unknown";
}

int fzn_fork_learn_mends(fzn_fork_follow_result_t r)
{
	return r != FZN_FORK_FOLLOW_KEPT && r != FZN_FORK_FOLLOW_BELOW;
}

static void ask(fzn_fork_follow_t *f, uint64_t from, uint64_t max, uint8_t *request, size_t *len)
{
	uint32_t wrote = 0;

	(void)fzn_exchange_wire_fzn_exchange_records_query_build(
	        request, FZN_EXCHANGE_RECORDS_QUERY_LEN, (uint8_t)FZN_CMD_EXCHANGE,
	        FZN_EXCHANGE_WIRE_FZN_EXCHANGE_TYPE_RECORDS_QUERY, f->issuer, f->stream, from,
	        (uint16_t)(max > f->window ? f->window : max), &wrote);
	*len = FZN_EXCHANGE_RECORDS_QUERY_LEN;
	f->asks++;
}

static int over(fzn_fork_follow_t *f, fzn_fork_follow_result_t r)
{
	f->phase = OVER;
	f->result = r;
	return 0;
}

/* THIS HOST'S RECORD at `seq`, its id into `id`, and the record in `buf`. */
static int own(fzn_fork_follow_t *f, uint64_t seq, uint8_t *buf, size_t cap, fzn_record_t *rec,
               uint8_t id[FZN_RECORD_ID_LEN])
{
	return fzn_record_store_get(&f->nj->store, f->issuer, f->stream, seq, buf, cap, rec) == FZN_RECORD_STORE_OK
	       && fzn_record_id(*rec, f->nj->hash, id);
}

/* WHAT A RECORD SAYS, whatever its number and its place: its kind, its
 * subject and its body, hashed. */
static int act_of(fzn_fork_follow_t *f, fzn_record_t rec, uint8_t out[FZN_FORK_FOLLOW_ACT_LEN])
{
	static uint8_t room[4u + FZN_SUBJECT_LEN + FZN_RECORD_MAX_LEN];
	const size_t body = fzn_record_body_len(rec);

	if (body > FZN_RECORD_MAX_LEN)
		return 0;
	fzn_put_be32(room, fzn_record_kind(rec));
	memcpy(room + 4u, fzn_record_subject(rec), FZN_SUBJECT_LEN);
	memcpy(room + 4u + FZN_SUBJECT_LEN, fzn_record_body(rec), body);
	return f->nj->hash->hash(f->nj->hash->ctx, out, FZN_FORK_FOLLOW_ACT_LEN, room, 4u + FZN_SUBJECT_LEN + body);
}

static int act_cmp(const void *a, const void *b) { return memcmp(a, b, FZN_FORK_FOLLOW_ACT_LEN); }

static int start(fzn_fork_follow_t *f, fzn_node_journal_t *nj, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                 uint16_t window, int forked, uint8_t *request, size_t cap, size_t *request_len)
{
	const fzn_journal_entry_t *e = NULL;
	uint64_t lo;
	size_t i;

	if (!nj || !nj->hash || !nj->sign || !issuer || !request || !request_len || cap < FZN_EXCHANGE_RECORDS_QUERY_LEN
	    || !window)
		return 0;
	f->nj = nj;
	memcpy(f->issuer, issuer, FZN_PUBKEY_LEN);
	f->stream = stream;
	f->window = window;
	for (i = 0; i < nj->journal.used; i++)
		if (nj->journal.entries[i].stream == stream
		    && memcmp(nj->journal.entries[i].issuer, issuer, FZN_PUBKEY_LEN) == 0)
			e = &nj->journal.entries[i];
	if (!e || (forked && !e->forked) || !e->received)
		return 0;
	f->held = e->received;
	f->base = fzn_node_journal_base(nj, issuer, stream);
	lo = f->base ? f->base : 1u;
	if (f->held < lo)
		return 0;
	f->phase = FIND;
	f->top = f->held;
	f->from = f->top - lo + 1u > window ? f->top - window + 1u : lo;
	ask(f, f->from, f->top - f->from + 1u, request, request_len);
	return 1;
}

int fzn_fork_follow_begin(fzn_fork_follow_t *f, fzn_node_journal_t *nj, const uint8_t issuer[FZN_PUBKEY_LEN],
                          uint32_t stream, uint16_t window, const uint8_t self[FZN_PUBKEY_LEN],
                          uint8_t *request, size_t cap, size_t *request_len)
{
	if (!f)
		return 0;
	memset(f, 0, sizeof(*f));
	if (!issuer || (self && memcmp(issuer, self, FZN_PUBKEY_LEN) == 0))
		return 0;
	return start(f, nj, issuer, stream, window, 1, request, cap, request_len);
}

int fzn_fork_learn_begin(fzn_fork_follow_t *f, fzn_node_journal_t *nj, const uint8_t self[FZN_PUBKEY_LEN],
                         uint32_t stream, uint16_t window, uint8_t *request, size_t cap, size_t *request_len)
{
	if (!f)
		return 0;
	memset(f, 0, sizeof(*f));
	f->learn = 1;
	return start(f, nj, self, stream, window, 0, request, cap, request_len);
}

/* EACH RECORD OF A REPLY, opened and held to the stream: `seq` the one
 * expected first. -1 for a reply of another shape. */
static long records(const uint8_t *reply, size_t reply_len)
{
	if (!reply || reply_len < FZN_EXCHANGE_RECORDS_HEAD_LEN || reply[0] != (uint8_t)FZN_CMD_EXCHANGE
	    || reply[1] != (uint8_t)FZN_EXCHANGE_RECORDS)
		return -1;
	return (long)fzn_get_be16(reply + 2);
}

static int next_record(fzn_fork_follow_t *f, const uint8_t *reply, size_t reply_len, size_t *at, uint64_t seq,
                       fzn_record_t *rec, uint8_t id[FZN_RECORD_ID_LEN])
{
	size_t len;

	if (reply_len - *at < 2u)
		return 0;
	len = fzn_get_be16(reply + *at);
	if (reply_len - *at - 2u < len)
		return 0;
	if (fzn_record_open(reply + *at + 2u, len, rec) != FZN_RECORD_OK
	    || memcmp(fzn_record_issuer(*rec), f->issuer, FZN_PUBKEY_LEN) != 0 || fzn_record_stream(*rec) != f->stream
	    || fzn_record_seq(*rec) != seq || fzn_record_verify(*rec, f->nj->sign) != FZN_RECORD_OK
	    || !fzn_record_id(*rec, f->nj->hash, id))
		return 0;
	*at += 2u + len;
	return 1;
}

/* THIS HOST'S LINE HELD AGAINST THE PEER'S, read whole. */
static int judge(fzn_fork_follow_t *f)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t id[FZN_RECORD_ID_LEN], act[FZN_FORK_FOLLOW_ACT_LEN];
	fzn_record_t rec;
	uint64_t seq;

	if (f->learn) {
		/* THIS NODE'S OWN ACTS from where they part, and each of the peer's
		 * looked for among them. */
		uint8_t(*mine)[FZN_FORK_FOLLOW_ACT_LEN];
		const uint64_t many = f->held - f->apart;
		size_t k, j;

		if (many > FZN_FORK_FOLLOW_ACTS || !(mine = malloc((size_t)(many ? many : 1u) * sizeof(*mine))))
			return over(f, FZN_FORK_FOLLOW_UNKNOWN);
		for (k = 0, seq = f->apart + 1u; seq <= f->held; seq++, k++)
			if (!own(f, seq, buf, sizeof(buf), &rec, id) || !act_of(f, rec, mine[k])) {
				free(mine);
				return over(f, FZN_FORK_FOLLOW_UNKNOWN);
			}
		qsort(mine, k, sizeof(*mine), act_cmp);
		for (j = 0; j < f->n; j++)
			if (!bsearch(f->acts[j], mine, k, sizeof(*mine), act_cmp)) {
				free(mine);
				return over(f, FZN_FORK_TEACHES);
			}
		free(mine);
		return over(f, FZN_FORK_FOLLOW_KEPT);
	}
	if (f->read <= f->held - f->apart)
		return over(f, FZN_FORK_FOLLOW_KEPT);
	if (f->n)
		qsort(f->acts, f->n, sizeof(*f->acts), act_cmp);
	for (seq = f->apart + 1u; seq <= f->held; seq++) {
		if (!own(f, seq, buf, sizeof(buf), &rec, id) || !act_of(f, rec, act))
			return over(f, FZN_FORK_FOLLOW_UNKNOWN);
		if (!fzn_record_nothing(rec) && (!f->n || !bsearch(act, f->acts, f->n, sizeof(*f->acts), act_cmp)))
			return over(f, FZN_FORK_FOLLOW_KEPT);
	}
	if (fzn_node_journal_take_back(f->nj, f->issuer, f->stream, f->apart) != FZN_NODE_JOURNAL_OK)
		return over(f, FZN_FORK_FOLLOW_UNKNOWN);
	return over(f, FZN_FORK_FOLLOWED);
}

int fzn_fork_follow_step(fzn_fork_follow_t *f, const uint8_t *reply, size_t reply_len, uint8_t *request,
                         size_t cap, size_t *request_len)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t id[FZN_RECORD_ID_LEN], mine[FZN_RECORD_ID_LEN];
	size_t at = FZN_EXCHANGE_RECORDS_HEAD_LEN;
	const long count = records(reply, reply_len);
	fzn_record_t rec, held;
	long i;

	if (!f || (f->phase != FIND && f->phase != READ))
		return 0;
	if (count < 0 || !request || !request_len || cap < FZN_EXCHANGE_RECORDS_QUERY_LEN)
		return over(f, FZN_FORK_FOLLOW_UNKNOWN);
	if (f->asks >= FZN_FORK_FOLLOW_ASKS)
		return over(f, FZN_FORK_FOLLOW_UNKNOWN);
	if (f->phase == FIND) {
		const uint64_t lo = f->base ? f->base : 1u;
		uint64_t seq = f->from;

		/* ALIKE UP TO WHERE THEY PART, and apart from there on: a record names
		 * the one before it, so the first that differs is where. */
		for (i = 0; i < count; i++, seq++) {
			if (!next_record(f, reply, reply_len, &at, seq, &rec, id))
				return over(f, FZN_FORK_FOLLOW_UNKNOWN);
			if (!own(f, seq, buf, sizeof(buf), &held, mine))
				return over(f, FZN_FORK_FOLLOW_UNKNOWN);
			/* ONE THAT IS LOST on a side, sec 2178, parts them nowhere. */
			if (!fzn_record_ids_link(id, mine))
				break;
		}
		if (i < count || (count == 0 && f->from > lo)) {
			if (seq > f->from) {
				/* WHERE THEY PART: the record before is the last alike. */
				f->apart = seq - 1u;
				if (!own(f, f->apart, buf, sizeof(buf), &held, f->chain))
					return over(f, FZN_FORK_FOLLOW_UNKNOWN);
				f->phase = READ;
				f->next = f->apart + 1u;
				ask(f, f->next, f->window, request, request_len);
				return 1;
			}
			/* APART ALREADY at the first asked, or the peer holds none so high:
			 * a window lower. */
			/* A PEER HOLDING NOTHING OF THE STREAM teaches nothing of it. */
			if (f->from <= lo && count == 0)
				return over(f, f->learn ? FZN_FORK_FOLLOW_KEPT : FZN_FORK_FOLLOW_UNKNOWN);
			/* APART AT THE FIRST HELD, sec 2184: each names the one before it, so
			 * naming the same they part right there -- the start of a stream empty
			 * when the backup was made, or a base cut since. Naming another they
			 * part lower than anything held here says. */
			if (f->from <= lo) {
				if (!fzn_record_ids_link(fzn_record_prev(rec), fzn_record_prev(held)))
					return over(f, FZN_FORK_FOLLOW_BELOW);
				f->apart = lo - 1u;
				memcpy(f->chain, fzn_record_prev(held), FZN_RECORD_ID_LEN);
				f->phase = READ;
				f->next = lo;
				ask(f, f->next, f->window, request, request_len);
				return 1;
			}
			f->top = f->from - 1u;
			f->from = f->top - lo + 1u > f->window ? f->top - f->window + 1u : lo;
			ask(f, f->from, f->top - f->from + 1u, request, request_len);
			return 1;
		}
		if (count == 0)
			return over(f, f->learn ? FZN_FORK_FOLLOW_KEPT : FZN_FORK_FOLLOW_UNKNOWN);
		/* ALL ALIKE, as far as the peer sent: the rest of the window; at the top
		 * of a window below one apart, where they part; at the top of all this
		 * host holds, a peer that holds its line -- nothing to follow there. */
		if (seq <= f->top) {
			f->from = seq;
			ask(f, f->from, f->top - f->from + 1u, request, request_len);
			return 1;
		}
		if (f->top == f->held)
			return over(f, FZN_FORK_FOLLOW_KEPT);
		f->apart = f->top;
		if (!own(f, f->apart, buf, sizeof(buf), &held, f->chain))
			return over(f, FZN_FORK_FOLLOW_UNKNOWN);
		f->phase = READ;
		f->next = f->apart + 1u;
		ask(f, f->next, f->window, request, request_len);
		return 1;
	}
	/* READ: the peer's line from where they part, to its end. */
	for (i = 0; i < count; i++) {
		if (!next_record(f, reply, reply_len, &at, f->next, &rec, id)
		    || !fzn_record_links(f->chain, rec))
			return over(f, FZN_FORK_FOLLOW_UNKNOWN);
		memcpy(f->chain, id, FZN_RECORD_ID_LEN);
		f->next++;
		f->read++;
		/* NOTHING IS SAID by one that says nothing is here. */
		if (fzn_record_nothing(rec))
			continue;
		if (f->n == f->cap) {
			const size_t grown = f->cap ? f->cap * 2u : 64u;
			uint8_t(*more)[FZN_FORK_FOLLOW_ACT_LEN];

			if (grown > FZN_FORK_FOLLOW_ACTS || !(more = realloc(f->acts, grown * sizeof(*more))))
				return over(f, FZN_FORK_FOLLOW_UNKNOWN);
			f->acts = more;
			f->cap = grown;
		}
		if (!act_of(f, rec, f->acts[f->n]))
			return over(f, FZN_FORK_FOLLOW_UNKNOWN);
		f->n++;
	}
	if (count == 0)
		return judge(f);
	ask(f, f->next, f->window, request, request_len);
	return 1;
}

void fzn_fork_follow_end(fzn_fork_follow_t *f)
{
	if (!f)
		return;
	free(f->acts);
	f->acts = NULL;
	f->n = f->cap = 0;
}
