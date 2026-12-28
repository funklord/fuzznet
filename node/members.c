/* See members.h. */

#include "members.h"
#include "../wire/generated/members_wire.h"
#include "../wire/generated/members_wire_build.h"

#include "../wire/bytes.h"
#include "../record/bucket_sum.h"

#include <stdlib.h>
#include <string.h>

/* The largest page a puller takes whole: a few members at their longest. */
#define PULL_REPLY_MAX 16384u
/* Pages a pull asks for at most: far past what FZN_NODE_PEERS_MAX needs. */
#define PULL_PAGES_MAX 256u
#include "../wire/cmd.h"

const char *fzn_node_members_err_str(fzn_node_members_err_t err)
{
	switch (err) {
	case FZN_NODE_MEMBERS_OK:
		return "ok";
	case FZN_NODE_MEMBERS_ERR_MALFORMED:
		return "malformed";
	case FZN_NODE_MEMBERS_ERR_NO_ANSWER:
		return "the peer did not answer";
	case FZN_NODE_MEMBERS_ERR_SHAPE:
		return "the peer answered with something else";
	}
	return "unknown";
}

/* A MEMBER A SUMS OR IN QUERY COUNTS, sec 2075: no contact, not the asker,
 * and in a bucket asked where buckets are. */
static int counted(const fzn_node_config_t *config, const fzn_node_peer_t *p, const uint8_t *asker,
                   uint32_t buckets, const uint8_t *wanted)
{
	if (fzn_node_peer_contact(config, p))
		return 0;
	if (asker && memcmp(p->sender, asker, FZN_PUBKEY_LEN) == 0)
		return 0;
	return !wanted || fzn_bucket_wanted(wanted, fzn_bucket_of(p->sender, 0u, buckets));
}

/* THE SUMS, sec 2075: each member's key's first 16 bytes added into its
 * bucket, the asker left out. */
static size_t answer_sums(const fzn_node_config_t *config, const fzn_node_peer_t *peers,
                          size_t peer_count, const uint8_t *request, size_t request_len,
                          uint8_t *reply, size_t reply_cap)
{
	static uint8_t sums[FZN_NODE_MEMBERS_BUCKETS_MAX * FZN_BUCKET_SUM_LEN];
	const uint8_t *asker;
	uint32_t buckets, wrote = 0;
	size_t i, total = 0;
	situ_msg_t m;
	situ_view_t q;

	if (request_len != FZN_NODE_MEMBERS_SUMS_QUERY_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_members_wire_fzn_members_sums_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_members_wire_fzn_members_sums_query_validate(q) != SITU_OK)
		return 0;
	buckets = fzn_members_wire_fzn_members_sums_query_buckets_get(q);
	asker = fzn_members_wire_fzn_members_sums_query_asker_ptr(q);
	if (!fzn_buckets_valid(buckets, FZN_NODE_MEMBERS_BUCKETS_MAX)
	    || reply_cap < FZN_NODE_MEMBERS_SUMS_HEAD_LEN + (size_t)buckets * FZN_BUCKET_SUM_LEN)
		return 0;
	memset(sums, 0, (size_t)buckets * FZN_BUCKET_SUM_LEN);
	for (i = 0; i < peer_count; i++) {
		if (!counted(config, &peers[i], asker, buckets, NULL))
			continue;
		fzn_bucket_sum_add(sums + (size_t)fzn_bucket_of(peers[i].sender, 0u, buckets) * FZN_BUCKET_SUM_LEN,
		                   peers[i].sender);
		total++;
	}
	if (fzn_members_wire_fzn_members_sums_build(reply, (uint32_t)reply_cap, FZN_CMD_MEMBERS,
	                                            FZN_MEMBERS_WIRE_FZN_MEMBERS_TYPE_MEMBERS_SUMS,
	                                            (uint16_t)(total > 0xffffu ? 0xffffu : total), sums,
	                                            buckets * FZN_BUCKET_SUM_LEN, &wrote)
	    != SITU_OK)
		return 0;
	return wrote;
}

size_t fzn_node_members_answer(const fzn_node_config_t *config, const fzn_node_peer_t *peers,
                               size_t peer_count, const uint8_t *request, size_t request_len,
                               uint8_t *reply, size_t reply_cap)
{
	size_t total = 0, from, i, seen = 0, n = 0, used = FZN_NODE_MEMBERS_HEAD_LEN;
	const uint8_t *asker = NULL, *wanted = NULL;
	uint32_t buckets = 1u;
	situ_msg_t m, out;
	situ_view_t q, v;

	/* THE QUERY READ AS THE SCHEMA SAYS, sec 1394. */
	if (!config || (!peers && peer_count) || !request || !reply
	    || reply_cap < FZN_NODE_MEMBERS_HEAD_LEN || reply_cap > UINT32_MAX || request_len < 2u
	    || request_len > UINT32_MAX)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (request[0] == FZN_CMD_MEMBERS && request[1] == FZN_NODE_MEMBERS_SUMS_QUERY)
		return answer_sums(config, peers, peer_count, request, request_len, reply, reply_cap);
	if (request[0] == FZN_CMD_MEMBERS && request[1] == FZN_NODE_MEMBERS_IN_QUERY) {
		/* A PAGE OF THE BUCKETS ASKED, the asker left out, sec 2075. */
		if (request_len != FZN_NODE_MEMBERS_IN_QUERY_LEN
		    || fzn_members_wire_fzn_members_in_query_view(&m, 0u, &q) != SITU_OK
		    || fzn_members_wire_fzn_members_in_query_validate(q) != SITU_OK)
			return 0;
		buckets = fzn_members_wire_fzn_members_in_query_buckets_get(q);
		if (!fzn_buckets_valid(buckets, FZN_NODE_MEMBERS_BUCKETS_MAX))
			return 0;
		from = fzn_members_wire_fzn_members_in_query_from_get(q);
		asker = fzn_members_wire_fzn_members_in_query_asker_ptr(q);
		wanted = fzn_members_wire_fzn_members_in_query_wanted_ptr(q);
	} else {
		if (request_len != FZN_NODE_MEMBERS_QUERY_LEN
		    || fzn_members_wire_fzn_members_query_view(&m, 0u, &q) != SITU_OK
		    || fzn_members_wire_fzn_members_query_validate(q) != SITU_OK)
			return 0;
		from = fzn_members_wire_fzn_members_query_from_get(q);
	}
	/* A CONTACT IS NO MEMBER: a share's chain is not membership. */
	for (i = 0; i < peer_count; i++)
		if (counted(config, &peers[i], asker, buckets, wanted))
			total++;
	for (i = 0; i < peer_count; i++) {
		const fzn_node_peer_t *p = &peers[i];
		size_t need = FZN_PUBKEY_LEN + 1u + (p->hop_count * FZN_HOP_LEN);
		uint32_t wrote = 0;

		if (!counted(config, p, asker, buckets, wanted))
			continue;
		if (seen++ < from)
			continue;
		if (p->hop_count == 0u || p->hop_count > FZN_CHAIN_MAX_HOPS || n >= 255u
		    || reply_cap - used < need)
			break;
		/* EACH MEMBER BUILT BY THE GENERATED BUILDER, sec 1394. */
		if (fzn_members_wire_fzn_members_member_build(reply + used, (uint32_t)(reply_cap - used), p->sender,
		                                              &p->hop_bytes[0][0],
		                                              (uint32_t)(p->hop_count * FZN_HOP_LEN), &wrote)
		            != SITU_OK
		    || wrote != need)
			return 0;
		used += need;
		n++;
	}
	/* THE HEAD WRITTEN THROUGH ITS VIEW, the members already in place. */
	situ_msg_init(&out, reply, (uint32_t)used);
	if (fzn_members_wire_fzn_members_page_view(&out, 0u, (uint32_t)used, &v) != SITU_OK)
		return 0;
	fzn_members_wire_fzn_members_page_version_set(v, FZN_CMD_MEMBERS);
	fzn_members_wire_fzn_members_page_type_set(v, FZN_MEMBERS_WIRE_FZN_MEMBERS_TYPE_MEMBERS);
	fzn_members_wire_fzn_members_page_total_set(v, (uint16_t)total);
	fzn_members_wire_fzn_members_page_from_set(v, (uint16_t)(from > total ? total : from));
	fzn_members_wire_fzn_members_page_count_set(&out, v, (uint8_t)n);
	return used;
}

/* One entry's chain, proved: it verifies against `root` for `capability` and
 * authorises the key it is listed under. */
static int proves(const uint8_t *key, const uint8_t *hops, size_t hop_count,
                  const uint8_t root[FZN_PUBKEY_LEN], const fzn_cap_id_t *capability,
                  uint64_t now, const fzn_sign_ops_t *sign,
                  const fzn_revocation_store_t *revocations, uint64_t *lapses_at)
{
	fzn_chain_hop_t views[FZN_CHAIN_MAX_HOPS];
	fzn_chain_t verdict;
	size_t h;

	for (h = 0; h < hop_count; h++)
		if (fzn_hop_open(hops + (h * FZN_HOP_LEN), FZN_HOP_LEN, &views[h]) != FZN_CHAIN_OK)
			return 0;
	if (fzn_chain_verify(views, hop_count, root, capability, now, sign, revocations, NULL, &verdict)
	            != FZN_CHAIN_OK
	    || memcmp(verdict.grantee, key, FZN_PUBKEY_LEN) != 0)
		return 0;
	if (verdict.expires_at != FZN_NO_EXPIRY && (*lapses_at == FZN_NO_EXPIRY || verdict.expires_at < *lapses_at))
		*lapses_at = verdict.expires_at;
	return 1;
}

/* ---- the pull as steps, sec 636 ------------------------------------------ */

enum { MEMBERS_PAGING = 1, MEMBERS_DONE = 2 };

enum { MEMBERS_SUMS = 3, MEMBERS_IN = 4 };

static void members_query(const fzn_node_members_pulling_t *p, uint8_t *request,
                          size_t *request_len)
{
	uint32_t wrote = 0;

	if (p->phase == MEMBERS_IN) {
		(void)fzn_members_wire_fzn_members_in_query_build(request, FZN_NODE_MEMBERS_IN_QUERY_LEN, FZN_CMD_MEMBERS,
		                                                  FZN_MEMBERS_WIRE_FZN_MEMBERS_TYPE_MEMBERS_IN_QUERY,
		                                                  (uint16_t)p->buckets, (uint16_t)p->from, p->self,
		                                                  p->wanted, &wrote);
		*request_len = FZN_NODE_MEMBERS_IN_QUERY_LEN;
		return;
	}

	(void)fzn_members_wire_fzn_members_query_build(request, FZN_NODE_MEMBERS_QUERY_LEN, FZN_CMD_MEMBERS,
	                                               FZN_MEMBERS_WIRE_FZN_MEMBERS_TYPE_MEMBERS_QUERY, (uint16_t)p->from,
	                                               &wrote);
	*request_len = FZN_NODE_MEMBERS_QUERY_LEN;
}

fzn_node_members_err_t fzn_node_members_pull_begin(
        fzn_node_members_pulling_t *p, const uint8_t root[FZN_PUBKEY_LEN],
        const fzn_cap_id_t *capability, uint64_t now, const fzn_sign_ops_t *sign,
        const fzn_revocation_store_t *revocations, uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
        uint8_t *request, size_t request_cap, size_t *request_len)
{
	if (!p || !root || !capability || !sign || !out || !request
	    || request_cap < FZN_NODE_MEMBERS_QUERY_LEN || !request_len)
		return FZN_NODE_MEMBERS_ERR_MALFORMED;
	memset(p, 0, sizeof(*p));
	p->root = root;
	p->capability = capability;
	p->now = now;
	p->sign = sign;
	p->revocations = revocations;
	p->out = out;
	p->cap = cap;
	p->lapses_at = FZN_NO_EXPIRY;
	p->phase = MEMBERS_PAGING;
	members_query(p, request, request_len);
	return FZN_NODE_MEMBERS_OK;
}

fzn_node_members_err_t fzn_node_members_pull_begin_sums(
        fzn_node_members_pulling_t *p, const uint8_t root[FZN_PUBKEY_LEN],
        const fzn_cap_id_t *capability, uint64_t now, const fzn_sign_ops_t *sign,
        const fzn_revocation_store_t *revocations, uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
        const uint8_t (*known)[FZN_PUBKEY_LEN], size_t n_known,
        const uint8_t self[FZN_PUBKEY_LEN], const uint8_t server[FZN_PUBKEY_LEN],
        uint8_t *known_listed, uint8_t *request, size_t request_cap, size_t *request_len)
{
	fzn_node_members_err_t err;
	uint32_t wrote = 0;

	if ((!known && n_known) || !self || !server || request_cap < FZN_NODE_MEMBERS_REQUEST_MAX)
		return FZN_NODE_MEMBERS_ERR_MALFORMED;
	err = fzn_node_members_pull_begin(p, root, capability, now, sign, revocations, out, cap,
	                                  request, request_cap, request_len);
	if (err != FZN_NODE_MEMBERS_OK)
		return err;
	p->known = known;
	p->n_known = n_known;
	p->known_listed = known_listed;
	if (known_listed && n_known)
		memset(known_listed, 0, n_known);
	memcpy(p->self, self, FZN_PUBKEY_LEN);
	memcpy(p->server, server, FZN_PUBKEY_LEN);
	p->buckets = fzn_buckets_even(n_known, FZN_NODE_MEMBERS_LISTED_LEN, FZN_NODE_MEMBERS_BUCKETS_MAX);
	(void)fzn_members_wire_fzn_members_sums_query_build(request, FZN_NODE_MEMBERS_SUMS_QUERY_LEN, FZN_CMD_MEMBERS,
	                                                    FZN_MEMBERS_WIRE_FZN_MEMBERS_TYPE_MEMBERS_SUMS_QUERY,
	                                                    (uint16_t)p->buckets, self, &wrote);
	*request_len = FZN_NODE_MEMBERS_SUMS_QUERY_LEN;
	p->phase = MEMBERS_SUMS;
	return FZN_NODE_MEMBERS_OK;
}

size_t fzn_node_members_sums_expected(const uint8_t (*known)[FZN_PUBKEY_LEN], size_t n_known,
                                      const uint8_t server[FZN_PUBKEY_LEN], const uint8_t *request, size_t request_len,
                                      uint8_t *reply, size_t reply_cap)
{
	static uint8_t sums[FZN_NODE_MEMBERS_BUCKETS_MAX * FZN_BUCKET_SUM_LEN];
	const uint8_t *asker;
	uint32_t buckets, wrote = 0;
	size_t i, total = 0;
	situ_msg_t m;
	situ_view_t q;

	if ((!known && n_known) || !server || !request || request_len != FZN_NODE_MEMBERS_SUMS_QUERY_LEN || !reply)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)request, (uint32_t)request_len);
	if (fzn_members_wire_fzn_members_sums_query_view(&m, 0u, &q) != SITU_OK
	    || fzn_members_wire_fzn_members_sums_query_validate(q) != SITU_OK)
		return 0;
	buckets = fzn_members_wire_fzn_members_sums_query_buckets_get(q);
	asker = fzn_members_wire_fzn_members_sums_query_asker_ptr(q);
	if (!fzn_buckets_valid(buckets, FZN_NODE_MEMBERS_BUCKETS_MAX))
		return 0;
	memset(sums, 0, (size_t)buckets * FZN_BUCKET_SUM_LEN);
	for (i = 0; i < n_known; i++) {
		if (memcmp(known[i], asker, FZN_PUBKEY_LEN) == 0 || memcmp(known[i], server, FZN_PUBKEY_LEN) == 0)
			continue;
		fzn_bucket_sum_add(sums + (size_t)fzn_bucket_of(known[i], 0u, buckets) * FZN_BUCKET_SUM_LEN, known[i]);
		total++;
	}
	return fzn_members_wire_fzn_members_sums_build(reply, reply_cap > UINT32_MAX ? UINT32_MAX : (uint32_t)reply_cap,
	                                               FZN_CMD_MEMBERS, FZN_MEMBERS_WIRE_FZN_MEMBERS_TYPE_MEMBERS_SUMS,
	                                               (uint16_t)(total > 0xffffu ? 0xffffu : total), sums,
	                                               buckets * FZN_BUCKET_SUM_LEN, &wrote)
	                       == SITU_OK
	               ? wrote
	               : 0u;
}

/* SUMMED HERE as the peer sums: what this host holds proved, itself and the
 * peer left out. */
static int known_summed(const fzn_node_members_pulling_t *p, const uint8_t *key)
{
	return memcmp(key, p->self, FZN_PUBKEY_LEN) != 0 && memcmp(key, p->server, FZN_PUBKEY_LEN) != 0;
}

int fzn_node_members_agreed(const fzn_node_members_pulling_t *p, const uint8_t key[FZN_PUBKEY_LEN])
{
	return p && key && p->buckets && !p->sums_refused && p->phase == MEMBERS_DONE
	       && known_summed(p, key) && !fzn_bucket_wanted(p->wanted, fzn_bucket_of(key, 0u, p->buckets));
}

/* THE PEER'S SUMS against this host's: 1 with the query for the buckets that
 * differ, 0 when none does, -1 when the answer is not sums. */
static int sums_take(fzn_node_members_pulling_t *p, const uint8_t *reply, size_t reply_len,
                     uint8_t *request, size_t *request_len)
{
	static uint8_t mine[FZN_NODE_MEMBERS_BUCKETS_MAX * FZN_BUCKET_SUM_LEN];
	situ_msg_t m;
	situ_view_t v, at;
	uint32_t need = 0, b;
	size_t i;

	if (reply_len < 2u || reply_len > UINT32_MAX || reply[0] != FZN_CMD_MEMBERS
	    || reply[1] != FZN_NODE_MEMBERS_SUMS
	    || fzn_members_wire_fzn_members_sums_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return -1;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_members_wire_fzn_members_sums_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_members_wire_fzn_members_sums_validate(v) != SITU_OK
	    || fzn_members_wire_fzn_members_sums_buckets_get(v) != p->buckets)
		return -1;
	memset(mine, 0, (size_t)p->buckets * FZN_BUCKET_SUM_LEN);
	for (i = 0; i < p->n_known; i++)
		if (known_summed(p, p->known[i]))
			fzn_bucket_sum_add(mine + (size_t)fzn_bucket_of(p->known[i], 0u, p->buckets) * FZN_BUCKET_SUM_LEN,
			                   p->known[i]);
	memset(p->wanted, 0, sizeof(p->wanted));
	p->buckets_differ = 0;
	for (b = 0; b < p->buckets; b++) {
		if (fzn_members_wire_fzn_members_sums_sums_at(v, b, &at) != SITU_OK)
			return -1;
		if (memcmp(fzn_members_wire_fzn_members_sum_sum_ptr(at), mine + (size_t)b * FZN_BUCKET_SUM_LEN,
		           FZN_BUCKET_SUM_LEN) != 0) {
			fzn_bucket_want(p->wanted, b);
			p->buckets_differ++;
		}
	}
	if (!p->buckets_differ)
		return 0;
	p->phase = MEMBERS_IN;
	p->from = 0;
	members_query(p, request, request_len);
	return 1;
}

void fzn_node_members_pull_grow(fzn_node_members_pulling_t *p, uint8_t (**table)[FZN_PUBKEY_LEN],
                                size_t *room)
{
	if (!p || !table || !room)
		return;
	p->grown = table;
	p->grown_room = room;
	p->out = *table;
	p->cap = *table ? *room : 0u;
}

/* ROOM FOR ONE MORE, sec 2074: the caller's table grown, to what the pages
 * say the peer lists or twice over. 0 for no memory, the table as it was. */
static int members_room(fzn_node_members_pulling_t *p)
{
	size_t room;
	void *more;

	if (p->count < p->cap)
		return 1;
	if (!p->grown || p->cap > SIZE_MAX / 2u / FZN_PUBKEY_LEN)
		return 0;
	room = p->cap ? 2u * p->cap : 64u;
	if (room < p->total)
		room = p->total;
	more = realloc(*p->grown, room * FZN_PUBKEY_LEN);
	if (!more)
		return 0;
	*p->grown = more;
	*p->grown_room = room;
	p->out = more;
	p->cap = room;
	return 1;
}

/* THE PULL OVER, with `err`. */
static fzn_node_members_err_t members_end(fzn_node_members_pulling_t *p, int *done,
                                          fzn_node_members_err_t err)
{
	p->phase = MEMBERS_DONE;
	*done = 1;
	return err;
}

fzn_node_members_err_t fzn_node_members_pull_step(fzn_node_members_pulling_t *p,
                                                  const uint8_t *reply, size_t reply_len,
                                                  uint8_t *request, size_t request_cap,
                                                  size_t *request_len, int *done)
{
	size_t n, i, at = FZN_NODE_MEMBERS_HEAD_LEN;
	situ_msg_t m;
	situ_view_t v, e, h;
	uint32_t need = 0;

	if (!p || (p->phase != MEMBERS_PAGING && p->phase != MEMBERS_SUMS && p->phase != MEMBERS_IN)
	    || !request || !request_len || !done
	    || request_cap < (p->phase == MEMBERS_PAGING ? FZN_NODE_MEMBERS_QUERY_LEN : FZN_NODE_MEMBERS_REQUEST_MAX))
		return FZN_NODE_MEMBERS_ERR_MALFORMED;
	*done = 0;
	if (!reply)
		return members_end(p, done, FZN_NODE_MEMBERS_ERR_NO_ANSWER);
	if (p->phase == MEMBERS_SUMS) {
		int more = sums_take(p, reply, reply_len, request, request_len);

		if (more < 0) {
			/* NO SUMS: an older host, paged whole. */
			p->sums_refused = 1;
			p->phase = MEMBERS_PAGING;
			p->from = 0;
			members_query(p, request, request_len);
			return FZN_NODE_MEMBERS_OK;
		}
		if (!more)
			return members_end(p, done, FZN_NODE_MEMBERS_OK);
		return FZN_NODE_MEMBERS_OK;
	}
	/* THE PAGE'S HEAD READ AS THE SCHEMA SAYS, sec 1394; each member read
	 * and proved as it comes, as before, through a cursor held here (the
	 * generated `_at` is O(index) for a run of variable records), and
	 * EXACTLY ITS MEMBERS checked by `required` once all are. */
	if (reply_len < FZN_NODE_MEMBERS_HEAD_LEN || reply_len > UINT32_MAX)
		return members_end(p, done, FZN_NODE_MEMBERS_ERR_SHAPE);
	situ_msg_init(&m, (uint8_t *)(uintptr_t)reply, (uint32_t)reply_len);
	if (fzn_members_wire_fzn_members_page_view(&m, 0u, (uint32_t)reply_len, &v) != SITU_OK
	    || fzn_members_wire_fzn_members_page_version_get(v) != FZN_CMD_MEMBERS
	    || fzn_members_wire_fzn_members_page_type_get(v) != FZN_MEMBERS_WIRE_FZN_MEMBERS_TYPE_MEMBERS
	    || fzn_members_wire_fzn_members_page_from_get(v) != p->from)
		return members_end(p, done, FZN_NODE_MEMBERS_ERR_SHAPE);
	p->total = fzn_members_wire_fzn_members_page_total_get(v);
	n = fzn_members_wire_fzn_members_page_count_get(v);
	for (i = 0; i < n; i++) {
		const uint8_t *key;
		size_t hop_count, k;
		int have = 0;

		if (fzn_members_wire_fzn_members_member_required(reply + at, (uint32_t)(reply_len - at), &need)
		            != SITU_OK
		    || fzn_members_wire_fzn_members_member_view(&m, (uint32_t)at, need, &e) != SITU_OK
		    || fzn_members_wire_fzn_members_member_validate(e) != SITU_OK
		    || fzn_members_wire_fzn_members_member_hops_at(e, 0u, &h) != SITU_OK)
			return members_end(p, done, FZN_NODE_MEMBERS_ERR_SHAPE);
		key = fzn_members_wire_fzn_members_member_key_ptr(e);
		hop_count = fzn_members_wire_fzn_members_member_hop_count_get(e);
		/* ONE THIS HOST HOLDS PROVED, listed in a bucket that differed (sec
		 * 2075): marked listed, and not proved again -- proving every member
		 * of a bucket each time filled `out` with members held and refused
		 * the new ones past its cap, at 300 hosts. */
		if (p->phase == MEMBERS_IN)
			for (k = 0; k < p->n_known && !have; k++)
				if (memcmp(p->known[k], key, FZN_PUBKEY_LEN) == 0) {
					have = 1;
					if (p->known_listed)
						p->known_listed[k] = 1;
				}
		/* ADMITTED ONLY ON PROOF, and once. */
		for (k = 0; k < p->count && !have; k++)
			have = memcmp(p->out[k], key, FZN_PUBKEY_LEN) == 0;
		if (!have) {
			if (!proves(key, situ_base(h), hop_count, p->root,
			            p->capability, p->now, p->sign, p->revocations, &p->lapses_at)
			    || !members_room(p))
				p->refused++;
			else
				memcpy(p->out[p->count++], key, FZN_PUBKEY_LEN);
		}
		at += need;
	}
	if (fzn_members_wire_fzn_members_page_required(reply, (uint32_t)reply_len, &need) != SITU_OK
	    || need != reply_len)
		return members_end(p, done, FZN_NODE_MEMBERS_ERR_SHAPE);
	p->from += n;
	/* A PAGE THAT BRINGS NOTHING ends it, or a short server would be asked
	 * the same page for ever. */
	if (p->from >= p->total || n == 0u || ++p->pages >= PULL_PAGES_MAX)
		return members_end(p, done, FZN_NODE_MEMBERS_OK);
	members_query(p, request, request_len);
	return FZN_NODE_MEMBERS_OK;
}

fzn_node_members_err_t fzn_node_members_pull(fzn_node_members_ask_t ask, void *ask_ctx,
                                             const uint8_t root[FZN_PUBKEY_LEN],
                                             const fzn_cap_id_t *capability, uint64_t now,
                                             const fzn_sign_ops_t *sign,
                                             const fzn_revocation_store_t *revocations,
                                             uint8_t (*out)[FZN_PUBKEY_LEN], size_t cap,
                                             size_t *count, size_t *refused)
{
	static uint8_t reply[PULL_REPLY_MAX];
	fzn_node_members_pulling_t p;
	uint8_t request[FZN_NODE_MEMBERS_QUERY_LEN];
	size_t request_len = 0, reply_len;
	fzn_node_members_err_t err;
	int done = 0, answered;

	if (!ask || !count || !refused)
		return FZN_NODE_MEMBERS_ERR_MALFORMED;
	*count = 0;
	*refused = 0;
	err = fzn_node_members_pull_begin(&p, root, capability, now, sign, revocations, out, cap,
	                                  request, sizeof(request), &request_len);
	while (err == FZN_NODE_MEMBERS_OK && !done) {
		/* Asked first, apart from the step: see `record/exchange.c`. */
		reply_len = 0;
		answered = ask(ask_ctx, request, request_len, reply, sizeof(reply), &reply_len);
		err = fzn_node_members_pull_step(&p, answered ? reply : NULL, reply_len, request,
		                                 sizeof(request), &request_len, &done);
	}
	*count = p.count;
	*refused = p.refused;
	return err;
}
