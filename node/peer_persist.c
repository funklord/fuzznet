/* See peer_persist.h. */

#include "peer_persist.h"
#include "../wire/generated/persist_wire.h"
#include "../wire/generated/persist_wire_build.h"

#include <string.h>

/* Offsets within the body, named once so pack and open cannot disagree about
 * where a field is -- which is the failure a second set of literals makes
 * silent, because both halves compile. */
#define OFF_SENDER 0u
#define OFF_RECV_KEY (OFF_SENDER + (size_t)FZN_PUBKEY_LEN)
#define OFF_RECV_CKEY (OFF_RECV_KEY + (size_t)FZN_AEAD_KEY_LEN)
#define OFF_HOP_COUNT (OFF_RECV_CKEY + (size_t)FZN_COMMITMENT_KEY_LEN)
#define OFF_HOPS (OFF_HOP_COUNT + 1u)

_Static_assert(OFF_HOPS == FZN_NODE_PEER_BODY_FIXED,
               "the fixed body and the offsets disagree");

static size_t body_for(size_t hop_count)
{
	return FZN_NODE_PEER_BODY_FIXED + hop_count * (size_t)FZN_HOP_LEN;
}

fzn_persist_err_t fzn_node_peer_pack(const fzn_node_peer_t *peer, uint8_t *out,
                                     size_t cap, size_t *len)
{
	size_t body;
	fzn_persist_err_t err;
	uint32_t wrote = 0;

	if (!peer || !out || !len)
		return FZN_PERSIST_ERR_MALFORMED;
	/* A PEER THIS LIBRARY WOULD REFUSE TO VERIFY IS NOT ONE IT WRITES
	 * DOWN. `fzn_chain_verify` refuses a hop count past the maximum, so a
	 * blob carrying one would restore a peer that can never authorise --
	 * present in the file, listed by the node, and silently useless. */
	if (peer->hop_count > (size_t)FZN_CHAIN_MAX_HOPS)
		return FZN_PERSIST_ERR_MALFORMED;

	body = body_for(peer->hop_count);
	err = fzn_persist_head_write(out, cap, body, FZN_PERSIST_BLOB_NODE_PEER);
	if (err != FZN_PERSIST_OK)
		return err;

	/* THE BODY BUILT BY THE GENERATED BUILDER, sec 1397, the hops as the
	 * peer holds them. */
	if (fzn_persist_wire_fzn_persist_node_peer_body_build(out + FZN_PERSIST_HEAD_LEN, (uint32_t)body, peer->sender,
	                                                      peer->recv_key, peer->recv_ckey, &peer->hop_bytes[0][0],
	                                                      (uint32_t)(peer->hop_count * FZN_HOP_LEN), &wrote)
	    != SITU_OK)
		return FZN_PERSIST_ERR_MALFORMED;
	*len = FZN_PERSIST_HEAD_LEN + body;
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_node_peer_open(const uint8_t *bytes, size_t len,
                                     fzn_node_peer_t *out)
{
	size_t hop_count;
	fzn_persist_err_t err;
	situ_msg_t m;
	situ_view_t b, e;
	uint32_t need = 0;

	if (!bytes || !out)
		return FZN_PERSIST_ERR_MALFORMED;
	/* THE COUNT IS INSIDE THE BODY, so the body's length is the schema's
	 * to say, sec 1397: `required` reads the count within what is there,
	 * and refuses a blob too short to hold it. */
	if (len < FZN_PERSIST_HEAD_LEN + FZN_NODE_PEER_BODY_FIXED || len > UINT32_MAX
	    || fzn_persist_wire_fzn_persist_node_peer_body_required(bytes + FZN_PERSIST_HEAD_LEN,
	                                                            (uint32_t)(len - FZN_PERSIST_HEAD_LEN), &need)
	               != SITU_OK)
		return FZN_PERSIST_ERR_SHAPE;
	/* Exact, version and tag, all from the shared head check -- so a blob
	 * claiming eight hops and carrying two is refused here rather than
	 * opened with six hops of whatever followed it in the file. */
	err = fzn_persist_head_check(bytes, len, need, FZN_PERSIST_BLOB_NODE_PEER);
	if (err != FZN_PERSIST_OK)
		return err;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_persist_wire_fzn_persist_node_peer_body_view(&m, FZN_PERSIST_HEAD_LEN, need, &b) != SITU_OK
	    || fzn_persist_wire_fzn_persist_node_peer_body_validate(b) != SITU_OK)
		return FZN_PERSIST_ERR_SHAPE;
	hop_count = fzn_persist_wire_fzn_persist_node_peer_body_hop_count_get(b);
	if (hop_count > (size_t)FZN_CHAIN_MAX_HOPS
	    || (hop_count && fzn_persist_wire_fzn_persist_node_peer_body_hops_at(b, 0u, &e) != SITU_OK))
		return FZN_PERSIST_ERR_SHAPE;

	memset(out, 0, sizeof(*out));
	memcpy(out->sender, fzn_persist_wire_fzn_persist_node_peer_body_sender_ptr(b), FZN_PUBKEY_LEN);
	memcpy(out->recv_key, fzn_persist_wire_fzn_persist_node_peer_body_recv_key_ptr(b), FZN_AEAD_KEY_LEN);
	memcpy(out->recv_ckey, fzn_persist_wire_fzn_persist_node_peer_body_recv_ckey_ptr(b), FZN_COMMITMENT_KEY_LEN);
	out->hop_count = hop_count;
	if (hop_count)
		memcpy(out->hop_bytes, situ_base(e), hop_count * (size_t)FZN_HOP_LEN);
	return FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_node_peer_save(const fzn_persist_ops_t *ops,
                                     const fzn_node_peer_t *peer)
{
	uint8_t blob[FZN_NODE_PEER_BLOB_MAX];
	size_t len = 0;
	fzn_persist_err_t err;

	if (!ops || !ops->save || !peer)
		return FZN_PERSIST_ERR_MALFORMED;
	err = fzn_node_peer_pack(peer, blob, sizeof(blob), &len);
	if (err != FZN_PERSIST_OK)
		return err;
	/* Keyed by the peer's own identity, which is what `list` hands back and
	 * what `load` then asks for -- so the three agree by construction
	 * rather than by a caller remembering the convention. */
	if (!ops->save(ops->ctx, FZN_PERSIST_NODE_PEER, peer->sender, blob, len))
		return FZN_PERSIST_ERR_BACKEND;
	return FZN_PERSIST_OK;
}

/* ONE PEER, walked: loaded, opened, and held to the name it is filed under,
 * into the caller's room while there is any and checked anyway past it. */
struct peers_walk {
	const fzn_persist_ops_t *ops;
	fzn_node_peer_t *out;
	size_t cap, n;
	fzn_persist_err_t err;
};

/* THE ROWS THE LAST LOAD PASSED BY, sec 2440, and the first's name. */
static size_t passed;
static uint8_t passed_first[FZN_PUBKEY_LEN];

static int passed_by(const uint8_t subject[FZN_PUBKEY_LEN])
{
	if (!passed++)
		memcpy(passed_first, subject, FZN_PUBKEY_LEN);
	return 1;
}

size_t fzn_node_peers_passed(uint8_t first[FZN_PUBKEY_LEN])
{
	if (passed && first)
		memcpy(first, passed_first, FZN_PUBKEY_LEN);
	return passed;
}

static int peer_walked(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	static fzn_node_peer_t past;
	static uint8_t blob[FZN_NODE_PEER_BLOB_MAX];
	struct peers_walk *w = arg;
	fzn_node_peer_t *into = w->n < w->cap ? &w->out[w->n] : &past;
	size_t len = 0;

	if (!w->ops->load(w->ops->ctx, FZN_PERSIST_NODE_PEER, subject, blob, sizeof(blob), &len)) {
		/* ONLY A STORE THAT CANNOT READ NOW ends the load: a row damaged is
		 * damaged at the next start too. */
		if (len == FZN_PERSIST_LOAD_FAILED) {
			w->err = FZN_PERSIST_ERR_BACKEND;
			return 0;
		}
		return passed_by(subject);
	}
	if (fzn_node_peer_open(blob, len, into) != FZN_PERSIST_OK)
		return passed_by(subject);
	/* THE FILE'S NAME AND THE BLOB'S CONTENTS MUST AGREE. A record stored
	 * under one identity and carrying another is either a corrupted store
	 * or a file somebody placed, and serving it would mean the node
	 * answers to a key the store does not index -- findable by nothing,
	 * removable by nothing. */
	if (memcmp(into->sender, subject, FZN_PUBKEY_LEN) != 0)
		return passed_by(subject);
	w->n++;
	return 1;
}

fzn_persist_err_t fzn_node_peers_load(const fzn_persist_ops_t *ops,
                                      fzn_node_peer_t *out, size_t cap,
                                      size_t *count)
{
	struct peers_walk w;

	if (!ops || !ops->load || (!out && cap) || !count)
		return FZN_PERSIST_ERR_MALFORMED;
	*count = 0;
	w.ops = ops;
	w.out = out;
	w.cap = cap;
	w.n = 0;
	w.err = FZN_PERSIST_OK;
	passed = 0;
	/* REPORTED, NOT TURNED INTO AN EMPTY SET: a backend that can neither
	 * list nor walk is refused by the walk itself. peer_persist.h says why:
	 * an empty set and "I cannot tell you" look identical to a caller and
	 * mean opposite things. */
	if (!fzn_persist_each(ops, FZN_PERSIST_NODE_PEER, peer_walked, &w))
		return FZN_PERSIST_ERR_BACKEND;
	if (w.err != FZN_PERSIST_OK)
		return w.err;
	*count = w.n;
	return w.n > cap ? FZN_PERSIST_ERR_ROOM : FZN_PERSIST_OK;
}

fzn_persist_err_t fzn_node_peer_remove(const fzn_persist_ops_t *ops,
                                       const uint8_t sender[FZN_PUBKEY_LEN])
{
	if (!ops || !sender)
		return FZN_PERSIST_ERR_MALFORMED;
	if (!ops->remove || !ops->remove(ops->ctx, FZN_PERSIST_NODE_PEER, sender))
		return FZN_PERSIST_ERR_BACKEND;
	return FZN_PERSIST_OK;
}
