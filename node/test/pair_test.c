/* node/pair.h under real Monocypher: a node pairs a device, and the pairing
 * holds on BOTH sides. sec 376.
 *
 * WHAT IS ASSERTED IS THE RELATIONSHIP, not the pieces. `provision_test`
 * already shows each step works; what this adds is that the steps as composed
 * leave a device holding keys that ARE the node's receive keys for it, a card
 * whose root IS the node, and a grant the NODE'S OWN authorisation check
 * accepts for the capability its remote hop requires -- and refuses for
 * another, which is the control that makes the acceptance mean something.
 * `fuzznetd` required an all-zero capability for weeks with every piece
 * passing its own test; this is the test that would have seen it.
 *
 * Two nodes, each with an identity from `node/identity.h` over an in-memory
 * store, so the fixture is built the way a real node builds itself.
 */

#define _POSIX_C_SOURCE 200809L /* fork, nanosleep, clock_gettime */

#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../pair.h"
#include <poll.h>
#include "../revoke.h"
#include "../roots.h"
#include "../roster.h"
#include "../succession.h"
#include "../journal.h"
#include "../apply.h"
#include "../../contact/contact.h"
#include "../admin.h"
#include "../../provision/provision.h"
#include "../identity.h"
#include "../node.h"
#include "../peer_persist.h"
#include "../../chain/service.h"
#include "../../constant_time/constant_time.h"
#include "../../chain/sign_monocypher.h"
#include "../../session/aead_monocypher.h"
#include "../../session/agree_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"
#include "../serve.h"
#include "../caller.h"
#include "../talk.h"
#include "../../net/udp.h"
#include "../../chunk/reassembly.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#ifdef FZN_FLOG_ON
#include "flog.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A CALLER'S OUT HOOK, sec 1036: counts the frames it is given and the message
 * of the last, and sends each from the caller's own socket, or, `out_refuse`,
 * none. */
static unsigned out_frames;
static int out_refuse;
static uint32_t out_last_msg;

static int counting_out(void *ctx, const fzn_caller_t *caller, uint32_t msg, const uint8_t *frame,
                        size_t len)
{
	if (out_refuse)
		return 0;
	out_frames++;
	*(uint32_t *)ctx = msg;
	return fzn_udp_send(caller->fd, &caller->node, frame, len) == FZN_UDP_OK;
}

static int failures;
static int checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
		printf("  FAIL pair_test.c:%d: %s\n", line, what);
	}
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, (what))

/* A shelf's remote hook that knows one message: version byte 1. sec 424. */
static size_t text_remote_stub(void *ctx, const uint8_t *request, size_t request_len,
                               uint8_t *reply, size_t reply_cap)
{
	(void)ctx;
	if (request_len < 1u || request[0] != 1u || reply_cap < 4u)
		return 0;
	memcpy(reply, "blob", 4u);
	return 4u;
}

/* ---- an in-memory store that can list, since loading peers needs it -- */

#define SLOTS 8
#define ENTRIES 4

struct mem_entry {
	int used;
	fzn_persist_slot_t slot;
	int has_subject;
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_NODE_PEER_BLOB_MAX];
	size_t len;
};

struct mem_store {
	struct mem_entry e[SLOTS * ENTRIES];
	unsigned saves;
	int refuse_saves;
};

/* A STORE THAT WALKS, of more rows than `struct mem_store` holds: sec 704's
 * case of a node holding many pairings. One slot's rows. */
#define WALK_ROWS 64u
static struct {
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_NODE_PAIRING_BLOB_MAX];
	size_t len;
} walk_rows[WALK_ROWS];
static size_t walk_used;

static int walk_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                     size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	(void)slot;
	for (i = 0; i < walk_used; i++)
		if (memcmp(walk_rows[i].subject, subject, FZN_PUBKEY_LEN) == 0
		    && walk_rows[i].len <= cap) {
			memcpy(out, walk_rows[i].bytes, walk_rows[i].len);
			*len = walk_rows[i].len;
			return 1;
		}
	return 0;
}

static int walk_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                     const uint8_t *bytes, size_t len)
{
	(void)ctx;
	(void)slot;
	if (walk_used == WALK_ROWS || len > sizeof(walk_rows[0].bytes))
		return 0;
	memcpy(walk_rows[walk_used].subject, subject, FZN_PUBKEY_LEN);
	memcpy(walk_rows[walk_used].bytes, bytes, len);
	walk_rows[walk_used++].len = len;
	return 1;
}

static int walk_each(void *ctx, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	size_t i;

	(void)ctx;
	(void)slot;
	for (i = 0; i < walk_used; i++)
		if (!fn(arg, walk_rows[i].subject))
			break;
	return 1;
}

static struct mem_entry *find(struct mem_store *m, fzn_persist_slot_t slot,
                              const uint8_t *subject, int make)
{
	size_t i;
	struct mem_entry *free_one = NULL;

	for (i = 0; i < sizeof(m->e) / sizeof(m->e[0]); i++) {
		struct mem_entry *x = &m->e[i];

		if (!x->used) {
			if (!free_one)
				free_one = x;
			continue;
		}
		if (x->slot == slot && x->has_subject == (subject != NULL)
		    && (!subject || memcmp(x->subject, subject, FZN_PUBKEY_LEN) == 0))
			return x;
	}
	if (!make || !free_one)
		return NULL;
	memset(free_one, 0, sizeof(*free_one));
	free_one->used = 1;
	free_one->slot = slot;
	free_one->has_subject = subject != NULL;
	if (subject)
		memcpy(free_one->subject, subject, FZN_PUBKEY_LEN);
	return free_one;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct mem_entry *x = find((struct mem_store *)ctx, slot, subject, 0);

	if (!x || x->len > cap)
		return 0;
	memcpy(out, x->bytes, x->len);
	*len = x->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct mem_store *m = (struct mem_store *)ctx;
	struct mem_entry *x;

	if (m->refuse_saves || len > sizeof(x->bytes))
		return 0;
	x = find(m, slot, subject, 1);
	if (!x)
		return 0;
	memcpy(x->bytes, bytes, len);
	x->len = len;
	m->saves++;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct mem_entry *x = find((struct mem_store *)ctx, slot, subject, 0);

	if (x)
		x->used = 0;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
                    size_t *count)
{
	struct mem_store *m = (struct mem_store *)ctx;
	size_t i, n = 0;

	for (i = 0; i < sizeof(m->e) / sizeof(m->e[0]); i++) {
		if (!m->e[i].used || m->e[i].slot != slot || !m->e[i].has_subject)
			continue;
		if (n >= max)
			return 0;
		memcpy(out + (n * FZN_PUBKEY_LEN), m->e[i].subject, FZN_PUBKEY_LEN);
		n++;
	}
	*count = n;
	return 1;
}

static unsigned peers_held(struct mem_store *m)
{
	size_t i;
	unsigned n = 0;

	for (i = 0; i < sizeof(m->e) / sizeof(m->e[0]); i++)
		if (m->e[i].used && m->e[i].slot == FZN_PERSIST_NODE_PEER)
			n++;
	return n;
}

/* ---- one node: its store, its signer, its identity -------------------- */

/* A NODE'S RECORDS, in memory: what its journal keeps. sec 505. */
#define JOURNAL_SLOTS 96u

struct record_slot {
	int used;
	uint8_t issuer[FZN_PUBKEY_LEN];
	uint32_t stream;
	uint64_t seq;
	uint8_t bytes[FZN_RECORD_MAX_LEN];
	size_t len;
};

struct record_mem {
	struct record_slot slots[JOURNAL_SLOTS];
};

struct node {
	struct mem_store store;
	fzn_persist_ops_t ops;
	fzn_sign_monocypher_t signer;
	fzn_sign_ops_t sign;
	fzn_sign_seat_t seat;
	fzn_agree_secret_t agree_secret;
	fzn_trust_t trust;
	fzn_node_identity_t id;
	/* ITS JOURNAL, sec 505: over `records`, filled by the roots a case
	 * gives it (`journal_hook`) and from other nodes (`carry`). */
	struct record_mem records;
	fzn_record_store_ops_t record_ops;
	fzn_node_journal_t journal;
	/* ITS GRANT INDEX, kept across every apply context a case gives it:
	 * a grant is marked applied in the journal once, so the index that
	 * took it is the node's, as the daemon's one context is. */
	fzn_node_grant_t grants[FZN_NODE_APPLY_GRANTS_MAX];
	size_t grants_used;
};

static int record_put(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                      uint64_t seq, const uint8_t *bytes, size_t len)
{
	struct record_mem *m = ctx;
	size_t i, free_one = JOURNAL_SLOTS;

	for (i = 0; i < JOURNAL_SLOTS; i++) {
		if (!m->slots[i].used) {
			if (free_one == JOURNAL_SLOTS)
				free_one = i;
			continue;
		}
		if (m->slots[i].stream == stream && m->slots[i].seq == seq
		    && memcmp(m->slots[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			free_one = i;
			break;
		}
	}
	if (free_one == JOURNAL_SLOTS || len > FZN_RECORD_MAX_LEN)
		return 0;
	m->slots[free_one].used = 1;
	memcpy(m->slots[free_one].issuer, issuer, FZN_PUBKEY_LEN);
	m->slots[free_one].stream = stream;
	m->slots[free_one].seq = seq;
	memcpy(m->slots[free_one].bytes, bytes, len);
	m->slots[free_one].len = len;
	return 1;
}

static int record_get(void *ctx, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream,
                      uint64_t seq, uint8_t *out, size_t cap, size_t *len_out, int *found_out)
{
	struct record_mem *m = ctx;
	size_t i;

	*found_out = 0;
	for (i = 0; i < JOURNAL_SLOTS; i++)
		if (m->slots[i].used && m->slots[i].stream == stream && m->slots[i].seq == seq
		    && memcmp(m->slots[i].issuer, issuer, FZN_PUBKEY_LEN) == 0) {
			*found_out = 1;
			if (m->slots[i].len > cap)
				return 0;
			memcpy(out, m->slots[i].bytes, m->slots[i].len);
			*len_out = m->slots[i].len;
			return 1;
		}
	return 0;
}

static fzn_hash_ops_t hash_ops;
static fzn_agree_ops_t agree_ops;
static fzn_random_ops_t rng_ops;

static int node_up(struct node *n)
{
	fzn_node_identity_env_t env;

	memset(n, 0, sizeof(*n));
	n->ops.load = mem_load;
	n->ops.save = mem_save;
	n->ops.list = mem_list;
	n->ops.ctx = &n->store;
	fzn_sign_monocypher_init(&n->sign, &n->signer);
	fzn_sign_monocypher_seat_init(&n->seat, &n->signer);
	fzn_trust_init(&n->trust);
	env.store = &n->ops;
	env.rng = &rng_ops;
	env.seat = &n->seat;
	env.sign = &n->sign;
	env.hash = &hash_ops;
	env.agree = &agree_ops;
	env.log = NULL;
	n->record_ops.put = record_put;
	n->record_ops.get = record_get;
	n->record_ops.ctx = &n->records;
	return fzn_node_identity_create(&env, 1000u, &n->agree_secret, &n->trust, &n->id)
	               == FZN_NODE_IDENTITY_OK
	       && fzn_node_journal_init_store(&n->journal, &n->record_ops, &n->sign, &hash_ops)
	                  == FZN_NODE_JOURNAL_OK;
}

/* ---- the journal between test nodes, sec 505 ---------------------------- */

/* What a node's roots tell its journal: each act's object, as the daemon's
 * hook writes it. */
static int journal_logged(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN],
                          const fzn_sign_ops_t *sign, uint8_t kind,
                          const uint8_t act[FZN_ROOT_ACT_ID_LEN], const uint8_t *record,
                          size_t len)
{
	(void)kind;
	(void)act;
	return fzn_node_journal_append_object((fzn_node_journal_t *)ctx, pubkey, sign, record, len,
	                                      1000u, NULL)
	       == FZN_NODE_JOURNAL_OK;
}

/* `roots` log into `n`'s journal from here on. */
static void journal_hook(struct node *n, fzn_node_roots_t *roots)
{
	roots->logged = journal_logged;
	roots->logged_ctx = &n->journal;
}

/* `roots` for `n`, logging into its journal and, since sec 506, judging
 * cuts by it: what every node's roots do in this suite, as the daemon's do. */
static fzn_node_roots_err_t roots_of(fzn_node_roots_t *roots, const uint8_t genesis[FZN_PUBKEY_LEN],
                                     struct node *n)
{
	fzn_node_roots_err_t err = fzn_node_roots_init(roots, genesis, &n->sign, &hash_ops);

	if (err == FZN_NODE_ROOTS_OK) {
		journal_hook(n, roots);
		err = fzn_node_roots_set_journal(roots, &n->journal);
	}
	return err;
}

/* A grant `n` made, logged by `roots` as its act -- what the admin verb and
 * `fuzznetd --pair` do, and `fzn_node_pair` does not. */
static int log_grant_of(struct node *n, fzn_node_roots_t *roots, const uint8_t hop[FZN_HOP_LEN])
{
	return fzn_node_roots_log_signed(roots, &n->ops, n->id.pubkey, &n->sign, n->id.pubkey,
	                                 (uint8_t)FZN_ROOT_ACT_GRANT, hop, FZN_HOP_LEN)
	       == FZN_NODE_ROOTS_OK;
}

static int journal_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                       size_t reply_cap, size_t *reply_len)
{
	*reply_len = fzn_node_journal_answer((fzn_node_journal_t *)ctx, request, request_len, reply,
	                                     reply_cap);
	return *reply_len != 0u;
}

/* How far `n`'s journal holds `key`'s estate stream: 0 when not followed. */
static uint64_t received_of(const struct node *n, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t e;

	for (e = 0; e < n->journal.journal.used; e++)
		if (memcmp(n->journal.journal.entries[e].issuer, key, FZN_PUBKEY_LEN) == 0)
			return n->journal.journal.entries[e].received;
	return 0;
}

/* What a node applies its journal to: `revs` under root R, with member
 * grants of `cap`. */
static void apply_to(fzn_node_apply_t *ap, fzn_revocation_store_t *revs,
                     const uint8_t root[FZN_PUBKEY_LEN], const fzn_cap_id_t *cap)
{
	memset(ap, 0, sizeof(*ap));
	ap->revocations = revs;
	ap->root = root;
	ap->capability = cap;
}

/* THE ACT LOG IS THE JOURNAL, sec 508: every record `n` holds, of every
 * stream -- what a roots' log count was. */
static uint64_t journal_total(const struct node *n)
{
	uint64_t total = 0;
	size_t e;

	for (e = 0; e < n->journal.journal.used; e++)
		total += n->journal.journal.entries[e].received;
	return total;
}

/* How many of `key`'s records `n` holds whose kind -- its object's tag -- is
 * `kind`. */
static size_t kinds_of(struct node *n, const uint8_t key[FZN_PUBKEY_LEN], uint32_t kind)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint64_t seq, top = received_of(n, key);
	size_t count = 0;

	for (seq = 1u; seq <= top; seq++) {
		fzn_record_t rec;

		if (fzn_record_store_get(&n->journal.store, key, FZN_NODE_JOURNAL_STREAM, seq, buf,
		                         sizeof(buf), &rec) == FZN_RECORD_STORE_OK
		    && fzn_record_kind(rec) == kind)
			count++;
	}
	return count;
}

/* `into` APPLIES WHAT IT HOLDS: `ap` names the subsystems; its journal is
 * set here. */
static int apply_at(struct node *into, fzn_node_apply_t *ap, fzn_node_apply_tally_t *t)
{
	int ok;

	ap->journal = &into->journal;
	ap->store = &into->ops;
	ap->sign = &into->sign;
	ap->hash = &hash_ops;
	/* THE NODE'S OWN INDEX, as the daemon's one context has. */
	ap->grants = into->grants;
	ap->grants_cap = FZN_NODE_APPLY_GRANTS_MAX;
	ap->grants_used = into->grants_used;
	ok = fzn_node_apply_round(ap, t) == FZN_NODE_PULL_OK;
	into->grants_used = ap->grants_used;
	return ok;
}

/* CARRY: `into` follows every stream `from` holds, pulls them through the
 * exchange as a remote hop would carry it, and applies. */
static int carry(struct node *from, struct node *into, fzn_node_apply_t *ap,
                 fzn_node_apply_tally_t *t)
{
	static uint8_t reply[8192];
	fzn_exchange_tally_t xt;
	size_t e;

	for (e = 0; e < from->journal.journal.used; e++)
		if (fzn_node_journal_follow(&into->journal, from->journal.journal.entries[e].issuer, NULL)
		    != FZN_NODE_JOURNAL_OK)
			return 0;
	if (fzn_node_journal_pull(&into->journal, journal_ask, &from->journal, reply, sizeof(reply),
	                          &xt) != FZN_EXCHANGE_OK || xt.refused || xt.forks)
		return 0;
	return apply_at(into, ap, t);
}

static fzn_authz_verdict_t node_decides(const struct node *n, const fzn_cap_id_t *required,
                                        const fzn_node_peer_t *peer, uint64_t now)
{
	fzn_node_config_t config;
	fzn_chain_hop_t hops[FZN_CHAIN_MAX_HOPS];
	size_t i;

	memset(&config, 0, sizeof(config));
	config.serves_remote = 1;
	config.remote_capability = *required;
	memcpy(config.root, n->id.pubkey, FZN_PUBKEY_LEN);
	for (i = 0; i < peer->hop_count; i++)
		if (fzn_hop_open(peer->hop_bytes[i], FZN_HOP_LEN, &hops[i]) != FZN_CHAIN_OK)
			return FZN_AUTHZ_DENIED;
	return fzn_node_decide(&config, FZN_ORIGIN_REMOTE, hops, peer->hop_count, now, &n->sign,
	                       NULL, NULL);
}

/* ---- the exchange: a device asks through its stored pairing ----------- */

static const uint8_t PING[] = { 'p', 'i', 'n', 'g' };
static const uint8_t PONG[] = { 'p', 'o', 'n', 'g' };
static int handler_granted;
/* How many times `answer` answered: a resend run twice shows here. */
static int again_asked;
static size_t again_len;

static int again_refused(void *ctx, const uint8_t *sender, const fzn_udp_addr_t *from, size_t len)
{
	(void)ctx;
	(void)from;
	(void)sender;
	again_asked++;
	again_len = len;
	return 0;
}

static int handler_runs;
static int handler_denied;

static size_t answer(void *ctx, fzn_node_remote_result_t result, const fzn_opened_t *req,
                     uint8_t *reply, size_t reply_cap)
{
	(void)ctx;
	(void)req;
	if (result == FZN_NODE_REMOTE_DENIED)
		handler_denied = 1;
	if (result != FZN_NODE_REMOTE_GRANTED || reply_cap < sizeof(PONG))
		return 0;
	handler_granted = 1;
	handler_runs++;
	memcpy(reply, PONG, sizeof(PONG));
	return sizeof(PONG);
}

static uint64_t fixed_clock(void)
{
	return 3000u;
}

/* A REPLY IN PIECES, sec 1214: 2000 bytes, two pieces, which the test's
 * one 2048-byte reassembly slot holds; a byte each of its offset. */
#define BIG_REPLY 2000u

static size_t answer_big(void *ctx, fzn_node_remote_result_t result, const fzn_opened_t *req,
                         uint8_t *reply, size_t reply_cap)
{
	size_t i;

	(void)ctx;
	(void)req;
	if (result != FZN_NODE_REMOTE_GRANTED || reply_cap < BIG_REPLY)
		return 0;
	handler_runs++;
	for (i = 0; i < BIG_REPLY; i++)
		reply[i] = (uint8_t)(i * 7u);
	return BIG_REPLY;
}

/* A HANDLER THAT RELOADS THE RUNNING PEER SET while it answers, as pairing
 * a device from inside a request does: the slot the request's peer was
 * found in now holds another peer's session. sec 614. */
static fzn_node_peer_t *reloading_slot;

static size_t answer_reloading(void *ctx, fzn_node_remote_result_t result,
                               const fzn_opened_t *req, uint8_t *reply, size_t reply_cap)
{
	size_t n = answer(ctx, result, req, reply, reply_cap);

	if (reloading_slot) {
		memset(reloading_slot->recv_key, 0x77, sizeof(reloading_slot->recv_key));
		memset(reloading_slot->recv_ckey, 0x77, sizeof(reloading_slot->recv_ckey));
		memset(reloading_slot->sender, 0x77, sizeof(reloading_slot->sender));
	}
	return n;
}

static uint16_t port_of(int fd)
{
	struct sockaddr_storage ss;
	socklen_t len = sizeof(ss);

	if (getsockname(fd, (struct sockaddr *)&ss, &len) != 0)
		return 0;
	return ntohs(((struct sockaddr_in *)&ss)->sin_port);
}

/* A REPLY IN TWO PIECES to a new message of `caller`'s, `*msg`, sent from
 * the node's socket as the node seals one: 16 bytes whole. A reply of one
 * piece skips the caller's table (sec 742), so the cases that show a held
 * slot refusing the next reply need one that takes a slot. */
static int reply_in_two(const fzn_node_peer_t *peer, const uint8_t node_pubkey[FZN_PUBKEY_LEN],
                        const fzn_aead_ops_t *aead, int node_fd, fzn_caller_t *caller,
                        uint32_t *msg)
{
	static const uint8_t HALVES[16] = { 'f', 'i', 'r', 's', 't', 'h', 'a', 'l',
	                                    'l', 'a', 's', 't', 'h', 'a', 'l', 'f' };
	uint8_t frame[FZN_UDP_DATAGRAM_MAX];
	size_t flen = 0;
	fzn_udp_addr_t to;
	uint16_t i;

	if (fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(caller->fd), &to) != FZN_UDP_OK)
		return 0;
	*msg = caller->next_msg++;
	for (i = 0; i < 2u; i++)
		if (fzn_node_seal_reply_chunk(peer, node_pubkey, HALVES + 8u * i, 8u, *msg, i, 2u, 0u,
		                              &hash_ops, &rng_ops, aead, frame, sizeof(frame), &flen)
		            != 0
		    || fzn_udp_send(node_fd, &to, frame, flen) != FZN_UDP_OK)
			return 0;
	return 1;
}

/* THE ASKS TEST'S CLOCK AND CALLBACK, sec 636. */
static uint64_t ask_now;
static int answers, failures_seen;

static uint64_t ask_clock(void)
{
	return ask_now;
}

static int hold_all(void *ctx, const fzn_caller_t *caller, const uint8_t *request, size_t request_len)
{
	(void)ctx;
	(void)caller;
	return request && request_len;
}

/* WHAT IS ANSWERED ALREADY, sec 2174: the next `known_left` requests, with PONG. */
static int known_left, learnt;

static int known_once(void *ctx, const fzn_caller_t *caller, const uint8_t *request, size_t request_len,
                      const uint8_t **reply, size_t *reply_len)
{
	(void)ctx;
	(void)caller;
	(void)request;
	(void)request_len;
	if (!known_left)
		return 0;
	known_left--;
	*reply = PONG;
	*reply_len = sizeof(PONG);
	return 1;
}

static void learn_one(void *ctx, const uint8_t *request, size_t request_len, const uint8_t *reply, size_t reply_len)
{
	(void)ctx;
	learnt += request_len == sizeof(PING) && memcmp(request, PING, sizeof(PING)) == 0 && reply_len == sizeof(PONG)
	          && memcmp(reply, PONG, sizeof(PONG)) == 0;
}

static void on_answer(void *ctx, const uint8_t *reply, size_t len)
{
	(void)ctx;
	if (reply && len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0)
		answers++;
	else if (!reply)
		failures_seen++;
}

/* A REPLY IN PIECES ANSWERED WHOLE, sec 1214: counted when it is the big one. */
static unsigned big_answers;

static void on_big_answer(void *ctx, const uint8_t *reply, size_t len)
{
	size_t i;

	(void)ctx;
	if (!reply || len != BIG_REPLY)
		return;
	for (i = 0; i < len; i++)
		if (reply[i] != (uint8_t)(i * 7u))
			return;
	big_answers++;
}

/* An ask's own resend, sec 756: counted. */
static unsigned agains;

static void count_again(void *ctx)
{
	(void)ctx;
	agains++;
}

/* A CONVERSATION'S STEP, sec 636: PING `want` times, each answer a PONG
 * counted, then over; an unanswered request ends it. */
struct pinging {
	int want, ponged, unanswered, overs;
};

static int ping_step(void *ctx, const uint8_t *reply, size_t reply_len, uint8_t *request,
                     size_t cap, size_t *request_len)
{
	struct pinging *p = ctx;

	if (!reply) {
		p->unanswered++;
		return 0;
	}
	if (reply_len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0)
		p->ponged++;
	if (p->ponged >= p->want || cap < sizeof(PING))
		return 0;
	memcpy(request, PING, sizeof(PING));
	*request_len = sizeof(PING);
	return 1;
}

static void ping_over(void *ctx)
{
	((struct pinging *)ctx)->overs++;
}

/* THE WHOLE POINT OF PAIRING, asserted as itself: the device, holding only
 * what it stored, asks the node, holding only what IT stored, and is
 * answered. Every value on both sides came out of a store. */
static void test_paired_stores_talk(struct node *node, struct node *device,
                                    const fzn_cap_id_t *cap)
{
	static fzn_node_peer_t peers[2];
	static fzn_replay_entry_t entries[128];
	fzn_replay_window_t replay;
	fzn_node_pairing_t pairing;
	fzn_node_state_t state = { 0 };
	fzn_caller_t caller;
	fzn_partial_t slots[1];
	static uint8_t slot_buf[1][2048];
	fzn_reasm_t table;
	fzn_aead_ops_t aead;
	fzn_udp_addr_t node_addr;
	uint8_t reply[FZN_NODE_REPLY_MAX];
	size_t reply_len = 0, loaded = 0;
	uint32_t msg = 0;
	int node_fd = -1, dev_fd = -1;

	fzn_aead_monocypher_init(&aead);
	CHECK(fzn_node_pairing_load(&device->ops, node->id.pubkey, &pairing) == FZN_PERSIST_OK,
	      "the device's stored pairing to the node would not load");
	CHECK(fzn_node_peers_load(&node->ops, peers, 2, &loaded) == FZN_PERSIST_OK && loaded == 1u,
	      "fixture: the node's stored peer would not load");
	CHECK(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &node_fd) == FZN_UDP_OK
	              && fzn_udp_bind(AF_INET, "127.0.0.1", 0, &dev_fd) == FZN_UDP_OK
	              && fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(node_fd), &node_addr)
	                         == FZN_UDP_OK,
	      "fixture: loopback sockets would not bind");
	CHECK(fzn_replay_init(&replay, entries, 128, 100000u) == FZN_FRESH_OK
	              && fzn_reasm_slot_init(&slots[0], slot_buf[0], sizeof(slot_buf[0]))
	                         == FZN_REASM_OK
	              && fzn_reasm_init(&table, slots, 1, 1u, 60u) == FZN_REASM_OK,
	      "fixture: replay window or reassembly table would not initialise");

	memset(&state, 0, sizeof(state));
	state.config.serves_remote = 1;
	state.config.remote_capability = *cap;
	memcpy(state.config.root, node->id.pubkey, FZN_PUBKEY_LEN);
	memcpy(state.node_pubkey, node->id.pubkey, FZN_PUBKEY_LEN);
	state.listen_fd = -1;
	state.udp_fd = node_fd;
	/* ONE DATAGRAM A PASS, sec 1594: the cases step a request's pieces. */
	state.datagrams_a_pass = 1u;
	state.peers = peers;
	state.peer_count = loaded;
	state.hash = &hash_ops;
	state.aead = &aead;
	state.sign = &node->sign;
	state.rng = &rng_ops;
	state.clock = fixed_clock;
	state.replay = &replay;
	state.on_remote = answer;

	memset(&caller, 0, sizeof(caller));
	fzn_node_pairing_caller(&pairing, device->id.pubkey, &caller);
	caller.fd = dev_fd;
	caller.node = node_addr;
	caller.hash = &hash_ops;
	caller.aead = &aead;
	caller.rng = &rng_ops;
	caller.reasm = &table;
	caller.hops = 1u;

	handler_granted = 0;
	CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK,
	      "the device could not send through its stored pairing");
	CHECK(fzn_node_run_once(&state, 1000) == 1, "the node did not serve the datagram");
	CHECK(handler_granted, "the node did not grant the paired device");
	CHECK(fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
	              == FZN_CALLER_OK
	              && reply_len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0,
	      "the device was not answered, so the two stored halves of a pairing do not "
	      "make a working pair");

	/* ---- ANOTHER WAY OUT, sec 1036: a caller's `out` takes each frame in place
	 * of its socket -- here sending it on itself, so the node still answers --
	 * and a hook that will not send makes the send fail. */
	{
		uint32_t way_msg = 0;

		out_frames = 0;
		out_refuse = 0;
		caller.out = counting_out;
		caller.out_ctx = &out_last_msg;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &way_msg) == FZN_CALLER_OK
		              && out_frames == 1u && out_last_msg == way_msg,
		      "a caller's out hook did not take the request's one frame, under its message");
		CHECK(fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, way_msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK,
		      "a request sent by the out hook was not answered");
		out_refuse = 1;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &way_msg)
		              == FZN_CALLER_ERR_SEND,
		      "a hook that would not send was taken as sent");
		caller.out = NULL;
		caller.out_ctx = NULL;
	}

	/* ---- A PARTIAL LEFT IN A ONE-SLOT TABLE AGES OUT, sec 737: a piece of
	 * a reply that came after its ask was forgotten, its partner lost,
	 * holds the node's one slot here. The caller passed 0 as the time, so
	 * nothing in its table expired and every later reply from the node was
	 * refused at quota for good. The control first: a partial held now
	 * does refuse the next reply, so the plant is what the second case
	 * removes. */
	{
		static const uint8_t PIECE[1] = { 'x' };
		fzn_partial_t *held = NULL;
		uint64_t t = (uint64_t)time(NULL);

		CHECK(fzn_reasm_accept(&table, caller.answerer, 999999u, 0u, 2u, PIECE, sizeof(PIECE),
		                       0u, t, &held)
		                      == FZN_REASM_OK
		              && reply_in_two(&peers[0], node->id.pubkey, &aead, node_fd, &caller, &msg)
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_ERR_REASSEMBLY,
		      "control: a partial held now did not take the node's one slot here");
		fzn_caller_forget(&caller, msg);
		{
			uint32_t got = 0;

			/* Its second piece, dropped as late. */
			(void)fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 200u);
		}
		CHECK(fzn_reasm_forget(&table, caller.answerer, 999999u) == 1u,
		      "control: the partial planted was not there to forget");
		CHECK(fzn_reasm_accept(&table, caller.answerer, 999999u, 0u, 2u, PIECE, sizeof(PIECE),
		                       0u, t - 120u, &held)
		                      == FZN_REASM_OK
		              && reply_in_two(&peers[0], node->id.pubkey, &aead, node_fd, &caller, &msg)
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == 16u,
		      "a partial past its hold kept the node's one slot here, and its reply was "
		      "refused: the caller's reassembly is not told the time");
	}

	/* ---- A REPLY OF ONE PIECE PASSES ANOTHER'S PARTIAL, sec 742: a round
	 * target's caller has one slot, and two asks of a round may be in
	 * flight on it. While one's reply of two pieces was short a piece,
	 * the other's reply of one was refused at quota, and the peer was
	 * passed over for the round. The control is the case above: a reply
	 * that takes a slot is refused behind a held partial. */
	{
		static const uint8_t PIECE[1] = { 'x' };
		fzn_partial_t *held = NULL;

		CHECK(fzn_reasm_accept(&table, caller.answerer, 999998u, 0u, 2u, PIECE, sizeof(PIECE),
		                       0u, (uint64_t)time(NULL), &held)
		                      == FZN_REASM_OK
		              && fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0,
		      "a reply of one piece was refused behind another message's partial");
		CHECK(fzn_reasm_forget(&table, caller.answerer, 999998u) == 1u,
		      "fixture: the partial planted was not there to forget");
	}

	/* ---- A LATE PIECE OF A MESSAGE GIVEN UP ON IS DROPPED, sec 737: the
	 * half of a two-piece reply that comes after its ask was forgotten,
	 * its partner lost, never takes the node's one slot here. The control
	 * first: a stray piece of a message not given up on is still taken,
	 * holds the slot, and the next reply is refused -- so what the second
	 * case drops is what would otherwise have held it. Sealed as the node
	 * seals a reply, under its peer record for the device. */
	{
		static const uint8_t HALF[8] = { 'l', 'a', 't', 'e', 'h', 'a', 'l', 'f' };
		uint8_t frame[FZN_UDP_DATAGRAM_MAX];
		size_t flen = 0;
		fzn_udp_addr_t dev_addr;
		uint32_t stray, got = 0;
		unsigned long pieces, late;

		CHECK(fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(dev_fd), &dev_addr) == FZN_UDP_OK,
		      "fixture: the device's address would not resolve");
		stray = caller.next_msg++;
		pieces = caller.pieces;
		CHECK(fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, HALF, sizeof(HALF), stray,
		                                0u, 2u, 0u, &hash_ops, &rng_ops, &aead, frame,
		                                sizeof(frame), &flen)
		                      == 0
		              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
		              && reply_in_two(&peers[0], node->id.pubkey, &aead, node_fd, &caller, &msg)
		              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_ERR_REASSEMBLY
		              && caller.pieces == pieces + 1u,
		      "control: a stray piece of a message not given up on did not take the node's one "
		      "slot here");
		fzn_caller_forget(&caller, stray);
		fzn_caller_forget(&caller, msg);
		/* The control reply's second piece, dropped as late here so the
		 * count below sees only its own. */
		(void)fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 200u);

		stray = caller.next_msg++;
		fzn_caller_forget(&caller, stray);
		late = caller.late;
		CHECK(fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, HALF, sizeof(HALF), stray,
		                                0u, 2u, 0u, &hash_ops, &rng_ops, &aead, frame,
		                                sizeof(frame), &flen)
		                      == 0
		              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
		              && reply_in_two(&peers[0], node->id.pubkey, &aead, node_fd, &caller, &msg)
		              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && got == msg && reply_len == 16u && caller.late == late + 1u,
		      "a late piece of a message given up on took the node's one slot here, and the "
		      "next reply was refused");

		/* AND NOT DROPPED ONCE AWAITED AGAIN: a message given up on and
		 * sent again under its number is answered to a loop's wait, and
		 * one given up on and then waited for again is answered too. */
		stray = caller.next_msg++;
		fzn_caller_forget(&caller, stray);
		CHECK(fzn_caller_resend(&caller, PING, sizeof(PING), 3500u, stray) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && got == stray && reply_len == sizeof(PONG),
		      "a message given up on and sent again was dropped as late");
		stray = caller.next_msg++;
		CHECK(fzn_caller_resend(&caller, PING, sizeof(PING), 3500u, stray) == FZN_CALLER_OK,
		      "fixture: a request under a number of its own would not send");
		fzn_caller_forget(&caller, stray);
		CHECK(fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, stray, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG),
		      "a message given up on and then waited for again was dropped as late");

		/* A RELAY'S WORD, sec 754: a request sealed for the node is handed
		 * to a relay as the relay's own message, and the relay answers that
		 * under its own session, which this caller cannot open. With
		 * `via_set` the answer is the awaited one's -- `denied`, or `ok` and
		 * then the node's own answer still taken, the message not settled
		 * by the relay's word. Without it the relay's frame does not open.
		 * The relay's session is a peer record with keys of its own. */
		{
			static const uint8_t NO[] = "denied over this host's relay quota\n";
			static const uint8_t OK[] = "ok\n";
			fzn_node_peer_t relay = peers[0];
			uint32_t inner, outer = 77777u;
			unsigned long unopened;

			memset(relay.recv_key, 0x6d, sizeof(relay.recv_key));
			memset(relay.recv_ckey, 0x6e, sizeof(relay.recv_ckey));
			inner = caller.next_msg++;
			caller.via_set = 1;
			memcpy(caller.via_key, relay.recv_key, sizeof(caller.via_key));
			memcpy(caller.via_ckey, relay.recv_ckey, sizeof(caller.via_ckey));
			caller.via_msg = outer;
			caller.as_msg = inner;
			CHECK(fzn_node_seal_reply_chunk(&relay, node->id.pubkey, NO, sizeof(NO) - 1u, outer,
			                                0u, 1u, 0u, &hash_ops, &rng_ops, &aead, frame,
			                                sizeof(frame), &flen)
			                      == 0
			              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
			              && fzn_caller_recv(&caller, inner, reply, sizeof(reply), &reply_len, 2000u)
			                         == FZN_CALLER_OK
			              && reply_len == sizeof(NO) - 1u && memcmp(reply, NO, reply_len) == 0
			              && !caller.via_set,
			      "a relay's refusal was not taken as the answer to the message it carried");

			inner = caller.next_msg++;
			caller.via_set = 1;
			caller.via_msg = ++outer;
			caller.as_msg = inner;
			CHECK(fzn_node_seal_reply_chunk(&relay, node->id.pubkey, OK, sizeof(OK) - 1u, outer,
			                                0u, 1u, 0u, &hash_ops, &rng_ops, &aead, frame,
			                                sizeof(frame), &flen)
			                      == 0
			              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
			              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len,
			                                     2000u)
			                         == FZN_CALLER_OK
			              && got == inner && reply_len == 3u
			              && fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, HALF,
			                                           sizeof(HALF), inner, 0u, 1u, 0u, &hash_ops,
			                                           &rng_ops, &aead, frame, sizeof(frame), &flen)
			                         == 0
			              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
			              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len,
			                                     2000u)
			                         == FZN_CALLER_OK
			              && got == inner && reply_len == sizeof(HALF),
			      "after a relay's ok, the node's own answer to the message was not taken");

			unopened = caller.unopened;
			CHECK(fzn_node_seal_reply_chunk(&relay, node->id.pubkey, NO, sizeof(NO) - 1u, outer,
			                                0u, 1u, 0u, &hash_ops, &rng_ops, &aead, frame,
			                                sizeof(frame), &flen)
			                      == 0
			              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
			              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len,
			                                     300u)
			                         == FZN_CALLER_ERR_TIMEOUT
			              && caller.unopened == unopened + 1u,
			      "a relay's frame opened with no relayed message awaited");
		}

		/* SEALED AGAIN UNDER ITS MESSAGE, sec 756: what a relayed resend
		 * carries opens under the caller's session as the message given,
		 * and the next message is not moved. */
		{
			fzn_opened_t opened;
			uint32_t next = caller.next_msg;

			CHECK(fzn_caller_seal_as(&caller, PING, sizeof(PING), 3500u, 31337u, frame,
			                         sizeof(frame), &flen)
			                      == FZN_CALLER_OK
			              && fzn_seal_open(frame, flen, caller.send_key, caller.send_ckey,
			                               caller.hash, caller.aead, &opened)
			                         == FZN_SEAL_OK
			              && opened.msg == 31337u && caller.next_msg == next,
			      "a request sealed again did not open as the message given, or moved the next");
		}

		/* AND ONE ANSWERED ALREADY: a resend's kept reply sends every piece
		 * again, and one arriving after the answer must not start a partial
		 * that holds the node's one slot here. */
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK,
		      "fixture: a message would not be answered");
		stray = msg;
		late = caller.late;
		CHECK(fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, HALF, sizeof(HALF), stray,
		                                0u, 2u, 0u, &hash_ops, &rng_ops, &aead, frame,
		                                sizeof(frame), &flen)
		                      == 0
		              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
		              && reply_in_two(&peers[0], node->id.pubkey, &aead, node_fd, &caller, &msg)
		              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && got == msg && reply_len == 16u && caller.late == late + 1u,
		      "a late piece of a message answered already took the node's one slot here");
	}

	/* ---- A CALLER BUILT AGAIN NUMBERS ON, sec 737: a sibling's target is
	 * built again each round from its pairing, on the same socket. Built
	 * from 0, a late one-piece reply to the old caller's message 0 is
	 * taken as the answer to the new caller's message 0 -- a different
	 * request -- and that is the control. Carried, the new caller numbers
	 * on, and a late piece of a message the old one gave up on is dropped
	 * as late. */
	{
		static const uint8_t STALE[5] = { 's', 't', 'a', 'l', 'e' };
		uint8_t frame[FZN_UDP_DATAGRAM_MAX];
		size_t flen = 0;
		fzn_udp_addr_t dev_addr;
		fzn_caller_t again;
		uint32_t given_up, got = 0;

		CHECK(fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(dev_fd), &dev_addr) == FZN_UDP_OK,
		      "fixture: the device's address would not resolve");
		memset(&again, 0, sizeof(again));
		fzn_node_pairing_caller(&pairing, device->id.pubkey, &again);
		again.fd = dev_fd;
		again.node = node_addr;
		again.hash = &hash_ops;
		again.aead = &aead;
		again.rng = &rng_ops;
		again.reasm = &table;
		again.hops = 1u;
		again.next_msg = 7u;
		CHECK(fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, STALE, sizeof(STALE), 7u, 0u,
		                                1u, 0u, &hash_ops, &rng_ops, &aead, frame, sizeof(frame),
		                                &flen)
		                         == 0
		              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
		              && fzn_caller_send(&again, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && msg == 7u && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&again, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(STALE) && memcmp(reply, STALE, sizeof(STALE)) == 0,
		      "control: a caller built again on a number used did not take a late reply to "
		      "the old message as its own answer");
		/* The node's own answer to it, still on the socket, read away. */
		(void)fzn_caller_recv(&again, msg, reply, sizeof(reply), &reply_len, 500u);

		/* A HOST STARTED AGAIN, sec 910: on a new port, asking what its last
		 * run asked, its reply still kept. Both begin somewhere of their own,
		 * so the second is a new request: run and answered, not taken for a
		 * stranger's copy of the first. */
		{
			int restarted_fd[2] = { -1, -1 };
			uint32_t first_msg = 0;
			int r;

			for (r = 0; r < 2; r++) {
				CHECK(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &restarted_fd[r]) == FZN_UDP_OK,
				      "fixture: a restarted host's socket would not bind");
				memset(&again, 0, sizeof(again));
				fzn_node_pairing_caller(&pairing, device->id.pubkey, &again);
				again.fd = restarted_fd[r];
				again.node = node_addr;
				again.hash = &hash_ops;
				again.aead = &aead;
				again.rng = &rng_ops;
				again.reasm = &table;
				again.hops = 1u;
				CHECK(fzn_caller_send(&again, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
				              && fzn_node_run_once(&state, 1000) == 1
				              && fzn_caller_recv(&again, msg, reply, sizeof(reply), &reply_len,
				                                 1000u)
				                         == FZN_CALLER_OK
				              && reply_len == sizeof(PONG)
				              && memcmp(reply, PONG, sizeof(PONG)) == 0 && msg != 0u
				              && (r == 0 || msg != first_msg),
				      "a host started again and repeating its first request, on a new port, "
				      "went unanswered");
				first_msg = msg;
			}
			close(restarted_fd[0]);
			close(restarted_fd[1]);
		}

		given_up = caller.next_msg++;
		fzn_caller_forget(&caller, given_up);
		memset(&again, 0, sizeof(again));
		fzn_node_pairing_caller(&pairing, device->id.pubkey, &again);
		again.fd = dev_fd;
		again.node = node_addr;
		again.hash = &hash_ops;
		again.aead = &aead;
		again.rng = &rng_ops;
		again.reasm = &table;
		again.hops = 1u;
		fzn_caller_carry(&again, &caller);
		CHECK(again.next_msg == caller.next_msg
		              && fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, STALE, sizeof(STALE),
		                                           given_up, 0u, 1u, 0u, &hash_ops, &rng_ops,
		                                           &aead, frame, sizeof(frame), &flen)
		                         == 0
		              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
		              && fzn_caller_send(&again, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && msg == caller.next_msg && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv_any(&again, &got, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && got == msg && reply_len == sizeof(PONG)
		              && memcmp(reply, PONG, sizeof(PONG)) == 0 && again.late == 1u,
		      "a caller built again and carried did not number on, or took a late piece of a "
		      "message given up on");
		caller.next_msg = again.next_msg;
	}

	/* ---- A BRANCH NUMBERS APART, sec 1593: a copy of the caller on a socket
	 * of its own, asking while the caller asks, sends under numbers of its own
	 * and both are answered, each on its own socket. Numbered on from the
	 * caller's, the two sent the same number and an answer routed by it went
	 * to the other's socket (fuzzypickles' inbox 20261201T1121Z). */
	{
		fzn_caller_t branch;
		int branch_fd = -1;
		uint32_t mine = 0, theirs = 0;
		uint8_t reply_b[64];
		size_t reply_b_len = 0;

		CHECK(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &branch_fd) == FZN_UDP_OK,
		      "fixture: the branch's socket would not bind");
		fzn_caller_branch(&branch, &caller, branch_fd, &table);
		CHECK(branch.fd == branch_fd && branch.reasm == &table && branch.sends == 0u
		              && branch.forgotten_used == 0u
		              && (uint32_t)(branch.next_msg - caller.next_msg + (1u << 30)) >= (1u << 31),
		      "a branch kept the caller's socket, counts or forgotten messages, or numbered "
		      "near it");
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &theirs) == FZN_CALLER_OK
		              && fzn_caller_send(&branch, PING, sizeof(PING), 3500u, &mine) == FZN_CALLER_OK
		              && mine != theirs && fzn_node_run_once(&state, 1000) == 1
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&branch, mine, reply_b, sizeof(reply_b), &reply_b_len, 2000u)
		                         == FZN_CALLER_OK
		              && fzn_caller_recv(&caller, theirs, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_b_len == sizeof(PONG) && reply_len == sizeof(PONG),
		      "a branch asking beside its caller was not answered on its own socket under a "
		      "number of its own");
		if (branch_fd >= 0)
			fzn_udp_close(branch_fd);
	}

	/* ---- NO ANSWER IS TAKEN FOR ONE, sec 737: the session key is one key
	 * both ways, so a hello or a request the peer sends to this caller's
	 * socket opens here. A copy of the caller, sending from the node's
	 * socket to the device's, makes both. A hello must not end the wait,
	 * and a request under the awaited number must not be its answer. */
	{
		static const uint8_t ASKED[4] = { 'a', 's', 'k', '!' };
		fzn_udp_addr_t dev_addr;
		fzn_caller_t echo;
		unsigned long unasked;
		uint32_t theirs = 0;

		CHECK(fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(dev_fd), &dev_addr) == FZN_UDP_OK,
		      "fixture: the device's address would not resolve");
		echo = caller;
		echo.fd = node_fd;
		echo.node = dev_addr;
		unasked = caller.unasked;
		CHECK(fzn_caller_hello(&echo, node_fd, 3500u) == FZN_CALLER_OK
		              && fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG) && caller.unasked == unasked + 1u,
		      "a hello reaching the caller ended its wait, or was taken for an answer");
		/* AND ONE UNDER NO CAPABILITY, as an answer is: only its kind says
		 * it is no answer. */
		memset(&echo.capability, 0, sizeof(echo.capability));
		unasked = caller.unasked;
		CHECK(fzn_caller_hello(&echo, node_fd, 3500u) == FZN_CALLER_OK
		              && fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG) && caller.unasked == unasked + 1u,
		      "a hello under no capability ended the caller's wait");
		echo.capability = caller.capability;

		echo.next_msg = caller.next_msg;
		unasked = caller.unasked;
		CHECK(fzn_caller_send(&echo, ASKED, sizeof(ASKED), 3500u, &theirs) == FZN_CALLER_OK
		              && fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && theirs == msg && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0
		              && caller.unasked == unasked + 1u,
		      "the peer's own request under the awaited number was taken as its answer");
	}

	/* ---- ONE CLOCK FOR A SHARED TABLE, sec 737: two callers on one table,
	 * the second's peer 120 s ahead. The first holds half a reply; the
	 * second takes an answer, and its sweep runs at its `now`. In its own
	 * peer's terms that was past the first's 60 s hold, and released the
	 * partial, so the reply never completed (review, 2026-10-28). */
	{
		static const uint8_t FIRST[8] = { 'f', 'i', 'r', 's', 't', 'h', 'a', 'f' };
		static const uint8_t SECOND[3] = { 'e', 'n', 'd' };
		uint8_t frame[FZN_UDP_DATAGRAM_MAX];
		size_t flen = 0;
		fzn_udp_addr_t dev_addr;
		fzn_caller_t ahead;
		uint32_t held, got = 0;
		/* A TABLE TWO CALLERS SHARE, two slots and two a sender, as the
		 * contact hosts' and the fetch links' are. */
		static fzn_partial_t two[2];
		static uint8_t two_buf[2][2048];
		fzn_reasm_t shared;
		fzn_reasm_t *was = caller.reasm;

		CHECK(fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(dev_fd), &dev_addr) == FZN_UDP_OK
		              && fzn_reasm_slot_init(&two[0], two_buf[0], sizeof(two_buf[0])) == FZN_REASM_OK
		              && fzn_reasm_slot_init(&two[1], two_buf[1], sizeof(two_buf[1])) == FZN_REASM_OK
		              && fzn_reasm_init(&shared, two, 2, 2u, 60u) == FZN_REASM_OK,
		      "fixture: the device's address, or a shared table");
		caller.reasm = &shared;
		held = caller.next_msg++;
		CHECK(fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, FIRST, sizeof(FIRST), held,
		                                0u, 2u, 0u, &hash_ops, &rng_ops, &aead, frame,
		                                sizeof(frame), &flen)
		                      == 0
		              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
		              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 300u)
		                         == FZN_CALLER_ERR_TIMEOUT,
		      "fixture: half a reply would not be held");
		/* SENT IN THE NODE'S TERMS, READ BY A CALLER WHOSE PEER IS AHEAD:
		 * only the reading side's clock touches the table. */
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1,
		      "fixture: the node did not serve the request");
		ahead = caller;
		ahead.clock_offset_ms = 120000;
		CHECK(fzn_caller_recv(&ahead, msg, reply, sizeof(reply), &reply_len, 2000u)
		              == FZN_CALLER_OK,
		      "fixture: the caller whose peer is ahead was not answered");
		CHECK(fzn_node_seal_reply_chunk(&peers[0], node->id.pubkey, SECOND, sizeof(SECOND), held,
		                                1u, 2u, 0u, &hash_ops, &rng_ops, &aead, frame,
		                                sizeof(frame), &flen)
		                      == 0
		              && fzn_udp_send(node_fd, &dev_addr, frame, flen) == FZN_UDP_OK
		              && fzn_caller_recv_any(&caller, &got, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && got == held && reply_len == sizeof(FIRST) + sizeof(SECOND),
		      "another caller on the table, its peer 120 s ahead, released this caller's half "
		      "a reply");
		caller.reasm = was;
	}

	/* ---- AWAITED BY THE LOOP, sec 636: two requests out at once on one
	 * caller, each answered to its own callback once the node has served
	 * them, and a third, never served, failed at its deadline. */
	{
		static fzn_node_asks_t asks;
		static uint8_t asks_reply[256];
		fzn_node_state_t client;
		int fd = -1;

		memset(&client, 0, sizeof(client));
		client.listen_fd = -1;
		client.udp_fd = -1;
		client.asks = &asks;
		fzn_node_asks_init(&asks, asks_reply, sizeof(asks_reply), ask_clock);
		answers = 0;
		failures_seen = 0;
		ask_now = 1000u;
		CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer,
		                         NULL)
		              && fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u,
		                                    on_answer, NULL)
		              && fzn_node_asks_pending(&asks) == 2u
		              && fzn_node_asks_fds(&asks, &fd, 1u) == 1u && fd == caller.fd,
		      "two requests were not both awaited on the one socket");
		(void)fzn_node_run_once(&state, 1000);
		(void)fzn_node_run_once(&state, 1000);
		/* THE CLIENT'S LOOP, polling what it awaits. */
		(void)fzn_node_run_once(&client, 1000);
		if (answers < 2)
			(void)fzn_node_run_once(&client, 1000);
		CHECK(answers == 2 && failures_seen == 0 && fzn_node_asks_pending(&asks) == 0u,
		      "the two requests' answers did not reach their callbacks");
		/* SENT BY THE CALLER, AWAITED HERE: a relayed request's shape. */
		{
			uint32_t sent = 0;

			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &sent) == FZN_CALLER_OK
			              && fzn_node_asks_await(&asks, &caller, sent, 2000u, on_answer, NULL)
			              && fzn_node_asks_pending(&asks) == 1u,
			      "a request sent by the caller was not awaited");
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == 3 && failures_seen == 0 && fzn_node_asks_pending(&asks) == 0u,
			      "the answer to a request sent by the caller did not reach its callback");
		}
		/* ANSWERED WHILE THE LOOP WAS HELD past its deadline: read before that is looked at. */
		{
			const int had = answers;

			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL),
			      "fixture: a request out");
			(void)fzn_node_run_once(&state, 1000);
			ask_now += 5000u;
			(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == had + 1 && failures_seen == 0 && fzn_node_asks_pending(&asks) == 0u,
			      "an answer that lay in its socket past the deadline was failed unread");
			answers = had;
		}
		/* WAITING FOR ITS KEYS, sec 2245: nothing goes till they are there, and then it does;
		 * where nobody says so, after a resend's wait. */
		{
			const int had = answers;
			const unsigned long sent = caller.sends;
			long due = 0;

			asks.hold = hold_all;
			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL)
			              && caller.sends == sent && fzn_node_asks_pending(&asks) == 1u,
			      "a request went before its keys were there");
			CHECK(fzn_node_asks_release(&asks, peers[0].sender, 0) == 0u && fzn_node_asks_release(&asks, caller.send_key, 0) == 1u
			              && fzn_node_asks_release(&asks, caller.send_key, 0) == 0u,
			      "not sent once, for its own keys alone");
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == had + 1 && fzn_node_asks_pending(&asks) == 0u, "a request that waited was not answered");
			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL)
			              && fzn_node_asks_unsent_due(&asks, &due) == 0u && due == FZN_CALLER_RESEND_MS,
			      "a request sent without its keys at once, or not said when it is due");
			ask_now += FZN_CALLER_RESEND_MS;
			CHECK(fzn_node_asks_unsent_due(&asks, &due) == 1u && due == -1, "a request left waiting for keys nobody gives");
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == had + 2 && failures_seen == 0 && fzn_node_asks_pending(&asks) == 0u,
			      "a request sent without its keys was not answered");
			asks.hold = NULL;
			answers = had;
		}
		/* TWO CALLERS ON ONE SOCKET, sec 2211, one a copy of the other as a relay's ways are
		 * asked: whichever the answers are read through, each has its own, and none is left
		 * out for good. With keys of its own, it was not asked of whoever answered. */
		{
			fzn_caller_t beside = caller;
			const int had = answers, failed_before = failures_seen;

			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL)
			              && (beside.next_msg = caller.next_msg + 100u,
			                  fzn_node_asks_send(&asks, &beside, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL))
			              && fzn_node_asks_pending(&asks) == 2u,
			      "fixture: two callers on one socket, each with a request out");
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&client, 1000);
			if (answers < had + 2)
				(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == had + 2 && failures_seen == failed_before && fzn_node_asks_pending(&asks) == 0u,
			      "an answer read through another caller on its socket was lost, and its request out for good");
			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL)
			              && (beside.next_msg = caller.next_msg + 200u,
			                  fzn_node_asks_send(&asks, &beside, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL)),
			      "fixture: the same two again");
			beside.send_key[0] ^= 1u;
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&client, 1000);
			(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == had + 3 && failures_seen == failed_before + 1 && fzn_node_asks_pending(&asks) == 0u,
			      "an answer opened under another's keys was given to one who did not ask it");
			answers = had;
			failures_seen = failed_before;
		}
		/* ANSWERED ALREADY, sec 2174: nothing is sent, and the answer is told by the
		 * next pass, not from within the send; once, the next is sent as ever. */
		{
			const unsigned long sent = caller.sends;

			known_left = 1;
			learnt = 0;
			asks.known = known_once;
			asks.learn = learn_one;
			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL)
			              && caller.sends == sent && answers == 3 && fzn_node_asks_pending(&asks) == 1u
			              && fzn_node_asks_due_in(&asks) == 0,
			      "a request answered already was sent, or its answer told from within the send");
			CHECK(fzn_node_asks_expire(&asks) == 1u && answers == 4 && failures_seen == 0
			              && fzn_node_asks_pending(&asks) == 0u && !asks.known_now && learnt == 0,
			      "an answer had already was not told by the next pass, or was learnt as one that crossed");
			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL)
			              && caller.sends == sent + 1u,
			      "a request not answered already was not sent");
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == 5 && learnt == 1, "an answer that crossed was not told with its request");
			/* ITS CALLER GONE before the pass: nobody is told, and nothing is kept. */
			known_left = 1;
			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer, NULL),
			      "a request answered already was not taken");
			(void)fzn_node_asks_cancel(&asks, &caller);
			CHECK(fzn_node_asks_expire(&asks) == 0u && fzn_node_asks_pending(&asks) == 0u,
			      "an answer had already outlived its caller");
			failures_seen = 0;
			asks.known = NULL;
			asks.learn = NULL;
		}
		CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u, on_answer,
		                         NULL)
		              && fzn_node_asks_expire(&asks) == 0u,
		      "a request was failed before its deadline");
		ask_now += 2000u;
		CHECK(fzn_node_asks_expire(&asks) == 1u && failures_seen == 1
		              && fzn_node_asks_pending(&asks) == 0u,
		      "a request past its deadline was not failed to its callback");
		/* The PING sent and never served is drained, for what follows. */
		(void)fzn_node_run_once(&state, 200);
		(void)fzn_caller_recv_any(&caller, &msg, reply, sizeof(reply), &reply_len, 200u);

		/* RESENT WITHIN THE WAIT, sec 737: the request lost on its way --
		 * read off the node's socket and dropped -- is sent again by the
		 * expiry pass once FZN_CALLER_RESEND_MS pass, and the resend is
		 * served and answered before the deadline. */
		{
			uint8_t lost[FZN_UDP_DATAGRAM_MAX];
			size_t lost_len = 0;
			struct pollfd pl = { state.udp_fd, POLLIN, 0 };

			answers = 0;
			failures_seen = 0;
			CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 2000u,
			                         on_answer, NULL)
			              && poll(&pl, 1, 1000) == 1
			              && fzn_udp_recv(state.udp_fd, lost, sizeof(lost), &lost_len, NULL)
			                         == FZN_UDP_OK,
			      "fixture: an ask sent, and its request lost");
			ask_now += FZN_CALLER_RESEND_MS - 100u;
			(void)fzn_node_asks_expire(&asks);
			pl.revents = 0;
			CHECK(poll(&pl, 1, 200) == 0, "an ask was resent before its slice had passed");
			ask_now += 200u;
			CHECK(fzn_node_asks_expire(&asks) == 0u, "an ask was failed at its resend");
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_node_run_once(&client, 1000);
			CHECK(answers == 1 && failures_seen == 0 && fzn_node_asks_pending(&asks) == 0u,
			      "an ask whose request was lost was not resent and answered");
		}

		/* RESENT BY ITS ASKER, sec 756: an ask awaited with a resend of its
		 * own has it called once each slice has passed, never before, and
		 * no more than FZN_CALLER_RESENDS times -- then failed at its
		 * deadline, as any ask is. */
		{
			unsigned k;

			agains = 0;
			failures_seen = 0;
			CHECK(fzn_node_asks_await_again(&asks, &caller, 4242424u, 3000u, on_answer, NULL,
			                                count_again, NULL),
			      "fixture: an ask awaited with a resend of its own");
			ask_now += FZN_CALLER_RESEND_MS - 100u;
			(void)fzn_node_asks_expire(&asks);
			CHECK(agains == 0u, "an ask's own resend was called before its slice had passed");
			ask_now += 200u;
			(void)fzn_node_asks_expire(&asks);
			CHECK(agains == 1u, "an ask's own resend was not called once its slice had passed");
			for (k = 0; k < 8u; k++) {
				ask_now += FZN_CALLER_RESEND_MS;
				(void)fzn_node_asks_expire(&asks);
			}
			CHECK(agains == FZN_CALLER_RESENDS && failures_seen == 1
			              && fzn_node_asks_pending(&asks) == 0u,
			      "an ask's own resend was called past FZN_CALLER_RESENDS, or the ask outlived "
			      "its deadline");
		}

		/* NO RESEND TOO CLOSE TO THE END, sec 1227: one due within half a
		 * part interval of the wait's end could not be answered in time, and
		 * is not sent -- situ's schedule states no such margin (its 26.1042),
		 * so the table keeps it. A wait 100 ms past the first slice gets no
		 * resend; one a whole part interval past it gets one. */
		{
			agains = 0;
			failures_seen = 0;
			CHECK(fzn_node_asks_await_again(&asks, &caller, 4242425u, FZN_CALLER_RESEND_MS + 100u, on_answer,
			                                NULL, count_again, NULL),
			      "fixture: an ask whose first slice ends just before its wait does");
			ask_now += FZN_CALLER_RESEND_MS;
			(void)fzn_node_asks_expire(&asks);
			CHECK(agains == 0u, "a resend went out 100 ms before the wait's end");
			ask_now += 200u;
			(void)fzn_node_asks_expire(&asks);
			CHECK(failures_seen == 1 && fzn_node_asks_pending(&asks) == 0u, "fixture: that ask failed at its end");
			CHECK(fzn_node_asks_await_again(&asks, &caller, 4242426u,
			                                FZN_CALLER_RESEND_MS + FZN_CALLER_RESEND_PART_MS, on_answer, NULL,
			                                count_again, NULL),
			      "fixture: an ask whose first slice ends a part interval before its wait does");
			ask_now += FZN_CALLER_RESEND_MS;
			(void)fzn_node_asks_expire(&asks);
			CHECK(agains == 1u, "a resend with time left for its answer was not sent");
			ask_now += FZN_CALLER_RESEND_PART_MS;
			(void)fzn_node_asks_expire(&asks);
		}

		/* THE LOOP WAKES FOR A RESEND, sec 1165: the table says when its next
		 * resend or deadline is due, and a pass told to wait 5 s waits no
		 * longer than that -- a second's poll left one resend of three in a
		 * span's wait. */
		{
			struct timespec t0, t1;
			long waited_ms;

			CHECK(fzn_node_asks_due_in(&asks) == -1, "an empty table had something due");
			CHECK(fzn_node_asks_await_again(&asks, &caller, 4242425u, 3000u, on_answer, NULL,
			                                count_again, NULL)
			              && fzn_node_asks_due_in(&asks) == (long)FZN_CALLER_RESEND_MS,
			      "an ask's first resend was not what the table had due");
			ask_now += FZN_CALLER_RESEND_MS;
			CHECK(fzn_node_asks_due_in(&asks) == 0, "a resend due now was not said due now");
			clock_gettime(CLOCK_MONOTONIC, &t0);
			(void)fzn_node_run_once(&client, 5000);
			clock_gettime(CLOCK_MONOTONIC, &t1);
			waited_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
			CHECK(waited_ms < 1000L, "a pass told to wait 5 s waited past a resend due now");
			ask_now += 5000u;
			(void)fzn_node_asks_expire(&asks);
		}

		/* SOONER ONCE PART OF THE REPLY IS IN, sec 1168: a piece of two held
		 * for a message makes its resend due FZN_CALLER_RESEND_PART_MS after
		 * it was sent, where one with nothing back waits
		 * FZN_CALLER_RESEND_MS -- loss, not delay, since the path answered. */
		{
			static fzn_partial_t part_slots[2];
			static uint8_t part_bufs[2][4096];
			static fzn_reasm_t part_table;
			static fzn_caller_t pc;
			static const uint8_t piece[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
			fzn_partial_t *done_slot = NULL;

			memset(&pc, 0, sizeof(pc));
			memset(pc.answerer, 0x3c, sizeof(pc.answerer));
			pc.answerer_known = 1;
			pc.reasm = &part_table;
			CHECK(fzn_reasm_slot_init(&part_slots[0], part_bufs[0], sizeof(part_bufs[0])) == FZN_REASM_OK
			              && fzn_reasm_slot_init(&part_slots[1], part_bufs[1], sizeof(part_bufs[1]))
			                         == FZN_REASM_OK
			              && fzn_reasm_init(&part_table, part_slots, 2, 2u, 60u) == FZN_REASM_OK
			              && fzn_reasm_accept(&part_table, pc.answerer, 77u, 0, 2, piece, sizeof(piece),
			                                  0u, 0u, &done_slot)
			                         == FZN_REASM_OK,
			      "fixture: one piece of two held for message 77");
			CHECK(fzn_caller_holds_part(&pc, 77u) && !fzn_caller_holds_part(&pc, 78u),
			      "a part-held reply was not told from one with nothing in");
			CHECK(fzn_node_asks_await_again(&asks, &pc, 78u, 3000u, on_answer, NULL, count_again, NULL)
			              && fzn_node_asks_due_in(&asks) == (long)FZN_CALLER_RESEND_MS,
			      "an ask with nothing back was not due at FZN_CALLER_RESEND_MS");
			ask_now += 5000u;
			(void)fzn_node_asks_expire(&asks);
			CHECK(fzn_node_asks_await_again(&asks, &pc, 77u, 3000u, on_answer, NULL, count_again, NULL)
			              && fzn_node_asks_due_in(&asks) == (long)FZN_CALLER_RESEND_PART_MS,
			      "an ask whose reply is part in was not due sooner");
			ask_now += 5000u;
			(void)fzn_node_asks_expire(&asks);
		}
		fzn_node_serve_release(&client);
	}

	/* ---- CONVERSATIONS, sec 636: two at once over one caller, three
	 * requests each, every answer carrying its own on; and one whose
	 * answers never come, ended at its deadline. */
	{
		static fzn_node_asks_t asks;
		static fzn_node_talk_t one, two, lost;
		static uint8_t asks_reply[256], req_one[16], req_two[16], req_lost[16];
		struct pinging p1 = { 3, 0, 0, 0 }, p2 = { 3, 0, 0, 0 }, pl = { 3, 0, 0, 0 };
		fzn_node_state_t client;
		int turns;

		memset(&client, 0, sizeof(client));
		client.listen_fd = -1;
		client.udp_fd = -1;
		client.asks = &asks;
		fzn_node_asks_init(&asks, asks_reply, sizeof(asks_reply), ask_clock);
		ask_now = 1000u;
		memcpy(req_one, PING, sizeof(PING));
		memcpy(req_two, PING, sizeof(PING));
		CHECK(fzn_node_talk_start(&one, &asks, &caller, 3500u, 2000u, ping_step, ping_over,
		                          &p1, req_one, sizeof(req_one), sizeof(PING))
		              && fzn_node_talk_start(&two, &asks, &caller, 3500u, 2000u, ping_step,
		                                     ping_over, &p2, req_two, sizeof(req_two),
		                                     sizeof(PING))
		              && !fzn_node_talk_start(&one, &asks, &caller, 3500u, 2000u, ping_step,
		                                      ping_over, &p1, req_one, sizeof(req_one),
		                                      sizeof(PING)),
		      "two conversations did not start, or a live one started again");
		/* THE NODE SERVES, the client's loop carries each on. */
		for (turns = 0; turns < 20 && (p1.overs == 0 || p2.overs == 0); turns++) {
			(void)fzn_node_run_once(&state, 200);
			(void)fzn_node_run_once(&client, 200);
		}
		CHECK(p1.ponged == 3 && p2.ponged == 3 && p1.overs == 1 && p2.overs == 1
		              && p1.unanswered == 0 && p2.unanswered == 0 && one.sent == 3u
		              && two.sent == 3u && !one.live && !two.live
		              && fzn_node_asks_pending(&asks) == 0u,
		      "two conversations at once did not each carry three requests to their end");
		memcpy(req_lost, PING, sizeof(PING));
		CHECK(fzn_node_talk_start(&lost, &asks, &caller, 3500u, 2000u, ping_step, ping_over,
		                          &pl, req_lost, sizeof(req_lost), sizeof(PING))
		              && fzn_node_asks_expire(&asks) == 0u && pl.overs == 0,
		      "an unanswered conversation was ended before its deadline");
		ask_now += 2000u;
		CHECK(fzn_node_asks_expire(&asks) == 1u && pl.unanswered == 1 && pl.overs == 1
		              && !lost.live && fzn_node_asks_pending(&asks) == 0u,
		      "an unanswered conversation was not ended once, at its deadline");
		/* ONE WHOSE ANSWERS NEVER END, sec 2130, is over when its time is
		 * up, the step told; one with an end in time is not touched. */
		{
			struct pinging endless = { 1000000, 0, 0, 0 };

			(void)fzn_node_run_once(&state, 200);
			(void)fzn_caller_recv_any(&caller, &msg, reply, sizeof(reply), &reply_len, 200u);
			memcpy(req_lost, PING, sizeof(PING));
			CHECK(fzn_node_talk_start(&lost, &asks, &caller, 3500u, 2000u, ping_step, ping_over,
			                          &endless, req_lost, sizeof(req_lost), sizeof(PING)),
			      "fixture: a conversation without an end");
			fzn_node_talk_bound(&lost, 1000u);
			for (turns = 0; turns < 20 && endless.overs == 0; turns++) {
				(void)fzn_node_run_once(&state, 200);
				(void)fzn_node_run_once(&client, 200);
				ask_now += 500u;
			}
			CHECK(endless.overs == 1 && endless.unanswered == 1 && endless.ponged == 2 && lost.cut && !lost.live
			              && fzn_node_asks_pending(&asks) == 0u,
			      "a conversation whose answers never end was not over when its time was up");
		}
		(void)fzn_node_run_once(&state, 200);
		(void)fzn_caller_recv_any(&caller, &msg, reply, sizeof(reply), &reply_len, 200u);
		fzn_node_serve_release(&client);
	}

	/* ---- REVOKED: the same device, the same stored pairing, and now the
	 * node's own authorisation refuses it. sec 380. */
	{
		static fzn_revocation_t revoked_entries[8], fresh_entries[8];
		fzn_revocation_store_t revoked, fresh;
		size_t restored = 0;

		CHECK(fzn_revocation_store_init(&revoked, revoked_entries, 8) == FZN_CHAIN_OK
		              && fzn_revocation_store_init(&fresh, fresh_entries, 8) == FZN_CHAIN_OK,
		      "fixture: revocation stores");
		state.config.revocations = &revoked;
		CHECK(fzn_node_revoke(NULL, &node->id, node->id.pubkey, NULL, cap, device->id.pubkey, 3000u,
		                      &revoked, &node->ops) == FZN_NODE_REVOKE_OK,
		      "the node would not revoke the device it paired");
		CHECK(fzn_node_revoke(NULL, &node->id, node->id.pubkey, NULL, cap, device->id.pubkey, 3001u,
		                      &revoked, &node->ops) == FZN_NODE_REVOKE_ALREADY,
		      "revoking twice was not reported as already revoked");

		handler_granted = handler_denied = 0;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1,
		      "fixture: the revoked device's request was not served at all");
		CHECK(handler_denied && !handler_granted,
		      "a revoked device was granted: the node's decision does not consult the "
		      "revocations it holds");

		/* ---- AND IT SURVIVES A RESTART: a fresh store, filled only from
		 * what the node saved. */
		CHECK(fzn_node_revocations_load(&node->ops, &fresh, node->id.pubkey, NULL, NULL, &node->sign,
		                                &hash_ops, &restored) == FZN_PERSIST_OK
		              && restored == 1u,
		      "the node's revocation did not come back from its store");
		state.config.revocations = &fresh;
		handler_granted = handler_denied = 0;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1 && handler_denied
		              && !handler_granted,
		      "after a restart the node granted a device it had revoked");

		/* ---- THE CONTROL: the same node with no revocations grants it,
		 * so the refusals above were the revocation's. */
		state.config.revocations = NULL;
		handler_granted = handler_denied = 0;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1 && handler_granted,
		      "the control failed: without revocations the device was not granted, so "
		      "the refusals above prove nothing about revocation");
		(void)fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 500u);
	}

	/* ---- A RELOAD WHILE ANSWERING, sec 614: the reply is sealed under the
	 * peer the request came from, not whatever the reload left in its
	 * slot. */
	{
		fzn_node_peer_t saved = peers[0];

		reloading_slot = &peers[0];
		state.on_remote = answer_reloading;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0,
		      "a reply was sealed under the peer a reload left in the slot, not the asker's");
		reloading_slot = NULL;
		peers[0] = saved;
		state.on_remote = answer;
	}

	/* ---- RELAYING'S HALF IN THE SERVE PATH, sec 622. */
	{
		static fzn_node_relay_t tbl;
		uint8_t frame[FZN_UDP_DATAGRAM_MAX], got_frame[FZN_UDP_DATAGRAM_MAX];
		size_t flen = 0, got_len = 0;
		uint32_t m = 0, hello_msg;
		fzn_udp_addr_t at, b_addr, src;
		uint64_t when = 0;
		int b_fd = -1;
		struct pollfd pfd;

		/* SEALED, NOT SENT: sent by hand, served and answered. */
		CHECK(fzn_caller_seal(&caller, PING, sizeof(PING), 3500u, &m, frame, sizeof(frame),
		                      &flen)
		                      == FZN_CALLER_OK
		              && fzn_udp_send(dev_fd, &node_addr, frame, flen) == FZN_UDP_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0,
		      "a frame sealed by fzn_caller_seal and sent by hand was not answered");

		/* STAMPED IN THE NODE'S TERMS, sec 719 stage 3: the node's clock
		 * reads 3000. An expiry of 2500 by the caller's, a node 1000 s
		 * ahead of it, is 3500 by the node's and answered; 3500 by the
		 * caller's, a node 1000 s behind, is 2500 by the node's and
		 * dropped -- either way the clock that judges it is the one it
		 * was stamped for. */
		caller.clock_offset_ms = 1000000;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 2500u, &m) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == sizeof(PONG),
		      "a request stamped for a node 1000 s ahead was not fresh by the node's clock");
		caller.clock_offset_ms = -1000000;
		CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 300u)
		                         != FZN_CALLER_OK,
		      "a request stamped for a node 1000 s behind was answered, its expiry unmoved");
		caller.clock_offset_ms = -999999999999;
		CHECK(fzn_caller_seal(&caller, PING, sizeof(PING), 3500u, &m, frame, sizeof(frame),
		                      &flen)
		              == FZN_CALLER_OK,
		      "an offset past the expiry did not seal, held at 1");
		caller.clock_offset_ms = 0;

		/* A WAIT THAT STRAYS DO NOT STRETCH, sec 726: a child sends the
		 * caller's socket a datagram every 300 ms for 3 s, none of them
		 * an answer, while the caller waits 1 s for one. The socket's own
		 * timeout restarted with each, and the wait ran as long as they
		 * came. */
		{
			fzn_udp_addr_t dev_addr;
			struct timespec t0, t1;
			pid_t child;
			long elapsed_ms;
			int status = 0;

			CHECK(fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(dev_fd), &dev_addr)
			              == FZN_UDP_OK,
			      "fixture: the caller's own address");
			child = fork();
			if (child == 0) {
				int fd = -1, i;
				struct timespec gap = { 0, 300000000L };
				const uint8_t stray[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

				if (fzn_udp_bind(AF_INET, "127.0.0.1", 0, &fd) == FZN_UDP_OK)
					for (i = 0; i < 10; i++) {
						(void)fzn_udp_send(fd, &dev_addr, stray, sizeof(stray));
						(void)nanosleep(&gap, NULL);
					}
				_exit(0);
			}
			(void)clock_gettime(CLOCK_MONOTONIC, &t0);
			CHECK(child > 0
			              && fzn_caller_recv(&caller, caller.next_msg + 1000u, reply,
			                                 sizeof(reply), &reply_len, 1000u)
			                         == FZN_CALLER_ERR_TIMEOUT,
			      "a wait among strays did not time out");
			(void)clock_gettime(CLOCK_MONOTONIC, &t1);
			elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L
			             + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
			CHECK(elapsed_ms < 1800L, "strays stretched a 1 s wait past 1.8 s");
			if (child > 0)
				(void)waitpid(child, &status, 0);
		}

		/* A REQUEST RESENT, ANSWERED ONCE, sec 737: the same message sealed
		 * again under a fresh nonce, as a caller resends one whose answer
		 * it did not hear. A node keeping its replies handler_runs it and does
		 * not run its handler again; a node keeping none runs it twice. */
		{
			static fzn_node_reply_kept_t kept[8];
			static fzn_node_replies_t replies;
			uint32_t again;
			int ran;

			CHECK(fzn_node_replies_init(&replies, kept, 8u, 4096u, FZN_NODE_REPLIES_TTL_S,
			                            &hash_ops),
			      "fixture: the replies kept");
			state.replies = &replies;
			handler_runs = 0;
			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1
			              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 2000u)
			                         == FZN_CALLER_OK,
			      "fixture: a request answered");
			again = caller.next_msg;
			caller.next_msg = m;
			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1
			              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 2000u)
			                         == FZN_CALLER_OK
			              && reply_len == sizeof(PONG) && memcmp(reply, PONG, sizeof(PONG)) == 0,
			      "a resent request was not answered with its kept reply");
			CHECK(handler_runs == 1, "a resent request ran its handler again");
			/* WHOEVER BOUNDS WHAT A SENDER IS ANSWERED is asked of each, sec 2283. */
			state.on_again = again_refused;
			again_asked = 0;
			again_len = 0;
			caller.next_msg = m;
			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1
			              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 300u)
			                         != FZN_CALLER_OK,
			      "a kept reply went again though it was refused");
			CHECK(again_asked == 1 && again_len == sizeof(PONG) && handler_runs == 1,
			      "a kept reply's sending again was not asked about, with its length");
			state.on_again = NULL;
			caller.next_msg = again;
			/* A NEW MESSAGE IS NOT A RESEND, though its bytes are the same. */
			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1
			              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 2000u)
			                         == FZN_CALLER_OK
			              && handler_runs == 2,
			      "a new message of the same bytes was taken for a resend");
			/* CONTROL: no replies kept, and the same resend runs twice. */
			state.replies = NULL;
			ran = handler_runs;
			again = caller.next_msg;
			caller.next_msg = m;
			(void)fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m);
			(void)fzn_node_run_once(&state, 1000);
			(void)fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 2000u);
			CHECK(handler_runs == ran + 1, "control: a node keeping no replies ran a resend once");
			caller.next_msg = again;
			fzn_node_replies_free(&replies);
		}

		/* A REPLY'S MISSING PIECES, ASKED AGAIN, sec 1214: of a reply in two
		 * pieces the first is lost; the caller, holding the second, asks for
		 * the first by name, and the node sends it alone, from its kept
		 * reply, without running its handler again -- and the reply arrives
		 * whole. */
		{
			static fzn_node_reply_kept_t kept[8];
			static fzn_node_replies_t replies;
			static uint8_t big[BIG_REPLY], got[BIG_REPLY];
			size_t whole_len = 0, missing = 0;
			uint8_t lost[FZN_UDP_DATAGRAM_MAX];
			size_t (*was)(void *, fzn_node_remote_result_t, const fzn_opened_t *, uint8_t *, size_t) =
			        state.on_remote;
			uint8_t *was_reply = state.reply;
			size_t was_cap = state.reply_cap;
			int ok = 1;

			CHECK(fzn_node_replies_init(&replies, kept, 8u, 1u << 16, FZN_NODE_REPLIES_TTL_S, &hash_ops),
			      "fixture: the replies kept");
			state.replies = &replies;
			state.on_remote = answer_big;
			state.reply = big;
			state.reply_cap = sizeof(big);
			state.wants_answered = state.pieces_sent_again = 0;
			handler_runs = 0;
			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1,
			      "fixture: a request answered in pieces");
			/* ONE LOST: read off the socket and dropped, as the network would. */
			ok = recv(caller.fd, lost, sizeof(lost), 0) > 0;
			CHECK(ok && fzn_caller_recv_for(&caller, m, got, sizeof(got), &whole_len, 300u)
			                    == FZN_CALLER_ERR_TIMEOUT
			              && fzn_caller_holds_part(&caller, m) && fzn_caller_missing(&caller, m) == 1u,
			      "fixture: one piece of two held, one missing");
			CHECK(fzn_caller_want(&caller, m, 3500u, &missing) == FZN_CALLER_OK && missing == 1u
			              && fzn_node_run_once(&state, 1000) == 1,
			      "the missing piece was not asked for");
			CHECK(fzn_caller_recv_for(&caller, m, got, sizeof(got), &whole_len, 2000u) == FZN_CALLER_OK
			              && whole_len == BIG_REPLY && memcmp(got, big, BIG_REPLY) == 0,
			      "the reply was not whole once its missing piece came");
			CHECK(state.wants_answered == 1u && state.pieces_sent_again == 1u && handler_runs == 1,
			      "the node sent more than the piece asked, or ran its handler again");
			/* NOTHING HELD, NOTHING TO ASK. */
			CHECK(fzn_caller_want(&caller, m, 3500u, &missing) == FZN_CALLER_ERR_MALFORMED,
			      "a whole reply was asked after");
			/* AND A REPLY THIS NODE DOES NOT KEEP, asked after, sends nothing. */
			state.replies = NULL;
			state.pieces_sent_again = 0;
			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1,
			      "fixture: a reply in pieces, none kept");
			ok = recv(caller.fd, lost, sizeof(lost), 0) > 0;
			(void)fzn_caller_recv_for(&caller, m, got, sizeof(got), &whole_len, 300u);
			CHECK(ok && fzn_caller_want(&caller, m, 3500u, &missing) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1 && state.pieces_sent_again == 0u,
			      "a node keeping no replies sent pieces again");
			fzn_caller_forget(&caller, m);

			/* AND THE ASK TABLE CHOOSES IT, sec 1214: part in, its resend is a
			 * want for the piece missing; from a node keeping no reply the
			 * want brings nothing, so the resend after it is whole. */
			{
				static fzn_node_asks_t asks;
				static uint8_t asks_reply[BIG_REPLY];
				size_t ran;

				fzn_node_asks_init(&asks, asks_reply, sizeof(asks_reply), ask_clock);
				ask_now = 1000u;
				state.replies = &replies;
				state.wants_answered = state.pieces_sent_again = 0;
				big_answers = 0;
				CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 3000u, on_big_answer,
				                         NULL)
				              && fzn_node_run_once(&state, 1000) == 1
				              && recv(caller.fd, lost, sizeof(lost), 0) > 0,
				      "fixture: an ask answered in two pieces, the first lost");
				(void)fzn_node_asks_ready(&asks, caller.fd);
				ask_now += FZN_CALLER_RESEND_PART_MS;
				(void)fzn_node_asks_expire(&asks);
				CHECK(fzn_node_run_once(&state, 1000) == 1 && fzn_node_asks_ready(&asks, caller.fd) == 1
				              && big_answers == 1u && state.wants_answered == 1u
				              && state.pieces_sent_again == 1u,
				      "an ask part in was not completed by a want for its missing piece");
				state.replies = NULL;
				state.wants_answered = 0;
				ran = (size_t)handler_runs;
				CHECK(fzn_node_asks_send(&asks, &caller, PING, sizeof(PING), 3500u, 3000u, on_big_answer,
				                         NULL)
				              && fzn_node_run_once(&state, 1000) == 1
				              && recv(caller.fd, lost, sizeof(lost), 0) > 0,
				      "fixture: an ask to a node keeping no reply, its first piece lost");
				(void)fzn_node_asks_ready(&asks, caller.fd);
				ask_now += FZN_CALLER_RESEND_PART_MS;
				(void)fzn_node_asks_expire(&asks);
				(void)fzn_node_run_once(&state, 300);
				ask_now += FZN_CALLER_RESEND_PART_MS;
				(void)fzn_node_asks_expire(&asks);
				CHECK(fzn_node_run_once(&state, 1000) == 1 && fzn_node_asks_ready(&asks, caller.fd) >= 1
				              && big_answers == 2u && state.wants_answered == 0u
				              && (size_t)handler_runs == ran + 2u,
				      "a want that brought nothing was not followed by a whole resend");
				state.replies = &replies;
			}
			state.on_remote = was;
			state.reply = was_reply;
			state.reply_cap = was_cap;
			fzn_node_replies_free(&replies);
		}

		/* A LOST REQUEST RESENT WITHIN THE WAIT, sec 737: a child serves the
		 * node, but swallows the first datagram it gets. The caller's ask,
		 * hearing nothing for FZN_CALLER_RESEND_MS, sends it again, and is
		 * answered before its 3 s are up -- where one lost datagram used to
		 * cost the whole wait. */
		{
			struct timespec t0, t1;
			pid_t child;
			long elapsed_ms;
			int status = 0;
			fzn_caller_err_t asked;

			child = fork();
			if (child == 0) {
				uint8_t drop[FZN_UDP_DATAGRAM_MAX];
				size_t drop_len = 0;
				struct pollfd p = { state.udp_fd, POLLIN, 0 };

				if (poll(&p, 1, 3000) == 1)
					(void)fzn_udp_recv(state.udp_fd, drop, sizeof(drop), &drop_len, NULL);
				(void)fzn_node_run_once(&state, 3000);
				_exit(0);
			}
			(void)clock_gettime(CLOCK_MONOTONIC, &t0);
			asked = child > 0 ? fzn_caller_ask(&caller, PING, sizeof(PING), 3500u, reply,
			                                   sizeof(reply), &reply_len, 3000u)
			                  : FZN_CALLER_ERR_SEND;
			(void)clock_gettime(CLOCK_MONOTONIC, &t1);
			elapsed_ms = (long)(t1.tv_sec - t0.tv_sec) * 1000L
			             + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
			CHECK(asked == FZN_CALLER_OK && reply_len == sizeof(PONG)
			              && memcmp(reply, PONG, sizeof(PONG)) == 0,
			      "an ask whose first request was lost was not answered within its wait");
			CHECK(elapsed_ms >= (long)FZN_CALLER_RESEND_MS - 50L && elapsed_ms < 2500L,
			      "the answer came before a resend could have been sent, or near the deadline");
			if (child > 0)
				(void)waitpid(child, &status, 0);
		}

		/* A HELLO: noted where it came from, and never answered. */
		fzn_node_relay_init(&tbl);
		state.relay = &tbl;
		handler_granted = handler_denied = 0;
		hello_msg = caller.next_msg;
		CHECK(fzn_caller_hello(&caller, dev_fd, 3500u) == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1 && !handler_granted
		              && fzn_node_relay_where(&tbl, device->id.pubkey, &at, &when) && when == 3000u
		              && fzn_caller_recv(&caller, hello_msg, reply, sizeof(reply), &reply_len,
		                                 300u)
		                         != FZN_CALLER_OK,
		      "a hello was answered, handed to the handler, or not noted");

		/* ONE THAT ANSWERS A PROBE, sec 2276: taken from where it came only by the host that
		 * sent the probe, and not by one it was carried to. */
		{
			static const uint8_t ours[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, later[8] = { 9 }, last[8] = { 10 };

			fzn_node_relay_init(&tbl);
			CHECK(fzn_caller_hello_asked(&caller, dev_fd, 3500u, ours) == FZN_CALLER_OK && fzn_node_run_once(&state, 1000) == 1
			              && !fzn_node_relay_where(&tbl, device->id.pubkey, &at, &when),
			      "a hello drawn by somebody else's probe says where a host is");
			fzn_node_probe_sent(&state, ours);
			fzn_node_probe_sent(&state, later);
			CHECK(fzn_caller_hello_asked(&caller, dev_fd, 3500u, ours) == FZN_CALLER_OK && fzn_node_run_once(&state, 1000) == 1
			              && fzn_node_relay_where(&tbl, device->id.pubkey, &at, &when),
			      "the answer to this host's own probe is not taken");
			fzn_node_relay_init(&tbl);
			fzn_node_probe_sent(&state, last);
			CHECK(fzn_caller_hello_asked(&caller, dev_fd, 3500u, ours) == FZN_CALLER_OK && fzn_node_run_once(&state, 1000) == 1
			              && !fzn_node_relay_where(&tbl, device->id.pubkey, &at, &when),
			      "the answer to a probe long past is taken");
		}

		/* A ROUTE BACK: a frame from the device under a routed message,
		 * sealed for somebody else -- the asker the relay carried for --
		 * goes to where the route says, unread, and no handler sees it.
		 * Sealed here under keys the node does not hold for the device. */
		CHECK(fzn_udp_bind(AF_INET, "127.0.0.1", 0, &b_fd) == FZN_UDP_OK
		              && fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(b_fd), &b_addr)
		                         == FZN_UDP_OK,
		      "fixture: a third socket");
		{
			fzn_caller_t other = caller;

			memset(other.send_key, 0x5a, sizeof(other.send_key));
			memset(other.send_ckey, 0x5b, sizeof(other.send_ckey));
			CHECK(fzn_caller_seal(&other, PING, sizeof(PING), 3500u, &m, frame, sizeof(frame),
			                      &flen)
			              == FZN_CALLER_OK,
			      "fixture: a frame to route, sealed for another");
		}
		fzn_node_relay_route(&tbl, device->id.pubkey, m, &b_addr, 3000u);
		handler_granted = 0;
		pfd.fd = b_fd;
		pfd.events = POLLIN;
		pfd.revents = 0;
		CHECK(fzn_udp_send(dev_fd, &node_addr, frame, flen) == FZN_UDP_OK
		              && fzn_node_run_once(&state, 1000) == 1 && !handler_granted
		              && poll(&pfd, 1, 2000) == 1
		              && fzn_udp_recv(b_fd, got_frame, sizeof(got_frame), &got_len, &src)
		                         == FZN_UDP_OK
		              && got_len == flen && memcmp(got_frame, frame, flen) == 0,
		      "a routed frame was not sent on whole, or was handed to the handler");
		/* THE NODE'S OWN FRAME UNDER A ROUTED MESSAGE, sec 871: the device
		 * asks the node itself under the same message id while the route
		 * stands. It opens here, so it is answered here, and nothing is
		 * sent on to the route's asker. Before, it went to the asker, who
		 * could not open it. */
		{
			struct pollfd bp = { b_fd, POLLIN, 0 };
			uint32_t again = caller.next_msg;

			caller.next_msg = m;
			handler_granted = 0;
			CHECK(fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &m) == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1 && handler_granted
			              && fzn_caller_recv(&caller, m, reply, sizeof(reply), &reply_len, 2000u)
			                         == FZN_CALLER_OK
			              && poll(&bp, 1, 300) == 0,
			      "a frame for this node under a routed message was sent to the asker, or "
			      "not answered here");
			caller.next_msg = again;
		}
		if (b_fd >= 0)
			fzn_udp_close(b_fd);
		state.relay = NULL;
	}

	/* ---- FUZZNET'S VERBS OVER THE REMOTE HOP, through the admin handler:
	 * the same grammar a local caller uses, read-only. sec 381. */
	{
		fzn_node_admin_t admin;
		char key[(FZN_PUBKEY_LEN * 2u) + 1u];
		char want[96];
		size_t k;
		const uint8_t *detail = NULL;
		size_t detail_len = 0;

		memset(&admin, 0, sizeof(admin));
		admin.state = &state;
		admin.peers = peers;
		admin.peers_cap = 2;
		admin.id = &node->id;
		admin.store = &node->ops;
		state.on_remote = fzn_node_admin_remote;
		state.on_remote_ctx = &admin;
		state.config.revocations = NULL;

		CHECK(fzn_caller_send(&caller, (const uint8_t *)"status", 6u, 3500u, &msg)
		              == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && fzn_reply_of(reply, reply_len, &detail, &detail_len) == FZN_REPLY_OK,
		      "a paired device asking status over the remote hop was not answered ok");

		for (k = 0; k < FZN_PUBKEY_LEN; k++)
			snprintf(key + (k * 2u), 3, "%02x", device->id.pubkey[k]);
		snprintf(want, sizeof(want), "ok 1 0 %s\n", key);
		CHECK(fzn_caller_send(&caller, (const uint8_t *)"list peer", 9u, 3500u, &msg)
		              == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && reply_len == strlen(want) && memcmp(reply, want, reply_len) == 0,
		      "list peer over the remote hop did not return the paired device, or did not "
		      "fit the remote path's reply buffer");

		CHECK(fzn_caller_send(&caller, (const uint8_t *)"remove peer 00", 14u, 3500u, &msg)
		              == FZN_CALLER_OK
		              && fzn_node_run_once(&state, 1000) == 1
		              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len, 2000u)
		                         == FZN_CALLER_OK
		              && fzn_reply_of(reply, reply_len, &detail, &detail_len)
		                         == FZN_REPLY_DENIED
		              && state.peer_count == 1u,
		      "a remote caller was allowed to change the node");
		/* A BLOB MESSAGE REACHES THE SHELF'S HOOK, and a verb still
		 * reaches the verbs past it. sec 424. */
		{
			static const uint8_t blob_message[2] = { 1u, 1u };

			admin.text_remote = text_remote_stub;
			CHECK(fzn_caller_send(&caller, blob_message, sizeof(blob_message), 3500u, &msg)
			              == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1
			              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len,
			                                 2000u) == FZN_CALLER_OK
			              && reply_len == 4u && memcmp(reply, "blob", 4u) == 0,
			      "a blob message over the remote hop did not reach the shelf's hook");
			CHECK(fzn_caller_send(&caller, (const uint8_t *)"status", 6u, 3500u, &msg)
			              == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1
			              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len,
			                                 2000u) == FZN_CALLER_OK
			              && fzn_reply_of(reply, reply_len, &detail, &detail_len)
			                         == FZN_REPLY_OK,
			      "with the shelf's hook set, a verb over the remote hop was not answered");
			admin.text_remote = NULL;
		}
		/* ---- A REVOKED DEVICE HEARS NOTHING: the node calls the handler
		 * for DENIED too, and answering would tell a refused caller which
		 * node it reached. */
		{
			static fzn_revocation_t again_entries[4];
			fzn_revocation_store_t again = { 0 };
			size_t restored = 0;

			CHECK(fzn_revocation_store_init(&again, again_entries, 4) == FZN_CHAIN_OK
			              && fzn_node_revocations_load(&node->ops, &again, node->id.pubkey, NULL, NULL,
			                                           &node->sign, &hash_ops, &restored)
			                         == FZN_PERSIST_OK
			              && restored == 1u,
			      "fixture: the device's revocation did not restore");
			state.config.revocations = &again;
			CHECK(fzn_caller_send(&caller, (const uint8_t *)"status", 6u, 3500u, &msg)
			              == FZN_CALLER_OK
			              && fzn_node_run_once(&state, 1000) == 1
			              && fzn_caller_recv(&caller, msg, reply, sizeof(reply), &reply_len,
			                                 300u)
			                         == FZN_CALLER_ERR_TIMEOUT,
			      "a revoked device was answered over the remote hop");
			state.config.revocations = NULL;
		}
		state.on_remote = answer;
		state.on_remote_ctx = NULL;
	}

	/* ---- A NODE THAT IS NOT ITS OWN ROOT DOES NOT REVOKE AS ONE. */
	{
		static fzn_revocation_t rs_entries[2];
		fzn_revocation_store_t rs = { 0 };

		CHECK(fzn_revocation_store_init(&rs, rs_entries, 2) == FZN_CHAIN_OK
		              && fzn_node_revoke(NULL, &device->id, node->id.pubkey, NULL, cap, node->id.pubkey,
		                                 3000u, &rs, &device->ops)
		                         == FZN_NODE_REVOKE_NOT_ROOT,
		      "a node revoked under a root that is not its own key");
	}

	fzn_wipe(&pairing, sizeof(pairing));
	fzn_wipe(&caller, sizeof(caller));
	fzn_udp_close(node_fd);
	fzn_udp_close(dev_fd);
	fzn_node_serve_release(&state);
}

/* ---- one request, one answer: is `device` granted by `server` under
 * `root`? 1 granted, 0 denied, -1 when the exchange itself failed. Every value
 * on both sides comes out of the two nodes' stores. */
static int granted_by(struct node *server, const uint8_t root[FZN_PUBKEY_LEN],
                      struct node *device, const fzn_cap_id_t *cap,
                      const fzn_revocation_store_t *revocations)
{
	static fzn_node_peer_t peers[4];
	static fzn_replay_entry_t entries[16];
	fzn_replay_window_t replay;
	fzn_node_pairing_t pairing;
	fzn_node_state_t state = { 0 };
	fzn_caller_t caller;
	fzn_partial_t slots[1];
	static uint8_t slot_buf[1][2048];
	fzn_reasm_t table;
	fzn_aead_ops_t aead;
	fzn_udp_addr_t addr;
	uint32_t msg = 0;
	size_t loaded = 0;
	int sfd = -1, dfd = -1, result = -1;

	fzn_aead_monocypher_init(&aead);
	if (fzn_node_pairing_load(&device->ops, server->id.pubkey, &pairing) != FZN_PERSIST_OK
	    || fzn_node_peers_load(&server->ops, peers, 4, &loaded) != FZN_PERSIST_OK
	    || fzn_udp_bind(AF_INET, "127.0.0.1", 0, &sfd) != FZN_UDP_OK
	    || fzn_udp_bind(AF_INET, "127.0.0.1", 0, &dfd) != FZN_UDP_OK
	    || fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(sfd), &addr) != FZN_UDP_OK
	    || fzn_replay_init(&replay, entries, 16, 100000u) != FZN_FRESH_OK
	    || fzn_reasm_slot_init(&slots[0], slot_buf[0], sizeof(slot_buf[0])) != FZN_REASM_OK
	    || fzn_reasm_init(&table, slots, 1, 1u, 60u) != FZN_REASM_OK)
		goto out;

	memset(&state, 0, sizeof(state));
	state.config.serves_remote = 1;
	state.config.remote_capability = *cap;
	state.config.revocations = revocations;
	memcpy(state.config.root, root, FZN_PUBKEY_LEN);
	memcpy(state.node_pubkey, server->id.pubkey, FZN_PUBKEY_LEN);
	state.listen_fd = -1;
	state.udp_fd = sfd;
	/* ONE DATAGRAM A PASS, sec 1594: the cases step a request's pieces. */
	state.datagrams_a_pass = 1u;
	state.peers = peers;
	state.peer_count = loaded;
	state.hash = &hash_ops;
	state.aead = &aead;
	state.sign = &server->sign;
	state.rng = &rng_ops;
	state.clock = fixed_clock;
	state.replay = &replay;
	state.on_remote = answer;

	memset(&caller, 0, sizeof(caller));
	fzn_node_pairing_caller(&pairing, device->id.pubkey, &caller);
	caller.fd = dfd;
	caller.node = addr;
	caller.hash = &hash_ops;
	caller.aead = &aead;
	caller.rng = &rng_ops;
	caller.reasm = &table;
	caller.hops = 1u;

	handler_granted = handler_denied = 0;
	if (fzn_caller_send(&caller, PING, sizeof(PING), 3500u, &msg) == FZN_CALLER_OK
	    && fzn_node_run_once(&state, 1000) == 1)
		result = handler_granted ? 1 : (handler_denied ? 0 : -1);
	fzn_wipe(&caller, sizeof(caller));
out:
	fzn_wipe(&pairing, sizeof(pairing));
	if (sfd >= 0)
		fzn_udp_close(sfd);
	if (dfd >= 0)
		fzn_udp_close(dfd);
	fzn_node_serve_release(&state);
	return result;
}

/* ---- AN ESTATE OF THREE: a root R, a node N that joins it, and a device D
 * that N pairs by extending the grant R gave it. sec 383. */
static void test_an_estate(const fzn_cap_id_t *cap)
{
	static struct node r, n, d, other;
	static fzn_node_roots_t r_roots;
	fzn_prekey_record_t n_rec, d_rec;
	fzn_node_pairing_t joined, d_pairing;
	fzn_node_authority_t authority = { 0 };
	uint8_t card[FZN_PROVISION_MAX_LEN];
	size_t card_len = 0, loaded = 0;
	static fzn_node_peer_t n_peers[4];

	CHECK(node_up(&r) && node_up(&n) && node_up(&d) && node_up(&other),
	      "fixture: the estate's nodes would not come up");
	CHECK(fzn_prekey_open(n.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &n_rec) == FZN_PREKEY_OK
	              && fzn_prekey_open(d.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &d_rec)
	                         == FZN_PREKEY_OK,
	      "fixture: prekey records");

	/* ---- A GRANT THAT CANNOT BE PASSED ON IS NOT A JOIN. */
	CHECK(fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 0, &r.ops, n_rec, 1000u, 0u, card,
	                    sizeof(card), &card_len) == FZN_NODE_PAIR_OK,
	      "fixture: R would not pair N");
	CHECK(fzn_node_join(&n.id, card, card_len, 1100u, &n.ops, &n.trust, &joined)
	              == FZN_NODE_PAIR_CANNOT_JOIN
	              && fzn_trust_source_of(&n.trust) == FZN_TRUST_SELF,
	      "a node joined on a grant it cannot pass on, or the refusal moved its anchor");

	/* ---- R PAIRS N WITH A DELEGABLE GRANT, AND N JOINS. */
	CHECK(fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 1, &r.ops, n_rec, 1000u, 0u, card,
	                    sizeof(card), &card_len) == FZN_NODE_PAIR_OK,
	      "R would not pair N with a delegable grant");
	CHECK(fzn_node_join(&n.id, card, card_len, 1100u, &n.ops, &n.trust, &joined)
	              == FZN_NODE_PAIR_OK,
	      "N would not join the estate R's card names");
	CHECK(fzn_trust_source_of(&n.trust) == FZN_TRUST_PINNED
	              && memcmp(fzn_trust_root(&n.trust), r.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "after joining, N is not pinned to R");

	/* ---- ONE ESTATE ONLY: a second root's card is refused. */
	{
		fzn_prekey_record_t again;
		fzn_node_pairing_t unused;

		CHECK(fzn_prekey_open(n.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &again)
		              == FZN_PREKEY_OK
		              && fzn_node_pair(&other.id, other.id.pubkey, cap, NULL, 1, &other.ops,
		                               again, 1000u, 0u, card, sizeof(card), &card_len)
		                         == FZN_NODE_PAIR_OK,
		      "fixture: a second root would not pair N");
		CHECK(fzn_node_join(&n.id, card, card_len, 1100u, &n.ops, &n.trust, &unused)
		              == FZN_NODE_PAIR_CANNOT_JOIN
		              && memcmp(fzn_trust_root(&n.trust), r.id.pubkey, FZN_PUBKEY_LEN) == 0,
		      "a node in one estate joined a second, or the refusal moved its anchor");
	}

	/* ---- AN AUTHORITY THAT CANNOT BE PASSED ON, OR IS SOMEBODY ELSE'S, GRANTS
	 * NOTHING. Hops minted directly by R, so each case fails only its own
	 * check: the first verifies and names N and is not delegable; the second
	 * verifies and is delegable and names another node. */
	{
		uint8_t hop[FZN_HOP_LEN];
		fzn_node_authority_t bad = { 0 };

		bad.hops = (const uint8_t (*)[FZN_HOP_LEN])hop;
		bad.hop_count = 1u;
		CHECK(fzn_chain_mint(r.id.pubkey, n.id.pubkey, cap, 1000u, FZN_NO_EXPIRY, 0, &r.sign,
		                     hop) == FZN_CHAIN_OK
		              && fzn_node_pair(&n.id, r.id.pubkey, cap, &bad, 0, &n.ops, d_rec, 1200u,
		                               0u, card, sizeof(card), &card_len)
		                         == FZN_NODE_PAIR_NOT_ROOT,
		      "a node extended a grant that cannot be passed on");
		CHECK(fzn_chain_mint(r.id.pubkey, other.id.pubkey, cap, 1000u, FZN_NO_EXPIRY, 1,
		                     &r.sign, hop) == FZN_CHAIN_OK
		              && fzn_node_pair(&n.id, r.id.pubkey, cap, &bad, 0, &n.ops, d_rec, 1200u,
		                               0u, card, sizeof(card), &card_len)
		                         == FZN_NODE_PAIR_NOT_ROOT,
		      "a node extended a grant that names another node");
	}

	/* ---- N PAIRS D BY EXTENDING ITS GRANT, and D pairs with N. */
	authority.hops = (const uint8_t (*)[FZN_HOP_LEN])joined.chain;
	authority.hop_count = joined.hop_count;
	/* The root a joined node passes is the one it verifies against, R; with
	 * no chain of its own to extend it has nothing to grant with. */
	CHECK(fzn_node_pair(&n.id, r.id.pubkey, cap, NULL, 0, &n.ops, d_rec, 1200u, 0u, card,
	                    sizeof(card), &card_len) == FZN_NODE_PAIR_NOT_ROOT,
	      "a node paired under a root that is not its key, with no chain to extend");
	CHECK(fzn_node_pair(&n.id, r.id.pubkey, cap, &authority, 0, &n.ops, d_rec, 1200u, 0u,
	                    card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK,
	      "N would not pair D through the grant R gave it");
	CHECK(fzn_node_pairing_accept(&d.id, card, card_len, 1300u, &d.ops, &d_pairing)
	              == FZN_NODE_PAIR_OK
	              && memcmp(d_pairing.node, n.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "D would not accept N's card, or the card does not name N");
	CHECK(fzn_node_peers_load(&n.ops, n_peers, 4, &loaded) == FZN_PERSIST_OK && loaded == 1u
	              && n_peers[0].hop_count == 2u,
	      "N does not hold D with the whole chain R -> N -> D");

	/* ---- THE SAME PAIRING FROM THE GRANT, sec 579: D builds it from the
	 * chain R -> N -> D and N's prekey, with no card, and it is the pairing
	 * the card gave -- the session above all. Parts that disagree are
	 * refused: a chain ending at N, another node's prekey, and D's chain
	 * taken by another device. */
	{
		fzn_node_pairing_t built;

		CHECK(fzn_node_pairing_from_grant(&d.id, r.id.pubkey,
		                                  (const uint8_t (*)[FZN_HOP_LEN])n_peers[0].hop_bytes,
		                                  2u, n.id.prekey_record, 1300u, &d.ops, &built)
		                      == FZN_NODE_PAIR_OK
		              && memcmp(built.node, d_pairing.node, FZN_PUBKEY_LEN) == 0
		              && memcmp(built.send_key, d_pairing.send_key, FZN_AEAD_KEY_LEN) == 0
		              && memcmp(built.send_ckey, d_pairing.send_ckey, FZN_COMMITMENT_KEY_LEN) == 0
		              && memcmp(built.capability.b, d_pairing.capability.b, FZN_CAP_ID_LEN) == 0
		              && built.hop_count == d_pairing.hop_count
		              && memcmp(built.chain, d_pairing.chain, 2u * FZN_HOP_LEN) == 0,
		      "the pairing D built from N's grant is not the one N's card gave");
		CHECK(fzn_node_pairing_from_grant(&d.id, r.id.pubkey,
		                                  (const uint8_t (*)[FZN_HOP_LEN])n_peers[0].hop_bytes,
		                                  1u, n.id.prekey_record, 1300u, &d.ops, &built)
		              == FZN_NODE_PAIR_REFUSED,
		      "a chain ending at N made D a pairing");
		CHECK(fzn_node_pairing_from_grant(&d.id, r.id.pubkey,
		                                  (const uint8_t (*)[FZN_HOP_LEN])n_peers[0].hop_bytes,
		                                  2u, other.id.prekey_record, 1300u, &d.ops, &built)
		              == FZN_NODE_PAIR_REFUSED,
		      "another node's prekey made D a pairing to N");
		CHECK(fzn_node_pairing_from_grant(&other.id, r.id.pubkey,
		                                  (const uint8_t (*)[FZN_HOP_LEN])n_peers[0].hop_bytes,
		                                  2u, n.id.prekey_record, 1300u, &other.ops, &built)
		              == FZN_NODE_PAIR_REFUSED,
		      "D's chain made another device a pairing");
		/* DERIVED, sec 614: from N's prekey alone, the same session, for
		 * the capability named, and no chain. */
		CHECK(fzn_node_pairing_derive(&d.id, n.id.prekey_record, &d_pairing.capability, 1300u,
		                              &built)
		                      == FZN_NODE_PAIR_OK
		              && memcmp(built.node, d_pairing.node, FZN_PUBKEY_LEN) == 0
		              && memcmp(built.send_key, d_pairing.send_key, FZN_AEAD_KEY_LEN) == 0
		              && memcmp(built.send_ckey, d_pairing.send_ckey, FZN_COMMITMENT_KEY_LEN) == 0
		              && memcmp(built.capability.b, d_pairing.capability.b, FZN_CAP_ID_LEN) == 0
		              && built.hop_count == 0u,
		      "the pairing D derived from N's prekey is not the session N's card gave");

		/* BY MEMBERSHIP, sec 976: D serves N by N's own chain R -> N, and N
		 * asks D by it, no grant between them; the session each side makes
		 * is the other's. A chain not ending at the host, or at this device,
		 * and a device's own prekey, are refused; and N's estate pairing is
		 * still the one it joined by, not the one to D. */
		{
			fzn_node_peer_t d_peers[4];
			fzn_node_pairing_t estate_p;
			size_t d_loaded = 0, k, served = 4;

			CHECK(fzn_node_pair_member(&d.id, r.id.pubkey, cap, &d.ops, n_rec,
			                           (const uint8_t (*)[FZN_HOP_LEN])joined.chain,
			                           joined.hop_count, 1300u)
			                      == FZN_NODE_PAIR_OK
			              && fzn_node_peers_load(&d.ops, d_peers, 4, &d_loaded) == FZN_PERSIST_OK,
			      "D would not serve N by N's membership");
			for (k = 0; k < d_loaded; k++)
				if (!memcmp(d_peers[k].sender, n.id.pubkey, FZN_PUBKEY_LEN))
					served = k;
			CHECK(fzn_node_pairing_from_membership(&n.id, r.id.pubkey,
			                                       (const uint8_t (*)[FZN_HOP_LEN])joined.chain,
			                                       joined.hop_count, d.id.prekey_record, 1300u,
			                                       &n.ops, &built)
			                      == FZN_NODE_PAIR_OK
			              && served < d_loaded && d_peers[served].hop_count == joined.hop_count
			              && memcmp(built.node, d.id.pubkey, FZN_PUBKEY_LEN) == 0
			              && memcmp(built.send_key, d_peers[served].recv_key, FZN_AEAD_KEY_LEN) == 0
			              && memcmp(built.send_ckey, d_peers[served].recv_ckey,
			                        FZN_COMMITMENT_KEY_LEN)
			                         == 0,
			      "N's pairing to D by membership is not the session D serves N by");
			/* AND ASKED OVER THE WIRE: D grants N by its membership, and once R
			 * has revoked N, does not. */
			{
				static fzn_revocation_t entries[4];
				fzn_revocation_store_t revoked = { 0 };
				uint8_t record[FZN_REVOCATION_LEN];
				fzn_revocation_record_t rec;

				fzn_node_config_t member = { 0 };

				CHECK(granted_by(&d, r.id.pubkey, &n, cap, NULL) == 1,
				      "D did not grant N, served by its membership, over the wire");
				/* A MEMBER STILL, sec 1603: what counts D's members from its
				 * peer rows -- a notes store's writers -- asks the chain as
				 * serving does, so N is one until R revokes it. */
				member.serves_remote = 1;
				member.remote_capability = *cap;
				memcpy(member.root, r.id.pubkey, FZN_PUBKEY_LEN);
				CHECK(served < d_loaded
				              && fzn_node_peer_member(&member, &d_peers[served], &d.sign, 1300u),
				      "N, served by its membership, was not D's member");
				CHECK(fzn_revocation_store_init(&revoked, entries, 4) == FZN_CHAIN_OK
				              && fzn_revocation_issue(r.id.pubkey, cap, n.id.pubkey, 1400u, 0u,
				                                      NULL, &r.sign, record)
				                         == FZN_CHAIN_OK
				              && fzn_revocation_open(record, sizeof(record), &rec) == FZN_CHAIN_OK
				              && fzn_revocation_admit(&revoked, fzn_revocation_offer_root(rec),
				                                      r.id.pubkey, &d.sign, &hash_ops, NULL)
				                         == FZN_CHAIN_OK
				              && granted_by(&d, r.id.pubkey, &n, cap, &revoked) == 0,
				      "D granted N, served by its membership, after R revoked it");
				member.revocations = &revoked;
				CHECK(!fzn_node_peer_member(&member, &d_peers[served], &d.sign, 1500u),
				      "N was still D's member, its peer row standing, after R revoked it");
			}
			CHECK(fzn_node_pair_member(&d.id, r.id.pubkey, cap, &d.ops, n_rec,
			                           (const uint8_t (*)[FZN_HOP_LEN])n_peers[0].hop_bytes, 2u,
			                           1300u)
			                      == FZN_NODE_PAIR_REFUSED
			              && fzn_node_pairing_from_membership(
			                         &other.id, r.id.pubkey,
			                         (const uint8_t (*)[FZN_HOP_LEN])joined.chain,
			                         joined.hop_count, d.id.prekey_record, 1300u, &other.ops,
			                         &built)
			                         == FZN_NODE_PAIR_REFUSED
			              && fzn_node_pairing_from_membership(
			                         &n.id, r.id.pubkey,
			                         (const uint8_t (*)[FZN_HOP_LEN])joined.chain,
			                         joined.hop_count, n.id.prekey_record, 1300u, &n.ops, &built)
			                         == FZN_NODE_PAIR_REFUSED,
			      "a chain not the host's or this device's, or a device's own prekey, paired");
			CHECK(fzn_node_pairing_estate(&n.ops, r.id.pubkey, n.id.pubkey, &estate_p)
			                      == FZN_PERSIST_OK
			              && memcmp(estate_p.node, d.id.pubkey, FZN_PUBKEY_LEN) != 0,
			      "N's pairing to D by membership was taken for the one it joined by");
			/* AND ALONE, none: filed by itself in another store, the walk
			 * meets nothing else that it could prefer. */
			{
				uint8_t blob[FZN_NODE_PAIRING_BLOB_MAX];
				size_t blob_len = 0;

				CHECK(fzn_node_pairing_from_membership(
				              &n.id, r.id.pubkey, (const uint8_t (*)[FZN_HOP_LEN])joined.chain,
				              joined.hop_count, d.id.prekey_record, 1300u, &n.ops, &built)
				                      == FZN_NODE_PAIR_OK
				              && fzn_node_pairing_pack(&built, blob, sizeof(blob), &blob_len)
				                         == FZN_PERSIST_OK
				              && other.ops.save(other.ops.ctx, FZN_PERSIST_PAIRED_NODE, built.node,
				                                blob, blob_len)
				              && fzn_node_pairing_estate(&other.ops, r.id.pubkey, n.id.pubkey,
				                                         &estate_p)
				                         != FZN_PERSIST_OK,
				      "a pairing to D by membership, alone, stood in for the one N joined by");
			}
		}
		{
			uint8_t forged[FZN_PREKEY_LEN_TOTAL];

			memcpy(forged, n.id.prekey_record, sizeof(forged));
			forged[FZN_PREKEY_OFF_PREKEY] ^= 1u;
			CHECK(fzn_node_pairing_derive(&d.id, forged, &d_pairing.capability, 1300u, &built)
			              == FZN_NODE_PAIR_REFUSED,
			      "a prekey changed after signing derived a pairing");
		}
	}

	/* ---- AND N SERVES D UNDER R's ROOT, while R's revocation of D is what
	 * stops it -- the estate's authority reaching a node it did not pair. */
	CHECK(granted_by(&n, r.id.pubkey, &d, cap, NULL) == 1,
	      "N, verifying against R, did not grant the device it paired through R's grant");
	{
		static fzn_revocation_t entries[4];
		fzn_revocation_store_t revoked = { 0 };
		uint8_t record[FZN_REVOCATION_LEN];
		fzn_revocation_record_t rec;

		CHECK(fzn_revocation_store_init(&revoked, entries, 4) == FZN_CHAIN_OK
		              && fzn_revocation_issue(r.id.pubkey, cap, d.id.pubkey, 1400u, 0u, NULL, &r.sign,
		                                      record) == FZN_CHAIN_OK
		              && fzn_revocation_open(record, sizeof(record), &rec) == FZN_CHAIN_OK
		              && fzn_revocation_admit(&revoked, fzn_revocation_offer_root(rec),
		                                      r.id.pubkey, &n.sign, &hash_ops, NULL)
		                         == FZN_CHAIN_OK,
		      "N would not admit R's revocation of D");
		CHECK(granted_by(&n, r.id.pubkey, &d, cap, &revoked) == 0,
		      "N granted a device the estate root had revoked");
	}

	/* ---- N LEARNS R's REVOCATIONS FROM R's JOURNAL. sec 384, carried
	 * since sec 505. Before that, a record N issued as its own root before it
	 * joined, which the load must skip rather than fail on. */
	{
		static fzn_revocation_t r_entries[4], n_entries[4], l_entries[4];
		static fzn_node_apply_t n_ap;
		fzn_revocation_store_t r_revs, n_revs, reloaded;
		fzn_node_apply_tally_t t;
		uint8_t record[FZN_REVOCATION_LEN];
		size_t count = 0;

		CHECK(roots_of(&r_roots, r.id.pubkey, &r)
		              == FZN_NODE_ROOTS_OK
		              && fzn_revocation_store_init(&r_revs, r_entries, 4) == FZN_CHAIN_OK
		              && fzn_revocation_store_init(&n_revs, n_entries, 4) == FZN_CHAIN_OK
		              && fzn_revocation_store_init(&reloaded, l_entries, 4) == FZN_CHAIN_OK
		              && fzn_node_revoke(NULL, &n.id, n.id.pubkey, NULL, cap, other.id.pubkey, 1150u,
		                                 &n_revs, &n.ops) == FZN_NODE_REVOKE_OK
		              && fzn_revocation_store_init(&n_revs, n_entries, 4) == FZN_CHAIN_OK,
		      "fixture: revocation stores, or N's pre-join revocation");
		journal_hook(&r, &r_roots);
		apply_to(&n_ap, &n_revs, r.id.pubkey, cap);

		/* Nothing revoked yet: carrying an empty journal is a carry, and
		 * applies nothing. */
		CHECK(carry(&r, &n, &n_ap, &t) && t.applied == 0u && t.refused == 0u,
		      "carrying a root's empty journal failed, or applied something");

		CHECK(fzn_node_revoke(&r_roots, &r.id, r.id.pubkey, NULL, cap, d.id.pubkey, 1400u,
		                      &r_revs, &r.ops) == FZN_NODE_REVOKE_OK,
		      "fixture: R would not revoke D");
		CHECK(carry(&r, &n, &n_ap, &t) && t.applied == 1u,
		      "N did not apply R's revocation of D from R's journal");
		CHECK(granted_by(&n, r.id.pubkey, &d, cap, &n_revs) == 0,
		      "N granted D after carrying R's revocation of it");
		CHECK(carry(&r, &n, &n_ap, &t) && t.applied == 0u && t.refused == 0u,
		      "carrying a journal N already holds applied or refused something");

		/* A RESTART with R unreachable: what N saved is what it denies by. */
		CHECK(fzn_node_revocations_load(&n.ops, &reloaded, r.id.pubkey, NULL, NULL, &n.sign, &hash_ops,
		                                &count) == FZN_PERSIST_OK
		              && count == 1u,
		      "N's restart did not reload exactly the one revocation it learned");
		CHECK(granted_by(&n, r.id.pubkey, &d, cap, &reloaded) == 0,
		      "after a restart N granted a device R had revoked");

		/* A RECORD R DID NOT SIGN, in another root's journal, waits for a
		 * chain and admits nothing. */
		CHECK(fzn_revocation_issue(other.id.pubkey, cap, d.id.pubkey, 1500u, 0u, NULL, &other.sign,
		                           record) == FZN_CHAIN_OK
		              && fzn_node_journal_append_object(&other.journal, other.id.pubkey,
		                                                &other.sign, record, sizeof(record),
		                                                1500u, NULL) == FZN_NODE_JOURNAL_OK,
		      "fixture: another root's record in its journal");
		CHECK(carry(&other, &n, &n_ap, &t) && t.applied == 0u && t.waiting == 1u,
		      "N admitted a revocation its root did not sign");
	}

	/* ---- A MEMBER REVOKES WHAT IT DELEGATED, through its chain. sec 385.
	 * N pairs E through R's grant, then cuts E off itself: the record is
	 * N's, admitted on the chain that makes N E's grantor, and it survives a
	 * restart that loads with the same chain. */
	{
		static struct node e;
		static fzn_revocation_t m_entries[8], l_entries[8];
		fzn_revocation_store_t mine, reloaded;
		fzn_prekey_record_t e_rec;
		fzn_node_pairing_t e_pairing;
		fzn_node_authority_t leaf = { 0 };
		size_t count = 0;

		CHECK(node_up(&e)
		              && fzn_prekey_open(e.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &e_rec)
		                         == FZN_PREKEY_OK
		              && fzn_node_pair(&n.id, r.id.pubkey, cap, &authority, 0, &n.ops, e_rec,
		                               1600u, 0u, card, sizeof(card), &card_len)
		                         == FZN_NODE_PAIR_OK
		              && fzn_node_pairing_accept(&e.id, card, card_len, 1700u, &e.ops,
		                                         &e_pairing) == FZN_NODE_PAIR_OK
		              && fzn_revocation_store_init(&mine, m_entries, 8) == FZN_CHAIN_OK
		              && fzn_revocation_store_init(&reloaded, l_entries, 8) == FZN_CHAIN_OK,
		      "fixture: N would not pair E through R's grant");
		CHECK(granted_by(&n, r.id.pubkey, &e, cap, &mine) == 1,
		      "N did not grant E before revoking it");

		/* NO STANDING, NO RECORD: a member revoking as though it were
		 * root, or through a chain it may not pass on. */
		leaf.hops = (const uint8_t (*)[FZN_HOP_LEN])e_pairing.chain;
		leaf.hop_count = e_pairing.hop_count;
		CHECK(fzn_node_revoke(NULL, &n.id, r.id.pubkey, NULL, cap, e.id.pubkey, 1800u, &mine,
		                      &n.ops) == FZN_NODE_REVOKE_NOT_ROOT,
		      "a member revoked as though it were the estate's root");
		CHECK(fzn_node_revoke(NULL, &e.id, n.id.pubkey, &leaf, cap, d.id.pubkey, 1800u, &mine,
		                      &e.ops) == FZN_NODE_REVOKE_NOT_ROOT,
		      "a device revoked through a grant it may not pass on");

		CHECK(fzn_node_revoke(NULL, &n.id, r.id.pubkey, &authority, cap, e.id.pubkey, 1800u, &mine,
		                      &n.ops) == FZN_NODE_REVOKE_OK,
		      "N would not revoke the device it paired, through its own chain");
		CHECK(granted_by(&n, r.id.pubkey, &e, cap, &mine) == 0,
		      "N granted a device it had itself revoked");
		CHECK(fzn_node_revoke(NULL, &n.id, r.id.pubkey, &authority, cap, e.id.pubkey, 1801u, &mine,
		                      &n.ops) == FZN_NODE_REVOKE_ALREADY,
		      "a member's second revocation of one device was not reported as already");

		/* A RECORD OF N's FOR A CAPABILITY ITS CHAIN DOES NOT CARRY, written
		 * into the store by hand since `fzn_node_revoke` cannot produce one.
		 * It could never admit, so the load skips it rather than failing. */
		{
			fzn_cap_id_t elsewhere = *cap;
			uint8_t blob[FZN_PERSIST_HEAD_LEN + FZN_REVOCATION_LEN];

			elsewhere.b[0] ^= 1u;
			CHECK(fzn_revocation_issue(n.id.pubkey, &elsewhere, d.id.pubkey, 1850u, 0u, NULL,
			                           &n.sign, blob + FZN_PERSIST_HEAD_LEN) == FZN_CHAIN_OK
			              && fzn_persist_head_write(blob, sizeof(blob), FZN_REVOCATION_LEN,
			                                        FZN_PERSIST_BLOB_REVOCATION)
			                         == FZN_PERSIST_OK
			              && n.ops.save(n.ops.ctx, FZN_PERSIST_ISSUED_REVOCATION,
			                            d.id.pubkey, blob, sizeof(blob)),
			      "fixture: N's record for another capability");
		}

		/* THE RESTART: R's record it learned, its own of E, and the one it
		 * issued as its own root before joining -- its signed word still,
		 * admitted through the chain -- and not the one above. */
		CHECK(fzn_node_revocations_load(&n.ops, &reloaded, r.id.pubkey, &authority, NULL, &n.sign,
		                                &hash_ops, &count) == FZN_PERSIST_OK
		              && count == 3u,
		      "N's restart with its chain did not reload R's, its own, and its pre-join records");
		CHECK(granted_by(&n, r.id.pubkey, &e, cap, &reloaded) == 0,
		      "after a restart N granted a device it had itself revoked");

		/* ---- UNDONE, sec 386: E is granted again, a second undo has
		 * nothing to undo, a restart keeps it undone -- the withdrawal
		 * alone in slot 9 admits as a tombstone -- and a revocation after
		 * it supersedes the one undone and denies again. */
		{
			static fzn_revocation_t a_entries[8], b_entries[8], c_entries[8];
			static fzn_node_apply_t a_ap;
			fzn_revocation_store_t after, again, root_revs;
			fzn_node_apply_tally_t t;

			CHECK(fzn_revocation_store_init(&after, a_entries, 8) == FZN_CHAIN_OK
			              && fzn_revocation_store_init(&again, b_entries, 8) == FZN_CHAIN_OK
			              && fzn_revocation_store_init(&root_revs, c_entries, 8)
			                         == FZN_CHAIN_OK,
			      "fixture: stores for the undo");
			CHECK(fzn_node_unrevoke(NULL, &n.id, r.id.pubkey, NULL, e.id.pubkey, 1900u, &mine,
			                        &n.ops) == FZN_NODE_REVOKE_NOT_ROOT,
			      "a member undid a revocation as though it were the root");
			CHECK(fzn_node_unrevoke(NULL, &n.id, r.id.pubkey, &authority, e.id.pubkey, 1900u, &mine,
			                        &n.ops) == FZN_NODE_REVOKE_OK,
			      "N would not undo its own revocation of E");
			CHECK(granted_by(&n, r.id.pubkey, &e, cap, &mine) == 1,
			      "N still denied E after undoing its revocation");
			CHECK(fzn_node_unrevoke(NULL, &n.id, r.id.pubkey, &authority, e.id.pubkey, 1901u, &mine,
			                        &n.ops) == FZN_NODE_REVOKE_NOT_REVOKED,
			      "undoing twice was not reported as nothing to undo");
			CHECK(fzn_node_revocations_load(&n.ops, &after, r.id.pubkey, &authority, NULL, &n.sign,
			                                &hash_ops, &count) == FZN_PERSIST_OK
			              && granted_by(&n, r.id.pubkey, &e, cap, &after) == 1,
			      "after a restart N denied E again, or would not load the withdrawal");
			CHECK(fzn_node_revoke(NULL, &n.id, r.id.pubkey, &authority, cap, e.id.pubkey, 1950u,
			                      &after, &n.ops) == FZN_NODE_REVOKE_OK
			              && granted_by(&n, r.id.pubkey, &e, cap, &after) == 0,
			      "revoking E again after the undo did not deny it");
			CHECK(fzn_node_revocations_load(&n.ops, &again, r.id.pubkey, &authority, NULL, &n.sign,
			                                &hash_ops, &count) == FZN_PERSIST_OK
			              && granted_by(&n, r.id.pubkey, &e, cap, &again) == 0,
			      "after a restart N granted E, revoked again after an undo");

			/* THE ROOT UNDOES, AND A MEMBER LEARNS IT FROM THE JOURNAL:
			 * the withdrawal is R's next act, and it lands on the
			 * revocation N already holds. */
			CHECK(granted_by(&n, r.id.pubkey, &d, cap, &again) == 0,
			      "fixture: N does not hold R's revocation of D");
			CHECK(fzn_node_unrevoke(&r_roots, &r.id, r.id.pubkey, NULL, d.id.pubkey, 2000u,
			                        &root_revs, &r.ops) == FZN_NODE_REVOKE_OK,
			      "R would not undo its revocation of D");
			apply_to(&a_ap, &again, r.id.pubkey, cap);
			CHECK(carry(&r, &n, &a_ap, &t) && t.applied == 1u
			              && granted_by(&n, r.id.pubkey, &d, cap, &again) == 1,
			      "N did not learn from R's journal that R had undone its revocation of D");
		}
		fzn_wipe(&e_pairing, sizeof(e_pairing));
	}
	fzn_wipe(&joined, sizeof(joined));
	fzn_wipe(&d_pairing, sizeof(d_pairing));
}

/* ---- VOTES TRAVEL, sec 399 ------------------------------------------- */

/* ---- THE JOURNAL OVER THE REMOTE HOP, sec 505 ---------------------------- */

struct hop_asking {
	fzn_caller_t *caller;
	fzn_node_state_t *state;
};

/* One request over the hop: sent, one turn of the serving node, received. */
static int hop_ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                   size_t reply_cap, size_t *reply_len)
{
	struct hop_asking *asking = ctx;
	uint32_t msg = 0;

	return fzn_caller_send(asking->caller, request, request_len, 3500u, &msg) == FZN_CALLER_OK
	       && fzn_node_run_once(asking->state, 1000) == 1
	       && fzn_caller_recv(asking->caller, msg, reply, reply_cap, reply_len, 1000u)
	                  == FZN_CALLER_OK;
}

static size_t hop_journal_remote(void *ctx, const uint8_t *request, size_t request_len,
                                 uint8_t *reply, size_t reply_cap)
{
	return fzn_node_journal_answer((fzn_node_journal_t *)ctx, request, request_len, reply,
	                               reply_cap);
}

/* CARRIED OVER THE HOP: `root` serves `fzn_node_admin_remote` with its
 * journal behind it, as fuzznetd does; `member` follows every stream `root`
 * holds and pulls them through the pairing it joined with, then applies. The
 * exchange tally lands in `xt`. 1 when the pull and the application ran. */
static int carried_over_hop(struct node *root, struct node *member, const fzn_cap_id_t *cap,
                            fzn_node_apply_t *ap, fzn_node_apply_tally_t *t,
                            fzn_exchange_tally_t *xt)
{
	static fzn_node_peer_t peers[4];
	static fzn_replay_entry_t entries[16];
	static uint8_t served[16384], reply[16384], slot_buf[1][16384];
	fzn_replay_window_t replay;
	fzn_node_pairing_t pairing;
	fzn_node_state_t state = { 0 };
	fzn_node_admin_t admin;
	fzn_caller_t caller;
	fzn_partial_t slots[1];
	fzn_reasm_t table;
	fzn_aead_ops_t aead;
	fzn_udp_addr_t addr;
	struct hop_asking asking;
	size_t loaded = 0, e;
	int sfd = -1, dfd = -1, result = 0;

	memset(xt, 0, sizeof(*xt));
	fzn_aead_monocypher_init(&aead);
	if (fzn_node_pairing_load(&member->ops, root->id.pubkey, &pairing) != FZN_PERSIST_OK
	    || fzn_node_peers_load(&root->ops, peers, 4, &loaded) != FZN_PERSIST_OK
	    || fzn_udp_bind(AF_INET, "127.0.0.1", 0, &sfd) != FZN_UDP_OK
	    || fzn_udp_bind(AF_INET, "127.0.0.1", 0, &dfd) != FZN_UDP_OK
	    || fzn_udp_resolve(AF_INET, "127.0.0.1", port_of(sfd), &addr) != FZN_UDP_OK
	    || fzn_replay_init(&replay, entries, 16, 100000u) != FZN_FRESH_OK
	    || fzn_reasm_slot_init(&slots[0], slot_buf[0], sizeof(slot_buf[0])) != FZN_REASM_OK
	    || fzn_reasm_init(&table, slots, 1, 1u, 60u) != FZN_REASM_OK)
		goto out;

	memset(&state, 0, sizeof(state));
	state.config.serves_remote = 1;
	state.config.remote_capability = *cap;
	memcpy(state.config.root, root->id.pubkey, FZN_PUBKEY_LEN);
	memcpy(state.node_pubkey, root->id.pubkey, FZN_PUBKEY_LEN);
	state.listen_fd = -1;
	state.udp_fd = sfd;
	/* ONE DATAGRAM A PASS, sec 1594: the cases step a request's pieces. */
	state.datagrams_a_pass = 1u;
	state.peers = peers;
	state.peer_count = loaded;
	state.hash = &hash_ops;
	state.aead = &aead;
	state.sign = &root->sign;
	state.rng = &rng_ops;
	state.clock = fixed_clock;
	state.replay = &replay;
	state.reply = served;
	state.reply_cap = sizeof(served);
	memset(&admin, 0, sizeof(admin));
	admin.state = &state;
	admin.id = &root->id;
	admin.store = &root->ops;
	admin.journal_remote = hop_journal_remote;
	admin.journal_ctx = &root->journal;
	state.on_remote = fzn_node_admin_remote;
	state.on_remote_ctx = &admin;

	memset(&caller, 0, sizeof(caller));
	fzn_node_pairing_caller(&pairing, member->id.pubkey, &caller);
	caller.fd = dfd;
	caller.node = addr;
	caller.hash = &hash_ops;
	caller.aead = &aead;
	caller.rng = &rng_ops;
	caller.reasm = &table;
	caller.hops = 1u;
	asking.caller = &caller;
	asking.state = &state;

	for (e = 0; e < root->journal.journal.used; e++)
		if (fzn_node_journal_follow(&member->journal, root->journal.journal.entries[e].issuer, NULL)
		    != FZN_NODE_JOURNAL_OK)
			goto done;
	if (fzn_node_journal_pull(&member->journal, hop_ask, &asking, reply, sizeof(reply), xt)
	    == FZN_EXCHANGE_OK)
		result = apply_at(member, ap, t);
done:
	fzn_wipe(&caller, sizeof(caller));
out:
	fzn_wipe(&pairing, sizeof(pairing));
	if (sfd >= 0)
		fzn_udp_close(sfd);
	if (dfd >= 0)
		fzn_udp_close(dfd);
	fzn_node_serve_release(&state);
	return result;
}

/* Whether `revs` revokes D on the chain R -> N -> D, at either hop. */
static int d_revoked(const fzn_revocation_store_t *revs, const struct node *r,
                     const struct node *n, const struct node *d, const fzn_cap_id_t *cap)
{
	uint8_t grantors[2][FZN_PUBKEY_LEN], grantees[2][FZN_PUBKEY_LEN];
	uint8_t revoked[FZN_CHAIN_MAX_HOPS];

	memcpy(grantors[0], r->id.pubkey, FZN_PUBKEY_LEN);
	memcpy(grantees[0], n->id.pubkey, FZN_PUBKEY_LEN);
	memcpy(grantors[1], n->id.pubkey, FZN_PUBKEY_LEN);
	memcpy(grantees[1], d->id.pubkey, FZN_PUBKEY_LEN);
	fzn_revocation_covers_links(revs, (const uint8_t (*)[FZN_PUBKEY_LEN])grantors,
	                            (const uint8_t (*)[FZN_PUBKEY_LEN])grantees, 2u, cap, revoked);
	return revoked[0] || revoked[1];
}

/* AT k = 2 THE ROOT ALONE CANNOT CUT D OFF, AND N ALONE CANNOT EITHER; both
 * can, and a third node that hears from only one of them hears both.
 *
 * R grants N, N grants D, R grants M, and R logs its two grants. R and N
 * each vote against D, each vote landing in its signer's journal. N carries
 * R's journal; M carries from N only and receives N's own vote AND R's,
 * which N only relayed, with the grant that gives N its chain -- one peer
 * serving every stream it holds is what lets a vote reach a host that never
 * spoke to its issuer. Then the journal over the remote hop, a restart that
 * replays the journal and applies it again, the latch across the network,
 * and a stranger's vote that waits for a chain without stopping anything.
 * sec 505: the journal carries what the vote stream carried. */
static void test_votes_travel(const fzn_cap_id_t *cap)
{
	static struct node r, n, d, m, stranger;
	static fzn_revocation_t r_e[8], n_e[8], m_e[8], l_e[8];
	static fzn_node_roots_t r_roots, n_roots;
	static fzn_node_apply_t n_ap, m_ap, l_ap;
	static fzn_node_journal_t replayed;
	fzn_revocation_store_t r_revs, n_revs, m_revs, reloaded;
	fzn_prekey_record_t n_rec, d_rec, m_rec;
	fzn_node_pairing_t n_joined, m_joined, d_pairing;
	fzn_node_authority_t authority = { 0 };
	fzn_node_apply_tally_t t;
	fzn_exchange_tally_t xt;
	uint8_t card[FZN_PROVISION_MAX_LEN];
	size_t card_len = 0;

	CHECK(node_up(&r) && node_up(&n) && node_up(&d) && node_up(&m) && node_up(&stranger)
	              && fzn_prekey_open(n.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &n_rec)
	                         == FZN_PREKEY_OK
	              && fzn_prekey_open(d.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &d_rec)
	                         == FZN_PREKEY_OK
	              && fzn_prekey_open(m.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &m_rec)
	                         == FZN_PREKEY_OK,
	      "fixture: the nodes would not come up");
	CHECK(roots_of(&r_roots, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && roots_of(&n_roots, r.id.pubkey, &n)
	                         == FZN_NODE_ROOTS_OK,
	      "fixture: R's and N's roots");
	journal_hook(&r, &r_roots);
	journal_hook(&n, &n_roots);
	CHECK(fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 1, &r.ops, n_rec, 1000u, 0u, card,
	                    sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && fzn_node_join(&n.id, card, card_len, 1100u, &n.ops, &n.trust, &n_joined)
	                         == FZN_NODE_PAIR_OK
	              && fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 1, &r.ops, m_rec, 1000u, 0u,
	                               card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && fzn_node_join(&m.id, card, card_len, 1100u, &m.ops, &m.trust, &m_joined)
	                         == FZN_NODE_PAIR_OK
	              && log_grant_of(&r, &r_roots, n_joined.chain[0])
	              && log_grant_of(&r, &r_roots, m_joined.chain[0]),
	      "fixture: N and M would not join R's estate, or R would not log the grants");
	authority.hops = (const uint8_t (*)[FZN_HOP_LEN])n_joined.chain;
	authority.hop_count = n_joined.hop_count;
	CHECK(fzn_node_pair(&n.id, r.id.pubkey, cap, &authority, 0, &n.ops, d_rec, 1200u, 0u, card,
	                    sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && fzn_node_pairing_accept(&d.id, card, card_len, 1300u, &d.ops, &d_pairing)
	                         == FZN_NODE_PAIR_OK,
	      "fixture: N would not pair D");
	CHECK(fzn_revocation_store_init(&r_revs, r_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&n_revs, n_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&m_revs, m_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&reloaded, l_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&n_revs, 2u, NULL, NULL, 0u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&m_revs, 2u, NULL, NULL, 0u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&reloaded, 2u, NULL, NULL, 0u)
	                         == FZN_CHAIN_OK,
	      "fixture: stores at quorum 2");
	apply_to(&n_ap, &n_revs, r.id.pubkey, cap);
	apply_to(&m_ap, &m_revs, r.id.pubkey, cap);

	/* ---- R's GRANTS ALONE carry and apply nothing but the index. */
	CHECK(carry(&r, &n, &n_ap, &t) && t.grants == 2u && t.applied == 0u && t.refused == 0u
	              && t.waiting == 0u,
	      "N did not index R's two grants, or applied something else");

	/* ---- ONE VOTE EACH, each in its signer's journal, and neither alone
	 * revokes. */
	CHECK(fzn_node_revoke(&r_roots, &r.id, r.id.pubkey, NULL, cap, d.id.pubkey, 1400u, &r_revs,
	                      &r.ops) == FZN_NODE_REVOKE_OK
	              && fzn_node_revoke(&n_roots, &n.id, r.id.pubkey, &authority, cap, d.id.pubkey,
	                                 1400u, &n_revs, &n.ops) == FZN_NODE_REVOKE_OK,
	      "R or N would not cast its vote against D");
	CHECK(received_of(&r, r.id.pubkey) == 3u && received_of(&n, n.id.pubkey) == 1u,
	      "R's journal does not hold its two grants and its vote, or N's its vote");
	CHECK(!d_revoked(&n_revs, &r, &n, &d, cap), "one vote of two revoked D at N");

	/* ---- N CARRIES R's JOURNAL, and at N the two make the quorum. N
	 * applies its own stream with it: its vote, which it holds already. */
	CHECK(carry(&r, &n, &n_ap, &t) && t.applied == 2u && t.refused == 0u,
	      "N did not apply R's vote and its own");
	CHECK(d_revoked(&n_revs, &r, &n, &d, cap), "two votes of two did not revoke D at N");

	/* ---- M CARRIES FROM N ONLY and receives both streams: N's own vote,
	 * and R's grants and vote, which N relayed. N's vote waits on the first
	 * pass if N's stream is read before R's grant, and applies on the next. */
	CHECK(carry(&n, &m, &m_ap, &t) && t.applied == 2u && t.refused == 0u && t.waiting == 0u,
	      "M did not apply both votes from N alone");
	CHECK(d_revoked(&m_revs, &r, &n, &d, cap),
	      "M, holding both votes, did not revoke D -- a relayed vote did not count");

	/* ---- THE ROOT'S RECORDS, sec 776, as a contact asks for them: R's one
	 * vote, from slot 9 at R and slot 11 at M, which learned it; N's,
	 * chained, is no root's. */
	{
		uint8_t held[2][FZN_REVOCATION_LEN];
		fzn_revocation_record_t rec;
		fzn_cap_id_t another;
		size_t got = 0, at_r = 0, none = 9;

		memset(&another, 0x7e, sizeof(another));
		CHECK(fzn_node_root_records(&r.ops, r.id.pubkey, cap, held, 2, &at_r) == FZN_PERSIST_OK
		              && fzn_node_root_records(&m.ops, r.id.pubkey, cap, held, 2, &got)
		                         == FZN_PERSIST_OK
		              && at_r == 1u && got == 1u
		              && fzn_revocation_open(held[0], FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK
		              && memcmp(fzn_revocation_issuer(rec), r.id.pubkey, FZN_PUBKEY_LEN) == 0
		              && memcmp(fzn_revocation_grantee(rec), d.id.pubkey, FZN_PUBKEY_LEN) == 0,
		      "the root's records, at R and at M, are not its one vote against D");
		CHECK(fzn_node_root_records(&m.ops, r.id.pubkey, cap, NULL, 0, &none)
		                      == FZN_PERSIST_ERR_ROOM
		              && none == 1u,
		      "no room for the root's records was not ROOM with the count");
		CHECK(fzn_node_root_records(&m.ops, n.id.pubkey, cap, held, 2, &got) == FZN_PERSIST_OK
		              && got == 0u
		              && fzn_node_root_records(&m.ops, r.id.pubkey, &another, held, 2, &got)
		                         == FZN_PERSIST_OK
		              && got == 0u,
		      "a member's chained vote, or another capability's, was listed as the root's");
	}

	/* SINCE WHEN D IS OUT, sec 2332: by the vote issued here and by one learned; of another
	 * capability or key, or a store that holds no such revocation, no time. */
	{
		fzn_cap_id_t another;

		memset(&another, 0x7e, sizeof(another));
		CHECK(fzn_node_revoked_since(&r.ops, &r_revs, cap, d.id.pubkey) == 1400u
		              && fzn_node_revoked_since(&m.ops, &m_revs, cap, d.id.pubkey) == 1400u,
		      "since when a device is revoked is not read from the record issued, or from one learned");
		CHECK(!fzn_node_revoked_since(&m.ops, &m_revs, &another, d.id.pubkey)
		              && !fzn_node_revoked_since(&m.ops, &m_revs, cap, n.id.pubkey)
		              && !fzn_node_revoked_since(&m.ops, &reloaded, cap, d.id.pubkey),
		      "a device nobody revoked, or not of this, has a time it was revoked at");
	}

	/* ---- AGAIN, AND OVER THE WIRE: M pulls R's journal through the
	 * pairing it joined with, from R's running remote hop. It holds R's
	 * stream already, so nothing is new and nothing is refused. */
	CHECK(carried_over_hop(&r, &m, cap, &m_ap, &t, &xt) && xt.refused == 0u && xt.forks == 0u
	              && xt.learned == 0u && t.applied == 0u,
	      "M's pull of R's journal over the remote hop failed, or took something twice");

	/* ---- A RESTART REPLAYS THE JOURNAL AND APPLIES IT AGAIN: a journal
	 * opened fresh over M's records, every stream followed, into a fresh
	 * store with a fresh index, revokes D as M did. */
	CHECK(fzn_node_journal_init_store(&replayed, &m.record_ops, &m.sign, &hash_ops)
	                      == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&replayed, r.id.pubkey, NULL) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_follow(&replayed, n.id.pubkey, NULL) == FZN_NODE_JOURNAL_OK,
	      "fixture: M's journal replayed");
	apply_to(&l_ap, &reloaded, r.id.pubkey, cap);
	l_ap.journal = &replayed;
	l_ap.store = &m.ops;
	l_ap.sign = &m.sign;
	l_ap.hash = &hash_ops;
	CHECK(fzn_node_apply_round(&l_ap, &t) == FZN_NODE_PULL_OK && t.grants == 2u
	              && t.applied == 2u && t.refused == 0u,
	      "M's journal replayed did not apply its two grants and two votes again");
	CHECK(d_revoked(&reloaded, &r, &n, &d, cap), "after a restart M granted D again");

	/* ---- A FULL STORE STOPS THE ROUND, sec 506: Z, whose store holds one
	 * revocation, carries N's journal and meets the second vote with no
	 * room. The round fails, and that vote is left unmarked for the next
	 * one rather than skipped for ever. */
	{
		static struct node z;
		static fzn_revocation_t z_e[1];
		static fzn_node_apply_t z_ap;
		fzn_revocation_store_t z_revs;
		size_t e, short_of = 0;

		CHECK(node_up(&z) && fzn_revocation_store_init(&z_revs, z_e, 1) == FZN_CHAIN_OK,
		      "fixture: Z with room for one revocation");
		apply_to(&z_ap, &z_revs, r.id.pubkey, cap);
		CHECK(!carry(&n, &z, &z_ap, &t), "a round that met a full store reported success");
		for (e = 0; e < z.journal.journal.used; e++)
			if (z.journal.journal.entries[e].applied < z.journal.journal.entries[e].received)
				short_of++;
		CHECK(short_of == 1u, "the vote a full store had no room for was marked applied");
	}

	/* ---- A LEARNED VOTE THAT WILL NOT ADMIT AGAIN, written into a member
	 * Q's store by hand -- a stranger's -- fails Q's restart under R: a
	 * learned vote is saved only once admitted, so one that will not admit
	 * is a store changed underneath the node. sec 399. */
	{
		static struct node q;
		static fzn_revocation_t s_e[8];
		fzn_revocation_store_t scratch;
		uint8_t blob[FZN_PERSIST_HEAD_LEN + FZN_REVOCATION_LEN + 1u];
		uint8_t subject[FZN_PUBKEY_LEN];
		size_t count = 0;

		memset(subject, 0x5a, sizeof(subject));
		CHECK(node_up(&q)
		              && fzn_revocation_issue(stranger.id.pubkey, cap, d.id.pubkey, 1500u, 0u,
		                                      NULL, &stranger.sign, blob + FZN_PERSIST_HEAD_LEN)
		                         == FZN_CHAIN_OK
		              && fzn_persist_head_write(blob, sizeof(blob), FZN_REVOCATION_LEN + 1u,
		                                        FZN_PERSIST_BLOB_VOTE) == FZN_PERSIST_OK
		              && (blob[FZN_PERSIST_HEAD_LEN + FZN_REVOCATION_LEN] = 0u, 1)
		              && q.ops.save(q.ops.ctx, FZN_PERSIST_VOTE, subject, blob, sizeof(blob)),
		      "fixture: a stranger's vote in Q's store");
		CHECK(fzn_revocation_store_init(&scratch, s_e, 8) == FZN_CHAIN_OK
		              && fzn_node_revocations_load(&q.ops, &scratch, r.id.pubkey, NULL, NULL,
		                                           &q.sign, &hash_ops, &count)
		                         == FZN_PERSIST_ERR_SHAPE,
		      "a restart admitted past a learned vote that will not admit");
	}

	/* ---- A STRANGER'S VOTE, in its own journal, carried to M: its stream
	 * waits for a chain no grant gives it, nothing is refused, and D's
	 * standing is what it was. */
	{
		uint8_t vote[FZN_REVOCATION_LEN];

		CHECK(fzn_revocation_issue(stranger.id.pubkey, cap, d.id.pubkey, 1500u, 0u, NULL,
		                           &stranger.sign, vote) == FZN_CHAIN_OK
		              && fzn_node_journal_append_object(&stranger.journal, stranger.id.pubkey,
		                                                &stranger.sign, vote, sizeof(vote), 1500u,
		                                                NULL) == FZN_NODE_JOURNAL_OK,
		      "fixture: a stranger's vote in its journal");
		CHECK(carry(&stranger, &m, &m_ap, &t) && t.waiting == 1u && t.applied == 0u
		              && t.refused == 0u,
		      "a stranger's vote did not wait for a chain at M");
		CHECK(d_revoked(&m_revs, &r, &n, &d, cap), "a stranger's vote changed D at M");
	}

	/* ---- THE LATCH ACROSS THE NETWORK. N withdraws; M carries it from N
	 * and D stays revoked, one withdrawal of two. R withdraws; N carries it,
	 * M carries it from N, and D is restored. */
	{
		uint8_t old_vote[FZN_REVOCATION_LEN];

		CHECK(fzn_node_issued_revocation(&n.ops, d.id.pubkey, old_vote),
		      "fixture: N's vote as it was");
		/* N's OWN STREAM COMES BACK from M as it left: nothing new, and
		 * no fork. */
		CHECK(carry(&m, &n, &n_ap, &t) && t.applied == 0u && t.refused == 0u,
		      "N's own stream back from M was not the stream N wrote");
		CHECK(fzn_node_unrevoke(&n_roots, &n.id, r.id.pubkey, &authority, d.id.pubkey, 1600u,
		                        &n_revs, &n.ops) == FZN_NODE_REVOKE_OK
		              && carry(&n, &m, &m_ap, &t) && t.applied == 1u,
		      "N would not withdraw, or M would not apply the withdrawal");
		CHECK(d_revoked(&m_revs, &r, &n, &d, cap),
		      "one withdrawal of two restored D at M: the latch did not travel");

		CHECK(fzn_node_unrevoke(&r_roots, &r.id, r.id.pubkey, NULL, d.id.pubkey, 1700u, &r_revs,
		                        &r.ops) == FZN_NODE_REVOKE_OK
		              && carry(&r, &n, &n_ap, &t) && t.applied == 2u
		              && carry(&n, &m, &m_ap, &t) && t.applied == 1u,
		      "R's withdrawal did not travel R -> N -> M");
		CHECK(!d_revoked(&n_revs, &r, &n, &d, cap) && !d_revoked(&m_revs, &r, &n, &d, cap),
		      "two withdrawals of two left D revoked");

		/* A STALE COPY of N's vote, admitted at M after the withdrawal --
		 * as a restart replaying the journal into a store already loaded
		 * past it does -- is not saved over the withdrawal: a restart
		 * still finds D restored. sec 399. */
		{
			static fzn_node_vote_pull_t stale;
			static fzn_revocation_t a_e[8];
			fzn_revocation_store_t after;
			size_t count = 0;

			memset(&stale, 0, sizeof(stale));
			CHECK(fzn_node_votes_take(&stale, 'r', old_vote, sizeof(old_vote),
			                          (const uint8_t (*)[FZN_HOP_LEN])n_joined.chain, 1u,
			                          r.id.pubkey, &m.sign, &hash_ops, &m_revs, &m.ops)
			                      == FZN_NODE_PULL_OK
			              && stale.learned == 0u,
			      "a stale copy of a withdrawn vote was learned");
			CHECK(fzn_revocation_store_init(&after, a_e, 8) == FZN_CHAIN_OK
			              && fzn_revocation_store_set_quorum(&after, 2u, NULL, NULL, 0u)
			                         == FZN_CHAIN_OK
			              && fzn_node_revocations_load(&m.ops, &after, r.id.pubkey, NULL, NULL,
			                                           &m.sign, &hash_ops, &count)
			                         == FZN_PERSIST_OK
			              && !d_revoked(&after, &r, &n, &d, cap),
			      "after a stale copy and a restart, M revoked D again");
		}

		/* AN OBJECT N SIGNED THAT NO ADMISSION TAKES -- a vote for a
		 * capability its chain does not carry -- is refused at M and
		 * counted, and the next object in N's stream is still applied. */
		{
			uint8_t bogus[FZN_REVOCATION_LEN];
			fzn_cap_id_t elsewhere = *cap;

			elsewhere.b[0] ^= 1u;
			CHECK(fzn_revocation_issue(n.id.pubkey, &elsewhere, d.id.pubkey, 1750u, 0u, NULL,
			                           &n.sign, bogus) == FZN_CHAIN_OK
			              && fzn_node_journal_append_object(&n.journal, n.id.pubkey, &n.sign,
			                                                bogus, sizeof(bogus), 1750u, NULL)
			                         == FZN_NODE_JOURNAL_OK,
			      "fixture: N's vote for another capability, in its journal");
		}

		/* N REVOKES AGAIN, IN EPOCH 1, read off the record N signed: both
		 * withdrew epoch 0 -- R's withdrawal is the root's undo of it
		 * since sec 403 -- so a vote cast in 0 would sit under the root's
		 * floor and count for nothing. sec 400. And one vote of two, at N
		 * and at M, revokes nothing. */
		{
			uint8_t again[FZN_REVOCATION_LEN];
			fzn_revocation_record_t again_rec;

			CHECK(fzn_node_revoke(&n_roots, &n.id, r.id.pubkey, &authority, cap, d.id.pubkey,
			                      1800u, &n_revs, &n.ops) == FZN_NODE_REVOKE_OK
			              && fzn_node_issued_revocation(&n.ops, d.id.pubkey, again)
			              && fzn_revocation_open(again, sizeof(again), &again_rec)
			                         == FZN_CHAIN_OK
			              && fzn_revocation_epoch(again_rec) == 1u,
			      "N's vote after the root's undo was not cast in epoch 1, so it "
			      "counts for nothing");
		}
		CHECK(!d_revoked(&n_revs, &r, &n, &d, cap),
		      "one vote after a full undo revoked D at N: the node did not "
		      "cast it in the open epoch");
		CHECK(carry(&n, &m, &m_ap, &t) && t.refused == 1u && t.applied == 1u
		              && !d_revoked(&m_revs, &r, &n, &d, cap),
		      "N's refused object stopped the round at M, or N's vote in epoch 1 did not "
		      "reach M, or revoked D there alone");

		/* A COPY SUPERSEDED IN ANOTHER SLOT is skipped at a restart, not
		 * fatal: N applied its own withdrawal into its learned votes, then
		 * revoked again, so that copy names a target slot 9 no longer
		 * holds. sec 399. */
		{
			static fzn_revocation_t s_e[8];
			fzn_revocation_store_t scratch;
			size_t count = 0;

			CHECK(fzn_revocation_store_init(&scratch, s_e, 8) == FZN_CHAIN_OK
			              && fzn_node_revocations_load(&n.ops, &scratch, r.id.pubkey,
			                                           &authority, NULL, &n.sign, &hash_ops,
			                                           &count) == FZN_PERSIST_OK,
			      "N's restart failed on its own withdrawal superseded by a re-revocation");
		}
	}
	fzn_wipe(&n_joined, sizeof(n_joined));
	fzn_wipe(&m_joined, sizeof(m_joined));
	fzn_wipe(&d_pairing, sizeof(d_pairing));
}

/* ---- SEVERAL ROOTS AT A NODE, sec 407 --------------------------------- */

/* ROOT R ADDS ROOT B, which revokes device D; node N learns it all.
 *
 * B is nobody's ancestor on D's chain R -> N -> D. At k = 2, N's store with
 * the set attached takes B's revocation and D is revoked by B alone; a
 * restart from N's store alone says the same. R then removes B with no cut,
 * and B's revocation stops counting. A record claiming R's key and signed by
 * somebody else is refused and not saved. */
static void test_several_roots_at_a_node(const fzn_cap_id_t *cap)
{
	static struct node r, b, n, d, stranger;
	static fzn_node_roots_t roots, again;
	static fzn_revocation_t e1[8], e2[8];
	fzn_revocation_store_t revs, reloaded;
	uint8_t add[FZN_ROOT_ADD_LEN], rem[FZN_ROOT_REMOVE_LEN], rev[FZN_REVOCATION_LEN];
	fzn_revocation_record_t rec;
	size_t count = 0;

	CHECK(node_up(&r) && node_up(&b) && node_up(&n) && node_up(&d) && node_up(&stranger),
	      "fixture: the nodes");
	CHECK(fzn_revocation_store_init(&revs, e1, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&revs, 2u, NULL, NULL, 0u) == FZN_CHAIN_OK
	              && roots_of(&roots, r.id.pubkey, &n)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_attach(&roots, &revs) == FZN_NODE_ROOTS_OK,
	      "fixture: N's store with R's set attached");

	/* R ADDS B; B revokes D. */
	CHECK(fzn_root_add_issue(r.id.pubkey, b.id.pubkey, &r.sign, add) == FZN_ROOT_LOG_OK
	              && fzn_revocation_issue(b.id.pubkey, cap, d.id.pubkey, 1500u, 0u, NULL, &b.sign, rev)
	                         == FZN_CHAIN_OK
	              && fzn_revocation_open(rev, sizeof(rev), &rec) == FZN_CHAIN_OK,
	      "fixture: the add and the revocation");

	/* BEFORE N KNOWS OF B, B's revocation is another estate's. */
	CHECK(fzn_revocation_admit(&revs, fzn_revocation_offer_root(rec), r.id.pubkey, &n.sign,
	                           &hash_ops, NULL) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "the control: B's revocation admitted before N knew B was a root");

	CHECK(fzn_node_roots_learn(&roots, &n.ops, add, sizeof(add)) == FZN_NODE_ROOTS_OK,
	      "N would not learn R's add of B");
	/* THE ROOTS THAT STAND, sec 450: R and B, R first. */
	{
		uint8_t standing[4][FZN_PUBKEY_LEN];

		CHECK(fzn_node_roots_standing(&roots, standing, 4u) == 2u
		              && !memcmp(standing[0], r.id.pubkey, FZN_PUBKEY_LEN)
		              && !memcmp(standing[1], b.id.pubkey, FZN_PUBKEY_LEN),
		      "R and B did not both stand");
		CHECK(fzn_node_roots_standing(&roots, standing, 1u) == 1u
		              && fzn_node_roots_standing(NULL, standing, 4u) == 0u,
		      "the standing roots overran their cap, or answered for no estate");
	}
	CHECK(fzn_revocation_admit(&revs, fzn_revocation_offer_root(rec), r.id.pubkey, &n.sign,
	                           &hash_ops, NULL) == FZN_CHAIN_OK
	              && d_revoked(&revs, &r, &n, &d, cap),
	      "at k = 2 a second root's revocation did not revoke D alone");

	/* A RESTART from N's store alone. */
	CHECK(fzn_revocation_store_init(&reloaded, e2, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&reloaded, 2u, NULL, NULL, 0u)
	                         == FZN_CHAIN_OK
	              && roots_of(&again, r.id.pubkey, &n)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_load(&again, &n.ops, &count) == FZN_NODE_ROOTS_OK
	              && count == 1u
	              && fzn_node_roots_attach(&again, &reloaded) == FZN_NODE_ROOTS_OK
	              && fzn_revocation_admit(&reloaded, fzn_revocation_offer_root(rec),
	                                      r.id.pubkey, &n.sign, &hash_ops, NULL)
	                         == FZN_CHAIN_OK
	              && d_revoked(&reloaded, &r, &n, &d, cap),
	      "after a restart N no longer knew B, or D was not revoked");

	/* A STORE CHANGED UNDERNEATH: a row in slot 13 that names no root
	 * record -- a root-log entry of before sec 508 would be one -- and a
	 * root-add whose signature no longer verifies. Each fails the load. */
	{
		static struct node x;
		static fzn_node_roots_t bad;
		uint8_t blob[FZN_PERSIST_HEAD_LEN + FZN_ROOT_ADD_LEN];
		uint8_t subject[FZN_PUBKEY_LEN];

		memset(subject, 0x33, sizeof(subject));
		CHECK(node_up(&x)
		              && fzn_persist_head_write(blob, sizeof(blob), FZN_ROOT_ADD_LEN,
		                                        FZN_PERSIST_BLOB_ROOT_ADD) == FZN_PERSIST_OK
		              && (memcpy(blob + FZN_PERSIST_HEAD_LEN, add, FZN_ROOT_ADD_LEN),
		                  blob[FZN_PERSIST_HEAD_LEN + 1u] = (uint8_t)FZN_OBJECT_REVOCATION, 1)
		              && x.ops.save(x.ops.ctx, FZN_PERSIST_ROOT_CHANGE, subject, blob,
		                            sizeof(blob))
		              && roots_of(&bad, r.id.pubkey, &x)
		                         == FZN_NODE_ROOTS_OK
		              && fzn_node_roots_load(&bad, &x.ops, &count) == FZN_NODE_ROOTS_STORE,
		      "a row naming no root record was loaded");
		CHECK(node_up(&x)
		              && (memcpy(blob + FZN_PERSIST_HEAD_LEN, add, FZN_ROOT_ADD_LEN),
		                  blob[sizeof(blob) - 1u] ^= 1u, 1)
		              && x.ops.save(x.ops.ctx, FZN_PERSIST_ROOT_CHANGE, subject, blob,
		                            sizeof(blob))
		              && roots_of(&bad, r.id.pubkey, &x)
		                         == FZN_NODE_ROOTS_OK
		              && fzn_node_roots_load(&bad, &x.ops, &count) == FZN_NODE_ROOTS_STORE,
		      "a stored root-add whose signature fails was loaded");
	}

	/* A FORGED CHANGE: R's key as signer, somebody else's signature. */
	{
		uint8_t forged[FZN_ROOT_ADD_LEN];

		CHECK(fzn_root_add_issue(r.id.pubkey, stranger.id.pubkey, &stranger.sign, forged)
		              == FZN_ROOT_LOG_OK
		              && fzn_node_roots_learn(&roots, &n.ops, forged, sizeof(forged))
		                         == FZN_NODE_ROOTS_REFUSED,
		      "a root-add signed by another key than the root it names was learned");
	}

	/* R REMOVES B WITH NO CUT: nothing B did counts. */
	CHECK(fzn_root_remove_issue(r.id.pubkey, b.id.pubkey, NULL, &r.sign, rem)
	              == FZN_ROOT_LOG_OK
	              && fzn_node_roots_learn(&roots, &n.ops, rem, sizeof(rem)) == FZN_NODE_ROOTS_OK,
	      "N would not learn R's removal of B");
	CHECK(!d_revoked(&revs, &r, &n, &d, cap),
	      "a removed root's revocation still revoked D");
	{
		uint8_t standing[4][FZN_PUBKEY_LEN];

		CHECK(fzn_node_roots_standing(&roots, standing, 4u) == 1u
		              && !memcmp(standing[0], r.id.pubkey, FZN_PUBKEY_LEN),
		      "a removed root still stood, sec 450");
	}

	/* CARRIED, sec 408 and since sec 505 in the journal: node M, knowing
	 * nothing, carries R's and B's journals and judges as N does -- B's
	 * revocation counts once R's add of B is applied, and stops counting once
	 * R's removal of B arrives after it. */
	{
		static struct node m;
		static fzn_node_roots_t m_roots;
		static fzn_revocation_t e3[8];
		static fzn_node_apply_t m_ap;
		fzn_revocation_store_t m_revs;
		fzn_node_apply_tally_t t;

		CHECK(node_up(&m)
		              && fzn_revocation_store_init(&m_revs, e3, 8) == FZN_CHAIN_OK
		              && fzn_revocation_store_set_quorum(&m_revs, 2u, NULL, NULL, 0u)
		                         == FZN_CHAIN_OK
		              && roots_of(&m_roots, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
		              && fzn_node_roots_attach(&m_roots, &m_revs) == FZN_NODE_ROOTS_OK
		              && fzn_node_journal_append_object(&r.journal, r.id.pubkey, &r.sign, add,
		                                                sizeof(add), 1500u, NULL)
		                         == FZN_NODE_JOURNAL_OK
		              && fzn_node_journal_append_object(&b.journal, b.id.pubkey, &b.sign, rev,
		                                                sizeof(rev), 1500u, NULL)
		                         == FZN_NODE_JOURNAL_OK,
		      "fixture: M, and R's add and B's revocation in their journals");
		apply_to(&m_ap, &m_revs, r.id.pubkey, cap);
		m_ap.roots = &m_roots;
		CHECK(carry(&b, &m, &m_ap, &t) && t.waiting == 1u && t.applied == 0u
		              && !d_revoked(&m_revs, &r, &n, &d, cap),
		      "M took B's revocation before it knew B was a root");
		CHECK(carry(&r, &m, &m_ap, &t) && t.applied == 2u && t.waiting == 0u
		              && d_revoked(&m_revs, &r, &n, &d, cap),
		      "M, carrying R's add of B, did not count B's revocation");
		CHECK(fzn_node_journal_append_object(&r.journal, r.id.pubkey, &r.sign, rem, sizeof(rem),
		                                     1600u, NULL) == FZN_NODE_JOURNAL_OK
		              && carry(&r, &m, &m_ap, &t) && t.applied == 1u
		              && !d_revoked(&m_revs, &r, &n, &d, cap),
		      "M did not judge B's revocation as N does once R's removal arrived");
	}
}

/* Every root record `from`'s journal holds, carried into `into_node` and
 * applied to `into`, as the daemon's round does since sec 505. The pull err,
 * and the objects applied into `*learned`. */
static int roots_sync(struct node *from, fzn_node_roots_t *into, struct node *into_node,
                      size_t *learned)
{
	static fzn_node_apply_t ap;
	static fzn_revocation_t scratch_e[8];
	static fzn_revocation_store_t scratch;
	static const fzn_cap_id_t no_cap = { { 0 } };
	fzn_node_apply_tally_t t;

	*learned = 0;
	if (fzn_revocation_store_init(&scratch, scratch_e, 8) != FZN_CHAIN_OK)
		return -99;
	apply_to(&ap, into->revocations ? into->revocations : &scratch, from->id.pubkey, &no_cap);
	ap.roots = into;
	if (!carry(from, into_node, &ap, &t))
		return -99;
	*learned = t.applied;
	return FZN_NODE_PULL_OK;
}

/* A NODE ACTS AS A ROOT, sec 409. R, the genesis root, acts with its
 * identity. M makes a root key of its own, which is no root until R adds it;
 * once M has R's records, M acts as that key, and what M does is logged under
 * it. R then removes M's key at the cut after M's act, which keeps it, and
 * with no cut, which drops it. M's key reloads as the same key, a second key
 * is refused, and a root whose log has forked will not extend it. */
static size_t rows_in(struct node *n, fzn_persist_slot_t slot);
static int damaged_rows(struct node *n, fzn_persist_slot_t slot, int put);

static void test_a_node_acts_as_a_root(void)
{
	static struct node r, m, x;
	static fzn_node_roots_t r_roots, m_roots, again;
	static fzn_sign_monocypher_t m_root_signer, again_signer;
	fzn_sign_ops_t m_root_sign, again_sign;
	fzn_sign_seat_t m_root_seat, again_seat;
	const uint8_t *as = NULL;
	const fzn_sign_ops_t *as_sign = NULL;
	size_t learned = 0;

	CHECK(node_up(&r) && node_up(&m) && node_up(&x), "fixture: the nodes");
	fzn_sign_monocypher_init(&m_root_sign, &m_root_signer);
	fzn_sign_monocypher_seat_init(&m_root_seat, &m_root_signer);
	CHECK(roots_of(&r_roots, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && roots_of(&m_roots, r.id.pubkey, &m)
	                         == FZN_NODE_ROOTS_OK,
	      "fixture: the roots");
	CHECK(fzn_node_roots_acting(&r_roots, r.id.pubkey, &r.sign, &as, &as_sign)
	              && memcmp(as, r.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "the genesis node did not act as a root with its identity");

	/* M'S OWN ROOT KEY: made, not yet a root. */
	CHECK(fzn_node_roots_key_create(&m_roots, &m.ops, &rng_ops, &m_root_seat, &m_root_sign)
	              == FZN_NODE_ROOTS_OK
	              && memcmp(m_roots.key, m.id.pubkey, FZN_PUBKEY_LEN) != 0,
	      "M could not make a root key, or it is M's identity");
	CHECK(fzn_node_roots_key_create(&m_roots, &m.ops, &rng_ops, &m_root_seat, &m_root_sign)
	              == FZN_NODE_ROOTS_HELD,
	      "a second root key was made on one node");
	CHECK(!fzn_node_roots_acting(&m_roots, m.id.pubkey, &m.sign, &as, &as_sign),
	      "M acted as a root before any root added its key");
	CHECK(fzn_node_roots_change(&m_roots, &m.ops, m.id.pubkey, &m.sign, 0, x.id.pubkey, NULL)
	              == FZN_NODE_ROOTS_NOT_ROOT,
	      "a node that stands as no root changed the root set");

	/* R ADDS M's KEY; M carries R's journal and acts as that key. The
	 * journal carries the add itself, one object, where the root stream
	 * carried it beside its act log entry. */
	CHECK(fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, m_roots.key, NULL)
	              == FZN_NODE_ROOTS_OK
	              && received_of(&r, r.id.pubkey) == 1u,
	      "R could not add M's key, or did not log the add");
	CHECK(roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK
	              && learned == 1u
	              && fzn_node_roots_acting(&m_roots, m.id.pubkey, &m.sign, &as, &as_sign)
	              && memcmp(as, m_roots.key, FZN_PUBKEY_LEN) == 0,
	      "M did not act as its own root key once R had added it");

	/* M ADDS X, logged under M's key at seq 0. */
	CHECK(fzn_node_roots_change(&m_roots, &m.ops, m.id.pubkey, &m.sign, 0, x.id.pubkey, NULL)
	              == FZN_NODE_ROOTS_OK
	              && fzn_root_view_stands(&m_roots.view, x.id.pubkey),
	      "M, acting as a root, could not add X");
	{
		uint8_t cut[FZN_ROOT_ACT_ID_LEN];

		/* THE CUT IS THE ACT'S RECORD in the key's stream, sec 506: the
		 * first and only one M's key has signed. */
		CHECK(received_of(&m, m_roots.key) == 1u
		              && fzn_node_journal_head(&m.journal, m_roots.key, cut),
		      "M's act was not the first record of its key's stream");

		/* R REMOVES M's KEY AFTER THAT ACT, as seen from M: X stays. */
		CHECK(fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1, m_roots.key,
		                            cut) == FZN_NODE_ROOTS_OK,
		      "R could not remove M's key at a cut");
		CHECK(roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK
		              && !fzn_node_roots_acting(&m_roots, m.id.pubkey, &m.sign, &as, &as_sign)
		              && fzn_root_view_stands(&m_roots.view, x.id.pubkey),
		      "after its removal at a cut M still acted as a root, or X fell");

		/* AND WITH NO CUT: nothing M's key did stands, so X is no root. */
		CHECK(fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1, m_roots.key,
		                            NULL) == FZN_NODE_ROOTS_OK
		              && roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK
		              && !fzn_root_view_member(&m_roots.view, x.id.pubkey),
		      "under a removal with no cut, the root M's key added still stood");
	}

	/* M's KEY RELOADS AS THE SAME KEY. */
	fzn_sign_monocypher_init(&again_sign, &again_signer);
	fzn_sign_monocypher_seat_init(&again_seat, &again_signer);
	CHECK(roots_of(&again, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_key_load(&again, &m.ops, &again_seat, &again_sign)
	                         == FZN_NODE_ROOTS_OK
	              && again.key_held && memcmp(again.key, m_roots.key, FZN_PUBKEY_LEN) == 0,
	      "M's root key did not reload as the same key");

	/* A FORKED STREAM IS NOT EXTENDED: a second record at the head of R's
	 * stream, signed with R's key and offered to R's journal, and R's next
	 * act is refused. */
	{
		uint8_t subject[FZN_SUBJECT_LEN], body[2] = { 1u, 0x80u };
		uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
		uint64_t at = received_of(&r, r.id.pubkey);
		size_t len = 0;

		memset(subject, 0x77, sizeof(subject));
		CHECK(at > 0u
		              && fzn_record_sign(r.id.pubkey, subject, FZN_NODE_JOURNAL_STREAM, 0x80u, at,
		                                 subject, 1800u, body, sizeof(body), &r.sign, buf,
		                                 sizeof(buf), &len) == FZN_RECORD_OK
		              && hash_ops.hash(hash_ops.ctx, id, sizeof(id), buf, len)
		              && fzn_journal_admit_chained(&r.journal.journal, r.id.pubkey,
		                                           FZN_NODE_JOURNAL_STREAM, at, subject, id)
		                         == FZN_JOURNAL_ERR_FORK
		              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0,
		                                       x.id.pubkey, NULL) == FZN_NODE_ROOTS_FORKED,
		      "a root whose stream had forked extended it");
	}

	/* REMOVED, M STILL ANSWERS (sec 1829): R removed M's key, and M removes
	 * R's -- removals win, so both fall -- where M once was refused as no
	 * standing root and the first to remove kept the estate. An add it may
	 * not sign. */
	CHECK(!fzn_root_view_stands(&m_roots.view, m_roots.key)
	              && fzn_node_roots_change(&m_roots, &m.ops, m.id.pubkey, &m.sign, 1, r.id.pubkey, NULL)
	                         == FZN_NODE_ROOTS_OK
	              && !fzn_root_view_stands(&m_roots.view, r.id.pubkey),
	      "M, removed by R, could not remove R in turn");
	CHECK(fzn_node_roots_change(&m_roots, &m.ops, m.id.pubkey, &m.sign, 0, x.id.pubkey, NULL)
	              == FZN_NODE_ROOTS_NOT_ROOT,
	      "a removed root added a root");
	fzn_sign_monocypher_wipe(&m_root_signer);
	fzn_sign_monocypher_wipe(&again_signer);
}

/* ---- a device lost or stolen, marked by hand, sec 1831 ----------------- */

#ifdef FZN_FLOG_ON
static struct {
	int notes, infos, errors, criticals;
	char last[512];
} roots_said;

static int roots_capture(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	if (!m->subsystem || strcmp(m->subsystem, "node/roots") != 0)
		return 0;
	roots_said.notes += m->type == FLOG_NOTE;
	roots_said.infos += m->type == FLOG_INFO;
	roots_said.errors += m->type == FLOG_ERR;
	roots_said.criticals += m->type == FLOG_CRIT;
	(void)snprintf(roots_said.last, sizeof(roots_said.last), "%s", m->text ? m->text : "");
	return 0;
}
#define SAID(what) (roots_said.what)
#else
#define SAID(what) 1
#endif

/* THE ACT BEFORE THE ONE THAT PUT THIS HOST OUT IS LOST, sec 2178: the line goes under it, at one
 * that is here, as nothing would stand under a lost one. */
static void test_no_line_at_a_lost_act(void)
{
	static struct node r, m, x;
	static fzn_node_roots_t r_roots, m_roots;
	static fzn_sign_monocypher_t signer;
	fzn_sign_ops_t sign;
	fzn_sign_seat_t seat;
	uint8_t cut[FZN_ROOT_ACT_ID_LEN], second[FZN_RECORD_ID_LEN];
	size_t learned = 0, dropped = 9, removals = 9;

	fzn_sign_monocypher_init(&sign, &signer);
	fzn_sign_monocypher_seat_init(&seat, &signer);
	CHECK(node_up(&r) && node_up(&m) && node_up(&x) && roots_of(&r_roots, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && roots_of(&m_roots, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_key_create(&m_roots, &m.ops, &rng_ops, &seat, &sign) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, m_roots.key, NULL) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, x.id.pubkey, NULL) == FZN_NODE_ROOTS_OK
	              && fzn_node_journal_head(&r.journal, r.id.pubkey, second)
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1, x.id.pubkey, NULL) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1, m_roots.key, NULL) == FZN_NODE_ROOTS_OK,
	      "fixture: four acts of R's");
	r.journal.own = r.id.pubkey;
	r.journal.own_sign = &r.sign;
	CHECK(record_put(&r.records, r.id.pubkey, FZN_NODE_JOURNAL_STREAM, 3u, second, sizeof(second))
	              && fzn_node_journal_found_lost(&r.journal, FZN_NODE_JOURNAL_STREAM, 3u)
	              && roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK && learned == 3u,
	      "fixture: the third of them lost");
	CHECK(fzn_node_roots_lost_cut(&m_roots, r.id.pubkey, m.id.pubkey, 0u, cut, &dropped, &removals)
	              && memcmp(cut, second, sizeof(cut)) == 0 && dropped == 2u,
	      "a line is drawn at an act that is lost");
	r.journal.own = NULL;
}

/* R, the estate's genesis, adds M's root key and X, then is stolen: the thief
 * removes X and M. On M's host nothing signed brings M back. Marked by hand,
 * R falls here at the line before it removed M; M stands and acts again, and
 * the removal of X, made before it, is told as one still counted. With a time
 * from before everything none of R is kept. The mark outlives a restart, and
 * a mark that will not read stops the load. Found, all is as the records
 * say. */
static void test_a_stolen_root_marked_by_hand(void)
{
	static struct node r, m, x;
	static fzn_node_roots_t r_roots, m_roots, again;
	static fzn_sign_monocypher_t signer;
	fzn_sign_ops_t sign;
	fzn_sign_seat_t seat;
	const uint8_t *as = NULL;
	const fzn_sign_ops_t *as_sign = NULL;
	uint8_t cut[FZN_ROOT_ACT_ID_LEN], before[FZN_ROOT_ACT_ID_LEN], none[FZN_ROOT_ACT_ID_LEN] = { 0 };
	size_t learned = 0, dropped = 9, removals = 9, count = 0;
#ifdef FZN_FLOG_ON
	flog_t log;

	init_flog_t(&log);
	log.accepted_msg_type = FLOG_ACCEPT_ALL;
	log.output_func = roots_capture;
	memset(&roots_said, 0, sizeof(roots_said));
#endif
	CHECK(node_up(&r) && node_up(&m) && node_up(&x), "fixture: the nodes");
	fzn_sign_monocypher_init(&sign, &signer);
	fzn_sign_monocypher_seat_init(&seat, &signer);
	CHECK(roots_of(&r_roots, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && roots_of(&m_roots, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_key_create(&m_roots, &m.ops, &rng_ops, &seat, &sign) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, m_roots.key, NULL)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, x.id.pubkey, NULL)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1, x.id.pubkey, NULL)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_journal_head(&r.journal, r.id.pubkey, before)
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1, m_roots.key, NULL)
	                         == FZN_NODE_ROOTS_OK
	              && roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK && learned == 4u,
	      "fixture: the estate, and the thief's removals");
#ifdef FZN_FLOG_ON
	m_roots.log = &log;
#endif
	CHECK(!fzn_node_roots_acting(&m_roots, m.id.pubkey, &m.sign, &as, &as_sign)
	              && fzn_node_roots_change(&m_roots, &m.ops, m.id.pubkey, &m.sign, 0, x.id.pubkey, NULL)
	                         == FZN_NODE_ROOTS_NOT_ROOT
	              && SAID(infos) == 1,
	      "the control: M, removed by the thief, still acts, or its refusal was not said");

	CHECK(fzn_node_roots_lost_cut(&m_roots, r.id.pubkey, m.id.pubkey, 1u, cut, &dropped, &removals)
	              && memcmp(cut, none, sizeof(cut)) == 0 && dropped == 4u && removals == 0u,
	      "a time from before everything kept something of R's");
	CHECK(fzn_node_roots_lost_cut(&m_roots, r.id.pubkey, m.id.pubkey, 0u, cut, &dropped, &removals)
	              && memcmp(cut, before, sizeof(cut)) == 0 && dropped == 1u && removals == 1u,
	      "the line is not just before R removed this host, or the removal kept is not told");
	CHECK(fzn_node_roots_lost_cut(&m_roots, x.id.pubkey, m.id.pubkey, 0u, cut, &dropped, &removals)
	              && memcmp(cut, none, sizeof(cut)) == 0 && dropped == 0u,
	      "a key that signed nothing has a line");

	m.store.refuse_saves = 1;
	CHECK(fzn_node_roots_lost(&m_roots, &m.ops, r.id.pubkey, before, 1u) == FZN_NODE_ROOTS_NOT_SAVED
	              && fzn_root_view_stands(&m_roots.view, r.id.pubkey) && SAID(errors) == 1,
	      "a mark that could not be saved bound until a restart, or was not said");
	m.store.refuse_saves = 0;
	CHECK(fzn_node_roots_lost(&m_roots, &m.ops, m_roots.key, before, 1u) == FZN_NODE_ROOTS_REFUSED,
	      "a host marked its own root key lost");
	CHECK(fzn_node_roots_lost(&m_roots, &m.ops, r.id.pubkey, before, 7u) == FZN_NODE_ROOTS_OK
	              && !fzn_root_view_stands(&m_roots.view, r.id.pubkey)
	              && !fzn_root_view_stands(&m_roots.view, x.id.pubkey)
	              && fzn_node_roots_acting(&m_roots, m.id.pubkey, &m.sign, &as, &as_sign)
	              && memcmp(as, m_roots.key, FZN_PUBKEY_LEN) == 0 && SAID(notes) == 1,
	      "R marked lost at the line before it removed M, M does not act again");
	/* AND IS A ROOT IN EARNEST: it brings X back by its own word. */
	CHECK(fzn_node_roots_change(&m_roots, &m.ops, m.id.pubkey, &m.sign, 0, x.id.pubkey, NULL)
	              == FZN_NODE_ROOTS_OK,
	      "M, standing again, could not sign");

	/* A RESTART. */
	CHECK(roots_of(&again, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_load(&again, &m.ops, &count) == FZN_NODE_ROOTS_OK && again.hands_used == 1u
	              && again.hands_at_us[0] == 7u && fzn_root_view_stands(&again.view, m_roots.key)
	              && !fzn_root_view_stands(&again.view, r.id.pubkey),
	      "the mark did not outlive a restart");
	fzn_node_roots_drop(&again);
	CHECK(roots_of(&again, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
	              && m.ops.save(m.ops.ctx, FZN_PERSIST_LOST, x.id.pubkey, none, 3u),
	      "fixture: a mark cut short");
#ifdef FZN_FLOG_ON
	again.log = &log;
#endif
	CHECK(fzn_node_roots_load(&again, &m.ops, &count) == FZN_NODE_ROOTS_STORE && SAID(criticals) == 1,
	      "a mark that does not read was passed over, or not said");
	fzn_node_roots_drop(&again);

	/* FOUND, at its owner's friend. */
	m.ops.remove = mem_remove;
	CHECK(fzn_node_roots_found(&m_roots, &m.ops, r.id.pubkey) == FZN_NODE_ROOTS_OK
	              && fzn_root_view_stands(&m_roots.view, r.id.pubkey)
	              && !fzn_node_roots_acting(&m_roots, m.id.pubkey, &m.sign, &as, &as_sign)
	              && rows_in(&m, FZN_PERSIST_LOST) == 1u,
	      "found, R is not judged by the records again");
	CHECK(fzn_node_roots_found(&m_roots, &m.ops, r.id.pubkey) == FZN_NODE_ROOTS_REFUSED,
	      "a key not marked was found twice");
	fzn_node_roots_drop(&m_roots);
	fzn_sign_monocypher_wipe(&signer);
}

/* ---- a card that proves its root, sec 410 ----------------------------- */

/* One row in `slot` that will not read, put there before every other, so that a
 * walk meets it first, or, for `put` 0, taken out again. sec 2440. */
static int damaged_rows(struct node *n, fzn_persist_slot_t slot, int put)
{
	static struct mem_entry held;
	uint8_t key[FZN_PUBKEY_LEN];
	struct mem_entry *x;
	size_t i;

	memset(key, 0x11, sizeof(key));
	if (!put)
		return mem_remove(&n->store, slot, key);
	if (!mem_save(&n->store, slot, key, (const uint8_t *)"cut short", 9u) || !(x = find(&n->store, slot, key, 0)))
		return 0;
	for (i = 0; &n->store.e[i] < x; i++)
		if (n->store.e[i].used && n->store.e[i].slot == slot) {
			held = n->store.e[i];
			n->store.e[i] = *x;
			*x = held;
			break;
		}
	return 1;
}

static size_t rows_in(struct node *n, fzn_persist_slot_t slot)
{
	uint8_t subjects[8 * FZN_PUBKEY_LEN];
	size_t count = 0;

	return mem_list(&n->store, slot, subjects, 8, &count) ? count : (size_t)-1;
}

/* K is a root because the genesis R added it; K pairs D. The card names R --
 * the root D pins -- and carries R's add of K, and D accepts the chain from K
 * on that proof alone, saving the add BEFORE the pairing so its roots load
 * with K a member. The control is the same card with no proof: a chain from
 * a key R never added, refused, and nothing saved. */
static void test_a_card_proves_its_root(const fzn_cap_id_t *cap)
{
	static struct node r, k, d, e;
	static fzn_node_roots_t roots;
	uint8_t add[FZN_ROOT_ADD_LEN], hop[FZN_HOP_LEN], card[FZN_PROVISION_MAX_LEN];
	size_t card_len = 0, count = 0;
	fzn_node_pairing_t pairing;

	CHECK(node_up(&r) && node_up(&k) && node_up(&d) && node_up(&e), "fixture: the nodes");
	CHECK(fzn_root_add_issue(r.id.pubkey, k.id.pubkey, &r.sign, add) == FZN_ROOT_LOG_OK
	              && fzn_chain_mint(k.id.pubkey, d.id.pubkey, cap, 1000u, 0u, 0, &k.sign, hop)
	                         == FZN_CHAIN_OK,
	      "fixture: R's add of K, and K's hop to D");

	/* THE CONTROL FIRST: no proof, so the chain starts at a stranger to R. */
	CHECK(fzn_provision_pack(r.id.pubkey, (const uint8_t (*)[FZN_HOP_LEN])hop, 1u, NULL, 0,
	                         k.id.prekey_record, 0u, &k.sign, card, sizeof(card), &card_len)
	              == FZN_PROVISION_OK,
	      "fixture: the card without a proof");
	CHECK(fzn_node_pairing_accept(&e.id, card, card_len, 1300u, &e.ops, &pairing)
	              == FZN_NODE_PAIR_REFUSED
	              && rows_in(&e, FZN_PERSIST_ROOT_CHANGE) == 0u
	              && rows_in(&e, FZN_PERSIST_PAIRED_NODE) == 0u,
	      "the control: a chain from a key R never added was paired, or left a row");

	CHECK(fzn_provision_pack(r.id.pubkey, (const uint8_t (*)[FZN_HOP_LEN])hop, 1u,
	                         (const uint8_t (*)[FZN_PROVISION_PROOF_ITEM_LEN])add, 1u,
	                         k.id.prekey_record, 0u, &k.sign, card, sizeof(card), &card_len)
	              == FZN_PROVISION_OK
	              && card_len == FZN_PROVISION_LEN(1, 1),
	      "fixture: the card with R's add of K");
	CHECK(fzn_node_pairing_accept(&d.id, card, card_len, 1300u, &d.ops, &pairing)
	              == FZN_NODE_PAIR_OK
	              && memcmp(pairing.node, k.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "D refused a chain from K with the proof that K is R's root");
	CHECK(rows_in(&d, FZN_PERSIST_ROOT_CHANGE) == 1u,
	      "D did not save the root-add the card proved its root with");
	CHECK(roots_of(&roots, r.id.pubkey, &d) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_load(&roots, &d.ops, &count) == FZN_NODE_ROOTS_OK
	              && count == 1u && roots.ops.member(roots.ops.ctx, k.id.pubkey),
	      "D's roots, loaded again, do not make K a root of R's estate");
}

/* ---- pairing through a root key, sec 411 ------------------------------- */

/* `by` adds `key` as a root, learned into `into` and saved in `store`. */
static int add_as(struct node *by, const uint8_t key[FZN_PUBKEY_LEN], fzn_node_roots_t *into,
                  struct node *store)
{
	uint8_t add[FZN_ROOT_ADD_LEN];

	return fzn_root_add_issue(by->id.pubkey, key, &by->sign, add) == FZN_ROOT_LOG_OK
	       && fzn_node_roots_learn(into, &store->ops, add, sizeof(add)) == FZN_NODE_ROOTS_OK;
}

static size_t grants_by(struct node *n, const uint8_t key[FZN_PUBKEY_LEN])
{
	return kinds_of(n, key, (uint32_t)FZN_OBJECT_HOP);
}

/* M holds a root key K and has joined nothing. R, the genesis, adds Y and X;
 * X adds K. M pairs D through K: the card carries K's grant to M, M's to D,
 * and the adds R-X and X-K -- found past the dead end at Y, and not through
 * Q, whose add of K fell when R removed it -- and D, pinning
 * R, accepts it. K's grant is one act however often it is made, and a
 * revocation store with M's roots attached verifies D's chain where the
 * genesis pin alone refuses it. Before K stands there is no grant, and a key
 * four adds from the genesis has no proof a card can carry. */
static void test_a_node_pairs_through_its_root_key(const fzn_cap_id_t *cap)
{
	static struct node r, m, d, x, y, q, a, b, c;
	static fzn_node_roots_t r_roots, m_roots, deep;
	static fzn_sign_monocypher_t k_signer;
	static fzn_revocation_t entries[4];
	static fzn_node_peer_t peers[2];
	fzn_sign_ops_t k_sign;
	fzn_sign_seat_t k_seat;
	fzn_revocation_store_t revs;
	fzn_prekey_record_t d_rec;
	fzn_node_pairing_t d_pairing;
	fzn_node_authority_t through = { 0 };
	fzn_chain_hop_t views[2];
	fzn_chain_t verdict;
	uint8_t hop[FZN_HOP_LEN], again[FZN_HOP_LEN];
	uint8_t proof[FZN_PROVISION_PROOF_MAX][FZN_PROVISION_PROOF_ITEM_LEN];
	uint8_t card[FZN_PROVISION_MAX_LEN];
	size_t card_len = 0, learned = 0, loaded = 0, used;

	CHECK(node_up(&r) && node_up(&m) && node_up(&d) && node_up(&x) && node_up(&y)
	              && node_up(&q) && node_up(&a) && node_up(&b) && node_up(&c)
	              && fzn_prekey_open(d.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &d_rec)
	                         == FZN_PREKEY_OK,
	      "fixture: the nodes");
	fzn_sign_monocypher_init(&k_sign, &k_signer);
	fzn_sign_monocypher_seat_init(&k_seat, &k_signer);
	CHECK(roots_of(&r_roots, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && roots_of(&m_roots, r.id.pubkey, &m)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_key_create(&m_roots, &m.ops, &rng_ops, &k_seat, &k_sign)
	                         == FZN_NODE_ROOTS_OK,
	      "fixture: R's and M's roots, and M's key K");

	/* BEFORE K STANDS: no grant, and nothing logged. */
	CHECK(fzn_node_roots_self_grant(&m_roots, &m.ops, m.id.pubkey, cap, hop, proof, &through)
	              == FZN_NODE_ROOTS_NOT_ROOT
	              && journal_total(&m) == 0u,
	      "M granted as a root key no root had added");

	/* R ADDS Y, A DEAD END, AND Q, AND REMOVES Q WITH NOTHING KEPT; Q'S ADD OF
	 * K THEREFORE DOES NOT COUNT, and a proof through it would rest on a
	 * removed root. R ADDS X; X ADDS K. */
	CHECK(fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, y.id.pubkey, NULL)
	              == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0,
	                                       q.id.pubkey, NULL) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1,
	                                       q.id.pubkey, NULL) == FZN_NODE_ROOTS_OK
	              && roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK
	              && add_as(&q, m_roots.key, &m_roots, &m)
	              && !fzn_root_view_stands(&m_roots.view, m_roots.key),
	      "fixture: K added only by a removed root, and not standing");
	CHECK(fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, x.id.pubkey, NULL)
	              == FZN_NODE_ROOTS_OK
	              && roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK
	              && add_as(&x, m_roots.key, &m_roots, &m)
	              && fzn_root_view_stands(&m_roots.view, m_roots.key),
	      "fixture: K standing through R's add of X and X's add of K");

	CHECK(fzn_node_roots_self_grant(&m_roots, &m.ops, m.id.pubkey, cap, hop, proof, &through)
	              == FZN_NODE_ROOTS_OK
	              && through.hop_count == 1u && through.proof_count == 2u
	              && memcmp(proof[0] + FZN_ROOT_SET_OFF_SUBJECT, x.id.pubkey, FZN_PUBKEY_LEN) == 0
	              && memcmp(proof[1] + FZN_ROOT_SET_OFF_SUBJECT, m_roots.key, FZN_PUBKEY_LEN)
	                         == 0,
	      "M's grant through K did not carry the proof R-X, X-K");
	CHECK(grants_by(&m, m_roots.key) == 1u, "K's grant to M was not logged once");
	used = (size_t)journal_total(&m);
	CHECK(fzn_node_roots_self_grant(&m_roots, &m.ops, m.id.pubkey, cap, again, proof, &through)
	              == FZN_NODE_ROOTS_OK
	              && memcmp(hop, again, FZN_HOP_LEN) == 0 && journal_total(&m) == used,
	      "a second grant under one capability was another hop, or logged again");

	/* M PAIRS D THROUGH K, and D, pinning R, accepts. */
	CHECK(fzn_node_pair(&m.id, r.id.pubkey, cap, &through, 0, &m.ops, d_rec, 1200u,
	                    1200u + 86400u, card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && card_len == FZN_PROVISION_LEN(2, 2),
	      "M could not pair D through its root key");
	CHECK(fzn_node_pairing_accept(&d.id, card, card_len, 1300u, &d.ops, &d_pairing)
	              == FZN_NODE_PAIR_OK
	              && memcmp(d_pairing.node, m.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "D, pinning R, refused the card M made through K");

	/* M VERIFIES D'S CHAIN with its roots, and not without them. */
	CHECK(fzn_node_peers_load(&m.ops, peers, 2, &loaded) == FZN_PERSIST_OK && loaded == 1u
	              && peers[0].hop_count == 2u
	              && fzn_hop_open(peers[0].hop_bytes[0], FZN_HOP_LEN, &views[0]) == FZN_CHAIN_OK
	              && fzn_hop_open(peers[0].hop_bytes[1], FZN_HOP_LEN, &views[1]) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&revs, entries, 4) == FZN_CHAIN_OK
	              && fzn_node_roots_attach(&m_roots, &revs) == FZN_NODE_ROOTS_OK,
	      "fixture: M's peer and a store with M's roots");
	CHECK(fzn_chain_verify(views, 2, r.id.pubkey, cap, 1400u, &m.sign, &revs, NULL, &verdict)
	              == FZN_CHAIN_OK
	              && memcmp(verdict.grantee, d.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "M's own roots do not verify the chain it paired D with");
	CHECK(fzn_chain_verify(views, 2, r.id.pubkey, cap, 1400u, &m.sign, NULL, NULL, &verdict)
	              == FZN_CHAIN_ERR_WRONG_ROOT,
	      "the control: the genesis pin alone took a chain from K");

	/* TOO DEEP FOR A CARD: R-A, A-B, B-C, C-K is four adds. */
	CHECK(roots_of(&deep, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_key_load(&deep, &m.ops, &k_seat, &k_sign) == FZN_NODE_ROOTS_OK
	              && add_as(&r, a.id.pubkey, &deep, &a) && add_as(&a, b.id.pubkey, &deep, &a)
	              && add_as(&b, c.id.pubkey, &deep, &a) && add_as(&c, deep.key, &deep, &a)
	              && fzn_root_view_stands(&deep.view, deep.key),
	      "fixture: K four adds from R");
	CHECK(fzn_node_roots_self_grant(&deep, &a.ops, m.id.pubkey, cap, hop, proof, &through)
	              == FZN_NODE_ROOTS_NO_PROOF,
	      "a root key four adds from the genesis was given a proof");
}

/* ---- confirmations travel with the votes, sec 415 --------------------- */

/* Two confirmations in two journals: R's, as a root, and A's, under A's
 * admin chain R -> A, whose grant is R's act. T carries both journals into a
 * store with an admin capability and a confirmation table: both admit and
 * are saved in slot 15, and a fresh store re-admits both from T's rows. U,
 * whose store keeps no table, refuses both and saves nothing. Since sec 505
 * the journal carries them, where S's vote stream did. */
static void test_confirmations_travel(void)
{
	static struct node r, a, b, s, t, u;
	static fzn_revocation_t e1[4], e2[4], e3[4];
	static fzn_revocation_admin_t ad1[4], ad2[4];
	static fzn_revocation_confirm_t c1[4], c2[4];
	fzn_revocation_store_t into, fresh, plain;
	static fzn_node_apply_t t_ap, u_ap;
	fzn_node_apply_tally_t tally;
	fzn_node_authority_t a_chain = { 0 };
	fzn_cap_id_t adm, member;
	uint8_t hop_a[FZN_HOP_LEN], hop_b[FZN_HOP_LEN], grant[FZN_REVOCATION_ID_LEN];
	uint8_t by_root[FZN_ADMIN_CONFIRM_LEN], by_a[FZN_ADMIN_CONFIRM_LEN];
	size_t count = 0;

	memset(&adm, 0xad, sizeof(adm));
	memset(&member, 0x3e, sizeof(member));
	CHECK(node_up(&r) && node_up(&a) && node_up(&b) && node_up(&s) && node_up(&t)
	              && node_up(&u),
	      "fixture: the nodes");
	CHECK(fzn_chain_mint(r.id.pubkey, a.id.pubkey, &adm, 1000u, FZN_NO_EXPIRY, 0, &r.sign,
	                     hop_a) == FZN_CHAIN_OK
	              && fzn_chain_mint(r.id.pubkey, b.id.pubkey, &adm, 1000u, FZN_NO_EXPIRY, 1,
	                                &r.sign, hop_b) == FZN_CHAIN_OK
	              && hash_ops.hash(hash_ops.ctx, grant, sizeof(grant), hop_b, FZN_HOP_LEN)
	              && fzn_admin_confirm_issue(r.id.pubkey, grant, &r.sign, by_root)
	                         == FZN_CHAIN_OK
	              && fzn_admin_confirm_issue(a.id.pubkey, grant, &a.sign, by_a) == FZN_CHAIN_OK,
	      "fixture: the admin hops and the two confirmations");
	a_chain.hops = (const uint8_t (*)[FZN_HOP_LEN])hop_a;
	a_chain.hop_count = 1u;
	CHECK(fzn_node_confirm_save(&s.ops, &hash_ops, by_root, NULL) == FZN_NODE_REVOKE_OK
	              && fzn_node_confirm_save(&s.ops, &hash_ops, by_a, &a_chain)
	                         == FZN_NODE_REVOKE_OK
	              && rows_in(&s, FZN_PERSIST_ADMIN_CONFIRM) == 2u,
	      "S did not keep its two confirmations in slot 15");
	CHECK(fzn_node_journal_append_object(&r.journal, r.id.pubkey, &r.sign, hop_a, FZN_HOP_LEN,
	                                     1000u, NULL) == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_append_object(&r.journal, r.id.pubkey, &r.sign, by_root,
	                                                sizeof(by_root), 1000u, NULL)
	                         == FZN_NODE_JOURNAL_OK
	              && fzn_node_journal_append_object(&a.journal, a.id.pubkey, &a.sign, by_a,
	                                                sizeof(by_a), 1000u, NULL)
	                         == FZN_NODE_JOURNAL_OK,
	      "fixture: R's grant of A and confirmation, and A's, in their journals");

	CHECK(fzn_revocation_store_init(&into, e1, 4) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&into, 2u, &adm, ad1, 4u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_confirmations(&into, c1, 4u, &hash_ops)
	                         == FZN_CHAIN_OK,
	      "fixture: T's store with both tables");
	apply_to(&t_ap, &into, r.id.pubkey, &member);
	t_ap.admin_capability = &adm;
	CHECK(carry(&a, &t, &t_ap, &tally) && tally.waiting == 1u
	              && carry(&r, &t, &t_ap, &tally) && tally.applied == 2u
	              && tally.refused == 0u && tally.waiting == 0u && into.confirms_used == 2u
	              && into.admins_used == 1u,
	      "T did not learn both confirmations, or did not take A as an admin from its chain");
	CHECK(rows_in(&t, FZN_PERSIST_ADMIN_CONFIRM) == 2u,
	      "T did not save the confirmations it learned");
	CHECK(fzn_revocation_store_init(&fresh, e2, 4) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&fresh, 2u, &adm, ad2, 4u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_confirmations(&fresh, c2, 4u, &hash_ops)
	                         == FZN_CHAIN_OK
	              && fzn_node_revocations_load(&t.ops, &fresh, r.id.pubkey, NULL, NULL, &t.sign,
	                                           &hash_ops, &count) == FZN_PERSIST_OK
	              && count == 2u && fresh.confirms_used == 2u,
	      "T's confirmations were not admitted again at start");

	/* A STORE WITH NO TABLE: counted and skipped, nothing saved. */
	CHECK(fzn_revocation_store_init(&plain, e3, 4) == FZN_CHAIN_OK
	              && (apply_to(&u_ap, &plain, r.id.pubkey, &member),
	                  u_ap.admin_capability = &adm, carry(&r, &u, &u_ap, &tally))
	              && carry(&a, &u, &u_ap, &tally)
	              && tally.applied == 0u && tally.refused == 1u
	              && rows_in(&u, FZN_PERSIST_ADMIN_CONFIRM) == 0u
	              && plain.confirms_used == 0u
	              && rows_in(&u, FZN_PERSIST_ADMIN_CONFIRM) == 0u,
	      "a store keeping no confirmation table took or saved a confirmation");
}

/* ---- admins at the node, sec 416 ------------------------------------- */

/* A store at k = 2 with the admin capability, both tables and `roots`. */
static int admin_store(fzn_revocation_store_t *revs, fzn_revocation_t *entries,
                       fzn_revocation_admin_t *admins, fzn_revocation_confirm_t *confirms,
                       const fzn_cap_id_t *adm, fzn_node_roots_t *roots)
{
	return fzn_revocation_store_init(revs, entries, 8) == FZN_CHAIN_OK
	       && fzn_revocation_store_set_quorum(revs, 2u, adm, admins, 8u) == FZN_CHAIN_OK
	       && fzn_revocation_store_set_confirmations(revs, confirms, 8u, &hash_ops)
	                  == FZN_CHAIN_OK
	       && (!roots || fzn_node_roots_attach(roots, revs) == FZN_NODE_ROOTS_OK);
}

/* R, the genesis, grants admin to A and to C, logging both; each installs its
 * chain, and B cannot install A's. A grants B through its own chain: two hops.
 * C confirms A's grant of B, and R confirms it as a root, logged; a node that
 * is neither is refused. B votes on its admin chain: the vote stream carries
 * that chain, a puller learns B as an admin from it, and a restart re-admits
 * B's vote on it. */
static void test_admins_at_the_node(const fzn_cap_id_t *cap)
{
	static struct node r, a, b, c, d, t;
	static fzn_node_roots_t r_roots, a_roots, b_roots, c_roots;
	static fzn_node_apply_t t_ap;
	static fzn_revocation_t e[6][8];
	static fzn_revocation_admin_t ad[6][8];
	static fzn_revocation_confirm_t cf[6][8];
	static fzn_node_admin_chain_t a_chain, b_chain, c_chain, back;
	static uint8_t chain[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN], b_hops[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	fzn_revocation_store_t r_revs, a_revs, b_revs, c_revs, t_revs, fresh;
	fzn_node_apply_tally_t tally;
	fzn_cap_id_t adm;
	size_t n = 0, logged, count = 0;

	memset(&adm, 0xad, sizeof(adm));
	CHECK(node_up(&r) && node_up(&a) && node_up(&b) && node_up(&c) && node_up(&d) && node_up(&t)
	              && roots_of(&r_roots, r.id.pubkey, &r)
	                         == FZN_NODE_ROOTS_OK
	              && admin_store(&r_revs, e[0], ad[0], cf[0], &adm, &r_roots)
	              && admin_store(&a_revs, e[1], ad[1], cf[1], &adm, NULL)
	              && admin_store(&b_revs, e[2], ad[2], cf[2], &adm, NULL)
	              && admin_store(&c_revs, e[3], ad[3], cf[3], &adm, NULL)
	              && admin_store(&t_revs, e[4], ad[4], cf[4], &adm, NULL),
	      "fixture: the nodes and their stores");

	/* R GRANTS A, as a root, logged. */
	CHECK(fzn_node_admin_grant(&r_roots, &r.ops, &r.id, NULL, &adm, a.id.pubkey, 1000u, chain,
	                           &n) == FZN_NODE_REVOKE_OK
	              && n == 1u && received_of(&r, r.id.pubkey) == 1u
	              && grants_by(&r, r.id.pubkey) == 1u,
	      "R did not grant A admin as one logged hop");
	CHECK(fzn_node_admin_chain_set(&b.ops, &b_revs, &b.id, r.id.pubkey, &adm,
	                               (const uint8_t (*)[FZN_HOP_LEN])chain, n, 1100u, &back)
	              == FZN_NODE_REVOKE_NOT_ADMIN,
	      "the control: B installed a chain that names A");
	CHECK(fzn_node_admin_chain_set(&a.ops, &a_revs, &a.id, r.id.pubkey, &adm,
	                               (const uint8_t (*)[FZN_HOP_LEN])chain, n, 1100u, &a_chain)
	              == FZN_NODE_REVOKE_OK
	              && fzn_node_admin_chain_load(&a.ops, &back) == 1 && back.hop_count == 1u
	              && memcmp(back.hops[0], chain[0], FZN_HOP_LEN) == 0,
	      "A could not install R's grant, or it did not load back");
	CHECK(fzn_node_admin_chain_load(&c.ops, &back) == 0 && !fzn_node_admin_chain_view(&back),
	      "a node with no admin chain loaded one");
	/* A CHAIN THAT ENDS UNDELEGABLE cannot be held: it could neither grant
	 * onward nor, by `fzn_node_revoke`'s rule, vote. */
	CHECK(fzn_chain_mint(r.id.pubkey, c.id.pubkey, &adm, 1000u, FZN_NO_EXPIRY, 0, &r.sign,
	                     chain[0]) == FZN_CHAIN_OK
	              && fzn_node_admin_chain_set(&c.ops, &c_revs, &c.id, r.id.pubkey, &adm,
	                                          (const uint8_t (*)[FZN_HOP_LEN])chain, 1u, 1100u,
	                                          &back) == FZN_NODE_REVOKE_NOT_ADMIN,
	      "an admin chain ending undelegable was installed");

	/* R GRANTS C; C installs. A GRANTS B: A's chain and a hop more. */
	CHECK(fzn_node_admin_grant(&r_roots, &r.ops, &r.id, NULL, &adm, c.id.pubkey, 1000u, chain,
	                           &n) == FZN_NODE_REVOKE_OK
	              && fzn_node_admin_chain_set(&c.ops, &c_revs, &c.id, r.id.pubkey, &adm,
	                                          (const uint8_t (*)[FZN_HOP_LEN])chain, n, 1100u,
	                                          &c_chain) == FZN_NODE_REVOKE_OK,
	      "fixture: C, R's admin");
	/* AND LOGGED UNDER A, an admin and no root, sec 497: a grant before
	 * A's line keeps B an admin after A is revoked. */
	CHECK(roots_of(&a_roots, r.id.pubkey, &a) == FZN_NODE_ROOTS_OK
	              && roots_of(&c_roots, r.id.pubkey, &c)
	                         == FZN_NODE_ROOTS_OK,
	      "fixture: A's and C's logs");
	CHECK(fzn_node_admin_grant(&a_roots, &a.ops, &a.id, &a_chain, &adm, b.id.pubkey, 1200u, b_hops,
	                           &n) == FZN_NODE_REVOKE_OK
	              && n == 2u && memcmp(b_hops[0], a_chain.hops[0], FZN_HOP_LEN) == 0
	              && journal_total(&a) == 1u && received_of(&a, a.id.pubkey) == 1u
	              && fzn_node_admin_chain_set(&b.ops, &b_revs, &b.id, r.id.pubkey, &adm,
	                                          (const uint8_t (*)[FZN_HOP_LEN])b_hops, n, 1300u,
	                                          &b_chain) == FZN_NODE_REVOKE_OK,
	      "A's grant to B was not A's chain and a hop, or B could not install it");
	CHECK(fzn_node_admin_grant(NULL, &d.ops, &d.id, NULL, &adm, b.id.pubkey, 1200u, chain, &n)
	              == FZN_NODE_REVOKE_NOT_ROOT,
	      "a node neither root nor admin granted admin");

	/* CONFIRMATIONS: C as an admin, R as a root and logged, D not at all. */
	CHECK(fzn_node_admin_confirm(&c_roots, &c.ops, &c.id, &c_chain, r.id.pubkey, b_hops[1],
	                             &c_revs) == FZN_NODE_REVOKE_OK
	              && c_revs.confirms_used == 1u && rows_in(&c, FZN_PERSIST_ADMIN_CONFIRM) == 1u
	              && journal_total(&c) == 1u && received_of(&c, c.id.pubkey) == 1u,
	      "C's confirmation of A's grant was not admitted, saved and logged under C");
	logged = (size_t)received_of(&r, r.id.pubkey);
	CHECK(fzn_node_admin_confirm(&r_roots, &r.ops, &r.id, NULL, r.id.pubkey, b_hops[1], &r_revs)
	              == FZN_NODE_REVOKE_OK
	              && r_revs.confirms_used == 1u && received_of(&r, r.id.pubkey) == logged + 1u,
	      "R's confirmation was not admitted, or not logged as its act");
	CHECK(fzn_node_admin_confirm(NULL, &d.ops, &d.id, NULL, r.id.pubkey, b_hops[1], &c_revs)
	              == FZN_NODE_REVOKE_NOT_ROOT,
	      "a node neither root nor admin confirmed");

	/* B VOTES ON ITS ADMIN CHAIN, and the chain reloads with it. T carries
	 * B's journal, which holds the vote, and rebuilds B's chain from the two
	 * grants in R's and A's: the vote waits until they are applied. */
	CHECK(roots_of(&b_roots, r.id.pubkey, &b) == FZN_NODE_ROOTS_OK
	              && fzn_node_revoke(&b_roots, &b.id, r.id.pubkey,
	                                 fzn_node_admin_chain_view(&b_chain), cap, d.id.pubkey, 1400u,
	                                 &b_revs, &b.ops) == FZN_NODE_REVOKE_OK
	              && b_revs.admins_used == 1u,
	      "B could not vote on its admin chain, or was not taken as an admin");
	apply_to(&t_ap, &t_revs, r.id.pubkey, cap);
	t_ap.admin_capability = &adm;
	CHECK(carry(&b, &t, &t_ap, &tally) && tally.waiting == 1u && tally.applied == 0u,
	      "B's vote was taken before any grant gave B a chain");
	CHECK(carry(&r, &t, &t_ap, &tally) && carry(&a, &t, &t_ap, &tally) && tally.waiting == 0u
	              && t_revs.admins_used == 1u && t_revs.used == 1u,
	      "B's vote did not travel on its admin chain, rebuilt from R's and A's grants");
	CHECK(admin_store(&fresh, e[5], ad[5], cf[5], &adm, NULL)
	              && fzn_node_revocations_load(&b.ops, &fresh, r.id.pubkey, NULL,
	                                           fzn_node_admin_chain_view(&b_chain), &b.sign,
	                                           &hash_ops, &count) == FZN_PERSIST_OK
	              && count == 1u && fresh.admins_used == 1u,
	      "B's vote was not admitted again on its admin chain at start");

	/* AN ADMIN PAST THE ADMINS' TABLE, sec 704: U keeps room for one. C's
	 * vote, after B's took the place, is refused and counted, and the round
	 * goes on -- where it waited on room that never came, and held every
	 * later record of C's stream with it. */
	{
		static struct node u;
		static fzn_node_apply_t u_ap;
		static fzn_revocation_t u_e[8];
		static fzn_revocation_admin_t u_ad[1];
		static fzn_revocation_confirm_t u_cf[8];
		static fzn_revocation_store_t u_revs;

		CHECK(node_up(&u) && fzn_revocation_store_init(&u_revs, u_e, 8) == FZN_CHAIN_OK
		              && fzn_revocation_store_set_quorum(&u_revs, 2u, &adm, u_ad, 1u)
		                         == FZN_CHAIN_OK
		              && fzn_revocation_store_set_confirmations(&u_revs, u_cf, 8u, &hash_ops)
		                         == FZN_CHAIN_OK
		              && fzn_node_revoke(&c_roots, &c.id, r.id.pubkey,
		                                 fzn_node_admin_chain_view(&c_chain), cap, d.id.pubkey,
		                                 1500u, &c_revs, &c.ops)
		                         == FZN_NODE_REVOKE_OK,
		      "fixture: U with room for one admin, and C's vote");
		apply_to(&u_ap, &u_revs, r.id.pubkey, cap);
		u_ap.admin_capability = &adm;
		CHECK(carry(&r, &u, &u_ap, &tally) && carry(&a, &u, &u_ap, &tally)
		              && carry(&b, &u, &u_ap, &tally) && u_revs.admins_used == 1u,
		      "fixture: B's vote takes U's one admin place");
		CHECK(carry(&c, &u, &u_ap, &tally) && tally.refused >= 1u && u_revs.admins_used == 1u,
		      "C's vote past the admins' table held the round, or was taken");

		/* AND AT START: T holds both admins' votes, and a store with room
		 * for one starts with one rather than refusing to start. */
		{
			static fzn_revocation_t one_e[8];
			static fzn_revocation_admin_t one_ad[1];
			static fzn_revocation_confirm_t one_cf[8];
			static fzn_revocation_store_t one;

			CHECK(carry(&c, &t, &t_ap, &tally) && t_revs.admins_used == 2u
			              && fzn_revocation_store_init(&one, one_e, 8) == FZN_CHAIN_OK
			              && fzn_revocation_store_set_quorum(&one, 2u, &adm, one_ad, 1u)
			                         == FZN_CHAIN_OK
			              && fzn_revocation_store_set_confirmations(&one, one_cf, 8u, &hash_ops)
			                         == FZN_CHAIN_OK
			              && fzn_node_revocations_load(&t.ops, &one, r.id.pubkey, NULL, NULL,
			                                           &t.sign, &hash_ops, &count)
			                         == FZN_PERSIST_OK
			              && one.admins_used == 1u,
			      "a store holding two admins' votes would not start with room for one");
		}
	}
}

/* ---- contacts as the user's roster, sec 489 --------------------------- */

/* R, the genesis, with N and M joined. N adds X as a contact; M pulls N's
 * stream and holds X; M removes X, and N, pulling, sees it suspended; N
 * removing too retires it at k = 2, which M then sees. A re-add is a new
 * incarnation. A stranger -- no root, no chain -- writes nothing, and its
 * record pulled by M is refused. A restart re-admits what was held, a
 * contact that arrived is named, and a contact from before is carried. */
/* A REVOKED MEMBER'S CONTACTS, TO THE LINE. sec 497. N joins R's estate and
 * adds X, the record logged under N. R holds N's log and record, and revokes
 * N with no cut named: the vote keeps what R had seen N do, so X stays. A
 * thief holding N's key then adds Y, logged after the line: at R, Y is
 * absent and X active. R's vote moved to keep nothing drops X as well; and
 * undone -- the device found unharmed -- both count again. */
static void test_a_revoked_members_contacts_to_the_line(const fzn_cap_id_t *cap)
{
	static struct node r, n, x, y;
	static fzn_node_roster_t n_ro, r_ro;
	static fzn_node_roots_t n_roots, r_roots;
	static fzn_node_admin_t n_admin;
	static fzn_revocation_t n_e[8], r_e[8];
	fzn_revocation_store_t n_revs, r_revs;
	fzn_prekey_record_t n_rec;
	fzn_node_pairing_t n_joined;
	fzn_node_authority_t n_auth = { 0 };
	static fzn_node_apply_t r_ap;
	fzn_node_apply_tally_t t;
	uint8_t card[FZN_PROVISION_MAX_LEN], cut[FZN_ROOT_ACT_ID_LEN];
	size_t card_len = 0;

	CHECK(node_up(&r) && node_up(&n) && node_up(&x) && node_up(&y)
	              && fzn_prekey_open(n.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &n_rec)
	                         == FZN_PREKEY_OK
	              && fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 1, &r.ops, n_rec, 1000u, 0u,
	                               card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && fzn_node_join(&n.id, card, card_len, 1100u, &n.ops, &n.trust, &n_joined)
	                         == FZN_NODE_PAIR_OK,
	      "fixture: N would not join R's estate");
	n_auth.hops = (const uint8_t (*)[FZN_HOP_LEN])n_joined.chain;
	n_auth.hop_count = n_joined.hop_count;
	CHECK(fzn_node_roster_init(&n_ro, r.id.pubkey, cap, &n.sign, NULL, &hash_ops)
	                      == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_init(&r_ro, r.id.pubkey, cap, &r.sign, NULL, &hash_ops)
	                         == FZN_NODE_ROSTER_OK
	              && roots_of(&n_roots, r.id.pubkey, &n)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_revocation_store_init(&n_revs, n_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&r_revs, r_e, 8) == FZN_CHAIN_OK
	              /* R IN THE DAEMON'S ORDER, sec 508: attached first, the
	               * journal set after, as fuzznetd does at start -- so the
	               * store must be re-pointed at the journal to judge N's
	               * line at all. */
	              && fzn_node_roots_init(&r_roots, r.id.pubkey, &r.sign, &hash_ops)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_attach(&r_roots, &r_revs) == FZN_NODE_ROOTS_OK
	              && (journal_hook(&r, &r_roots), 1)
	              && fzn_node_roots_set_journal(&r_roots, &r.journal) == FZN_NODE_ROOTS_OK,
	      "fixture: the rosters, the roots and the stores");
	memset(&n_admin, 0, sizeof(n_admin));
	n_admin.roots = &n_roots;
	n_admin.id = &n.id;
	n_admin.store = &n.ops;
	n_ro.wrote = fzn_node_admin_log_roster;
	n_ro.wrote_ctx = &n_admin;
	CHECK(log_grant_of(&r, &r_roots, n_joined.chain[0]), "fixture: R logs its grant of N");
	apply_to(&r_ap, &r_revs, r.id.pubkey, cap);
	r_ap.roots = &r_roots;
	r_ap.roster = &r_ro;

	/* N, A MEMBER, ADDS X, logged under its own key. */
	CHECK(fzn_node_roster_write(&n_ro, &n.ops, &n.id, &n_auth, &rng_ops, x.id.pubkey, 1, &n_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && received_of(&n, n.id.pubkey) == 1u,
	      "a member's roster record was not logged under the member");

	/* R HOLDS N's STREAM, carried, and revokes N with no cut named: the
	 * head of N's stream, everything R had seen it do. Nothing of N's own
	 * store is read at R: since sec 506 the journal carries the line. */
	CHECK(carry(&n, &r, &r_ap, &t) && t.applied == 1u && t.waiting == 0u,
	      "fixture: R holds N's stream and its record");
	/* A CUT HELD, sec 783: what lets a contact be handed N's act log. */
	CHECK(fzn_node_estate_cut_held(&r.ops, n.id.pubkey) == 0,
	      "R held a cut of N's before voting N revoked");
	CHECK(fzn_node_roots_head(&r_roots, n.id.pubkey, cut)
	              && fzn_node_revoke_at(NULL, &r.id, r.id.pubkey, NULL, cap, n.id.pubkey, 1500u, cut,
	                                    &r_revs, &r.ops) == FZN_NODE_REVOKE_OK,
	      "R would not revoke N at the head of N's log");
	CHECK(fzn_node_roster_standing(&r_ro, x.id.pubkey, &r_revs, 2u) == FZN_ROSTER_ACTIVE,
	      "a revoked member's contact from before the line was dropped");
	CHECK(fzn_node_estate_cut_held(&r.ops, n.id.pubkey) == 1
	              && fzn_node_estate_cut_held(&r.ops, x.id.pubkey) == 0,
	      "R's vote against N, drawing a line, was not a cut held, or X's was");

	/* THE THIEF, holding N's key, adds Y: logged after the line. */
	CHECK(fzn_node_roster_write(&n_ro, &n.ops, &n.id, &n_auth, &rng_ops, y.id.pubkey, 1, &n_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && received_of(&n, n.id.pubkey) == 2u
	              && carry(&n, &r, &r_ap, &t) && t.applied == 1u,
	      "fixture: the thief's contact, logged and carried to R");
	CHECK(fzn_node_roster_standing(&r_ro, y.id.pubkey, &r_revs, 2u) == FZN_ROSTER_ABSENT,
	      "a contact the thief added after the line counted");
	/* THE HEAD MOVED WITH THE LOG: a vote cast now would keep Y. */
	{
		uint8_t now_head[FZN_ROOT_ACT_ID_LEN], latest[FZN_ROOT_ACT_ID_LEN];

		CHECK(fzn_node_roots_head(&r_roots, n.id.pubkey, now_head)
		              && fzn_node_journal_head(&n.journal, n.id.pubkey, latest)
		              && memcmp(now_head, latest, sizeof(now_head)) == 0,
		      "the head of N's stream at R is not N's latest record");
	}
	CHECK(fzn_node_roster_standing(&r_ro, x.id.pubkey, &r_revs, 2u) == FZN_ROSTER_ACTIVE,
	      "the contact from before the line fell with the thief's");
	CHECK(fzn_node_revoke_at(NULL, &r.id, r.id.pubkey, NULL, cap, n.id.pubkey, 1500u, cut, &r_revs,
	                         &r.ops) == FZN_NODE_REVOKE_ALREADY,
	      "revoking at the same line again was not answered already");

	/* MOVED TO KEEP NOTHING: X falls too. */
	CHECK(fzn_node_revoke_at(NULL, &r.id, r.id.pubkey, NULL, cap, n.id.pubkey, 1600u, NULL, &r_revs,
	                         &r.ops) == FZN_NODE_REVOKE_OK
	              && fzn_node_roster_standing(&r_ro, x.id.pubkey, &r_revs, 2u)
	                         == FZN_ROSTER_ABSENT,
	      "a vote moved to keep nothing kept the member's contact");
	CHECK(fzn_node_estate_cut_held(&r.ops, n.id.pubkey) == 0,
	      "a vote keeping nothing was a cut held: there is no line to judge by");

	/* FOUND UNHARMED: undone, and both count again. */
	CHECK(fzn_node_unrevoke(NULL, &r.id, r.id.pubkey, NULL, n.id.pubkey, 1700u, &r_revs, &r.ops)
	                      == FZN_NODE_REVOKE_OK
	              && fzn_node_roster_standing(&r_ro, x.id.pubkey, &r_revs, 2u)
	                         == FZN_ROSTER_ACTIVE
	              && fzn_node_roster_standing(&r_ro, y.id.pubkey, &r_revs, 2u)
	                         == FZN_ROSTER_ACTIVE,
	      "undoing the revocation did not bring every contact back");
	CHECK(fzn_node_estate_cut_held(&r.ops, n.id.pubkey) == 0,
	      "a withdrawn vote was a cut held");
	/* A FORKED STREAM HAS NO HEAD: a second record at the head of N's
	 * stream, signed with N's key, offered to R's journal, and no vote may
	 * default to either branch. */
	{
		uint8_t subject[FZN_SUBJECT_LEN], body[2] = { 1u, 0x80u }, h[FZN_ROOT_ACT_ID_LEN];
		uint8_t buf[FZN_RECORD_MAX_LEN], id[FZN_RECORD_ID_LEN];
		uint64_t at = received_of(&r, n.id.pubkey);
		size_t len = 0;

		memset(subject, 0x77, sizeof(subject));
		CHECK(at == 2u
		              && fzn_record_sign(n.id.pubkey, subject, FZN_NODE_JOURNAL_STREAM, 0x80u, at,
		                                 subject, 1800u, body, sizeof(body), &n.sign, buf,
		                                 sizeof(buf), &len) == FZN_RECORD_OK
		              && hash_ops.hash(hash_ops.ctx, id, sizeof(id), buf, len)
		              && fzn_journal_admit_chained(&r.journal.journal, n.id.pubkey,
		                                           FZN_NODE_JOURNAL_STREAM, at, subject, id)
		                         == FZN_JOURNAL_ERR_FORK
		              && fzn_node_journal_forked(&r.journal, n.id.pubkey)
		              && !fzn_node_roots_head(&r_roots, n.id.pubkey, h),
		      "a forked stream still offered a head to vote at");
	}
}

/* THE ROOTS' HOOK, sec 501: counts the acts it is told of, and refuses when
 * told to, as a journal that would not keep one does. */
static size_t hooked_acts;
static int hook_refuses;

static int count_logged(void *ctx, const uint8_t pubkey[FZN_PUBKEY_LEN], const fzn_sign_ops_t *sign,
                        uint8_t kind, const uint8_t act[FZN_ROOT_ACT_ID_LEN],
                        const uint8_t *record, size_t len)
{
	/* THE ACT'S OWN BYTES, sec 502: a succession, whole. */
	if (!record || len != FZN_SUCCESSION_LEN || record[1] != (uint8_t)FZN_OBJECT_SUCCESSION)
		return 0;
	hooked_acts++;
	/* AND ON INTO THE NODE'S JOURNAL, `ctx`, as `roots_of` hooked it. */
	return !hook_refuses && (!ctx || journal_logged(ctx, pubkey, sign, kind, act, record, len));
}

/* A DEVICE RE-KEYED, sec 499. R, the root, pairs D. D's keys are taken; its
 * owner makes D2 and R mints "D is succeeded by D2", logged as R's act. D
 * reads through to D2 at R. M, a member, pulls R's votes and the succession
 * rides with them: M reads D through to D2 too, a pull with nowhere to put
 * successions refuses it, and a restart at M loads it back. A second
 * succession of D to another key forks it, and D then reads through to
 * nobody. */
static void test_a_device_rekeyed(const fzn_cap_id_t *cap)
{
	static struct node r, m, u, d, d2, d3;
	static fzn_node_roots_t r_roots;
	static fzn_node_apply_t m_ap, u_ap;
	static fzn_node_successions_t r_ns, m_ns, again;
	static fzn_revocation_t r_e[8], m_e[8];
	fzn_revocation_store_t r_revs, m_revs, u_revs;
	static fzn_revocation_t u_e[8];
	fzn_prekey_record_t m_rec, d_rec;
	fzn_node_pairing_t m_joined;
	fzn_node_apply_tally_t t;
	uint8_t card[FZN_PROVISION_MAX_LEN], now_key[FZN_PUBKEY_LEN], id[FZN_SUCCESSION_ID_LEN];
	size_t card_len = 0, loaded = 0;
	size_t logged;

	CHECK(node_up(&r) && node_up(&m) && node_up(&u) && node_up(&d) && node_up(&d2)
	              && node_up(&d3)
	              && fzn_prekey_open(m.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &m_rec)
	                         == FZN_PREKEY_OK
	              && fzn_prekey_open(d.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &d_rec)
	                         == FZN_PREKEY_OK
	              && fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 1, &r.ops, m_rec, 1000u, 0u,
	                               card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && fzn_node_join(&m.id, card, card_len, 1100u, &m.ops, &m.trust, &m_joined)
	                         == FZN_NODE_PAIR_OK
	              && fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 0, &r.ops, d_rec, 1000u, 0u,
	                               card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK,
	      "fixture: M joins R's estate and R pairs D");
	CHECK(roots_of(&r_roots, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && fzn_revocation_store_init(&r_revs, r_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&m_revs, m_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&u_revs, u_e, 8) == FZN_CHAIN_OK
	              && fzn_node_successions_init(&r_ns, &hash_ops) == FZN_NODE_REVOKE_OK
	              && fzn_node_successions_init(&m_ns, &hash_ops) == FZN_NODE_REVOKE_OK,
	      "fixture: R's roots, the stores and the successions");

	/* R RE-KEYS D TO D2, as the root, logged -- and the hook told. */
	r_roots.logged = count_logged;
	hooked_acts = 0;
	logged = (size_t)received_of(&r, r.id.pubkey);
	CHECK(fzn_node_succession_issue(&r_ns, &r_roots, &r.ops, &r.id, NULL, &r_revs, r.id.pubkey,
	                                d.id.pubkey, d2.id.pubkey, NULL, id) == FZN_NODE_REVOKE_OK
	              && r_ns.set.used == 1u && rows_in(&r, FZN_PERSIST_SUCCESSION) == 1u
	              && received_of(&r, r.id.pubkey) == logged + 1u,
	      "R's succession of D was not kept, saved and logged");
	CHECK(hooked_acts == 1u, "the roots' hook was not told of the act R logged");
	CHECK(fzn_node_successions_resolve(&r_ns, &r_revs, r.id.pubkey, d.id.pubkey, now_key)
	              && memcmp(now_key, d2.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "D did not read through to D2 at R");
	CHECK(fzn_node_succession_issue(&r_ns, NULL, &r.ops, &r.id, NULL, &r_revs, r.id.pubkey,
	                                d.id.pubkey, d3.id.pubkey, NULL, NULL)
	              == FZN_NODE_REVOKE_NOT_ROOT,
	      "a node acting as no root and holding no admin chain re-keyed a device");

	/* THE JOURNAL CARRIES IT: refused at U, which has nowhere to put it,
	 * and applied at M. */
	apply_to(&u_ap, &u_revs, r.id.pubkey, cap);
	CHECK(carry(&r, &u, &u_ap, &t) && t.refused == 1u && rows_in(&u, FZN_PERSIST_SUCCESSION) == 0u,
	      "a node with nowhere to put a succession took it");
	apply_to(&m_ap, &m_revs, r.id.pubkey, cap);
	m_ap.successions = &m_ns;
	CHECK(carry(&r, &m, &m_ap, &t) && t.applied == 1u && rows_in(&m, FZN_PERSIST_SUCCESSION) == 1u
	              && fzn_node_successions_resolve(&m_ns, &m_revs, r.id.pubkey, d.id.pubkey,
	                                              now_key)
	              && memcmp(now_key, d2.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "M did not apply R's succession from R's journal, or did not read D through");

	/* A RESTART AT M. */
	CHECK(fzn_node_successions_init(&again, &hash_ops) == FZN_NODE_REVOKE_OK
	              && fzn_node_successions_load(&again, &m.ops, &m_revs, r.id.pubkey, &m.sign,
	                                           &loaded) == FZN_PERSIST_OK
	              && loaded == 1u
	              && fzn_node_successions_resolve(&again, &m_revs, r.id.pubkey, d.id.pubkey,
	                                              now_key)
	              && memcmp(now_key, d2.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "M's succession did not come back from its store");
	/* BESIDE A ROW THAT WILL NOT READ, sec 2440. */
	CHECK(damaged_rows(&m, FZN_PERSIST_SUCCESSION, 1)
	              && fzn_node_successions_init(&again, &hash_ops) == FZN_NODE_REVOKE_OK
	              && fzn_node_successions_load(&again, &m.ops, &m_revs, r.id.pubkey, &m.sign,
	                                           &loaded) == FZN_PERSIST_OK
	              && loaded == 1u && again.passed == 1u && damaged_rows(&m, FZN_PERSIST_SUCCESSION, 0),
	      "a succession that will not read cost M the one that is whole");

	/* A FORK: R also re-keys D to D3, and D reads through to nobody. */
	CHECK(fzn_node_succession_issue(&r_ns, &r_roots, &r.ops, &r.id, NULL, &r_revs, r.id.pubkey,
	                                d.id.pubkey, d3.id.pubkey, NULL, NULL) == FZN_NODE_REVOKE_OK
	              && !fzn_node_successions_resolve(&r_ns, &r_revs, r.id.pubkey, d.id.pubkey,
	                                               now_key),
	      "a key re-keyed two ways still read through to one of them");

	/* A HOOK THAT REFUSES FAILS THE LOGGING: an act the journal would not
	 * keep must not pass for one recorded. */
	hook_refuses = 1;
	CHECK(fzn_node_succession_issue(&r_ns, &r_roots, &r.ops, &r.id, NULL, &r_revs, r.id.pubkey,
	                                d2.id.pubkey, d3.id.pubkey, NULL, NULL)
	              == FZN_NODE_REVOKE_NOT_SAVED,
	      "an act the hook refused was reported as logged");
	hook_refuses = 0;
	r_roots.logged = NULL;
}

/* SOMEBODY REMOVED, and the record of it damaged, sec 2440: they are not named here anew at the
 * next start, as one who arrived from another device is. */
static void test_a_removal_that_will_not_read(const fzn_cap_id_t *cap)
{
	static struct node r, x, y;
	static fzn_node_roster_t ro, again;
	static fzn_revocation_t e[4];
	fzn_revocation_store_t revs;
	fzn_contact_t c;
	size_t i, count = 0, named = 9u, hit = 0;

	CHECK(node_up(&r) && node_up(&x) && node_up(&y) && fzn_revocation_store_init(&revs, e, 4) == FZN_CHAIN_OK
	              && fzn_node_roster_init(&ro, r.id.pubkey, cap, &r.sign, NULL, &hash_ops) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_write(&ro, &r.ops, &r.id, NULL, &rng_ops, x.id.pubkey, 1, &revs, 1u) == FZN_NODE_ROSTER_OK,
	      "fixture: R has X on its roster");
	for (i = 0; i < sizeof(r.store.e) / sizeof(r.store.e[0]); i++)
		if (r.store.e[i].used && r.store.e[i].slot == FZN_PERSIST_ROSTER)
			r.store.e[i].slot = FZN_PERSIST_VOTE; /* put aside, to tell the removal by */
	CHECK(fzn_node_roster_write(&ro, &r.ops, &r.id, NULL, &rng_ops, x.id.pubkey, 0, &revs, 1u) == FZN_NODE_ROSTER_OK,
	      "fixture: and removes them");
	for (i = 0; i < sizeof(r.store.e) / sizeof(r.store.e[0]); i++) {
		if (!r.store.e[i].used)
			continue;
		if (r.store.e[i].slot == FZN_PERSIST_ROSTER) {
			r.store.e[i].len -= 3u;
			hit++;
		} else if (r.store.e[i].slot == FZN_PERSIST_VOTE) {
			r.store.e[i].slot = FZN_PERSIST_ROSTER;
		}
	}
	CHECK(hit == 1u && fzn_node_roster_init(&again, r.id.pubkey, cap, &r.sign, NULL, &hash_ops) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_load(&again, &r.ops, &count) == FZN_NODE_ROSTER_OK && count == 1u && again.unread == 1u,
	      "fixture: the removal alone will not read");
	CHECK(fzn_node_roster_name_arrivals(&again, &r.ops, &revs, 1u, NULL, NULL, 2000u, &named) == FZN_NODE_ROSTER_OK
	              && named == 0u && fzn_contact_get(&r.ops, x.id.pubkey, &c) == FZN_CONTACT_ERR_ABSENT,
	      "somebody removed is a contact again, as the record of it is damaged");
	CHECK(fzn_node_roster_write(&again, &r.ops, &r.id, NULL, &rng_ops, y.id.pubkey, 1, &revs, 1u) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_name_arrivals(&again, &r.ops, &revs, 1u, NULL, NULL, 2000u, &named) == FZN_NODE_ROSTER_OK
	              && named == 1u && fzn_contact_get(&r.ops, y.id.pubkey, &c) == FZN_CONTACT_OK,
	      "one who came since is not named");
}

static void test_contacts_travel(const fzn_cap_id_t *cap)
{
	static struct node r, n, m, u, x, stranger;
	static fzn_node_roster_t n_ro, m_ro, r_ro, again, s_ro;
	static fzn_node_roots_t r_log, n_log, m_log, s_log;
	static fzn_node_admin_t n_admin, m_admin, s_admin;
	static fzn_node_apply_t n_ap, m_ap, u_ap;
	static fzn_revocation_t n_e[8], m_e[8], u_e[8];
	fzn_revocation_store_t n_revs, m_revs, u_revs;
	fzn_prekey_record_t n_rec, m_rec;
	fzn_node_pairing_t n_joined, m_joined;
	fzn_node_authority_t n_auth = { 0 }, m_auth = { 0 };
	fzn_node_apply_tally_t t;
	uint8_t card[FZN_PROVISION_MAX_LEN];
	size_t card_len = 0, count = 0, named = 0, carried = 0;
	fzn_contact_t c;

	CHECK(node_up(&r) && node_up(&n) && node_up(&m) && node_up(&u) && node_up(&x)
	              && node_up(&stranger)
	              && fzn_prekey_open(n.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &n_rec)
	                         == FZN_PREKEY_OK
	              && fzn_prekey_open(m.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &m_rec)
	                         == FZN_PREKEY_OK
	              && fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 1, &r.ops, n_rec, 1000u, 0u,
	                               card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && fzn_node_join(&n.id, card, card_len, 1100u, &n.ops, &n.trust, &n_joined)
	                         == FZN_NODE_PAIR_OK
	              && fzn_node_pair(&r.id, r.id.pubkey, cap, NULL, 1, &r.ops, m_rec, 1000u, 0u,
	                               card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && fzn_node_join(&m.id, card, card_len, 1100u, &m.ops, &m.trust, &m_joined)
	                         == FZN_NODE_PAIR_OK,
	      "fixture: N and M would not join R's estate");
	n_auth.hops = (const uint8_t (*)[FZN_HOP_LEN])n_joined.chain;
	n_auth.hop_count = n_joined.hop_count;
	m_auth.hops = (const uint8_t (*)[FZN_HOP_LEN])m_joined.chain;
	m_auth.hop_count = m_joined.hop_count;
	/* EACH WRITER'S RECORDS LOGGED INTO ITS JOURNAL, as the daemon's are,
	 * and R's grants of N and M in R's, whence a reader rebuilds their
	 * chains. sec 505. */
	CHECK(roots_of(&r_log, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && roots_of(&n_log, r.id.pubkey, &n) == FZN_NODE_ROOTS_OK
	              && roots_of(&m_log, r.id.pubkey, &m) == FZN_NODE_ROOTS_OK
	              && roots_of(&s_log, stranger.id.pubkey, &stranger) == FZN_NODE_ROOTS_OK
	              && log_grant_of(&r, &r_log, n_joined.chain[0])
	              && log_grant_of(&r, &r_log, m_joined.chain[0]),
	      "fixture: the logs, and R's grants logged");
	CHECK(fzn_node_roster_init(&n_ro, r.id.pubkey, cap, &n.sign, NULL, &hash_ops)
	                      == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_init(&m_ro, r.id.pubkey, cap, &m.sign, NULL, &hash_ops)
	                         == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_init(&r_ro, r.id.pubkey, cap, &r.sign, NULL, &hash_ops)
	                         == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_init(&s_ro, r.id.pubkey, cap, &stranger.sign, NULL, &hash_ops)
	                         == FZN_NODE_ROSTER_OK
	              && fzn_revocation_store_init(&n_revs, n_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&m_revs, m_e, 8) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&n_revs, 2u, NULL, NULL, 0u) == FZN_CHAIN_OK
	              && fzn_revocation_store_set_quorum(&m_revs, 2u, NULL, NULL, 0u) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&u_revs, u_e, 8) == FZN_CHAIN_OK,
	      "fixture: the rosters, and stores at k = 2");
	memset(&n_admin, 0, sizeof(n_admin));
	n_admin.roots = &n_log;
	n_admin.id = &n.id;
	n_admin.store = &n.ops;
	n_ro.wrote = fzn_node_admin_log_roster;
	n_ro.wrote_ctx = &n_admin;
	memset(&m_admin, 0, sizeof(m_admin));
	m_admin.roots = &m_log;
	m_admin.id = &m.id;
	m_admin.store = &m.ops;
	m_ro.wrote = fzn_node_admin_log_roster;
	m_ro.wrote_ctx = &m_admin;
	apply_to(&n_ap, &n_revs, r.id.pubkey, cap);
	n_ap.roster = &n_ro;
	apply_to(&m_ap, &m_revs, r.id.pubkey, cap);
	m_ap.roster = &m_ro;
	apply_to(&u_ap, &u_revs, r.id.pubkey, cap);

	CHECK(fzn_node_roster_write(&n_ro, &n.ops, &n.id, &n_auth, &rng_ops, x.id.pubkey, 1, &n_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && rows_in(&n, FZN_PERSIST_ROSTER) == 1u
	              && fzn_node_roster_standing(&n_ro, x.id.pubkey, &n_revs, 2u)
	                         == FZN_ROSTER_ACTIVE,
	      "N, a member, did not add X on its chain");
	CHECK(fzn_node_roster_write(&n_ro, &n.ops, &n.id, &n_auth, &rng_ops, x.id.pubkey, 1, &n_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && rows_in(&n, FZN_PERSIST_ROSTER) == 1u,
	      "adding X again wrote a second incarnation");
	CHECK(fzn_node_roster_write(&s_ro, &stranger.ops, &stranger.id, NULL, &rng_ops, x.id.pubkey,
	                            1, NULL, 2u) == FZN_NODE_ROSTER_NO_STANDING
	              && fzn_node_roster_write(&s_ro, &stranger.ops, &stranger.id, &n_auth, &rng_ops,
	                                       x.id.pubkey, 1, NULL, 2u)
	                         == FZN_NODE_ROSTER_NO_STANDING
	              && rows_in(&stranger, FZN_PERSIST_ROSTER) == 0u,
	      "a stranger with no chain, or with N's, wrote a contact");

	/* THE JOURNAL CARRIES IT, and R's carries the grant N's chain is
	 * rebuilt from. U, with no roster, refuses it. */
	CHECK(carry(&r, &u, &u_ap, &t) && carry(&n, &u, &u_ap, &t) && t.refused == 1u
	              && rows_in(&u, FZN_PERSIST_ROSTER) == 0u,
	      "a node with no roster took N's record rather than refusing it");
	CHECK(carry(&r, &n, &n_ap, &t) && carry(&r, &m, &m_ap, &t) && carry(&n, &m, &m_ap, &t)
	              && t.applied == 1u && rows_in(&m, FZN_PERSIST_ROSTER) == 1u
	              && fzn_node_roster_standing(&m_ro, x.id.pubkey, &m_revs, 2u)
	                         == FZN_ROSTER_ACTIVE,
	      "M did not apply N's contact from N's journal");
	CHECK(fzn_node_roster_name_arrivals(&m_ro, &m.ops, &m_revs, 2u, NULL, NULL, 2000u, &named)
	                      == FZN_NODE_ROSTER_OK
	              && named == 1u && fzn_contact_get(&m.ops, x.id.pubkey, &c) == FZN_CONTACT_OK
	              && c.name_len == 10u && memcmp(c.name, "c_", 2u) == 0
	              && fzn_node_roster_name_arrivals(&m_ro, &m.ops, &m_revs, 2u, NULL, NULL, 2000u,
	                                               &named) == FZN_NODE_ROSTER_OK
	              && named == 0u,
	      "the contact that arrived at M was not named once, c_ and eight digits");

	/* M REMOVES; N SEES IT SUSPENDED; N REMOVING TOO RETIRES IT. */
	CHECK(fzn_node_roster_write(&m_ro, &m.ops, &m.id, &m_auth, &rng_ops, x.id.pubkey, 0, &m_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_standing(&m_ro, x.id.pubkey, &m_revs, 2u)
	                         == FZN_ROSTER_SUSPENDED
	              && fzn_node_roster_write(&m_ro, &m.ops, &m.id, &m_auth, &rng_ops, x.id.pubkey, 0,
	                                       &m_revs, 2u) == FZN_NODE_ROSTER_ABSENT,
	      "M's removal did not suspend X, or M removed it twice");
	CHECK(carry(&m, &n, &n_ap, &t) && t.applied == 1u
	              && fzn_node_roster_standing(&n_ro, x.id.pubkey, &n_revs, 2u)
	                         == FZN_ROSTER_SUSPENDED,
	      "N, carrying M's journal, did not see X suspended");
	CHECK(fzn_node_roster_write(&n_ro, &n.ops, &n.id, &n_auth, &rng_ops, x.id.pubkey,
	                                       0, &n_revs, 2u) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_standing(&n_ro, x.id.pubkey, &n_revs, 2u)
	                         == FZN_ROSTER_RETIRED,
	      "N removing what M suspended did not retire it at k = 2");
	CHECK(carry(&n, &m, &m_ap, &t)
	              && fzn_node_roster_standing(&m_ro, x.id.pubkey, &m_revs, 2u)
	                         == FZN_ROSTER_RETIRED,
	      "M, carrying N's journal, did not see X retired");
	CHECK(fzn_node_roster_write(&m_ro, &m.ops, &m.id, &m_auth, &rng_ops, x.id.pubkey, 1, &m_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_standing(&m_ro, x.id.pubkey, &m_revs, 2u)
	                         == FZN_ROSTER_ACTIVE,
	      "adding X again after its retirement was not a new, active incarnation");

	/* A STRANGER'S RECORD, signed as its own root and in its journal,
	 * waits at M for a chain no grant gives it. */
	memset(&s_admin, 0, sizeof(s_admin));
	s_admin.roots = &s_log;
	s_admin.id = &stranger.id;
	s_admin.store = &stranger.ops;
	CHECK(fzn_node_roster_init(&s_ro, stranger.id.pubkey, cap, &stranger.sign, NULL, &hash_ops)
	                      == FZN_NODE_ROSTER_OK
	              && (s_ro.wrote = fzn_node_admin_log_roster, s_ro.wrote_ctx = &s_admin, 1)
	              && fzn_node_roster_write(&s_ro, &stranger.ops, &stranger.id, NULL, &rng_ops,
	                                       r.id.pubkey, 1, NULL, 2u) == FZN_NODE_ROSTER_OK
	              && received_of(&stranger, stranger.id.pubkey) == 1u
	              && carry(&stranger, &m, &m_ap, &t) && t.waiting == 1u && t.refused == 0u
	              && fzn_node_roster_standing(&m_ro, r.id.pubkey, &m_revs, 2u)
	                         == FZN_ROSTER_ABSENT,
	      "a record by a stranger, no root of this estate, was taken at M");

	/* A RESTART: what M holds comes back as it was judged. */
	CHECK(fzn_node_roster_init(&again, r.id.pubkey, cap, &m.sign, NULL, &hash_ops)
	                      == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_load(&again, &m.ops, &count) == FZN_NODE_ROSTER_OK
	              && count == rows_in(&m, FZN_PERSIST_ROSTER) && count == 4u
	              && fzn_node_roster_standing(&again, x.id.pubkey, &m_revs, 2u)
	                         == FZN_ROSTER_ACTIVE,
	      "M's roster did not come back from its store whole");
	CHECK(damaged_rows(&m, FZN_PERSIST_ROSTER, 1)
	              && fzn_node_roster_init(&again, r.id.pubkey, cap, &m.sign, NULL, &hash_ops)
	                         == FZN_NODE_ROSTER_OK
	              && fzn_node_roster_load(&again, &m.ops, &count) == FZN_NODE_ROSTER_OK
	              && count == 4u && again.unread == 1u && damaged_rows(&m, FZN_PERSIST_ROSTER, 0),
	      "a roster record that will not read cost M the others, or was not counted");

	/* ADDED ON BOTH, APART, sec 2192: M has X again, and N, which has not
	 * heard of it, adds X itself. Removed at M, X is gone at both, not back
	 * under the add M's removal did not name. */
	CHECK(fzn_node_roster_write(&n_ro, &n.ops, &n.id, &n_auth, &rng_ops, x.id.pubkey, 1, &n_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && carry(&n, &m, &m_ap, &t) && t.applied == 1u
	              && rows_in(&m, FZN_PERSIST_ROSTER) == 5u,
	      "fixture: X added at M and at N, and N's add at M");
	CHECK(fzn_node_roster_write(&m_ro, &m.ops, &m.id, &m_auth, &rng_ops, x.id.pubkey, 0, &m_revs,
	                            2u) == FZN_NODE_ROSTER_OK
	              && rows_in(&m, FZN_PERSIST_ROSTER) == 7u
	              && fzn_node_roster_standing(&m_ro, x.id.pubkey, &m_revs, 2u)
	                         != FZN_ROSTER_ACTIVE,
	      "a contact added on two devices apart was still one after its removal");
	CHECK(carry(&m, &n, &n_ap, &t)
	              && fzn_node_roster_standing(&n_ro, x.id.pubkey, &n_revs, 2u)
	                         != FZN_ROSTER_ACTIVE,
	      "the other device kept a contact removed after both had added it");

	/* A CONTACT FROM BEFORE, named on R with no record, is carried -- and
	 * R, writing as the root, logs the record as its act, sec 413. */
	{
		static fzn_node_roots_t r_roots;
		static fzn_node_admin_t r_admin;
		size_t acts = 0;

		CHECK(roots_of(&r_roots, r.id.pubkey, &r)
		              == FZN_NODE_ROOTS_OK,
		      "fixture: R's roots");
		memset(&r_admin, 0, sizeof(r_admin));
		r_admin.roots = &r_roots;
		r_admin.id = &r.id;
		r_admin.store = &r.ops;
		r_ro.wrote = fzn_node_admin_log_roster;
		r_ro.wrote_ctx = &r_admin;
		CHECK(fzn_contact_add(&r.ops, x.id.pubkey, "xavier", 6u, 3000u) == FZN_CONTACT_OK
		              && fzn_node_roster_carry_names(&r_ro, &r.ops, &r.id, NULL, &rng_ops,
		                                             &carried) == FZN_NODE_ROSTER_OK,
		      "fixture: R's contact from before, carried");
		acts = kinds_of(&r, r.id.pubkey, (uint32_t)FZN_OBJECT_ROSTER_ADD)
		       + kinds_of(&r, r.id.pubkey, (uint32_t)FZN_OBJECT_ROSTER_SET);
		CHECK(acts == 1u, "R's roster record, written as the root, is not in its log");
		r_ro.wrote = NULL;
		/* MARKED LOST HERE, a contact's device is nobody's (sec 1855), until it
		 * is found: no chain of this estate's refuses it. */
		{
			static const uint8_t none[FZN_ROOT_ACT_ID_LEN];
			int (*const removes)(void *, fzn_persist_slot_t, const uint8_t *) = r.ops.remove;
			uint8_t owner[FZN_PUBKEY_LEN];

			r.ops.remove = mem_remove;
			CHECK(fzn_node_admin_contact_of(&r_admin, x.id.pubkey, owner)
			              && memcmp(owner, x.id.pubkey, FZN_PUBKEY_LEN) == 0,
			      "fixture: a contact's key is not theirs");
			CHECK(fzn_node_roots_lost(&r_roots, &r.ops, x.id.pubkey, none, 1u) == FZN_NODE_ROOTS_OK
			              && !fzn_node_admin_contact_of(&r_admin, x.id.pubkey, owner),
			      "a contact's device marked lost is heard as theirs");
			CHECK(fzn_node_roots_found(&r_roots, &r.ops, x.id.pubkey) == FZN_NODE_ROOTS_OK
			              && fzn_node_admin_contact_of(&r_admin, x.id.pubkey, owner),
			      "found again, it is nobody's");
			fzn_node_roots_drop(&r_roots);
			r.ops.remove = removes;
		}
	}
	CHECK(carried == 1u
	              && fzn_node_roster_standing(&r_ro, x.id.pubkey, NULL, 2u) == FZN_ROSTER_ACTIVE
	              && fzn_node_roster_carry_names(&r_ro, &r.ops, &r.id, NULL, &rng_ops, &carried)
	                         == FZN_NODE_ROSTER_OK
	              && carried == 0u,
	      "R's contact from before was not carried onto the roster once");
}

/* ---- an admin's retention rules, sec 479 ------------------------------ */

/* R, the genesis, grants A admin. A, no root, sets an estate rule as an
 * admin; D, no admin, cannot set one on A's chain. T carries A's journal:
 * the rule counts on the chain rebuilt from R's grant; a restart of T
 * re-admits it. R revokes A's grant, T carries it, and A's rule stops
 * counting. And a root adding a rule it removed adds it again. */
static void test_an_admin_sets_retention(const fzn_cap_id_t *cap)
{
	static struct node r, a, d, t, u;
	static fzn_node_roots_t r_roots, a_roots, t_roots, t_again;
	static fzn_node_apply_t t_ap, u_ap, a_ap;
	static fzn_revocation_t e[6][8];
	static fzn_revocation_admin_t ad[6][8];
	static fzn_revocation_confirm_t cf[6][8];
	static fzn_node_admin_chain_t a_chain;
	static uint8_t chain[FZN_CHAIN_MAX_HOPS][FZN_HOP_LEN];
	fzn_revocation_store_t r_revs, a_revs, d_revs, t_revs, u_revs, fresh;
	fzn_node_apply_tally_t tally;
	fzn_retain_rule_t rule, got[4];
	fzn_cap_id_t adm;
	size_t n = 0, unread = 0, learned = 0, count = 0;

	(void)cap;
	memset(&adm, 0xad, sizeof(adm));
	CHECK(node_up(&r) && node_up(&a) && node_up(&d) && node_up(&t) && node_up(&u)
	              && admin_store(&u_revs, e[5], ad[5], cf[5], &adm, NULL)
	              && roots_of(&r_roots, r.id.pubkey, &r)
	                         == FZN_NODE_ROOTS_OK
	              && roots_of(&a_roots, r.id.pubkey, &a)
	                         == FZN_NODE_ROOTS_OK
	              && roots_of(&t_roots, r.id.pubkey, &t)
	                         == FZN_NODE_ROOTS_OK
	              && admin_store(&r_revs, e[0], ad[0], cf[0], &adm, &r_roots)
	              && admin_store(&a_revs, e[1], ad[1], cf[1], &adm, &a_roots)
	              && admin_store(&d_revs, e[2], ad[2], cf[2], &adm, NULL)
	              && admin_store(&t_revs, e[3], ad[3], cf[3], &adm, &t_roots)
	              && fzn_retain_parse("prune * level=D age 2d", 22u, &rule) == FZN_RETAIN_OK,
	      "fixture: the nodes, their roots and stores, and a rule");
	CHECK(fzn_node_admin_grant(&r_roots, &r.ops, &r.id, NULL, &adm, a.id.pubkey, 1000u, chain,
	                           &n) == FZN_NODE_REVOKE_OK
	              && fzn_node_admin_chain_set(&a.ops, &a_revs, &a.id, r.id.pubkey, &adm,
	                                          (const uint8_t (*)[FZN_HOP_LEN])chain, n, 1100u,
	                                          &a_chain) == FZN_NODE_REVOKE_OK
	              && roots_sync(&r, &a_roots, &a, &learned) == FZN_NODE_PULL_OK
	              && roots_sync(&r, &t_roots, &t, &learned) == FZN_NODE_PULL_OK,
	      "fixture: A, R's admin, and R's log at A and T");

	CHECK(fzn_node_roots_set_retention(&a_roots, &a.ops, a.id.pubkey, &a.sign, &rule, 1)
	              == FZN_NODE_ROOTS_NOT_ROOT
	              && fzn_node_roots_set_retention_as_admin(
	                         &a_roots, &a.ops, a.id.pubkey, &a.sign,
	                         (const uint8_t (*)[FZN_HOP_LEN])a_chain.hops, a_chain.hop_count,
	                         r.id.pubkey, &rule, 1)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_retention(&a_roots, got, 4u, &n, &unread) == FZN_NODE_ROOTS_OK
	              && n == 1u && rows_in(&a, FZN_PERSIST_ADMIN_RETENTION) == 1u,
	      "A, no root, did not set the rule as an admin, or it was not kept");
	CHECK(fzn_node_roots_set_retention_as_admin(
	              &a_roots, &a.ops, a.id.pubkey, &a.sign,
	              (const uint8_t (*)[FZN_HOP_LEN])a_chain.hops, a_chain.hop_count, r.id.pubkey,
	              &rule, 1)
	              == FZN_NODE_ROOTS_HELD,
	      "A set the rule twice");
	CHECK(fzn_node_roots_set_retention_as_admin(
	              &a_roots, &d.ops, d.id.pubkey, &d.sign,
	              (const uint8_t (*)[FZN_HOP_LEN])a_chain.hops, a_chain.hop_count, r.id.pubkey,
	              &rule, 0)
	              == FZN_NODE_ROOTS_REFUSED
	              && rows_in(&d, FZN_PERSIST_ADMIN_RETENTION) == 0u,
	      "D set a rule on a chain that names A");

	/* THE JOURNAL CARRIES IT, and R's the grant A's chain is rebuilt from.
	 * U, with no roots, refuses it. */
	apply_to(&u_ap, &u_revs, r.id.pubkey, cap);
	u_ap.admin_capability = &adm;
	CHECK(carry(&r, &u, &u_ap, &tally) && carry(&a, &u, &u_ap, &tally) && tally.refused == 1u
	              && rows_in(&u, FZN_PERSIST_ADMIN_RETENTION) == 0u,
	      "a node with no roots took A's record rather than refusing it");
	apply_to(&t_ap, &t_revs, r.id.pubkey, cap);
	t_ap.roots = &t_roots;
	t_ap.admin_capability = &adm;
	CHECK(carry(&a, &t, &t_ap, &tally) && tally.applied == 1u
	              && rows_in(&t, FZN_PERSIST_ADMIN_RETENTION) == 1u
	              && fzn_node_roots_retention(&t_roots, got, 4u, &n, &unread) == FZN_NODE_ROOTS_OK
	              && n == 1u && got[0].levels == (1u << FZN_ENTRY_DEBUG),
	      "T did not apply A's rule from A's journal");
	CHECK(roots_of(&t_again, r.id.pubkey, &t) == FZN_NODE_ROOTS_OK
	              && admin_store(&fresh, e[4], ad[4], cf[4], &adm, &t_again)
	              && roots_sync(&r, &t_again, &t, &learned) == FZN_NODE_PULL_OK
	              && fzn_node_roots_load_admin_retention(&t_again, &t.ops, r.id.pubkey, &count)
	                         == FZN_NODE_ROOTS_OK
	              && count == 1u
	              && fzn_node_roots_retention(&t_again, got, 4u, &n, &unread)
	                         == FZN_NODE_ROOTS_OK
	              && n == 1u,
	      "A's rule did not come back from T's store after a restart");

	/* R REVOKES A'S GRANT, and the rule stops counting at T. */
	CHECK(fzn_node_revoke(&r_roots, &r.id, r.id.pubkey, NULL, &adm, a.id.pubkey, 1500u, &r_revs,
	                      &r.ops) == FZN_NODE_REVOKE_OK
	              && carry(&r, &t, &t_ap, &tally) && tally.applied == 1u
	              && fzn_node_roots_retention(&t_roots, got, 4u, &n, &unread) == FZN_NODE_ROOTS_OK
	              && n == 0u,
	      "a revoked admin's rule still counted at T");
	apply_to(&a_ap, &a_revs, r.id.pubkey, cap);
	a_ap.roots = &a_roots;
	a_ap.admin_capability = &adm;
	CHECK(carry(&r, &a, &a_ap, &tally)
	              && fzn_retain_parse("prune * level=T age 1d", 22u, &rule) == FZN_RETAIN_OK
	              && fzn_node_roots_set_retention_as_admin(
	                         &a_roots, &a.ops, a.id.pubkey, &a.sign,
	                         (const uint8_t (*)[FZN_HOP_LEN])a_chain.hops, a_chain.hop_count,
	                         r.id.pubkey, &rule, 1)
	                         == FZN_NODE_ROOTS_NOT_ROOT
	              && rows_in(&a, FZN_PERSIST_ADMIN_RETENTION) == 1u,
	      "A, its grant revoked, set another rule");
	(void)fzn_retain_parse("prune * level=D age 2d", 22u, &rule);

	/* A ROOT ADDS AGAIN WHAT IT REMOVED. */
	CHECK(fzn_node_roots_set_retention(&r_roots, &r.ops, r.id.pubkey, &r.sign, &rule, 1)
	                      == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_set_retention(&r_roots, &r.ops, r.id.pubkey, &r.sign, &rule, 0)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_retention(&r_roots, got, 4u, &n, &unread) == FZN_NODE_ROOTS_OK
	              && n == 0u
	              && fzn_node_roots_set_retention(&r_roots, &r.ops, r.id.pubkey, &r.sign, &rule, 1)
	                         == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_retention(&r_roots, got, 4u, &n, &unread) == FZN_NODE_ROOTS_OK
	              && n == 1u,
	      "a rule added again after its removal did not stand");
}

/* ---- the estate's k, sec 418 ------------------------------------------ */

/* R, the genesis, sets k to 3 and then to 1, each logged as a setting and the
 * second replacing the first; M, no root, cannot set it; M pulls R's records
 * and reads 1; a restart of R reads 1 from its store. */
static void test_the_estates_k_travels(void)
{
	static struct node r, m;
	static fzn_node_roots_t r_roots, m_roots, again;
	size_t learned = 0, count = 0;

	CHECK(node_up(&r) && node_up(&m)
	              && roots_of(&r_roots, r.id.pubkey, &r)
	                         == FZN_NODE_ROOTS_OK
	              && roots_of(&m_roots, r.id.pubkey, &m)
	                         == FZN_NODE_ROOTS_OK,
	      "fixture: the nodes and their roots");
	CHECK(fzn_node_roots_quorum(&r_roots, 2u) == 2u, "no setting did not read the fallback");
	CHECK(fzn_node_roots_set_quorum(&r_roots, &r.ops, r.id.pubkey, &r.sign, 3u)
	              == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_quorum(&r_roots, 2u) == 3u && received_of(&r, r.id.pubkey) == 1u
	              && kinds_of(&r, r.id.pubkey, (uint32_t)FZN_OBJECT_QUORUM_SET) == 1u,
	      "R's setting of 3 did not take, or was not logged as a setting");
	CHECK(fzn_node_roots_set_quorum(&r_roots, &r.ops, r.id.pubkey, &r.sign, 1u)
	              == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_quorum(&r_roots, 2u) == 1u,
	      "R's lowering to 1 did not replace its 3");
	CHECK(fzn_node_roots_set_quorum(&m_roots, &m.ops, m.id.pubkey, &m.sign, 4u)
	              == FZN_NODE_ROOTS_NOT_ROOT,
	      "a node that stands as no root set k");
	CHECK(roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK
	              && fzn_node_roots_quorum(&m_roots, 2u) == 1u,
	      "M, having pulled R's records, does not read k = 1");
	CHECK(roots_of(&again, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_load(&again, &r.ops, &count) == FZN_NODE_ROOTS_OK
	              && fzn_node_roots_quorum(&again, 2u) == 1u,
	      "R's k did not come back from its store");
}

/* ---- pairing as a root by identity, sec 419 --------------------------- */

/* M's identity is no root until R, the genesis, adds it; R itself pairs as it
 * always has. Once added, M pairs D with one hop and R's add of M: D, pinning
 * R, accepts it, and M's roots verify D's chain where the genesis pin alone
 * refuses it. A proof ending at another key is refused before anything is
 * minted. */
static void test_a_node_pairs_as_a_root_by_identity(const fzn_cap_id_t *cap)
{
	static struct node r, m, d, x;
	static fzn_node_roots_t r_roots, m_roots;
	static fzn_revocation_t entries[4];
	static fzn_node_peer_t peers[2];
	uint8_t proof[FZN_PROVISION_PROOF_MAX][FZN_PROVISION_PROOF_ITEM_LEN];
	uint8_t card[FZN_PROVISION_MAX_LEN], wrong[FZN_ROOT_ADD_LEN];
	fzn_node_authority_t auth = { 0 }, bad = { 0 };
	fzn_revocation_store_t revs;
	fzn_prekey_record_t d_rec;
	fzn_node_pairing_t d_pairing;
	fzn_chain_hop_t view;
	fzn_chain_t verdict;
	size_t learned = 0, card_len = 0, loaded = 0;

	CHECK(node_up(&r) && node_up(&m) && node_up(&d) && node_up(&x)
	              && fzn_prekey_open(d.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &d_rec)
	                         == FZN_PREKEY_OK
	              && roots_of(&r_roots, r.id.pubkey, &r)
	                         == FZN_NODE_ROOTS_OK
	              && roots_of(&m_roots, r.id.pubkey, &m)
	                         == FZN_NODE_ROOTS_OK,
	      "fixture: the nodes and their roots");
	CHECK(fzn_node_roots_identity_root(&m_roots, &m.ops, m.id.pubkey, proof, &auth)
	              == FZN_NODE_ROOTS_NOT_ROOT
	              && fzn_node_roots_identity_root(&r_roots, &r.ops, r.id.pubkey, proof, &auth)
	                         == FZN_NODE_ROOTS_NOT_ROOT,
	      "M before any add, or R the genesis, was taken as a root by proof");
	CHECK(fzn_node_roots_change(&r_roots, &r.ops, r.id.pubkey, &r.sign, 0, m.id.pubkey, NULL)
	              == FZN_NODE_ROOTS_OK
	              && roots_sync(&r, &m_roots, &m, &learned) == FZN_NODE_PULL_OK
	              && fzn_node_roots_identity_root(&m_roots, &m.ops, m.id.pubkey, proof, &auth)
	                         == FZN_NODE_ROOTS_OK
	              && auth.hop_count == 0u && auth.proof_count == 1u,
	      "M, added by R, did not become a root by proof with R's add");

	/* A PROOF ENDING AT ANOTHER KEY is refused, and nothing is saved. */
	CHECK(fzn_root_add_issue(r.id.pubkey, x.id.pubkey, &r.sign, wrong) == FZN_ROOT_LOG_OK,
	      "fixture: R's add of X");
	bad.proof = (const uint8_t (*)[FZN_PROVISION_PROOF_ITEM_LEN])wrong;
	bad.proof_count = 1u;
	CHECK(fzn_node_pair(&m.id, r.id.pubkey, cap, &bad, 0, &m.ops, d_rec, 1200u, 1200u + 86400u,
	                    card, sizeof(card), &card_len) == FZN_NODE_PAIR_NOT_ROOT
	              && rows_in(&m, FZN_PERSIST_NODE_PEER) == 0u,
	      "a proof ending at X let M pair as a root");

	CHECK(fzn_node_pair(&m.id, r.id.pubkey, cap, &auth, 0, &m.ops, d_rec, 1200u, 1200u + 86400u,
	                    card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK
	              && card_len == FZN_PROVISION_LEN(1, 1),
	      "M could not pair D as a root by proof, or the card is not one hop and one add");
	CHECK(fzn_node_pairing_accept(&d.id, card, card_len, 1300u, &d.ops, &d_pairing)
	              == FZN_NODE_PAIR_OK
	              && memcmp(d_pairing.node, m.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "D, pinning R, refused M's card");
	CHECK(fzn_node_peers_load(&m.ops, peers, 2, &loaded) == FZN_PERSIST_OK && loaded == 1u
	              && peers[0].hop_count == 1u
	              && fzn_hop_open(peers[0].hop_bytes[0], FZN_HOP_LEN, &view) == FZN_CHAIN_OK
	              && fzn_revocation_store_init(&revs, entries, 4) == FZN_CHAIN_OK
	              && fzn_node_roots_attach(&m_roots, &revs) == FZN_NODE_ROOTS_OK,
	      "fixture: M's peer and a store with M's roots");
	CHECK(fzn_chain_verify(&view, 1, r.id.pubkey, cap, 1400u, &m.sign, &revs, NULL, &verdict)
	              == FZN_CHAIN_OK
	              && fzn_chain_verify(&view, 1, r.id.pubkey, cap, 1400u, &m.sign, NULL, NULL,
	                                  &verdict) == FZN_CHAIN_ERR_WRONG_ROOT,
	      "M's roots do not verify D's chain, or the genesis pin alone took it");

	/* JOINED THROUGH M, sec 707: E, paired by M delegable, finds that
	 * pairing as its estate's, though its chain starts at M and not at R;
	 * D, paired plainly, has none. */
	{
		static struct node e;
		fzn_prekey_record_t e_rec;
		fzn_node_pairing_t e_pairing, found;

		CHECK(node_up(&e)
		              && fzn_prekey_open(e.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &e_rec)
		                         == FZN_PREKEY_OK
		              && fzn_node_pair(&m.id, r.id.pubkey, cap, &auth, 1, &m.ops, e_rec, 1200u,
		                               1200u + 86400u, card, sizeof(card), &card_len)
		                         == FZN_NODE_PAIR_OK
		              && fzn_node_pairing_accept(&e.id, card, card_len, 1300u, &e.ops, &e_pairing)
		                         == FZN_NODE_PAIR_OK,
		      "fixture: M pairs E delegable, and E accepts");
		CHECK(fzn_node_pairing_estate(&e.ops, r.id.pubkey, e.id.pubkey, &found) == FZN_PERSIST_OK
		              && memcmp(found.node, m.id.pubkey, FZN_PUBKEY_LEN) == 0,
		      "E, joined through a root by identity, found no estate pairing");
		CHECK(fzn_node_pairing_estate(&d.ops, r.id.pubkey, d.id.pubkey, &found)
		              == FZN_PERSIST_ERR_ABSENT,
		      "D, paired plainly by M, found an estate pairing");
		fzn_wipe(&e_pairing, sizeof(e_pairing));
		fzn_wipe(&found, sizeof(found));
	}
}

/* A ROSTER OF THOUSANDS, sec 704: 3000 contacts written by the root, and a
 * node coming up to them grows its tables as the daemon does
 * (`roster_load`) and holds every one. Past 128 incarnations a contact add
 * was once refused. The store walks, keeps any slot, and serves the
 * revocations' case below too. */
#define MANY_ROWS 3100u
static struct {
	fzn_persist_slot_t slot;
	uint8_t id[FZN_PUBKEY_LEN];
	uint8_t bytes[512];
	size_t len;
} many_rows[MANY_ROWS];
static size_t many_used;

static int many_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                     size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < many_used; i++)
		if (many_rows[i].slot == slot && memcmp(many_rows[i].id, subject, FZN_PUBKEY_LEN) == 0
		    && many_rows[i].len <= cap) {
			memcpy(out, many_rows[i].bytes, many_rows[i].len);
			*len = many_rows[i].len;
			return 1;
		}
	return 0;
}

static int many_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                     const uint8_t *bytes, size_t len)
{
	size_t i;

	(void)ctx;
	if (len > sizeof(many_rows[0].bytes))
		return 0;
	for (i = 0; i < many_used; i++)
		if (many_rows[i].slot == slot && memcmp(many_rows[i].id, subject, FZN_PUBKEY_LEN) == 0) {
			memcpy(many_rows[i].bytes, bytes, len);
			many_rows[i].len = len;
			return 1;
		}
	if (many_used == MANY_ROWS)
		return 0;
	many_rows[many_used].slot = slot;
	memcpy(many_rows[many_used].id, subject, FZN_PUBKEY_LEN);
	memcpy(many_rows[many_used].bytes, bytes, len);
	many_rows[many_used++].len = len;
	return 1;
}

static int many_each(void *ctx, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < many_used; i++)
		if (many_rows[i].slot == slot && !fn(arg, many_rows[i].id))
			break;
	return 1;
}

static void many_subject(size_t i, uint8_t subject[FZN_PUBKEY_LEN])
{
	memset(subject, 0x5a, FZN_PUBKEY_LEN);
	subject[0] = (uint8_t)(i >> 8);
	subject[1] = (uint8_t)i;
}

static void test_a_roster_of_thousands(const fzn_cap_id_t *cap)
{
	static struct node r;
	static fzn_node_roster_t writer, reader;
	static fzn_roster_entry_t big[4096], *grown_entries;
	static fzn_roster_writer_t big_writers[64], *grown_writers;
	fzn_persist_ops_t many = { 0 };
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t i, count = 0, entries = 0, writers = 0, grows = 0;
	fzn_node_roster_err_t err;
	int written = 1;

	many.ctx = NULL;
	many.load = many_load;
	many.save = many_save;
	many.each = many_each;
	CHECK(node_up(&r)
	              && fzn_node_roster_init(&writer, r.id.pubkey, cap, &r.sign, NULL, &hash_ops)
	                         == FZN_NODE_ROSTER_OK,
	      "fixture: the root and its roster");

	/* THE CONTROL: on its own tables the root's 129th add is not taken. */
	for (i = 0; i < FZN_NODE_ROSTER_ENTRIES && written; i++) {
		many_subject(i, subject);
		written = fzn_node_roster_write(&writer, &many, &r.id, NULL, &rng_ops, subject, 1,
		                                NULL, 1u) == FZN_NODE_ROSTER_OK;
	}
	many_subject(i, subject);
	CHECK(written
	              && fzn_node_roster_write(&writer, &many, &r.id, NULL, &rng_ops, subject, 1, NULL,
	                                       1u) == FZN_NODE_ROSTER_FULL
	              && many_used == FZN_NODE_ROSTER_ENTRIES
	              && fzn_node_roster_wants(&writer, &entries, &writers)
	              && entries == FZN_NODE_ROSTER_ENTRIES + 1u,
	      "the control: the root's own tables took more than they hold, or said nothing");

	/* GIVEN ROOM, it takes 3000. */
	CHECK(fzn_node_roster_use(&writer, big, 4096u, big_writers, 64u) == FZN_NODE_ROSTER_OK
	              && !fzn_node_roster_wants(&writer, &entries, &writers),
	      "the root's roster would not take tables of its caller's");
	for (; i < 3000u && written; i++) {
		many_subject(i, subject);
		written = fzn_node_roster_write(&writer, &many, &r.id, NULL, &rng_ops, subject, 1,
		                                NULL, 1u) == FZN_NODE_ROSTER_OK;
	}
	CHECK(written && many_used == 3000u && writer.roster.used == 3000u,
	      "the root did not write 3000 contacts on tables given room");

	/* A NODE COMING UP TO THEM grows by doubling until it holds them all. */
	CHECK(fzn_node_roster_init(&reader, r.id.pubkey, cap, &r.sign, NULL, &hash_ops)
	              == FZN_NODE_ROSTER_OK,
	      "fixture: the reader's roster");
	err = fzn_node_roster_load(&reader, &many, &count);
	while (err == FZN_NODE_ROSTER_FULL && fzn_node_roster_wants(&reader, &entries, &writers)
	       && grows < 8u) {
		fzn_roster_entry_t *e = calloc(2u * entries, sizeof(*e));
		fzn_roster_writer_t *w = calloc(2u * writers, sizeof(*w));

		if (!e || !w
		    || fzn_node_roster_use(&reader, e, 2u * entries, w, 2u * writers)
		               != FZN_NODE_ROSTER_OK) {
			free(e);
			free(w);
			break;
		}
		free(grown_entries);
		free(grown_writers);
		grown_entries = e;
		grown_writers = w;
		grows++;
		err = fzn_node_roster_load(&reader, &many, &count);
	}
	many_subject(2999u, subject);
	CHECK(err == FZN_NODE_ROSTER_OK && count == 3000u && reader.roster.used == 3000u
	              && grows >= 1u
	              && fzn_node_roster_standing(&reader, subject, NULL, 1u) == FZN_ROSTER_ACTIVE,
	      "a node coming up to 3000 contacts did not grow to hold them all");
	free(grown_entries);
	free(grown_writers);
	grown_entries = NULL;
	grown_writers = NULL;
}

/* REVOCATIONS OF THOUSANDS, sec 704: 1000 cast by a root come back into a
 * store sized by the rows, where 256 once refused the daemon its start. */
static void test_revocations_of_thousands(const fzn_cap_id_t *cap)
{
	static struct node r;
	static fzn_revocation_t first[256], *issued, *room;
	fzn_revocation_store_t cast, small, sized;
	fzn_persist_ops_t many = { 0 };
	uint8_t grantee[FZN_PUBKEY_LEN];
	size_t i, rows = 0, confirms = 0, count = 0;
	int revoked = 1;

	memset(many_rows, 0, sizeof(many_rows));
	many_used = 0;
	many.load = many_load;
	many.save = many_save;
	many.each = many_each;
	issued = calloc(1200u, sizeof(*issued));
	CHECK(issued && node_up(&r)
	              && fzn_revocation_store_init(&cast, issued, 1200u) == FZN_CHAIN_OK,
	      "fixture: the root and a store to cast into");
	for (i = 0; i < 1000u && revoked; i++) {
		many_subject(i, grantee);
		revoked = fzn_node_revoke(NULL, &r.id, r.id.pubkey, NULL, cap, grantee, 3000u + i,
		                          &cast, &many) == FZN_NODE_REVOKE_OK;
	}
	CHECK(revoked && cast.used == 1000u, "the root did not cast 1000 revocations");
	/* THE CONTROL: the old table's 256 are told there is too little room. */
	CHECK(fzn_revocation_store_init(&small, first, 256u) == FZN_CHAIN_OK
	              && fzn_node_revocations_load(&many, &small, r.id.pubkey, NULL, NULL, &r.sign,
	                                           &hash_ops, &count) == FZN_PERSIST_ERR_ROOM,
	      "a load of 1000 into 256 was not told it wants room");
	room = NULL;
	CHECK(fzn_node_revocations_rows(&many, &rows, &confirms, NULL) == FZN_PERSIST_OK && rows == 1000u
	              && confirms == 0u && (room = calloc(rows, sizeof(*room))) != NULL
	              && fzn_revocation_store_init(&sized, room, rows) == FZN_CHAIN_OK
	              && fzn_node_revocations_load(&many, &sized, r.id.pubkey, NULL, NULL, &r.sign,
	                                           &hash_ops, &count) == FZN_PERSIST_OK
	              && count == 1000u && (many_subject(999u, grantee), 1)
	              && fzn_revocation_covers(&sized, r.id.pubkey, cap, grantee),
	      "1000 revocations did not come back into a store sized by their rows");
	free(issued);
	free(room);
}

/* SUCCESSIONS OF HUNDREDS, sec 704: 300 re-keys by a root, past the set's
 * own 64, which once refused the 65th. */
static void test_successions_of_hundreds(void)
{
	static struct node r;
	static fzn_node_successions_t ns, again;
	static fzn_node_roots_t r_roots;
	static fzn_revocation_t rev_entries[8];
	fzn_succession_t *room = NULL, *sized = NULL;
	fzn_revocation_store_t revs;
	fzn_persist_ops_t many = { 0 };
	uint8_t old[FZN_PUBKEY_LEN], new_key[FZN_PUBKEY_LEN], now[FZN_PUBKEY_LEN];
	size_t i, rows = 0, count = 0;
	int issued = 1;

	memset(many_rows, 0, sizeof(many_rows));
	many_used = 0;
	many.load = many_load;
	many.save = many_save;
	many.each = many_each;
	/* NO JOURNAL HOOK: the node's journal here holds fewer records than
	 * this case makes, and the successions' table is what is tested. */
	CHECK(node_up(&r) && roots_of(&r_roots, r.id.pubkey, &r) == FZN_NODE_ROOTS_OK
	              && (r_roots.logged = NULL, 1)
	              && fzn_node_successions_init(&ns, &hash_ops) == FZN_NODE_REVOKE_OK
	              && fzn_revocation_store_init(&revs, rev_entries, 8) == FZN_CHAIN_OK,
	      "fixture: the root, its successions and a revocation store");
	for (i = 0; i < FZN_NODE_SUCCESSIONS_MAX && issued; i++) {
		many_subject(i, old);
		many_subject(1000u + i, new_key);
		issued = fzn_node_succession_issue(&ns, &r_roots, &many, &r.id, NULL, &revs, r.id.pubkey,
		                                   old, new_key, NULL, NULL) == FZN_NODE_REVOKE_OK;
	}
	many_subject(i, old);
	many_subject(1000u + i, new_key);
	CHECK(issued
	              && fzn_node_succession_issue(&ns, &r_roots, &many, &r.id, NULL, &revs, r.id.pubkey,
	                                           old, new_key, NULL, NULL) == FZN_NODE_REVOKE_FULL,
	      "the control: the set's own 64 took a 65th, or did not say it was full");
	room = calloc(512u, sizeof(*room));
	CHECK(room && fzn_node_successions_use(&ns, room, 512u) == FZN_NODE_REVOKE_OK,
	      "the set would not move onto a table of its caller's");
	for (; i < 300u && issued; i++) {
		many_subject(i, old);
		many_subject(1000u + i, new_key);
		issued = fzn_node_succession_issue(&ns, &r_roots, &many, &r.id, NULL, &revs, r.id.pubkey,
		                                   old, new_key, NULL, NULL) == FZN_NODE_REVOKE_OK;
	}
	many_subject(0u, old);
	many_subject(1000u, new_key);
	CHECK(issued && ns.set.used == 300u
	              && fzn_node_successions_resolve(&ns, &revs, r.id.pubkey, old, now)
	              && memcmp(now, new_key, FZN_PUBKEY_LEN) == 0,
	      "given room, the root did not make 300 successions, or forgot the first");
	CHECK(fzn_node_successions_init(&again, &hash_ops) == FZN_NODE_REVOKE_OK
	              && fzn_node_successions_load(&again, &many, &revs, r.id.pubkey, &r.sign, &count)
	                         == FZN_PERSIST_ERR_ROOM,
	      "a load of 300 into 64 was not told it wants room");
	CHECK(fzn_node_successions_init(&again, &hash_ops) == FZN_NODE_REVOKE_OK
	              && fzn_node_successions_rows(&many, &rows) == FZN_PERSIST_OK && rows == 300u
	              && (sized = calloc(rows, sizeof(*sized))) != NULL
	              && fzn_node_successions_use(&again, sized, rows) == FZN_NODE_REVOKE_OK
	              && fzn_node_successions_load(&again, &many, &revs, r.id.pubkey, &r.sign, &count)
	                         == FZN_PERSIST_OK
	              && count == 300u && (many_subject(299u, old), 1)
	              && fzn_node_successions_resolve(&again, &revs, r.id.pubkey, old, now)
	              && (many_subject(1299u, new_key), memcmp(now, new_key, FZN_PUBKEY_LEN) == 0)
	              && (many_subject(0u, old), fzn_node_successions_resolve(&again, &revs,
	                                                                      r.id.pubkey, old, now)),
	      "300 successions did not come back, first and last, into a set sized by their rows");
	free(room);
	free(sized);
}

int main(void)
{
	static struct node node, device, stranger;
	fzn_prekey_record_t device_record;
	fzn_cap_id_t cap, other;
	uint8_t card[FZN_PROVISION_MAX_LEN];
	size_t card_len = 0;
	uint8_t send_key[FZN_AEAD_KEY_LEN], send_ckey[FZN_COMMITMENT_KEY_LEN];
	uint8_t root[FZN_PUBKEY_LEN];
	fzn_chain_hop_t device_hop;
	static fzn_node_peer_t peers[2];
	size_t loaded = 0;

	fzn_hash_monocypher_init(&hash_ops);
	fzn_agree_monocypher_init(&agree_ops);
	fzn_random_system_init(&rng_ops);

	CHECK(node_up(&node) && node_up(&device) && node_up(&stranger),
	      "fixture: three nodes would not come up");
	CHECK(fzn_prekey_open(device.id.prekey_record, FZN_PREKEY_LEN_TOTAL, &device_record)
	              == FZN_PREKEY_OK,
	      "fixture: the device's prekey record does not open");
	CHECK(fzn_service_capability(7u, 3u, NULL, 0, &hash_ops, &cap) == FZN_CHAIN_OK
	              && fzn_service_capability(7u, 4u, NULL, 0, &hash_ops, &other) == FZN_CHAIN_OK,
	      "fixture: capabilities would not derive");

	/* ---- THE PAIRING. */
	node.store.saves = 0;
	CHECK(fzn_node_pair(&node.id, node.id.pubkey, &cap, NULL, 0, &node.ops, device_record, 2000u,
	                    2000u + 86400u, card, sizeof(card), &card_len) == FZN_NODE_PAIR_OK,
	      "a node would not pair a device");
	CHECK(card_len == FZN_PROVISION_LEN(1, 0), "the card is not a whole one-hop card");

	/* ---- THE DEVICE'S SIDE: it accepts, and the root it learns is the node. */
	CHECK(fzn_node_accept_card(&device.id, card, card_len, 2100u, send_key, send_ckey, root,
	                           &device_hop) == FZN_NODE_PROVISION_OK,
	      "the device refused the node's card");
	CHECK(memcmp(root, node.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "the card names a root that is not the node");

	/* ---- THE NODE'S SIDE, read back through the loader the daemon uses. */
	CHECK(fzn_node_peers_load(&node.ops, peers, 2, &loaded) == FZN_PERSIST_OK && loaded == 1u,
	      "the node does not hold exactly one peer after pairing one device");
	CHECK(memcmp(peers[0].sender, device.id.pubkey, FZN_PUBKEY_LEN) == 0,
	      "the saved peer is not the device");
	CHECK(memcmp(peers[0].recv_key, send_key, FZN_AEAD_KEY_LEN) == 0
	              && memcmp(peers[0].recv_ckey, send_ckey, FZN_COMMITMENT_KEY_LEN) == 0,
	      "the device's send keys are not the node's receive keys for it, so nothing "
	      "the device seals will open");

	/* ---- AND THE NODE'S OWN CHECK GRANTS IT, for this capability only. */
	CHECK(node_decides(&node, &cap, &peers[0], 3000u) == FZN_AUTHZ_GRANTED_BY_CHAIN,
	      "the node's own authorisation check refuses the device it just paired");
	CHECK(node_decides(&node, &other, &peers[0], 3000u) == FZN_AUTHZ_DENIED,
	      "the control: the paired device was granted a capability it was not given");

	/* ---- THE DEVICE KEEPS ITS HALF, and a stranger cannot take it. */
	{
		fzn_node_pairing_t kept, back;
		uint8_t blob[FZN_NODE_PAIRING_BLOB_MAX];
		size_t blob_len = 0;

		stranger.store.saves = 0;
		CHECK(fzn_node_pairing_accept(&stranger.id, card, card_len, 2100u, &stranger.ops,
		                              &kept) == FZN_NODE_PAIR_REFUSED,
		      "a node accepted a card made for another device");
		CHECK(stranger.store.saves == 0u, "a refused card was saved");

		device.store.saves = 0;
		CHECK(fzn_node_pairing_accept(&device.id, card, card_len, 2100u, &device.ops, &kept)
		              == FZN_NODE_PAIR_OK,
		      "the device would not accept the node's card");
		CHECK(device.store.saves == 1u, "accepting did not store exactly one pairing");
		CHECK(memcmp(kept.node, node.id.pubkey, FZN_PUBKEY_LEN) == 0
		              && memcmp(kept.capability.b, cap.b, FZN_CAP_ID_LEN) == 0
		              && memcmp(kept.send_key, send_key, FZN_AEAD_KEY_LEN) == 0,
		      "the stored pairing is not the node, the grant and the session accepted");
		CHECK(fzn_node_pairing_load(&device.ops, node.id.pubkey, &back) == FZN_PERSIST_OK
		              && memcmp(&back, &kept, sizeof(back)) == 0,
		      "the pairing did not come back as it was stored");

		/* THE BYTES, AT THE OFFSETS persist_wire.situ STATES: node at 2,
		 * capability at 34, keys at 66 and 98, the hop count at 130 and
		 * the chain from 131. */
		CHECK(fzn_node_pairing_pack(&kept, blob, sizeof(blob), &blob_len) == FZN_PERSIST_OK
		              && blob_len == 310u && blob[0] == 1u && blob[1] == 7u
		              && memcmp(blob + 2, kept.node, 32) == 0
		              && memcmp(blob + 34, kept.capability.b, 32) == 0
		              && memcmp(blob + 66, kept.send_key, 32) == 0
		              && memcmp(blob + 98, kept.send_ckey, 32) == 0
		              && blob[130] == 1u
		              && memcmp(blob + 131, kept.chain[0], FZN_HOP_LEN) == 0,
		      "the pairing blob is not laid out as persist_wire.situ describes it");

		/* TWO COPIES OF THE CAPABILITY MUST AGREE, or the blob has two
		 * encodings. */
		blob[34] ^= 0x01u;
		CHECK(fzn_node_pairing_open(blob, blob_len, &back) == FZN_PERSIST_ERR_SHAPE,
		      "a pairing whose capability disagrees with its own hop opened");
		blob[34] ^= 0x01u;

		/* THE ESTATE'S PAIRING AMONG MANY, sec 704: a node holds one to each
		 * node it reaches, and past sixteen the search once failed, leaving a
		 * member at its start without the pairing it acts through. Forty
		 * that do not qualify, each the device's own pairing filed under
		 * another node with its last hop not to be passed on, and the one
		 * that does among them: the same pairing, its last hop one that may
		 * be -- the search reads the hops' fields, which a pairing's own
		 * acceptance verified. */
		{
			fzn_persist_ops_t many;
			fzn_node_pairing_t decoy, estate, found;
			uint8_t root_key[FZN_PUBKEY_LEN], dblob[FZN_NODE_PAIRING_BLOB_MAX];
			size_t k, dlen = 0, saved = 0;

			memset(&many, 0, sizeof(many));
			many.load = walk_load;
			many.save = walk_save;
			many.each = walk_each;
			walk_used = 0;
			memcpy(root_key, kept.chain[0] + FZN_HOP_OFF_GRANTOR, FZN_PUBKEY_LEN);
			for (k = 0; k < 40u; k++) {
				decoy = kept;
				decoy.node[0] ^= (uint8_t)(k + 1u);
				decoy.node[1] ^= 0x5au;
				decoy.chain[decoy.hop_count - 1u][FZN_HOP_OFF_DELEGABLE] = 0u;
				saved += (size_t)(fzn_node_pairing_pack(&decoy, dblob, sizeof(dblob), &dlen)
				                          == FZN_PERSIST_OK
				                  && walk_save(NULL, FZN_PERSIST_PAIRED_NODE, decoy.node,
				                               dblob, dlen));
			}
			estate = kept;
			estate.chain[estate.hop_count - 1u][FZN_HOP_OFF_DELEGABLE] = 1u;
			saved += (size_t)(fzn_node_pairing_pack(&estate, dblob, sizeof(dblob), &dlen)
			                          == FZN_PERSIST_OK
			                  && walk_save(NULL, FZN_PERSIST_PAIRED_NODE, estate.node, dblob,
			                               dlen));
			CHECK(saved == 41u
			              && fzn_node_pairing_estate(&many, root_key, device.id.pubkey, &found)
			                         == FZN_PERSIST_OK
			              && memcmp(found.node, kept.node, FZN_PUBKEY_LEN) == 0,
			      "the estate's pairing among 41 was not found");
			fzn_wipe(&decoy, sizeof(decoy));
			fzn_wipe(&estate, sizeof(estate));
			fzn_wipe(&found, sizeof(found));
		}

		/* FILED UNDER ONE NODE AND NAMING ANOTHER is refused. */
		CHECK(mem_save(&device.store, FZN_PERSIST_PAIRED_NODE, stranger.id.pubkey, blob,
		               blob_len)
		              && fzn_node_pairing_load(&device.ops, stranger.id.pubkey, &back)
		                         == FZN_PERSIST_ERR_SHAPE,
		      "a pairing filed under one node and naming another loaded");
		fzn_wipe(&kept, sizeof(kept));
		fzn_wipe(&back, sizeof(back));
	}

	test_paired_stores_talk(&node, &device, &cap);
	test_an_estate(&cap);
	test_votes_travel(&cap);
	test_several_roots_at_a_node(&cap);
	test_a_node_acts_as_a_root();
	test_a_stolen_root_marked_by_hand();
	test_no_line_at_a_lost_act();
	test_a_card_proves_its_root(&cap);
	test_a_node_pairs_through_its_root_key(&cap);
	test_confirmations_travel();
	test_admins_at_the_node(&cap);
	test_the_estates_k_travels();
	test_an_admin_sets_retention(&cap);
	test_contacts_travel(&cap);
	test_a_removal_that_will_not_read(&cap);
	test_a_roster_of_thousands(&cap);
	test_revocations_of_thousands(&cap);
	test_successions_of_hundreds();
	test_a_revoked_members_contacts_to_the_line(&cap);
	test_a_device_rekeyed(&cap);
	test_a_node_pairs_as_a_root_by_identity(&cap);

	/* ---- A NODE THAT IS NOT ITS OWN ROOT PAIRS NOTHING, and writes nothing. */
	stranger.store.saves = 0;
	CHECK(fzn_node_pair(&stranger.id, node.id.pubkey, &cap, NULL, 0, &stranger.ops, device_record,
	                    2000u, 0u, card, sizeof(card), &card_len) == FZN_NODE_PAIR_NOT_ROOT,
	      "a node whose root is another key paired a device");
	CHECK(stranger.store.saves == 0u && peers_held(&stranger.store) == 0u && card_len == 0u,
	      "a refused pairing saved a peer or left a card");

	/* ---- A PREKEY THAT DOES NOT VERIFY PAIRS NOTHING. */
	{
		uint8_t forged[FZN_PREKEY_LEN_TOTAL];
		fzn_prekey_record_t forged_record;

		memcpy(forged, device.id.prekey_record, sizeof(forged));
		forged[FZN_PREKEY_LEN_TOTAL - 1u] ^= 0x01u;
		CHECK(fzn_prekey_open(forged, sizeof(forged), &forged_record) == FZN_PREKEY_OK,
		      "fixture: the forged record no longer opens, so the case is about shape");
		stranger.store.saves = 0;
		CHECK(fzn_node_pair(&stranger.id, stranger.id.pubkey, &cap, NULL, 0, &stranger.ops,
		                    forged_record, 2000u, 0u, card, sizeof(card), &card_len)
		              == FZN_NODE_PAIR_DEVICE,
		      "a device whose prekey signature is broken was paired");
		CHECK(stranger.store.saves == 0u && card_len == 0u,
		      "a refused device was saved or given a card");
	}

	/* ---- A STORE THAT REFUSES GETS NO CARD: no card for a device the node
	 * does not hold. */
	stranger.store.refuse_saves = 1;
	CHECK(fzn_node_pair(&stranger.id, stranger.id.pubkey, &cap, NULL, 0, &stranger.ops, device_record,
	                    2000u, 0u, card, sizeof(card), &card_len) == FZN_NODE_PAIR_STORE,
	      "a pairing the store refused was reported as anything but the store's");
	CHECK(card_len == 0u, "a card was made for a device the node could not save");

	CHECK(fzn_node_pair(NULL, node.id.pubkey, &cap, NULL, 0, &node.ops, device_record, 1u, 0u, card,
	                    sizeof(card), &card_len) == FZN_NODE_PAIR_MALFORMED,
	      "a null identity was accepted");
	CHECK(strcmp(fzn_node_pair_err_str(FZN_NODE_PAIR_STORE),
	             fzn_node_pair_err_str(FZN_NODE_PAIR_CARD)) != 0,
	      "two refusals share a sentence");

	fzn_sign_monocypher_wipe(&node.signer);
	fzn_sign_monocypher_wipe(&device.signer);
	fzn_sign_monocypher_wipe(&stranger.signer);
	printf("pair_test: %d checks, %d failure(s)\n", checks, failures);
	return failures == 0 ? 0 : 1;
}
