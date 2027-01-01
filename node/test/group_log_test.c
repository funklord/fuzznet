/* node group_log_test -- a group's log, sec 626: an act's encoding and
 * signature, who may do what, the admin set changed only by a majority, a
 * fork settled by the lower hash wherever it arrives first, and the log as
 * the store keeps it. A stub signature keyed by a key's first byte, as
 * contact_request_test's, and a stub hash. Each user's root is its own
 * host, so a signer's proof needs no chain. */

#include "../group_log.h"
#include "../types.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL group_log_test.c:%d: %s\n", __LINE__, what); \
		}                                                                          \
	} while (0)

static void mac(uint8_t *out, size_t out_len, uint64_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

static uint8_t signing_as;

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	mac(sig, FZN_SIG_LEN, signing_as, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	mac(want, FZN_SIG_LEN, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static int stub_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	(void)ctx;
	mac(out, out_len, 0x1234u, in, in_len);
	return 1;
}

static const fzn_sign_ops_t SIGN = { stub_verify, stub_sign, NULL };
static const fzn_hash_ops_t HASH = { stub_hash, NULL };

/* ---- a store of every slot ---------------------------------------------- */

#define ROWS 64u
#define ROW_MAX 16384u

static struct {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[32];
	uint8_t bytes[ROW_MAX];
	size_t len;
} rows[ROWS];

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0
		    && rows[i].len <= cap) {
			memcpy(out, rows[i].bytes, rows[i].len);
			*len = rows[i].len;
			return 1;
		}
	return 0;
}

/* A CRASH, as the store sees one: armed, the first save of a group after a
 * save of an act is refused, and the store is then as it was left. */
static int cut_after_act, act_seen;

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	size_t i, free_one = ROWS;

	(void)ctx;
	if (len > ROW_MAX)
		return 0;
	if (cut_after_act) {
		if (slot == FZN_PERSIST_GROUP_ACT)
			act_seen = 1;
		else if (slot == FZN_PERSIST_GROUP && act_seen) {
			cut_after_act = act_seen = 0;
			return 0;
		}
	}
	for (i = 0; i < ROWS; i++) {
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0)
			break;
		if (!rows[i].used && free_one == ROWS)
			free_one = i;
	}
	if (i == ROWS)
		i = free_one;
	if (i == ROWS)
		return 0;
	rows[i].used = 1;
	rows[i].slot = slot;
	memcpy(rows[i].subject, subject, 32u);
	memcpy(rows[i].bytes, bytes, len);
	rows[i].len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot) {
			if (n == max)
				return 0;
			memcpy(out + 32u * n++, rows[i].subject, 32u);
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0)
			rows[i].used = 0;
	return 1;
}

static const fzn_persist_ops_t STORE = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

static size_t rows_in(fzn_persist_slot_t slot)
{
	size_t i, n = 0;

	for (i = 0; i < ROWS; i++)
		n += rows[i].used && rows[i].slot == slot;
	return n;
}

/* ---- fixtures ----------------------------------------------------------- */

static fzn_cap_id_t member;
static fzn_group_log_ops_t OPS;

/* THE ACTS A FORK DROPPED, as the log reports them. */
static size_t n_dropped;
static uint8_t first_dropped[32];

static void on_dropped(void *ctx, const uint8_t *bytes, size_t len)
{
	fzn_group_act_t a;

	(void)ctx;
	if (n_dropped++ == 0u && fzn_group_act_decode(bytes, len, &a) == FZN_GROUP_ACT_OK)
		(void)fzn_group_act_hash(&a, &HASH, first_dropped);
}

static void root_of(uint8_t out[32], uint8_t user)
{
	memset(out, user, 32u);
}

/* AN ACT by user `user` -- whose root is its own host -- of `kind` on
 * `subject`, at place `seq` after `prev`, in group `group`, signed. */
static void act(fzn_group_act_t *a, uint8_t kind, uint8_t user, const uint8_t *group, uint32_t seq,
                const uint8_t *prev, const uint8_t *subject)
{
	uint8_t agree[FZN_PREKEY_LEN];

	memset(a, 0, sizeof(*a));
	a->kind = kind;
	a->seq = seq;
	if (group)
		memcpy(a->group, group, 32u);
	if (prev)
		memcpy(a->prev, prev, 32u);
	if (subject)
		memcpy(a->subject, subject, 32u);
	a->at = 5000u;
	root_of(a->signer.owner, user);
	memset(agree, user ^ 0x5au, sizeof(agree));
	signing_as = user;
	(void)fzn_prekey_issue(a->signer.owner, agree, 1000u, &SIGN, a->signer.record);
	(void)fzn_group_act_sign(a, &SIGN);
}

static void hash_of(const fzn_group_act_t *a, uint8_t out[32])
{
	(void)fzn_group_act_hash(a, &HASH, out);
}

/* `a` applied to `g`, by hash. */
static fzn_group_log_err_t apply(fzn_group_t *g, const fzn_group_act_t *a)
{
	uint8_t h[32];

	hash_of(a, h);
	return fzn_group_apply(g, a, h);
}

/* `a` offered to the store. */
static fzn_group_log_err_t offer(const fzn_group_act_t *a, fzn_group_offer_t *did, size_t *dropped)
{
	uint8_t bytes[FZN_GROUP_ACT_MAX];
	size_t n = 0;

	(void)fzn_group_act_encode(a, bytes, sizeof(bytes), &n);
	return fzn_group_log_offer(&OPS, bytes, n, did, dropped);
}

/* THE NEXT ACT on `g`, by `user`. */
static fzn_group_log_err_t next(fzn_group_t *g, uint8_t kind, uint8_t user, const uint8_t *subject)
{
	fzn_group_act_t a;

	act(&a, kind, user, g->id, g->seq, g->head, subject);
	return apply(g, &a);
}

/* ---- tests -------------------------------------------------------------- */

static void test_an_act_is_its_signers(void)
{
	fzn_group_act_t a, back;
	uint8_t bytes[FZN_GROUP_ACT_MAX], nonce[32];
	size_t n = 0;

	memset(nonce, 0x99, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	CHECK(fzn_group_act_encode(&a, bytes, sizeof(bytes), &n) == FZN_GROUP_ACT_OK
	              && fzn_group_act_decode(bytes, n, &back) == FZN_GROUP_ACT_OK
	              && memcmp(&back.subject, nonce, 32u) == 0 && back.kind == a.kind
	              && memcmp(back.signer.owner, a.signer.owner, 32u) == 0,
	      "an act did not read back as itself");
	CHECK(fzn_group_act_verify(&back, &SIGN, &member) == FZN_GROUP_ACT_OK,
	      "an act signed by its signer's host did not hold");
	CHECK(fzn_group_act_decode(bytes, n - 1u, &back) == FZN_GROUP_ACT_ERR_SHAPE,
	      "an act a byte short read");
	bytes[n] = 0u;
	CHECK(fzn_group_act_decode(bytes, n + 1u, &back) == FZN_GROUP_ACT_ERR_SHAPE, "an act with a byte after it read: one act, two hashes");
	bytes[3] ^= 1u; /* its place */
	CHECK(fzn_group_act_decode(bytes, n, &back) == FZN_GROUP_ACT_OK
	              && fzn_group_act_verify(&back, &SIGN, &member) == FZN_GROUP_ACT_ERR_REFUSED,
	      "an act altered after signing held");
	a.signer.owner[0] ^= 1u; /* claimed for another user */
	CHECK(fzn_group_act_verify(&a, &SIGN, &member) == FZN_GROUP_ACT_ERR_REFUSED,
	      "an act claimed for a user whose host did not sign it held");
	/* SIGNED WHOLE by a host that is not the user's: the signature holds,
	 * and only the proof -- the host is neither the root nor chained from
	 * it -- tells the act is not that user's. */
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	root_of(a.signer.owner, 0x22u);
	signing_as = 0x11u;
	(void)fzn_group_act_sign(&a, &SIGN);
	CHECK(fzn_group_act_verify(&a, &SIGN, &member) == FZN_GROUP_ACT_ERR_REFUSED,
	      "an act signed by a host with no proof for the user it names held");
}

static void test_who_may_do_what(void)
{
	static fzn_group_t g;
	fzn_group_act_t a;
	uint8_t nonce[32], u1[32], u2[32], u3[32];
	uint32_t epoch;

	root_of(u1, 0x11u);
	root_of(u2, 0x22u);
	root_of(u3, 0x33u);
	memset(nonce, 0x01, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	CHECK(apply(&g, &a) == FZN_GROUP_LOG_OK && g.seq == 1u && g.n_members == 1u
	              && fzn_group_is_admin(&g, u1) && g.backfill == 1u,
	      "a group made did not have its maker as member and admin, backfilling");
	hash_of(&a, nonce);
	CHECK(memcmp(g.id, nonce, 32u) == 0, "a group's id is not its create act's hash");
	epoch = g.epoch;
	CHECK(next(&g, FZN_GROUP_ACT_ADD, 0x11u, u2) == FZN_GROUP_LOG_OK
	              && fzn_group_is_member(&g, u2) && g.epoch == epoch + 1u,
	      "an admin's add did not add, or did not move the epoch");
	CHECK(next(&g, FZN_GROUP_ACT_ADD, 0x22u, u3) == FZN_GROUP_LOG_ERR_DENIED,
	      "a member who is not an admin added someone");
	CHECK(next(&g, FZN_GROUP_ACT_ADD, 0x11u, u2) == FZN_GROUP_LOG_ERR_MOOT,
	      "a member added twice");
	CHECK(next(&g, FZN_GROUP_ACT_LEAVE, 0x11u, u2) == FZN_GROUP_LOG_ERR_DENIED,
	      "one user left a group for another");
	CHECK(next(&g, FZN_GROUP_ACT_LEAVE, 0x11u, u1) == FZN_GROUP_LOG_ERR_DENIED,
	      "the last admin left");
	CHECK(next(&g, FZN_GROUP_ACT_SET, 0x22u, NULL) == FZN_GROUP_LOG_ERR_DENIED,
	      "a member who is not an admin set a setting");
	act(&a, FZN_GROUP_ACT_SET, 0x11u, g.id, g.seq, g.head, NULL);
	a.setting = FZN_GROUP_SETTING_BACKFILL;
	a.value = 0u;
	(void)fzn_group_act_sign(&a, &SIGN);
	CHECK(apply(&g, &a) == FZN_GROUP_LOG_OK && g.backfill == 0u,
	      "an admin did not turn backfill off");
	epoch = g.epoch;
	CHECK(next(&g, FZN_GROUP_ACT_LEAVE, 0x22u, u2) == FZN_GROUP_LOG_OK
	              && !fzn_group_is_member(&g, u2) && g.epoch == epoch + 1u,
	      "a member did not leave, or the epoch did not move");
	/* NOT AT THE HEAD: a stale place, or a head that is not this one. */
	act(&a, FZN_GROUP_ACT_ADD, 0x11u, g.id, g.seq - 1u, g.head, u3);
	CHECK(apply(&g, &a) == FZN_GROUP_LOG_ERR_NOT_NEXT, "an act at a stale place applied");
	act(&a, FZN_GROUP_ACT_ADD, 0x11u, g.id, g.seq, nonce, u3);
	CHECK(apply(&g, &a) == FZN_GROUP_LOG_ERR_NOT_NEXT, "an act after another head applied");
	/* THE LAST ADMIN, ALONE NOW, MAY LEAVE, sec 1096: the group ends, and a
	 * host holding an older copy learns it rather than giving it back. */
	epoch = g.epoch;
	CHECK(next(&g, FZN_GROUP_ACT_LEAVE, 0x11u, u1) == FZN_GROUP_LOG_OK && g.n_members == 0u
	              && g.n_admins == 0u && g.epoch == epoch + 1u,
	      "the last admin, alone, could not leave");
	CHECK(next(&g, FZN_GROUP_ACT_ADD, 0x11u, u2) == FZN_GROUP_LOG_ERR_DENIED,
	      "an admin who left still added someone");
}

static void test_the_admins_change_by_a_majority(void)
{
	static fzn_group_t g;
	fzn_group_act_t a;
	uint8_t nonce[32], u1[32], u2[32], u3[32], proposal[32];

	root_of(u1, 0x11u);
	root_of(u2, 0x22u);
	root_of(u3, 0x33u);
	memset(nonce, 0x02, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)apply(&g, &a);
	(void)next(&g, FZN_GROUP_ACT_ADD, 0x11u, u2);
	(void)next(&g, FZN_GROUP_ACT_ADD, 0x11u, u3);
	CHECK(next(&g, FZN_GROUP_ACT_ADMIN_ADD, 0x11u, u2) == FZN_GROUP_LOG_OK
	              && fzn_group_is_admin(&g, u2) && g.n_proposals == 0u,
	      "the only admin's proposal, a majority of one, did not carry");
	act(&a, FZN_GROUP_ACT_ADMIN_ADD, 0x11u, g.id, g.seq, g.head, u3);
	hash_of(&a, proposal);
	CHECK(apply(&g, &a) == FZN_GROUP_LOG_OK && !fzn_group_is_admin(&g, u3)
	              && g.n_proposals == 1u,
	      "one of two admins made an admin alone");
	CHECK(next(&g, FZN_GROUP_ACT_APPROVE, 0x11u, proposal) == FZN_GROUP_LOG_ERR_MOOT,
	      "an admin's approval of its own proposal counted twice");
	CHECK(next(&g, FZN_GROUP_ACT_APPROVE, 0x33u, proposal) == FZN_GROUP_LOG_ERR_DENIED,
	      "a member who is not an admin approved");
	CHECK(next(&g, FZN_GROUP_ACT_APPROVE, 0x22u, proposal) == FZN_GROUP_LOG_OK
	              && fzn_group_is_admin(&g, u3) && g.n_proposals == 0u,
	      "two of two admins did not make an admin");
	/* THREE ADMINS: removing one needs two. */
	CHECK(next(&g, FZN_GROUP_ACT_ADMIN_REMOVE, 0x11u, u3) == FZN_GROUP_LOG_OK
	              && fzn_group_is_admin(&g, u3),
	      "one of three admins removed an admin alone");
	CHECK(next(&g, FZN_GROUP_ACT_REMOVE, 0x11u, u3) == FZN_GROUP_LOG_ERR_DENIED,
	      "an admin was removed as a member, the admin set's side door");
	CHECK(next(&g, FZN_GROUP_ACT_ADMIN_REMOVE, 0x22u, u3) == FZN_GROUP_LOG_OK
	              && !fzn_group_is_admin(&g, u3) && fzn_group_is_member(&g, u3),
	      "the same removal proposed by a second admin did not carry as an approval");
	CHECK(next(&g, FZN_GROUP_ACT_REMOVE, 0x22u, u3) == FZN_GROUP_LOG_OK
	              && !fzn_group_is_member(&g, u3),
	      "a former admin could not be removed as a member");
	/* AN ADMIN LEAVING ends the open proposals: their majority is gone. */
	(void)next(&g, FZN_GROUP_ACT_ADD, 0x11u, u3);
	(void)next(&g, FZN_GROUP_ACT_ADMIN_ADD, 0x11u, u3);
	CHECK(g.n_proposals == 1u && next(&g, FZN_GROUP_ACT_LEAVE, 0x22u, u2) == FZN_GROUP_LOG_OK
	              && g.n_proposals == 0u && g.n_admins == 1u,
	      "an admin leaving did not end the open proposals");
}

/* EVERY BOUND AT ITS EDGE, sec 689's scale bar for groups (sec 839): the
 * last member, admin, open proposal and host each taken, the next refused
 * FULL, and a refused act leaves the log where it was -- its head and its
 * place unmoved, so every host refuses it alike. */
static void test_the_bounds_hold_at_their_edges(void)
{
	static fzn_group_t g, before;
	fzn_group_act_t a;
	uint8_t nonce[32], who[32];
	size_t i;
	uint8_t u, adm;

	/* MEMBERS: the maker and 255 more, then one past. Members are added
	 * by root and need not sign, so their roots are two bytes apart. */
	memset(nonce, 0x41, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)apply(&g, &a);
	/* SET UP TO ONE SHORT OF THE BOUND, as an act apiece would take hours, sec 930. */
	for (i = 1u; i + 1u < FZN_GROUP_MEMBERS_MAX; i++) {
		memset(g.members[i], 0xa0, FZN_PUBKEY_LEN);
		g.members[i][0] = (uint8_t)i;
		g.members[i][1] = (uint8_t)(i >> 8);
	}
	g.n_members = FZN_GROUP_MEMBERS_MAX - 1u;
	memset(who, 0xa1, sizeof(who));
	CHECK(next(&g, FZN_GROUP_ACT_ADD, 0x11u, who) == FZN_GROUP_LOG_OK
	              && g.n_members == FZN_GROUP_MEMBERS_MAX,
	      "a group did not take its last member");
	before = g;
	memset(who, 0xb0, sizeof(who));
	CHECK(next(&g, FZN_GROUP_ACT_ADD, 0x11u, who) == FZN_GROUP_LOG_ERR_FULL
	              && g.n_members == FZN_GROUP_MEMBERS_MAX && g.seq == before.seq
	              && memcmp(g.head, before.head, 32u) == 0 && g.epoch == before.epoch,
	      "a member past the bound was taken, or its refusal moved the log");

	/* ADMINS: 0x21 to 0x2f made admins beside the maker, each by every
	 * admin proposing it in turn until a majority carries it; 16 in all,
	 * and a seventeenth refused. */
	memset(nonce, 0x42, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)apply(&g, &a);
	for (u = 0x21u; u <= 0x30u; u++) {
		root_of(who, u);
		(void)next(&g, FZN_GROUP_ACT_ADD, 0x11u, who);
	}
	for (u = 0x21u; u <= 0x2fu; u++) {
		root_of(who, u);
		for (adm = 0x11u; !fzn_group_is_admin(&g, who) && adm < u; adm++) {
			uint8_t root[32];

			root_of(root, adm);
			if (fzn_group_is_admin(&g, root))
				(void)next(&g, FZN_GROUP_ACT_ADMIN_ADD, adm, who);
		}
	}
	CHECK(g.n_admins == FZN_GROUP_ADMINS_MAX, "a group did not take its last admin");
	root_of(who, 0x30u);
	before = g;
	CHECK(next(&g, FZN_GROUP_ACT_ADMIN_ADD, 0x11u, who) == FZN_GROUP_LOG_ERR_FULL
	              && g.n_admins == FZN_GROUP_ADMINS_MAX && g.n_proposals == 0u
	              && g.seq == before.seq,
	      "an admin past the bound was proposed, or its refusal moved the log");

	/* OPEN PROPOSALS: two admins, so each needs both; eight left open,
	 * and a ninth refused. */
	memset(nonce, 0x43, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)apply(&g, &a);
	for (u = 0x21u; u <= 0x2au; u++) {
		root_of(who, u);
		(void)next(&g, FZN_GROUP_ACT_ADD, 0x11u, who);
	}
	root_of(who, 0x21u);
	(void)next(&g, FZN_GROUP_ACT_ADMIN_ADD, 0x11u, who);
	for (u = 0x22u; u < 0x22u + FZN_GROUP_PROPOSALS_MAX; u++) {
		root_of(who, u);
		(void)next(&g, FZN_GROUP_ACT_ADMIN_ADD, 0x11u, who);
	}
	CHECK(g.n_admins == 2u && g.n_proposals == FZN_GROUP_PROPOSALS_MAX,
	      "a group did not hold its last open proposal");
	root_of(who, 0x2au);
	before = g;
	CHECK(next(&g, FZN_GROUP_ACT_ADMIN_ADD, 0x11u, who) == FZN_GROUP_LOG_ERR_FULL
	              && g.n_proposals == FZN_GROUP_PROPOSALS_MAX && g.seq == before.seq,
	      "a proposal past the bound was opened, or its refusal moved the log");

	/* HOSTS: the table filled to its bound by hand -- a member's own host
	 * is its root here, so 512 would need chains -- and a member's host
	 * naming itself then refused. */
	memset(nonce, 0x44, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)apply(&g, &a);
	root_of(who, 0x21u);
	(void)next(&g, FZN_GROUP_ACT_ADD, 0x11u, who);
	for (i = g.n_hosts; i < FZN_GROUP_HOSTS_MAX; i++) {
		memset(g.hosts[i].key, 0xc0, FZN_PUBKEY_LEN);
		g.hosts[i].key[0] = (uint8_t)i;
		g.hosts[i].key[1] = (uint8_t)(i >> 8);
		memcpy(g.hosts[i].owner, g.hosts[0].owner, FZN_PUBKEY_LEN);
	}
	g.n_hosts = FZN_GROUP_HOSTS_MAX;
	before = g;
	CHECK(next(&g, FZN_GROUP_ACT_HOST, 0x21u, NULL) == FZN_GROUP_LOG_ERR_FULL
	              && g.n_hosts == FZN_GROUP_HOSTS_MAX && g.seq == before.seq,
	      "a host past the bound was listed, or its refusal moved the log");
}

static void test_a_fork_keeps_the_lower_hash(void)
{
	fzn_group_act_t create, add2, x, y, after;
	static fzn_group_t g;
	fzn_group_offer_t did;
	uint8_t nonce[32], u2[32], u3[32], u4[32], id[32], hx[32], hy[32];
	const fzn_group_act_t *low, *high;
	size_t dropped = 0;
	int round;

	root_of(u2, 0x22u);
	root_of(u3, 0x33u);
	root_of(u4, 0x44u);
	for (round = 0; round < 2; round++) {
		memset(rows, 0, sizeof(rows));
		memset(nonce, 0x03, sizeof(nonce));
		act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
		CHECK(offer(&create, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_TAKEN,
		      "a create act was not taken");
		hash_of(&create, id);
		CHECK(fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK
		              && offer(&create, &did, &dropped) == FZN_GROUP_LOG_OK
		              && did == FZN_GROUP_OFFER_HELD,
		      "a create act offered twice was not held");
		act(&add2, FZN_GROUP_ACT_ADD, 0x11u, id, 1u, g.head, u2);
		(void)offer(&add2, &did, &dropped);
		(void)fzn_group_log_get(&STORE, id, &g);
		(void)fzn_group_log_get(&STORE, id, &g);
		/* TWO ACTS AT PLACE 2, by the two admins once one is made. */
		act(&x, FZN_GROUP_ACT_ADD, 0x11u, id, 2u, g.head, u3);
		act(&y, FZN_GROUP_ACT_ADD, 0x11u, id, 2u, g.head, u4);
		hash_of(&x, hx);
		hash_of(&y, hy);
		low = memcmp(hx, hy, 32u) < 0 ? &x : &y;
		high = low == &x ? &y : &x;
		/* ROUND 0 sees the higher first, round 1 the lower. */
		CHECK(offer(round ? low : high, &did, &dropped) == FZN_GROUP_LOG_OK
		              && did == FZN_GROUP_OFFER_TAKEN,
		      "the first act at a place was not taken");
		(void)fzn_group_log_get(&STORE, id, &g);
		act(&after, FZN_GROUP_ACT_SET, 0x11u, id, 3u, g.head, NULL);
		after.setting = FZN_GROUP_SETTING_BACKFILL;
		after.value = 0u;
		signing_as = 0x11u;
		(void)fzn_group_act_sign(&after, &SIGN);
		CHECK(offer(&after, &did, &dropped) == FZN_GROUP_LOG_OK, "an act on the head was not taken");
		n_dropped = 0;
		if (round == 0) {
			CHECK(offer(low, &did, &dropped) == FZN_GROUP_LOG_OK
			              && did == FZN_GROUP_OFFER_REPLACED && dropped == 2u,
			      "the lower hash did not replace the higher and its tail");
			CHECK(rows_in(FZN_PERSIST_GROUP_ACT) == 3u,
			      "the lost tail was left in the store");
			CHECK(n_dropped == 2u && memcmp(first_dropped, high == &x ? hx : hy, 32u) == 0,
			      "the acts a fork dropped were not reported, the one it lost to first");
		} else {
			CHECK(offer(high, &did, &dropped) == FZN_GROUP_LOG_OK
			              && did == FZN_GROUP_OFFER_LOST,
			      "the higher hash did not lose to the lower already held");
		}
		(void)fzn_group_log_get(&STORE, id, &g);
		CHECK(fzn_group_is_member(&g, low->subject) && !fzn_group_is_member(&g, high->subject),
		      "the kept member was not the lower hash's");
	}
	/* PAST THE HEAD: a gap, to be filled first. */
	act(&x, FZN_GROUP_ACT_ADD, 0x11u, id, g.seq + 1u, g.head, u4);
	CHECK(offer(&x, &did, &dropped) == FZN_GROUP_LOG_ERR_GAP, "an act past the head was taken");
	x.subject[0] ^= 1u; /* unsigned change */
	CHECK(offer(&x, &did, &dropped) == FZN_GROUP_LOG_ERR_REFUSED, "an act forged was offered in");
}

/* A REPLACE CUT SHORT, sec 844, the fault bar for groups: the lower hash
 * arriving over a held act and its tail, the store refusing the group's
 * save right after the kept act's. Offered again, the kept act is taken,
 * and the group is its: head, place and member. */
static void test_a_replace_cut_short_is_finished(void)
{
	fzn_group_act_t create, add2, x, y, after;
	static fzn_group_t g;
	fzn_group_offer_t did;
	uint8_t nonce[32], u2[32], u3[32], u4[32], id[32], hx[32], hy[32], hlow[32];
	const fzn_group_act_t *low, *high;
	size_t dropped = 0;

	root_of(u2, 0x22u);
	root_of(u3, 0x33u);
	root_of(u4, 0x44u);
	memset(rows, 0, sizeof(rows));
	memset(nonce, 0x05, sizeof(nonce));
	act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)offer(&create, &did, &dropped);
	hash_of(&create, id);
	(void)fzn_group_log_get(&STORE, id, &g);
	act(&add2, FZN_GROUP_ACT_ADD, 0x11u, id, 1u, g.head, u2);
	(void)offer(&add2, &did, &dropped);
	(void)fzn_group_log_get(&STORE, id, &g);
	act(&x, FZN_GROUP_ACT_ADD, 0x11u, id, 2u, g.head, u3);
	act(&y, FZN_GROUP_ACT_ADD, 0x11u, id, 2u, g.head, u4);
	hash_of(&x, hx);
	hash_of(&y, hy);
	low = memcmp(hx, hy, 32u) < 0 ? &x : &y;
	high = low == &x ? &y : &x;
	memcpy(hlow, low == &x ? hx : hy, 32u);
	(void)offer(high, &did, &dropped);
	(void)fzn_group_log_get(&STORE, id, &g);
	act(&after, FZN_GROUP_ACT_SET, 0x11u, id, 3u, g.head, NULL);
	after.setting = FZN_GROUP_SETTING_BACKFILL;
	after.value = 0u;
	signing_as = 0x11u;
	(void)fzn_group_act_sign(&after, &SIGN);
	CHECK(offer(&after, &did, &dropped) == FZN_GROUP_LOG_OK, "fixture: a tail on the higher");
	cut_after_act = 1;
	act_seen = 0;
	CHECK(offer(low, &did, &dropped) == FZN_GROUP_LOG_ERR_BACKEND,
	      "a replace whose group save failed was not refused");
	cut_after_act = 0;
	CHECK(offer(low, &did, &dropped) == FZN_GROUP_LOG_OK
	              && (did == FZN_GROUP_OFFER_TAKEN || did == FZN_GROUP_OFFER_REPLACED),
	      "the kept act offered again after a cut was not taken");
	CHECK(fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.seq == 3u
	              && memcmp(g.head, hlow, 32u) == 0 && fzn_group_is_member(&g, low->subject)
	              && !fzn_group_is_member(&g, high->subject),
	      "after a replace cut short and finished, the group is not the kept act's");
}

/* A KEYS ACT by user `user` for `epoch`, committing to `commit`, with a box
 * for each of `n` hosts' keys -- the boxes are bytes here, the log does not
 * open them. */
static fzn_group_log_err_t keys_act(fzn_group_t *g, uint8_t user, uint32_t epoch,
                                    const uint8_t *commit, uint8_t (*hosts)[32], size_t n)
{
	fzn_group_act_t a;
	size_t i;

	act(&a, FZN_GROUP_ACT_KEYS, user, g->id, g->seq, g->head, commit);
	a.value = epoch;
	for (i = 0; i < n; i++) {
		memcpy(a.payload + i * FZN_GROUP_KEY_ENTRY_LEN, hosts[i], 32u);
		memset(a.payload + i * FZN_GROUP_KEY_ENTRY_LEN + 32u, 0x5b, FZN_GROUP_KEY_BOX_LEN);
	}
	a.payload_len = n * FZN_GROUP_KEY_ENTRY_LEN;
	signing_as = user;
	(void)fzn_group_act_sign(&a, &SIGN);
	return apply(g, &a);
}

static void test_an_epoch_is_sealed_to_listed_hosts(void)
{
	static fzn_group_t g;
	fzn_group_act_t a;
	uint8_t nonce[32], c1[32], c2[32], hosts[2][32];

	root_of(hosts[0], 0x11u);
	root_of(hosts[1], 0x22u);
	memset(c1, 0xc1, sizeof(c1));
	memset(c2, 0xc2, sizeof(c2));
	memset(nonce, 0x05, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)apply(&g, &a);
	CHECK(g.n_hosts == 1u && fzn_group_host(&g, hosts[0]), "the maker's host was not the first");
	CHECK(keys_act(&g, 0x11u, 1u, c1, hosts, 1u) == FZN_GROUP_LOG_OK
	              && fzn_group_commit(&g, 1u) && memcmp(fzn_group_commit(&g, 1u), c1, 32u) == 0
	              && fzn_group_host(&g, hosts[0])->keyed_epoch == 1u,
	      "the first KEYS act did not fix the epoch's commitment");
	CHECK(keys_act(&g, 0x11u, 1u, c1, hosts, 1u) == FZN_GROUP_LOG_ERR_MOOT,
	      "a host sealed an epoch twice");
	CHECK(keys_act(&g, 0x11u, 1u, c2, hosts, 1u) == FZN_GROUP_LOG_ERR_DENIED,
	      "a second commitment to one epoch was taken");
	(void)next(&g, FZN_GROUP_ACT_ADD, 0x11u, hosts[1]);
	CHECK(keys_act(&g, 0x11u, 2u, c2, hosts, 2u) == FZN_GROUP_LOG_ERR_DENIED,
	      "a box for a host the log does not list was taken");
	CHECK(keys_act(&g, 0x22u, 2u, c2, hosts, 1u) == FZN_GROUP_LOG_ERR_DENIED,
	      "a member not among the hosts sealed an epoch");
	CHECK(next(&g, FZN_GROUP_ACT_HOST, 0x22u, hosts[1]) == FZN_GROUP_LOG_OK
	              && fzn_group_host(&g, hosts[1])->joined_epoch == 2u,
	      "a member's host did not join");
	/* NAMED AGAIN (sec 803): the entry moves to the later act and keeps the
	 * epoch it joined in; one host still. */
	{
		uint32_t first = fzn_group_host(&g, hosts[1])->seq;
		size_t listed = g.n_hosts;

		CHECK(next(&g, FZN_GROUP_ACT_HOST, 0x22u, hosts[1]) == FZN_GROUP_LOG_OK
		              && fzn_group_host(&g, hosts[1])->seq > first
		              && fzn_group_host(&g, hosts[1])->joined_epoch == 2u && g.n_hosts == listed,
		      "a host named again was not moved to its later act, or listed twice");
	}
	CHECK(keys_act(&g, 0x11u, 2u, c2, hosts, 2u) == FZN_GROUP_LOG_OK,
	      "the current epoch was not sealed to both hosts");
	/* BACKFILL: the epoch before, under its own commitment. */
	CHECK(keys_act(&g, 0x11u, 1u, c2, &hosts[1], 1u)
	              == FZN_GROUP_LOG_ERR_DENIED,
	      "an older epoch was sealed under another commitment");
	CHECK(keys_act(&g, 0x11u, 1u, c1, &hosts[1], 1u) == FZN_GROUP_LOG_OK
	              && fzn_group_host(&g, hosts[1])->backfilled_to == 1u
	              && keys_act(&g, 0x11u, 1u, c1, &hosts[1], 1u)
	                         == FZN_GROUP_LOG_ERR_MOOT,
	      "a later host was not backfilled once");
	/* REMOVED: its hosts go with it. */
	CHECK(next(&g, FZN_GROUP_ACT_REMOVE, 0x11u, hosts[1]) == FZN_GROUP_LOG_OK
	              && !fzn_group_host(&g, hosts[1]) && g.n_hosts == 1u,
	      "a removed member's host stayed among the group's hosts");
}

static void test_a_backfill_goes_newest_first_and_not_when_off(void)
{
	static fzn_group_t g;
	fzn_group_act_t a;
	uint8_t nonce[32], c[4][32], hosts[2][32], third[32];
	uint32_t e;

	root_of(hosts[0], 0x11u);
	root_of(hosts[1], 0x22u);
	root_of(third, 0x33u);
	memset(nonce, 0x06, sizeof(nonce));
	act(&a, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)apply(&g, &a);
	/* EPOCHS 1 TO 3 sealed to the maker, each ended by a change: B added,
	 * a third added, the third removed. B's host joins in epoch 4. */
	for (e = 1u; e <= 3u; e++) {
		memset(c[e], (int)(0xd0u + e), 32u);
		CHECK(keys_act(&g, 0x11u, e, c[e], hosts, 1u) == FZN_GROUP_LOG_OK,
		      "fixture: an epoch sealed to the maker");
		(void)next(&g, e == 3u ? FZN_GROUP_ACT_REMOVE : FZN_GROUP_ACT_ADD, 0x11u,
		           e == 1u ? hosts[1] : third);
	}
	(void)next(&g, FZN_GROUP_ACT_HOST, 0x22u, hosts[1]);
	CHECK(keys_act(&g, 0x11u, 2u, c[2], &hosts[1], 1u)
	              == FZN_GROUP_LOG_ERR_DENIED,
	      "a backfill skipped an epoch");
	CHECK(g.epoch == 4u, "fixture: epoch 4");
	CHECK(keys_act(&g, 0x11u, 3u, c[3], &hosts[1], 1u) == FZN_GROUP_LOG_OK,
	      "the newest older epoch was not backfilled first");
	act(&a, FZN_GROUP_ACT_SET, 0x11u, g.id, g.seq, g.head, NULL);
	a.setting = FZN_GROUP_SETTING_BACKFILL;
	a.value = 0u;
	signing_as = 0x11u;
	(void)fzn_group_act_sign(&a, &SIGN);
	(void)apply(&g, &a);
	CHECK(keys_act(&g, 0x11u, 2u, c[2], &hosts[1], 1u)
	              == FZN_GROUP_LOG_ERR_DENIED,
	      "an older epoch was sealed with backfill off");
}

static void test_the_log_reads_back(void)
{
	fzn_group_act_t create, a;
	static fzn_group_t g;
	fzn_group_offer_t did;
	uint8_t nonce[32], id[32], ids[4][32], bytes[FZN_GROUP_ACT_MAX], u2[32];
	size_t n = 0, dropped;

	memset(rows, 0, sizeof(rows));
	root_of(u2, 0x22u);
	memset(nonce, 0x04, sizeof(nonce));
	act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)offer(&create, &did, &dropped);
	hash_of(&create, id);
	(void)fzn_group_log_get(&STORE, id, &g);
	act(&a, FZN_GROUP_ACT_ADD, 0x11u, id, 1u, g.head, u2);
	(void)offer(&a, &did, &dropped);
	CHECK(fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.seq == 2u
	              && fzn_group_is_member(&g, u2) && g.n_members == 2u,
	      "the group kept did not say its log");
	CHECK(fzn_group_log_act(&OPS, id, 1u, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_OK
	              && fzn_group_act_decode(bytes, n, &a) == FZN_GROUP_ACT_OK
	              && memcmp(a.subject, u2, 32u) == 0,
	      "an act did not read back from its place");
	CHECK(fzn_group_log_act(&OPS, id, 2u, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_ERR_ABSENT,
	      "an act read from past the head");
	CHECK(fzn_group_log_list(&STORE, ids, 4u, &n) == FZN_GROUP_LOG_OK && n == 1u
	              && memcmp(ids[0], id, 32u) == 0,
	      "the groups held did not list");
}

/* ---- a store of many groups, its subjects alone ------------------------- */

#define MANY 1000u

static uint8_t many[MANY][32];
static size_t n_many;

static int many_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max,
                     size_t *count)
{
	(void)ctx;
	if (slot != FZN_PERSIST_GROUP) {
		*count = 0;
		return 1;
	}
	if (n_many > max)
		return 0;
	memcpy(out, many, n_many * 32u);
	*count = n_many;
	return 1;
}

static int many_each(void *ctx, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	size_t i;

	(void)ctx;
	for (i = 0; slot == FZN_PERSIST_GROUP && i < n_many; i++)
		if (!fn(arg, many[i]))
			break;
	return 1;
}

/* EVERY GROUP HELD, past the 256 a fixed table held, sec 773: walked into
 * room that grows, by `each` or by `list`'s fallback, and that room
 * filled again from nothing for the next walk. */
static void test_every_group_held_is_listed(void)
{
	fzn_persist_ops_t walks, lists, neither;
	fzn_group_held_t held;
	uint8_t small[4][32];
	size_t i, k = 0;
	int all = 1;

	memset(&walks, 0, sizeof(walks));
	walks.list = many_list;
	walks.each = many_each;
	lists = walks;
	lists.each = NULL;
	neither = lists;
	neither.list = NULL;
	for (i = 0; i < MANY; i++) {
		memset(many[i], 0, 32u);
		many[i][0] = (uint8_t)(i >> 8);
		many[i][1] = (uint8_t)i;
		many[i][31] = 0x5au;
	}
	n_many = MANY;
	memset(&held, 0, sizeof(held));
	CHECK(fzn_group_log_held(&walks, &held) == FZN_GROUP_LOG_OK && held.n == MANY
	          && held.cap >= MANY,
	      "a thousand groups held were not all walked");
	for (i = 0; i < held.n; i++)
		all &= memcmp(held.ids[i], many[i], 32u) == 0;
	CHECK(all, "a group walked is not the one held");
	n_many = 3u;
	CHECK(fzn_group_log_held(&walks, &held) == FZN_GROUP_LOG_OK && held.n == 3u,
	      "the room walked again kept the last walk's count");
	n_many = MANY;
	CHECK(fzn_group_log_held(&lists, &held) == FZN_GROUP_LOG_OK && held.n == MANY,
	      "a store that only lists did not give a thousand");
	CHECK(fzn_group_log_held(&neither, &held) == FZN_GROUP_LOG_ERR_BACKEND,
	      "a store that cannot enumerate was answered");
	CHECK(fzn_group_log_held(NULL, &held) == FZN_GROUP_LOG_ERR_MALFORMED
	          && fzn_group_log_held(&walks, NULL) == FZN_GROUP_LOG_ERR_MALFORMED,
	      "a null");
	CHECK(fzn_group_log_list(&lists, small, 4u, &k) == FZN_GROUP_LOG_ERR_BACKEND,
	      "a fixed table past its room did not fail whole, as its contract says");
	fzn_group_held_free(&held);
	CHECK(held.ids == NULL && held.n == 0u && held.cap == 0u, "the room was not let go");
	fzn_group_held_free(NULL);
}

/* A DEVICE ENTRY of user `user`, its own host, reached on loopback. */
static void device_of(fzn_contact_device_t *d, uint8_t user)
{
	uint8_t agree[FZN_PREKEY_LEN];

	memset(d, 0, sizeof(*d));
	root_of(d->owner, user);
	memset(agree, user ^ 0x5au, sizeof(agree));
	signing_as = user;
	(void)fzn_prekey_issue(d->owner, agree, 1000u, &SIGN, d->record);
	memcpy(d->address, "127.0.0.1", 9u);
	d->address_len = 9u;
	d->port = 4000u + user;
}

/* AN ADD BY `by` of `user` carrying `d`, signed. */
static void add_carrying(fzn_group_act_t *a, uint8_t by, const fzn_group_t *g, uint8_t user,
                         const fzn_contact_device_t *d, size_t n)
{
	uint8_t subject[32];
	size_t put = 0;

	root_of(subject, user);
	act(a, FZN_GROUP_ACT_ADD, by, g->id, g->seq, g->head, subject);
	(void)fzn_group_act_hosts_put(a, d, n, &put);
	signing_as = by;
	(void)fzn_group_act_sign(a, &SIGN);
}

/* AN ADD NAMES THE MEMBER'S HOSTS IT CARRIES, sec 2040, so none of them has to name
 * itself in an act of its own: listed at the new epoch, at the ADD's place, and the
 * entry -- its prekey what a box is sealed to -- read back from the log. One of
 * another user's, or whose record does not hold, is refused with the act. */
static void test_an_add_names_the_hosts_it_carries(void)
{
	fzn_group_act_t create, a;
	static fzn_group_t g;
	fzn_group_offer_t did;
	fzn_contact_device_t d2, d3, got;
	const fzn_group_host_t *h;
	uint8_t nonce[32], id[32];
	size_t dropped;

	memset(rows, 0, sizeof(rows));
	memset(nonce, 0x07, sizeof(nonce));
	act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)offer(&create, &did, &dropped);
	hash_of(&create, id);
	(void)fzn_group_log_get(&STORE, id, &g);
	device_of(&d2, 0x22u);
	device_of(&d3, 0x33u);
	/* ANOTHER USER'S HOST under this member: refused. */
	add_carrying(&a, 0x11u, &g, 0x22u, &d3, 1u);
	CHECK(fzn_group_act_hosts_count(&a) == 1u && offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_REFUSED,
	      "an ADD naming another user's host was taken");
	/* A RECORD THAT DOES NOT HOLD: refused. */
	got = d2;
	got.record[FZN_PREKEY_LEN_TOTAL - 1u] ^= 1u;
	add_carrying(&a, 0x11u, &g, 0x22u, &got, 1u);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_REFUSED,
	      "an ADD naming a host whose record does not hold was taken");
	add_carrying(&a, 0x11u, &g, 0x22u, &d2, 1u);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_TAKEN,
	      "an ADD naming the member's host was not taken");
	(void)fzn_group_log_get(&STORE, id, &g);
	h = fzn_group_host(&g, fzn_contact_device_key(&d2));
	CHECK(g.n_hosts == 2u && h && h->seq == 1u && h->joined_epoch == 2u && h->keyed_epoch == 0u
	              && memcmp(h->owner, d2.owner, 32u) == 0,
	      "the host an ADD named was not listed at its place and epoch");
	CHECK(h && fzn_group_log_host_device(&OPS, &g, h, &got) == FZN_GROUP_LOG_OK
	              && memcmp(got.record, d2.record, FZN_PREKEY_LEN_TOTAL) == 0,
	      "the entry an ADD carried did not read back from the log");
	/* AND THE CREATOR'S, from its own act, as before. */
	CHECK(fzn_group_log_host_device(&OPS, &g, &g.hosts[0], &got) == FZN_GROUP_LOG_OK
	              && memcmp(got.record, create.signer.record, FZN_PREKEY_LEN_TOTAL) == 0,
	      "the maker's entry did not read back from its act");
	/* AN ADD NAMING NONE reads as one, and its hosts name themselves. */
	act(&a, FZN_GROUP_ACT_ADD, 0x11u, g.id, g.seq, g.head, d3.owner);
	CHECK(fzn_group_act_hosts_count(&a) == 0u && offer(&a, &did, &dropped) == FZN_GROUP_LOG_OK
	              && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.n_hosts == 2u,
	      "an ADD naming no host named one");
}

/* THE GROUP ROW KEPT, its bytes, as the store holds it. */
static size_t group_row(const uint8_t *id)
{
	size_t i;

	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == FZN_PERSIST_GROUP && memcmp(rows[i].subject, id, 32u) == 0)
			return i;
	return ROWS;
}

/* `g` KEPT AS A BUILD BEFORE THIS ONE KEPT IT, sec 2076: at version 3, the layout
 * 4 shares, or at 2, without the hosts taken out; none of them had the name an
 * admin gives (sec 2142), which 5 has at the end, nor what the line weighs (sec 2230),
 * nor its picture's hash (sec 2265), which a 6 lacks too. */
static void keep_as_before(const fzn_group_t *g, uint8_t version)
{
	size_t r;

	(void)fzn_group_log_put(&STORE, g);
	r = group_row(g->id);
	if (r == ROWS)
		return;
	rows[r].bytes[0] = version;
	if (version < 7u)
		rows[r].len -= FZN_GROUP_PICTURE_LEN;
	if (version == 6u)
		return;
	rows[r].len -= 2u * 4u;
	if (version < 5u)
		rows[r].len -= 1u + g->name_len;
	if (version == 2u && g->n_outs == 0u)
		rows[r].len -= 2u;
}

/* A NAME `n` BYTES LONG OF `c`, given by `user` as the next act on `g`: a SET as
 * sec 2142 has it, unless `value` or the version says otherwise. */
static void name_act(fzn_group_act_t *a, const fzn_group_t *g, uint8_t user, char c, size_t n, uint32_t value,
                     uint8_t version)
{
	act(a, FZN_GROUP_ACT_SET, user, g->id, g->seq, g->head, NULL);
	a->setting = FZN_GROUP_SETTING_NAME;
	a->value = value;
	a->payload[0] = version;
	memset(a->payload + 1, c, n);
	a->payload_len = 1u + n;
	(void)fzn_group_act_sign(a, &SIGN);
}

/* THE NAME AN ADMIN GIVES, sec 2142: kept with the group, by the length alone,
 * so every host reads the log alike; a build before had none, and what it kept
 * is read as having none until its acts are read anew. */
static void test_an_admin_gives_a_group_a_name(void)
{
	fzn_group_act_t create, a;
	static fzn_group_t g, was, now;
	fzn_group_offer_t did;
	fzn_group_reread_t reread;
	uint8_t nonce[32], id[32];
	uint32_t at = 0;
	size_t dropped, cut = 0;

	memset(rows, 0, sizeof(rows));
	memset(nonce, 0x42, sizeof(nonce));
	act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)offer(&create, &did, &dropped);
	hash_of(&create, id);
	(void)fzn_group_log_get(&STORE, id, &g);
	act(&a, FZN_GROUP_ACT_ADD, 0x11u, id, g.seq, g.head, (const uint8_t[32]){ 0x22u });
	root_of(a.subject, 0x22u);
	(void)fzn_group_act_sign(&a, &SIGN);
	(void)offer(&a, &did, &dropped);
	(void)fzn_group_log_get(&STORE, id, &g);
	CHECK(g.n_members == 2u && g.name_len == 0u, "fixture: two members, no name given");
	name_act(&a, &g, 0x22u, 'x', 5u, 0u, FZN_GROUP_NAME_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_DENIED, "a member who is no admin named the group");
	name_act(&a, &g, 0x11u, 'x', 0u, 0u, FZN_GROUP_NAME_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a name of nothing was taken");
	name_act(&a, &g, 0x11u, 'x', FZN_GROUP_NAME_MAX + 1u, 0u, FZN_GROUP_NAME_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a name past the most was taken");
	name_act(&a, &g, 0x11u, 'x', 5u, 1u, FZN_GROUP_NAME_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a name beside a value was taken");
	name_act(&a, &g, 0x11u, 'x', 5u, 0u, FZN_GROUP_NAME_VERSION + 1u);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a name of a version not known was taken");
	name_act(&a, &g, 0x11u, 'x', FZN_GROUP_NAME_MAX, 0u, FZN_GROUP_NAME_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_OK && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK
	              && g.name_len == FZN_GROUP_NAME_MAX && g.name[0] == 'x' && g.name[FZN_GROUP_NAME_MAX - 1u] == 'x'
	              && g.epoch == 2u,
	      "a name of the most letters was not kept as given, or began an epoch");
	name_act(&a, &g, 0x11u, 'y', 3u, 0u, FZN_GROUP_NAME_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_OK && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK
	              && g.name_len == 3u && memcmp(g.name, "yyy", 4u) == 0,
	      "a shorter name after it was not kept whole, or the longer one's end stayed");
	name_act(&a, &g, 0x11u, 'y', 3u, 0u, FZN_GROUP_NAME_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MOOT, "the name it has was given again");
	/* KEPT AT 4 by a build before: no name, until it is read anew from its acts. */
	keep_as_before(&g, 4u);
	CHECK(fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.name_len == 0u && g.n_members == 2u
	              && fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK
	              && reread == FZN_GROUP_REREAD_READ && was.name_len == 0u && now.name_len == 3u,
	      "a group kept at 4 did not read as one with no name given, or its acts did not name it");
}

/* THE PICTURE THE HASH OF `c`s IS OF, given by `user` as the next act on `g`. */
static void picture_act(fzn_group_act_t *a, const fzn_group_t *g, uint8_t user, uint8_t c, size_t n, uint32_t value,
                        uint8_t version)
{
	act(a, FZN_GROUP_ACT_SET, user, g->id, g->seq, g->head, NULL);
	a->setting = FZN_GROUP_SETTING_PICTURE;
	a->value = value;
	a->payload[0] = version;
	memset(a->payload + 1, c, n);
	a->payload_len = 1u + n;
	(void)fzn_group_act_sign(a, &SIGN);
}

/* THE PICTURE AN ADMIN GIVES, sec 2265: its hash kept with the group, by its length alone,
 * and zeros for none; what a build before kept has none, and is not read anew for it. */
static void test_an_admin_gives_a_group_a_picture(void)
{
	static const uint8_t none[FZN_GROUP_PICTURE_LEN];
	fzn_group_act_t create, a;
	static fzn_group_t g, was, now;
	fzn_group_offer_t did;
	fzn_group_reread_t reread;
	uint8_t nonce[32], id[32], want[FZN_GROUP_PICTURE_LEN];
	uint32_t at = 0, epoch;
	size_t dropped, cut = 0;

	memset(rows, 0, sizeof(rows));
	memset(nonce, 0x43, sizeof(nonce));
	memset(want, 0xa5, sizeof(want));
	act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	(void)offer(&create, &did, &dropped);
	hash_of(&create, id);
	(void)fzn_group_log_get(&STORE, id, &g);
	act(&a, FZN_GROUP_ACT_ADD, 0x11u, id, g.seq, g.head, (const uint8_t[32]){ 0x22u });
	root_of(a.subject, 0x22u);
	(void)fzn_group_act_sign(&a, &SIGN);
	(void)offer(&a, &did, &dropped);
	(void)fzn_group_log_get(&STORE, id, &g);
	epoch = g.epoch;
	CHECK(g.n_members == 2u && memcmp(g.picture, none, sizeof(none)) == 0, "fixture: two members, no picture");
	picture_act(&a, &g, 0x22u, 0xa5u, 32u, 0u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_DENIED, "a member who is no admin gave the group a picture");
	picture_act(&a, &g, 0x11u, 0xa5u, 31u, 0u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a hash cut short was taken");
	picture_act(&a, &g, 0x11u, 0xa5u, 33u, 0u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a hash with more after it was taken");
	picture_act(&a, &g, 0x11u, 0xa5u, 32u, 1u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a picture beside a value was taken");
	picture_act(&a, &g, 0x11u, 0xa5u, 32u, 0u, FZN_GROUP_PICTURE_VERSION + 1u);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MALFORMED, "a picture of a version not known was taken");
	picture_act(&a, &g, 0x11u, 0u, 32u, 0u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MOOT, "none was taken away from a group with none");
	picture_act(&a, &g, 0x11u, 0xa5u, 32u, 0u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_OK && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK
	              && memcmp(g.picture, want, sizeof(want)) == 0 && g.epoch == epoch && g.name_len == 0u,
	      "a picture was not kept as given, or began an epoch");
	picture_act(&a, &g, 0x11u, 0xa5u, 32u, 0u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_ERR_MOOT, "the picture it has was given again");
	/* KEPT AT 6 by a build before: none, and nothing read anew. */
	keep_as_before(&g, 6u);
	CHECK(fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && memcmp(g.picture, none, sizeof(none)) == 0
	              && g.n_members == 2u
	              && fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK
	              && reread != FZN_GROUP_REREAD_READ,
	      "a group kept at 6 did not read as one with no picture, or was read anew");
	/* AND AT 4, whose acts give it. */
	keep_as_before(&g, 4u);
	CHECK(fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK && reread == FZN_GROUP_REREAD_READ
	              && memcmp(now.picture, want, sizeof(want)) == 0,
	      "its acts read anew did not give it its picture");
	(void)fzn_group_log_get(&STORE, id, &g);
	picture_act(&a, &g, 0x11u, 0u, 32u, 0u, FZN_GROUP_PICTURE_VERSION);
	CHECK(offer(&a, &did, &dropped) == FZN_GROUP_LOG_OK && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK
	              && memcmp(g.picture, none, sizeof(none)) == 0,
	      "its picture was not taken away");
}

/* ACT `a` FILED AT ITS PLACE as a build before this one took it, unjudged. */
static void file_act(const uint8_t *id, const fzn_group_act_t *a)
{
	uint8_t in[36], subject[32], bytes[FZN_GROUP_ACT_MAX];
	size_t n = 0;

	memcpy(in, id, 32u);
	in[32] = (uint8_t)(a->seq >> 24);
	in[33] = (uint8_t)(a->seq >> 16);
	in[34] = (uint8_t)(a->seq >> 8);
	in[35] = (uint8_t)a->seq;
	(void)stub_hash(NULL, subject, 32u, in, sizeof(in));
	(void)fzn_group_act_encode(a, bytes, sizeof(bytes), &n);
	(void)mem_save(NULL, FZN_PERSIST_GROUP_ACT, subject, bytes, n);
}

/* A GROUP KEPT BY AN EARLIER BUILD IS READ ANEW FROM ITS ACTS, sec 2076: one before sec
 * 2040 took an ADD naming the member's host without listing it, and this build went on
 * from what it kept and refused every KEYS act sealed to that host for good. Read once,
 * at 2 or 3: the host listed as the ADD says. An act these rules refuse cuts the log back
 * before it, as a lost fork does; an act not held keeps the group as it was. */
static void test_a_group_kept_before_is_read_anew(void)
{
	fzn_group_act_t create, a;
	static fzn_group_t g, old, was, now;
	fzn_group_offer_t did;
	fzn_group_reread_t reread;
	fzn_contact_device_t d2;
	uint8_t nonce[32], id[32], bytes[FZN_GROUP_ACT_MAX];
	uint32_t at = 0;
	size_t dropped, cut = 0, n = 0, before;
	uint8_t version;

	for (version = 2u; version <= 3u; version++) {
		memset(rows, 0, sizeof(rows));
		memset(nonce, 0x08 + version, sizeof(nonce));
		act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
		(void)offer(&create, &did, &dropped);
		hash_of(&create, id);
		(void)fzn_group_log_get(&STORE, id, &g);
		device_of(&d2, 0x22u);
		add_carrying(&a, 0x11u, &g, 0x22u, &d2, 1u);
		(void)offer(&a, &did, &dropped);
		(void)fzn_group_log_get(&STORE, id, &g);
		/* AS THE OLD BUILD KEPT IT: the member, the epoch, and not their host. */
		old = g;
		old.n_hosts = 1u;
		keep_as_before(&old, version);
		CHECK(fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.n_hosts == 1u,
		      "a group kept by an earlier build did not read as it was kept");
		CHECK(fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK
		              && reread == FZN_GROUP_REREAD_READ && at == 2u && cut == 0u && was.n_hosts == 1u
		              && now.n_hosts == 2u && fzn_group_host(&now, fzn_contact_device_key(&d2))
		              && !fzn_group_host(&was, fzn_contact_device_key(&d2)),
		      version == 2u ? "a group kept at 2 was not read anew with the host its ADD named"
		                    : "a group kept at 3 was not read anew with the host its ADD named");
		CHECK(fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.n_hosts == 2u && g.seq == 2u
		              && fzn_group_host(&g, fzn_contact_device_key(&d2)),
		      "the group read anew was not kept as its acts say");
		CHECK(fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK
		              && reread == FZN_GROUP_REREAD_NONE,
		      "a group kept by this build was read anew again");
	}
	/* AN ACT THESE RULES REFUSE, taken before: the log cut back before it. */
	(void)fzn_group_log_get(&STORE, id, &g);
	act(&a, FZN_GROUP_ACT_ADD, 0x11u, id, g.seq, g.head, d2.owner);
	file_act(id, &a);
	old = g;
	old.seq++;
	hash_of(&a, old.head);
	keep_as_before(&old, 3u);
	before = n_dropped;
	CHECK(fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK
	              && reread == FZN_GROUP_REREAD_CUT && at == 2u && cut == 1u && n_dropped == before + 1u
	              && fzn_group_log_act(&OPS, id, 2u, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_ERR_ABSENT
	              && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.seq == 2u,
	      "an act these rules refuse, taken by an earlier build, did not cut the log back before it");
	/* AN ACT NOT HELD: kept as it was, and not read again. */
	old = g;
	old.seq++;
	old.n_hosts = 1u;
	keep_as_before(&old, 3u);
	CHECK(fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK
	              && reread == FZN_GROUP_REREAD_KEPT && at == 2u
	              && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.seq == 3u && g.n_hosts == 1u,
	      "a group whose act is not held was not kept as it was");
	CHECK(fzn_group_log_reread(&OPS, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_OK
	              && reread == FZN_GROUP_REREAD_NONE,
	      "a group kept as it was was read again");
	CHECK(fzn_group_log_reread(NULL, id, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_ERR_MALFORMED
	              && fzn_group_log_reread(&OPS, nonce, &was, &now, &reread, &at, &cut) == FZN_GROUP_LOG_ERR_ABSENT,
	      "a null, or a group not held");
}

/* WHO THE TEST'S PERSON TOOK OUT, and since when (0: no time known), sec 2051. */
static int out_on;
static uint8_t out_key[32];
static uint64_t out_since;

static int stub_out(void *ctx, const fzn_contact_device_t *d, uint64_t *since)
{
	(void)ctx;
	if (!out_on || memcmp(fzn_contact_device_key(d), out_key, 32u) != 0)
		return 0;
	*since = out_since;
	return 1;
}

/* A DEVICE THE PERSON'S SET VOUCHES FOR where its chain from the first key does not. */
static uint8_t vouched[32];

static fzn_contact_device_err_t stub_device(void *ctx, const fzn_contact_device_t *d, const fzn_sign_ops_t *sign,
                                            const fzn_cap_id_t *cap, uint64_t at)
{
	(void)ctx;
	if (memcmp(fzn_contact_device_key(d), vouched, 32u) == 0)
		return FZN_CONTACT_DEVICE_OK;
	return fzn_contact_device_verify(d, sign, cap, at);
}

/* THE NEXT ACT on the group `id` held, by `user`, made at `at`, offered. */
static fzn_group_log_err_t offer_at(const uint8_t *id, uint8_t kind, uint8_t user, const uint8_t *subject,
                                    uint64_t at, fzn_group_act_t *made, fzn_group_offer_t *did)
{
	static fzn_group_t g;
	size_t dropped = 0;

	(void)fzn_group_log_get(&STORE, id, &g);
	act(made, kind, user, id, g.seq, g.head, subject);
	made->at = at;
	if (kind == FZN_GROUP_ACT_SET) {
		made->setting = FZN_GROUP_SETTING_BACKFILL;
		made->value = 0u;
	}
	if (kind == FZN_GROUP_ACT_HOST_OUT)
		made->value = 1u;
	signing_as = user;
	(void)fzn_group_act_sign(made, &SIGN);
	return offer(made, did, &dropped);
}

/* A DEVICE ITS PERSON TOOK OUT ACTS AS THEM NO MORE, sec 2051: refused from where it was
 * taken out on -- an act made then or later, or one made "before" on an act that was --
 * while its acts before stand, so a log a member joins later still reads. Taken out at no
 * known time, it is refused wherever it acts anew, and what was held stands. It wins no
 * fork, and one held past its cut loses to an act that stands whatever the hashes. A
 * device the person's set vouches for is theirs where the first key's chain is not. */
static void test_a_device_taken_out_acts_no_more(void)
{
	fzn_group_act_t create, add2, add3, x, y, lost;
	static fzn_group_t g;
	fzn_group_offer_t did;
	uint8_t nonce[32], u2[32], u3[32], u4[32], id[32], hx[32], hy[32];
	size_t dropped = 0;
	int tries;

	OPS.out = stub_out;
	root_of(u2, 0x22u);
	root_of(u3, 0x33u);
	root_of(u4, 0x44u);
	memset(rows, 0, sizeof(rows));
	memset(nonce, 0x0b, sizeof(nonce));
	act(&create, FZN_GROUP_ACT_CREATE, 0x11u, NULL, 0u, NULL, nonce);
	hash_of(&create, id);
	CHECK(offer(&create, &did, &dropped) == FZN_GROUP_LOG_OK
	              && offer_at(id, FZN_GROUP_ACT_ADD, 0x11u, u2, 5000u, &add2, &did) == FZN_GROUP_LOG_OK
	              && offer_at(id, FZN_GROUP_ACT_ADD, 0x11u, u3, 5000u, &add3, &did) == FZN_GROUP_LOG_OK,
	      "the group to take a device out of was not made");
	/* 0x11, THE MAKER AND ADMIN, TAKEN OUT AT 6000: made at 7000, refused. */
	out_on = 1;
	root_of(out_key, 0x11u);
	out_since = 6000u;
	CHECK(offer_at(id, FZN_GROUP_ACT_ADD, 0x11u, u4, 7000u, &x, &did) == FZN_GROUP_LOG_ERR_OUT
	              && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && !fzn_group_is_member(&g, u4),
	      "an act a device made after its person took it out was taken");
	/* NOR MAY IT TAKE A HOST OUT OF THE GROUP (sec 2052): a stolen device would put its
	 * person's others out of every group. */
	CHECK(offer_at(id, FZN_GROUP_ACT_HOST_OUT, 0x11u, u2, 7000u, &x, &did) == FZN_GROUP_LOG_ERR_OUT,
	      "a host taken out of a group by a device its person took out was taken");
	/* MADE AT 5000, BEFORE, on a head of 5000: it stands. */
	CHECK(offer_at(id, FZN_GROUP_ACT_SET, 0x11u, NULL, 5001u, &x, &did) == FZN_GROUP_LOG_OK
	              && did == FZN_GROUP_OFFER_TAKEN,
	      "an act a device made before it was taken out was refused");
	/* "BEFORE", ON AN ACT MADE AFTER: refused. */
	CHECK(offer_at(id, FZN_GROUP_ACT_LEAVE, 0x22u, u2, 6500u, &y, &did) == FZN_GROUP_LOG_OK
	              && offer_at(id, FZN_GROUP_ACT_ADD, 0x11u, u4, 5002u, &x, &did) == FZN_GROUP_LOG_ERR_OUT,
	      "a device taken out had an act taken by stating a time before");
	/* AT NO KNOWN TIME: refused anew, wherever it is made, and what is held stands. */
	out_since = 0u;
	CHECK(offer_at(id, FZN_GROUP_ACT_ADD, 0x11u, u4, 1000u, &x, &did) == FZN_GROUP_LOG_ERR_OUT,
	      "a device taken out at no known time had an act taken");
	CHECK(offer(&add2, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_HELD
	              && offer(&create, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_HELD,
	      "an act held from a device taken out at no known time no longer stood");
	/* A MEMBER JOINING LATER reads the log from before: every act made before 6000. */
	out_since = 6000u;
	memset(rows, 0, sizeof(rows));
	CHECK(offer(&create, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_TAKEN
	              && offer(&add2, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_TAKEN
	              && offer(&add3, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_TAKEN,
	      "a log a device taken out made before it was did not read to a member joining later");
	/* A FORK: taken before this host heard, its act made at 7000 loses to one that stands,
	 * whichever hash is lower; and offered against one held, it wins nothing. */
	out_on = 0;
	CHECK(offer_at(id, FZN_GROUP_ACT_ADD, 0x11u, u4, 7000u, &x, &did) == FZN_GROUP_LOG_OK
	              && did == FZN_GROUP_OFFER_TAKEN,
	      "an act a host had not heard was out was not taken");
	hash_of(&x, hx);
	for (tries = 0; tries < 64; tries++) {
		act(&y, FZN_GROUP_ACT_LEAVE, 0x22u, id, x.seq, x.prev, u2);
		y.at = 7000u + (uint64_t)tries;
		signing_as = 0x22u;
		(void)fzn_group_act_sign(&y, &SIGN);
		hash_of(&y, hy);
		if (memcmp(hy, hx, 32u) > 0)
			break;
	}
	out_on = 1;
	CHECK(tries < 64 && offer(&y, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_REPLACED
	              && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && !fzn_group_is_member(&g, u4)
	              && !fzn_group_is_member(&g, u2),
	      "an act held past its signer's cut did not lose to one that stands, the higher hash");
	lost = x;
	CHECK(offer(&lost, &did, &dropped) == FZN_GROUP_LOG_ERR_OUT,
	      "an act past its signer's cut won a fork against one that stands");
	/* TAKEN BEFORE THIS HOST HEARD, and an act after it: the log is cut back to it once
	 * this host hears, both reported dropped -- and not for a device out at no known time,
	 * nor again once cut. */
	out_on = 0;
	CHECK(offer_at(id, FZN_GROUP_ACT_ADD, 0x11u, u4, 7000u, &x, &did) == FZN_GROUP_LOG_OK
	              && offer_at(id, FZN_GROUP_ACT_LEAVE, 0x33u, u3, 7001u, &y, &did) == FZN_GROUP_LOG_OK
	              && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK && g.seq == x.seq + 2u,
	      "the acts to cut were not taken");
	{
		size_t cut = 9u;
		uint32_t judged = 0;

		out_on = 1;
		out_since = 0u;
		CHECK(fzn_group_log_cut_out(&OPS, id, 1u, &cut, &judged) == FZN_GROUP_LOG_OK && cut == 0u
		              && judged == g.seq,
		      "a log was cut for a device out at no known time");
		out_since = 6000u;
		n_dropped = 0;
		CHECK(fzn_group_log_cut_out(&OPS, id, 1u, &cut, &judged) == FZN_GROUP_LOG_OK && cut == 2u
		              && judged == x.seq && n_dropped == 2u && fzn_group_log_get(&STORE, id, &g) == FZN_GROUP_LOG_OK
		              && g.seq == x.seq && !fzn_group_is_member(&g, u4) && fzn_group_is_member(&g, u3),
		      "an act past its signer's cut, taken before this host heard, was not cut with what came after");
		CHECK(fzn_group_log_cut_out(&OPS, id, judged, &cut, &judged) == FZN_GROUP_LOG_OK && cut == 0u,
		      "a log cut once was cut again");
	}
	/* VOUCHED FOR BY THE PERSON'S SET where the chain from the first key is not. */
	out_on = 0;
	memset(rows, 0, sizeof(rows));
	act(&x, FZN_GROUP_ACT_CREATE, 0x55u, NULL, 0u, NULL, nonce);
	x.signer.record[FZN_PREKEY_LEN_TOTAL - 1u] ^= 1u;
	signing_as = 0x55u;
	(void)fzn_group_act_sign(&x, &SIGN);
	CHECK(offer(&x, &did, &dropped) == FZN_GROUP_LOG_ERR_REFUSED,
	      "an act whose signer's proof does not hold was taken");
	OPS.device = stub_device;
	memcpy(vouched, fzn_contact_device_key(&x.signer), 32u);
	CHECK(offer(&x, &did, &dropped) == FZN_GROUP_LOG_OK && did == FZN_GROUP_OFFER_TAKEN,
	      "an act whose signer the person's set vouches for was refused");
	OPS.device = NULL;
	OPS.out = NULL;
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failure counts");
	failures = before;
	checks -= 1;
}

/* A CONTACT REQUEST CARRIED TO A MEMBER'S HOST, sec 2266: the request's bytes and no others. */
static void test_a_contact_request_is_carried(void)
{
	static const uint8_t request[] = { 9, 8, 7, 6, 5 };
	uint8_t out[32];
	const uint8_t *back = NULL;
	size_t n = 0;
	const size_t len = fzn_group_contact_ask(request, sizeof(request), out, sizeof(out));

	CHECK(len > sizeof(request) && out[0] == FZN_CMD_GROUPS && out[1] == FZN_SUBCMD_GROUPS_CONTACT_ASK, "the request was not wrapped");
	CHECK(fzn_group_contact_ask_read(out, len, &back, &n) && n == sizeof(request) && memcmp(back, request, n) == 0,
	      "the request carried was not read back as it was");
	CHECK(!fzn_group_contact_ask_read(out, len - 1u, &back, &n) && !fzn_group_contact_ask(request, sizeof(request), out, len - 1u),
	      "one cut short was read, or written past its room");
	CHECK(len < sizeof(out) && (out[len] = 0u, !fzn_group_contact_ask_read(out, len + 1u, &back, &n)), "one with a byte after it was read");
}

int main(void)
{
	memset(member.b, 0x44, sizeof(member.b));
	OPS.store = &STORE;
	OPS.hash = &HASH;
	OPS.sign = &SIGN;
	OPS.member = &member;
	OPS.dropped = on_dropped;
	test_the_suite_can_tell_pass_from_fail();
	test_an_act_is_its_signers();
	test_who_may_do_what();
	test_the_admins_change_by_a_majority();
	test_the_bounds_hold_at_their_edges();
	test_a_replace_cut_short_is_finished();
	test_a_fork_keeps_the_lower_hash();
	test_an_epoch_is_sealed_to_listed_hosts();
	test_a_backfill_goes_newest_first_and_not_when_off();
	test_the_log_reads_back();
	test_an_add_names_the_hosts_it_carries();
	test_a_group_kept_before_is_read_anew();
	test_an_admin_gives_a_group_a_name();
	test_an_admin_gives_a_group_a_picture();
	test_a_contact_request_is_carried();
	test_a_device_taken_out_acts_no_more();
	test_every_group_held_is_listed();
	if (failures) {
		fprintf(stderr, "node group_log_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node group_log_test: all %d checks passed\n", checks);
	return 0;
}
