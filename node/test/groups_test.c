/* node groups_test -- a group's epochs, sec 627: each host of a member
 * named in the log, the current epoch's secret drawn by one host and sealed
 * to every other, a later member backfilled newest first or not at all, a
 * removed member given nothing after, and a secret drawn on the losing side
 * of a fork forgotten. Three users, each its own host with its own store;
 * the sync between them stands in as copying acts across. Real X25519,
 * BLAKE2b and XChaCha20-Poly1305 for the boxes; stub signatures keyed by a
 * key's first byte, as group_log_test's. */

#include "../groups.h"
#include "../groups_binary.h"
#include "../../wire/status.h"
#include "../group_line.h"
#include "../group_lines.h"
#include "../../session/aead_monocypher.h"
#include "../../session/agree_monocypher.h"
#include "../../session/hash_monocypher.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                               \
	do {                                                                            \
		checks++;                                                               \
		if (!(cond)) {                                                          \
			failures++;                                                     \
			fprintf(stderr, "  FAIL groups_test.c:%d: %s\n", __LINE__, what); \
		}                                                                       \
	} while (0)

static fzn_agree_ops_t AGREE;
static fzn_hash_ops_t HASH;
static fzn_aead_ops_t AEAD;

/* DRAWN THE SAME AT EVERY RUN, from `rng_state`: a group's id, its secrets and so each act's
 * hash decide which fork stands, and by the system's numbers the orders below reached what
 * they are for at some runs and not at others. */
static uint64_t rng_state = 1u;
static uint32_t draw_state; /* the drawings' own, below */

static int rng_fill(void *ctx, uint8_t *out, size_t len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < len; i++) {
		uint64_t x = rng_state += 0x9e3779b97f4a7c15u;

		x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9u;
		x = (x ^ (x >> 27)) * 0x94d049bb133111ebu;
		out[i] = (uint8_t)(x >> 56);
	}
	return 1;
}

static const fzn_random_ops_t RNG = { rng_fill, NULL };

static void mac(uint8_t out[FZN_SIG_LEN], uint8_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < FZN_SIG_LEN; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

/* SIGNS AS the user whose key's first byte `ctx` points at. */
static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	mac(sig, *(const uint8_t *)ctx, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	mac(want, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static uint64_t test_now = 5000u;

static uint64_t fixed_clock(void)
{
	return test_now;
}

/* ---- a store per host --------------------------------------------------- */

#define ROWS 160u
#define ROW_MAX 8192u

struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[32];
	uint8_t bytes[ROW_MAX];
	size_t len;
};

struct store {
	struct row rows[ROWS];
};

static struct row *find(struct store *m, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < ROWS; i++)
		if (m->rows[i].used && m->rows[i].slot == slot
		    && memcmp(m->rows[i].subject, subject, 32u) == 0)
			return &m->rows[i];
	return NULL;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	struct row *r = find(ctx, slot, subject);

	if (!r || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

/* How many saves pass before every one is refused, as at a stop; -1 for all. */
static long saves_left = -1;

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	struct store *m = ctx;
	struct row *r = find(m, slot, subject);
	size_t i;

	if (len > ROW_MAX || saves_left == 0)
		return 0;
	if (saves_left > 0)
		saves_left--;
	for (i = 0; !r && i < ROWS; i++)
		if (!m->rows[i].used)
			r = &m->rows[i];
	if (!r)
		return 0;
	r->used = 1;
	r->slot = slot;
	memcpy(r->subject, subject, 32u);
	memcpy(r->bytes, bytes, len);
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	struct store *m = ctx;
	size_t i, n = 0;

	for (i = 0; i < ROWS; i++)
		if (m->rows[i].used && m->rows[i].slot == slot) {
			if (n == max)
				return 0;
			memcpy(out + 32u * n++, m->rows[i].subject, 32u);
		}
	*count = n;
	return 1;
}

/* REMOVALS LEFT TO FAIL, sec 746: a store that refuses the next ones. */
static int removes_failing;

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = find(ctx, slot, subject);

	if (removes_failing > 0) {
		removes_failing--;
		return 0;
	}
	if (r)
		r->used = 0;
	return 1;
}

/* How many rows of `slot` the store holds. */
static size_t rows_of(const struct store *m, fzn_persist_slot_t slot)
{
	size_t i, n = 0;

	for (i = 0; i < ROWS; i++)
		n += m->rows[i].used && m->rows[i].slot == slot;
	return n;
}

/* ---- a user, its one host ----------------------------------------------- */

struct user {
	uint8_t first;
	struct store store;
	fzn_persist_ops_t ops;
	fzn_sign_ops_t sign;
	fzn_agree_secret_t agree_secret;
	fzn_contact_device_t device;
	fzn_node_groups_t groups;
};

static fzn_cap_id_t member;
static struct user users[3];

static int signer(void *ctx, fzn_contact_device_t *out)
{
	*out = ((struct user *)ctx)->device;
	return 1;
}

/* A STORE OF MANY GROUPS' HEADS, made as they are walked, sec 913: more than any
 * table held, and only the last of them the group asked about. */
#define MANY_HEADS 5000u
static const uint8_t MANY_GROUP = 0x77u;

static int many_load(void *ctx, fzn_persist_slot_t slot, const uint8_t subject[FZN_PUBKEY_LEN],
                     uint8_t *out, size_t cap, size_t *len)
{
	unsigned at = ((unsigned)subject[0] << 8) | subject[1];

	(void)ctx;
	(void)slot;
	if (cap < 1u + 32u + 32u + 12u)
		return 0;
	memset(out, 0, 1u + 32u + 32u + 12u);
	out[0] = 2u;
	memset(out + 1, at + 1u == MANY_HEADS ? MANY_GROUP : 0x78u, 32u);
	memcpy(out + 33, subject, 32u);
	*len = 1u + 32u + 32u + 12u;
	return 1;
}

static int many_each(void *ctx, fzn_persist_slot_t slot,
                     int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	uint8_t subject[FZN_PUBKEY_LEN];
	unsigned i;

	(void)ctx;
	(void)slot;
	memset(subject, 0, sizeof(subject));
	for (i = 0; i < MANY_HEADS; i++) {
		subject[0] = (uint8_t)(i >> 8);
		subject[1] = (uint8_t)i;
		if (!fn(arg, subject))
			break;
	}
	return 1;
}

static int many_save(void *ctx, fzn_persist_slot_t slot, const uint8_t subject[FZN_PUBKEY_LEN],
                     const uint8_t *in, size_t len)
{
	(void)ctx;
	(void)slot;
	(void)subject;
	(void)in;
	(void)len;
	return 1;
}

static void user_up(struct user *u, uint8_t first)
{
	uint8_t seed[FZN_AGREE_SECRET_LEN];

	memset(u, 0, sizeof(*u));
	u->first = first;
	u->ops = (fzn_persist_ops_t){ mem_load, mem_save, mem_list, mem_remove, &u->store, NULL, NULL };
	u->sign = (fzn_sign_ops_t){ stub_verify, stub_sign, &u->first };
	memset(seed, first ^ 0x3cu, sizeof(seed));
	(void)fzn_agree_secret_install(&u->agree_secret, &AGREE, seed);
	memset(u->device.owner, first, FZN_PUBKEY_LEN);
	(void)fzn_prekey_issue(u->device.owner, fzn_agree_secret_public(&u->agree_secret), 1000u,
	                       &u->sign, u->device.record);
	u->groups.log.store = &u->ops;
	u->groups.log.hash = &HASH;
	u->groups.log.sign = &u->sign;
	u->groups.log.member = &member;
	u->groups.host_sign = &u->sign;
	u->groups.signer = signer;
	u->groups.signer_ctx = u;
	u->groups.rng = &RNG;
	u->groups.clock = fixed_clock;
	u->groups.agree = &AGREE;
	u->groups.aead = &AEAD;
	u->groups.agree_secret = &u->agree_secret;
}

/* `from`'S LINE READ BY `to` as another host reads it, sec 2230: an ask and an answer at a
 * time, the smallest there is, `line_bent` for one that is not what `from` holds. How it
 * ended, and in how many asks. */
static int (*line_bent)(uint8_t *reply, size_t *len, size_t ask);

static fzn_group_log_err_t read_take(void *ctx, const uint8_t *bytes, size_t len, fzn_group_tail_t *tail)
{
	fzn_group_offer_t did;

	return fzn_group_log_take(&((struct user *)ctx)->groups.log, tail, bytes, len, &did);
}

static fzn_group_offer_t read_judge(void *ctx, fzn_group_tail_t *tail, int whole)
{
	fzn_group_offer_t did = FZN_GROUP_OFFER_LOST;
	size_t dropped = 0;
	uint32_t at = 0;

	(void)fzn_group_log_settle(&((struct user *)ctx)->groups.log, tail, whole, &did, &at, &dropped);
	return did;
}

static size_t read_asks;
static int read_behind;

static fzn_node_groups_read_end_t read_line(const struct user *from, struct user *to, const uint8_t *id, uint32_t until)
{
	static uint8_t request[FZN_GROUP_LOG_ASK_MAX], reply[FZN_GROUP_LOG_PART_HEAD + 2u + FZN_GROUP_ACT_MAX];
	static fzn_group_log_ask_t ask;
	fzn_node_groups_reading_t r;
	size_t len, n, asks = 0;

	memset(&r, 0, sizeof(r));
	r.take = read_take;
	r.judge = read_judge;
	r.ctx = to;
	read_behind = 0;
	len = fzn_node_groups_read_begin(&to->groups, &r, id, request, sizeof(request));
	do {
		CHECK(len && fzn_group_log_ask_read(request, len, &ask), "an ask for a line does not read back");
		n = fzn_node_groups_read_answer(&from->groups, &ask, until, reply, sizeof(reply), &read_behind);
		asks++;
		if (line_bent && !line_bent(reply, &n, asks))
			n = 0;
	} while (fzn_node_groups_read_step(&to->groups, &r, n ? reply : NULL, n, request, sizeof(request), &len) && asks < 1000u);
	CHECK(!r.tail.on && !r.tail.bytes, "a line read to its end is held still");
	read_asks = asks;
	fzn_node_groups_read_free(&r);
	return r.end;
}

static int sync_by_asks;

/* EVERY ACT `from` HOLDS OF GROUP `id`, offered to `to`, in order, and the line judged once
 * all of it is read: what a sync carries. */
static void sync(const struct user *from, struct user *to, const uint8_t *id)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_t g;
	fzn_group_tail_t tail;
	fzn_group_offer_t did;
	size_t n = 0, dropped = 0;
	uint32_t s, at = 0;

	if (sync_by_asks && fzn_group_log_get(&to->ops, id, &g) == FZN_GROUP_LOG_OK) {
		(void)read_line(from, to, id, 0u);
		return;
	}
	memset(&tail, 0, sizeof(tail));
	if (fzn_group_log_get(&from->ops, id, &g) != FZN_GROUP_LOG_OK)
		return;
	for (s = 0; s < g.seq; s++)
		if (fzn_group_log_act(&from->groups.log, id, s, bytes, sizeof(bytes), &n)
		    == FZN_GROUP_LOG_OK)
			(void)fzn_group_log_take(&to->groups.log, &tail, bytes, n, &did);
	if (tail.on)
		(void)fzn_group_log_settle(&to->groups.log, &tail, 1, &did, &at, &dropped);
	fzn_group_tail_free(&tail);
}

static int same_secret(struct user *a, struct user *b, const uint8_t *id, uint32_t epoch)
{
	uint8_t x[FZN_GROUP_SECRET_LEN], y[FZN_GROUP_SECRET_LEN];

	return fzn_node_groups_secret(&a->groups, id, epoch, x) == FZN_GROUP_LOG_OK
	       && fzn_node_groups_secret(&b->groups, id, epoch, y) == FZN_GROUP_LOG_OK
	       && memcmp(x, y, sizeof(x)) == 0;
}

static int holds(struct user *u, const uint8_t *id, uint32_t epoch)
{
	uint8_t x[FZN_GROUP_SECRET_LEN];

	return fzn_node_groups_secret(&u->groups, id, epoch, x) == FZN_GROUP_LOG_OK;
}

static uint32_t epoch_of(struct user *u, const uint8_t *id)
{
	static fzn_group_t g;

	return fzn_group_log_get(&u->ops, id, &g) == FZN_GROUP_LOG_OK ? g.epoch : 0u;
}

static size_t tend(struct user *u, const uint8_t *id)
{
	size_t made = 0;

	CHECK(fzn_node_groups_tend(&u->groups, id, &made) == FZN_GROUP_LOG_OK, "a tend failed");
	return made;
}

/* ---- tests -------------------------------------------------------------- */

static void test_epochs_reach_members_and_no_one_else(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	uint8_t id[FZN_GROUP_ID_LEN];

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id)
	              == FZN_GROUP_LOG_OK
	              && tend(a, id) == 1u && holds(a, id, 1u),
	      "the maker did not draw the first epoch's secret");
	CHECK(tend(a, id) == 0u, "a tend with nothing to do made an act");
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL)
	              == FZN_GROUP_LOG_OK
	              && epoch_of(a, id) == 2u && tend(a, id) == 1u && holds(a, id, 2u),
	      "adding a member did not start an epoch the maker drew");
	/* B LEARNS THE GROUP, names its host; A seals it the current epoch
	 * and backfills the first. */
	sync(a, b, id);
	CHECK(tend(b, id) == 1u && !holds(b, id, 2u), "B did not name its host, or held a secret");
	sync(b, a, id);
	CHECK(tend(a, id) == 2u, "A did not seal B the current epoch and backfill the first");
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, 2u) && same_secret(a, b, id, 1u),
	      "B did not open the secrets A sealed it");
	CHECK(tend(a, id) == 0u && tend(b, id) == 0u, "a host with nothing to do made an act");
	/* REMOVED: B is given nothing after. */
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, b->device.owner, 0u, 0u, NULL)
	              == FZN_GROUP_LOG_OK
	              && tend(a, id) == 1u && holds(a, id, 3u),
	      "a removal did not start an epoch the remaining member drew");
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(!holds(b, id, 3u), "a removed member was given the epoch after its removal");
	/* BACKFILL OFF: C, added later, is given the current epoch alone. */
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_BACKFILL,
	                          0u, NULL)
	                      == FZN_GROUP_LOG_OK
	              && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u,
	                                     NULL)
	                         == FZN_GROUP_LOG_OK,
	      "fixture: backfill off, C added");
	(void)tend(a, id);
	sync(a, c, id);
	(void)tend(c, id);
	sync(c, a, id);
	(void)tend(a, id);
	sync(a, c, id);
	(void)tend(c, id);
	CHECK(same_secret(a, c, id, 4u), "C was not given the current epoch");
	CHECK(!holds(c, id, 3u) && !holds(c, id, 1u), "C was backfilled with backfill off");
	/* A LINE C WRITES WITH ITS CLOCK BEHIND A'S, sec 2420: before its own joining by the stamps,
	 * in an epoch whose secret it never gets, so the line went to nobody. A's own of that time
	 * is sealed where C cannot read, as it was written before C came. */
	{
		static fzn_group_t g;

		(void)fzn_group_log_get(&c->ops, id, &g);
		CHECK(g.epoch == 4u
		              && fzn_node_groups_epoch_at(&c->groups, &g, fzn_contact_device_key(&c->device), 1000u) == 4u,
		      "a line of a member whose clock is behind was given an epoch it has no secret of");
		(void)fzn_group_log_get(&a->ops, id, &g);
		CHECK(fzn_node_groups_epoch_at(&a->groups, &g, fzn_contact_device_key(&a->device), 1000u) == 3u,
		      "a line written before a member joined was given the epoch it joined at");
	}
}

/* A BACKFILL STEPS OVER AN EPOCH NEVER KEYED, sec 1523: two members added
 * with no tend between leave epoch 3 with no secret; C, added at 5, is
 * still given 4, 2 and 1. */
static void test_backfill_steps_over_an_epoch_never_keyed(void)
{
	struct user *a = &users[0], *c = &users[2];
	static fzn_group_t g;
	const fzn_group_host_t *h;
	uint8_t id[FZN_GROUP_ID_LEN], subject[FZN_PUBKEY_LEN];
	int k;

	user_up(a, 0x11u);
	user_up(c, 0x33u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)tend(a, id);
	memset(subject, 0x51, sizeof(subject));
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, subject, 0u, 0u, NULL);
	(void)tend(a, id);
	memset(subject, 0x52, sizeof(subject));
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, subject, 0u, 0u, NULL);
	memset(subject, 0x53, sizeof(subject));
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, subject, 0u, 0u, NULL);
	(void)tend(a, id);
	(void)fzn_group_log_get(&a->ops, id, &g);
	CHECK(g.epoch == 4u && fzn_group_commit(&g, 2u) && !fzn_group_commit(&g, 3u) && fzn_group_commit(&g, 4u),
	      "fixture: epoch 3 never keyed, 2 and 4 keyed");
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
	for (k = 0; k < 3; k++) {
		(void)tend(a, id);
		sync(a, c, id);
		(void)tend(c, id);
		sync(c, a, id);
	}
	(void)tend(a, id);
	sync(a, c, id);
	(void)tend(c, id);
	(void)fzn_group_log_get(&a->ops, id, &g);
	h = fzn_group_host(&g, fzn_contact_device_key(&c->device));
	CHECK(h && h->joined_epoch == 5u && h->backfilled_to == 1u && fzn_group_backfill_next(&g, h) == 0u,
	      "C's backfill stopped at the epoch never keyed");
	CHECK(same_secret(a, c, id, 4u) && same_secret(a, c, id, 2u) && same_secret(a, c, id, 1u),
	      "C was not given the epochs past the one never keyed");
}

static void test_a_secret_drawn_on_a_lost_fork_is_let_go(void)
{
	struct user *a = &users[0], *b = &users[1];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN], subject[32], in[FZN_GROUP_ID_LEN + 4u], wrong[1u + 32u];

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	sync(a, b, id);
	(void)tend(b, id);
	sync(b, a, id);
	(void)tend(a, id);
	sync(a, b, id);
	/* B HOLDS A SECRET of its own for the current epoch, as if it had
	 * drawn one and lost the fork to A's. */
	(void)fzn_group_log_get(&b->ops, id, &g);
	memcpy(in, id, FZN_GROUP_ID_LEN);
	in[FZN_GROUP_ID_LEN] = (uint8_t)(g.epoch >> 24);
	in[FZN_GROUP_ID_LEN + 1u] = (uint8_t)(g.epoch >> 16);
	in[FZN_GROUP_ID_LEN + 2u] = (uint8_t)(g.epoch >> 8);
	in[FZN_GROUP_ID_LEN + 3u] = (uint8_t)g.epoch;
	(void)HASH.hash(HASH.ctx, subject, sizeof(subject), in, sizeof(in));
	wrong[0] = 1u;
	memset(wrong + 1, 0x99, 32u);
	CHECK(mem_save(&b->store, FZN_PERSIST_GROUP_EPOCH, subject, wrong, sizeof(wrong)),
	      "fixture: B holds a wrong secret");
	/* READ FOR A LINE BEFORE THE DUTIES RUN (sec 1519): the lost side's
	 * secret is not the epoch's -- ABSENT, and forgotten -- where the raw
	 * read handed it over and every line failed to open. */
	{
		uint8_t got[FZN_GROUP_SECRET_LEN];

		CHECK(fzn_node_groups_secret(&b->groups, id, g.epoch, got) == FZN_GROUP_LOG_OK && got[0] == 0x99,
		      "fixture: the raw read gives the wrong secret");
		CHECK(fzn_node_groups_secret_committed(&b->groups, &g, g.epoch, got) == FZN_GROUP_LOG_ERR_ABSENT
		              && fzn_node_groups_secret(&b->groups, id, g.epoch, got) == FZN_GROUP_LOG_ERR_ABSENT,
		      "a secret not the epoch's committed one was handed out for a line, or kept");
		CHECK(fzn_node_groups_secret_committed(&b->groups, &g, g.epoch + 1000u, got) == FZN_GROUP_LOG_ERR_MOOT,
		      "an epoch with no commitment held was not said as such");
		/* KEPT APART, sec 1520: the lost secret, for the lines B sealed
		 * under it; and let go when they are sealed again. */
		{
			uint32_t epochs[4];
			uint8_t secrets[4][FZN_GROUP_SECRET_LEN];
			size_t n = 0;

			CHECK(fzn_node_groups_forked_secrets(&b->groups, id, epochs, secrets, 4, &n) == FZN_GROUP_LOG_OK
			              && n == 1 && epochs[0] == g.epoch && secrets[0][0] == 0x99,
			      "the lost fork's secret was not kept apart for this host's own lines");
			CHECK(fzn_node_groups_forked_forget(&b->groups, id, g.epoch, secrets[0]) == FZN_GROUP_LOG_OK
			              && fzn_node_groups_forked_secrets(&b->groups, id, epochs, secrets, 4, &n)
			                         == FZN_GROUP_LOG_ERR_ABSENT
			              && n == 0,
			      "a lost secret let go was still held");
		}
	}
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, g.epoch), "B kept the wrong secret over the one committed to");
	{
		uint8_t got[FZN_GROUP_SECRET_LEN];

		CHECK(fzn_node_groups_secret_committed(&b->groups, &g, g.epoch, got) == FZN_GROUP_LOG_OK,
		      "the committed secret, once taken, was not handed out for a line");
	}
}

/* THE EPOCH'S SECRET DRAWN AGAIN, sec 2440: the act that drew the first lost its place in the log
 * to one that keys nothing, so the epoch has no commitment and the next duty draws another. The
 * first went under it, with every line this host had sealed by then. */
static void test_a_secret_drawn_again_keeps_the_first(void)
{
	struct user *a = &users[0], *b = &users[1];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN], subject[32], in[FZN_GROUP_ID_LEN + 4u], first[1u + 32u];
	uint8_t secrets[4][FZN_GROUP_SECRET_LEN], got[FZN_GROUP_SECRET_LEN];
	uint32_t epochs[4];
	size_t n = 0;

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)tend(a, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)fzn_group_log_get(&a->ops, id, &g);
	CHECK(!fzn_group_commit(&g, g.epoch), "fixture: the new epoch has a secret already");
	memcpy(in, id, FZN_GROUP_ID_LEN);
	in[FZN_GROUP_ID_LEN] = (uint8_t)(g.epoch >> 24);
	in[FZN_GROUP_ID_LEN + 1u] = (uint8_t)(g.epoch >> 16);
	in[FZN_GROUP_ID_LEN + 2u] = (uint8_t)(g.epoch >> 8);
	in[FZN_GROUP_ID_LEN + 3u] = (uint8_t)g.epoch;
	(void)HASH.hash(HASH.ctx, subject, sizeof(subject), in, sizeof(in));
	first[0] = 1u;
	memset(first + 1, 0x99, 32u);
	(void)mem_save(&a->store, FZN_PERSIST_GROUP_EPOCH, subject, first, sizeof(first));
	(void)tend(a, id);
	(void)fzn_group_log_get(&a->ops, id, &g);
	CHECK(fzn_node_groups_secret_committed(&a->groups, &g, g.epoch, got) == FZN_GROUP_LOG_OK && got[0] != 0x99,
	      "the epoch was not given another secret than the one whose act lost");
	CHECK(fzn_node_groups_forked_secrets(&a->groups, id, epochs, secrets, 4, &n) == FZN_GROUP_LOG_OK && n == 1
	              && epochs[0] == g.epoch && secrets[0][0] == 0x99,
	      "the secret drawn first was not kept, and what was sealed under it opens for nobody");
	/* AND A SECOND LOST, of the same epoch: beside the first, each let go by itself. */
	memset(first + 1, 0x77, 32u);
	(void)mem_save(&a->store, FZN_PERSIST_GROUP_EPOCH, subject, first, sizeof(first));
	(void)fzn_node_groups_secret_committed(&a->groups, &g, g.epoch, got);
	CHECK(fzn_node_groups_forked_secrets(&a->groups, id, epochs, secrets, 4, &n) == FZN_GROUP_LOG_OK && n == 2
	              && secrets[0][0] == 0x99 && secrets[1][0] == 0x77,
	      "the second secret an epoch lost went over the first");
	(void)fzn_node_groups_forked_forget(&a->groups, id, g.epoch, secrets[1]);
	CHECK(fzn_node_groups_forked_secrets(&a->groups, id, epochs, secrets, 4, &n) == FZN_GROUP_LOG_OK && n == 1
	              && secrets[0][0] == 0x99,
	      "letting go of one lost secret took the other of its epoch");
}

/* A's ACTS A FORK DROPS, as the daemon keeps them. */
static fzn_node_groups_lost_t lost_acts;
static const fzn_node_groups_t *losing;

static void on_dropped(void *ctx, const uint8_t *bytes, size_t len)
{
	(void)ctx;
	(void)fzn_node_groups_lost_keep(losing, &lost_acts, bytes, len);
}

/* SOMEBODY LET IN BY A CODE, sec 2275: nobody's contact, so the act that added them is the only
 * thing that names their host. Lost to a fork and made again -- from disk too -- it names it
 * still, or they are a member whom nobody gives the group to. And how they went is told. */
static void test_a_host_named_survives_a_fork(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN];
	size_t i, tried = 0;
	uint64_t at = 0;
	uint32_t leaves = 0;
	unsigned attempt;
	int named = 0;

	for (attempt = 0; attempt < 64u && !lost_acts.n; attempt++) {
		test_now = 5000u + attempt * 10u;
		user_up(a, 0x11u);
		user_up(b, 0x22u);
		user_up(c, 0x33u);
		losing = &a->groups;
		a->groups.log.dropped = on_dropped;
		(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
		(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
		sync(a, b, id);
		(void)tend(b, id);
		CHECK(fzn_node_groups_add(&a->groups, id, c->device.owner, &c->device, 1u) == FZN_GROUP_LOG_OK, "fixture: C let in");
		sync(b, a, id);
	}
	CHECK(lost_acts.n && !(fzn_group_log_get(&a->ops, id, &g) != FZN_GROUP_LOG_OK) && !fzn_group_is_member(&g, c->device.owner),
	      "fixture: B's act took the fork from A's letting C in");
	tried = lost_acts.n;
	fzn_node_groups_lost_free(&lost_acts);
	CHECK(fzn_node_groups_lost_load(&a->groups, &lost_acts) == (long)tried, "fixture: read back at a start");
	(void)fzn_node_groups_lost_redo(&a->groups, &lost_acts, &tried);
	(void)fzn_group_log_get(&a->ops, id, &g);
	for (i = 0; i < g.n_hosts; i++)
		named |= memcmp(g.hosts[i].key, fzn_contact_device_key(&c->device), FZN_PUBKEY_LEN) == 0
		         && memcmp(g.hosts[i].owner, c->device.owner, FZN_PUBKEY_LEN) == 0;
	CHECK(fzn_group_is_member(&g, c->device.owner) && named, "one let in was made a member again with no host named");
	/* C GOES, AND COMES, AND IS TAKEN OUT. */
	CHECK(!fzn_node_groups_went(&a->groups, id, &g, c->device.owner, &at, &leaves) && !leaves && !fzn_node_groups_removals(&a->groups, id, &g),
	      "one who never left was said to have");
	sync(a, c, id);
	test_now = 7000u;
	CHECK(fzn_node_groups_act(&c->groups, FZN_GROUP_ACT_LEAVE, id, c->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK, "fixture: C leaves");
	sync(c, a, id);
	(void)fzn_group_log_get(&a->ops, id, &g);
	CHECK(fzn_node_groups_went(&a->groups, id, &g, c->device.owner, &at, &leaves) == FZN_GROUP_ACT_LEAVE && at == 7000u && leaves == 1u
	              && !fzn_node_groups_removals(&a->groups, id, &g),
	      "a leaving was not told, or not when");
	test_now = 7100u;
	(void)fzn_node_groups_add(&a->groups, id, c->device.owner, &c->device, 1u);
	test_now = 7200u;
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, c->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK, "fixture: C taken out");
	(void)fzn_group_log_get(&a->ops, id, &g);
	CHECK(fzn_node_groups_went(&a->groups, id, &g, c->device.owner, &at, &leaves) == FZN_GROUP_ACT_REMOVE && at == 7200u && leaves == 1u
	              && fzn_node_groups_removals(&a->groups, id, &g) == 1u,
	      "a taking out was not told, or read as a leaving");
	a->groups.log.dropped = NULL;
	test_now = 5000u;
}

/* ACTS A FORK DROPPED COME BACK, secs 946 and 947: every one, however many,
 * and each at its own time. The user added the members at 5000 and a note of
 * 5002 is theirs, though the fork was only seen at 5003. Which branch a fork
 * keeps goes by hash, so the fixture tries until B's act is the lower. */
#define LOST_ADDS 40u

static void test_acts_a_fork_dropped_come_back(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	static fzn_group_t g;
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	uint8_t id[FZN_GROUP_ID_LEN], subject[FZN_PUBKEY_LEN];
	size_t i, len = 0, made, tried = 0;
	uint32_t seq;
	unsigned attempt;

	for (attempt = 0; attempt < 64u && !lost_acts.n; attempt++) {
		test_now = 5000u + attempt * 10u;
		user_up(a, 0x11u);
		user_up(b, 0x22u);
		user_up(c, 0x33u);
		losing = &a->groups;
		a->groups.log.dropped = on_dropped;
		(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
		(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u,
		                          NULL);
		sync(a, b, id);
		(void)tend(b, id);
		for (i = 0; i < LOST_ADDS; i++) {
			memset(subject, (int)(0x40u + i), sizeof(subject));
			(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, subject, 0u, 0u, NULL);
		}
		test_now += 3u;
		sync(b, a, id);
	}
	CHECK(lost_acts.n >= LOST_ADDS, "fixture: B's act took the fork from A's adds");
	(void)fzn_group_log_get(&b->ops, id, &g);
	seq = g.seq - 1u;
	CHECK(fzn_group_log_act(&b->groups.log, id, seq, bytes, sizeof(bytes), &len)
	          == FZN_GROUP_LOG_OK,
	      "fixture: B's act");
	tried = lost_acts.n;
	CHECK(fzn_node_groups_lost_keep(&a->groups, &lost_acts, bytes, len) && lost_acts.n == tried,
	      "an act another host signed is not A's to make again");
	/* A STOP BEFORE THE MAKING AGAIN, sec 951: what memory held is gone,
	 * and the start reads the same acts back from disk, once each. */
	fzn_node_groups_lost_free(&lost_acts);
	CHECK(fzn_node_groups_lost_load(&a->groups, &lost_acts) == (long)tried
	              && lost_acts.n == tried && fzn_node_groups_lost_load(&a->groups, &lost_acts) == 0
	              && lost_acts.n == tried,
	      "the acts a fork dropped did not come back after a stop, or came twice");
	made = fzn_node_groups_lost_redo(&a->groups, &lost_acts, &tried);
	CHECK(made >= LOST_ADDS && lost_acts.n == 0u, "every add is made again, past any bound");
	CHECK(fzn_node_groups_lost_load(&a->groups, &lost_acts) == 0 && lost_acts.n == 0u,
	      "an act made again was read back at the next start");
	(void)fzn_group_log_get(&a->ops, id, &g);
	memset(subject, (int)(0x40u + LOST_ADDS - 1u), sizeof(subject));
	CHECK(fzn_group_is_member(&g, subject), "the last add among them stands");
	CHECK(fzn_node_group_joined_ms(&a->ops, &HASH, id, &g, subject)
	          == fzn_node_group_floor_ms(test_now - 3u),
	      "its floor is when the user added it");
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL)
	          == FZN_GROUP_LOG_OK,
	      "and another member added now");
	(void)fzn_group_log_get(&a->ops, id, &g);
	CHECK(fzn_node_group_joined_ms(&a->ops, &HASH, id, &g, c->device.owner)
	          == fzn_node_group_floor_ms(test_now),
	      "an act made now has the clock's time");
	a->groups.log.dropped = NULL;
	test_now = 5000u;
}

/* A GROUP'S TYPING, sec 1796: a word is a sealed one-byte line, carried in
 * GROUPS TYPING, held HEARD_MS from when it was heard, a host's newest
 * only, and remembered past that so it coming round again is no news. */
static void told_count(void *ctx, const uint8_t *group, const uint8_t *sender)
{
	(void)group;
	(void)sender;
	(*(size_t *)ctx)++;
}

static void test_typing_words_ride_and_lapse(void)
{
	static fzn_group_typing_table_t t;
	static fzn_group_line_t line, got;
	static uint8_t words[3u * FZN_GROUP_TYPING_WORD_LEN], msg[FZN_GROUP_TYPING_MAX];
	uint8_t secret[FZN_GROUP_SECRET_LEN], group[FZN_GROUP_ID_LEN], who[4][FZN_PUBKEY_LEN];
	const uint8_t *read_words = NULL;
	size_t len = 0, n = 0, told = 0;
	int changed = 0;

	memset(secret, 0x5e, sizeof(secret));
	memset(&line, 0, sizeof(line));
	memset(line.group, 0x47, FZN_GROUP_ID_LEN);
	line.epoch = 3u;
	memset(line.sender, 0xa1, FZN_PUBKEY_LEN);
	memset(line.host, 0xa2, FZN_PUBKEY_LEN);
	line.stime = 100000u;
	line.text[0] = 1u;
	line.text_len = 1u;
	CHECK(fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, words, sizeof(words), &len)
	              == FZN_GROUP_LINE_OK && len == FZN_GROUP_TYPING_WORD_LEN,
	      "a typing word is not a one-byte line's fixed length");
	CHECK(fzn_group_line_open(words, len, secret, &HASH, &AEAD, &got) == FZN_GROUP_LINE_OK
	              && fzn_group_typing_is_word(&got),
	      "a sealed typing word did not open as one");
	/* THE MESSAGE, both ways, and nothing else read as it. */
	len = fzn_group_typing_write(line.group, words, 1u, msg, sizeof(msg));
	CHECK(len == FZN_GROUP_TYPING_HEAD_LEN + FZN_GROUP_TYPING_WORD_LEN
	              && fzn_group_typing_read(msg, len, group, &read_words, &n) && n == 1u
	              && memcmp(group, line.group, FZN_GROUP_ID_LEN) == 0
	              && memcmp(read_words, words, FZN_GROUP_TYPING_WORD_LEN) == 0,
	      "GROUPS TYPING did not read back");
	CHECK(!fzn_group_typing_read(msg, len - 1u, group, &read_words, &n)
	              && !fzn_group_typing_read(msg, len + 0u - FZN_GROUP_TYPING_WORD_LEN, group,
	                                        &read_words, &n),
	      "GROUPS TYPING a byte short, or counting a word it lacks, was read");
	CHECK(!fzn_group_typing_read(msg, len + 1u, group, &read_words, &n), "GROUPS TYPING with a byte after it was read");
	msg[1] = 42u; /* GROUPS LINES */
	CHECK(!fzn_group_typing_read(msg, len, group, &read_words, &n), "another SUBCMD read as typing");
	CHECK(fzn_group_typing_write(line.group, words, FZN_GROUP_TYPING_WORDS_MAX + 1u, msg, sizeof(msg)) == 0u,
	      "more words than a message holds were written");
	/* TAKEN, SHOWN, PASSED ON. */
	CHECK(fzn_group_typing_take(&t, &got, words, 100500u, &changed) == 1 && changed,
	      "a new word was not taken, or not shown");
	CHECK(fzn_group_typing_who(&t, line.group, NULL, 100500u, who, 4u) == 1u
	              && memcmp(who[0], line.sender, FZN_PUBKEY_LEN) == 0,
	      "the typing member was not listed");
	CHECK(fzn_group_typing_who(&t, line.group, line.sender, 100500u, who, 4u) == 0u,
	      "this user's own typing was listed to it");
	CHECK(fzn_group_typing_words(&t, line.group, NULL, 100500u, words + FZN_GROUP_TYPING_WORD_LEN, 2u) == 1u
	              && fzn_group_typing_words(&t, line.group, line.host, 100500u, NULL, 2u) == 0u,
	      "a held word was not passed on, or was passed back to its own host");
	/* THE SAME WORD AGAIN, or one older: no news. */
	CHECK(fzn_group_typing_take(&t, &got, words, 101000u, &changed) == 0 && !changed,
	      "a word come round again was taken as news");
	/* STOPPED, from the same host: news, and no longer shown. */
	got.stime = 103000u;
	got.text[0] = 0u;
	CHECK(fzn_group_typing_take(&t, &got, words, 103000u, &changed) == 1 && changed
	              && fzn_group_typing_who(&t, line.group, NULL, 103000u, NULL, 0u) == 0u
	              && fzn_group_typing_words(&t, line.group, NULL, 103000u, NULL, 4u) == 1u,
	      "a stop did not end the showing, or was not passed on");
	/* TYPING AGAIN, and lapsing after HEARD_MS: told once, then forgotten
	 * only after KEPT_MS -- a word coming round in between is no news. */
	got.stime = 104000u;
	got.text[0] = 1u;
	(void)fzn_group_typing_take(&t, &got, words, 104000u, &changed);
	fzn_group_typing_sweep(&t, 104000u + FZN_GROUP_TYPING_HEARD_MS - 1u, told_count, &told);
	CHECK(told == 0u && fzn_group_typing_who(&t, line.group, NULL, 104000u + FZN_GROUP_TYPING_HEARD_MS - 1u,
	                                          NULL, 0u) == 1u,
	      "a word lapsed before its time");
	fzn_group_typing_sweep(&t, 104000u + FZN_GROUP_TYPING_HEARD_MS, told_count, &told);
	fzn_group_typing_sweep(&t, 104000u + FZN_GROUP_TYPING_HEARD_MS + 1u, told_count, &told);
	CHECK(told == 1u && fzn_group_typing_who(&t, line.group, NULL, 104000u + FZN_GROUP_TYPING_HEARD_MS,
	                                          NULL, 0u) == 0u
	              && fzn_group_typing_words(&t, line.group, NULL, 104000u + FZN_GROUP_TYPING_HEARD_MS, NULL, 4u) == 0u,
	      "a lapsed word was not told once, or was still shown or passed on");
	CHECK(fzn_group_typing_take(&t, &got, words, 104000u + FZN_GROUP_TYPING_HEARD_MS + 5u, &changed) == 0,
	      "a lapsed word coming round again was taken as news");
	fzn_group_typing_sweep(&t, 104000u + FZN_GROUP_TYPING_KEPT_MS, NULL, NULL);
	CHECK(t.n == 0u, "a word was remembered past KEPT_MS");
	/* TOO OLD to take at all; and a line from its sender ends it. */
	CHECK(fzn_group_typing_take(&t, &got, words, got.stime + FZN_GROUP_TYPING_OLD_MS + 1u, NULL) == 0,
	      "a word written past OLD_MS ago was taken");
	/* NOR ONE STAMPED FURTHER AHEAD, sec 2203: kept as the newest, it would have its
	 * host's own words refused until it was forgotten, and one more sent then. */
	got.stime = 300000u + FZN_GROUP_TYPING_OLD_MS + 1u;
	CHECK(fzn_group_typing_take(&t, &got, words, 300000u, NULL) == 0, "a word of a time not come yet was taken");
	got.stime = 300000u;
	(void)fzn_group_typing_take(&t, &got, words, 300000u, NULL);
	CHECK(fzn_group_typing_drop(&t, line.group, line.sender, 300100u) == 1
	              && fzn_group_typing_who(&t, line.group, NULL, 300100u, NULL, 0u) == 0u
	              && fzn_group_typing_words(&t, line.group, NULL, 300100u, NULL, 4u) == 0u
	              && fzn_group_typing_take(&t, &got, words, 300200u, NULL) == 0,
	      "a line did not end its sender's typing, or the word came back");
	told = 0;
	fzn_group_typing_sweep(&t, 300000u + FZN_GROUP_TYPING_HEARD_MS + 1u, told_count, &told);
	CHECK(told == 0u, "a typing a line ended was told ended again");
	/* TWO HOSTS OF ONE SENDER: listed once; another sender beside it. */
	got.stime = 400000u;
	(void)fzn_group_typing_take(&t, &got, words, 400000u, NULL);
	memset(got.host, 0xa3, FZN_PUBKEY_LEN);
	(void)fzn_group_typing_take(&t, &got, words, 400000u, NULL);
	memset(got.sender, 0xb1, FZN_PUBKEY_LEN);
	memset(got.host, 0xb2, FZN_PUBKEY_LEN);
	(void)fzn_group_typing_take(&t, &got, words, 400000u, NULL);
	CHECK(fzn_group_typing_who(&t, line.group, NULL, 400000u, who, 4u) == 2u,
	      "a member typing at two hosts was listed twice");
	got.text_len = 2u;
	CHECK(fzn_group_typing_take(&t, &got, words, 400001u, NULL) == 0, "a two-byte line was taken as a word");
	fzn_group_typing_free(&t);
}

/* A LINE written at one member's host, read at another's, sec 628. */
static void test_a_line_is_read_by_members_alone(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	static fzn_group_t g;
	static fzn_group_line_t line, got;
	uint8_t id[FZN_GROUP_ID_LEN], secret[FZN_GROUP_SECRET_LEN], bytes[FZN_GROUP_LINE_MAX];
	size_t len = 0, i;
	uint32_t was;

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	sync(b, a, id);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	(void)fzn_group_log_get(&a->ops, id, &g);
	CHECK(fzn_node_groups_secret(&a->groups, id, g.epoch, secret) == FZN_GROUP_LOG_OK,
	      "fixture: A holds the current epoch");
	memcpy(line.group, id, sizeof(line.group));
	line.epoch = g.epoch;
	memcpy(line.sender, a->device.owner, FZN_PUBKEY_LEN);
	memcpy(line.host, a->device.owner, FZN_PUBKEY_LEN);
	memset(line.id, 0x0d, sizeof(line.id));
	line.stime = 4321u;
	memcpy(line.text, "hello family", 12u);
	line.text_len = 12u;
	CHECK(fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, bytes, sizeof(bytes), &len)
	              == FZN_GROUP_LINE_OK,
	      "A did not seal a line");
	CHECK(fzn_group_line_peek(bytes, len, &got) == FZN_GROUP_LINE_OK && got.epoch == g.epoch
	              && memcmp(got.sender, line.sender, FZN_PUBKEY_LEN) == 0 && got.text_len == 0u,
	      "a line's clear head did not read back, or its text showed");
	CHECK(fzn_node_groups_secret(&b->groups, id, g.epoch, secret) == FZN_GROUP_LOG_OK
	              && fzn_group_line_open(bytes, len, secret, &HASH, &AEAD, &got)
	                         == FZN_GROUP_LINE_OK
	              && got.text_len == 12u && memcmp(got.text, "hello family", 12u) == 0
	              && got.stime == 4321u,
	      "B did not read A's line under the epoch's secret");
	CHECK(fzn_group_line_admit(&g, &got) == FZN_GROUP_LINE_OK, "A's own line was not admitted");
	/* EVERY BYTE BOUND. */
	for (i = 0; i < len; i++) {
		bytes[i] ^= 0x01u;
		if (fzn_group_line_open(bytes, len, secret, &HASH, &AEAD, &got) == FZN_GROUP_LINE_OK) {
			CHECK(0, "a line with a byte changed opened");
			bytes[i] ^= 0x01u;
			break;
		}
		bytes[i] ^= 0x01u;
	}
	CHECK(i == len, "every byte of a line is bound");
	CHECK(fzn_group_line_open(bytes, len - 1u, secret, &HASH, &AEAD, &got)
	              == FZN_GROUP_LINE_ERR_SHAPE,
	      "a line a byte short read");
	bytes[len] = 0u;
	CHECK(fzn_group_line_peek(bytes, len + 1u, &got) == FZN_GROUP_LINE_ERR_SHAPE,
	      "a line with a byte after it read: one line, two encodings");
	/* NAMING ANOTHER MEMBER from A's host: opens, and is not admitted. */
	memcpy(line.sender, b->device.owner, FZN_PUBKEY_LEN);
	(void)fzn_node_groups_secret(&a->groups, id, g.epoch, secret);
	(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, bytes, sizeof(bytes), &len);
	CHECK(fzn_group_line_open(bytes, len, secret, &HASH, &AEAD, &got) == FZN_GROUP_LINE_OK
	              && fzn_group_line_admit(&g, &got) == FZN_GROUP_LINE_ERR_STRANGER,
	      "a line naming B, sealed by A's host, was admitted in the current epoch");
	/* A LATER EPOCH B never got: B cannot read it. */
	was = g.epoch;
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, b->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	(void)fzn_group_log_get(&a->ops, id, &g);
	memcpy(line.sender, a->device.owner, FZN_PUBKEY_LEN);
	line.epoch = g.epoch;
	(void)fzn_node_groups_secret(&a->groups, id, g.epoch, secret);
	(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, bytes, sizeof(bytes), &len);
	(void)fzn_node_groups_secret(&b->groups, id, was, secret);
	CHECK(g.epoch > was
	              && fzn_group_line_open(bytes, len, secret, &HASH, &AEAD, &got)
	                         == FZN_GROUP_LINE_ERR_OPEN,
	      "a removed member read a line of the epoch after it left");
	/* HISTORY: B's line of the earlier epoch is still admitted, B gone. */
	memcpy(line.sender, b->device.owner, FZN_PUBKEY_LEN);
	memcpy(line.host, b->device.owner, FZN_PUBKEY_LEN);
	line.epoch = was;
	CHECK(fzn_group_line_admit(&g, &line) == FZN_GROUP_LINE_OK,
	      "a departed member's line of an earlier epoch was refused");
	/* AHEAD OF THE GROUP, from a host the log does list: refused for the
	 * epoch, not for the host. */
	memcpy(line.sender, a->device.owner, FZN_PUBKEY_LEN);
	memcpy(line.host, a->device.owner, FZN_PUBKEY_LEN);
	line.epoch = g.epoch;
	CHECK(fzn_group_line_admit(&g, &line) == FZN_GROUP_LINE_OK, "fixture: A's current line");
	line.epoch = g.epoch + 1u;
	CHECK(fzn_group_line_admit(&g, &line) == FZN_GROUP_LINE_ERR_STRANGER,
	      "a line of an epoch the group has not reached was admitted");
	(void)c;
}

/* WHOSE A HOST IS, sec 630: a member's, in a group this user is in. */
static void test_a_members_host_is_its_members(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	uint8_t id[FZN_GROUP_ID_LEN], owner[FZN_PUBKEY_LEN];

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	sync(a, b, id);
	(void)tend(b, id);
	sync(b, a, id);
	CHECK(fzn_node_group_host_owner(&a->ops, a->device.owner, b->device.owner, owner)
	              && memcmp(owner, b->device.owner, FZN_PUBKEY_LEN) == 0,
	      "a member's host was not taken as its member's");
	CHECK(!fzn_node_group_host_owner(&a->ops, a->device.owner, c->device.owner, owner),
	      "a host no group lists was taken as a member's");
	CHECK(!fzn_node_group_host_owner(&a->ops, c->device.owner, b->device.owner, owner),
	      "a member's host was taken as such for a user not in the group");
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, b->device.owner, 0u, 0u, NULL);
	CHECK(!fzn_node_group_host_owner(&a->ops, a->device.owner, b->device.owner, owner),
	      "a removed member's host was still taken as a member's");
}

/* A HOST'S LINES HELD IN ORDER, sec 629, their senders kept. */
/* A HOST'S LINES SEALED UNDER A LOST FORK'S SECRET, ISSUED AGAIN, sec 1520:
 * the two under the lost secret sealed again under the committed one,
 * after the newest; one already under the committed secret, and one of
 * another epoch, left; a second call issues nothing; the new lines open
 * under the committed secret with their ids and words. */
static void test_lines_sealed_under_a_lost_secret_issued_again(void)
{
	struct user *a = &users[0];
	static fzn_group_line_t line, got;
	fzn_group_lines_t l;
	fzn_group_line_head_t h;
	uint8_t group[32], host[32], lost[FZN_GROUP_SECRET_LEN], committed[FZN_GROUP_SECRET_LEN];
	uint8_t bytes[FZN_GROUP_LINE_MAX];
	size_t len = 0, issued = 0;
	static const char *words[4] = { "lost one", "kept", "lost two", "other epoch" };
	int k, opened = 0;

	user_up(a, 0x11u);
	l.store = &a->ops;
	l.hash = &HASH;
	memset(group, 0x71, sizeof(group));
	memset(host, 0x72, sizeof(host));
	memset(lost, 0x73, sizeof(lost));
	memset(committed, 0x74, sizeof(committed));
	memcpy(line.group, group, 32u);
	memcpy(line.host, host, 32u);
	memcpy(line.sender, host, 32u);
	for (k = 0; k < 4; k++) {
		line.epoch = k == 3 ? 6u : 5u;
		memset(line.id, 0x40 + k, sizeof(line.id));
		line.stime = 1000u + (uint64_t)k;
		line.text_len = strlen(words[k]);
		memcpy(line.text, words[k], line.text_len);
		CHECK(fzn_group_line_seal(&line, k == 1 ? committed : lost, &HASH, &AEAD, &RNG, bytes, sizeof(bytes),
		                          &len)
		                      == FZN_GROUP_LINE_OK
		              && fzn_group_lines_put(&l, (uint32_t)k + 1u, bytes, len) == FZN_GROUP_LINES_OK,
		      "fixture: a line held");
	}
	CHECK(fzn_group_lines_reissue(&l, group, host, 5u, lost, committed, &AEAD, &RNG, &issued) == FZN_GROUP_LINES_OK
	              && issued == 2 && fzn_group_lines_head(&l, group, host, &h) == FZN_GROUP_LINES_OK
	              && h.have == 6u && h.filed == 6u,
	      "the two lines under the lost secret were not issued again after the newest");
	for (k = 5; k <= 6; k++)
		if (fzn_group_lines_get(&l, group, host, (uint32_t)k, bytes, sizeof(bytes), &len) == FZN_GROUP_LINES_OK
		    && fzn_group_line_open(bytes, len, committed, &HASH, &AEAD, &got) == FZN_GROUP_LINE_OK
		    && got.epoch == 5u && got.id[0] == (k == 5 ? 0x40 : 0x42)
		    && got.text_len == strlen(words[k == 5 ? 0 : 2])
		    && memcmp(got.text, words[k == 5 ? 0 : 2], got.text_len) == 0)
			opened++;
	CHECK(opened == 2, "a line issued again did not open under the committed secret with its id and words");
	CHECK(fzn_group_lines_reissue(&l, group, host, 5u, lost, committed, &AEAD, &RNG, &issued) == FZN_GROUP_LINES_OK
	              && issued == 0 && fzn_group_lines_head(&l, group, host, &h) == FZN_GROUP_LINES_OK
	              && h.have == 6u,
	      "a line issued again was issued a second time");
	/* A READER'S VIEW of the same (sec 1525): the first copy of "lost
	 * one" has its writer's copy later; "kept" has none. */
	{
		uint8_t lost_id[FZN_GROUP_LINE_ID_LEN], kept_id[FZN_GROUP_LINE_ID_LEN];

		memset(lost_id, 0x40, sizeof(lost_id));
		memset(kept_id, 0x41, sizeof(kept_id));
		CHECK(fzn_group_lines_issued_again(&l, group, host, 1u, 6u, lost_id, committed, &AEAD)
		              && !fzn_group_lines_issued_again(&l, group, host, 2u, 6u, kept_id, committed, &AEAD)
		              && !fzn_group_lines_issued_again(&l, group, host, 1u, 6u, lost_id, lost, &AEAD),
		      "a reader did not find the writer's copy issued again, or found one not there");
	}
}

static void test_lines_are_held_in_order(void)
{
	struct user *a = &users[0];
	static fzn_group_line_t line;
	static fzn_group_line_head_t heads[4];
	fzn_group_lines_t l;
	fzn_group_line_head_t h;
	uint8_t group[32], host[32], other[32], secret[FZN_GROUP_SECRET_LEN];
	uint8_t one[FZN_GROUP_LINE_MAX], two[FZN_GROUP_LINE_MAX], got[FZN_GROUP_LINE_MAX];
	uint8_t filed[FZN_GROUP_LINE_ID_LEN], filed_other[FZN_GROUP_LINE_ID_LEN], who[32];
	size_t len1 = 0, len2 = 0, len = 0, n = 0;

	user_up(a, 0x11u);
	l.store = &a->ops;
	l.hash = &HASH;
	memset(group, 0x61, sizeof(group));
	memset(host, 0x62, sizeof(host));
	memset(other, 0x63, sizeof(other));
	memset(secret, 0x64, sizeof(secret));
	memcpy(line.group, group, 32u);
	memcpy(line.host, host, 32u);
	memcpy(line.sender, host, 32u);
	line.epoch = 1u;
	line.text_len = 3u;
	memcpy(line.text, "one", 3u);
	(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, one, sizeof(one), &len1);
	memcpy(line.text, "two", 3u);
	(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, two, sizeof(two), &len2);
	CHECK(fzn_group_lines_head(&l, group, host, &h) == FZN_GROUP_LINES_OK && h.have == 0u,
	      "a host with nothing held had a head");
	CHECK(fzn_group_lines_put(&l, 2u, two, len2) == FZN_GROUP_LINES_ERR_GAP,
	      "a line was held before the one before it");
	CHECK(fzn_group_lines_put(&l, 1u, one, len1) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_put(&l, 1u, one, len1) == FZN_GROUP_LINES_ERR_HELD
	              && fzn_group_lines_put(&l, 2u, two, len2) == FZN_GROUP_LINES_OK,
	      "a host's lines were not held in order, once each");
	CHECK(fzn_group_lines_get(&l, group, host, 2u, got, sizeof(got), &len) == FZN_GROUP_LINES_OK
	              && len == len2 && memcmp(got, two, len) == 0
	              && fzn_group_lines_get(&l, group, host, 3u, got, sizeof(got), &len)
	                         == FZN_GROUP_LINES_ERR_ABSENT,
	      "a held line did not read back, or one past the head did");
	CHECK(fzn_group_lines_filed(&l, group, host, 3u) == FZN_GROUP_LINES_ERR_MALFORMED
	              && fzn_group_lines_filed(&l, group, host, 1u) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_heads(&l, group, heads, 4u, &n) == FZN_GROUP_LINES_OK
	              && n == 1u && heads[0].have == 2u && heads[0].filed == 1u,
	      "the head did not say what is held and filed, or filed past what is held");
	CHECK(fzn_group_lines_filed_id(&HASH, host, line.id, filed)
	              && fzn_group_lines_filed_id(&HASH, other, line.id, filed_other)
	              && memcmp(filed, filed_other, sizeof(filed)) != 0,
	      "two hosts' lines of one id were filed under one id");
	CHECK(fzn_group_lines_sender(&l, group, filed, who) == FZN_GROUP_LINES_ERR_ABSENT
	              && fzn_group_lines_sender_keep(&l, group, filed, host) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_sender(&l, group, filed, who) == FZN_GROUP_LINES_OK
	              && memcmp(who, host, 32u) == 0,
	      "a line's sender was not kept");
	/* AND THE ID ANOTHER HOST'S COPY OF IT HAS, sec 2186, apart from its sender. */
	CHECK(fzn_group_lines_same(&l, group, filed_other, got) == FZN_GROUP_LINES_ERR_ABSENT
	              && fzn_group_lines_same_keep(&l, group, filed_other, filed) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_same(&l, group, filed_other, got) == FZN_GROUP_LINES_OK && memcmp(got, filed, sizeof(filed)) == 0
	              && fzn_group_lines_sender(&l, group, filed_other, who) == FZN_GROUP_LINES_ERR_ABSENT
	              && fzn_group_lines_same(&l, group, filed, got) == FZN_GROUP_LINES_ERR_ABSENT,
	      "the other id of a line two hosts sent does not lead to the one it is filed under");
}

/* A TRIM, sec 664: lines up to a point gone and the base moved past them;
 * a host's first line given past its head taken from there, every later
 * one in order; a version 1 head read as base 0. */
static int held_is(const fzn_group_lines_t *l, const uint8_t *group, const uint8_t *host, uint32_t have, uint32_t base,
                   uint32_t filed);

/* GONE BEFORE 400, and ahead from 1000 on. */
static int old_or_ahead(void *ctx, uint64_t stime)
{
	(void)ctx;
	return stime < 400u ? 1 : stime >= 1000u ? -1 : 0;
}

/* A LINE STAMPED AHEAD, and one of an epoch that is not, sec 2420. */
static void test_a_line_that_holds_the_rest(void)
{
	static const uint64_t AT[] = { 100u, 5000u, 200u, 300u, 400u, 6000u };
	struct user *a = &users[1];
	static fzn_group_line_t line;
	static uint8_t sealed[6][FZN_GROUP_LINE_MAX];
	uint8_t group[32], host[32], secret[FZN_GROUP_SECRET_LEN];
	fzn_group_lines_t l;
	fzn_group_line_head_t h;
	size_t lens[6], k, dropped = 9u;

	user_up(a, 0x21u);
	l.store = &a->ops;
	l.hash = &HASH;
	memset(group, 0x81, sizeof(group));
	memset(host, 0x82, sizeof(host));
	memset(secret, 0x84, sizeof(secret));
	memset(&line, 0, sizeof(line));
	memcpy(line.group, group, 32u);
	memcpy(line.host, host, 32u);
	memcpy(line.sender, host, 32u);
	line.epoch = 1u;
	line.text_len = 1u;
	for (k = 0; k < 6u; k++) {
		line.stime = AT[k];
		line.id[0] = (uint8_t)k;
		(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, sealed[k], sizeof(sealed[k]), &lens[k]);
		CHECK(fzn_group_lines_put(&l, (uint32_t)k + 1u, sealed[k], lens[k]) == FZN_GROUP_LINES_OK, "fixture: six lines held");
	}
	(void)fzn_group_lines_filed(&l, group, host, 1u);
	(void)fzn_group_lines_head(&l, group, host, &h);
	CHECK(fzn_group_lines_gone_to(&l, &h, old_or_ahead, NULL) == 4u,
	      "a line of a clock that ran ahead kept those after it, or one to be kept went");
	h.have = 2u;
	CHECK(fzn_group_lines_gone_to(&l, &h, old_or_ahead, NULL) == 1u, "a line stamped ahead went with nothing after it gone");
	/* THE SECOND LET GO, with all behind it, and its host's own taken there. */
	CHECK(fzn_group_lines_ask_again(&l, group, host, 2u, &dropped) == FZN_GROUP_LINES_OK && dropped == 5u
	              && held_is(&l, group, host, 1u, 0u, 1u)
	              && fzn_group_lines_put(&l, 2u, sealed[3], lens[3]) == FZN_GROUP_LINES_OK && held_is(&l, group, host, 2u, 0u, 1u),
	      "a line somebody numbered for another's host could not be replaced by its own");
	CHECK(fzn_group_lines_ask_again(&l, group, host, 3u, &dropped) == FZN_GROUP_LINES_OK && dropped == 0u
	              && held_is(&l, group, host, 2u, 0u, 1u),
	      "asked again from past the last, something was let go");
}

static void test_lines_trimmed_from_a_base(void)
{
	struct user *a = &users[1];
	static fzn_group_line_t line;
	fzn_group_lines_t l;
	fzn_group_line_head_t h;
	uint8_t group[32], host[32], fresh[32], secret[FZN_GROUP_SECRET_LEN];
	static uint8_t sealed[5][FZN_GROUP_LINE_MAX];
	uint8_t got[FZN_GROUP_LINE_MAX];
	size_t lens[5], len = 0, removed = 9, k;

	user_up(a, 0x21u);
	l.store = &a->ops;
	l.hash = &HASH;
	memset(group, 0x71, sizeof(group));
	memset(host, 0x72, sizeof(host));
	memset(fresh, 0x73, sizeof(fresh));
	memset(secret, 0x74, sizeof(secret));
	memcpy(line.group, group, 32u);
	memcpy(line.sender, host, 32u);
	line.epoch = 1u;
	line.text_len = 1u;
	for (k = 0; k < 5u; k++) {
		memcpy(line.host, k < 4u ? host : fresh, 32u);
		line.text[0] = (uint8_t)('a' + k);
		(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, sealed[k],
		                          sizeof(sealed[k]), &lens[k]);
	}
	for (k = 0; k < 3u; k++)
		CHECK(fzn_group_lines_put(&l, (uint32_t)k + 1u, sealed[k], lens[k]) == FZN_GROUP_LINES_OK,
		      "fixture: lines 1 to 3 held");
	CHECK(fzn_group_lines_trim(&l, group, host, 2u, &removed) == FZN_GROUP_LINES_OK
	              && removed == 2u && fzn_group_lines_head(&l, group, host, &h) == FZN_GROUP_LINES_OK
	              && h.base == 2u && h.have == 3u && h.filed == 2u,
	      "a trim to 2 did not remove two lines and move the base and filed past them");
	CHECK(fzn_group_lines_get(&l, group, host, 1u, got, sizeof(got), &len)
	                      == FZN_GROUP_LINES_ERR_ABSENT
	              && fzn_group_lines_get(&l, group, host, 3u, got, sizeof(got), &len)
	                         == FZN_GROUP_LINES_OK,
	      "a trimmed line was still held, or the line past it gone");
	CHECK(fzn_group_lines_put(&l, 4u, sealed[3], lens[3]) == FZN_GROUP_LINES_OK,
	      "the line after the head was not taken past a trim");
	CHECK(fzn_group_lines_trim(&l, group, host, 1u, &removed) == FZN_GROUP_LINES_OK
	              && removed == 0u && fzn_group_lines_head(&l, group, host, &h) == FZN_GROUP_LINES_OK
	              && h.base == 2u,
	      "a trim below the base moved it back");
	/* A REMOVAL REFUSED, sec 746: the base not moved past a line still on
	 * disk, so the next trim removes it. With the base saved first, the
	 * line was left below it for good, its text past its rule. */
	{
		size_t before = rows_of(&a->store, FZN_PERSIST_GROUP_LINE);

		removes_failing = 1;
		CHECK(fzn_group_lines_trim(&l, group, host, 4u, &removed) != FZN_GROUP_LINES_OK
		              && fzn_group_lines_head(&l, group, host, &h) == FZN_GROUP_LINES_OK
		              && h.base == 2u,
		      "a trim whose removal was refused moved the base past it");
		removes_failing = 0;
		CHECK(fzn_group_lines_trim(&l, group, host, 4u, &removed) == FZN_GROUP_LINES_OK
		              && fzn_group_lines_head(&l, group, host, &h) == FZN_GROUP_LINES_OK
		              && h.base == 4u
		              && rows_of(&a->store, FZN_PERSIST_GROUP_LINE) == before - 2u,
		      "a line whose removal was refused was left on disk below the base");
	}
	/* A FRESH HEAD given line 7 first: its sender trimmed 1 to 6. */
	CHECK(fzn_group_lines_put(&l, 7u, sealed[4], lens[4]) == FZN_GROUP_LINES_ERR_GAP,
	      "a strict put took a line past the head");
	CHECK(fzn_group_lines_put_from(&l, 7u, sealed[4], lens[4]) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_head(&l, group, fresh, &h) == FZN_GROUP_LINES_OK
	              && h.base == 6u && h.have == 7u,
	      "a host's first line past its head was not taken from there");
	/* MORE HEADS ACROSS THE GROUPS THAN A TABLE HELD, sec 913. */
	{
		fzn_persist_ops_t many;
		fzn_group_lines_t ml;
		fzn_group_line_head_t found[2];
		uint8_t asked[32];
		size_t nf = 9u;

		memset(&many, 0, sizeof(many));
		many.load = many_load;
		many.save = many_save;
		many.each = many_each;
		ml.store = &many;
		ml.hash = &HASH;
		memset(asked, MANY_GROUP, sizeof(asked));
		CHECK(fzn_group_lines_heads(&ml, asked, found, 2u, &nf) == FZN_GROUP_LINES_OK && nf == 1u,
		      "a head among 5000 was not found");
	}
	/* A MEMBER'S HIGH WATER, sec 911. */
	{
		fzn_group_line_water_t w;
		uint8_t said[2u * 36u];
		uint32_t have = 99u;

		CHECK(fzn_group_lines_water(&l, group, fresh, &w) == FZN_GROUP_LINES_ERR_ABSENT,
		      "a host that said nothing had a high water");
		CHECK(fzn_group_lines_water_keep(&l, group, fresh, 5u, 1000u) == FZN_GROUP_LINES_OK
		              && fzn_group_lines_water(&l, group, fresh, &w) == FZN_GROUP_LINES_OK
		              && w.have == 5u && w.at == 1000u,
		      "a high water did not read as said");
		CHECK(fzn_group_lines_water_keep(&l, group, fresh, 5u, 2000u) == FZN_GROUP_LINES_OK
		              && fzn_group_lines_water(&l, group, fresh, &w) == FZN_GROUP_LINES_OK
		              && w.at == 1000u,
		      "a high water said again moved its time, so a quiet round wrote");
		CHECK(fzn_group_lines_water_keep(&l, group, fresh, 3u, 3000u) == FZN_GROUP_LINES_OK
		              && fzn_group_lines_water(&l, group, fresh, &w) == FZN_GROUP_LINES_OK
		              && w.have == 3u && w.at == 3000u,
		      "a host's lower word did not stand");
		CHECK(fzn_group_lines_water(&l, group, host, &w) == FZN_GROUP_LINES_ERR_ABSENT,
		      "one host's high water read as another's");
		fzn_group_lines_water_forget(&l, group, fresh);
		CHECK(fzn_group_lines_water(&l, group, fresh, &w) == FZN_GROUP_LINES_ERR_ABSENT,
		      "a forgotten high water stayed");
		{
			fzn_group_lines_range_t every, before;
			const uint8_t *lo = memcmp(fresh, host, 32u) < 0 ? fresh : host;
			const uint8_t *hi = lo == fresh ? host : fresh;

			memset(&every, 0, sizeof(every));
			every.end = 1;
			memset(&before, 0, sizeof(before));
			memcpy(before.hi, host, 32u);
			memcpy(said, lo, 32u);
			fzn_put_be32(said + 32u, lo == host ? 7u : 1u);
			memcpy(said + 36u, hi, 32u);
			fzn_put_be32(said + 68u, hi == host ? 7u : 1u);
			CHECK(fzn_group_lines_water_said(said, 2u, &every, host, &have) == 1 && have == 7u,
			      "a sync's head for this host was not read");
			memcpy(said, fresh, 32u);
			CHECK(fzn_group_lines_water_said(said, 1u, &every, host, &have) == 1 && have == 0u,
			      "a page whose range holds this host and names it not did not say none");
			CHECK(fzn_group_lines_water_said(said, 1u, &before, host, &have) == 0,
			      "a page whose range ends before this host said none of it");
		}
	}
	/* A VERSION 1 HEAD, as stored before sec 664, reads as base 0. */
	{
		uint8_t subject[32], v1[1u + 32u + 32u + 4u + 4u], in[1u + 32u + 32u + 4u];
		uint8_t other[32];

		memset(other, 0x75, sizeof(other));
		in[0] = 'h';
		memcpy(in + 1, group, 32u);
		memcpy(in + 33, other, 32u);
		memset(in + 65, 0, 4u);
		CHECK(HASH.hash(HASH.ctx, subject, 32u, in, sizeof(in)), "fixture: the head's subject");
		v1[0] = 1u;
		memcpy(v1 + 1, group, 32u);
		memcpy(v1 + 33, other, 32u);
		memset(v1 + 65, 0, 8u);
		v1[68] = 5u;
		v1[72] = 3u;
		CHECK(a->ops.save(a->ops.ctx, FZN_PERSIST_GROUP_LINE_HEAD, subject, v1, sizeof(v1))
		              && fzn_group_lines_head(&l, group, other, &h) == FZN_GROUP_LINES_OK
		              && h.have == 5u && h.filed == 3u && h.base == 0u,
		      "a version 1 head did not read with base 0");
	}
}

static size_t verb(struct user *u, const char *line, char *reply, size_t cap)
{
	fzn_request_t r;

	memset(reply, 0, cap);
	if (!fzn_vocabulary_split((const uint8_t *)line, strlen(line), &r))
		return 0;
	return fzn_node_groups_local(&u->groups, &r, reply, cap);
}

static size_t lines_said;
static char last_said[512];

static void said_here(void *ctx, fzn_entry_level_t level, const char *line)
{
	(void)ctx;
	(void)level;
	lines_said++;
	(void)snprintf(last_said, sizeof(last_said), "%s", line);
}

/* ONE MEMBER'S DEVICE NOTHING CAN BE SEALED TO, sec 2221: the others are keyed, it is said to be
 * so, and it is given all it lacks once it names a good key. The whole act failed, so nobody
 * held the epoch it was added in, each with a secret of their own. */
static void test_a_device_nothing_can_be_sealed_to(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN], none[FZN_AGREE_PUBLIC_LEN];
	char reply[1024];
	const uint8_t *key;
	uint32_t e;

	test_now = 9000u;
	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	a->groups.said = said_here;
	lines_said = 0;
	memset(none, 0, sizeof(none));
	(void)fzn_prekey_issue(c->device.owner, none, 1000u, &c->sign, c->device.record);
	key = fzn_contact_device_key(&c->device);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	sync(b, a, id);
	(void)tend(a, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
	sync(a, c, id);
	CHECK(fzn_node_groups_act(&c->groups, FZN_GROUP_ACT_HOST, id, c->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK,
	      "fixture: C's device in the group");
	sync(c, a, id);
	e = epoch_of(a, id);
	CHECK(tend(a, id) >= 1u, "a member's device with a bad key kept the epoch from everybody");
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, e), "B does not hold the epoch a device with a bad key was added in");
	CHECK(fzn_group_log_get(&a->ops, id, &g) == FZN_GROUP_LOG_OK && fzn_group_host(&g, key)
	              && fzn_group_host(&g, key)->keyed_epoch == 0u,
	      "a device nothing can be sealed to is listed as given the epoch");
	CHECK(lines_said == 1u && strstr(last_said, "nothing can be sealed"), "nothing says why a device reads nothing");
	test_now += 100000u;
	CHECK(tend(a, id) == 0u && tend(b, id) == 0u && lines_said == 1u, "a device with a bad key is owed for ever");
	CHECK(fzn_node_group_rename(&a->ops, id, "team", 4u) == FZN_CONTACT_OK
	              && verb(a, "get group team host", reply, sizeof(reply)) && strstr(reply, ",0,unsealable")
	              && !strstr(strstr(reply, ",0,unsealable") + 5, "unsealable"),
	      "get group host does not say which device nothing can be sealed to");
	/* A GOOD KEY NAMED: it has what it lacked, the group's older words too. */
	(void)fzn_prekey_issue(c->device.owner, fzn_agree_secret_public(&c->agree_secret), 2000u, &c->sign, c->device.record);
	sync(a, c, id);
	CHECK(tend(c, id) == 1u, "a device with a new key did not name it");
	sync(c, a, id);
	CHECK(tend(a, id) >= 1u, "a device that named a good key is not given the epoch");
	sync(a, c, id);
	(void)tend(c, id);
	CHECK(same_secret(a, c, id, e) && same_secret(a, c, id, e - 1u), "a device that named a good key does not read the group");
	CHECK(verb(a, "get group team host", reply, sizeof(reply)) && !strstr(reply, "unsealable"),
	      "a device that named a good key is said to be unable to read");
	/* ALONE, with a key of its own nothing can be sealed to: no act, and no failure. */
	user_up(b, 0x22u);
	(void)fzn_prekey_issue(b->device.owner, none, 1000u, &b->sign, b->device.record);
	(void)fzn_node_groups_act(&b->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	CHECK(tend(b, id) == 0u && !holds(b, id, 1u), "a secret was kept for an epoch nobody could be given");
}

/* A HOST WHOSE BOXES OPEN FOR NOBODY: what it seals is under another secret than agreed. */
static int agree_wrong(void *ctx, uint8_t shared[FZN_AGREE_SHARED_LEN], const uint8_t secret[FZN_AGREE_SECRET_LEN],
                       const uint8_t peer[FZN_AGREE_PUBLIC_LEN])
{
	const int ok = AGREE.agree(ctx, shared, secret, peer);

	shared[0] ^= 1u;
	return ok;
}

/* A BOX THAT DOES NOT OPEN, sec 2221: who it was sealed to is listed as given the epoch, so nobody
 * gives it again. It says it holds nothing, and is given it; three times an epoch, so that a
 * member who seals nothing but rubbish does not have it write for ever. */
static void test_a_box_that_does_not_open(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	static fzn_group_t g;
	fzn_agree_ops_t wrong = AGREE;
	uint8_t id[FZN_GROUP_ID_LEN];
	uint32_t e;
	size_t i, named = 0;

	wrong.agree = agree_wrong;
	test_now = 9000u;
	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	sync(b, a, id);
	(void)tend(a, id);
	sync(a, b, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	sync(a, c, id);
	(void)fzn_node_groups_act(&c->groups, FZN_GROUP_ACT_HOST, id, c->device.owner, 0u, 0u, NULL);
	sync(c, b, id);
	sync(c, a, id);
	e = epoch_of(b, id);
	/* B GIVES IT TO C, and none of it opens. */
	b->groups.agree = &wrong;
	test_now += 100000u;
	CHECK(tend(b, id) >= 1u, "fixture: B seals to C");
	b->groups.agree = &AGREE;
	sync(b, c, id);
	CHECK(fzn_group_log_get(&c->ops, id, &g) == FZN_GROUP_LOG_OK
	              && fzn_group_host(&g, fzn_contact_device_key(&c->device))->keyed_epoch == e,
	      "fixture: C is listed as given the epoch");
	CHECK(tend(c, id) == 1u && !holds(c, id, e), "a device given a box that does not open does not say so");
	sync(c, a, id);
	test_now += 100000u;
	(void)tend(a, id);
	sync(a, c, id);
	CHECK(tend(c, id) == 0u && same_secret(a, c, id, e), "a device that said its box does not open is not given another");
	/* AND A MEMBER WHO GOES ON: not for ever. */
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, b->device.owner, 0u, 0u, NULL);
	a->groups.agree = &wrong;
	for (i = 0; i < 8u; i++) {
		test_now += 100000u;
		(void)tend(a, id);
		sync(a, c, id);
		named += tend(c, id);
		sync(c, a, id);
	}
	a->groups.agree = &AGREE;
	CHECK(named == 3u, "a device given nothing but rubbish says so other than three times an epoch");
}

/* AN ACT OF A TIME NOT COME, sec 2221, its signer's clock wrong: the others wait their turn from when
 * it is first seen here, and not until then. */
static void test_an_act_dated_far_ahead(void)
{
	struct user *a = &users[0], *b = &users[1];
	uint8_t id[FZN_GROUP_ID_LEN];

	test_now = 9000u;
	user_up(a, 0x11u);
	user_up(b, 0x22u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	sync(a, b, id);
	/* B NAMES ITSELF by a clock thirty years ahead, and A, whose turn it is, is gone. */
	test_now = 1000000000u;
	CHECK(fzn_node_groups_act(&b->groups, FZN_GROUP_ACT_HOST, id, b->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK,
	      "fixture: B's act far ahead");
	test_now = 9100u;
	CHECK(tend(b, id) == 0u, "one whose turn it is not keyed at once");
	test_now = 9100u + 600u;
	CHECK(tend(b, id) >= 1u && holds(b, id, epoch_of(b, id)), "an act dated far ahead keeps the others from ever keying");
}

/* THE LAST ADMIN'S LEAVE, sec 688: refused with the two ways out, and let
 * through once another member is an admin. */
static void test_the_last_admin_is_told_the_ways_out(void)
{
	struct user *a = &users[0], *b = &users[1];
	uint8_t id[FZN_GROUP_ID_LEN];
	char reply[1024];
	size_t i;
	int read = 1;

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	CHECK(verb(a, "add group fam", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0
	              && strlen(reply) >= 3u + 2u * FZN_GROUP_ID_LEN,
	      "fixture: a group made by the verb");
	for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
		unsigned v = 0;

		read &= sscanf(reply + 3u + 2u * i, "%2x", &v) == 1;
		id[i] = (uint8_t)v;
	}
	CHECK(read && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u,
	                                  0u, NULL) == FZN_GROUP_LOG_OK,
	      "fixture: B added");
	CHECK(verb(a, "remove group fam", reply, sizeof(reply))
	              && strcmp(reply, "denied the last admin may not leave while others are in the "
	                               "group: make another member an admin, or remove the others, "
	                               "first\n") == 0,
	      "the last admin's leave was not refused with the ways out");
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADMIN_ADD, id, b->device.owner, 0u, 0u,
	                          NULL) == FZN_GROUP_LOG_OK
	              && verb(a, "remove group fam", reply, sizeof(reply))
	              && strcmp(reply, "ok\n") == 0,
	      "with another admin, the leave was still refused");
}

/* What `u` calls group `id`, compared. */
static int called(const struct user *u, const uint8_t *id, const char *name)
{
	char now[FZN_CONTACT_NAME_MAX + 1u];
	size_t len = 0;

	return fzn_node_group_name(&u->ops, id, now, &len) == FZN_CONTACT_OK && len == strlen(name)
	       && memcmp(now, name, len) == 0;
}

/* GIVEN ANOTHER NAME, sec 2142: an admin's word names it so at every member,
 * at one whose own group has the name `NAME_2`, and at one added after by the
 * new name and not its maker's; a member's word is refused, and so is a name
 * another of the asker's groups has. A name lost to a fork is given again. */
static void test_a_group_given_another_name(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	static fzn_node_groups_lost_t lost;
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	uint8_t id[FZN_GROUP_ID_LEN];
	fzn_group_t *g = malloc(sizeof(*g));
	char reply[1024];
	size_t i, len = 0, tried = 0;
	int read = 1;

	user_up(a, 0x71u);
	user_up(b, 0x72u);
	user_up(c, 0x73u);
	CHECK(g && verb(a, "add group fam", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0, "fixture: fam made");
	for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
		unsigned v = 0;

		read &= sscanf(reply + 3u + 2u * i, "%2x", &v) == 1;
		id[i] = (uint8_t)v;
	}
	CHECK(read && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK
	              && verb(a, "add group work", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0
	              && verb(b, "add group kin", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0,
	      "fixture: B added, A in work too, B in a group of its own called kin");
	sync(a, b, id);
	CHECK(fzn_node_groups_name_learned(&b->groups, id) == FZN_CONTACT_OK && called(b, id, "fam"),
	      "fixture: B calls it fam, as its maker does");
	CHECK(verb(b, "set group fam name mine", reply, sizeof(reply)) && strncmp(reply, "denied", 6) == 0 && called(b, id, "fam"),
	      "a member who is no admin renamed the group");
	CHECK(verb(a, "set group fam name work", reply, sizeof(reply)) && strncmp(reply, "ok", 2) != 0 && called(a, id, "fam"),
	      "a group was given the name another of this user's has");
	CHECK(verb(a, "set group fam name", reply, sizeof(reply)) && strncmp(reply, "malformed", 9) == 0,
	      "a rename naming nothing was not refused as that");
	CHECK(verb(a, "set group fam name kin", reply, sizeof(reply)) && strcmp(reply, "ok\n") == 0 && called(a, id, "kin"),
	      "an admin did not rename the group");
	CHECK(verb(a, "set group kin name kin", reply, sizeof(reply)) && strcmp(reply, "ok\n") == 0
	              && fzn_group_log_get(&a->ops, id, g) == FZN_GROUP_LOG_OK && g->seq == 3u,
	      "the name it has given again was refused, or made an act");
	sync(a, b, id);
	CHECK(fzn_node_groups_name_learned(&b->groups, id) == FZN_CONTACT_OK && called(b, id, "kin_2"),
	      "a member with a group of that name did not call it by the next");
	CHECK(fzn_node_groups_name_learned(&b->groups, id) == FZN_CONTACT_OK && called(b, id, "kin_2"),
	      "the name moved on where nothing had changed");
	/* AND BACK to one free there. */
	CHECK(verb(a, "set group kin name Sunday%20walk", reply, sizeof(reply)) && strcmp(reply, "ok\n") == 0
	              && called(a, id, "Sunday walk"),
	      "a name of two words was not taken");
	sync(a, b, id);
	CHECK(fzn_node_groups_name_learned(&b->groups, id) == FZN_CONTACT_OK && called(b, id, "Sunday walk"),
	      "a member did not follow to a name of two words");
	/* ADDED AFTER: the name it goes by now. */
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK,
	      "fixture: C added");
	sync(a, c, id);
	CHECK(fzn_node_groups_name_learned(&c->groups, id) == FZN_CONTACT_OK && called(c, id, "Sunday walk"),
	      "one added after the rename calls it as its maker first did");
	/* A NAME THIS HOST SHOWS NO GROUP BY, a line end in it: the act stands, the
	 * name here stays. */
	{
		fzn_group_act_t act;
		const char bad[] = { FZN_GROUP_NAME_VERSION, 'a', '\n', 'b' };

		(void)fzn_group_log_get(&a->ops, id, g);
		CHECK(fzn_group_log_act(&a->groups.log, id, g->seq - 1u, bytes, sizeof(bytes), &len) == FZN_GROUP_LOG_OK
		              && fzn_group_act_decode(bytes, len, &act) == FZN_GROUP_ACT_OK,
		      "fixture: an act of A's to go by");
		g->name_len = sizeof(bad) - 1u;
		memcpy(g->name, bad + 1, sizeof(bad) - 1u);
		CHECK(fzn_group_log_put(&a->ops, g) == FZN_GROUP_LOG_OK
		              && fzn_node_groups_name_learned(&a->groups, id) == FZN_CONTACT_OK && called(a, id, "Sunday walk"),
		      "a name that is none was shown, or took the group's own away");
	}
	/* LOST TO A FORK: the rename is among the acts made again, its name with it. */
	memset(&lost, 0, sizeof(lost));
	(void)fzn_group_log_get(&c->ops, id, g);
	for (i = 0; i < g->seq; i++) {
		fzn_group_act_t act;

		if (fzn_group_log_act(&c->groups.log, id, (uint32_t)i, bytes, sizeof(bytes), &len) == FZN_GROUP_LOG_OK
		    && fzn_group_act_decode(bytes, len, &act) == FZN_GROUP_ACT_OK && act.kind == FZN_GROUP_ACT_SET
		    && act.payload_len == 4u)
			(void)fzn_node_groups_lost_keep(&a->groups, &lost, bytes, len);
	}
	CHECK(lost.n == 1u, "fixture: the act that called it kin, as one a fork dropped");
	(void)fzn_node_groups_lost_redo(&a->groups, &lost, &tried);
	CHECK(tried == 1u && fzn_group_log_get(&a->ops, id, g) == FZN_GROUP_LOG_OK && g->name_len == 3u
	              && memcmp(g->name, "kin", 3u) == 0,
	      "a rename a fork dropped was not made again with its name");
	/* A PICTURE GIVEN, sec 2265, and that act lost to a fork as well: made again whole. */
	{
		static const uint8_t none[FZN_GROUP_PICTURE_LEN];
		uint8_t hash[FZN_GROUP_PICTURE_LEN];

		memset(hash, 0x5a, sizeof(hash));
		CHECK(fzn_node_groups_picture(&a->groups, id, hash) == FZN_GROUP_LOG_OK
		              && fzn_group_log_get(&a->ops, id, g) == FZN_GROUP_LOG_OK && memcmp(g->picture, hash, sizeof(hash)) == 0
		              && fzn_node_groups_picture(&a->groups, id, hash) == FZN_GROUP_LOG_ERR_MOOT,
		      "a group was not given its picture, or was given it twice");
		CHECK(fzn_node_groups_picture(&c->groups, id, none) != FZN_GROUP_LOG_OK, "a member who is no admin took it away");
		fzn_node_groups_lost_free(&lost);
		memset(&lost, 0, sizeof(lost));
		CHECK(fzn_group_log_act(&a->groups.log, id, g->seq - 1u, bytes, sizeof(bytes), &len) == FZN_GROUP_LOG_OK,
		      "fixture: the act that gave it");
		(void)fzn_node_groups_lost_keep(&a->groups, &lost, bytes, len);
		CHECK(lost.n == 1u && fzn_node_groups_picture(&a->groups, id, none) == FZN_GROUP_LOG_OK, "fixture: kept as lost, and none now");
		(void)fzn_node_groups_lost_redo(&a->groups, &lost, &tried);
		CHECK(tried == 1u && fzn_group_log_get(&a->ops, id, g) == FZN_GROUP_LOG_OK && memcmp(g->picture, hash, sizeof(hash)) == 0,
		      "a picture a fork dropped was not given again");
	}
	fzn_node_groups_lost_free(&lost);
	free(g);
}

/* A MEMBER WHO IS NO CONTACT, BY KEY, sec 1985: the group's maker takes out,
 * and proposes an admin, somebody another admin added, by the key `get group`
 * lists them by; a key nobody in the group holds is refused as that, and a key
 * adds nobody, adding being a contact's. */
static void test_a_member_who_is_no_contact_is_acted_on_by_key(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	uint8_t id[FZN_GROUP_ID_LEN];
	char reply[1024], line[256], b_hex[65], c_hex[65];
	size_t i;
	int read = 1;

	user_up(a, 0x61u);
	user_up(b, 0x62u);
	user_up(c, 0x63u);
	for (i = 0; i < FZN_PUBKEY_LEN; i++) {
		(void)snprintf(b_hex + 2u * i, 3u, "%02x", b->device.owner[i]);
		(void)snprintf(c_hex + 2u * i, 3u, "%02x", c->device.owner[i]);
	}
	CHECK(verb(a, "add group kin", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0, "fixture: kin made");
	for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
		unsigned v = 0;

		read &= sscanf(reply + 3u + 2u * i, "%2x", &v) == 1;
		id[i] = (uint8_t)v;
	}
	CHECK(read && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK
	              && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL) == FZN_GROUP_LOG_OK,
	      "fixture: B and C added, no contacts of A's");
	(void)snprintf(line, sizeof(line), "add admin kin %s", b_hex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strcmp(reply, "ok\n") == 0, "a member who is no contact was not made an admin by key");
	(void)snprintf(line, sizeof(line), "remove member kin %s", c_hex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strcmp(reply, "ok\n") == 0, "a member who is no contact was not taken out by key");
	CHECK(verb(a, line, reply, sizeof(reply)) && strcmp(reply, "error no member of the group has that key\n") == 0,
	      "a key nobody in the group holds was not refused as that");
	(void)snprintf(line, sizeof(line), "add member kin %s", c_hex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strncmp(reply, "error ", 6) == 0, "a key that is no contact's added somebody");
}

/* A GROUP OTHERS WERE IN, DELETED ALONE, sec 1096: fuzzypickles' remade crew.
 * The admin removes the last other member and deletes; the delete is a
 * signed leave, the log is kept to serve it, and an act of the group
 * arriving later does not name it again here. */
/* THE ANSWERS A BINARY GROUPS LISTING WROTE, in order (sec 1170). */
static struct {
	uint8_t m[4][FZN_NODE_GROUPS_BINARY_MAX + FZN_STATUS_LEN_MAX]; /* a row, or a STATUS and its words */
	size_t len[4], n;
} gbin;

static int gbin_put(void *ctx, const uint8_t *msg, size_t len)
{
	(void)ctx;
	if (gbin.n == 4u || len > sizeof(gbin.m[0]))
		return 0;
	memcpy(gbin.m[gbin.n], msg, len);
	gbin.len[gbin.n++] = len;
	return 1;
}

static void test_a_group_once_shared_is_left_alone(void)
{
	struct user *a = &users[0], *b = &users[1];
	static fzn_group_t held;
	uint8_t id[FZN_GROUP_ID_LEN], again[FZN_GROUP_ID_LEN];
	char reply[1024], name[FZN_CONTACT_NAME_MAX + 1u];
	size_t i, len = 0;
	int read = 1;

	user_up(a, 0x44u);
	user_up(b, 0x55u);
	CHECK(verb(a, "add group crew", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0,
	      "fixture: crew made");
	for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
		unsigned v = 0;

		read &= sscanf(reply + 3u + 2u * i, "%2x", &v) == 1;
		id[i] = (uint8_t)v;
	}
	CHECK(read
	              && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u,
	                                     0u, NULL) == FZN_GROUP_LOG_OK
	              && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, b->device.owner,
	                                     0u, 0u, NULL) == FZN_GROUP_LOG_OK,
	      "fixture: B added and removed");
	CHECK(verb(a, "remove group crew", reply, sizeof(reply)) && strcmp(reply, "ok\n") == 0,
	      "the admin, alone in a group once shared, could not delete it");
	CHECK(fzn_group_log_get(a->groups.log.store, id, &held) == FZN_GROUP_LOG_OK
	              && held.n_members == 0u,
	      "the delete wrote no leave, or did not keep the log to serve it");
	CHECK(fzn_node_groups_name_learned(&a->groups, id) != FZN_CONTACT_OK
	              && fzn_node_group_name(a->groups.log.store, id, name, &len) != FZN_CONTACT_OK,
	      "a group left was named again by an act of it arriving");
	CHECK(verb(a, "list group", reply, sizeof(reply)) && strncmp(reply, "ok 0 0", 6) == 0,
	      "a group left is still listed");
	/* LEFT ON ANOTHER DEVICE, this one having named it: its name goes as the leave
	 * comes. B, whom an admin took out of it, still has a name for what was said. */
	CHECK(fzn_node_group_rename(a->groups.log.store, id, "crew", 4u) == FZN_CONTACT_OK
	              && fzn_node_groups_name_learned(&a->groups, id) == FZN_CONTACT_ERR_ABSENT
	              && fzn_node_group_name(a->groups.log.store, id, name, &len) != FZN_CONTACT_OK,
	      "a group left on another device goes by its name here still");
	{
		void *const was = a->groups.signer_ctx;

		a->groups.signer_ctx = b->groups.signer_ctx;
		CHECK(fzn_node_group_rename(a->groups.log.store, id, "crew", 4u) == FZN_CONTACT_OK
		              && fzn_node_groups_name_learned(&a->groups, id) == FZN_CONTACT_OK,
		      "one taken out of a group lost its name for it");
		a->groups.signer_ctx = was;
		(void)a->groups.log.store->remove(a->groups.log.store->ctx, FZN_PERSIST_GROUP_LABEL, id);
	}
	/* A NAME LEFT BEHIND ON IT GIVES WAY: the group made again, as if
	 * learned, takes its maker's name from the group left. */
	CHECK(verb(a, "add group crew", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0,
	      "fixture: crew made again");
	for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
		unsigned v = 0;

		read &= sscanf(reply + 3u + 2u * i, "%2x", &v) == 1;
		again[i] = (uint8_t)v;
	}
	CHECK(read
	              && a->groups.log.store->remove(a->groups.log.store->ctx,
	                                             FZN_PERSIST_GROUP_LABEL, again)
	              && fzn_node_group_rename(a->groups.log.store, id, "crew", 4u) == FZN_CONTACT_OK,
	      "fixture: the name left on the group left, the new one unnamed");
	CHECK(fzn_node_groups_name_learned(&a->groups, again) == FZN_CONTACT_OK
	              && fzn_node_group_name(a->groups.log.store, again, name, &len) == FZN_CONTACT_OK
	              && len == 4u && memcmp(name, "crew", 4u) == 0
	              && fzn_node_group_name(a->groups.log.store, id, name, &len) != FZN_CONTACT_OK,
	      "a name left on a group left did not give way to the group made again");

	/* THE SAME IN BINARY, sec 1170: the one group this user is in -- the
	 * one made again, by its id, as crew, its maker an admin -- then an ok;
	 * the group left not listed; anything but `list` malformed. */
	{
		static const uint8_t list[] = { 0x0d, 0x80 }, other[] = { 0x0d, 0x99 };

		memset(&gbin, 0, sizeof(gbin));
		CHECK(fzn_node_groups_binary(&a->groups, list, sizeof(list), gbin_put, NULL) && gbin.n == 2u
		              && gbin.m[0][0] == 0x0d && gbin.m[0][1] == 0x81 && memcmp(gbin.m[0] + 2, again, 32) == 0
		              && gbin.m[0][38] == 1 && gbin.m[0][47] == 4 && memcmp(gbin.m[0] + 48, "crew", 4) == 0
		              && gbin.m[1][0] == 0x13 && gbin.m[1][1] == 0,
		      "the groups in binary were not the one this user is in, then an ok");
		memset(&gbin, 0, sizeof(gbin));
		CHECK(fzn_node_groups_binary(&a->groups, other, sizeof(other), gbin_put, NULL) && gbin.n == 1u
		              && gbin.m[0][0] == 0x13 && gbin.m[0][1] == 2,
		      "no such groups request was not malformed");

		/* AND ONE GROUP'S ROSTER, sec 1179: the group made again holds its
		 * maker alone, an admin, by root key and no contact name; the
		 * group left holds nobody; an id no group has is refused. */
		{
			uint8_t ask[34], nobody[34];

			ask[0] = nobody[0] = 0x0d;
			ask[1] = nobody[1] = 0x82;
			memcpy(ask + 2, again, 32);
			memset(nobody + 2, 0xee, 32);
			memset(&gbin, 0, sizeof(gbin));
			CHECK(fzn_node_groups_binary(&a->groups, ask, sizeof(ask), gbin_put, NULL) && gbin.n == 2u
			              && gbin.m[0][0] == 0x0d && gbin.m[0][1] == 0x83
			              && memcmp(gbin.m[0] + 2, a->device.owner, 32) == 0 && gbin.m[0][34] == 1
			              && gbin.m[0][35] == 0 && gbin.m[1][0] == 0x13 && gbin.m[1][1] == FZN_STATUS_OK,
			      "a group's roster in binary was not its maker alone, an admin, then an ok");
			memcpy(ask + 2, id, 32);
			memset(&gbin, 0, sizeof(gbin));
			CHECK(fzn_node_groups_binary(&a->groups, ask, sizeof(ask), gbin_put, NULL) && gbin.n == 1u
			              && gbin.m[0][0] == 0x13 && gbin.m[0][1] == FZN_STATUS_OK,
			      "a group left listed a member in binary");
			memset(&gbin, 0, sizeof(gbin));
			CHECK(fzn_node_groups_binary(&a->groups, nobody, sizeof(nobody), gbin_put, NULL) && gbin.n == 1u
			              && gbin.m[0][0] == 0x13 && gbin.m[0][1] == FZN_STATUS_ERROR,
			      "an id no group has was answered as an empty roster");
		}

		/* AND THE WRITES, sec 1222: a group made in binary answered with
		 * its id, there by the verb; a later member's backfill, on by
		 * default, set off and read back in binary; a member who is no contact refused in the
		 * verb's words, never as malformed. */
		{
			static const uint8_t make[] = { 0x0d, 0x84, 1, 4, 'b', 'a', 'n', 'd', 0 };
			static const uint8_t off[] = { 0x0d, 0x84, 8, 4, 'b', 'a', 'n', 'd', 0 };
			static const uint8_t ask[] = { 0x0d, 0x87, 4, 'b', 'a', 'n', 'd' };
			static const uint8_t stranger[] = { 0x0d, 0x84, 3, 4, 'b', 'a', 'n', 'd', 3, 'z', 'e', 'd' };
			uint8_t made[32];

			memset(&gbin, 0, sizeof(gbin));
			CHECK(fzn_node_groups_binary(&a->groups, make, sizeof(make), gbin_put, NULL) && gbin.n == 2u
			              && gbin.m[0][0] == 0x0d && gbin.m[0][1] == 0x85 && gbin.m[1][0] == 0x13
			              && gbin.m[1][1] == FZN_STATUS_OK,
			      "a group made in binary was not its id, then an ok");
			memcpy(made, gbin.m[0] + 2, 32);
			CHECK(fzn_node_group_find(a->groups.log.store, "band", 4u, made + 0) == FZN_CONTACT_OK,
			      "the group made in binary was not there by its name");
			memset(&gbin, 0, sizeof(gbin));
			CHECK(fzn_node_groups_binary(&a->groups, off, sizeof(off), gbin_put, NULL) && gbin.n == 1u
			              && gbin.m[0][1] == FZN_STATUS_OK,
			      "a backfill set in binary was refused");
			memset(&gbin, 0, sizeof(gbin));
			CHECK(fzn_node_groups_binary(&a->groups, ask, sizeof(ask), gbin_put, NULL) && gbin.n == 2u
			              && gbin.m[0][1] == 0x88 && gbin.m[0][2] == 0 && gbin.m[1][1] == FZN_STATUS_OK,
			      "the backfill set was not read back in binary as off");
			memset(&gbin, 0, sizeof(gbin));
			CHECK(fzn_node_groups_binary(&a->groups, stranger, sizeof(stranger), gbin_put, NULL) && gbin.n == 1u
			              && gbin.m[0][0] == 0x13 && gbin.m[0][1] == FZN_STATUS_ERROR,
			      "a member who is no contact was not refused as an error");
		}
	}
}

/* A GROUP'S ID BY ITS NAME, sec 2046: `get group NAME id` says it, by the
 * name and by the id itself, where a group this user was taken out of is in
 * no listing to read it from; a name held nowhere is refused, not zeros. */
static void test_a_group_id_by_its_name(void)
{
	struct user *a = &users[0];
	char reply[256], line[128], hex[2u * FZN_GROUP_ID_LEN + 1u];

	user_up(a, 0x11u);
	CHECK(verb(a, "add group kin", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0,
	      "fixture: kin made");
	(void)snprintf(hex, sizeof(hex), "%.64s", reply + 3);
	CHECK(verb(a, "get group kin id", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0
	              && strncmp(reply + 3, hex, 64) == 0 && reply[67] == '\n',
	      "get group NAME id did not say the group's id");
	(void)snprintf(line, sizeof(line), "get group %s id", hex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0 && strncmp(reply + 3, hex, 64) == 0,
	      "get group ID id did not say the group's id");
	CHECK(verb(a, "get group nosuch id", reply, sizeof(reply)) && strncmp(reply, "ok", 2) != 0,
	      "get group NAME id answered for a name held nowhere");
}

/* A GROUP NAMED AS A PERSON NAMES ONE, sec 2017: "Our family", by the text
 * verb as one escaped word and in binary as its bytes, kept and found as
 * typed; listed as one word; a raw space a stray word, refused, and a name
 * that would break a line refused by both ways in. */
static void test_a_name_as_a_person_writes_it(void)
{
	struct user *a = &users[0];
	uint8_t id[FZN_GROUP_ID_LEN];
	char reply[1024], name[FZN_CONTACT_NAME_MAX + 1u];
	size_t len = 0;

	user_up(a, 0x55u);
	CHECK(verb(a, "add group Our%20family", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0,
	      "a group named Our%20family was refused");
	CHECK(fzn_node_group_find(a->groups.log.store, "Our family", 10u, id) == FZN_CONTACT_OK
	              && fzn_node_group_name(a->groups.log.store, id, name, &len) == FZN_CONTACT_OK && len == 10u
	              && strcmp(name, "Our family") == 0
	              && fzn_node_group_find(a->groups.log.store, "Our%20family", 12u, id) == FZN_CONTACT_OK,
	      "the group was not kept as Our family, found as typed and as escaped");
	CHECK(verb(a, "list group", reply, sizeof(reply)) && strstr(reply, " Our%20family,") != NULL,
	      "list group did not write the name as one escaped word");
	CHECK(verb(a, "add group book club", reply, sizeof(reply)) && strncmp(reply, "malformed ", 10) == 0
	              && fzn_node_group_find(a->groups.log.store, "book", 4u, id) == FZN_CONTACT_ERR_ABSENT,
	      "a raw space made the group book, the word after it passed over");
	CHECK(verb(a, "add group tab%09x", reply, sizeof(reply)) && strncmp(reply, "malformed ", 10) == 0
	              && verb(a, "add group %20lead", reply, sizeof(reply)) && strncmp(reply, "malformed ", 10) == 0
	              && verb(a, "add group 50%25", reply, sizeof(reply)) && strncmp(reply, "malformed ", 10) == 0,
	      "a tab, a leading space or a % was taken in a group's name");
	{
		static const uint8_t make[] = { 0x0d, 0x84, 1, 8, 'K', 'i', 'n', ' ', 'f', 'o', 'l', 'k', 0 };
		static const uint8_t tab[] = { 0x0d, 0x84, 1, 3, 'a', '\t', 'b', 0 };
		static const uint8_t ask[] = { 0x0d, 0x87, 8, 'K', 'i', 'n', ' ', 'f', 'o', 'l', 'k' };

		memset(&gbin, 0, sizeof(gbin));
		CHECK(fzn_node_groups_binary(&a->groups, make, sizeof(make), gbin_put, NULL) && gbin.n == 2u
		              && gbin.m[0][1] == 0x85 && gbin.m[1][1] == FZN_STATUS_OK
		              && fzn_node_group_find(a->groups.log.store, "Kin folk", 8u, id) == FZN_CONTACT_OK,
		      "a group named Kin folk in binary was not made and found so");
		memset(&gbin, 0, sizeof(gbin));
		CHECK(fzn_node_groups_binary(&a->groups, ask, sizeof(ask), gbin_put, NULL) && gbin.n == 2u
		              && gbin.m[0][1] == 0x88 && gbin.m[1][1] == FZN_STATUS_OK,
		      "Kin folk's backfill was not read in binary by its name");
		memset(&gbin, 0, sizeof(gbin));
		CHECK(fzn_node_groups_binary(&a->groups, tab, sizeof(tab), gbin_put, NULL) && gbin.n == 1u
		              && gbin.m[0][1] == FZN_STATUS_MALFORMED
		              && fzn_node_group_find(a->groups.log.store, "a", 1u, id) == FZN_CONTACT_ERR_ABSENT,
		      "a group named with a tab in binary was not refused as malformed");
	}
}

/* TWO GROUPS OF ONE NAME AT A MEMBER, sec 890: fuzzypickles' group-same-name.
 * The second goes by `crew_2`, each still found by its id. */
static void test_two_groups_of_one_name(void)
{
	struct user *a = &users[0];
	uint8_t first[FZN_GROUP_ID_LEN], second[FZN_GROUP_ID_LEN], found[FZN_GROUP_ID_LEN];
	char reply[1024], name[FZN_CONTACT_NAME_MAX + 1u];
	size_t i, len = 0;
	int read = 1;

	user_up(a, 0x33u);
	CHECK(verb(a, "add group crew", reply, sizeof(reply)) && strncmp(reply, "ok ", 3) == 0,
	      "fixture: the first crew");
	for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
		unsigned v = 0;

		read &= sscanf(reply + 3u + 2u * i, "%2x", &v) == 1;
		first[i] = (uint8_t)v;
	}
	CHECK(read && fzn_node_group_rename(a->groups.log.store, first, "was", 3u) == FZN_CONTACT_OK
	              && verb(a, "add group crew", reply, sizeof(reply))
	              && strncmp(reply, "ok ", 3) == 0,
	      "fixture: a second group made crew, the first renamed");
	for (i = 0; i < FZN_GROUP_ID_LEN; i++) {
		unsigned v = 0;

		read &= sscanf(reply + 3u + 2u * i, "%2x", &v) == 1;
		second[i] = (uint8_t)v;
	}
	/* AS IF LEARNED: this host has no name for the first, whose maker called
	 * it crew, and the second holds that here. */
	CHECK(read && a->groups.log.store->remove(a->groups.log.store->ctx, FZN_PERSIST_GROUP_LABEL,
	                                          first),
	      "fixture: the first's name forgotten here");
	CHECK(fzn_node_groups_name_learned(&a->groups, first) == FZN_CONTACT_OK
	              && fzn_node_group_name(a->groups.log.store, first, name, &len) == FZN_CONTACT_OK
	              && len == 6u && memcmp(name, "crew_2", 6u) == 0,
	      "a group whose maker's name is held here did not go by name_2");
	CHECK(fzn_node_group_find(a->groups.log.store, "crew", 4u, found) == FZN_CONTACT_OK
	              && memcmp(found, second, sizeof(found)) == 0
	              && fzn_node_group_find(a->groups.log.store, "crew_2", 6u, found) == FZN_CONTACT_OK
	              && memcmp(found, first, sizeof(found)) == 0,
	      "the two groups are not each found by its own name");
}

/* sec 803: `u`'s host rotates its prekey, the old secret wiped. */
static void rotate(struct user *u, uint8_t seed_byte)
{
	uint8_t seed[FZN_AGREE_SECRET_LEN];

	fzn_agree_secret_wipe(&u->agree_secret);
	memset(seed, seed_byte, sizeof(seed));
	(void)fzn_agree_secret_install(&u->agree_secret, &AGREE, seed);
	(void)fzn_prekey_issue(u->device.owner, fzn_agree_secret_public(&u->agree_secret), 2000u,
	                       &u->sign, u->device.record);
}

static const fzn_group_host_t *host_of(struct user *u, const uint8_t *id, const struct user *who)
{
	static fzn_group_t g;

	return fzn_group_log_get(&u->ops, id, &g) == FZN_GROUP_LOG_OK
	               ? fzn_group_host(&g, fzn_contact_device_key(&who->device))
	               : NULL;
}

static void test_a_host_whose_prekey_rotated(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	const fzn_group_host_t *h;
	uint8_t id[FZN_GROUP_ID_LEN];
	uint32_t seq_before;

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id)
	              == FZN_GROUP_LOG_OK
	              && tend(a, id) == 1u
	              && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u,
	                                     0u, NULL)
	                         == FZN_GROUP_LOG_OK,
	      "fixture: A's group, B added");
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	sync(b, a, id);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, 2u) && same_secret(a, b, id, 1u),
	      "fixture: B holds both epochs");
	h = host_of(b, id, b);
	seq_before = h ? h->seq : 0u;

	/* ROTATED, HOLDING ALL: named again, its marks kept. */
	rotate(b, 0x5au);
	CHECK(tend(b, id) == 1u && (h = host_of(b, id, b)) != NULL && h->seq != seq_before
	              && h->keyed_epoch == 2u && h->backfilled_to == 1u,
	      "B, rotated and holding every epoch, was not named again with its marks kept");
	CHECK(tend(b, id) == 0u, "B named itself again with nothing rotated");
	sync(b, a, id);
	CHECK(tend(a, id) == 0u, "A sealed again what B holds");

	/* THE NEXT EPOCH reaches B under its new prekey. */
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL)
	              == FZN_GROUP_LOG_OK
	              && tend(a, id) >= 1u,
	      "fixture: C added, epoch 3 drawn and sealed");
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, 3u), "B could not open the epoch sealed after its rotation");

	/* ROTATED BEFORE OPENING, backfill off: named again, its marks begun
	 * anew, and given the current epoch and its own older ones again. */
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_BACKFILL,
	                          0u, NULL)
	                      == FZN_GROUP_LOG_OK
	              && fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, c->device.owner, 0u,
	                                     0u, NULL)
	                         == FZN_GROUP_LOG_OK
	              && tend(a, id) >= 1u,
	      "fixture: backfill off, C removed, epoch 4 sealed to B's prekey");
	rotate(b, 0x6bu);
	sync(a, b, id);
	h = host_of(b, id, b);
	seq_before = h ? h->seq : 0u;
	/* NAMED AGAIN, MARKS BEGUN ANEW; its own epoch 3, which it still holds,
	 * it may seal to itself in the same tend. */
	CHECK(tend(b, id) >= 1u && !holds(b, id, 4u) && (h = host_of(b, id, b)) != NULL
	              && h->seq != seq_before && h->keyed_epoch == 0u,
	      "B, rotated before opening epoch 4, was not named again with its marks begun anew");
	sync(b, a, id);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, 4u), "B was not given epoch 4 again");
	h = host_of(a, id, b);
	CHECK(h && h->backfilled_to == 2u,
	      "with backfill off, B was not given its own older epochs again, or was given one "
	      "before it joined");

	/* A HOST ACT SAYING MORE THAN HOLDS OR NOT is refused. */
	CHECK(fzn_node_groups_act(&b->groups, FZN_GROUP_ACT_HOST, id, b->device.owner, 0u, 2u, NULL)
	              != FZN_GROUP_LOG_OK,
	      "a HOST act with a value of 2 was taken");
}

/* A SYNC IN PAGES, sec 1604: every head named on some page, sorted, and
 * the pages' ranges covering every key between them, so a host the asker
 * holds nothing of is answered on exactly one page. */
static void test_a_sync_in_pages(void)
{
	static fzn_group_line_head_t heads[600];
	static uint8_t named[FZN_GROUP_LINES_PAGE_MAX * FZN_GROUP_LINES_NAMED_LEN];
	fzn_group_lines_range_t range, empty;
	uint8_t probe[32];
	size_t i, k, page, first, count, seen = 0, homes;
	uint32_t have;
	int ordered = 1, covered = 1, in_own = 1;

	for (i = 0; i < 600u; i++) {
		memset(&heads[i], 0, sizeof(heads[i]));
		for (k = 0; k < 32u; k++)
			heads[i].host[k] = (uint8_t)((i * 2654435761u >> (k % 4u * 8u)) ^ k);
		heads[i].have = (uint32_t)i + 1u;
	}
	fzn_group_lines_sort(heads, 600u);
	for (i = 1; i < 600u; i++)
		ordered &= memcmp(heads[i - 1u].host, heads[i].host, 32u) < 0;
	CHECK(ordered, "the heads were not sorted by key");
	CHECK(fzn_group_lines_page(heads, 0u, 255u, 0u, &first, &range) == 0u && range.end
	              && fzn_group_lines_in_range(&range, heads[0].host),
	      "no heads asked for no host's lines");
	for (page = 0; ; page++) {
		count = fzn_group_lines_page(heads, 600u, 255u, page, &first, &range);
		if (count == 0u)
			break;
		CHECK(count <= FZN_GROUP_LINES_PAGE_MAX && first == seen,
		      "a page did not follow the one before");
		for (k = 0; k < count; k++) {
			memcpy(named + k * FZN_GROUP_LINES_NAMED_LEN, heads[first + k].host, 32u);
			fzn_put_be32(named + k * FZN_GROUP_LINES_NAMED_LEN + 32u, heads[first + k].have);
			in_own &= fzn_group_lines_in_range(&range, heads[first + k].host);
		}
		CHECK(fzn_group_lines_named_ok(named, count, &range),
		      "a page's heads were out of order or out of its range");
		CHECK(fzn_group_lines_named(named, count, heads[first + count / 2u].host, &have)
		              && have == heads[first + count / 2u].have,
		      "a named head was not found by halving");
		seen += count;
		if (range.end)
			break;
	}
	CHECK(seen == 600u && page == 2u && in_own, "600 heads were not named on three pages");
	CHECK(fzn_group_lines_page(heads, 600u, 255u, 3u, &first, &empty) == 0u && !empty.end
	              && !fzn_group_lines_in_range(&empty, heads[0].host),
	      "a page past the last stood for a key");
	/* A KEY NO HEAD HAS lies in exactly one page's range, the first's below
	 * every head and the last's past every one. */
	for (i = 0; i < 3u && covered; i++) {
		memset(probe, i == 0u ? 0x00 : i == 1u ? 0x80 : 0xff, sizeof(probe));
		homes = 0;
		for (page = 0; page < 3u; page++) {
			(void)fzn_group_lines_page(heads, 600u, 255u, page, &first, &range);
			homes += (size_t)fzn_group_lines_in_range(&range, probe);
		}
		covered = homes == 1u;
	}
	CHECK(covered, "a host the asker holds nothing of was in no page's range, or in two");
	memcpy(named, heads[1].host, 32u);
	memcpy(named + FZN_GROUP_LINES_NAMED_LEN, heads[0].host, 32u);
	memset(&range, 0, sizeof(range));
	range.end = 1;
	CHECK(!fzn_group_lines_named_ok(named, 2u, &range), "heads out of order were taken");
	CHECK(fzn_group_lines_page(heads, 600u, 1u, 599u, &first, &range) == 1u && range.end
	              && first == 599u,
	      "a page of one did not reach the last head");
}

/* `u`'s host kept at `at` as a contact's device, reached on loopback: what a
 * contact pass keeps of a contact's hosts. */
static void knows(struct user *at, const struct user *u)
{
	fzn_contact_device_t d = u->device;

	memcpy(d.address, "127.0.0.1", 9u);
	d.address_len = 9u;
	d.port = (uint16_t)(4000u + u->first);
	CHECK(fzn_contact_device_keep(&at->ops, &d) == FZN_CONTACT_DEVICE_OK, "fixture: a contact's device kept");
}

/* A MEMBER ADDED WITH THE HOSTS THE ADDER KNOWS, sec 2040: B's host is listed by A's
 * add, A seals it the epoch at once, and B, learning the group, makes no act -- its
 * host named, the secret there to open. Thirty hosts naming themselves at once lost
 * forks to each other one a round. */
static void test_a_member_is_added_with_its_hosts(void)
{
	struct user *a = &users[0], *b = &users[1];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN];

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	knows(a, b);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)tend(a, id);
	CHECK(fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL)
	              == FZN_GROUP_LOG_OK
	              && fzn_group_log_get(&a->ops, id, &g) == FZN_GROUP_LOG_OK
	              && fzn_group_host(&g, fzn_contact_device_key(&b->device)),
	      "B's host, known to A, was not named by A's add");
	CHECK(tend(a, id) == 2u, "A did not draw the new epoch sealed to B's host, and backfill the first");
	sync(a, b, id);
	CHECK(tend(b, id) == 0u && same_secret(a, b, id, 2u) && same_secret(a, b, id, 1u),
	      "B made an act of its own, or did not open the epochs A sealed it");
}

/* WHO KEYS AN EPOCH, sec 2040: the host whose act began it, at once; every other
 * holder after a wait, and then only what is still owed. A adds C, whose host A
 * knows: B, holding the secrets too, makes nothing while A is about. A gone, B
 * does it after the wait. */
static void test_the_one_that_began_an_epoch_keys_it(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	uint8_t id[FZN_GROUP_ID_LEN];
	uint64_t was = test_now;

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	knows(a, b);
	knows(a, c);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, 2u), "fixture: B holds epoch 2");
	/* C ADDED BY A; B learns it first. */
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
	sync(a, b, id);
	CHECK(tend(b, id) == 0u, "B, which did not add C, drew and sealed the epoch at once");
	CHECK(tend(a, id) >= 1u, "A, which added C, did not key the epoch at once");
	/* A GONE before keying the next: B waits, then does it. */
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, c->device.owner, 0u, 0u, NULL);
	sync(a, b, id);
	CHECK(tend(b, id) == 0u, "B keyed an epoch A began, with no wait");
	test_now += 15u;
	CHECK(tend(b, id) == 0u, "B keyed an epoch A began before its wait was out");
	test_now += 60u;
	CHECK(tend(b, id) >= 1u && holds(b, id, epoch_of(b, id)),
	      "B did not key an epoch still owed after its wait");
	test_now = was;
}

/* A LEAVER KEYS NOTHING MORE, sec 2040: the epoch its leave began is the first
 * listed host's to key at once -- the maker's here -- and B still waits. */
static void test_a_leavers_epoch_is_keyed_by_the_first_host(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	uint8_t id[FZN_GROUP_ID_LEN];

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	knows(a, b);
	knows(a, c);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, b, id);
	sync(a, c, id);
	(void)tend(b, id);
	(void)tend(c, id);
	CHECK(fzn_node_groups_act(&c->groups, FZN_GROUP_ACT_LEAVE, id, c->device.owner, 0u, 0u, NULL)
	              == FZN_GROUP_LOG_OK,
	      "fixture: C leaves");
	sync(c, a, id);
	sync(c, b, id);
	CHECK(tend(b, id) == 0u, "B keyed a leaver's epoch at once, not the first host listed");
	CHECK(tend(a, id) >= 1u && holds(a, id, epoch_of(a, id)),
	      "the first host listed did not key a leaver's epoch at once");
}

/* AN EPOCH OWED FALLS TO ONE HOST AT A TIME, sec 2213: a thousand of three members, every other
 * one of the first member's off, and no two that are there have the same wait; those off
 * lengthen nobody's. */
static int duty_here(const uint8_t key[FZN_PUBKEY_LEN], int own)
{
	(void)own;
	return key[0] != 0u || (key[2] & 1u);
}

static int by_length(const void *a, const void *b)
{
	const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return x < y ? -1 : x > y;
}

static void test_an_epoch_owed_falls_to_one_at_a_time(void)
{
	static fzn_group_t g;
	static uint64_t waits[1000];
	fzn_node_groups_t ng;
	size_t i, n = 0, same = 0;
	uint64_t whole;

	memset(&ng, 0, sizeof(ng));
	memset(&g, 0, sizeof(g));
	g.n_members = 3u;
	for (i = 0; i < 3u; i++)
		memset(g.members[i], (int)(0x40u + i), FZN_PUBKEY_LEN);
	for (g.n_hosts = 0; g.n_hosts < 1000u && g.n_hosts < FZN_GROUP_HOSTS_MAX; g.n_hosts++) {
		fzn_group_host_t *const h = &g.hosts[g.n_hosts];

		memcpy(h->owner, g.members[g.n_hosts % 3u], FZN_PUBKEY_LEN);
		h->key[0] = (uint8_t)(g.n_hosts % 3u);
		h->key[1] = (uint8_t)(g.n_hosts / 3u >> 8);
		h->key[2] = (uint8_t)(g.n_hosts / 3u);
	}
	whole = fzn_node_groups_duty_wait(&ng, &g, g.hosts[g.n_hosts - 1u].key);
	ng.host_here = duty_here;
	for (i = 0; i < g.n_hosts; i++)
		if (duty_here(g.hosts[i].key, 1))
			waits[n++] = fzn_node_groups_duty_wait(&ng, &g, g.hosts[i].key);
	qsort(waits, n, sizeof(*waits), by_length);
	for (i = 1u; i < n; i++)
		same += waits[i] == waits[i - 1u];
	CHECK(n > 5u && !same, "two hosts of a group come to an epoch owed at the same moment");
	CHECK(waits[0] == 20u, "the first of them waits longer than it did");
	/* THE LAST HOST OF THE FIRST MEMBER'S, half of those before it off. */
	CHECK(fzn_node_groups_duty_wait(&ng, &g, g.hosts[g.n_hosts - 1u].key) - 20u <= (whole - 20u) / 2u + 100u,
	      "hosts switched off are waited for");
}

/* THE HOST A's JUDGEMENT CALLS TAKEN OUT BY ITS PERSON, sec 2052: one key, or none. */
static uint8_t judged_out[FZN_PUBKEY_LEN];

static int judge_out(void *ctx, const fzn_group_t *g, const fzn_group_host_t *h)
{
	(void)ctx;
	(void)g;
	return memcmp(h->key, judged_out, FZN_PUBKEY_LEN) == 0;
}

/* A HOST TAKEN OUT BY ITS PERSON, sec 2052. While the log lists it, A seals it no new
 * epoch -- the sealer's own choice -- and `get group host` says so; A, an admin, takes it
 * out in one act: unlisted, among the outs, a new epoch begun without it. It cannot name
 * itself back, a member who is neither an admin nor its person cannot take a host out, a
 * host out cannot act so, and an ADD naming it passes it over. Let back, it names itself
 * again. */
static void test_a_host_taken_out_by_its_person(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN];
	char reply[1024], line[256], hex[8], bhex[2u * FZN_PUBKEY_LEN + 1u];
	const uint8_t *bkey;
	uint32_t e;
	size_t i;

	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	knows(a, b);
	knows(a, c);
	bkey = fzn_contact_device_key(&b->device);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, 2u), "fixture: B holds epoch 2");
	/* NAMED HERE, as the verbs find a group by its name. */
	CHECK(fzn_node_group_rename(&a->ops, id, "team", 4u) == FZN_CONTACT_OK, "fixture: the group named");
	memcpy(hex, "team", 5u);
	for (i = 0; i < FZN_PUBKEY_LEN; i++)
		(void)snprintf(bhex + 2u * i, 3u, "%02x", bkey[i]);
	/* TAKEN OUT BY ITS PERSON, as A judges it: a new epoch is sealed to C and not to B. */
	memcpy(judged_out, bkey, FZN_PUBKEY_LEN);
	a->groups.host_out = judge_out;
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
	e = epoch_of(a, id);
	CHECK(tend(a, id) >= 1u && holds(a, id, e), "A did not key the epoch C's adding began");
	CHECK(fzn_group_log_get(&a->ops, id, &g) == FZN_GROUP_LOG_OK && fzn_group_host(&g, bkey)
	              && fzn_group_host(&g, bkey)->keyed_epoch < e
	              && fzn_group_host(&g, fzn_contact_device_key(&c->device))->keyed_epoch == e,
	      "the new epoch was sealed to a host its person took out, or not to C");
	CHECK(tend(a, id) == 0u, "A owed a host taken out by its person an epoch, and acted again");
	(void)snprintf(line, sizeof(line), "get group %s host", hex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strstr(reply, bhex) && strstr(reply, ",taken-out")
	              && strncmp(reply, "ok 3 0 ", 7u) == 0,
	      "get group host did not say B's host taken out");
	sync(a, c, id);
	/* C, NEITHER ADMIN NOR B, may not take B's host out. */
	CHECK(fzn_node_groups_act(&c->groups, FZN_GROUP_ACT_HOST_OUT, id, bkey, 0u, 1u, NULL) == FZN_GROUP_LOG_ERR_DENIED,
	      "a member who is neither an admin nor the host's person took a host out");
	/* A, AN ADMIN, TAKES IT OUT in one act, by the verb. */
	(void)snprintf(line, sizeof(line), "set group %s host %s out", hex, bhex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strncmp(reply, "ok", 2u) == 0, "set group host out was refused");
	CHECK(fzn_group_log_get(&a->ops, id, &g) == FZN_GROUP_LOG_OK && !fzn_group_host(&g, bkey) && fzn_group_out(&g, bkey)
	              && g.epoch == e + 1u,
	      "the host taken out is listed still, not kept among the outs, or no epoch began");
	(void)snprintf(line, sizeof(line), "get group %s host", hex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strstr(reply, ",out"), "get group host did not say B's host out");
	(void)snprintf(line, sizeof(line), "set group %s host %s out", hex, bhex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strncmp(reply, "error", 5u) == 0,
	      "a host taken out twice was not refused as no such host");
	(void)tend(a, id);
	CHECK(holds(a, id, e + 1u), "A did not key the epoch the taking out began");
	/* B CANNOT NAME ITSELF BACK, nor act on a host as one taken out. */
	sync(a, b, id);
	CHECK(tend(b, id) == 0u, "a host taken out made an act of its own");
	CHECK(fzn_node_groups_act(&b->groups, FZN_GROUP_ACT_HOST, id, b->device.owner, 0u, 0u, NULL)
	              == FZN_GROUP_LOG_ERR_DENIED,
	      "a host taken out named itself back");
	CHECK(fzn_node_groups_act(&b->groups, FZN_GROUP_ACT_HOST_OUT, id, fzn_contact_device_key(&a->device), 0u, 1u, NULL)
	              == FZN_GROUP_LOG_ERR_DENIED,
	      "a host taken out took another out");
	CHECK(!holds(b, id, e + 1u), "a host taken out holds the epoch after");
	/* LET BACK: it names itself again, and is sealed the epoch. */
	a->groups.host_out = NULL;
	(void)snprintf(line, sizeof(line), "set group %s host %s in", hex, bhex);
	CHECK(verb(a, line, reply, sizeof(reply)) && strncmp(reply, "ok", 2u) == 0, "set group host in was refused");
	sync(a, b, id);
	CHECK(tend(b, id) == 1u, "a host let back did not name itself again");
	sync(b, a, id);
	(void)tend(a, id);
	sync(a, b, id);
	(void)tend(b, id);
	CHECK(same_secret(a, b, id, epoch_of(a, id)), "a host let back was not sealed the current epoch");
	a->groups.host_out = NULL;
	memset(judged_out, 0, sizeof(judged_out));
}

/* THIS HOST'S OWN LINES AS A MEMBER HOLDS THEM, sec 2201: a host put back from an older
 * copy holds lines 1 and 2 where the others hold more, and wrote where they do. */
static uint8_t own_sealed[12][FZN_GROUP_LINE_MAX];
static size_t own_lens[12];

/* The line held at `n`, by the letter its text is; '-' for none. */
static char own_at(const fzn_group_lines_t *l, const uint8_t *group, const uint8_t *host, uint32_t n)
{
	static uint8_t got[FZN_GROUP_LINE_MAX];
	static fzn_group_line_t peeked;
	size_t len = 0, k;

	if (fzn_group_lines_get(l, group, host, n, got, sizeof(got), &len) != FZN_GROUP_LINES_OK
	    || fzn_group_line_peek(got, len, &peeked) != FZN_GROUP_LINE_OK)
		return '-';
	/* AS IT WAS SEALED, every byte: a line put again under a new nonce is none of these. */
	for (k = 0; k < 12u; k++)
		if (len == own_lens[k] && memcmp(got, own_sealed[k], len) == 0)
			return (char)('a' + k);
	return '?';
}

static int own_reads(const fzn_group_lines_t *l, const uint8_t *group, const uint8_t *host, const char *want)
{
	fzn_group_line_head_t h;
	uint32_t n;
	int same;

	same = fzn_group_lines_head(l, group, host, &h) == FZN_GROUP_LINES_OK && h.have == strlen(want)
	       && h.filed == h.have;
	for (n = 1u; n <= strlen(want); n++)
		same = same && own_at(l, group, host, n) == want[n - 1u];
	if (!same) {
		printf("  want %s of this host's, held ", want);
		for (n = 1u; n <= h.have; n++)
			printf("%c", own_at(l, group, host, n));
		printf(" of %lu, filed %lu\n", (unsigned long)h.have, (unsigned long)h.filed);
	}
	return same;
}

/* Whether every line of `want` is held at some place up to the last. */
static int own_all(const fzn_group_lines_t *l, const uint8_t *group, const uint8_t *host, const char *want)
{
	fzn_group_line_head_t h;
	uint32_t n;

	if (fzn_group_lines_head(l, group, host, &h) != FZN_GROUP_LINES_OK)
		return 0;
	for (; *want; want++) {
		for (n = 1u; n <= h.have && own_at(l, group, host, n) != *want; n++)
			;
		if (n > h.have)
			return 0;
	}
	return 1;
}

/* STOPPED AFTER `own_stop` SAVES, for the stop in the midst; -1 for not at all. */
static long own_stop = -1;

/* A HOST NEW HOLDING `held`, given `from` on by a member as `given`, `served` handed out. */
static int own_back(const char *held, uint32_t from, const char *given, uint32_t served, size_t *taken, size_t *again)
{
	static const uint8_t group[32] = { 0x51 }, host[32] = { 0x52 };
	static fzn_group_line_given_t rows[16];
	struct user *a = &users[1];
	fzn_group_lines_t l;
	size_t k;
	int ok = 1;

	user_up(a, 0x21u);
	l.store = &a->ops;
	l.hash = &HASH;
	for (k = 0; held[k]; k++)
		ok = ok && fzn_group_lines_put(&l, (uint32_t)k + 1u, own_sealed[held[k] - 'a'], own_lens[held[k] - 'a'])
		                   == FZN_GROUP_LINES_OK;
	ok = ok && fzn_group_lines_filed(&l, group, host, (uint32_t)k) == FZN_GROUP_LINES_OK;
	for (k = 0; given[k]; k++) {
		rows[k].n = from + (uint32_t)k;
		rows[k].bytes = own_sealed[given[k] - 'a'];
		rows[k].len = own_lens[given[k] - 'a'];
	}
	saves_left = own_stop;
	ok = fzn_group_lines_own_back(&l, group, host, rows, k, served, taken, again) == FZN_GROUP_LINES_OK && ok;
	saves_left = -1;
	return ok;
}

static void test_own_lines_of_a_host_put_back(void)
{
	static const uint8_t group[32] = { 0x51 }, host[32] = { 0x52 };
	static fzn_group_line_t line;
	uint8_t secret[FZN_GROUP_SECRET_LEN];
	fzn_group_line_checked_t c;
	fzn_group_line_water_t w;
	fzn_group_lines_t l;
	size_t k, taken = 9u, again = 9u;

	memset(secret, 0x54, sizeof(secret));
	memset(&line, 0, sizeof(line));
	memcpy(line.group, group, sizeof(group));
	memcpy(line.host, host, sizeof(host));
	memcpy(line.sender, host, sizeof(host));
	line.epoch = 1u;
	line.text_len = 1u;
	for (k = 0; k < 12u; k++) {
		line.id[0] = (uint8_t)(k + 1u);
		line.text[0] = (uint8_t)('a' + k);
		(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, own_sealed[k], sizeof(own_sealed[k]), &own_lens[k]);
	}
	l.store = &users[1].ops;
	l.hash = &HASH;
	/* a and b from before, x written since: here x is i, and what the others hold c on. */
	CHECK(own_back("ab", 3u, "cde", 0u, &taken, &again) && taken == 3u && again == 0u && own_reads(&l, group, host, "abcde"),
	      "a host put back that wrote nothing did not take its own lines from a member");
	CHECK(own_back("abi", 3u, "c", 0u, &taken, &again) && taken == 0u && again == 1u && own_reads(&l, group, host, "abci"),
	      "one written where the others hold one is not put again after it");
	CHECK(own_back("abij", 3u, "cdef", 0u, &taken, &again) && own_reads(&l, group, host, "abcdefij") && taken == 2u && again == 2u,
	      "two written where the others hold four are not put again after those");
	CHECK(own_back("abijk", 3u, "c", 0u, &taken, &again) && own_reads(&l, group, host, "abcjki"),
	      "one written where nobody holds another did not keep its place");
	/* SOMEBODY WAS HANDED i AT 3, so has no c. */
	CHECK(own_back("abi", 3u, "c", 3u, &taken, &again) && again == 2u && own_reads(&l, group, host, "abcic"),
	      "one the others hold is not put again for whoever was handed another at its place");
	CHECK(own_back("abi", 3u, "c", 2u, &taken, &again) && own_reads(&l, group, host, "abci"),
	      "one the others hold is put again though nobody was handed another at its place");
	/* THAT ONE'S OWN WORD, i at 3: known, and nothing is put again without end. */
	CHECK(own_back("abcic", 3u, "i", 5u, &taken, &again) && taken + again == 0u && own_reads(&l, group, host, "abcic"),
	      "a member holding what this host has moved on had it moved again");
	CHECK(own_back("abci", 3u, "ci", 4u, &taken, &again) && taken + again == 0u && own_reads(&l, group, host, "abci"),
	      "a member holding the same was given its lines anew");
	/* MORE THAN AN ANSWER HOLDS: the next one, met by what the first put again. */
	CHECK(own_back("abcdij", 5u, "efgh", 2u, &taken, &again) && own_reads(&l, group, host, "abcdefghij"),
	      "what an answer put again was not put again after the next one's");
	/* A PLACE NOBODY COULD HAVE COME TO: taken, it leaves this host no number. */
	CHECK(own_back("ab", 4000000000u, "c", 0u, &taken, &again) && taken == 0u && own_reads(&l, group, host, "ab"),
	      "a member used this host's numbers up");
	/* ONE IT HOLDS, SAID TO BE FAR ON, sec 2268: taken there, all below it went, and b is nowhere else. */
	CHECK(own_back("ab", 1001u, "a", 0u, &taken, &again) && taken == 0u && own_reads(&l, group, host, "ab"),
	      "a member that says a line is further on than it is had this host let go of what it wrote");
	CHECK(own_back("ab", 1001u, "c", 0u, &taken, &again) && taken == 1u && own_at(&l, group, host, 1001u) == 'c',
	      "past lines a rule let go of, one this host lost is not taken");
	CHECK(own_back("ab", 3u, "ca", 0u, &taken, &again) && taken == 2u && own_reads(&l, group, host, "abca"),
	      "one put again right after the last is not taken, and what follows it would be past a gap");
	CHECK(own_back("ab", 3u, "", 0u, &taken, &again) && taken + again == 0u && own_reads(&l, group, host, "ab"),
	      "no line given moved some");
	/* STOPPED AT EACH SAVE: nothing this host wrote is gone, and the next asking ends it. */
	for (own_stop = 0; own_stop < 12; own_stop++) {
		const int whole = own_back("abij", 3u, "cdef", 4u, &taken, &again);

		CHECK(own_all(&l, group, host, "abij"), "a stop in the midst lost a line this host wrote");
		CHECK(!whole || own_all(&l, group, host, "abcdefij"), "a stop was not told, or a line of the others' is missing");
	}
	own_stop = -1;
	/* WHERE THE TWO AGREE, beside what it said it holds. */
	CHECK(fzn_group_lines_checked(&l, group, host, &c) == FZN_GROUP_LINES_ERR_ABSENT
	              && fzn_group_lines_water_keep(&l, group, host, 7u, 100u) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_checked_keep(&l, group, host, 5u, 77u) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_checked(&l, group, host, &c) == FZN_GROUP_LINES_OK && c.agreed == 5u && c.run == 77u
	              && fzn_group_lines_water(&l, group, host, &w) == FZN_GROUP_LINES_OK && w.have == 7u,
	      "how far a member agrees was not kept beside what it holds");
	fzn_group_lines_water_forget(&l, group, host);
	CHECK(fzn_group_lines_checked(&l, group, host, &c) == FZN_GROUP_LINES_ERR_ABSENT, "a host forgotten is still agreed with");
}

/* HELD OF `host` in `group`: a head of `have`, from `base`, filed as far. */
static int held_is(const fzn_group_lines_t *l, const uint8_t *group, const uint8_t *host, uint32_t have, uint32_t base,
                   uint32_t filed)
{
	fzn_group_line_head_t h;
	const int read = fzn_group_lines_head(l, group, host, &h) == FZN_GROUP_LINES_OK;

	if (read && h.have == have && h.base == base && h.filed == filed)
		return 1;
	printf("  want %lu from %lu filed %lu, held %lu from %lu filed %lu\n", (unsigned long)have, (unsigned long)base,
	       (unsigned long)filed, (unsigned long)h.have, (unsigned long)h.base, (unsigned long)h.filed);
	return 0;
}

/* `last` SAID AT `at` BY THE HOST whose key is all `who`, as `by` signs, taken at `l`. */
static fzn_group_lines_err_t said_taken(const fzn_group_lines_t *l, const uint8_t *group, uint8_t who, uint8_t by,
                                        uint32_t last, uint64_t at, size_t *dropped)
{
	static const uint8_t self[32] = { 0x99 };
	fzn_sign_ops_t sign = { stub_verify, stub_sign, &by };
	uint8_t bytes[FZN_GROUP_LAST_LEN];
	fzn_group_last_t said;

	memcpy(said.group, group, sizeof(said.group));
	memset(said.host, who, sizeof(said.host));
	said.last = last;
	said.at = at;
	*dropped = 0;
	return fzn_group_last_sign(&said, &sign, bytes) ? fzn_group_lines_last_take(l, bytes, sizeof(bytes), &sign, self, dropped)
	                                                : FZN_GROUP_LINES_ERR_BACKEND;
}

/* A PLACE CLAIMED FOR ANOTHER HOST'S LINE, sec 2203: the line's own place is proven by
 * nothing in it, and one taken near the end of the numbers left its host none that would
 * be taken again. */
static void test_a_place_claimed_for_another(void)
{
	static const uint8_t group[32] = { 0x61 };
	static fzn_group_line_t line;
	static uint8_t sealed[8][FZN_GROUP_LINE_MAX];
	uint8_t secret[FZN_GROUP_SECRET_LEN], host[32], bytes[FZN_GROUP_LAST_LEN], got[FZN_GROUP_LAST_LEN];
	struct user *a = &users[1];
	fzn_group_last_t said;
	fzn_group_lines_t l;
	size_t lens[8], k, dropped = 0;

	user_up(a, 0x21u);
	memset(secret, 0x64, sizeof(secret));
	memset(host, 0x62, sizeof(host));
	memset(&line, 0, sizeof(line));
	memcpy(line.group, group, sizeof(group));
	memcpy(line.host, host, sizeof(host));
	memcpy(line.sender, host, sizeof(host));
	line.epoch = 1u;
	line.text_len = 1u;
	/* EACH WRITTEN AT ITS NUMBER TIMES A HUNDRED. */
	for (k = 0; k < 8u; k++) {
		line.id[0] = (uint8_t)(k + 1u);
		line.stime = 100u * (k + 1u);
		(void)fzn_group_line_seal(&line, secret, &HASH, &AEAD, &RNG, sealed[k], sizeof(sealed[k]), &lens[k]);
	}
	l.store = &a->ops;
	l.hash = &HASH;
#define GIVEN(n, k, first, writer) fzn_group_lines_given(&l, (n), sealed[k], lens[k], (first), (writer))
	/* NOTHING SAID, as by a host of an older build: a gap is passed, and not to the end. */
	CHECK(GIVEN(1u, 0, 1, 0) == FZN_GROUP_LINES_OK && GIVEN(2u, 1, 0, 0) == FZN_GROUP_LINES_OK
	              && GIVEN(0x80000000u, 2, 1, 0) == FZN_GROUP_LINES_ERR_UNSAID
	              && GIVEN(FZN_GROUP_LINES_UNSAID_MAX + 1u, 2, 1, 0) == FZN_GROUP_LINES_ERR_UNSAID
	              && held_is(&l, group, host, 2u, 0u, 0u) && GIVEN(3u, 2, 0, 0) == FZN_GROUP_LINES_OK,
	      "a line said to be at a place its host never came to was taken, or the true one after it not");
	CHECK(GIVEN(1000u, 3, 1, 0) == FZN_GROUP_LINES_OK && held_is(&l, group, host, 1000u, 999u, 999u),
	      "an older host's line past a gap was not taken");
	/* THEN ITS HOST SAYS FIVE: that claim is let go and the host's own are taken, from the first. */
	CHECK(said_taken(&l, group, 0x62u, 0x62u, 5u, 550u, &dropped) == FZN_GROUP_LINES_OK && dropped == 1u
	              && held_is(&l, group, host, 0u, 0u, 0u) && GIVEN(1u, 0, 1, 0) == FZN_GROUP_LINES_OK
	              && GIVEN(2u, 1, 0, 0) == FZN_GROUP_LINES_OK,
	      "a host's own word did not undo the place claimed for its line");
	/* A GAP AS FAR AS IT SAID, and no further, once it has. */
	CHECK(GIVEN(6u, 5, 1, 0) == FZN_GROUP_LINES_ERR_UNSAID && GIVEN(5u, 4, 1, 0) == FZN_GROUP_LINES_OK
	              && held_is(&l, group, host, 5u, 4u, 4u),
	      "a gap was passed further than its host said, or not as far");
	/* ONE BY ONE A LITTLE FURTHER: from an older host, without the newer word. */
	CHECK(GIVEN(6u, 5, 1, 0) == FZN_GROUP_LINES_OK && GIVEN(7u, 0, 0, 0) == FZN_GROUP_LINES_OK
	              && held_is(&l, group, host, 7u, 4u, 4u),
	      "the line after the last was not taken without a newer word");
	/* A WORD OF SIX, said after what is held at 7 was written, which it did not count: that
	 * one was claimed. And one said before what is held past it was written leaves it. */
	CHECK(said_taken(&l, group, 0x62u, 0x62u, 6u, 650u, &dropped) == FZN_GROUP_LINES_OK && dropped == 1u
	              && held_is(&l, group, host, 6u, 4u, 4u) && GIVEN(7u, 6, 0, 0) == FZN_GROUP_LINES_OK
	              && GIVEN(8u, 7, 0, 0) == FZN_GROUP_LINES_OK
	              && said_taken(&l, group, 0x62u, 0x62u, 7u, 750u, &dropped) == FZN_GROUP_LINES_OK && dropped == 0u
	              && held_is(&l, group, host, 8u, 4u, 4u),
	      "a line claimed next after the last was kept, or one written since let go");
	/* ANOTHER'S SIGNATURE, a word gone back, and what is kept to pass on. */
	CHECK(said_taken(&l, group, 0x62u, 0x63u, 5000u, 900u, &dropped) == FZN_GROUP_LINES_ERR_MALFORMED
	              && said_taken(&l, group, 0x62u, 0x62u, 2u, 900u, &dropped) == FZN_GROUP_LINES_OK && dropped == 0u
	              && fzn_group_lines_last(&l, group, host, bytes, &said) == FZN_GROUP_LINES_OK && said.last == 7u
	              && said.at == 750u && held_is(&l, group, host, 8u, 4u, 4u),
	      "a word its host never signed was taken, or an older one in place of the newest");
	/* NO FURTHER THAN A LITTLE, one by one, for whoever says nothing of it. */
	CHECK(said_taken(&l, group, 0x62u, 0x62u, 9u, 1000u, &dropped) == FZN_GROUP_LINES_OK
	              && fzn_group_lines_trim(&l, group, host, 9u + FZN_GROUP_LINES_PAST_MAX - 1u, NULL) == FZN_GROUP_LINES_OK
	              && GIVEN(9u + FZN_GROUP_LINES_PAST_MAX, 0, 1, 0) == FZN_GROUP_LINES_OK
	              && GIVEN(10u + FZN_GROUP_LINES_PAST_MAX, 0, 1, 0) == FZN_GROUP_LINES_ERR_UNSAID,
	      "lines were taken without end past what their host said");
	/* FROM THE HOST THAT SEALED IT any place is good: its lines are its own. */
	CHECK(GIVEN(20000u, 1, 1, 1) == FZN_GROUP_LINES_OK && held_is(&l, group, host, 20000u, 19999u, 19999u),
	      "a host was not believed of its own line");
	/* EVERY BYTE OF THE WORD IS SIGNED, but for the signature: that is the last of it. */
	{
		uint8_t by = 0x62u;
		const fzn_sign_ops_t sign = { stub_verify, stub_sign, &by };

		CHECK(fzn_group_last_sign(&said, &sign, bytes) && fzn_group_last_read(bytes, sizeof(bytes), &sign, &said),
		      "fixture: a word signed and read");
		for (k = 0; k < sizeof(bytes); k++) {
			memcpy(got, bytes, sizeof(got));
			got[k] ^= 1u;
			CHECK(!fzn_group_last_read(got, sizeof(got), &sign, &said), "a byte of a host's word changed and it was taken");
		}
		CHECK(!fzn_group_last_read(bytes, sizeof(bytes) - 1u, &sign, &said), "a word a byte short was read");
	}
	fzn_group_lines_water_forget(&l, group, host);
	CHECK(fzn_group_lines_last(&l, group, host, NULL, &said) == FZN_GROUP_LINES_ERR_ABSENT, "a host forgotten is still believed");
#undef GIVEN
	/* THIS HOST'S OWN, once it said how many: given at a place it came to, and no further. */
	{
		static const uint8_t own_group[32] = { 0x51 }, own[32] = { 0x52 };
		size_t taken = 0, again = 0;

		CHECK(own_back("ab", FZN_GROUP_LINES_UNSAID_MAX + 1u, "c", 0u, &taken, &again) && taken == 0u
		              && own_reads(&l, own_group, own, "ab"),
		      "a member moved this host's numbers past what is believed");
	}
}

/* ---- a device named by another than its person, sec 2221 ------------------ */

/* THREE PEOPLE AND FIVE HOSTS: A the maker, M a member, V another, V2 the second device
 * of V's, and B a member. */
static struct user cast[5];
enum { AS_A, AS_M, AS_V, AS_V2, AS_B };

/* `who`'S CHAIN to the key `d` names, one hop: anybody signs one, to any key. */
static void chained(fzn_contact_device_t *d, const struct user *who)
{
	memcpy(d->owner, who->device.owner, FZN_PUBKEY_LEN);
	d->hop_count = fzn_chain_mint(d->owner, fzn_contact_device_key(d), &member, 100u, FZN_NO_EXPIRY, 0, &who->sign,
	                              d->hops[0])
	                               == FZN_CHAIN_OK
	                       ? 1u
	                       : 0u;
}

/* `at` KEEPS V2 AS `who`'s, as `who` offered it. */
static void misknows(struct user *at, const struct user *who)
{
	fzn_contact_device_t d = cast[AS_V2].device;

	chained(&d, who);
	memcpy(d.address, "127.0.0.1", 9u);
	d.address_len = 9u;
	d.port = 4044u;
	CHECK(fzn_contact_device_keep(&at->ops, &d) == FZN_CONTACT_DEVICE_OK, "fixture: V2 kept as another's");
}

static void cast_up(void)
{
	rng_state = test_now * 2654435761u + draw_state;
	user_up(&cast[AS_A], 0x11u);
	user_up(&cast[AS_M], 0x22u);
	user_up(&cast[AS_V], 0x33u);
	user_up(&cast[AS_V2], 0x44u);
	user_up(&cast[AS_B], 0x55u);
	chained(&cast[AS_V2].device, &cast[AS_V]);
}

/* WHOSE `u` SAYS V2 IS in the group: the first octet of its owner, 0 where unlisted. */
static uint8_t v2_owner(struct user *u, const uint8_t *id)
{
	static fzn_group_t g;
	const fzn_group_host_t *h;

	if (fzn_group_log_get(&u->ops, id, &g) != FZN_GROUP_LOG_OK
	    || !(h = fzn_group_host(&g, fzn_contact_device_key(&cast[AS_V2].device))))
		return 0u;
	return h->owner[0];
}

static fzn_group_log_err_t out_or_in(struct user *u, const uint8_t *id, uint64_t out)
{
	return fzn_node_groups_act(&u->groups, FZN_GROUP_ACT_HOST_OUT, id, fzn_contact_device_key(&cast[AS_V2].device), 0u, out,
	                           NULL);
}

/* A DEVICE AN ADD LISTED FOR SOMEBODY ELSE NAMES ITSELF. M's estate offered V2, which is V's,
 * and A's add of M listed it so: V2's lines were refused, its own HOST act denied, and M, no
 * admin, could take it out for good. */
static void test_a_device_listed_for_another_names_itself(void)
{
	struct user *a = &cast[AS_A], *m = &cast[AS_M], *v = &cast[AS_V], *v2 = &cast[AS_V2];
	static fzn_group_t g;
	const uint8_t *key;
	uint8_t id[FZN_GROUP_ID_LEN];
	fzn_group_line_t line;

	cast_up();
	key = fzn_contact_device_key(&v2->device);
	knows(a, m);
	misknows(a, m);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, m->device.owner, 0u, 0u, NULL);
	knows(a, v);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, v->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	CHECK(v2_owner(a, id) == 0x22u, "fixture: V2 listed as M's by the add");
	sync(a, v2, id);
	memset(&line, 0, sizeof(line));
	(void)fzn_group_log_get(&v2->ops, id, &g);
	memcpy(line.group, id, FZN_GROUP_ID_LEN);
	memcpy(line.sender, v->device.owner, FZN_PUBKEY_LEN);
	memcpy(line.host, key, FZN_PUBKEY_LEN);
	line.epoch = g.epoch;
	CHECK(fzn_group_line_admit(&g, &line) == FZN_GROUP_LINE_ERR_STRANGER
	              && !fzn_group_log_host_by_itself(&v2->groups.log, &g, fzn_group_host(&g, key))
	              && fzn_group_log_host_by_itself(&v2->groups.log, &g, fzn_group_host(&g, fzn_contact_device_key(&a->device))),
	      "a host an add listed was not told from one that named itself");
	CHECK(tend(v2, id) == 1u, "a device listed for another did not name itself");
	CHECK(v2_owner(v2, id) == 0x33u, "a device that named itself is listed for another still");
	(void)fzn_group_log_get(&v2->ops, id, &g);
	CHECK(fzn_group_line_admit(&g, &line) == FZN_GROUP_LINE_OK
	              && fzn_group_log_host_by_itself(&v2->groups.log, &g, fzn_group_host(&g, key)),
	      "the line of a device that named itself is refused still");
	CHECK(fzn_group_host(&g, key)->joined_epoch == g.epoch, "a device named by its person kept the other's epochs");
	CHECK(tend(v2, id) == 0u, "a device that named itself did so again");
	sync(v2, a, id);
	(void)tend(a, id);
	sync(a, v2, id);
	(void)tend(v2, id);
	CHECK(same_secret(a, v2, id, epoch_of(a, id)), "a device that named itself was not given the epoch");
	/* M, WHOSE IT IS NO MORE, may not take it out; V, whose it is, may, and then it stays out. */
	sync(a, m, id);
	CHECK(out_or_in(m, id, 1u) == FZN_GROUP_LOG_ERR_DENIED, "a member took another's device out");
	sync(a, v, id);
	CHECK(out_or_in(v, id, 1u) == FZN_GROUP_LOG_OK, "a person could not take their own device out");
	sync(v, v2, id);
	CHECK(tend(v2, id) == 0u && fzn_node_groups_act(&v2->groups, FZN_GROUP_ACT_HOST, id, v->device.owner, 0u, 0u, NULL)
	                                    == FZN_GROUP_LOG_ERR_DENIED,
	      "a device its person took out named itself back");
	CHECK(out_or_in(v, id, 0u) == FZN_GROUP_LOG_OK, "a person could not let their device back");
	sync(v, v2, id);
	CHECK(tend(v2, id) == 1u && v2_owner(v2, id) == 0x33u, "a device let back did not name itself");
}

/* AND TAKEN OUT BY THE ONE IT WAS LISTED FOR, before it was heard: out as theirs, and no
 * bar to its own person's. */
static void test_a_device_taken_out_as_anothers(void)
{
	struct user *a = &cast[AS_A], *m = &cast[AS_M], *v = &cast[AS_V], *v2 = &cast[AS_V2];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN];

	cast_up();
	knows(a, m);
	misknows(a, m);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, m->device.owner, 0u, 0u, NULL);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, v->device.owner, 0u, 0u, NULL);
	(void)tend(a, id);
	sync(a, m, id);
	CHECK(out_or_in(m, id, 1u) == FZN_GROUP_LOG_OK, "fixture: M takes out the device listed as M's");
	sync(m, v2, id);
	CHECK(tend(v2, id) == 1u && v2_owner(v2, id) == 0x33u, "a device taken out as another's could not name itself for its person");
	(void)fzn_group_log_get(&v2->ops, id, &g);
	CHECK(fzn_group_out_of(&g, m->device.owner, fzn_contact_device_key(&v2->device))
	              && !fzn_group_out_of(&g, v->device.owner, fzn_contact_device_key(&v2->device)),
	      "whose a device was taken out as is not told apart");
	/* OUT AS BOTH, an admin's word lets it back as both, and each person's as their own. */
	sync(v2, v, id);
	CHECK(out_or_in(v, id, 1u) == FZN_GROUP_LOG_OK, "its person could not take it out after");
	sync(v, m, id);
	CHECK(out_or_in(m, id, 0u) == FZN_GROUP_LOG_OK, "M could not let back what M took out");
	(void)fzn_group_log_get(&m->ops, id, &g);
	CHECK(g.n_outs == 1u && fzn_group_out_of(&g, v->device.owner, fzn_contact_device_key(&v2->device)),
	      "a member's letting back undid another's taking out");
	CHECK(out_or_in(m, id, 0u) == FZN_GROUP_LOG_ERR_DENIED, "a member let back another's device");
	sync(v, a, id);
	CHECK(out_or_in(a, id, 0u) == FZN_GROUP_LOG_OK && fzn_group_log_get(&a->ops, id, &g) == FZN_GROUP_LOG_OK && !g.n_outs,
	      "an admin's letting back left it out for somebody");
}

static uint32_t draw(uint32_t below)
{
	draw_state = draw_state * 1664525u + 1013904223u;
	return (draw_state >> 8) % below;
}

/* EVERY ACT ANY HOST EVER MADE in a run, to be offered in other orders. */
#define KEPT_ACTS 256u
static struct {
	uint8_t bytes[FZN_GROUP_ACT_MAX];
	size_t len;
	uint32_t seq;
	uint8_t hash[32], prev[32];
} kept_acts[KEPT_ACTS];
static size_t n_kept_acts;

/* THE LINE THAT ENDS WITH KEPT ACT `last`, from the group's making on, given to `to` as a
 * host that holds it would. 0 where an act of it was not kept. */
static int kept_line(size_t last, struct user *to)
{
	static size_t line[KEPT_ACTS];
	fzn_group_tail_t tail;
	fzn_group_offer_t did;
	size_t n = 0, i, dropped = 0;
	uint32_t at = 0;

	for (;;) {
		line[n++] = last;
		if (kept_acts[last].seq == 0u)
			break;
		for (i = 0; i < n_kept_acts && memcmp(kept_acts[i].hash, kept_acts[last].prev, 32u) != 0; i++)
			;
		if (i == n_kept_acts || n == KEPT_ACTS)
			return 0;
		last = i;
	}
	memset(&tail, 0, sizeof(tail));
	while (n--)
		(void)fzn_group_log_take(&to->groups.log, &tail, kept_acts[line[n]].bytes, kept_acts[line[n]].len, &did);
	if (tail.on)
		(void)fzn_group_log_settle(&to->groups.log, &tail, 1, &did, &at, &dropped);
	fzn_group_tail_free(&tail);
	return 1;
}

/* EVERY LINE KEPT, GIVEN TO `to` IN AN ORDER DRAWN ANEW, each once. */
static int kept_lines_drawn(struct user *to)
{
	static size_t order[KEPT_ACTS];
	size_t i;
	int whole = 1;

	for (i = 0; i < n_kept_acts; i++)
		order[i] = i;
	for (i = n_kept_acts; i > 1u; i--) {
		const size_t with = draw((uint32_t)i), was = order[i - 1u];

		order[i - 1u] = order[with];
		order[with] = was;
	}
	for (i = 0; i < n_kept_acts; i++)
		whole &= kept_line(order[i], to);
	return whole;
}

static void acts_kept(const struct user *u, const uint8_t *id)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_t g;
	size_t n = 0, i;
	uint32_t s;

	if (fzn_group_log_get(&u->ops, id, &g) != FZN_GROUP_LOG_OK)
		return;
	for (s = 0; s < g.seq; s++) {
		if (fzn_group_log_act(&u->groups.log, id, s, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK)
			continue;
		for (i = 0; i < n_kept_acts && (kept_acts[i].len != n || memcmp(kept_acts[i].bytes, bytes, n) != 0); i++)
			;
		if (i == n_kept_acts && i < KEPT_ACTS) {
			static fzn_group_act_t a;

			memcpy(kept_acts[i].bytes, bytes, n);
			kept_acts[i].len = n;
			(void)fzn_group_act_decode(bytes, n, &a);
			(void)HASH.hash(HASH.ctx, kept_acts[i].hash, 32u, bytes, n);
			memcpy(kept_acts[i].prev, a.prev, 32u);
			kept_acts[i].seq = a.seq;
			n_kept_acts++;
		}
	}
}

/* EVERY HOST ALIKE WHATEVER THE ORDER, seeds fixed. Five hosts act at random -- V2 named for M
 * by A's add, naming itself, taken out by M, by V or by A and let back, B added and removed --
 * and hear each other at random, their acts forking; then all hear all, and each log is one.
 * Every line any of them held, given to an empty host once each in an order drawn anew, gives
 * the same group again. */
static void test_whose_a_device_is_in_every_order(void)
{
	static fzn_group_t want, got;
	static struct user fresh;
	uint32_t seed, step;
	size_t ends_v = 0, ends_out = 0, forked = 0;

	/* AT LEAST 48, AND ON UNTIL EVERY CASE WAS MET, 240 at most: the acts are drawn by the seed,
	 * and which of two tied ones stands by the keys, which are new each run, so that one run of
	 * ten met too few. */
	for (seed = 1u; seed <= 48u || (seed <= 240u && !(ends_v > 4u && ends_out > 1u && forked > 12u)); seed++) {
		uint8_t id[FZN_GROUP_ID_LEN];
		size_t i, j;
		int same = 1, orders = 1;

		draw_state = seed * 7919u;
		test_now = 5000u;
		cast_up();
		n_kept_acts = 0;
		knows(&cast[AS_A], &cast[AS_M]);
		knows(&cast[AS_A], &cast[AS_V]);
		misknows(&cast[AS_A], &cast[AS_M]);
		(void)fzn_node_groups_act(&cast[AS_A].groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
		(void)fzn_node_groups_act(&cast[AS_A].groups, FZN_GROUP_ACT_ADD, id, cast[AS_M].device.owner, 0u, 0u, NULL);
		(void)fzn_node_groups_act(&cast[AS_A].groups, FZN_GROUP_ACT_ADD, id, cast[AS_V].device.owner, 0u, 0u, NULL);
		for (i = 1; i < 5u; i++)
			sync(&cast[AS_A], &cast[i], id);
		for (step = 0; step < 40u; step++) {
			struct user *u = &cast[draw(5u)];
			size_t made = 0;

			test_now += draw(9u);
			switch (draw(8u)) {
			case 0:
			case 1:
			case 2:
				sync(&cast[draw(5u)], u, id);
				break;
			case 3:
			case 4:
				(void)fzn_node_groups_tend(&u->groups, id, &made);
				break;
			case 5:
				(void)out_or_in(u, id, draw(3u) ? 1u : 0u);
				break;
			case 6:
				(void)fzn_node_groups_act(&cast[AS_A].groups, draw(2u) ? FZN_GROUP_ACT_ADD : FZN_GROUP_ACT_REMOVE, id,
				                          cast[AS_B].device.owner, 0u, 0u, NULL);
				break;
			case 7:
				(void)fzn_node_groups_act(&cast[AS_A].groups, draw(2u) ? FZN_GROUP_ACT_ADD : FZN_GROUP_ACT_REMOVE, id,
				                          cast[draw(2u) ? AS_V : AS_M].device.owner, 0u, 0u, NULL);
				break;
			}
			acts_kept(u, id);
			acts_kept(&cast[AS_A], id);
		}
		for (step = 0; step < 6u; step++)
			for (i = 0; i < 5u; i++)
				for (j = 0; j < 5u; j++)
					sync(&cast[i], &cast[j], id);
		(void)fzn_group_log_get(&cast[AS_A].ops, id, &want);
		forked += n_kept_acts > want.seq;
		for (i = 1; i < 5u; i++)
			same &= fzn_group_log_get(&cast[i].ops, id, &got) == FZN_GROUP_LOG_OK && got.seq == want.seq
			        && memcmp(got.head, want.head, 32u) == 0 && got.n_hosts == want.n_hosts
			        && memcmp(got.hosts, want.hosts, want.n_hosts * sizeof(want.hosts[0])) == 0 && got.n_outs == want.n_outs
			        && memcmp(got.outs, want.outs, want.n_outs * sizeof(want.outs[0])) == 0;
		CHECK(same, "hosts that heard every act hold different groups");
		/* THE SAME ACTS IN ANOTHER ORDER. */
		for (step = 0; step < 4u; step++) {
			user_up(&fresh, 0x66u);
			orders &= kept_lines_drawn(&fresh);
			orders &= fzn_group_log_get(&fresh.ops, id, &got) == FZN_GROUP_LOG_OK && got.seq == want.seq
			          && memcmp(got.head, want.head, 32u) == 0 && got.n_hosts == want.n_hosts
			          && memcmp(got.hosts, want.hosts, want.n_hosts * sizeof(want.hosts[0])) == 0
			          && got.n_outs == want.n_outs && memcmp(got.outs, want.outs, want.n_outs * sizeof(want.outs[0])) == 0;
		}
		CHECK(orders, "the same acts in another order gave another group");
		/* V2 TENDS LAST: its person's wherever they are a member and have not taken it out. */
		(void)tend(&cast[AS_V2], id);
		(void)fzn_group_log_get(&cast[AS_V2].ops, id, &got);
		if (fzn_group_out_of(&got, cast[AS_V].device.owner, fzn_contact_device_key(&cast[AS_V2].device)))
			ends_out++;
		else if (fzn_group_is_member(&got, cast[AS_V].device.owner)) {
			ends_v++;
			CHECK(v2_owner(&cast[AS_V2], id) == 0x33u, "a device is another's after all was heard");
		}
	}
	CHECK(ends_v > 8u && ends_out > 1u && forked > 24u, "the orders drawn did not reach what they are for");
	test_now = 5000u;
}

/* ---- a member taken out stays out, sec 2230 ------------------------------- */

static struct user as_was, as_taken_out;

static int is_in(struct user *u, const uint8_t *id, const struct user *who)
{
	static fzn_group_t g;

	return fzn_group_log_get(&u->ops, id, &g) == FZN_GROUP_LOG_OK && fzn_group_is_member(&g, who->device.owner);
}

/* C'S DEVICE BACK AS IT WAS BEFORE IT HEARD, a HOST act signed there, and again a second
 * on until its hash is below that of the act at its place on `at`'s log. How many tries. */
static unsigned puts_itself_back(struct user *c, const struct user *was, const struct user *at, const uint8_t *id)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_t g;
	uint8_t mine[32], theirs[32];
	unsigned tries;
	size_t n = 0;

	for (tries = 1u; tries < 200u; tries++) {
		c->store = was->store;
		test_now++;
		(void)fzn_group_log_get(&c->ops, id, &g);
		if (fzn_node_groups_act(&c->groups, FZN_GROUP_ACT_HOST, id, c->device.owner, 0u, 0u, NULL) != FZN_GROUP_LOG_OK
		    || fzn_group_log_act(&c->groups.log, id, g.seq, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK
		    || !HASH.hash(HASH.ctx, mine, 32u, bytes, n)
		    || fzn_group_log_act(&at->groups.log, id, g.seq, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK
		    || !HASH.hash(HASH.ctx, theirs, 32u, bytes, n))
			return 0u;
		if (memcmp(mine, theirs, 32u) < 0)
			return tries;
	}
	return 0u;
}

/* A MEMBER TAKEN OUT PUTS THEMSELVES BACK, six times over: their device keeps the log as it
 * was before the removal and signs acts of its own at the removal's place until one has the
 * lower hash. Everybody took it, the member was in again and was sealed the next epoch. */
static void test_a_member_taken_out_stays_out(void)
{
	struct user *a = &users[0], *b = &users[1], *c = &users[2];
	uint8_t id[FZN_GROUP_ID_LEN];
	size_t back = 0, round, lower = 0;

	test_now = 5000u;
	user_up(a, 0x11u);
	user_up(b, 0x22u);
	user_up(c, 0x33u);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, b->device.owner, 0u, 0u, NULL);
	(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
	sync(a, b, id);
	sync(a, c, id);
	for (round = 0; round < 6u; round++) {
		as_was = *c;
		(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_REMOVE, id, c->device.owner, 0u, 0u, NULL);
		sync(a, b, id);
		CHECK(!is_in(b, id, c), "fixture: taken out where it was heard");
		lower += puts_itself_back(c, &as_was, a, id) != 0u;
		sync(c, b, id);
		sync(c, a, id);
		back += is_in(b, id, c) || is_in(a, id, c);
		as_taken_out = *a;
		sync(a, c, id);
		/* IN AGAIN, for the next time. */
		if (!is_in(a, id, c))
			(void)fzn_node_groups_act(&a->groups, FZN_GROUP_ACT_ADD, id, c->device.owner, 0u, 0u, NULL);
		sync(a, b, id);
		sync(a, c, id);
	}
	CHECK(lower == 6u, "fixture: six acts of the lower hash");
	CHECK(back == 0u, "a member taken out put themselves back in");
	if (back)
		fprintf(stderr, "  %zu of 6 removals undone by the member taken out\n", back);
	test_now = 5000u;
}

/* THE LINE OF `from`'s, its first `acts` acts, OFFERED TO `to`: what taking it did. */
static fzn_group_offer_t line_to(const struct user *from, struct user *to, const uint8_t *id, uint32_t acts)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_t g;
	fzn_group_tail_t tail;
	fzn_group_offer_t did = FZN_GROUP_OFFER_HELD;
	size_t n = 0, dropped = 0;
	uint32_t s, at = 0;

	memset(&tail, 0, sizeof(tail));
	if (fzn_group_log_get(&from->ops, id, &g) != FZN_GROUP_LOG_OK)
		return did;
	for (s = 0; s < g.seq && s < acts; s++)
		if (fzn_group_log_act(&from->groups.log, id, s, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_OK)
			(void)fzn_group_log_take(&to->groups.log, &tail, bytes, n, &did);
	if (tail.on && fzn_group_log_settle(&to->groups.log, &tail, 1, &did, &at, &dropped) != FZN_GROUP_LOG_OK)
		did = FZN_GROUP_OFFER_HELD;
	fzn_group_tail_free(&tail);
	return did;
}

/* THE ACTS OF EACH ONE'S OWN A LINE THAT STANDS DROPPED, as the daemon keeps them. */
static fzn_node_groups_lost_t lost_of[5];

static void on_cast_dropped(void *ctx, const uint8_t *bytes, size_t len)
{
	struct user *u = ctx;

	(void)fzn_node_groups_lost_keep(&u->groups, &lost_of[u - cast], bytes, len);
}

static size_t made_again(size_t who)
{
	size_t tried = 0;

	return fzn_node_groups_lost_redo(&cast[who].groups, &lost_of[who], &tried);
}

static fzn_group_log_err_t does(size_t who, uint8_t kind, const uint8_t *id, size_t whom)
{
	return fzn_node_groups_act(&cast[who].groups, kind, id, cast[whom].device.owner, 0u, 0u, NULL);
}

/* FIVE PEOPLE, a host each, all in a group the first made, every act `heard` by all. */
static void five_up(uint8_t *id, int listed)
{
	size_t i;

	rng_state = test_now * 2654435761u + draw_state;
	for (i = 0; i < 5u; i++) {
		user_up(&cast[i], (uint8_t)(0x11u * (i + 1u)));
		cast[i].groups.log.dropped = on_cast_dropped;
		cast[i].groups.log.dropped_ctx = &cast[i];
		fzn_node_groups_lost_free(&lost_of[i]);
		memset(&lost_of[i], 0, sizeof(lost_of[i]));
	}
	(void)fzn_node_groups_act(&cast[0].groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	for (i = 1; i < 5u && listed; i++)
		(void)does(0, FZN_GROUP_ACT_ADD, id, i);
	for (i = 1; i < 5u; i++)
		sync(&cast[0], &cast[i], id);
}

static void all_hear_all(const uint8_t *id, size_t rounds)
{
	size_t i, j;

	while (rounds--) {
		for (i = 0; i < 5u; i++)
			for (j = 0; j < 5u; j++)
				sync(&cast[i], &cast[j], id);
		for (i = 0; i < 5u; i++)
			(void)made_again(i);
	}
}

static int all_alike(const uint8_t *id)
{
	static fzn_group_t want, got;
	size_t i;
	int same = fzn_group_log_get(&cast[0].ops, id, &want) == FZN_GROUP_LOG_OK;

	for (i = 1; i < 5u; i++)
		same &= fzn_group_log_get(&cast[i].ops, id, &got) == FZN_GROUP_LOG_OK && got.seq == want.seq
		        && memcmp(got.head, want.head, 32u) == 0 && got.weight.admins_out == want.weight.admins_out
		        && got.weight.members_out == want.weight.members_out;
	return same;
}

/* FROM ANY PLACE THEY WERE A MEMBER AT, sec 2230, and with whoever took them out gone: the
 * member's device parts from the log one, two and more places before the removal, with as
 * many acts of its own as it likes, and the one host that heard keeps to the removal. */
static void test_one_taken_out_parts_from_further_back(void)
{
	static struct user kept[5];
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN];
	size_t back, k;
	unsigned tries = 0;

	test_now = 5000u;
	five_up(id, 1);
	/* UNRELATED ACTS BEFORE THE REMOVAL, the device's copies between them. */
	for (k = 0; k < 5u; k++) {
		sync(&cast[0], &cast[2], id);
		kept[k] = cast[2];
		(void)fzn_node_groups_act(&cast[0].groups, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_BACKFILL, k & 1u, NULL);
	}
	CHECK(does(0, FZN_GROUP_ACT_REMOVE, id, 2) == FZN_GROUP_LOG_OK, "fixture: taken out");
	sync(&cast[0], &cast[1], id);
	/* A IS GONE from here on. */
	for (back = 0; back < 5u; back++) {
		cast[2] = kept[4u - back];
		tries += puts_itself_back(&cast[2], &kept[4u - back], &cast[1], id) != 0u;
		for (k = 0; k < 9u; k++) {
			test_now++;
			(void)does(2, FZN_GROUP_ACT_HOST, id, 2);
		}
		(void)fzn_group_log_get(&cast[2].ops, id, &g);
		CHECK(line_to(&cast[2], &cast[1], id, UINT32_MAX) == FZN_GROUP_OFFER_LOST && !is_in(&cast[1], id, &cast[2]),
		      "one taken out put themselves back from further back than the removal");
		/* AND THE DEVICE ITSELF comes to the line that stands, told it. */
		CHECK(line_to(&cast[1], &cast[2], id, UINT32_MAX) == FZN_GROUP_OFFER_REPLACED
		              && !is_in(&cast[2], id, &cast[2]),
		      "one taken out kept to their own line once told");
		CHECK(made_again(2) == 0u && !is_in(&cast[2], id, &cast[2]),
		      "an act of one the standing line took out was made again on it");
	}
	CHECK(tries == 5u, "fixture: each parted with the lower hash");
	test_now = 5000u;
}

/* WHAT WEIGHS, sec 2230: a member taken out by an admin, once each time they were one; not one
 * leaving, nor a removal by an admin's device their own person took out of the group, which a
 * thief holding it could sign as many of as they liked. */
static void test_what_weighs(void)
{
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN];

	test_now = 5000u;
	cast_up();
	chained(&cast[AS_V2].device, &cast[AS_A]);
	(void)fzn_node_groups_act(&cast[AS_A].groups, FZN_GROUP_ACT_CREATE, NULL, NULL, 0u, 0u, id);
	(void)does(AS_A, FZN_GROUP_ACT_ADD, id, AS_M);
	(void)does(AS_A, FZN_GROUP_ACT_ADD, id, AS_V);
	(void)does(AS_A, FZN_GROUP_ACT_ADD, id, AS_B);
	sync(&cast[AS_A], &cast[AS_M], id);
	(void)does(AS_M, FZN_GROUP_ACT_LEAVE, id, AS_M);
	sync(&cast[AS_M], &cast[AS_A], id);
	(void)fzn_group_log_get(&cast[AS_A].ops, id, &g);
	CHECK(!fzn_group_is_member(&g, cast[AS_M].device.owner) && g.weight.members_out == 0u && g.weight.admins_out == 0u,
	      "a member who left weighs as one taken out");
	(void)does(AS_A, FZN_GROUP_ACT_REMOVE, id, AS_V);
	CHECK(does(AS_A, FZN_GROUP_ACT_REMOVE, id, AS_V) == FZN_GROUP_LOG_ERR_MOOT
	              && fzn_group_log_get(&cast[AS_A].ops, id, &g) == FZN_GROUP_LOG_OK && g.weight.members_out == 1u,
	      "a member taken out twice over weighs twice");
	(void)does(AS_A, FZN_GROUP_ACT_ADD, id, AS_V);
	(void)does(AS_A, FZN_GROUP_ACT_REMOVE, id, AS_V);
	(void)fzn_group_log_get(&cast[AS_A].ops, id, &g);
	CHECK(g.weight.members_out == 2u, "a member taken out again does not weigh again");
	/* A'S SECOND DEVICE, taken out by A, and then used. */
	sync(&cast[AS_A], &cast[AS_V2], id);
	(void)does(AS_V2, FZN_GROUP_ACT_HOST, id, AS_V2);
	sync(&cast[AS_V2], &cast[AS_A], id);
	CHECK(out_or_in(&cast[AS_A], id, 1u) == FZN_GROUP_LOG_OK, "fixture: A's second device out of the group");
	sync(&cast[AS_A], &cast[AS_V2], id);
	CHECK(does(AS_V2, FZN_GROUP_ACT_REMOVE, id, AS_B) == FZN_GROUP_LOG_OK
	              && fzn_group_log_get(&cast[AS_V2].ops, id, &g) == FZN_GROUP_LOG_OK && g.weight.members_out == 2u,
	      "a removal by a device the group was told is out weighs as any");
	test_now = 5000u;
}

/* A REMOVAL BESIDE HONEST ACTS made at the same time: B, an admin too, adds D and sets the
 * group's backfill while A takes C out. The removal stands whatever the hashes, and what B
 * did is made again upon it. */
static void test_a_removal_beside_honest_acts(void)
{
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN];
	unsigned round;
	size_t out = 0, kept = 0, alike = 0;

	for (round = 0; round < 12u; round++) {
		test_now = 5000u + round * 100u;
		five_up(id, 1);
		(void)does(0, FZN_GROUP_ACT_REMOVE, id, 3);
		(void)does(0, FZN_GROUP_ACT_ADMIN_ADD, id, 1);
		all_hear_all(id, 1);
		(void)does(0, FZN_GROUP_ACT_REMOVE, id, 2);
		(void)does(1, FZN_GROUP_ACT_ADD, id, 3);
		(void)fzn_node_groups_act(&cast[1].groups, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_BACKFILL, 0u, NULL);
		test_now += 9u;
		all_hear_all(id, 3);
		(void)fzn_group_log_get(&cast[4].ops, id, &g);
		out += !fzn_group_is_member(&g, cast[2].device.owner);
		kept += fzn_group_is_member(&g, cast[3].device.owner) && g.backfill == 0u;
		alike += (size_t)all_alike(id);
	}
	CHECK(out == 12u, "a removal was undone by an honest act made beside it");
	CHECK(kept == 12u, "an honest act made beside a removal was lost");
	CHECK(alike == 12u, "hosts that heard every act hold different lines");
	test_now = 5000u;
}

/* AN ADMIN TAKEN OUT cannot outbid their removal, sec 2230: a majority took them out as an
 * admin, and theirs is the only signature they have. They part before it and take out person
 * after person of their own making, and the line of the majority stands. TWO TAKING OUT EACH
 * OTHER, a third agreeing with both, end alike everywhere: one of the two is out. */
static void test_an_admin_taken_out_stays_out(void)
{
	static struct user was;
	static fzn_group_t g;
	uint8_t id[FZN_GROUP_ID_LEN], puppet[FZN_PUBKEY_LEN];
	size_t k, alike = 0, one = 0;

	test_now = 5000u;
	five_up(id, 1);
	(void)does(0, FZN_GROUP_ACT_ADMIN_ADD, id, 1);
	sync(&cast[0], &cast[1], id);
	(void)does(0, FZN_GROUP_ACT_ADMIN_ADD, id, 2);
	sync(&cast[0], &cast[1], id);
	(void)does(1, FZN_GROUP_ACT_ADMIN_ADD, id, 2);
	all_hear_all(id, 2);
	(void)fzn_group_log_get(&cast[2].ops, id, &g);
	CHECK(g.n_admins == 3u && g.weight.admins_out == 0u, "fixture: three admins");
	was = cast[2];
	(void)does(0, FZN_GROUP_ACT_ADMIN_REMOVE, id, 2);
	sync(&cast[0], &cast[1], id);
	(void)does(1, FZN_GROUP_ACT_ADMIN_REMOVE, id, 2);
	(void)does(1, FZN_GROUP_ACT_REMOVE, id, 2);
	(void)fzn_group_log_get(&cast[1].ops, id, &g);
	CHECK(g.weight.admins_out == 1u && g.weight.members_out == 1u && !fzn_group_is_member(&g, cast[2].device.owner),
	      "fixture: an admin taken out by the two others");
	cast[2] = was;
	for (k = 0; k < 20u; k++) {
		memset(puppet, (int)(0x80u + k), sizeof(puppet));
		(void)fzn_node_groups_act(&cast[2].groups, FZN_GROUP_ACT_ADD, id, puppet, 0u, 0u, NULL);
		(void)fzn_node_groups_act(&cast[2].groups, FZN_GROUP_ACT_REMOVE, id, puppet, 0u, 0u, NULL);
	}
	(void)fzn_group_log_get(&cast[2].ops, id, &g);
	CHECK(g.weight.members_out == 20u && g.weight.admins_out == 0u, "a line's removals were not counted");
	CHECK(line_to(&cast[2], &cast[1], id, UINT32_MAX) == FZN_GROUP_OFFER_LOST && !is_in(&cast[1], id, &cast[2]),
	      "an admin taken out by a majority outbid it with removals of their own");
	for (k = 0; k < 8u; k++) {
		test_now = 6000u + 50u * k;
		five_up(id, 1);
		(void)does(0, FZN_GROUP_ACT_ADMIN_ADD, id, 1);
		sync(&cast[0], &cast[1], id);
		(void)does(0, FZN_GROUP_ACT_ADMIN_ADD, id, 2);
		sync(&cast[0], &cast[1], id);
		(void)does(1, FZN_GROUP_ACT_ADMIN_ADD, id, 2);
		all_hear_all(id, 2);
		/* C HEARS A'S PROPOSAL and agrees, and from a copy B's, and agrees. */
		was = cast[2];
		(void)does(0, FZN_GROUP_ACT_ADMIN_REMOVE, id, 1);
		sync(&cast[0], &cast[2], id);
		(void)does(2, FZN_GROUP_ACT_ADMIN_REMOVE, id, 1);
		sync(&cast[2], &cast[0], id);
		(void)does(0, FZN_GROUP_ACT_REMOVE, id, 1);
		cast[2] = was;
		(void)does(1, FZN_GROUP_ACT_ADMIN_REMOVE, id, 0);
		sync(&cast[1], &cast[2], id);
		(void)does(2, FZN_GROUP_ACT_ADMIN_REMOVE, id, 0);
		sync(&cast[2], &cast[1], id);
		(void)does(1, FZN_GROUP_ACT_REMOVE, id, 0);
		all_hear_all(id, 3);
		alike += (size_t)all_alike(id);
		one += is_in(&cast[4], id, &cast[0]) != is_in(&cast[4], id, &cast[1]);
	}
	CHECK(alike == 8u && one == 8u, "two admins taking out each other did not end with one of them, alike everywhere");
	test_now = 5000u;
}

/* A LINE READ IN PIECES, sec 2230: kept aside while it does not stand, the log untouched, and
 * taken at once when it does; its beginning no longer held, or all of it held by then, judged
 * for what it is; past its bound no more is read. */
static void test_a_line_read_in_pieces(void)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static struct user was;
	static fzn_group_t g, before;
	fzn_group_tail_t tail;
	fzn_group_offer_t did = FZN_GROUP_OFFER_HELD;
	uint8_t id[FZN_GROUP_ID_LEN];
	size_t n = 0, dropped = 0;
	uint32_t s, at = 0, parts;
	unsigned k;
	int untouched = 1, aside = 1;

	test_now = 5000u;
	five_up(id, 1);
	was = cast[3];
	(void)fzn_group_log_get(&cast[0].ops, id, &g);
	parts = g.seq;
	/* D'S LINE of the lower hash, and A's that takes C out only at its fourth act. */
	for (k = 0; k < 3u; k++)
		(void)fzn_node_groups_act(&cast[0].groups, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_BACKFILL, k & 1u, NULL);
	(void)does(0, FZN_GROUP_ACT_REMOVE, id, 2);
	(void)does(0, FZN_GROUP_ACT_ADD, id, 2);
	CHECK(puts_itself_back(&cast[3], &was, &cast[0], id) != 0u, "fixture: D's act is of the lower hash");
	(void)fzn_group_log_get(&cast[3].ops, id, &before);
	memset(&tail, 0, sizeof(tail));
	for (s = 0; s < parts + 4u; s++) {
		(void)fzn_group_log_act(&cast[0].groups.log, id, s, bytes, sizeof(bytes), &n);
		if (fzn_group_log_take(&cast[3].groups.log, &tail, bytes, n, &did) != FZN_GROUP_LOG_OK
		    || did != (s < parts ? FZN_GROUP_OFFER_HELD : FZN_GROUP_OFFER_ASIDE))
			aside = 0;
		if (s >= parts && s < parts + 3u)
			untouched &= fzn_group_log_settle(&cast[3].groups.log, &tail, 0, &did, &at, &dropped) == FZN_GROUP_LOG_OK
			             && did == FZN_GROUP_OFFER_ASIDE && tail.on && fzn_group_log_get(&cast[3].ops, id, &g) == FZN_GROUP_LOG_OK
			             && memcmp(g.head, before.head, 32u) == 0;
	}
	CHECK(aside && untouched, "a line not yet known to stand was not kept aside, or moved the log");
	CHECK(fzn_group_log_settle(&cast[3].groups.log, &tail, 0, &did, &at, &dropped) == FZN_GROUP_LOG_OK
	              && did == FZN_GROUP_OFFER_REPLACED && at == parts && dropped == before.seq - parts && !tail.on
	              && !is_in(&cast[3], id, &cast[2]),
	      "a line that stands as far as it is read was not taken at once");
	/* THE LOG HELD CAME TO IT MEANWHILE. */
	cast[3] = was;
	(void)puts_itself_back(&cast[3], &was, &cast[0], id);
	for (s = parts; s < parts + 2u; s++) {
		(void)fzn_group_log_act(&cast[0].groups.log, id, s, bytes, sizeof(bytes), &n);
		(void)fzn_group_log_take(&cast[3].groups.log, &tail, bytes, n, &did);
	}
	CHECK(tail.on && tail.held == 2u, "fixture: two acts aside");
	sync(&cast[0], &cast[3], id);
	CHECK(fzn_group_log_settle(&cast[3].groups.log, &tail, 0, &did, &at, &dropped) == FZN_GROUP_LOG_OK
	              && did == FZN_GROUP_OFFER_HELD && tail.on,
	      "a line held by the time it is judged was judged otherwise");
	/* AND WHERE WHAT IT STANDS ON IS GONE, it is of no line held. */
	(void)fzn_group_log_get(&cast[3].ops, id, &g);
	g.seq = 1u;
	(void)fzn_group_log_put(&cast[3].ops, &g);
	CHECK(fzn_group_log_settle(&cast[3].groups.log, &tail, 0, &did, &at, &dropped) == FZN_GROUP_LOG_OK
	              && did == FZN_GROUP_OFFER_LOST && !tail.on,
	      "a line whose beginning is not held was judged by the log held");
	/* PAST ITS BOUND: no more read, and what was is all there is of it. */
	cast[3] = was;
	(void)puts_itself_back(&cast[3], &was, &cast[0], id);
	(void)fzn_group_log_act(&cast[0].groups.log, id, parts, bytes, sizeof(bytes), &n);
	(void)fzn_group_log_take(&cast[3].groups.log, &tail, bytes, n, &did);
	tail.len = FZN_GROUP_TAIL_MAX - 1u;
	(void)fzn_group_log_act(&cast[0].groups.log, id, parts + 1u, bytes, sizeof(bytes), &n);
	CHECK(fzn_group_log_take(&cast[3].groups.log, &tail, bytes, n, &did) == FZN_GROUP_LOG_ERR_FULL && tail.ended
	              && fzn_group_log_take(&cast[3].groups.log, &tail, bytes, n, &did) == FZN_GROUP_LOG_ERR_NOT_NEXT,
	      "a line past its bound was read on");
	fzn_group_tail_free(&tail);
	/* A STOP WHILE IT IS TAKEN: what this host made is kept to make again, and the line
	 * offered once more is taken whole. */
	{
		long refused;
		int whole = 1;

		for (refused = 0; refused < 7; refused++) {
			cast[3] = was;
			fzn_node_groups_lost_free(&lost_of[3]);
			memset(&lost_of[3], 0, sizeof(lost_of[3]));
			(void)puts_itself_back(&cast[3], &was, &cast[0], id);
			saves_left = refused;
			(void)line_to(&cast[0], &cast[3], id, UINT32_MAX);
			saves_left = -1;
			fzn_node_groups_lost_free(&lost_of[3]);
			memset(&lost_of[3], 0, sizeof(lost_of[3]));
			(void)line_to(&cast[0], &cast[3], id, UINT32_MAX);
			(void)fzn_node_groups_lost_load(&cast[3].groups, &lost_of[3]);
			(void)fzn_group_log_get(&cast[0].ops, id, &before);
			whole &= fzn_group_log_get(&cast[3].ops, id, &g) == FZN_GROUP_LOG_OK && g.seq == before.seq
			         && memcmp(g.head, before.head, 32u) == 0 && lost_of[3].n == 1u;
		}
		CHECK(whole, "a stop while another line was taken left the log short, or an act of this host's lost");
	}
	test_now = 5000u;
}

/* EVERY HOST ALIKE AT THE END, whatever was done and heard in what order, seeds fixed: five
 * people, some of them admins, add and take out each other and themselves, propose and
 * approve, tend their epochs, and put back an older copy of their own device; heard at
 * random, in two halves for a while that do not hear each other, some lines heard in part.
 * Then all hear all, each making again what a line that stands dropped. And every line any
 * of them held, given to an empty host in an order drawn anew, ends at the heaviest. */
static void removals_in_every_order(void)
{
	static struct user older[5], fresh;
	static fzn_group_t want, got;
	uint32_t seed, step;
	size_t forked = 0, removed = 0, demoted = 0, i;

	for (seed = 1u; seed <= 40u; seed++) {
		uint8_t id[FZN_GROUP_ID_LEN];
		int orders = 1;

		draw_state = seed * 104729u;
		test_now = 5000u;
		n_kept_acts = 0;
		five_up(id, 1);
		(void)does(0, FZN_GROUP_ACT_ADMIN_ADD, id, 1);
		sync(&cast[0], &cast[1], id);
		(void)does(0, FZN_GROUP_ACT_ADMIN_ADD, id, 2);
		sync(&cast[0], &cast[1], id);
		(void)does(1, FZN_GROUP_ACT_ADMIN_ADD, id, 2);
		for (i = 0; i < 5u; i++) {
			sync(&cast[1], &cast[i], id);
			older[i] = cast[i];
		}
		for (step = 0; step < 50u; step++) {
			const size_t u = draw(5u), v = draw(5u);
			size_t made = 0;

			test_now += draw(5u);
			switch (draw(12u)) {
			case 0:
			case 1:
			case 2:
				/* IN HALVES for the middle of it. */
				if (step < 15u || step > 35u || (u < 2u) == (v < 2u))
					sync(&cast[v], &cast[u], id);
				break;
			case 3:
				(void)line_to(&cast[v], &cast[u], id, 6u + draw(20u));
				break;
			case 4:
				(void)fzn_node_groups_tend(&cast[u].groups, id, &made);
				break;
			case 5:
			case 6:
				(void)does(draw(3u), FZN_GROUP_ACT_REMOVE, id, v);
				break;
			case 7:
				(void)does(draw(3u), FZN_GROUP_ACT_ADD, id, v);
				break;
			case 8:
				(void)does(draw(3u), draw(3u) ? FZN_GROUP_ACT_ADMIN_REMOVE : FZN_GROUP_ACT_ADMIN_ADD, id, v);
				break;
			case 9:
				(void)does(u, FZN_GROUP_ACT_HOST, id, u);
				break;
			case 10:
				if (draw(2u))
					cast[u].store = older[u].store;
				else
					older[u].store = cast[u].store;
				break;
			case 11:
				if (draw(3u) == 0u)
					(void)does(u, FZN_GROUP_ACT_LEAVE, id, u);
				else
					(void)made_again(u);
				break;
			}
			for (i = 0; i < 5u; i++)
				acts_kept(&cast[i], id);
		}
		all_hear_all(id, 8);
		CHECK(all_alike(id), "hosts that heard every line hold different ones");
		(void)fzn_group_log_get(&cast[0].ops, id, &want);
		removed += want.weight.members_out;
		demoted += want.weight.admins_out;
		forked += n_kept_acts > want.seq;
		for (step = 0; step < 3u; step++) {
			user_up(&fresh, 0x66u);
			orders &= kept_lines_drawn(&fresh) && fzn_group_log_get(&fresh.ops, id, &got) == FZN_GROUP_LOG_OK;
			if (step)
				orders &= got.seq == want.seq && memcmp(got.head, want.head, 32u) == 0;
			want = got;
		}
		CHECK(orders, "the same lines in another order ended at another");
	}
	CHECK(forked == 40u && removed > 40u && demoted > 1u && n_kept_acts < KEPT_ACTS,
	      "the orders drawn did not reach what they are for");
	test_now = 5000u;
}

static void test_removals_in_every_order(void)
{
	removals_in_every_order();
}

/* AND EACH LINE READ BY ASKS. */
static void test_removals_read_by_asks(void)
{
	sync_by_asks = 1;
	removals_in_every_order();
	sync_by_asks = 0;
}

/* ---- another host's line read by asks, sec 2230 --------------------------- */

static size_t bent_at;

static int bent_weight(uint8_t *reply, size_t *len, size_t ask)
{
	(void)ask;
	if (*len >= FZN_GROUP_LOG_PART_HEAD)
		fzn_put_be32(reply + FZN_GROUP_LOG_PART_HEAD - 6u, 99u);
	return 1;
}

static int bent_silent(uint8_t *reply, size_t *len, size_t ask)
{
	(void)reply;
	(void)len;
	return ask != bent_at;
}

static int bent_group(uint8_t *reply, size_t *len, size_t ask)
{
	(void)len;
	(void)ask;
	reply[3]++;
	return 1;
}

static const uint8_t *moving_id;

/* THEY WENT TO ANOTHER LINE between two answers. */
static int bent_moves(uint8_t *reply, size_t *len, size_t ask)
{
	(void)reply;
	(void)len;
	if (ask == 1u) {
		cast[1] = as_was;
		(void)does(1, FZN_GROUP_ACT_HOST, moving_id, 1);
	}
	return 1;
}

static void test_a_line_is_read_by_asks(void)
{
	static struct user was;
	static fzn_group_t g, h;
	static uint8_t bytes[FZN_GROUP_LOG_ASK_MAX + 1u];
	static fzn_group_log_ask_t ask, back;
	fzn_group_log_part_t part;
	uint8_t id[FZN_GROUP_ID_LEN];
	size_t len, k;
	unsigned read = 0;

	test_now = 5000u;
	five_up(id, 1);
	as_was = cast[1];
	/* A LONG LINE OF A'S that takes C out at its end alone, and B's, longer, that does not. */
	for (k = 0; k < 60u; k++) {
		(void)fzn_node_groups_act(&cast[0].groups, FZN_GROUP_ACT_SET, id, NULL, FZN_GROUP_SETTING_BACKFILL, k & 1u, NULL);
		test_now++;
		(void)does(1, FZN_GROUP_ACT_HOST, id, 1);
		(void)does(3, FZN_GROUP_ACT_HOST, id, 3);
	}
	(void)does(0, FZN_GROUP_ACT_REMOVE, id, 2);
	was = cast[1];
	CHECK(read_line(&cast[1], &cast[0], id, 0u) == FZN_NODE_GROUPS_READ_LOST && read_asks == 1u && read_behind
	              && !is_in(&cast[0], id, &cast[2]),
	      "a line that weighs less was read, or did not tell its host that it is behind");
	CHECK(read_line(&cast[0], &cast[1], id, 0u) == FZN_NODE_GROUPS_READ_SAME && read_asks > 3u && read_asks < 30u
	              && !read_behind,
	      "a line longer than an answer was not read to its end");
	(void)fzn_group_log_get(&cast[0].ops, id, &g);
	(void)fzn_group_log_get(&cast[1].ops, id, &h);
	CHECK(g.seq == h.seq && memcmp(g.head, h.head, 32u) == 0, "a line read by asks is not the one its host holds");
	CHECK(read_line(&cast[0], &cast[1], id, 0u) == FZN_NODE_GROUPS_READ_SAME && read_asks == 1u,
	      "a line held already was read again");
	/* ON FROM THE END OF ONE'S OWN. */
	cast[1] = as_was;
	CHECK(read_line(&cast[0], &cast[1], id, 0u) == FZN_NODE_GROUPS_READ_SAME && !is_in(&cast[1], id, &cast[2]),
	      "a log behind was not brought to its end");
	/* AS HEAVY, read from both sides: one stands. */
	cast[1] = as_was;
	for (k = 0; k < 30u; k++) {
		test_now++;
		(void)does(1, FZN_GROUP_ACT_HOST, id, 1);
	}
	(void)read_line(&cast[3], &cast[1], id, 0u);
	(void)read_line(&cast[1], &cast[3], id, 0u);
	(void)fzn_group_log_get(&cast[1].ops, id, &g);
	(void)fzn_group_log_get(&cast[3].ops, id, &h);
	CHECK(g.weight.members_out == 0u && g.seq == h.seq && memcmp(g.head, h.head, 32u) == 0,
	      "of two lines as heavy, read by asks, not one stood");
	/* ONE THAT CLAIMS MORE THAN IT HOLDS. */
	cast[1] = was;
	line_bent = bent_weight;
	CHECK(read_line(&cast[1], &cast[0], id, 0u) == FZN_NODE_GROUPS_READ_UNPROVED && read_asks == 1u,
	      "a line said to weigh more, of which nothing comes, was not taken for a lie");
	(void)fzn_group_log_get(&cast[1].ops, id, &g);
	(void)fzn_group_log_get(&cast[3].ops, id, &h);
	{
		const int on = fzn_group_log_place_of(&cast[1].groups.log, id, 6u, &ask.places[0])
		               && fzn_group_log_place_of(&cast[3].groups.log, id, 6u, &ask.places[1])
		               && memcmp(ask.places[0].hash, ask.places[1].hash, 32u) < 0;
		const size_t lower = on ? 1u : 3u;

		CHECK(read_line(&cast[4u - lower], &cast[lower], id, 0u) == FZN_NODE_GROUPS_READ_UNPROVED && read_asks > 1u,
		      "a line said to weigh more that does not was not taken for a lie once read");
	}
	line_bent = NULL;
	/* SILENCE, at once and in the middle; and an answer of another group. */
	for (bent_at = 1u; bent_at < 4u; bent_at++) {
		cast[1] = was;
		line_bent = bent_silent;
		read += read_line(&cast[0], &cast[1], id, 0u) == FZN_NODE_GROUPS_READ_SILENT && read_asks == bent_at
		        && is_in(&cast[1], id, &cast[2]);
	}
	line_bent = bent_group;
	CHECK(read_line(&cast[0], &cast[1], id, 0u) == FZN_NODE_GROUPS_READ_SILENT, "an answer of another group was read");
	line_bent = NULL;
	CHECK(read == 3u, "a host that says no more was not left, or part of its line taken");
	/* A LINE CHANGED WHILE IT IS READ: left, and nothing of it taken; read again it is one. */
	cast[1] = was;
	moving_id = id;
	line_bent = bent_moves;
	cast[2] = as_was;
	for (k = 0; k < 40u; k++)
		(void)does(3, FZN_GROUP_ACT_HOST, id, 3);
	CHECK(read_line(&cast[1], &cast[3], id, 0u) != FZN_NODE_GROUPS_READ_ON, "a line that changed was read for ever");
	line_bent = NULL;
	/* TOLD ONLY UP TO A PLACE, as one taken out is. */
	cast[1] = as_was;
	(void)fzn_group_log_get(&cast[1].ops, id, &g);
	CHECK(read_line(&cast[0], &cast[1], id, g.seq + 1u) == FZN_NODE_GROUPS_READ_SAME && read_asks == 1u
	              && fzn_group_log_get(&cast[1].ops, id, &h) == FZN_GROUP_LOG_OK && h.seq == g.seq + 1u,
	      "one told of a line up to a place got more or less of it");
	/* THE MESSAGES, cut short or long. */
	memset(&ask, 0, sizeof(ask));
	memcpy(ask.group, id, sizeof(id));
	ask.weight.members_out = 7u;
	(void)fzn_group_log_get(&cast[0].ops, id, &g);
	ask.n = fzn_group_log_places(&cast[0].groups.log, &g, ask.places);
	len = fzn_group_log_ask_write(&ask, bytes, sizeof(bytes));
	CHECK(ask.n > 6u && ask.n < 10u && ask.places[0].place == g.seq && ask.places[ask.n - 1u].place * 2u <= g.seq + 1u && len
	              && fzn_group_log_ask_read(bytes, len, &back) && back.n == ask.n && back.weight.members_out == 7u
	              && memcmp(back.places, ask.places, ask.n * sizeof(ask.places[0])) == 0,
	      "an ask did not read back, or names the wrong places");
	for (k = 0, read = 0; k < len; k++)
		read += (unsigned)fzn_group_log_ask_read(bytes, k, &back);
	read += (unsigned)fzn_group_log_ask_read(bytes, len + 1u, &back);
	memset(&part, 0, sizeof(part));
	part.seq = 9u;
	part.n = 2u;
	part.acts = (const uint8_t *)"\0\3abc\0\1d";
	part.acts_len = 8u;
	len = fzn_group_log_part_write(&part, bytes, sizeof(bytes));
	CHECK(len == FZN_GROUP_LOG_PART_HEAD + 8u && fzn_group_log_part_read(bytes, len, &part) && part.n == 2u && part.acts_len == 8u,
	      "an answer did not read back");
	for (k = 0; k < len; k++)
		read += (unsigned)fzn_group_log_part_read(bytes, k, &part);
	read += (unsigned)fzn_group_log_part_read(bytes, len + 1u, &part);
	CHECK(read == 0u, "a message cut short or gone on past its end was read");
	test_now = 5000u;
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failure counts");
	failures = before;
	checks -= 1;
}

int main(void)
{
	fzn_agree_monocypher_init(&AGREE);
	fzn_hash_monocypher_init(&HASH);
	fzn_aead_monocypher_init(&AEAD);
	memset(member.b, 0x44, sizeof(member.b));
	test_a_sync_in_pages();
	test_the_suite_can_tell_pass_from_fail();
	test_epochs_reach_members_and_no_one_else();
	test_a_host_taken_out_by_its_person();
	test_a_device_nothing_can_be_sealed_to();
	test_a_box_that_does_not_open();
	test_an_act_dated_far_ahead();
	test_a_device_listed_for_another_names_itself();
	test_a_device_taken_out_as_anothers();
	test_whose_a_device_is_in_every_order();
	test_a_member_taken_out_stays_out();
	test_one_taken_out_parts_from_further_back();
	test_a_removal_beside_honest_acts();
	test_an_admin_taken_out_stays_out();
	test_a_line_read_in_pieces();
	test_removals_in_every_order();
	test_a_secret_drawn_on_a_lost_fork_is_let_go();
	test_a_secret_drawn_again_keeps_the_first();
	test_acts_a_fork_dropped_come_back();
	test_a_host_named_survives_a_fork();
	test_a_line_is_read_by_members_alone();
	test_typing_words_ride_and_lapse();
	test_lines_are_held_in_order();
	test_backfill_steps_over_an_epoch_never_keyed();
	test_lines_sealed_under_a_lost_secret_issued_again();
	test_lines_trimmed_from_a_base();
	test_a_line_that_holds_the_rest();
	test_own_lines_of_a_host_put_back();
	test_a_place_claimed_for_another();
	test_a_members_host_is_its_members();
	test_two_groups_of_one_name();
	test_the_last_admin_is_told_the_ways_out();
	test_a_member_who_is_no_contact_is_acted_on_by_key();
	test_a_group_given_another_name();
	test_a_group_once_shared_is_left_alone();
	test_a_host_whose_prekey_rotated();
	test_a_name_as_a_person_writes_it();
	test_a_member_is_added_with_its_hosts();
	test_the_one_that_began_an_epoch_keys_it();
	test_a_leavers_epoch_is_keyed_by_the_first_host();
	test_an_epoch_owed_falls_to_one_at_a_time();

	test_what_weighs();
	test_a_line_is_read_by_asks();
	test_removals_read_by_asks();
	test_a_group_id_by_its_name();
	if (failures) {
		fprintf(stderr, "node groups_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node groups_test: all %d checks passed\n", checks);
	return 0;
}
