/* See settings.h. */

#include "../local/escape.h"
#include "settings.h"
#include "schema.h"

#include "apply.h"
#include "word.h"
#include "../log/rules.h"
#include "../wire/bytes.h"
#include "../constant_time/constant_time.h"
#include "../hex/hex.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


const char *fzn_node_settings_err_str(fzn_node_settings_err_t err)
{
	switch (err) {
	case FZN_NODE_SETTINGS_OK:
		return "ok";
	case FZN_NODE_SETTINGS_MALFORMED:
		return "malformed";
	case FZN_NODE_SETTINGS_REFUSED:
		return "this setter may not set that";
	case FZN_NODE_SETTINGS_STALE:
		return "older than the setting standing";
	case FZN_NODE_SETTINGS_BACKEND:
		return "the store refused";
	case FZN_NODE_SETTINGS_JOURNAL:
		return "the journal refused";
	}
	return "unknown";
}

static int ready(const fzn_node_settings_t *ns)
{
	return ns && ns->store && ns->store->load && ns->store->save && ns->hash && ns->hash->hash
	       && ns->verify && ns->verify->verify;
}

/* ---- rows ---------------------------------------------------------------- */

/* A row: the rank with its top bit set, when this node learned the setting
 * (seconds, 0 for not known), then the setting as its setter signed it --
 * sec 549, so a clear can be forgotten once the window has passed. A row
 * written before that is the rank and the setting, and reads as learned at
 * a time not known. */
#define ROW_STAMPED 0x80u
#define ROW_HEAD 9u
#define ROW_MAX (ROW_HEAD + FZN_SETTING_MAX)

/* A row's parts: its rank, when it was learned, and where its setting
 * starts. 0 for a row of neither shape. */
static int row_read(const uint8_t *buf, size_t len, fzn_setting_rank_t *rank, uint64_t *learned,
                    size_t *head)
{
	if (len < 2u)
		return 0;
	if (buf[0] & ROW_STAMPED) {
		if (len <= ROW_HEAD)
			return 0;
		*rank = (fzn_setting_rank_t)(buf[0] & ~ROW_STAMPED);
		*learned = fzn_get_be64(buf + 1u);
		*head = ROW_HEAD;
	} else {
		*rank = (fzn_setting_rank_t)buf[0];
		*learned = 0;
		*head = 1u;
	}
	return (unsigned)*rank < FZN_SETTING_RANKS;
}

size_t fzn_node_settings_row_setting(const uint8_t *row, size_t len)
{
	fzn_setting_rank_t rank;
	uint64_t learned;
	size_t head = 0;

	return row && row_read(row, len, &rank, &learned, &head) ? head : 0u;
}

/* Save `bytes` as `cell`'s row at `rank`, learned at `learned`. */
static int row_save(const fzn_node_settings_t *ns, const uint8_t row[FZN_PUBKEY_LEN],
                    fzn_setting_rank_t rank, uint64_t learned, const uint8_t *bytes, size_t len)
{
	static uint8_t out[ROW_MAX];

	if (len > FZN_SETTING_MAX)
		return 0;
	out[0] = (uint8_t)(ROW_STAMPED | (unsigned)rank);
	fzn_put_be64(out + 1u, learned);
	memcpy(out + ROW_HEAD, bytes, len);
	return ns->store->save(ns->store->ctx, FZN_PERSIST_SETTING, row, out, ROW_HEAD + len);
}

/* The row of `cell` at `rank`. */
static int row_of(const fzn_node_settings_t *ns, const uint8_t cell[FZN_SUBJECT_LEN],
                  fzn_setting_rank_t rank, uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.setting.row";
	uint8_t in[sizeof(DOMAIN) - 1u + FZN_SUBJECT_LEN + 1u];
	size_t at = sizeof(DOMAIN) - 1u;

	memcpy(in, DOMAIN, at);
	memcpy(in + at, cell, FZN_SUBJECT_LEN);
	in[at + FZN_SUBJECT_LEN] = (uint8_t)rank;
	return ns->hash->hash(ns->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(in));
}

/* The setting standing for `cell` at `rank`, opened from `buf` (ROW_MAX);
 * where it starts in `buf` and its length in `*head` and `*obj_len` (either
 * may be NULL). */
static int standing(const fzn_node_settings_t *ns, const uint8_t cell[FZN_SUBJECT_LEN],
                    fzn_setting_rank_t rank, uint8_t *buf, fzn_setting_t *s, size_t *obj_len,
                    size_t *head)
{
	uint8_t row[FZN_PUBKEY_LEN], again[FZN_SUBJECT_LEN], act[FZN_SUBJECT_LEN];
	fzn_setting_rank_t filed;
	uint64_t learned;
	size_t len = 0, at = 0;

	if (obj_len)
		*obj_len = 0;

	/* WHAT IT SAYS IT IS, where it was looked for: a row of the cell and
	 * rank it is filed under, or not this cell's. */
	if (!row_of(ns, cell, rank, row)
	    || !ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, row, buf, ROW_MAX, &len)
	    || !row_read(buf, len, &filed, &learned, &at) || filed != rank
	    || fzn_setting_open(buf + at, len - at, ns->verify, s) != FZN_SETTING_OK
	    || !fzn_setting_cell(s, ns->hash, again) || memcmp(again, cell, FZN_SUBJECT_LEN) != 0)
		return 0;
	/* AND ITS SETTER'S ACT STILL STANDING, sec 706: kept when it arrived,
	 * a setting a revoked setter made past its cut stands no more, and the
	 * rank below shows through. */
	if (ns->apply
	    && (!ns->hash->hash(ns->hash->ctx, act, sizeof(act), buf + at, len - at)
	        || !fzn_node_apply_act_stands(ns->apply, s->setter, rank, act)))
		return 0;
	if (obj_len)
		*obj_len = len - at;
	if (head)
		*head = at;
	return 1;
}

/* ---- a setter's settings under a line, sec 730 ----------------------------- */

struct within_walk {
	const fzn_node_settings_t *ns;
	const uint8_t *setter;
	int (*stands)(void *ctx, const uint8_t act[FZN_SUBJECT_LEN]);
	void *ctx;
	int outside;
};

static int within_walked(void *arg, const uint8_t row[FZN_PUBKEY_LEN])
{
	static uint8_t buf[ROW_MAX];
	struct within_walk *w = arg;
	uint8_t act[FZN_SUBJECT_LEN];
	fzn_setting_rank_t rank;
	fzn_setting_t s;
	uint64_t learned;
	size_t len = 0, at = 0;

	if (!w->ns->store->load(w->ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf), &len)
	    || !row_read(buf, len, &rank, &learned, &at)
	    || fzn_setting_open(buf + at, len - at, w->ns->verify, &s) != FZN_SETTING_OK
	    || !fzn_ct_memeq(s.setter, w->setter, FZN_PUBKEY_LEN))
		return 1;
	if (!w->ns->hash->hash(w->ns->hash->ctx, act, sizeof(act), buf + at, len - at)
	    || !w->stands(w->ctx, act)) {
		w->outside = 1;
		return 0;
	}
	return 1;
}

int fzn_node_settings_setter_within(const fzn_node_settings_t *ns,
                                    const uint8_t setter[FZN_PUBKEY_LEN],
                                    int (*stands)(void *ctx, const uint8_t act[FZN_SUBJECT_LEN]),
                                    void *ctx)
{
	struct within_walk w;

	if (!ready(ns) || !setter || !stands)
		return 0;
	memset(&w, 0, sizeof(w));
	w.ns = ns;
	w.setter = setter;
	w.stands = stands;
	w.ctx = ctx;
	/* A WALK STOPPED BY AN ACT OUTSIDE, or one that failed: either is 0. */
	if (!fzn_persist_each(ns->store, FZN_PERSIST_SETTING, within_walked, &w))
		return 0;
	return !w.outside;
}

/* ---- settings set aside, sec 728 ---------------------------------------- */

/* A PARKED ROW: this byte, then the setting as its setter signed it. Its
 * first byte is no rank, so every reader of a setting row passes it over
 * (`row_read` takes only a rank below FZN_SETTING_RANKS), the walks and
 * the holdings reconciliation serves from among them. */
#define ROW_PARKED 0x40u
/* AND HOW MANY ARE PARKED, a row of its own, so a round with none parked
 * walks nothing. */
#define ROW_PARKED_COUNT 0x41u

static int parked_row(const fzn_node_settings_t *ns, const uint8_t *bytes, size_t len,
                      uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.setting.parked";
	static uint8_t in[sizeof(DOMAIN) - 1u + FZN_SETTING_MAX];

	if (len > FZN_SETTING_MAX)
		return 0;
	memcpy(in, DOMAIN, sizeof(DOMAIN) - 1u);
	memcpy(in + sizeof(DOMAIN) - 1u, bytes, len);
	return ns->hash->hash(ns->hash->ctx, row, FZN_PUBKEY_LEN, in, sizeof(DOMAIN) - 1u + len);
}

static int parked_count_row(const fzn_node_settings_t *ns, uint8_t row[FZN_PUBKEY_LEN])
{
	static const char DOMAIN[] = "fuzznet.setting.parked.count";

	return ns->hash->hash(ns->hash->ctx, row, FZN_PUBKEY_LEN, (const uint8_t *)DOMAIN,
	                      sizeof(DOMAIN) - 1u);
}

static uint64_t parked_count(const fzn_node_settings_t *ns)
{
	uint8_t row[FZN_PUBKEY_LEN], buf[9];
	size_t len = 0;

	if (!parked_count_row(ns, row)
	    || !ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf), &len)
	    || len != sizeof(buf) || buf[0] != ROW_PARKED_COUNT)
		return 0;
	return fzn_get_be64(buf + 1u);
}

static int parked_count_save(const fzn_node_settings_t *ns, uint64_t n)
{
	uint8_t row[FZN_PUBKEY_LEN], buf[9];

	buf[0] = ROW_PARKED_COUNT;
	fzn_put_be64(buf + 1u, n);
	return parked_count_row(ns, row)
	       && ns->store->save(ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf));
}

fzn_node_settings_err_t fzn_node_settings_park(const fzn_node_settings_t *ns,
                                               const uint8_t *bytes, size_t len)
{
	static uint8_t out[1u + FZN_SETTING_MAX];
	uint8_t row[FZN_PUBKEY_LEN];
	size_t held = 0;

	if (!ready(ns) || !bytes || !len || len > FZN_SETTING_MAX)
		return FZN_NODE_SETTINGS_MALFORMED;
	if (!parked_row(ns, bytes, len, row))
		return FZN_NODE_SETTINGS_BACKEND;
	/* ONCE: the same setting arriving again parks nothing more. */
	if (ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, row, out, sizeof(out), &held)
	    && held == 1u + len && out[0] == ROW_PARKED)
		return FZN_NODE_SETTINGS_OK;
	out[0] = ROW_PARKED;
	memcpy(out + 1u, bytes, len);
	return ns->store->save(ns->store->ctx, FZN_PERSIST_SETTING, row, out, 1u + len)
	               && parked_count_save(ns, parked_count(ns) + 1u)
	               ? FZN_NODE_SETTINGS_OK
	               : FZN_NODE_SETTINGS_BACKEND;
}

struct parked_walk {
	const fzn_node_settings_t *ns;
	uint8_t (*rows)[FZN_PUBKEY_LEN];
	size_t n, cap;
	int out_of_room;
};

static int parked_walked(void *arg, const uint8_t row[FZN_PUBKEY_LEN])
{
	static uint8_t buf[1u + FZN_SETTING_MAX];
	struct parked_walk *w = arg;
	size_t len = 0;

	if (!w->ns->store->load(w->ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf), &len)
	    || len < 2u || buf[0] != ROW_PARKED)
		return 1;
	if (w->n == w->cap) {
		size_t want = w->cap ? w->cap * 2u : 16u;
		uint8_t (*grown)[FZN_PUBKEY_LEN] = realloc(w->rows, want * sizeof(*w->rows));

		if (!grown) {
			w->out_of_room = 1;
			return 0;
		}
		w->rows = grown;
		w->cap = want;
	}
	memcpy(w->rows[w->n++], row, FZN_PUBKEY_LEN);
	return 1;
}

fzn_node_settings_err_t fzn_node_settings_unpark(const fzn_node_settings_t *ns,
                                                 fzn_node_settings_judge_fn judge, void *ctx,
                                                 size_t *taken)
{
	static uint8_t buf[1u + FZN_SETTING_MAX];
	struct parked_walk w;
	size_t i, removed = 0;
	fzn_node_settings_err_t err = FZN_NODE_SETTINGS_OK;

	if (taken)
		*taken = 0;
	if (!ready(ns) || !judge || !ns->store->remove)
		return FZN_NODE_SETTINGS_MALFORMED;
	if (parked_count(ns) == 0u)
		return FZN_NODE_SETTINGS_OK;
	memset(&w, 0, sizeof(w));
	w.ns = ns;
	/* THE ROWS FIRST, judged after: a judgement learns a setting, which
	 * writes this very slot, and no walk is asked to survive that. */
	if (!fzn_persist_each(ns->store, FZN_PERSIST_SETTING, parked_walked, &w) || w.out_of_room) {
		free(w.rows);
		return FZN_NODE_SETTINGS_BACKEND;
	}
	for (i = 0; i < w.n; i++) {
		size_t len = 0;
		int verdict;

		if (!ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, w.rows[i], buf, sizeof(buf),
		                     &len)
		    || len < 2u || buf[0] != ROW_PARKED)
			continue;
		verdict = judge(ctx, buf + 1u, len - 1u);
		if (verdict == 0)
			continue;
		if (!ns->store->remove(ns->store->ctx, FZN_PERSIST_SETTING, w.rows[i])) {
			err = FZN_NODE_SETTINGS_BACKEND;
			continue;
		}
		removed++;
		if (verdict > 0 && taken)
			(*taken)++;
	}
	free(w.rows);
	/* THE COUNT AS THE WALK FOUND IT, less what went: a count gone astray
	 * -- a crash between a row and its count -- is set right here. */
	if (!parked_count_save(ns, (uint64_t)(w.n - removed)))
		err = FZN_NODE_SETTINGS_BACKEND;
	return err;
}

/* THE SAME SETTER'S OTHER WORDS FOR A CELL, sec 2257. What one key says of a cell is one thing,
 * whatever rank it held as it said it: a host that was its own root before it joined, or was in
 * charge for a while, has a setting at each, and the older at the higher rank won over what it
 * had said since. `*newer` where one standing at another rank is, or is this very setting at a
 * higher one; and with `drop`, those `s` replaces are let go. `from` is a rank not looked at,
 * -1 for none. 0 where the store would not. */
static int other_ranks(const fzn_node_settings_t *ns, const uint8_t cell[FZN_SUBJECT_LEN], fzn_setting_rank_t rank, int from,
                       const fzn_setting_t *s, const uint8_t *bytes, size_t len, int drop, int *newer)
{
	static uint8_t buf[ROW_MAX];
	uint8_t row[FZN_PUBKEY_LEN];
	fzn_setting_t t;
	size_t t_len = 0, at = 0;
	int r, same;

	*newer = 0;
	for (r = 0; r < (int)FZN_SETTING_RANKS; r++) {
		if (r == (int)rank || r == from || !standing(ns, cell, (fzn_setting_rank_t)r, buf, &t, &t_len, &at)
		    || !fzn_ct_memeq(t.setter, s->setter, FZN_PUBKEY_LEN))
			continue;
		same = t_len == len && memcmp(buf + at, bytes, len) == 0;
		if (same ? r > (int)rank : fzn_setting_supersedes(&t, s)) {
			*newer = 1;
			return 1;
		}
		if (drop && ns->store->remove
		    && (!row_of(ns, cell, (fzn_setting_rank_t)r, row)
		        || !ns->store->remove(ns->store->ctx, FZN_PERSIST_SETTING, row)))
			return 0;
	}
	return 1;
}

/* `from` the rank it is filed at now and is on its way out of, -1 for a new one. */
static fzn_node_settings_err_t learn_from(const fzn_node_settings_t *ns, const uint8_t *bytes, size_t len,
                                          fzn_setting_rank_t rank, int from)
{
	static uint8_t held_buf[ROW_MAX];
	uint8_t cell[FZN_SUBJECT_LEN], row[FZN_PUBKEY_LEN];
	fzn_setting_t s, held;
	size_t held_len = 0, held_at = 0;
	int newer = 0;

	if (!ready(ns) || !bytes || (unsigned)rank >= FZN_SETTING_RANKS)
		return FZN_NODE_SETTINGS_MALFORMED;
	if (fzn_setting_open(bytes, len, ns->verify, &s) != FZN_SETTING_OK
	    || !fzn_setting_cell(&s, ns->hash, cell))
		return FZN_NODE_SETTINGS_REFUSED;
	if (standing(ns, cell, rank, held_buf, &held, &held_len, &held_at)) {
		/* THE SAME SETTING AGAIN is what a journal replays: kept, no
		 * change -- and its learning time kept with it. */
		if (held_len == len && memcmp(held_buf + held_at, bytes, len) == 0)
			return FZN_NODE_SETTINGS_OK;
		if (!fzn_setting_supersedes(&s, &held))
			return FZN_NODE_SETTINGS_STALE;
	}
	if (!other_ranks(ns, cell, rank, from, &s, bytes, len, 0, &newer) || newer)
		return newer ? FZN_NODE_SETTINGS_STALE : FZN_NODE_SETTINGS_BACKEND;
	if (!row_of(ns, cell, rank, row))
		return FZN_NODE_SETTINGS_BACKEND;
	/* THE NEW ONE FIRST: a stop between the two leaves both, which the next
	 * `fzn_node_settings_refile` settles. */
	if (!row_save(ns, row, rank, ns->now ? ns->now() : 0u, bytes, len)
	    || !other_ranks(ns, cell, rank, from, &s, bytes, len, 1, &newer))
		return FZN_NODE_SETTINGS_BACKEND;
	if (ns->kept)
		ns->kept(ns->kept_ctx, &s);
	return FZN_NODE_SETTINGS_OK;
}

fzn_node_settings_err_t fzn_node_settings_learn(const fzn_node_settings_t *ns,
                                                const uint8_t *bytes, size_t len,
                                                fzn_setting_rank_t rank)
{
	return learn_from(ns, bytes, len, rank, -1);
}

/* ONE ROW TO LOOK AT: its setting states a rank other than the one it is filed at, or root in
 * the setter's own host's cell, which it may be taken down from. Or to settle: the cell has a
 * row at a lower rank. */
struct refile_walk {
	const fzn_node_settings_t *ns;
	uint8_t (*rows)[FZN_PUBKEY_LEN];
	size_t n, cap;
	int out_of_room;
};

static int refile_walked(void *arg, const uint8_t row[FZN_PUBKEY_LEN])
{
	static uint8_t buf[ROW_MAX], other[ROW_MAX];
	struct refile_walk *w = arg;
	const fzn_node_settings_t *ns = w->ns;
	uint8_t cell[FZN_SUBJECT_LEN], at_rank[FZN_PUBKEY_LEN];
	fzn_setting_rank_t rank;
	fzn_setting_t s;
	uint64_t learned;
	size_t len = 0, at = 0, other_len;
	int r, look;

	if (!ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf), &len)
	    || !row_read(buf, len, &rank, &learned, &at)
	    || fzn_setting_open(buf + at, len - at, ns->verify, &s) != FZN_SETTING_OK || !fzn_setting_cell(&s, ns->hash, cell))
		return 1;
	look = s.rank >= 0 && (s.rank != (int)rank
	                       || (rank == FZN_SETTING_RANK_ROOT && s.scope == FZN_SCOPE_HOST
	                           && fzn_ct_memeq(s.about, s.setter, FZN_PUBKEY_LEN)));
	for (r = 0; r < (int)rank && !look; r++) {
		other_len = 0;
		look = row_of(ns, cell, (fzn_setting_rank_t)r, at_rank)
		       && ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, at_rank, other, sizeof(other), &other_len);
	}
	if (!look)
		return 1;
	if (w->n == w->cap) {
		const size_t want = w->cap ? w->cap * 2u : 16u;
		uint8_t (*grown)[FZN_PUBKEY_LEN] = realloc(w->rows, want * sizeof(*w->rows));

		if (!grown) {
			w->out_of_room = 1;
			return 0;
		}
		w->rows = grown;
		w->cap = want;
	}
	memcpy(w->rows[w->n++], row, FZN_PUBKEY_LEN);
	return 1;
}

fzn_node_settings_err_t fzn_node_settings_refile(const fzn_node_settings_t *ns, fzn_node_settings_rank_fn belongs, void *ctx,
                                                 size_t *moved)
{
	static uint8_t buf[ROW_MAX];
	struct refile_walk w;
	fzn_node_settings_err_t err = FZN_NODE_SETTINGS_OK;
	size_t i;

	if (moved)
		*moved = 0;
	if (!ready(ns) || !belongs || !ns->store->remove)
		return FZN_NODE_SETTINGS_MALFORMED;
	memset(&w, 0, sizeof(w));
	w.ns = ns;
	if (!fzn_persist_each(ns->store, FZN_PERSIST_SETTING, refile_walked, &w) || w.out_of_room) {
		free(w.rows);
		return FZN_NODE_SETTINGS_BACKEND;
	}
	for (i = 0; i < w.n && err == FZN_NODE_SETTINGS_OK; i++) {
		uint8_t cell[FZN_SUBJECT_LEN], act[FZN_SUBJECT_LEN];
		fzn_setting_rank_t rank, to;
		fzn_setting_t s;
		uint64_t learned;
		size_t len = 0, at = 0;
		int newer = 0;

		/* GONE since, with one settled before it. */
		if (!ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, w.rows[i], buf, sizeof(buf), &len)
		    || !row_read(buf, len, &rank, &learned, &at)
		    || fzn_setting_open(buf + at, len - at, ns->verify, &s) != FZN_SETTING_OK || !fzn_setting_cell(&s, ns->hash, cell)
		    || !ns->hash->hash(ns->hash->ctx, act, sizeof(act), buf + at, len - at))
			continue;
		to = belongs(ctx, &s, act, rank);
		if (to != rank && (unsigned)to < FZN_SETTING_RANKS) {
			/* THERE FIRST, so a stop between the two loses nothing; stale there, it is
			 * replaced already. */
			err = learn_from(ns, buf + at, len - at, to, (int)rank);
			if (err == FZN_NODE_SETTINGS_OK && moved)
				(*moved)++;
			err = err == FZN_NODE_SETTINGS_BACKEND
			                      || !ns->store->remove(ns->store->ctx, FZN_PERSIST_SETTING, w.rows[i])
			              ? FZN_NODE_SETTINGS_BACKEND
			              : FZN_NODE_SETTINGS_OK;
			continue;
		}
		if (!standing(ns, cell, rank, buf, &s, &len, &at))
			continue;
		if (!other_ranks(ns, cell, rank, -1, &s, buf + at, len, 0, &newer)
		    || (newer ? !ns->store->remove(ns->store->ctx, FZN_PERSIST_SETTING, w.rows[i])
		              : !other_ranks(ns, cell, rank, -1, &s, buf + at, len, 1, &newer)))
			err = FZN_NODE_SETTINGS_BACKEND;
	}
	free(w.rows);
	return err;
}

/* THE RANK IN FORCE for `cell`: the highest whose standing setting sets a
 * value, opened from `buf`; -1 when none does. */
static int in_force(const fzn_node_settings_t *ns, const uint8_t cell[FZN_SUBJECT_LEN],
                    uint8_t *buf, fzn_setting_t *s)
{
	int r;

	for (r = (int)FZN_SETTING_RANKS - 1; r >= 0; r--)
		if (standing(ns, cell, (fzn_setting_rank_t)r, buf, s, NULL, NULL) && s->set)
			return r;
	return -1;
}

int fzn_node_settings_get(const fzn_node_settings_t *ns, fzn_scope_t scope,
                          const uint8_t about[FZN_SUBJECT_LEN], const uint8_t *key,
                          size_t key_len, uint8_t *value, size_t *value_len,
                          fzn_setting_rank_t *rank)
{
	static uint8_t buf[ROW_MAX];
	uint8_t cell[FZN_SUBJECT_LEN];
	fzn_setting_t s;
	int r;

	if (!ready(ns) || !value || !value_len || !rank
	    || !fzn_setting_cell_of(scope, about, key, key_len, ns->hash, cell))
		return 0;
	r = in_force(ns, cell, buf, &s);
	if (r < 0)
		return 0;
	memcpy(value, s.value, s.value_len);
	*value_len = s.value_len;
	*rank = (fzn_setting_rank_t)r;
	return 1;
}

/* ONE ROW, walked: reported when it is its cell's highest live rank, so each
 * cell is reported once, from the row in force for it. */
struct each_walk {
	const fzn_node_settings_t *ns;
	fzn_node_settings_each_fn each;
	void *ctx;
};

static int each_walked(void *arg, const uint8_t row[FZN_PUBKEY_LEN])
{
	static uint8_t buf[ROW_MAX], top[ROW_MAX];
	struct each_walk *w = arg;
	const fzn_node_settings_t *ns = w->ns;
	uint8_t cell[FZN_SUBJECT_LEN], again[FZN_PUBKEY_LEN];
	fzn_setting_rank_t rank;
	fzn_setting_t s, t;
	uint64_t learned;
	size_t len = 0, at = 0;

	if (!ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf), &len)
	    || !row_read(buf, len, &rank, &learned, &at)
	    || fzn_setting_open(buf + at, len - at, ns->verify, &s) != FZN_SETTING_OK || !s.set
	    || !fzn_setting_cell(&s, ns->hash, cell) || !row_of(ns, cell, rank, again)
	    || memcmp(again, row, FZN_PUBKEY_LEN) != 0)
		return 1;
	if (in_force(ns, cell, top, &t) == (int)rank)
		w->each(w->ctx, &s, rank);
	return 1;
}

int fzn_node_settings_row_counts(const fzn_node_settings_t *ns, const uint8_t row[FZN_PUBKEY_LEN])
{
	static uint8_t buf[ROW_MAX], other[ROW_MAX];
	uint8_t cell[FZN_SUBJECT_LEN], again[FZN_PUBKEY_LEN];
	fzn_setting_rank_t rank;
	fzn_setting_t s, t;
	uint64_t learned;
	size_t len = 0, at = 0;
	int r;

	if (!ready(ns) || !row || !ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf), &len)
	    || !row_read(buf, len, &rank, &learned, &at) || fzn_setting_open(buf + at, len - at, ns->verify, &s) != FZN_SETTING_OK
	    || !fzn_setting_cell(&s, ns->hash, cell) || !row_of(ns, cell, rank, again) || memcmp(again, row, FZN_PUBKEY_LEN) != 0
	    || !standing(ns, cell, rank, other, &t, NULL, NULL))
		return 0;
	for (r = (int)rank + 1; r < (int)FZN_SETTING_RANKS; r++)
		if (standing(ns, cell, (fzn_setting_rank_t)r, other, &t, NULL, NULL))
			return 0;
	return 1;
}

static uint64_t settings_walks;

uint64_t fzn_node_settings_walks(void)
{
	return settings_walks;
}

/* EVERY ROW WALKED, sec 704: every cell of every host and contact, each
 * rank's -- past 1024 the walk once failed, and the routing manifest came
 * out empty with nothing said. */
fzn_node_settings_err_t fzn_node_settings_each(const fzn_node_settings_t *ns,
                                               fzn_node_settings_each_fn each, void *ctx)
{
	struct each_walk w;

	if (!ready(ns) || (!ns->store->list && !ns->store->each) || !each)
		return FZN_NODE_SETTINGS_MALFORMED;
	w.ns = ns;
	w.each = each;
	w.ctx = ctx;
	settings_walks++;
	return fzn_persist_each(ns->store, FZN_PERSIST_SETTING, each_walked, &w)
	       ? FZN_NODE_SETTINGS_OK
	       : FZN_NODE_SETTINGS_BACKEND;
}

fzn_node_settings_err_t fzn_node_settings_write(const fzn_node_settings_t *ns,
                                                fzn_scope_t scope,
                                                const uint8_t about[FZN_SUBJECT_LEN],
                                                const uint8_t *key, size_t key_len, int set,
                                                const uint8_t *value, size_t value_len)
{
	return fzn_node_settings_write_after(ns, scope, about, key, key_len, set, value, value_len, 0u);
}

fzn_node_settings_err_t fzn_node_settings_write_after(const fzn_node_settings_t *ns,
                                                      fzn_scope_t scope,
                                                      const uint8_t about[FZN_SUBJECT_LEN],
                                                      const uint8_t *key, size_t key_len, int set,
                                                      const uint8_t *value, size_t value_len,
                                                      uint64_t after)
{
	static uint8_t buf[ROW_MAX];
	uint8_t bytes[FZN_SETTING_MAX], cell[FZN_SUBJECT_LEN];
	fzn_setting_rank_t rank;
	uint64_t version = 0;
	size_t len = 0;
	int r;

	if (!ready(ns) || !ns->journal || !ns->id || !ns->id->sign || !ns->apply || !ns->now || !about
	    || !fzn_setting_cell_of(scope, about, key, key_len, ns->hash, cell))
		return FZN_NODE_SETTINGS_MALFORMED;
	/* JUDGED BEFORE IT IS WRITTEN, by what judges it where it is applied:
	 * a setting this node may not make is never in its stream. */
	if (fzn_node_apply_rank(ns->apply, ns->id->pubkey, scope, about, &rank) != 1)
		return FZN_NODE_SETTINGS_REFUSED;
	/* TWO PAST EVERY VERSION HELD FOR THE CELL, at any rank: the one between is that of a
	 * staged change's revert, signed as the change was (sec 873), and a host cut off since
	 * puts it in force at the deadline. A write after the change must win over that one too,
	 * the confirming one above all (sec 2214). AND NO LOWER THAN THE CLOCK, sec 549: a clear
	 * is forgotten here once the window has passed, and a write after that must still
	 * supersede it on a node that has not forgotten it yet. */
	if (after == UINT64_MAX)
		return FZN_NODE_SETTINGS_MALFORMED;
	version = ns->now();
	if (version <= after)
		version = after + 1u;
	for (r = 0; r < (int)FZN_SETTING_RANKS; r++) {
		fzn_setting_t s;

		if (standing(ns, cell, (fzn_setting_rank_t)r, buf, &s, NULL, NULL)
		    && s.version + 1u >= version)
			version = s.version + 2u;
	}
	if (version == 0u)
		version = 1u;
	/* THE RANK STATED, sec 728, as judged here: every node then files the
	 * setting where its writer did, once it can confirm the writer's
	 * standing. */
	if (fzn_setting_issue_ranked(ns->id->pubkey, ns->id->sign, scope, about, version, key,
	                             key_len, set, value, value_len, rank, bytes, &len)
	    != FZN_SETTING_OK)
		return FZN_NODE_SETTINGS_MALFORMED;
	/* THE RECORD IN MILLISECONDS, as every record is since sec 561; the
	 * clock here is seconds, as the version and the learning time are. */
	if (fzn_node_journal_append_object(ns->journal, ns->id->pubkey, ns->id->sign, bytes, len,
	                                   ns->now() * 1000u, NULL)
	    != FZN_NODE_JOURNAL_OK)
		return FZN_NODE_SETTINGS_JOURNAL;
	return fzn_node_settings_learn(ns, bytes, len, rank);
}

int fzn_node_settings_standing_of(const fzn_node_settings_t *ns, fzn_scope_t scope,
                                  const uint8_t about[FZN_SUBJECT_LEN], const uint8_t *key,
                                  size_t key_len, uint64_t *version,
                                  uint8_t setter[FZN_PUBKEY_LEN])
{
	static uint8_t buf[ROW_MAX];
	uint8_t cell[FZN_SUBJECT_LEN];
	fzn_setting_t s;

	if (!ready(ns) || !version || !setter
	    || !fzn_setting_cell_of(scope, about, key, key_len, ns->hash, cell)
	    || in_force(ns, cell, buf, &s) < 0)
		return 0;
	*version = s.version;
	memcpy(setter, s.setter, FZN_PUBKEY_LEN);
	return 1;
}

fzn_node_settings_err_t fzn_node_settings_write_staged(const fzn_node_settings_t *ns,
                                                       fzn_scope_t scope,
                                                       const uint8_t about[FZN_SUBJECT_LEN],
                                                       const uint8_t *key, size_t key_len,
                                                       const uint8_t *value, size_t value_len,
                                                       uint8_t *revert, size_t *revert_len)
{
	uint8_t prior[FZN_SETTING_VALUE_MAX], setter[FZN_PUBKEY_LEN];
	size_t prior_len = 0;
	fzn_setting_rank_t prior_rank, rank;
	uint64_t version = 0;
	int had;
	fzn_node_settings_err_t err;

	if (!revert || !revert_len || !ns || !ns->id || !ns->id->sign || !ns->apply)
		return FZN_NODE_SETTINGS_MALFORMED;
	/* THE VALUE BEFORE, what the revert restores. */
	had = fzn_node_settings_get(ns, scope, about, key, key_len, prior, &prior_len, &prior_rank);
	err = fzn_node_settings_write(ns, scope, about, key, key_len, 1, value, value_len);
	if (err != FZN_NODE_SETTINGS_OK)
		return err;
	/* THE VERSION IT WAS WRITTEN AT, read back: the write chose it. */
	if (!fzn_node_settings_standing_of(ns, scope, about, key, key_len, &version, setter)
	    || memcmp(setter, ns->id->pubkey, FZN_PUBKEY_LEN) != 0
	    || fzn_node_apply_rank(ns->apply, ns->id->pubkey, scope, about, &rank) != 1)
		return FZN_NODE_SETTINGS_BACKEND;
	/* A VALUE FROM A LOWER RANK shows through again by a clear at this one,
	 * rather than being copied up to it. */
	if (had && prior_rank != rank)
		had = 0;
	return fzn_setting_issue_ranked(ns->id->pubkey, ns->id->sign, scope, about, version + 1u, key,
	                                key_len, had ? 1 : 0, had ? prior : NULL,
	                                had ? prior_len : 0u, rank, revert, revert_len)
	               == FZN_SETTING_OK
	       ? FZN_NODE_SETTINGS_OK
	       : FZN_NODE_SETTINGS_MALFORMED;
}

int fzn_node_settings_rule_key(const fzn_hash_ops_t *hash, const char *text, size_t len,
                               uint8_t key[FZN_NODE_SETTINGS_RULE_KEY_LEN])
{
	uint8_t h[16];
	size_t i;

	if (!hash || !hash->hash || !text || !key
	    || !hash->hash(hash->ctx, h, sizeof(h), (const uint8_t *)text, len))
		return 0;
	memcpy(key, "retention/", 10u);
	for (i = 0; i < sizeof(h); i++) {
		fzn_hex_byte(h[i], (char *)key + 10u + (2u * i));
	}
	return 1;
}

/* THE CLEARS ONE WALK GATHERS to act on once it is over -- a walk may not
 * change the slot it walks -- and walks again while one comes back full. */
#define FORGET_BATCH 256u
struct forget_walk {
	const fzn_node_settings_t *ns;
	uint64_t older_than;
	uint8_t gone[FORGET_BATCH][FZN_PUBKEY_LEN], stamp[FORGET_BATCH][FZN_PUBKEY_LEN];
	size_t n_gone, n_stamp;
};

static int forget_walked(void *arg, const uint8_t row[FZN_PUBKEY_LEN])
{
	static uint8_t buf[ROW_MAX];
	struct forget_walk *w = arg;
	const fzn_node_settings_t *ns = w->ns;
	fzn_setting_rank_t rank;
	fzn_setting_t s;
	uint64_t learned;
	size_t len = 0, at = 0;

	if (!ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, row, buf, sizeof(buf), &len)
	    || !row_read(buf, len, &rank, &learned, &at)
	    || fzn_setting_open(buf + at, len - at, ns->verify, &s) != FZN_SETTING_OK || s.set)
		return 1;
	/* A CLEAR LEARNED AT A TIME NOT KNOWN starts its window now. */
	if (learned == 0u) {
		if (w->n_stamp < FORGET_BATCH)
			memcpy(w->stamp[w->n_stamp++], row, FZN_PUBKEY_LEN);
	} else if (learned < w->older_than && w->n_gone < FORGET_BATCH) {
		memcpy(w->gone[w->n_gone++], row, FZN_PUBKEY_LEN);
	}
	return w->n_gone < FORGET_BATCH || w->n_stamp < FORGET_BATCH;
}

fzn_node_settings_err_t fzn_node_settings_forget_clears(const fzn_node_settings_t *ns,
                                                        uint64_t older_than, size_t *forgot)
{
	static struct forget_walk w;
	static uint8_t buf[ROW_MAX];
	size_t i;
	int full;

	if (!forgot)
		return FZN_NODE_SETTINGS_MALFORMED;
	*forgot = 0;
	if (!ready(ns) || (!ns->store->list && !ns->store->each) || !ns->store->remove || !ns->now)
		return FZN_NODE_SETTINGS_MALFORMED;
	do {
		w.ns = ns;
		w.older_than = older_than;
		w.n_gone = w.n_stamp = 0;
		if (!fzn_persist_each(ns->store, FZN_PERSIST_SETTING, forget_walked, &w))
			return FZN_NODE_SETTINGS_BACKEND;
		full = w.n_gone == FORGET_BATCH || w.n_stamp == FORGET_BATCH;
		for (i = 0; i < w.n_stamp; i++) {
			fzn_setting_rank_t rank;
			uint64_t learned;
			size_t len = 0, at = 0;

			if (!ns->store->load(ns->store->ctx, FZN_PERSIST_SETTING, w.stamp[i], buf,
			                     sizeof(buf), &len)
			    || !row_read(buf, len, &rank, &learned, &at)
			    || !row_save(ns, w.stamp[i], rank, ns->now(), buf + at, len - at))
				return FZN_NODE_SETTINGS_BACKEND;
		}
		for (i = 0; i < w.n_gone; i++) {
			if (!ns->store->remove(ns->store->ctx, FZN_PERSIST_SETTING, w.gone[i]))
				return FZN_NODE_SETTINGS_BACKEND;
			(*forgot)++;
		}
	} while (full);
	return FZN_NODE_SETTINGS_OK;
}

/* A COUNT FROM 1 TO `max` in `value`, or 0: digits only, and no more of them
 * than `max` has, so nothing overflows on the way. */
static unsigned count_of(const uint8_t *value, size_t len, unsigned max)
{
	uint64_t n = 0;

	/* THE DECLARATIONS' PARSER, sec 686, so a write `set setting` takes
	 * is one this reads. */
	return fzn_schema_count(value, len, 1u, max, &n) ? (unsigned)n : 0u;
}

uint8_t fzn_node_settings_quorum(const fzn_node_settings_t *ns, uint8_t fallback)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;
	unsigned k;

	if (!ready(ns) || !ns->estate
	    || !fzn_node_settings_get(ns, FZN_SCOPE_ESTATE, ns->estate,
	                              (const uint8_t *)FZN_NODE_SETTINGS_K_KEY,
	                              sizeof(FZN_NODE_SETTINGS_K_KEY) - 1u, value, &len, &rank)
	    || rank != FZN_SETTING_RANK_ROOT)
		return fallback;
	k = count_of(value, len, 255u);
	return k ? (uint8_t)k : fallback;
}

int fzn_node_settings_k_setting(const fzn_node_settings_t *ns, uint8_t *out, size_t cap,
                                size_t *len)
{
	static uint8_t buf[ROW_MAX];
	uint8_t cell[FZN_SUBJECT_LEN];
	fzn_setting_t s;
	size_t obj_len = 0, head = 0;

	if (len)
		*len = 0;
	if (!ready(ns) || !ns->estate || !out || !len
	    || !fzn_setting_cell_of(FZN_SCOPE_ESTATE, ns->estate,
	                            (const uint8_t *)FZN_NODE_SETTINGS_K_KEY,
	                            sizeof(FZN_NODE_SETTINGS_K_KEY) - 1u, ns->hash, cell)
	    || !standing(ns, cell, FZN_SETTING_RANK_ROOT, buf, &s, &obj_len, &head)
	    || obj_len > cap)
		return 0;
	memcpy(out, buf + head, obj_len);
	*len = obj_len;
	return 1;
}

unsigned fzn_node_settings_window_days(const fzn_node_settings_t *ns)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;
	unsigned days;

	if (!ready(ns) || !ns->estate
	    || !fzn_node_settings_get(ns, FZN_SCOPE_ESTATE, ns->estate,
	                              (const uint8_t *)FZN_NODE_SETTINGS_WINDOW_KEY,
	                              sizeof(FZN_NODE_SETTINGS_WINDOW_KEY) - 1u, value, &len,
	                              &rank))
		return FZN_NODE_SETTINGS_WINDOW_DAYS;
	days = count_of(value, len, 36500u);
	return days ? days : FZN_NODE_SETTINGS_WINDOW_DAYS;
}

unsigned fzn_node_settings_replicas(const fzn_node_settings_t *ns)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;
	unsigned n;

	if (!ready(ns) || !ns->estate
	    || !fzn_node_settings_get(ns, FZN_SCOPE_ESTATE, ns->estate,
	                              (const uint8_t *)FZN_NODE_SETTINGS_REPLICAS_KEY,
	                              sizeof(FZN_NODE_SETTINGS_REPLICAS_KEY) - 1u, value, &len,
	                              &rank))
		return FZN_NODE_SETTINGS_REPLICAS;
	n = count_of(value, len, 16u);
	return n ? n : FZN_NODE_SETTINGS_REPLICAS;
}

void fzn_node_settings_erasure(const fzn_node_settings_t *ns, unsigned *k, unsigned *m)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0, plus;
	unsigned dk, dm;

	if (!k || !m)
		return;
	*k = FZN_NODE_SETTINGS_ERASURE_K;
	*m = FZN_NODE_SETTINGS_ERASURE_M;
	if (!ready(ns) || !ns->estate
	    || !fzn_node_settings_get(ns, FZN_SCOPE_ESTATE, ns->estate,
	                              (const uint8_t *)FZN_NODE_SETTINGS_ERASURE_KEY,
	                              sizeof(FZN_NODE_SETTINGS_ERASURE_KEY) - 1u, value, &len,
	                              &rank))
		return;
	for (plus = 0; plus < len && value[plus] != '+'; plus++)
		;
	if (plus == len)
		return;
	dk = count_of(value, plus, 31u);
	dm = count_of(value + plus + 1u, len - plus - 1u, 31u);
	if (dk && dm && dk + dm <= 32u) {
		*k = dk;
		*m = dm;
	}
}

uint32_t fzn_node_settings_gone_s(const fzn_node_settings_t *ns)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;
	uint64_t seconds = 0;

	if (!ready(ns) || !ns->estate
	    || !fzn_node_settings_get(ns, FZN_SCOPE_ESTATE, ns->estate,
	                              (const uint8_t *)FZN_NODE_SETTINGS_GONE_KEY,
	                              sizeof(FZN_NODE_SETTINGS_GONE_KEY) - 1u, value, &len, &rank)
	    || !fzn_schema_duration(value, len, 1u, 315360000u, &seconds))
		return FZN_NODE_SETTINGS_GONE_S;
	/* AT MOST TEN YEARS, in whichever unit: 3650 days is 315,360,000 s. */
	return (uint32_t)seconds;
}

int fzn_node_settings_via(const fzn_node_settings_t *ns, const uint8_t about[FZN_SUBJECT_LEN],
                          char host[FZN_NODE_SETTINGS_HOST_MAX + 1u], uint16_t *port)
{
	char via[sizeof(FZN_NODE_SETTINGS_VIA_PREFIX) + 2u * FZN_NODE_SETTINGS_VIA_BYTES];
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0, i;

	if (!ready(ns) || !about || !host || !port || !ns->id || memcmp(about, ns->id->pubkey, FZN_SUBJECT_LEN) == 0)
		return 0;
	memcpy(via, FZN_NODE_SETTINGS_VIA_PREFIX, sizeof(FZN_NODE_SETTINGS_VIA_PREFIX) - 1u);
	for (i = 0; i < FZN_NODE_SETTINGS_VIA_BYTES; i++)
		(void)snprintf(via + sizeof(FZN_NODE_SETTINGS_VIA_PREFIX) - 1u + 2u * i, 3u, "%02x", about[i]);
	return fzn_node_settings_get(ns, FZN_SCOPE_HOST, ns->id->pubkey, (const uint8_t *)via, sizeof(via) - 1u, value, &len, &rank)
	       && fzn_schema_address(value, len, host, FZN_NODE_SETTINGS_HOST_MAX + 1u, port);
}

int fzn_node_settings_address(const fzn_node_settings_t *ns, const uint8_t about[FZN_SUBJECT_LEN],
                              char host[FZN_NODE_SETTINGS_HOST_MAX + 1u], uint16_t *port)
{
	uint8_t value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;


	if (!ready(ns) || !about || !host || !port)
		return 0;
	if (fzn_node_settings_via(ns, about, host, port))
		return 1;
	if (!fzn_node_settings_get(ns, FZN_SCOPE_HOST, about, (const uint8_t *)FZN_NODE_SETTINGS_ADDRESS_KEY,
	                           sizeof(FZN_NODE_SETTINGS_ADDRESS_KEY) - 1u, value, &len, &rank))
		return 0;
	return fzn_schema_address(value, len, host, FZN_NODE_SETTINGS_HOST_MAX + 1u, port);
}

fzn_node_settings_err_t fzn_node_settings_take_rules(const fzn_node_settings_t *ns,
                                                     const uint8_t about[FZN_SUBJECT_LEN],
                                                     size_t *moved)
{
	static fzn_retain_rule_t held[FZN_LOG_RULES_MAX];
	size_t n = 0, i;

	if (!moved)
		return FZN_NODE_SETTINGS_MALFORMED;
	*moved = 0;
	if (!ready(ns) || !about)
		return FZN_NODE_SETTINGS_MALFORMED;
	if (fzn_log_rules_list(ns->store, held, FZN_LOG_RULES_MAX, &n) != FZN_LOG_RULES_OK)
		return FZN_NODE_SETTINGS_BACKEND;
	for (i = 0; i < n; i++) {
		char text[FZN_RETAIN_TEXT_MAX];
		uint8_t key[FZN_NODE_SETTINGS_RULE_KEY_LEN];
		size_t len = 0;

		/* WRITTEN, THEN TAKEN OUT: a crash between leaves the rule in both,
		 * which the next start finishes. */
		if (fzn_retain_text(&held[i], text, sizeof(text), &len) != FZN_RETAIN_OK
		    || len > FZN_SETTING_VALUE_MAX
		    || !fzn_node_settings_rule_key(ns->hash, text, len, key)
		    || fzn_node_settings_write(ns, FZN_SCOPE_HOST, about, key, sizeof(key), 1,
		                               (const uint8_t *)text, len)
		               != FZN_NODE_SETTINGS_OK)
			continue;
		if (fzn_log_rules_remove(ns->store, ns->hash, &held[i]) != FZN_LOG_RULES_OK)
			return FZN_NODE_SETTINGS_BACKEND;
		(*moved)++;
	}
	return FZN_NODE_SETTINGS_OK;
}

/* ---- the verbs ------------------------------------------------------------ */

static size_t answer(char *reply, size_t cap, fzn_reply_t kind, const char *detail, size_t len)
{
	size_t out = 0;

	if (fzn_reply_compose((uint8_t *)reply, cap, &out, kind, (const uint8_t *)detail, len)
	    != FZN_COMPOSE_OK)
		return 0;
	return out;
}

static size_t say(char *reply, size_t cap, fzn_reply_t kind, const char *detail)
{
	return answer(reply, cap, kind, detail, detail ? strlen(detail) : 0u);
}

static size_t refuse(char *reply, size_t cap, fzn_node_settings_err_t err)
{
	return say(reply, cap,
	           err == FZN_NODE_SETTINGS_MALFORMED ? FZN_REPLY_MALFORMED
	           : err == FZN_NODE_SETTINGS_REFUSED ? FZN_REPLY_DENIED
	                                              : FZN_REPLY_ERROR,
	           fzn_node_settings_err_str(err));
}

static int is_word(const uint8_t *w, size_t w_len, const char *s)
{
	return w_len == strlen(s) && memcmp(w, s, w_len) == 0;
}

static int nibble(uint8_t c)
{
	/* EITHER CASE, as a %XX escape is read anywhere (sec 654): a value
	 * written by another escaper is not refused for its case. */
	return fzn_hex_digit(c);
}

static int parse_hex(const uint8_t *w, size_t w_len, uint8_t *out, size_t n)
{
	size_t i;

	if (w_len != n * 2u)
		return 0;
	for (i = 0; i < n; i++) {
		int hi = nibble(w[i * 2u]), lo = nibble(w[(i * 2u) + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 1;
}

/* SCOPE: `estate`, `host` or `host=KEYHEX`, into the scope and what it is
 * about. */
static int scope_of(const fzn_node_settings_t *ns, const uint8_t *w, size_t w_len,
                    fzn_scope_t *scope, uint8_t about[FZN_SUBJECT_LEN])
{
	if (is_word(w, w_len, "estate") && ns->estate) {
		*scope = FZN_SCOPE_ESTATE;
		memcpy(about, ns->estate, FZN_SUBJECT_LEN);
		return 1;
	}
	if (is_word(w, w_len, "host") && ns->id) {
		*scope = FZN_SCOPE_HOST;
		memcpy(about, ns->id->pubkey, FZN_SUBJECT_LEN);
		return 1;
	}
	if (w_len == 5u + 2u * FZN_SUBJECT_LEN && memcmp(w, "host=", 5u) == 0) {
		*scope = FZN_SCOPE_HOST;
		return parse_hex(w + 5u, w_len - 5u, about, FZN_SUBJECT_LEN);
	}
	/* A GROUP OF HOSTS, sec 868, by its name. */
	if (w_len > 6u && memcmp(w, "group=", 6u) == 0) {
		*scope = FZN_SCOPE_GROUP;
		return fzn_scope_group_id(w + 6, w_len - 6u, about);
	}
	return 0;
}

int fzn_node_settings_scope_of(const fzn_node_settings_t *ns, const uint8_t *w, size_t w_len,
                               fzn_scope_t *scope, uint8_t about[FZN_SUBJECT_LEN])
{
	return ns && w && scope && about && scope_of(ns, w, w_len, scope, about);
}

int fzn_node_settings_here(const fzn_node_settings_t *ns, const uint8_t *key, size_t key_len,
                           uint8_t *value, size_t *value_len, fzn_setting_rank_t *rank,
                           fzn_scope_t *scope, uint8_t about[FZN_SUBJECT_LEN])
{
	static const char MEMBER[] = "group/member";
	uint8_t groups[FZN_SETTING_VALUE_MAX];
	size_t groups_len = 0, at = 0;
	fzn_setting_rank_t member_rank;

	if (!ns || !key || !value || !value_len || !rank || !scope || !about || !ns->id)
		return 0;
	if (fzn_node_settings_get(ns, FZN_SCOPE_HOST, ns->id->pubkey, key, key_len, value,
	                          value_len, rank)) {
		*scope = FZN_SCOPE_HOST;
		memcpy(about, ns->id->pubkey, FZN_SUBJECT_LEN);
		/* SEALED TO THIS HOST, sec 874: opened, or refused whole. */
		if (*value_len >= FZN_NODE_SETTINGS_SEALED_LEN
		    && memcmp(value, FZN_NODE_SETTINGS_SEALED, FZN_NODE_SETTINGS_SEALED_LEN) == 0) {
			uint8_t plain[FZN_SETTING_VALUE_MAX];
			size_t n = ns->unseal ? ns->unseal(ns->unseal_ctx, value, *value_len, plain,
			                                   sizeof(plain))
			                      : 0u;

			if (!n)
				return -1;
			memcpy(value, plain, n);
			*value_len = n;
		}
		return 1;
	}
	/* EACH GROUP THIS HOST IS IN, in the order the host lists them. */
	if (fzn_node_settings_get(ns, FZN_SCOPE_HOST, ns->id->pubkey, (const uint8_t *)MEMBER,
	                          sizeof(MEMBER) - 1u, groups, &groups_len, &member_rank))
		while (at < groups_len) {
			size_t start = at;

			while (at < groups_len && groups[at] != ' ')
				at++;
			if (fzn_scope_group_id(groups + start, at - start, about)
			    && fzn_node_settings_get(ns, FZN_SCOPE_GROUP, about, key, key_len, value,
			                             value_len, rank)) {
				*scope = FZN_SCOPE_GROUP;
				return 1;
			}
			if (at < groups_len)
				at++;
		}
	if (ns->estate
	    && fzn_node_settings_get(ns, FZN_SCOPE_ESTATE, ns->estate, key, key_len, value,
	                             value_len, rank)) {
		*scope = FZN_SCOPE_ESTATE;
		memcpy(about, ns->estate, FZN_SUBJECT_LEN);
		return 1;
	}
	return 0;
}

/* `n` bytes with %XX undone into `out` (at most `cap`). */
static int unescape(const uint8_t *in, size_t n, uint8_t *out, size_t cap, size_t *len)
{
	return fzn_unescape(in, n, out, cap, len); /* sec 668 */
}

/* `n` bytes escaped, as notes' listing does: a byte below 0x21, `%` and `,`
 * as %XX. How many bytes were written into `out`, at most `cap`; 0 and
 * nothing promised when it did not all fit. */
static size_t escape(const uint8_t *b, size_t n, char *out, size_t cap, int *whole)
{
	size_t w = 0;

	*whole = fzn_escape(b, n, out, cap, &w) == n; /* local/escape.h, sec 668 */
	return w;
}

static const char *const RANKS[FZN_SETTING_RANKS] = { "host", "admin", "root" };

/* A WRITE BY THIS NODE'S USER, and told, sec 895: what this host saw before its
 * word replaces it, for a person's write to what the estate shares may have been
 * made apart. `set setting`'s, now or once its window has passed (sec 1034). */
static fzn_node_settings_err_t write_told(const fzn_node_settings_t *ns, fzn_scope_t scope,
                                          const uint8_t *about, const uint8_t *key,
                                          size_t key_len, int set, const uint8_t *value,
                                          size_t value_len)
{
	uint8_t seen_by[FZN_PUBKEY_LEN];
	uint64_t seen = 0;
	fzn_node_settings_err_t err;
	int had;

	had = scope == FZN_SCOPE_ESTATE && ns->decided
	      && fzn_node_settings_standing_of(ns, scope, about, key, key_len, &seen, seen_by);
	err = fzn_node_settings_write(ns, scope, about, key, key_len, set, value, value_len);
	if (err == FZN_NODE_SETTINGS_OK && scope == FZN_SCOPE_ESTATE && ns->decided)
		ns->decided(ns->decided_ctx, key, key_len, set ? value : NULL, set ? value_len : 0u,
		            had ? seen : 0u, had ? seen_by : NULL);
	return err;
}

fzn_node_settings_err_t fzn_node_settings_write_now(const fzn_node_settings_t *ns,
                                                    fzn_scope_t scope,
                                                    const uint8_t about[FZN_SUBJECT_LEN],
                                                    const uint8_t *key, size_t key_len, int set,
                                                    const uint8_t *value, size_t value_len)
{
	if (!ns || !about || !key || (set && !value))
		return FZN_NODE_SETTINGS_MALFORMED;
	return write_told(ns, scope, about, key, key_len, set, value, value_len);
}

/* A HELD WRITE'S NAME in the rate gate, sec 1034: `setting/`, the scope's digit,
 * `/`, the subject in hex, `/`, the key -- one name per cell, so two cells never
 * stand for each other. Its length, or 0. */
#define HELD_PREFIX "setting/"
static size_t held_key(fzn_scope_t scope, const uint8_t *about, const uint8_t *key, size_t key_len,
                       uint8_t out[FZN_RATE_KEY_MAX])
{
	size_t n = sizeof(HELD_PREFIX) - 1u, i;

	if (n + 2u + 2u * FZN_SUBJECT_LEN + 1u + key_len > FZN_RATE_KEY_MAX)
		return 0;
	memcpy(out, HELD_PREFIX, n);
	out[n++] = (uint8_t)('0' + (int)scope);
	out[n++] = '/';
	for (i = 0; i < FZN_SUBJECT_LEN; i++) {
		fzn_hex_byte(about[i], (char *)out + n);
		n += 2u;
	}
	out[n++] = '/';
	memcpy(out + n, key, key_len);
	return n + key_len;
}

static int unhex_byte(uint8_t c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* A HELD WRITE'S FIRST BYTE: 0 a clear, 1 a set, HELD_FOLLOWS a clear taken
 * as the profile's value (sec 2117). */
#define HELD_FOLLOWS 2u

/* A HELD WRITE, its window passed: written as `set setting` would have. */
static void write_due(void *ctx, const uint8_t *rkey, size_t rkey_len, const uint8_t *rvalue,
                      size_t rvalue_len, unsigned long held)
{
	const fzn_node_settings_t *ns = ctx;
	const size_t at = sizeof(HELD_PREFIX) - 1u;
	uint8_t about[FZN_SUBJECT_LEN];
	size_t i;

	fzn_node_settings_err_t err;

	(void)held;
	if (rkey_len <= at + 2u + 2u * FZN_SUBJECT_LEN + 1u || !rvalue_len
	    || memcmp(rkey, HELD_PREFIX, at) != 0)
		return;
	for (i = 0; i < FZN_SUBJECT_LEN; i++) {
		int hi = unhex_byte(rkey[at + 2u + 2u * i]), lo = unhex_byte(rkey[at + 3u + 2u * i]);

		if (hi < 0 || lo < 0)
			return;
		about[i] = (uint8_t)(hi * 16 + lo);
	}
	err = write_told(ns, (fzn_scope_t)(rkey[at] - '0'), about, rkey + at + 3u + 2u * FZN_SUBJECT_LEN,
	                 rkey_len - (at + 3u + 2u * FZN_SUBJECT_LEN), rvalue[0] != 0u, rvalue + 1,
	                 rvalue_len - 1u);
	/* A CLEAR THAT FOLLOWED THE PROFILE, held: the profile's once written. */
	if (err == FZN_NODE_SETTINGS_OK && rvalue[0] == HELD_FOLLOWS && ns->followed)
		ns->followed(ns->follows_ctx, rkey + at + 3u + 2u * FZN_SUBJECT_LEN,
		             rkey_len - (at + 3u + 2u * FZN_SUBJECT_LEN), rvalue + 1, rvalue_len - 1u);
}

size_t fzn_node_settings_due(const fzn_node_settings_t *ns, uint64_t now_ms)
{
	if (!ns || !ns->rate)
		return 0;
	return fzn_rate_due(ns->rate, now_ms, (const uint8_t *)HELD_PREFIX, sizeof(HELD_PREFIX) - 1u,
	                    write_due, (void *)ns);
}

size_t fzn_node_settings_flush(const fzn_node_settings_t *ns, uint64_t now_ms)
{
	if (!ns || !ns->rate)
		return 0;
	return fzn_rate_flush(ns->rate, now_ms, (const uint8_t *)HELD_PREFIX, sizeof(HELD_PREFIX) - 1u, write_due, (void *)ns);
}

static size_t set_setting(const fzn_node_settings_t *ns, int set, const uint8_t *at, size_t left,
                          char *reply, size_t cap)
{
	static const char USAGE[] = "set setting SCOPE KEY VALUE, or remove setting SCOPE KEY";
	uint8_t about[FZN_SUBJECT_LEN], value[FZN_SETTING_VALUE_MAX];
	const uint8_t *w, *key;
	size_t w_len, key_len, value_len = 0;
	fzn_scope_t scope;
	fzn_node_settings_err_t err;
	int own, follows = 0;

	if (!fzn_next_word(&at, &left, &w, &w_len) || !scope_of(ns, w, w_len, &scope, about)
	    || !fzn_next_word(&at, &left, &key, &key_len) || !fzn_setting_key_ok(key, key_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	while (left && *at == ' ') {
		at++;
		left--;
	}
	if (set ? (!left || !unescape(at, left, value, sizeof(value), &value_len)) : left != 0u)
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	/* A DECLARED KEY'S VALUE, sec 686, checked by the parser its reader
	 * uses, and where it may stand: what a reader would ignore is refused
	 * here rather than journaled. An undeclared key is written as before,
	 * and a clear is never refused. */
	if (set) {
		const fzn_schema_entry_t *e = fzn_node_schema_find(ns->schema, key, key_len);
		const char *why = NULL;
		char detail[160];

		/* A GROUP STANDS WHERE THE ESTATE MAY, sec 868: less than the
		 * estate, a zone's own value for an estate's key. */
		if (e && !(e->scopes & (scope == FZN_SCOPE_HOST ? FZN_SCHEMA_HOST : FZN_SCHEMA_ESTATE))) {
			(void)snprintf(detail, sizeof(detail), "%.*s is %s setting", (int)key_len,
			               (const char *)key, e->scopes & FZN_SCHEMA_ESTATE ? "an estate" : "a host");
			return say(reply, cap, FZN_REPLY_MALFORMED, detail);
		}
		if (e && (why = fzn_schema_check(e, value, value_len)) != NULL) {
			(void)snprintf(detail, sizeof(detail), "%.*s: %s", (int)key_len, (const char *)key, why);
			return say(reply, cap, FZN_REPLY_MALFORMED, detail);
		}
	}
	/* THIS HOST'S PROFILE, sec 908: on its own cell, by its rank. */
	own = scope == FZN_SCOPE_HOST && ns->id && memcmp(about, ns->id->pubkey, FZN_PUBKEY_LEN) == 0;
	if (own && ns->may_set) {
		fzn_setting_rank_t rank = FZN_SETTING_RANK_HOST;

		(void)fzn_node_apply_rank(ns->apply, ns->id->pubkey, scope, about, &rank);
		if (!ns->may_set(ns->may_set_ctx, key, key_len, rank))
			return say(reply, cap, FZN_REPLY_DENIED,
			           "this host's profile keeps that setting from this rank");
	}
	/* FOLLOWING THE DEFAULT, sec 2117: a clear of a key the profile gives a
	 * value is that value, the profile's again. Left a clear, the cell read
	 * as the setting's unset value -- `off` where the product said `on` --
	 * and the next revision filled it with the product's, so a person who
	 * had turned something off found it on after an update. */
	if (!set && own && ns->follows && ns->follows(ns->follows_ctx, key, key_len, value, sizeof(value),
	                                                &value_len)) {
		set = 1;
		follows = 1;
	}
	/* HELD TO ITS WINDOW, sec 1034, where a rate gate is set. */
	if (ns->rate && ns->now_ms) {
		uint8_t rkey[FZN_RATE_KEY_MAX], rvalue[FZN_RATE_VALUE_MAX];
		size_t rkey_len = held_key(scope, about, key, key_len, rkey);
		int first = 0;
		/* ITS OWN WINDOW, where its entry declares one, sec 1042. */
		const fzn_schema_entry_t *we = fzn_node_schema_find(ns->schema, key, key_len);
		uint64_t every = we && we->every_ms ? we->every_ms : FZN_NODE_SETTINGS_EVERY_MS;

		rvalue[0] = follows ? HELD_FOLLOWS : set ? 1u : 0u;
		if (rkey_len && value_len < sizeof(rvalue)) {
			memcpy(rvalue + 1, value, value_len);
			if (fzn_rate_offer(ns->rate, rkey, rkey_len, rvalue, 1u + value_len,
			                   every, ns->now_ms(), &first)
			    == FZN_RATE_HELD) {
				if (first && ns->held)
					ns->held(key, key_len);
				return say(reply, cap, FZN_REPLY_OK, "held");
			}
		}
	}
	err = write_told(ns, scope, about, key, key_len, set, value, value_len);
	if (err != FZN_NODE_SETTINGS_OK)
		return refuse(reply, cap, err);
	if (follows && ns->followed)
		ns->followed(ns->follows_ctx, key, key_len, value, value_len);
	return say(reply, cap, FZN_REPLY_OK, NULL);
}

/* `get setting here KEY`, sec 868: the value in force on this host and
 * where it stood -- `ok host RANK VALUE`, `ok group=NAME RANK VALUE` or
 * `ok estate RANK VALUE`, or `ok absent`. */
static size_t get_here(const fzn_node_settings_t *ns, const uint8_t *key, size_t key_len,
                       char *reply, size_t cap)
{
	uint8_t about[FZN_SUBJECT_LEN], value[FZN_SETTING_VALUE_MAX];
	char detail[64u + 3u * FZN_SETTING_VALUE_MAX], name[FZN_SCOPE_GROUP_NAME_MAX + 1u];
	size_t value_len = 0, n;
	fzn_setting_rank_t rank;
	fzn_scope_t scope;
	int whole = 0, k, here;

	if (ns->withheld && ns->withheld(key, key_len))
		return say(reply, cap, FZN_REPLY_DENIED, "a login's secret is never shown");
	here = fzn_node_settings_here(ns, key, key_len, value, &value_len, &rank, &scope, about);
	if (here < 0)
		return say(reply, cap, FZN_REPLY_ERROR, "the value is sealed to a key this host lacks");
	if (!here)
		return say(reply, cap, FZN_REPLY_OK, "absent");
	if (scope == FZN_SCOPE_GROUP) {
		if (!fzn_scope_group_name(about, name))
			return 0;
		k = snprintf(detail, sizeof(detail), "group=%s %s ", name, RANKS[rank]);
	} else {
		k = snprintf(detail, sizeof(detail), "%s %s ", fzn_scope_name(scope), RANKS[rank]);
	}
	if (k < 0)
		return 0;
	n = (size_t)k + escape(value, value_len, detail + k, sizeof(detail) - (size_t)k, &whole);
	if (!whole)
		return 0;
	return answer(reply, cap, FZN_REPLY_OK, detail, n);
}

static size_t get_setting(const fzn_node_settings_t *ns, const uint8_t *at, size_t left,
                          char *reply, size_t cap)
{
	static const char USAGE[] = "get setting SCOPE KEY, or get setting here KEY";
	uint8_t about[FZN_SUBJECT_LEN], value[FZN_SETTING_VALUE_MAX];
	char detail[8u + 3u * FZN_SETTING_VALUE_MAX];
	const uint8_t *w = NULL, *key;
	size_t w_len = 0, key_len, value_len = 0, n;
	fzn_setting_rank_t rank;
	fzn_scope_t scope;
	int whole = 0, k;

	if (fzn_next_word(&at, &left, &w, &w_len) && is_word(w, w_len, "here")) {
		if (!fzn_next_word(&at, &left, &key, &key_len) || !fzn_setting_key_ok(key, key_len) || left)
			return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
		return get_here(ns, key, key_len, reply, cap);
	}
	if (!w || !scope_of(ns, w, w_len, &scope, about)
	    || !fzn_next_word(&at, &left, &key, &key_len) || !fzn_setting_key_ok(key, key_len) || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	if (!fzn_node_settings_get(ns, scope, about, key, key_len, value, &value_len, &rank))
		return say(reply, cap, FZN_REPLY_OK, "absent");
	k = snprintf(detail, sizeof(detail), "%s ", RANKS[rank]);
	if (k < 0)
		return 0;
	n = (size_t)k + escape(value, value_len, detail + k, sizeof(detail) - (size_t)k, &whole);
	if (!whole)
		return 0;
	return answer(reply, cap, FZN_REPLY_OK, detail, n);
}

/* `get setting-by KEY`, sec 2197: `ok AT KEYHEX OWN WHEN`, whose word the value in force here is:
 * AT `host`, or `above` for a group's or the estate's; OWN 1 where this host wrote it; WHEN its
 * version, which is the second it was set in or later. `ok default` where nobody set any. A value
 * is a person's own words or a device's: which device, only this says. */
static size_t get_by(const fzn_node_settings_t *ns, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	uint8_t about[FZN_SUBJECT_LEN], value[FZN_SETTING_VALUE_MAX], setter[FZN_PUBKEY_LEN];
	char detail[8u + 2u * FZN_PUBKEY_LEN + 32u];
	const uint8_t *key;
	fzn_setting_rank_t rank;
	fzn_scope_t scope;
	uint64_t version = 0;
	size_t key_len, value_len = 0, n, i;
	int k;

	if (!fzn_next_word(&at, &left, &key, &key_len) || !fzn_setting_key_ok(key, key_len) || left)
		return say(reply, cap, FZN_REPLY_MALFORMED, "get setting-by KEY");
	/* A SEALED VALUE THIS HOST CANNOT OPEN is set all the same: whose word it is, is no secret. */
	if (!fzn_node_settings_here(ns, key, key_len, value, &value_len, &rank, &scope, about)
	    || !fzn_node_settings_standing_of(ns, scope, about, key, key_len, &version, setter))
		return say(reply, cap, FZN_REPLY_OK, "default");
	n = (size_t)snprintf(detail, sizeof(detail), "%s ", scope == FZN_SCOPE_HOST ? "host" : "above");
	for (i = 0; i < FZN_PUBKEY_LEN; i++, n += 2u)
		fzn_hex_byte(setter[i], detail + n);
	k = snprintf(detail + n, sizeof(detail) - n, " %d %llu",
	             ns->id && memcmp(setter, ns->id->pubkey, FZN_PUBKEY_LEN) == 0, (unsigned long long)version);
	return k < 0 ? 0u : answer(reply, cap, FZN_REPLY_OK, detail, n + (size_t)k);
}

/* THE LISTING'S WALK: every value in force, the ones past `from` written. */
struct listing {
	size_t from, seen, shown, used, limit;
	int more;
	char *items;
	size_t cap;
};

static void list_one(void *ctx, const fzn_setting_t *s, fzn_setting_rank_t rank)
{
	struct listing *l = (struct listing *)ctx;
	char item[8u + 2u * FZN_SUBJECT_LEN + FZN_SETTING_KEY_MAX + 48u + 3u * FZN_SETTING_VALUE_MAX];
	size_t n, i;
	int k, whole = 0;

	if (l->more || l->seen++ < l->from)
		return;
	k = snprintf(item, sizeof(item), " %s,", fzn_scope_name(s->scope));
	if (k < 0)
		return;
	n = (size_t)k;
	for (i = 0; i < FZN_SUBJECT_LEN; i++) {
		fzn_hex_byte(s->about[i], item + n);
		n += 2u;
	}
	item[n++] = ',';
	memcpy(item + n, s->key, s->key_len);
	n += s->key_len;
	k = snprintf(item + n, sizeof(item) - n, ",%s,%llu,", RANKS[rank],
	             (unsigned long long)s->version);
	if (k < 0)
		return;
	n += (size_t)k;
	n += escape(s->value, s->value_len, item + n, sizeof(item) - n, &whole);
	/* A VALUE GOES IN WHOLE OR NOT AT ALL: the page ends where the next
	 * does not fit, and the caller asks from FROM + SHOWN. */
	if (!whole || l->used + n > l->limit) {
		l->more = 1;
		return;
	}
	memcpy(l->items + l->used, item, n);
	l->used += n;
	l->shown++;
}

static size_t list_settings(const fzn_node_settings_t *ns, const uint8_t *at, size_t left,
                            char *reply, size_t cap)
{
	static char items[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	const uint8_t *w;
	size_t w_len, i;
	struct listing l;
	fzn_node_settings_err_t err;
	int k;

	memset(&l, 0, sizeof(l));
	if (fzn_next_word(&at, &left, &w, &w_len)) {
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || l.from > ((size_t)1 << 30))
				return say(reply, cap, FZN_REPLY_MALFORMED, "list setting [FROM]");
			l.from = (l.from * 10u) + (size_t)(w[i] - '0');
		}
	}
	l.items = items;
	l.cap = sizeof(items);
	/* ROOM FOR THE HEAD, `FROM SHOWN MORE`, beside the items. */
	l.limit = fzn_reply_ok_room(cap) > 24u ? fzn_reply_ok_room(cap) - 24u : 0u;
	if (l.limit > sizeof(items))
		l.limit = sizeof(items);
	err = fzn_node_settings_each(ns, list_one, &l);
	if (err != FZN_NODE_SETTINGS_OK)
		return refuse(reply, cap, err);
	k = snprintf(detail, sizeof(detail), "%zu %zu %d", l.from, l.shown, l.more);
	if (k < 0 || (size_t)k + l.used > sizeof(detail))
		return 0;
	memcpy(detail + k, items, l.used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + l.used);
}

/* ---- where an estate setting stands among the user's devices, sec 811 -- */

struct carried_find {
	const uint8_t *estate, *key;
	size_t key_len;
	int found;
	uint64_t version;
	uint8_t setter[FZN_PUBKEY_LEN];
};

static void carried_one(void *ctx, const fzn_setting_t *s, fzn_setting_rank_t rank)
{
	struct carried_find *f = (struct carried_find *)ctx;

	(void)rank;
	if (f->found || s->scope != FZN_SCOPE_ESTATE
	    || memcmp(s->about, f->estate, FZN_SUBJECT_LEN) != 0 || s->key_len != f->key_len
	    || memcmp(s->key, f->key, f->key_len) != 0)
		return;
	f->found = 1;
	f->version = s->version;
	memcpy(f->setter, s->setter, FZN_PUBKEY_LEN);
}

int fzn_node_settings_carried(const fzn_node_settings_t *ns, const uint8_t *key, size_t key_len,
                              uint64_t *version, uint8_t setter[FZN_PUBKEY_LEN], uint64_t *seq,
                              uint64_t *floor)
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	struct carried_find f;
	uint64_t q;

	if (!ready(ns) || !ns->estate || !key || !version || !setter || !seq || !floor)
		return 0;
	*version = *seq = *floor = 0;
	memset(&f, 0, sizeof(f));
	f.estate = ns->estate;
	f.key = key;
	f.key_len = key_len;
	if (fzn_node_settings_each(ns, carried_one, &f) != FZN_NODE_SETTINGS_OK || !f.found)
		return 0;
	*version = f.version;
	memcpy(setter, f.setter, FZN_PUBKEY_LEN);
	if (!ns->journal)
		return 1;
	/* THE RECORD THAT CARRIED IT, looked for back from the stream's head
	 * while the store holds each one: a setting older than the journal's
	 * window (sec 535) has left it, and the lowest one held is then what
	 * a device's position is judged against. */
	for (q = fzn_node_journal_received(ns->journal, f.setter, FZN_NODE_JOURNAL_STREAM); q; q--) {
		fzn_record_t rec;
		fzn_setting_t t;

		if (fzn_node_journal_read(ns->journal, f.setter, FZN_NODE_JOURNAL_STREAM, q, buf, sizeof(buf), &rec)
		    != FZN_RECORD_STORE_OK)
			break;
		*floor = q;
		if (fzn_record_kind(rec) != (uint32_t)FZN_OBJECT_SETTING
		    || fzn_setting_open(fzn_record_body(rec), fzn_record_body_len(rec), ns->verify, &t)
		               != FZN_SETTING_OK
		    || t.scope != FZN_SCOPE_ESTATE || t.version != f.version
		    || memcmp(t.about, f.estate, FZN_SUBJECT_LEN) != 0 || t.key_len != key_len
		    || memcmp(t.key, key, key_len) != 0)
			continue;
		*seq = q;
		*floor = 0;
		break;
	}
	return 1;
}

/* `list setting-holders KEY [FROM]`: the version in force here, then each
 * of the user's other devices with the version it is known to hold -- the
 * one in force when its position on the setter's estate stream covers the
 * record that carried it, else 0 -- and when this node last heard its
 * position. A device never heard reads 0, so it shows as behind; and so
 * does one whose last digest came before the setter first set anything of
 * the estate's, whose position on that stream was not kept (sec 2093),
 * until it next talks. */
static size_t list_holders(const fzn_node_settings_t *ns, const uint8_t *at, size_t left,
                           char *reply, size_t cap)
{
	static const char USAGE[] = "list setting-holders KEY [FROM]";
	static char items[FZN_REPLY_MAX], detail[FZN_REPLY_MAX];
	uint8_t setter[FZN_PUBKEY_LEN] = { 0 }, host[FZN_PUBKEY_LEN];
	const uint8_t *key, *w;
	size_t key_len, w_len, from = 0, shown = 0, used = 0, limit, i, j;
	uint64_t version = 0, seq = 0, floor = 0;
	int more = 0, k;

	if (!fzn_next_word(&at, &left, &key, &key_len) || !fzn_setting_key_ok(key, key_len))
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	if (fzn_next_word(&at, &left, &w, &w_len)) {
		for (i = 0; i < w_len; i++) {
			if (w[i] < '0' || w[i] > '9' || from > ((size_t)1 << 30))
				return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
			from = (from * 10u) + (size_t)(w[i] - '0');
		}
	}
	if (left)
		return say(reply, cap, FZN_REPLY_MALFORMED, USAGE);
	if (!ns->sibling_at)
		return say(reply, cap, FZN_REPLY_UNSUPPORTED, "this node does not hear its siblings");
	(void)fzn_node_settings_carried(ns, key, key_len, &version, setter, &seq, &floor);
	/* ROOM FOR THE HEAD, `VERSION FROM SHOWN MORE`, beside the items. */
	limit = fzn_reply_ok_room(cap) > 48u ? fzn_reply_ok_room(cap) - 48u : 0u;
	if (limit > sizeof(items))
		limit = sizeof(items);
	for (i = from;; i++) {
		char item[2u + 2u * FZN_PUBKEY_LEN + 48u];
		uint64_t received = 0, heard = 0, held = 0;
		size_t n = 0;

		if (!ns->sibling_at(ns->siblings_ctx, i, setter, FZN_NODE_JOURNAL_STREAM, host,
		                    &received, &heard))
			break;
		/* HELD: the record's own sequence where it is still held here, else
		 * every sequence below the lowest held. */
		if (version && heard
		    && (seq ? received >= seq : floor && received + 1u >= floor))
			held = version;
		item[n++] = ' ';
		for (j = 0; j < FZN_PUBKEY_LEN; j++) {
			fzn_hex_byte(host[j], item + n);
			n += 2u;
		}
		k = snprintf(item + n, sizeof(item) - n, ",%llu,%llu", (unsigned long long)held,
		             (unsigned long long)heard);
		if (k < 0)
			return 0;
		n += (size_t)k;
		if (used + n > limit) {
			more = 1;
			break;
		}
		memcpy(items + used, item, n);
		used += n;
		shown++;
	}
	k = snprintf(detail, sizeof(detail), "%llu %zu %zu %d", (unsigned long long)version, from,
	             shown, more);
	if (k < 0 || (size_t)k + used > sizeof(detail))
		return 0;
	memcpy(detail + k, items, used);
	return answer(reply, cap, FZN_REPLY_OK, detail, (size_t)k + used);
}

size_t fzn_node_settings_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                               char *reply, size_t reply_cap)
{
	const fzn_node_settings_t *ns = (const fzn_node_settings_t *)ctx;
	const uint8_t *at, *subject;
	size_t left, subject_len;

	if (!ns || !request || !reply || !request->arg)
		return 0;
	at = request->arg;
	left = request->arg_len;
	if (!fzn_next_word(&at, &left, &subject, &subject_len))
		return 0;
	if (is_word(subject, subject_len, "setting-holders") && request->parsed == FZN_VERB_LIST) {
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED,
			           "settings need this node's own user");
		if (!ready(ns))
			return say(reply, reply_cap, FZN_REPLY_UNSUPPORTED, "no store for settings");
		return list_holders(ns, at, left, reply, reply_cap);
	}
	if (is_word(subject, subject_len, "setting-by") && request->parsed == FZN_VERB_GET) {
		if (origin != FZN_ORIGIN_SAME_USER)
			return say(reply, reply_cap, FZN_REPLY_DENIED,
			           "settings need this node's own user");
		if (!ready(ns))
			return say(reply, reply_cap, FZN_REPLY_UNSUPPORTED, "no store for settings");
		return get_by(ns, at, left, reply, reply_cap);
	}
	if (!is_word(subject, subject_len, "setting"))
		return 0;
	if (request->parsed != FZN_VERB_SET && request->parsed != FZN_VERB_REMOVE
	    && request->parsed != FZN_VERB_LIST && request->parsed != FZN_VERB_GET)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return say(reply, reply_cap, FZN_REPLY_DENIED, "settings need this node's own user");
	if (!ready(ns))
		return say(reply, reply_cap, FZN_REPLY_UNSUPPORTED, "no store for settings");
	if (request->parsed == FZN_VERB_SET)
		return set_setting(ns, 1, at, left, reply, reply_cap);
	if (request->parsed == FZN_VERB_REMOVE)
		return set_setting(ns, 0, at, left, reply, reply_cap);
	if (request->parsed == FZN_VERB_GET)
		return get_setting(ns, at, left, reply, reply_cap);
	return list_settings(ns, at, left, reply, reply_cap);
}
