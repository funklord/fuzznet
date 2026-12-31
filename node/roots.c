/* See roots.h. */

#include "roots.h"
#include "../wire/generated/persist_wire.h"
#include "../wire/generated/persist_wire_build.h"
#include "../wire/generated/lost_row.h"
#include "../wire/generated/lost_row_build.h"
#include "../wire/generated/trusted_row.h"
#include "../wire/generated/trusted_row_build.h"
#include "journal.h"

#include "../wire/bytes.h"
#include "../local/vocabulary.h"

#include "../constant_time/constant_time.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Diagnostics through flog, vendored and possibly absent. sec 209. */
#ifdef FZN_FLOG_ON
#include "flog.h"
#define ROOTS_LOG(roots, sub, sev, ...)                                              \
	do {                                                                         \
		if ((roots) && (roots)->log)                                         \
			flog_printf((roots)->log, sub, sev, FLOG_MSG_NONE, __VA_ARGS__); \
	} while (0)
#else
#define ROOTS_LOG(roots, sub, sev, ...) ((void)0)
#endif
/* A key in an entry: its first four bytes, as everywhere it is shown. */
#define KEY_FMT "%02x%02x%02x%02x"
#define KEY_ARG(k) (k)[0], (k)[1], (k)[2], (k)[3]

/* The longest change: a retention record, sec 476. */
#define CHANGE_BLOB_MAX ((size_t)FZN_PERSIST_HEAD_LEN + FZN_RETENTION_SET_LEN)
FZN_STATIC_ASSERT(FZN_RETENTION_SET_LEN >= FZN_ROOT_REMOVE_LEN
                          && FZN_RETENTION_SET_LEN >= FZN_ROOT_ADD_LEN
                          && FZN_RETENTION_SET_LEN >= FZN_QUORUM_SET_LEN,
                  "the retention record is the longest a root record gets");
/* EVERY ROW SLOT 13 CAN HOLD: the set's changes, the settings of k and the
 * retention records, each bounded where it is kept. */
#define CHANGES_HELD_MAX \
	((size_t)FZN_ROOT_SET_MAX + FZN_NODE_ROOT_SETTINGS_MAX + FZN_NODE_ROOT_RETENTION_MAX)

const char *fzn_node_roots_err_str(fzn_node_roots_err_t err)
{
	switch (err) {
	case FZN_NODE_ROOTS_OK:
		return "ok";
	case FZN_NODE_ROOTS_MALFORMED:
		return "malformed";
	case FZN_NODE_ROOTS_REFUSED:
		return "the root record would not admit";
	case FZN_NODE_ROOTS_NOT_SAVED:
		return "known until a restart: the root record was not saved";
	case FZN_NODE_ROOTS_STORE:
		return "a stored root record would not read or admit again";
	case FZN_NODE_ROOTS_NOT_ROOT:
		return "this node holds no key that stands as a root";
	case FZN_NODE_ROOTS_FORKED:
		return "this key's stream has forked, and extending it would pick a branch";
	case FZN_NODE_ROOTS_HELD:
		return "this node already holds a root key";
	case FZN_NODE_ROOTS_NO_PROOF:
		return "no root-adds this node holds reach from the estate's root to its root key";
	case FZN_NODE_ROOTS_FULL:
		return "a table of root records is full; the node must be given a larger one";
	case FZN_NODE_ROOTS_WAS_ONE:
		return "that key was taken out before, and a key taken out stays out: its device joins anew with "
		       "a new one";
	case FZN_NODE_ROOTS_MANY:
		return "whoever signed it has signed too many changes of who is in charge, none of them settled";
	case FZN_NODE_ROOTS_LAST:
		return "it is the only one left in charge: put another in charge first";
	}
	return "unknown";
}

/* ---- who stands, sec 1868 -------------------------------------------- */

static int set_rules(const fzn_node_roots_t *roots)
{
	return roots->trusted.now != NULL;
}

/* PUT IN CHARGE, and still waiting for its say, sec 1936. */
static int roots_waits(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN])
{
	return set_rules(roots) && roots->clock_us
	       && fzn_node_trusted_waiting(&roots->trusted, key, roots->clock_us(), roots->waits_us, NULL);
}

int fzn_node_roots_waiting(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN], uint64_t *until_us)
{
	return roots && key && set_rules(roots) && roots->clock_us
	       && fzn_node_trusted_waiting(&roots->trusted, key, roots->clock_us(), roots->waits_us, until_us);
}

/* BEFORE THE SET IS HERE, the sponsor this host's chain starts at, on its word (sec 1937). */
static int pinned(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN])
{
	return !set_rules(roots) && roots->pinned_set && fzn_ct_memeq(roots->pinned, key, FZN_PUBKEY_LEN);
}

int fzn_node_roots_stands(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN])
{
	if (!roots || !key)
		return 0;
	if (!set_rules(roots))
		return fzn_root_view_stands(&roots->view, key) || pinned(roots, key);
	return !fzn_root_view_hand_cut(&roots->view, key) && fzn_node_trusted_stands(&roots->trusted, key) && !roots_waits(roots, key);
}

int fzn_node_roots_member(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN])
{
	if (!roots || !key)
		return 0;
	return set_rules(roots) ? fzn_node_trusted_member(&roots->trusted, key)
	                        : fzn_root_view_member(&roots->view, key) || pinned(roots, key);
}

int fzn_node_roots_counts(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN],
                          const uint8_t act[FZN_ROOT_ACT_ID_LEN])
{
	const uint8_t *hand;

	if (!roots || !key || !act)
		return 0;
	if (!set_rules(roots))
		return fzn_root_view_counts(&roots->view, key, act);
	/* MARKED LOST HERE: only under that line, whatever the set says of it. */
	hand = fzn_root_view_hand_cut(&roots->view, key);
	if (hand && (!roots->acts.stands || !roots->acts.stands(roots->acts.ctx, key, hand, act)))
		return 0;
	/* WAITING FOR ITS SAY, its acts are nobody's yet. */
	if (roots_waits(roots, key))
		return 0;
	return fzn_node_trusted_counts(&roots->trusted, key, act, roots->journal ? &roots->acts : NULL);
}

size_t fzn_node_roots_standing_most(const fzn_node_roots_t *roots)
{
	return !roots ? 0u : set_rules(roots) ? roots->trusted.now->member_count : roots->set.used + 1u;
}

int fzn_node_roots_in_charge(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN])
{
	if (!roots || !key)
		return 0;
	return set_rules(roots) ? fzn_trusted_set_member(roots->trusted.now, key) : fzn_root_view_stands(&roots->view, key);
}

int fzn_node_roots_in_doubt(const fzn_node_roots_t *roots)
{
	return roots && roots->trusted.in_doubt;
}

static int judge_member(void *ctx, const uint8_t key[FZN_PUBKEY_LEN])
{
	return fzn_node_roots_member(ctx, key) && !roots_waits(ctx, key);
}

static int ops_counts(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t act[FZN_ROOT_ACT_ID_LEN])
{
	return fzn_node_roots_counts(ctx, key, act);
}

static const uint8_t *ops_hand_cut(void *ctx, const uint8_t key[FZN_PUBKEY_LEN])
{
	const fzn_node_roots_t *roots = ctx;

	return fzn_root_view_hand_cut(&roots->view, key);
}

/* A RETENTION RECORD COUNTS, sec 479, when its setter's act counts under
 * the set -- a root's -- or its setter stands as an admin in the attached
 * revocations. */
static int judge_counts(void *ctx, const uint8_t setter[FZN_PUBKEY_LEN],
                        const uint8_t act[FZN_ROOT_ACT_ID_LEN])
{
	const fzn_node_roots_t *roots = ctx;

	return fzn_node_roots_counts(roots, setter, act)
	       || (roots->revocations && fzn_revocation_admin_stands(roots->revocations, setter));
}

fzn_node_roots_err_t fzn_node_roots_init(fzn_node_roots_t *roots,
                                         const uint8_t genesis[FZN_PUBKEY_LEN],
                                         const fzn_sign_ops_t *sign,
                                         const fzn_hash_ops_t *hash)
{
	if (!roots || !genesis || !sign || !sign->verify || !hash || !hash->hash)
		return FZN_NODE_ROOTS_MALFORMED;
	memset(roots, 0, sizeof(*roots));
	/* ITS OWN TABLES until it is given larger ones, sec 703. */
	roots->settings = roots->settings_own;
	roots->settings_capacity = FZN_NODE_ROOT_SETTINGS_MAX;
	roots->retention = roots->retention_own;
	roots->retention_capacity = FZN_NODE_ROOT_RETENTION_MAX;
	roots->scratch.ids = roots->scratch_ids;
	roots->scratch.counts = roots->scratch_flags[0];
	roots->scratch.current = roots->scratch_flags[1];
	roots->scratch.capacity = FZN_NODE_ROOT_RETENTION_MAX;
	/* NO ACT LOG UNTIL A JOURNAL IS SET, sec 508: without one nothing a
	 * removed root did can be shown to stand, which errs toward removal. */
	if (fzn_root_set_init(&roots->set, genesis, roots->changes, FZN_ROOT_SET_MAX)
	            != FZN_ROOT_LOG_OK
	    || fzn_root_view_init(&roots->view, &roots->set, NULL) != FZN_ROOT_LOG_OK)
		return FZN_NODE_ROOTS_MALFORMED;
	roots->ops.member = judge_member;
	roots->ops.counts = ops_counts;
	roots->ops.hand_cut = ops_hand_cut;
	roots->ops.ctx = roots;
	roots->judge.member = judge_member;
	roots->judge.counts = judge_counts;
	roots->judge.ctx = roots;
	roots->sign = sign;
	roots->hash = hash;
	return FZN_NODE_ROOTS_OK;
}

static void settle(fzn_node_roots_t *roots);

fzn_node_roots_err_t fzn_node_roots_use(fzn_node_roots_t *roots,
                                        const fzn_node_roots_tables_t *t)
{
	size_t larger;

	if (!roots || !t || !t->changes || !t->view_flags || !t->settings || !t->retention
	    || !t->scratch.ids || !t->scratch.counts || !t->scratch.current || !t->subjects
	    || t->changes_capacity < roots->set.used || t->changes_capacity == 0u
	    || t->settings_capacity < roots->settings_used
	    || t->retention_capacity < roots->retention_used)
		return FZN_NODE_ROOTS_MALFORMED;
	larger = t->settings_capacity > t->retention_capacity ? t->settings_capacity
	                                                      : t->retention_capacity;
	if (t->scratch.capacity < larger)
		return FZN_NODE_ROOTS_MALFORMED;
	/* WHAT IS HELD, COPIED OVER, then read from there alone. */
	if (t->changes != roots->set.changes)
		memmove(t->changes, roots->set.changes, roots->set.used * sizeof(*t->changes));
	roots->set.changes = t->changes;
	roots->set.capacity = t->changes_capacity;
	roots->view_flags = t->view_flags;
	roots->view_capacity = t->changes_capacity;
	if (t->settings != roots->settings)
		memmove(t->settings, roots->settings, roots->settings_used * sizeof(*t->settings));
	roots->settings = t->settings;
	roots->settings_capacity = t->settings_capacity;
	if (t->retention != roots->retention)
		memmove(t->retention, roots->retention, roots->retention_used * sizeof(*t->retention));
	roots->retention = t->retention;
	roots->retention_capacity = t->retention_capacity;
	roots->scratch = t->scratch;
	roots->subjects = t->subjects;
	roots->subjects_capacity = t->subjects_capacity;
	roots->changes_wanted = roots->settings_wanted = roots->retention_wanted = 0;
	settle(roots);
	return FZN_NODE_ROOTS_OK;
}

int fzn_node_roots_wants(const fzn_node_roots_t *roots, size_t *changes, size_t *settings,
                         size_t *retention)
{
	if (!roots || !changes || !settings || !retention
	    || (!roots->changes_wanted && !roots->settings_wanted && !roots->retention_wanted))
		return 0;
	*changes = roots->changes_wanted > roots->set.capacity ? roots->changes_wanted
	                                                        : roots->set.capacity;
	*settings = roots->settings_wanted > roots->settings_capacity ? roots->settings_wanted
	                                                               : roots->settings_capacity;
	*retention = roots->retention_wanted > roots->retention_capacity
	             ? roots->retention_wanted
	             : roots->retention_capacity;
	return 1;
}

/* The blob tag and the admission a record takes, by its object byte. 0 for
 * anything that is not a root record. */
static uint8_t tag_of(const uint8_t *bytes, size_t len)
{
	if (len < 2u)
		return 0;
	switch (bytes[1]) {
	case FZN_OBJECT_ROOT_ADD:
		return (uint8_t)FZN_PERSIST_BLOB_ROOT_ADD;
	case FZN_OBJECT_ROOT_REMOVE:
		return (uint8_t)FZN_PERSIST_BLOB_ROOT_REMOVE;
	case FZN_OBJECT_QUORUM_SET:
		return (uint8_t)FZN_PERSIST_BLOB_QUORUM_SET;
	case FZN_OBJECT_RETENTION_SET:
		return (uint8_t)FZN_PERSIST_BLOB_RETENTION_SET;
	}
	return 0;
}

static fzn_root_log_err_t admit(fzn_node_roots_t *roots, const uint8_t *bytes, size_t len)
{
	/* A SETTING OF k, sec 418: checked and kept once. Whether it counts is
	 * the resolution's question, asked of the set when k is read. */
	if (tag_of(bytes, len) == (uint8_t)FZN_PERSIST_BLOB_QUORUM_SET) {
		fzn_root_log_err_t err = fzn_quorum_set_check(bytes, len, roots->sign);
		size_t i;

		if (err != FZN_ROOT_LOG_OK)
			return err;
		for (i = 0; i < roots->settings_used; i++)
			if (memcmp(roots->settings[i], bytes, FZN_QUORUM_SET_LEN) == 0)
				return FZN_ROOT_LOG_OK;
		if (roots->settings_used >= roots->settings_capacity) {
			roots->settings_wanted = roots->settings_used + 1u;
			return FZN_ROOT_LOG_ERR_FULL;
		}
		memcpy(roots->settings[roots->settings_used++], bytes, FZN_QUORUM_SET_LEN);
		return FZN_ROOT_LOG_OK;
	}
	/* A RETENTION RECORD, sec 476: as a setting of k. */
	if (tag_of(bytes, len) == (uint8_t)FZN_PERSIST_BLOB_RETENTION_SET) {
		fzn_root_log_err_t err = fzn_retention_set_check(bytes, len, roots->sign);
		size_t i;

		if (err != FZN_ROOT_LOG_OK)
			return err;
		for (i = 0; i < roots->retention_used; i++)
			if (memcmp(roots->retention[i], bytes, FZN_RETENTION_SET_LEN) == 0)
				return FZN_ROOT_LOG_OK;
		if (roots->retention_used >= roots->retention_capacity) {
			roots->retention_wanted = roots->retention_used + 1u;
			return FZN_ROOT_LOG_ERR_FULL;
		}
		memcpy(roots->retention[roots->retention_used++], bytes, FZN_RETENTION_SET_LEN);
		return FZN_ROOT_LOG_OK;
	}
	{
		fzn_root_log_err_t err = fzn_root_set_admit(&roots->set, bytes, len, roots->sign,
		                                            roots->hash);

		if (err == FZN_ROOT_LOG_ERR_FULL)
			roots->changes_wanted = roots->set.used + 1u;
		return err;
	}
}

/* Settle the view again over what is held now. The ops point at it and
 * need no refresh. */
/* THE HEADS OF THE STREAMS OF THE KEYS MARKED LOST, as far as this host can read them now. */
static uint64_t hands_heads(const fzn_node_roots_t *roots)
{
	uint8_t head[FZN_ROOT_ACT_ID_LEN];
	uint64_t d = 1469598103934665603ull;
	size_t i, b;

	for (i = 0; i < roots->hands_used; i++) {
		if (!fzn_node_roots_head(roots, roots->hands[i].key, head))
			memset(head, 0, sizeof(head));
		for (b = 0; b < 8u; b++)
			d = (d ^ head[b]) * 1099511628211ull;
	}
	return d;
}

static void settle(fzn_node_roots_t *roots)
{
	roots->hands_heads = hands_heads(roots);
	(void)fzn_root_view_init_with(&roots->view, &roots->set,
	                              roots->journal ? &roots->acts : NULL, roots->view_flags,
	                              roots->view_capacity);
	/* A WEEK, for what fallbacks alone sign (sec 1939), by this host's clock. */
	roots->trusted.clock_us = roots->clock_us;
	if (!fzn_node_trusted_judge(&roots->trusted, roots->hands, roots->hands_used,
	                            roots->journal ? &roots->acts : NULL, roots->sign, roots->hash))
		ROOTS_LOG(roots, "node/roots", FLOG_ERR,
		          "the trusted set's %zu record(s) could not be judged again, for want of memory: who stands is "
		          "what it was", roots->trusted.count);
}

fzn_node_roots_err_t fzn_node_roots_set_journal(fzn_node_roots_t *roots,
                                                struct fzn_node_journal *journal)
{
	if (!roots || !journal)
		return FZN_NODE_ROOTS_MALFORMED;
	/* IN PLACE: a store attached before this holds a pointer to `acts` or,
	 * attached with no journal, none; either way it asks the journal now. */
	fzn_node_journal_acts(journal, &roots->acts);
	roots->journal = journal;
	if (roots->revocations
	    && fzn_revocation_store_set_acts(roots->revocations, &roots->acts) != FZN_CHAIN_OK)
		return FZN_NODE_ROOTS_MALFORMED;
	settle(roots);
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_learn(fzn_node_roots_t *roots,
                                          const fzn_persist_ops_t *store,
                                          const uint8_t *bytes, size_t len)
{
	size_t room = CHANGE_BLOB_MAX;
	uint8_t tag;

	if (!roots || !store || !store->save || !bytes)
		return FZN_NODE_ROOTS_MALFORMED;
	tag = tag_of(bytes, len);
	if (!tag || len > room - FZN_PERSIST_HEAD_LEN)
		return FZN_NODE_ROOTS_REFUSED;
	{
		fzn_root_log_err_t err = admit(roots, bytes, len);

		if (err == FZN_ROOT_LOG_ERR_FULL)
			return FZN_NODE_ROOTS_FULL;
		if (err != FZN_ROOT_LOG_OK)
			return FZN_NODE_ROOTS_REFUSED;
	}
	settle(roots);
	return fzn_node_roots_save(store, roots->hash, bytes, len);
}

fzn_node_roots_err_t fzn_node_roots_save(const fzn_persist_ops_t *store,
                                         const fzn_hash_ops_t *hash, const uint8_t *bytes,
                                         size_t len)
{
	uint8_t blob[CHANGE_BLOB_MAX];
	uint8_t id[FZN_ROOT_ACT_ID_LEN];
	uint8_t tag;

	if (!store || !store->save || !hash || !hash->hash || !bytes)
		return FZN_NODE_ROOTS_MALFORMED;
	tag = tag_of(bytes, len);
	if (!tag || len > sizeof(blob) - FZN_PERSIST_HEAD_LEN)
		return FZN_NODE_ROOTS_REFUSED;
	/* SAVED UNDER THE RECORD'S OWN ID, the hash every reference to it
	 * names, so one record has one row however often it is learned. */
	if (!hash->hash(hash->ctx, id, sizeof(id), bytes, len)
	    || fzn_persist_head_write(blob, sizeof(blob), len, tag) != FZN_PERSIST_OK)
		return FZN_NODE_ROOTS_NOT_SAVED;
	memcpy(blob + FZN_PERSIST_HEAD_LEN, bytes, len);
	if (!store->save(store->ctx, FZN_PERSIST_ROOT_CHANGE, id, blob,
	                 (size_t)FZN_PERSIST_HEAD_LEN + len))
		return FZN_NODE_ROOTS_NOT_SAVED;
	return FZN_NODE_ROOTS_OK;
}

/* Slot 13's records, admitted. */
static fzn_node_roots_err_t load_slot(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                                      fzn_persist_slot_t slot, size_t *count)
{
	static uint8_t own[CHANGES_HELD_MAX * FZN_PUBKEY_LEN];
	uint8_t *subjects = roots->subjects ? roots->subjects : own;
	size_t found = 0, i, room = roots->subjects ? roots->subjects_capacity : CHANGES_HELD_MAX;

	if (!store->list(store->ctx, slot, subjects, room, &found))
		return FZN_NODE_ROOTS_STORE;
	for (i = 0; i < found; i++) {
		uint8_t blob[CHANGE_BLOB_MAX];
		size_t len = 0, body;
		uint8_t tag;

		if (!store->load(store->ctx, slot, subjects + (i * (size_t)FZN_PUBKEY_LEN), blob,
		                 sizeof(blob), &len)
		    || len <= FZN_PERSIST_HEAD_LEN)
			return FZN_NODE_ROOTS_STORE;
		body = len - FZN_PERSIST_HEAD_LEN;
		tag = tag_of(blob + FZN_PERSIST_HEAD_LEN, body);
		/* A ROW THAT NAMES NO ROOT RECORD, a root-log entry of before sec
		 * 507 among them, is a store written by something else. */
		if (!tag || fzn_persist_head_check(blob, len, body, tag) != FZN_PERSIST_OK)
			return FZN_NODE_ROOTS_STORE;
		{
			fzn_root_log_err_t err = admit(roots, blob + FZN_PERSIST_HEAD_LEN, body);

			/* MORE THAN ITS TABLES HOLD, sec 703: said, so the caller can
			 * give it larger ones and load again. */
			if (err == FZN_ROOT_LOG_ERR_FULL)
				return FZN_NODE_ROOTS_FULL;
			if (err != FZN_ROOT_LOG_OK)
				return FZN_NODE_ROOTS_STORE;
		}
		(*count)++;
	}
	return FZN_NODE_ROOTS_OK;
}

/* ---- the trusted set's records, sec 1868 ------------------------------- */

#define TRUSTED_ROW_MAX ((size_t)FZN_TRUSTED_ROW_TRUSTED_ROW_SIZE_MIN + FZN_NODE_TRUSTED_MAX)

static int trusted_save(const fzn_node_roots_t *roots, const fzn_persist_ops_t *store, size_t at)
{
	const fzn_node_trusted_row_t *const row = &roots->trusted.rows[at];
	uint8_t blob[TRUSTED_ROW_MAX];
	uint32_t wrote = 0;

	return fzn_trusted_row_trusted_row_build(blob, sizeof(blob), 1u, row->heard_us, (uint8_t)(row->settled != 0), row->bytes,
	                                         (uint32_t)row->len, &wrote)
	               == SITU_OK
	       && store->save(store->ctx, FZN_PERSIST_TRUSTED, roots->trusted.records[at].id, blob, wrote);
}

struct trusted_loading {
	fzn_node_roots_t *roots;
	const fzn_persist_ops_t *store;
	size_t n;
	int ok;
	/* FOUNDINGS OF ANOTHER ESTATE'S: this host was its own before it joined this one, or
	 * was in a third. The last one met, and whether this estate's was. */
	int left, ours;
	uint8_t left_id[FZN_TRUSTED_SET_ID_LEN];
};

static int trusted_load_one(void *arg, const uint8_t id[FZN_PUBKEY_LEN])
{
	struct trusted_loading *l = arg;
	fzn_node_trusted_t *const t = &l->roots->trusted;
	fzn_trusted_set_record_t r;
	uint8_t blob[TRUSTED_ROW_MAX];
	size_t len = 0, at = 0, i;
	situ_msg_t m;
	situ_view_t v;

	l->ok = 0;
	if (!l->store->load(l->store->ctx, FZN_PERSIST_TRUSTED, id, blob, sizeof(blob), &len))
		return 0;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_trusted_row_trusted_row_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_trusted_row_trusted_row_validate(v) != SITU_OK
	    || fzn_trusted_set_open(fzn_trusted_row_trusted_row_record_ptr(v), fzn_trusted_row_trusted_row_record_len(v),
	                            l->roots->sign, l->roots->hash, &r)
	               != FZN_TRUSTED_SET_OK)
		return 0;
	if (r.founding) {
		for (i = 0; i < r.signature_count
		            && !fzn_ct_memeq(r.signatures + i * FZN_TRUSTED_SIGNATURE_LEN, l->roots->set.genesis, FZN_PUBKEY_LEN);
		     i++)
			;
		if (i == r.signature_count) {
			l->left = 1;
			memcpy(l->left_id, r.id, sizeof(l->left_id));
			l->ok = 1;
			return 1;
		}
		l->ours = 1;
	}
	if (fzn_node_trusted_take(t, l->roots->set.genesis, fzn_trusted_row_trusted_row_record_ptr(v),
	                             fzn_trusted_row_trusted_row_record_len(v), l->roots->sign, l->roots->hash, &at)
	               != FZN_NODE_TRUSTED_KEPT
	    || memcmp(t->records[at].id, id, FZN_TRUSTED_SET_ID_LEN) != 0)
		return 0;
	t->rows[at].heard_us = fzn_trusted_row_trusted_row_heard_us_get(v);
	t->rows[at].settled = t->records[at].settled = fzn_trusted_row_trusted_row_settled_get(v);
	l->n++;
	l->ok = 1;
	return 1;
}

/* ONE THAT WILL NOT READ FAILS THE LOAD, as a root record does: without a removal the one
 * removed stands again. */
static fzn_node_roots_err_t trusted_load(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, size_t *count)
{
	struct trusted_loading l;
	size_t i;

	memset(&l, 0, sizeof(l));
	l.roots = roots;
	l.store = store;
	l.ok = 1;
	/* LOADED AGAIN, on larger tables: from nothing, as each is taken once. */
	fzn_node_trusted_free(&roots->trusted);
	if (!fzn_persist_each(store, FZN_PERSIST_TRUSTED, trusted_load_one, &l) || !l.ok) {
		ROOTS_LOG(roots, "node/roots", FLOG_CRIT,
		          "the trusted set's records would not read back after %zu: one taken out could stand again, so "
		          "the roots are not loaded", l.n);
		return FZN_NODE_ROOTS_STORE;
	}
	/* AN ESTATE LEFT BEHIND: its records are let go, each in turn, and with no founding of
	 * this one's they were all its. */
	if (l.left && !l.ours) {
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
		          "%zu record(s) of who was in charge of an estate this host has left are let go", l.n + 1u);
		for (i = 0; store->remove && i < roots->trusted.count; i++)
			(void)store->remove(store->ctx, FZN_PERSIST_TRUSTED, roots->trusted.records[i].id);
		fzn_node_trusted_free(&roots->trusted);
		l.n = 0;
	}
	if (l.left && store->remove)
		(void)store->remove(store->ctx, FZN_PERSIST_TRUSTED, l.left_id);
	*count += l.n;
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_learn_trusted(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                                                  const uint8_t *bytes, size_t len, const uint8_t *signer)
{
	const fzn_trusted_set_record_t *before;
	fzn_trusted_set_record_t r;
	uint8_t was[FZN_TRUSTED_SET_ID_LEN] = { 0 };
	const int doubted = fzn_node_roots_in_doubt(roots);
	size_t at = 0;

	if (!roots || !store || !store->save || !bytes)
		return FZN_NODE_ROOTS_MALFORMED;
	if (signer
	    && (fzn_trusted_set_open(bytes, len, roots->sign, roots->hash, &r) != FZN_TRUSTED_SET_OK || r.signature_count != 1u
	        || !fzn_ct_memeq(r.signatures, signer, FZN_PUBKEY_LEN)))
		return FZN_NODE_ROOTS_REFUSED;
	if (fzn_trusted_set_open(bytes, len, roots->sign, roots->hash, &r) == FZN_TRUSTED_SET_OK) {
		const fzn_node_trusted_many_t many = fzn_node_trusted_many(&roots->trusted, &r);

		/* ONCE A KEY: what waits is offered again at every round. */
		if (many != FZN_NODE_TRUSTED_FEW && !fzn_ct_memeq(roots->many_told, r.signatures, FZN_PUBKEY_LEN)) {
			memcpy(roots->many_told, r.signatures, FZN_PUBKEY_LEN);
			ROOTS_LOG(roots, "node/roots", FLOG_WARNING,
			          "key %02x%02x%02x%02x has signed %u changes to who is in charge that are not settled here: another of "
			          "its %s, and nobody else's does", r.signatures[0], r.signatures[1], r.signatures[2], r.signatures[3],
			          FZN_NODE_TRUSTED_EACH_MAX, many == FZN_NODE_TRUSTED_WAITS ? "waits" : "is not kept");
		}
		if (many != FZN_NODE_TRUSTED_FEW)
			return many == FZN_NODE_TRUSTED_WAITS ? FZN_NODE_ROOTS_MANY : FZN_NODE_ROOTS_REFUSED;
	}
	if (roots->trusted.now)
		memcpy(was, roots->trusted.now->id, sizeof(was));
	switch (fzn_node_trusted_take(&roots->trusted, roots->set.genesis, bytes, len, roots->sign, roots->hash, &at)) {
	case FZN_NODE_TRUSTED_HELD:
		return FZN_NODE_ROOTS_OK;
	case FZN_NODE_TRUSTED_REFUSED:
		return FZN_NODE_ROOTS_REFUSED;
	case FZN_NODE_TRUSTED_ROOM:
		return FZN_NODE_ROOTS_NOT_SAVED;
	case FZN_NODE_TRUSTED_KEPT:
		break;
	}
	if (!roots->trusted.rows[at].heard_us && roots->clock_us)
		roots->trusted.rows[at].heard_us = roots->clock_us();
	settle(roots);
	/* WHAT A STORE ATTACHED MADE OF THE LAST SET is made again: a set may give back
	 * somebody it had let go, which no record of the log ever did. */
	if (roots->revocations)
		(void)fzn_revocation_store_set_roots(roots->revocations, &roots->ops, roots->hash);
	before = roots->trusted.now;
	if (before && memcmp(was, before->id, sizeof(was)) != 0)
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
		          "%zu key(s) in charge now, by a record of %zu signature(s), %s", before->member_count,
		          before->signature_count, before->founding ? "the estate's founding" : "a change to who they are");
	if (fzn_node_roots_in_doubt(roots) && !doubted)
		ROOTS_LOG(roots, "node/roots", FLOG_WARNING,
		          "two changes to who is in charge each leave out who made the other: those keys have no say "
		          "here until one more in charge signs one of them");
	else if (!fzn_node_roots_in_doubt(roots) && doubted)
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE, "who is in charge is in doubt no more");
	return trusted_save(roots, store, at) ? FZN_NODE_ROOTS_OK : FZN_NODE_ROOTS_NOT_SAVED;
}

/* ---- a key marked lost by hand, sec 1831 ----------------------------- */

#define LOST_ROW_LEN ((size_t)FZN_LOST_ROW_LOST_SIZE_FIXED)

/* THE STORE ATTACHED ANSWERS ANEW, and so does whatever keeps what it made
 * of it: the marks are no record either would see arrive. */
static void hands_changed(fzn_node_roots_t *roots)
{
	roots->set.hands = roots->hands;
	roots->set.hands_used = roots->hands_used;
	settle(roots);
	if (roots->revocations)
		(void)fzn_revocation_store_set_roots(roots->revocations, &roots->ops, roots->hash);
}

static size_t hand_at(const fzn_node_roots_t *roots, const uint8_t *key)
{
	size_t i;

	for (i = 0; i < roots->hands_used; i++)
		if (fzn_ct_memeq(roots->hands[i].key, key, FZN_PUBKEY_LEN))
			break;
	return i;
}

/* ROOM FOR ONE MORE. The set reads the array, so it is told of a move. */
static int hands_room(fzn_node_roots_t *roots)
{
	const size_t want = roots->hands_capacity ? 2u * roots->hands_capacity : 8u;
	fzn_root_hand_t *hands;
	uint64_t *at;

	if (roots->hands_used < roots->hands_capacity)
		return 1;
	hands = realloc(roots->hands, want * sizeof(*hands));
	if (!hands)
		return 0;
	roots->set.hands = roots->hands = hands;
	at = realloc(roots->hands_at_us, want * sizeof(*at));
	if (!at)
		return 0;
	roots->hands_at_us = at;
	roots->hands_capacity = want;
	return 1;
}

static void hand_put(fzn_node_roots_t *roots, const uint8_t *key, const uint8_t *cut, uint64_t at_us)
{
	const size_t i = hand_at(roots, key);

	memcpy(roots->hands[i].key, key, FZN_PUBKEY_LEN);
	memcpy(roots->hands[i].cut, cut, FZN_ROOT_ACT_ID_LEN);
	roots->hands_at_us[i] = at_us;
	if (i == roots->hands_used)
		roots->hands_used++;
}

struct lost_loading {
	fzn_node_roots_t *roots;
	const fzn_persist_ops_t *store;
	int ok;
};

static int lost_load_one(void *arg, const uint8_t key[FZN_PUBKEY_LEN])
{
	struct lost_loading *l = arg;
	uint8_t row[LOST_ROW_LEN + 1u];
	size_t len = 0;
	situ_msg_t m;
	situ_view_t v;

	l->ok = 0;
	if (!l->store->load(l->store->ctx, FZN_PERSIST_LOST, key, row, sizeof(row), &len) || len != LOST_ROW_LEN)
		return 0;
	situ_msg_init(&m, row, (uint32_t)len);
	if (fzn_lost_row_lost_view(&m, 0u, &v) != SITU_OK || fzn_lost_row_lost_validate(v) != SITU_OK
	    || !hands_room(l->roots))
		return 0;
	hand_put(l->roots, key, fzn_lost_row_lost_cut_ptr(v), fzn_lost_row_lost_at_us_get(v));
	l->ok = 1;
	return 1;
}

/* A MARK THAT WILL NOT READ FAILS THE LOAD, as a root record does: passed
 * over, a thief's device would be let back in without a word. */
static fzn_node_roots_err_t lost_load(fzn_node_roots_t *roots, const fzn_persist_ops_t *store)
{
	struct lost_loading l = { roots, store, 1 };

	if (!fzn_persist_each(store, FZN_PERSIST_LOST, lost_load_one, &l) || !l.ok) {
		ROOTS_LOG(roots, "node/roots", FLOG_CRIT,
		          "the keys marked lost here would not read back after %zu: a device marked could be let "
		          "in, so the roots are not loaded", roots->hands_used);
		return FZN_NODE_ROOTS_STORE;
	}
	roots->set.hands = roots->hands;
	roots->set.hands_used = roots->hands_used;
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_lost(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                                         const uint8_t key[FZN_PUBKEY_LEN],
                                         const uint8_t cut[FZN_ROOT_ACT_ID_LEN], uint64_t at_us)
{
	uint8_t row[LOST_ROW_LEN];
	uint32_t wrote = 0;

	if (!roots || !store || !store->save || !key || !cut)
		return FZN_NODE_ROOTS_MALFORMED;
	if (roots->key_held && fzn_ct_memeq(roots->key, key, FZN_PUBKEY_LEN))
		return FZN_NODE_ROOTS_REFUSED;
	/* SAVED FIRST: one that binds until a restart would let the device back
	 * in at a moment nobody is watching. */
	if (!hands_room(roots)
	    || fzn_lost_row_lost_build(row, sizeof(row), 1u, at_us, cut, &wrote) != SITU_OK
	    || wrote != LOST_ROW_LEN || !store->save(store->ctx, FZN_PERSIST_LOST, key, row, sizeof(row))) {
		ROOTS_LOG(roots, "node/roots", FLOG_ERR,
		          "key " KEY_FMT " not marked lost: the mark could not be saved, and it is let in as "
		          "before", KEY_ARG(key));
		return FZN_NODE_ROOTS_NOT_SAVED;
	}
	hand_put(roots, key, cut, at_us);
	hands_changed(roots);
	ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
	          "key " KEY_FMT " marked lost on this host: refused here, its acts counted to record "
	          KEY_FMT " (zeros for none), %zu key(s) marked", KEY_ARG(key), KEY_ARG(cut), roots->hands_used);
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_found(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                                          const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!roots || !store || !store->remove || !key)
		return FZN_NODE_ROOTS_MALFORMED;
	i = hand_at(roots, key);
	if (i == roots->hands_used)
		return FZN_NODE_ROOTS_REFUSED;
	if (!store->remove(store->ctx, FZN_PERSIST_LOST, key))
		return FZN_NODE_ROOTS_NOT_SAVED;
	roots->hands_used--;
	roots->hands[i] = roots->hands[roots->hands_used];
	roots->hands_at_us[i] = roots->hands_at_us[roots->hands_used];
	hands_changed(roots);
	ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
	          "key " KEY_FMT " found: judged by the estate's records again, %zu key(s) still marked",
	          KEY_ARG(key), roots->hands_used);
	return FZN_NODE_ROOTS_OK;
}

void fzn_node_roots_drop(fzn_node_roots_t *roots)
{
	if (!roots)
		return;
	free(roots->hands);
	free(roots->hands_at_us);
	roots->hands = NULL;
	roots->hands_at_us = NULL;
	roots->hands_used = roots->hands_capacity = 0;
	free(roots->asked);
	roots->asked = NULL;
	roots->asked_used = roots->asked_capacity = 0;
	roots->set.hands = NULL;
	roots->set.hands_used = 0;
	fzn_node_trusted_free(&roots->trusted);
}

/* ITS ACTS WALKED, newest first: `cut` moves down to each act's predecessor
 * as that act is found to be past the line. */
struct lost_walk {
	const fzn_node_roots_t *roots;
	const uint8_t *identity, *key;
	uint64_t since_ms;
	uint8_t cut[FZN_ROOT_ACT_ID_LEN];
	size_t seen, dropped, removals;
	int at_line; /* the last one looked at was past it */
	/* A LINE DRAWN ALREADY, sec 2223, and nothing else said of where it
	 * falls: each act down to `drawn`, NULL once it is met, is past it. */
	int held;
	const uint8_t *drawn;
};

static int lost_walk_one(void *ctx, int spine, const uint8_t *bytes, size_t len)
{
	struct lost_walk *w = ctx;
	const uint8_t *subject, *prev;
	uint64_t at = 0;
	size_t i;
	int past, lost = 0;

	if (spine) {
		/* A CUT RECORD'S ENTRY: its id, its predecessor's, its subject, and
		 * no time. One signed later than a whole one above it is none. */
		prev = bytes + FZN_RECORD_ID_LEN;
		subject = bytes + (2u * FZN_RECORD_ID_LEN);
	} else {
		fzn_record_t rec;

		if (fzn_record_open(bytes, len, &rec) != FZN_RECORD_OK)
			return 0;
		prev = fzn_record_prev(rec);
		subject = fzn_record_subject(rec);
		at = fzn_record_issued_ms(rec);
		lost = fzn_record_nothing(rec) == FZN_RECORD_LOST;
	}
	w->seen++;
	/* NO LINE IS DRAWN AT ONE THAT IS LOST, sec 2178: nothing below it would stand. */
	past = w->held ? w->drawn != NULL : (w->since_ms && at >= w->since_ms) || (lost && w->at_line);
	if (w->drawn && fzn_ct_memeq(prev, w->drawn, FZN_ROOT_ACT_ID_LEN))
		w->drawn = NULL;
	for (i = 0; i < w->roots->set.used; i++) {
		const fzn_root_change_t *c = &w->roots->set.changes[i];

		if (c->object != (uint8_t)FZN_OBJECT_ROOT_REMOVE
		    || !fzn_ct_memeq(c->id, subject, FZN_ROOT_ACT_ID_LEN))
			continue;
		if (!w->held
		    && ((w->identity && fzn_ct_memeq(c->subject, w->identity, FZN_PUBKEY_LEN))
		        || (w->roots->key_held && fzn_ct_memeq(c->subject, w->roots->key, FZN_PUBKEY_LEN))))
			past = 1;
		else
			w->removals++;
	}
	/* AND A CHANGE TO THE TRUSTED SET leaving this host out. */
	for (i = 0; !w->held && i < w->roots->trusted.count; i++) {
		const fzn_node_trusted_t *const t = &w->roots->trusted;
		uint8_t act[FZN_TRUSTED_SET_ID_LEN];

		if (!t->records[i].gone_count || !fzn_node_trusted_act(t, i, w->key, w->roots->hash, act)
		    || !fzn_ct_memeq(act, subject, sizeof(act)))
			continue;
		if ((w->identity && fzn_trusted_set_cut(&t->records[i], w->identity))
		    || (w->roots->key_held && fzn_trusted_set_cut(&t->records[i], w->roots->key)))
			past = 1;
	}
	if (past) {
		memcpy(w->cut, prev, FZN_ROOT_ACT_ID_LEN);
		w->dropped = w->seen;
		w->removals = 0;
	}
	w->at_line = past;
	return 1;
}

int fzn_node_roots_lost_cut(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN],
                            const uint8_t identity[FZN_PUBKEY_LEN], uint64_t since_ms,
                            uint8_t cut[FZN_ROOT_ACT_ID_LEN], size_t *dropped, size_t *removals)
{
	struct lost_walk w;

	if (!roots || !key || !cut || !dropped || !removals)
		return 0;
	memset(cut, 0, FZN_ROOT_ACT_ID_LEN);
	*dropped = *removals = 0;
	if (!roots->journal)
		return 1;
	if (fzn_node_journal_forked(roots->journal, key))
		return 0;
	memset(&w, 0, sizeof(w));
	w.roots = roots;
	w.identity = identity;
	w.key = key;
	w.since_ms = since_ms;
	if (fzn_node_journal_head(roots->journal, key, w.cut))
		(void)fzn_node_journal_act_log(roots->journal, key, lost_walk_one, &w);
	memcpy(cut, w.cut, FZN_ROOT_ACT_ID_LEN);
	*dropped = w.dropped;
	*removals = w.removals;
	return 1;
}

void fzn_node_roots_lost_past(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN],
                              const uint8_t cut[FZN_ROOT_ACT_ID_LEN], size_t *dropped, size_t *removals)
{
	struct lost_walk w;

	if (!roots || !key || !cut || !dropped || !removals)
		return;
	*dropped = *removals = 0;
	memset(&w, 0, sizeof(w));
	if (!roots->journal || !fzn_node_journal_head(roots->journal, key, w.cut))
		return;
	w.roots = roots;
	w.key = key;
	w.held = 1;
	w.drawn = fzn_ct_memeq(w.cut, cut, FZN_ROOT_ACT_ID_LEN) ? NULL : cut;
	(void)fzn_node_journal_act_log(roots->journal, key, lost_walk_one, &w);
	*dropped = w.dropped;
	*removals = w.removals;
}

fzn_node_roots_err_t fzn_node_roots_load(fzn_node_roots_t *roots,
                                         const fzn_persist_ops_t *store, size_t *count)
{
	fzn_node_roots_err_t err;

	if (!roots || !store || !store->load || !store->list || !count)
		return FZN_NODE_ROOTS_MALFORMED;
	*count = 0;
	err = load_slot(roots, store, FZN_PERSIST_ROOT_CHANGE, count);
	if (err == FZN_NODE_ROOTS_OK)
		err = trusted_load(roots, store, count);
	if (err == FZN_NODE_ROOTS_OK)
		err = lost_load(roots, store);
	settle(roots);
	return err;
}

fzn_node_roots_err_t fzn_node_roots_attach(fzn_node_roots_t *roots,
                                           fzn_revocation_store_t *revocations)
{
	if (!roots || !revocations)
		return FZN_NODE_ROOTS_MALFORMED;
	roots->revocations = revocations;
	return fzn_revocation_store_set_roots(revocations, &roots->ops, roots->hash)
	                       == FZN_CHAIN_OK
	               && fzn_revocation_store_set_acts(revocations,
	                                                roots->journal ? &roots->acts : NULL)
	                          == FZN_CHAIN_OK
	               ? FZN_NODE_ROOTS_OK
	               : FZN_NODE_ROOTS_MALFORMED;
}

/* ---- a node's own root key and its acts, sec 409 --------------------- */

#define OWN_ROOT_BLOB ((size_t)FZN_PERSIST_HEAD_LEN + FZN_SIGN_SEED_LEN)

fzn_node_roots_err_t fzn_node_roots_key_load(fzn_node_roots_t *roots,
                                             const fzn_persist_ops_t *store,
                                             const fzn_sign_seat_t *seat,
                                             const fzn_sign_ops_t *sign)
{
	uint8_t blob[OWN_ROOT_BLOB];
	size_t len = 0;
	fzn_node_roots_err_t err = FZN_NODE_ROOTS_OK;

	if (!roots || !store || !store->load || !seat || !seat->install || !sign)
		return FZN_NODE_ROOTS_MALFORMED;
	roots->key_held = 0;
	if (!store->load(store->ctx, FZN_PERSIST_OWN_ROOT, NULL, blob, sizeof(blob), &len))
		return FZN_NODE_ROOTS_OK;
	/* NEVER ALL ZERO, as the identity seed never is: a zeroed file is a
	 * store that lost its bytes, not a key. */
	{
		uint8_t acc = 0;
		size_t i;

		for (i = FZN_PERSIST_HEAD_LEN; i < len; i++)
			acc = (uint8_t)(acc | blob[i]);
		if (fzn_persist_head_check(blob, len, FZN_SIGN_SEED_LEN, FZN_PERSIST_BLOB_OWN_ROOT)
		            != FZN_PERSIST_OK
		    || acc == 0u)
			err = FZN_NODE_ROOTS_STORE;
	}
	if (err == FZN_NODE_ROOTS_OK
	    && !seat->install(seat->ctx, blob + FZN_PERSIST_HEAD_LEN, roots->key))
		err = FZN_NODE_ROOTS_STORE;
	fzn_wipe(blob, sizeof(blob));
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	roots->key_held = 1;
	roots->key_sign = sign;
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_key_create(fzn_node_roots_t *roots,
                                               const fzn_persist_ops_t *store,
                                               const fzn_random_ops_t *rng,
                                               const fzn_sign_seat_t *seat,
                                               const fzn_sign_ops_t *sign)
{
	uint8_t blob[OWN_ROOT_BLOB], probe[OWN_ROOT_BLOB];
	size_t len = 0;
	int saved;

	if (!roots || !store || !store->load || !store->save || !rng || !rng->fill || !seat
	    || !seat->install || !sign)
		return FZN_NODE_ROOTS_MALFORMED;
	if (roots->key_held
	    || store->load(store->ctx, FZN_PERSIST_OWN_ROOT, NULL, probe, sizeof(probe), &len)) {
		fzn_wipe(probe, sizeof(probe));
		return FZN_NODE_ROOTS_HELD;
	}
	if (fzn_persist_head_write(blob, sizeof(blob), FZN_SIGN_SEED_LEN, FZN_PERSIST_BLOB_OWN_ROOT)
	            != FZN_PERSIST_OK
	    || !rng->fill(rng->ctx, blob + FZN_PERSIST_HEAD_LEN, FZN_SIGN_SEED_LEN)) {
		fzn_wipe(blob, sizeof(blob));
		return FZN_NODE_ROOTS_STORE;
	}
	/* SAVED BEFORE SEATED: a key that signs and is not stored is a root
	 * the next restart has lost. */
	saved = store->save(store->ctx, FZN_PERSIST_OWN_ROOT, NULL, blob, sizeof(blob));
	if (!saved || !seat->install(seat->ctx, blob + FZN_PERSIST_HEAD_LEN, roots->key)) {
		fzn_wipe(blob, sizeof(blob));
		return saved ? FZN_NODE_ROOTS_STORE : FZN_NODE_ROOTS_NOT_SAVED;
	}
	fzn_wipe(blob, sizeof(blob));
	roots->key_held = 1;
	roots->key_sign = sign;
	return FZN_NODE_ROOTS_OK;
}

size_t fzn_node_roots_standing(const fzn_node_roots_t *roots, uint8_t (*out)[FZN_PUBKEY_LEN],
                               size_t cap)
{
	size_t i, n = 0;

	if (!roots || !out)
		return 0;
	if (set_rules(roots)) {
		for (i = 0; i < roots->trusted.now->member_count && n < cap; i++)
			if (fzn_node_roots_stands(roots, roots->trusted.now->members + i * FZN_PUBKEY_LEN))
				memcpy(out[n++], roots->trusted.now->members + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
		return n;
	}
	/* THE CANDIDATES are the genesis and every change's subject; the view
	 * says which stand, so a removed root drops out however it was added. */
	for (i = 0; i <= roots->set.used && n < cap; i++) {
		const uint8_t *key = i == 0u ? roots->set.genesis : roots->set.changes[i - 1u].subject;

		if (fzn_root_view_stands(&roots->view, key))
			memcpy(out[n++], key, FZN_PUBKEY_LEN);
	}
	return n;
}

int fzn_node_roots_known(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!roots || !key)
		return 0;
	if (fzn_ct_memeq(roots->set.genesis, key, FZN_PUBKEY_LEN))
		return 1;
	for (i = 0; i < roots->set.used; i++)
		if (roots->set.changes[i].object == (uint8_t)FZN_OBJECT_ROOT_ADD
		    && fzn_ct_memeq(roots->set.changes[i].subject, key, FZN_PUBKEY_LEN))
			return 1;
	for (i = 0; i < roots->trusted.count; i++)
		if (fzn_trusted_set_member(&roots->trusted.records[i], key))
			return 1;
	return 0;
}

int fzn_node_roots_identity_stands(const fzn_node_roots_t *roots, const uint8_t identity[FZN_PUBKEY_LEN])
{
	return fzn_node_roots_stands(roots, identity);
}

int fzn_node_roots_acting(const fzn_node_roots_t *roots, const uint8_t identity[FZN_PUBKEY_LEN],
                          const fzn_sign_ops_t *identity_sign, const uint8_t **pubkey,
                          const fzn_sign_ops_t **sign)
{
	if (!roots || !pubkey || !sign)
		return 0;
	if (roots->key_held && fzn_node_roots_stands(roots, roots->key)) {
		*pubkey = roots->key;
		*sign = roots->key_sign;
		return 1;
	}
	if (identity && identity_sign && fzn_node_roots_stands(roots, identity)) {
		*pubkey = identity;
		*sign = identity_sign;
		return 1;
	}
	return 0;
}

fzn_node_roots_err_t fzn_node_roots_log_act(fzn_node_roots_t *roots,
                                            const fzn_persist_ops_t *store,
                                            const uint8_t pubkey[FZN_PUBKEY_LEN],
                                            const fzn_sign_ops_t *sign, uint8_t kind,
                                            const uint8_t *record, size_t len)
{
	uint8_t act[FZN_ROOT_ACT_ID_LEN];

	if (!roots || !store || !pubkey || !sign || !record)
		return FZN_NODE_ROOTS_MALFORMED;
	/* A STREAM THAT HAS FORKED is a key used in two places, and extending
	 * either branch would be choosing one. */
	if (roots->journal && fzn_node_journal_forked(roots->journal, pubkey))
		return FZN_NODE_ROOTS_FORKED;
	if (!roots->hash->hash(roots->hash->ctx, act, sizeof(act), record, len))
		return FZN_NODE_ROOTS_REFUSED;
	/* INTO THE JOURNAL, the act log since sec 508: the record is the act,
	 * and the stream's order is the log's. */
	if (roots->logged && !roots->logged(roots->logged_ctx, pubkey, sign, kind, act, record, len))
		return FZN_NODE_ROOTS_NOT_SAVED;
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_log_signed(fzn_node_roots_t *roots,
                                               const fzn_persist_ops_t *store,
                                               const uint8_t identity[FZN_PUBKEY_LEN],
                                               const fzn_sign_ops_t *identity_sign,
                                               const uint8_t signer[FZN_PUBKEY_LEN],
                                               uint8_t kind, const uint8_t *record,
                                               size_t len)
{
	if (!roots || !store || !signer || !record)
		return FZN_NODE_ROOTS_MALFORMED;
	if (identity && identity_sign && fzn_ct_memeq(signer, identity, FZN_PUBKEY_LEN))
		return fzn_node_roots_log_act(roots, store, identity, identity_sign, kind, record,
		                              len);
	if (roots->key_held && roots->key_sign && fzn_ct_memeq(signer, roots->key, FZN_PUBKEY_LEN))
		return fzn_node_roots_log_act(roots, store, roots->key, roots->key_sign, kind, record,
		                              len);
	return FZN_NODE_ROOTS_OK;
}

int fzn_node_roots_head(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN],
                        uint8_t id[FZN_ROOT_ACT_ID_LEN])
{
	if (!roots || !key || !id)
		return 0;
	/* THE JOURNAL'S HEAD, sec 506: a cut is a record id. */
	return roots->journal && fzn_node_journal_head(roots->journal, key, id);
}

int fzn_node_roots_cut_keeps(const fzn_node_roots_t *roots, const uint8_t root[FZN_PUBKEY_LEN],
                             const uint8_t cut[FZN_ROOT_ACT_ID_LEN])
{
	size_t i;

	if (!roots || !root || !cut || !roots->journal)
		return 0;
	for (i = 0; i < roots->set.used; i++) {
		const fzn_root_change_t *c = &roots->set.changes[i];

		if (!fzn_ct_memeq(c->signer, root, FZN_PUBKEY_LEN)
		    || !fzn_node_roots_counts(roots, root, c->id))
			continue;
		if (!fzn_node_journal_stands(roots->journal, root, cut, c->id))
			return 0;
	}
	return 1;
}

/* ---- a change to the trusted set, sec 1868 ------------------------------ */

/* THIS HOST'S KEY THAT MAY SAY IT: one that stands, its own root key first, else for a
 * removal one that was in the set. 0 for neither. */
static int trusted_signer(const fzn_node_roots_t *roots, const uint8_t *identity, const fzn_sign_ops_t *identity_sign, int remove,
                          const uint8_t **by, const fzn_sign_ops_t **sign)
{
	if (fzn_node_roots_acting(roots, identity, identity_sign, by, sign))
		return 1;
	if (remove && roots->key_held && fzn_node_trusted_member(&roots->trusted, roots->key)) {
		*by = roots->key;
		*sign = roots->key_sign;
		return 1;
	}
	if (remove && identity && identity_sign && fzn_node_trusted_member(&roots->trusted, identity)) {
		*by = identity;
		*sign = identity_sign;
		return 1;
	}
	return 0;
}

/* LOGGED IN THE SIGNER'S STREAM, then learned. One too long for a record's body is not
 * logged, and goes with the estate's other objects as it is reconciled (sec 551): a line
 * drawn in its signer's acts cannot place it, and takes it for one past the line. */
static fzn_node_roots_err_t trusted_out(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, const uint8_t *by,
                                        const fzn_sign_ops_t *sign, const uint8_t *record, size_t len)
{
	fzn_node_roots_err_t err = FZN_NODE_ROOTS_OK;

	if (len <= FZN_RECORD_BODY_MAX)
		err = fzn_node_roots_log_act(roots, store, by, sign, (uint8_t)FZN_ROOT_ACT_TRUSTED, record, len);
	else
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
		          "a change to the trusted set is %zu bytes, too long to be sent at once: the other hosts have it "
		          "at their next round", len);
	return err == FZN_NODE_ROOTS_OK ? fzn_node_roots_learn_trusted(roots, store, record, len, by) : err;
}

/* THE CHANGE MADE AND SENT, signed by `by`. */
static fzn_node_roots_err_t trusted_make_out(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, int remove,
                                             const uint8_t *subject, const uint8_t *cut, const uint8_t *by,
                                             const fzn_sign_ops_t *sign)
{
	uint8_t record[FZN_NODE_TRUSTED_MAX];
	size_t len = 0;

	switch (fzn_node_trusted_make(&roots->trusted, remove, subject, cut, by, sign, roots->hash,
	                              roots->journal ? &roots->acts : NULL, record, &len)) {
	case FZN_NODE_TRUSTED_MADE:
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE, "key " KEY_FMT " %s, signed by " KEY_FMT "%s", KEY_ARG(subject),
		          remove ? "to be taken out of charge" : "to be put in charge", KEY_ARG(by),
		          fzn_node_roots_stands(roots, by) ? "" : ", which was itself taken out: judged from before that");
		return trusted_out(roots, store, by, sign, record, len);
	case FZN_NODE_TRUSTED_ALREADY:
		return FZN_NODE_ROOTS_OK;
	case FZN_NODE_TRUSTED_NOT_ONE:
		return FZN_NODE_ROOTS_NOT_ROOT;
	case FZN_NODE_TRUSTED_WAS_ONE:
		return FZN_NODE_ROOTS_WAS_ONE;
	case FZN_NODE_TRUSTED_LAST:
		return FZN_NODE_ROOTS_LAST;
	case FZN_NODE_TRUSTED_FAILED:
		break;
	}
	ROOTS_LOG(roots, "node/roots", FLOG_ERR, "key " KEY_FMT " not %s: the record would not be made of %zu key(s)",
	          KEY_ARG(subject), remove ? "taken out" : "put in charge", roots->trusted.now->member_count);
	return FZN_NODE_ROOTS_REFUSED;
}

static fzn_node_roots_err_t trusted_change(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, const uint8_t *identity,
                                           const fzn_sign_ops_t *identity_sign, int remove, const uint8_t *subject,
                                           const uint8_t *cut)
{
	const fzn_sign_ops_t *sign = NULL;
	const uint8_t *by = NULL;

	if (!trusted_signer(roots, identity, identity_sign, remove, &by, &sign)) {
		ROOTS_LOG(roots, "node/roots", FLOG_INFO, "key " KEY_FMT " not %s: no key of this host has a say in who is in charge",
		          KEY_ARG(subject), remove ? "taken out" : "put in charge");
		return FZN_NODE_ROOTS_NOT_ROOT;
	}
	return trusted_make_out(roots, store, remove, subject, cut, by, sign);
}

static fzn_node_roots_err_t log_change(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                                       const uint8_t identity[FZN_PUBKEY_LEN], const fzn_sign_ops_t *identity_sign,
                                       int remove, const uint8_t subject[FZN_PUBKEY_LEN],
                                       const uint8_t cut[FZN_ROOT_ACT_ID_LEN], int alone);

/* KEPT TO ASK AGAIN, once each. With no memory it is not, and said. */
static void asked_keep(fzn_node_roots_t *roots, int remove, const uint8_t *subject, const uint8_t *cut, const uint8_t *by)
{
	size_t i;

	if (!by)
		return;
	for (i = 0; i < roots->asked_used; i++)
		if (roots->asked[i].remove == remove && fzn_ct_memeq(roots->asked[i].subject, subject, FZN_PUBKEY_LEN)
		    && fzn_ct_memeq(roots->asked[i].by, by, FZN_PUBKEY_LEN))
			return;
	if (roots->asked_used == roots->asked_capacity) {
		const size_t cap = roots->asked_capacity ? 2u * roots->asked_capacity : 8u;
		struct fzn_node_roots_asked *more = realloc(roots->asked, cap * sizeof(*more));

		if (!more) {
			ROOTS_LOG(roots, "node/roots", FLOG_WARNING, "no memory to remember asking for " KEY_FMT ": it is not asked again",
			          KEY_ARG(subject));
			return;
		}
		roots->asked = more;
		roots->asked_capacity = cap;
	}
	memset(&roots->asked[roots->asked_used], 0, sizeof(roots->asked[0]));
	roots->asked[roots->asked_used].remove = remove;
	memcpy(roots->asked[roots->asked_used].subject, subject, FZN_PUBKEY_LEN);
	memcpy(roots->asked[roots->asked_used].by, by, FZN_PUBKEY_LEN);
	if (cut) {
		memcpy(roots->asked[roots->asked_used].cut, cut, FZN_ROOT_ACT_ID_LEN);
		roots->asked[roots->asked_used].has_cut = 1;
	}
	roots->asked_used++;
}

fzn_node_roots_err_t fzn_node_roots_change(fzn_node_roots_t *roots,
                                           const fzn_persist_ops_t *store,
                                           const uint8_t identity[FZN_PUBKEY_LEN],
                                           const fzn_sign_ops_t *identity_sign, int remove,
                                           const uint8_t subject[FZN_PUBKEY_LEN],
                                           const uint8_t cut[FZN_ROOT_ACT_ID_LEN])
{
	fzn_node_roots_err_t err;

	if (!roots || !store || !subject)
		return FZN_NODE_ROOTS_MALFORMED;
	if (set_rules(roots)) {
		err = trusted_change(roots, store, identity, identity_sign, remove, subject, cut);
		/* AND BY THE SPARE, after this host's own word or in place of it: a host that never
		 * had a say may be the only one left. */
		if (remove && roots->spare_sign && !fzn_ct_memeq(roots->spare, subject, FZN_PUBKEY_LEN)
		    && trusted_make_out(roots, store, 1, subject, cut, roots->spare, roots->spare_sign) == FZN_NODE_ROOTS_OK)
			err = FZN_NODE_ROOTS_OK;
		if (err != FZN_NODE_ROOTS_OK)
			return err;
		/* AND NOT IN THE ROOT LOG, retired once the set is founded (sec 1937): it takes one
		 * signature, and whatever read it beside the set -- a card's proof, a host of before
		 * -- gave one key what the set gives only k. */
		ROOTS_LOG(roots, "node/roots", FLOG_INFO, "root " KEY_FMT " %s by the trusted set alone; the root log is retired",
		          KEY_ARG(subject), remove ? "removed" : "added");
		{
			const fzn_sign_ops_t *sign = NULL;
			const uint8_t *by = NULL;

			if (trusted_signer(roots, identity, identity_sign, remove, &by, &sign))
				asked_keep(roots, remove, subject, cut, by);
		}
		return FZN_NODE_ROOTS_OK;
	}
	return log_change(roots, store, identity, identity_sign, remove, subject, cut, 1);
}

/* A CHANGE MADE IN THE ROOT LOG, as it always was. `alone`: it is what decides. */
static fzn_node_roots_err_t log_change(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                                       const uint8_t identity[FZN_PUBKEY_LEN], const fzn_sign_ops_t *identity_sign,
                                       int remove, const uint8_t subject[FZN_PUBKEY_LEN],
                                       const uint8_t cut[FZN_ROOT_ACT_ID_LEN], int alone)
{
	uint8_t record[FZN_ROOT_REMOVE_LEN];
	const uint8_t *as = NULL;
	const fzn_sign_ops_t *sign = NULL;
	size_t len = remove ? FZN_ROOT_REMOVE_LEN : FZN_ROOT_ADD_LEN;
	fzn_node_roots_err_t err;

	/* A REMOVED ROOT MAY STILL REMOVE (sec 1829): the set counts a removal
	 * by any member, removed or not -- removals win, so two roots removing
	 * each other both fall (sec 403) -- but this node signed only as a
	 * standing root, so an owner whose root a thief had removed first could
	 * not answer, and the thief kept the estate. A removed member signs a
	 * removal, never an add. It gives a thief nothing: the set would count
	 * the same removal signed anywhere. */
	if (!fzn_node_roots_acting(roots, identity, identity_sign, &as, &sign)) {
		if (remove && roots->key_held && fzn_root_view_member(&roots->view, roots->key)) {
			as = roots->key;
			sign = roots->key_sign;
			ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
			          "this host's root key " KEY_FMT " no longer stands; as a member it still "
			          "signs the removal of root " KEY_FMT, KEY_ARG(as), KEY_ARG(subject));
		} else if (remove && identity && identity_sign
		           && fzn_root_view_member(&roots->view, identity)) {
			as = identity;
			sign = identity_sign;
			ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
			          "this host's identity " KEY_FMT " no longer stands as a root; as a member it "
			          "still signs the removal of root " KEY_FMT, KEY_ARG(as), KEY_ARG(subject));
		} else if (!alone && identity && identity_sign && fzn_root_view_member(&roots->view, identity)) {
			as = identity;
			sign = identity_sign;
		} else {
			ROOTS_LOG(roots, "node/roots", FLOG_INFO,
			          "root " KEY_FMT " not %s: neither key of this host stands as a root, nor may "
			          "sign a removal", KEY_ARG(subject), remove ? "removed" : "added");
			return FZN_NODE_ROOTS_NOT_ROOT;
		}
	}
	if ((remove ? fzn_root_remove_issue(as, subject, cut, sign, record)
	            : fzn_root_add_issue(as, subject, sign, record)) != FZN_ROOT_LOG_OK)
		return FZN_NODE_ROOTS_REFUSED;
	/* LOGGED FIRST, then learned: an act that is in the set and not in its
	 * root's log would fall at the root's own removal, whatever its cut. */
	err = fzn_node_roots_log_act(roots, store, as, sign,
	                             (uint8_t)(remove ? FZN_ROOT_ACT_ROOT_REMOVE
	                                              : FZN_ROOT_ACT_ROOT_ADD),
	                             record, len);
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	return fzn_node_roots_learn(roots, store, record, len);
}

/* THE LOWEST OF THE LINES drawn in `key`'s acts: what every removal of it keeps. */
struct lowest {
	const fzn_node_roots_t *roots;
	const uint8_t *key;
	uint8_t cut[FZN_ROOT_ACT_ID_LEN];
	int none;
};

static int line_named(const struct lowest *l, const uint8_t id[FZN_ROOT_ACT_ID_LEN])
{
	const fzn_root_set_t *const set = &l->roots->set;
	size_t i;

	for (i = 0; i < set->used; i++)
		if (set->changes[i].object == (uint8_t)FZN_OBJECT_ROOT_REMOVE && l->roots->view.rem_ok[i]
		    && memcmp(set->changes[i].subject, l->key, FZN_PUBKEY_LEN) == 0
		    && memcmp(set->changes[i].cut, id, FZN_ROOT_ACT_ID_LEN) == 0)
			return 1;
	return 0;
}

static int lowest_one(void *ctx, int spine, const uint8_t *bytes, size_t len)
{
	struct lowest *l = ctx;
	const uint8_t *prev = bytes + FZN_RECORD_ID_LEN;
	fzn_record_t rec;

	if (!spine) {
		if (fzn_record_open(bytes, len, &rec) != FZN_RECORD_OK)
			return 0;
		prev = fzn_record_prev(rec);
	}
	/* DOWN FROM THE HEAD, so the last one met lies lowest. */
	if (line_named(l, prev))
		memcpy(l->cut, prev, sizeof(l->cut));
	return 1;
}

static void lowest_line(const fzn_node_roots_t *roots, const uint8_t *key, uint8_t cut[FZN_ROOT_ACT_ID_LEN])
{
	static const uint8_t NOTHING[FZN_ROOT_ACT_ID_LEN];
	struct lowest l;

	memset(&l, 0, sizeof(l));
	l.roots = roots;
	l.key = key;
	if (roots->journal && !line_named(&l, NOTHING)) {
		if (fzn_node_journal_head(roots->journal, key, l.cut) && !line_named(&l, l.cut))
			memset(l.cut, 0, sizeof(l.cut));
		(void)fzn_node_journal_act_log(roots->journal, key, lowest_one, &l);
	}
	memcpy(cut, l.cut, sizeof(l.cut));
}

/* THE ESTATE FOUNDED, sec 1862: the keys that stand by the root log, and those that went
 * with their lines, signed by the first device. 1 when it was. */
static int found(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, const uint8_t *identity,
                 const fzn_sign_ops_t *identity_sign, const fzn_random_ops_t *rng)
{
	uint8_t members[255][FZN_PUBKEY_LEN], record[FZN_NODE_TRUSTED_MAX];
	fzn_trusted_gone_t gone[64];
	const uint8_t *const first = roots->set.genesis;
	const fzn_sign_ops_t *sign = NULL;
	fzn_trusted_set_draft_t d;
	fzn_node_roots_err_t err;
	size_t i, j, n = 0, left = 0, len = 0;

	if (identity && identity_sign && fzn_ct_memeq(identity, first, FZN_PUBKEY_LEN))
		sign = identity_sign;
	else if (roots->key_held && fzn_ct_memeq(roots->key, first, FZN_PUBKEY_LEN))
		sign = roots->key_sign;
	/* WITH NOTHING IN DOUBT: whoever has the first key could sign one of their own, so a
	 * device marked lost, or an older state taken up again, waits for a person. */
	if (!sign || !rng || !rng->fill || !roots->journal || roots->journal->catching_up || roots->hands_used
	    || !fzn_root_view_stands(&roots->view, first) || fzn_node_journal_forked(roots->journal, first))
		return 0;
	for (i = 0; i <= roots->set.used; i++) {
		const uint8_t *const key = i ? roots->set.changes[i - 1u].subject : first;

		for (j = 0; j < i && memcmp(j ? roots->set.changes[j - 1u].subject : first, key, FZN_PUBKEY_LEN) != 0; j++)
			;
		if (j < i || !fzn_root_view_member(&roots->view, key))
			continue;
		if (fzn_root_view_stands(&roots->view, key)) {
			if (n == sizeof(members) / sizeof(members[0]))
				break;
			memcpy(members[n++], key, FZN_PUBKEY_LEN);
		} else {
			if (left == sizeof(gone) / sizeof(gone[0]))
				break;
			memcpy(gone[left].key, key, FZN_PUBKEY_LEN);
			lowest_line(roots, key, gone[left++].cut);
		}
	}
	memset(&d, 0, sizeof(d));
	d.founding = 1;
	d.k = 1u;
	d.members = members;
	d.member_count = n;
	d.gone = gone;
	d.gone_count = left;
	if (i <= roots->set.used || !rng->fill(rng->ctx, d.follows, sizeof(d.follows))
	    || fzn_trusted_set_write(&d, record, sizeof(record), &len) != FZN_TRUSTED_SET_OK
	    || fzn_trusted_set_sign(record, sizeof(record), &len, first, sign) != FZN_TRUSTED_SET_OK) {
		ROOTS_LOG(roots, "node/roots", FLOG_WARNING,
		          "the estate's trusted set was not founded: %zu key(s) in charge and %zu that went make no record. The "
		          "root log goes on deciding", n, left);
		return 0;
	}
	err = trusted_out(roots, store, first, sign, record, len);
	if (err != FZN_NODE_ROOTS_OK)
		ROOTS_LOG(roots, "node/roots", FLOG_ERR,
		          "the estate's trusted set, %zu key(s) in charge and %zu that went, was not founded: %s", n, left,
		          fzn_node_roots_err_str(err));
	else
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
		          "the estate's trusted set founded with %zu key(s) in charge and %zu that went", n, left);
	return err == FZN_NODE_ROOTS_OK;
}

struct settling {
	const fzn_node_roots_t *roots;
	const fzn_persist_ops_t *store;
};

static int settled_saved(void *ctx, size_t row)
{
	const struct settling *s = ctx;

	return trusted_save(s->roots, s->store, row);
}

/* ---- a halt, sec 1931 ---------------------------------------------------------- */

static fzn_node_roots_err_t halt_out(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, int on, const uint8_t *identity,
                                     const fzn_sign_ops_t *identity_sign)
{
	static fzn_trusted_gone_t gone[256];
	uint8_t record[FZN_NODE_TRUSTED_MAX];
	const fzn_sign_ops_t *sign = NULL;
	const uint8_t *by = NULL;
	size_t len = 0, n = 0, i;
	fzn_node_trusted_made_t made;

	if (!roots || !store || !roots->trusted.now)
		return FZN_NODE_ROOTS_MALFORMED;
	/* WHOEVER IS IN IT may press it, in a fight too, as one taking a device out may. */
	if (!trusted_signer(roots, identity, identity_sign, 1, &by, &sign) || !fzn_trusted_set_member(roots->trusted.now, by)) {
		ROOTS_LOG(roots, "node/roots", FLOG_INFO, "%s: no key of this host is in charge", on ? "not halted" : "the halt not taken back");
		return FZN_NODE_ROOTS_NOT_ROOT;
	}
	if (on) {
		for (i = 0; i < roots->trusted.now->member_count && n < sizeof(gone) / sizeof(gone[0]); i++) {
			memset(&gone[n], 0, sizeof(gone[n]));
			memcpy(gone[n].key, roots->trusted.now->members + i * FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
			(void)fzn_node_roots_head(roots, gone[n].key, gone[n].cut);
			n++;
		}
		made = fzn_node_trusted_halt(&roots->trusted, by, gone, n, sign, record, &len);
	} else {
		made = fzn_node_trusted_unhalt(&roots->trusted, by, sign, record, &len);
	}
	switch (made) {
	case FZN_NODE_TRUSTED_MADE: {
		const fzn_node_roots_err_t err = trusted_out(roots, store, by, sign, record, len);
		const size_t wants = err != FZN_NODE_ROOTS_OK ? 0u
		                     : on                    ? fzn_node_trusted_halt_wants(&roots->trusted, NULL, NULL)
		                                             : fzn_node_trusted_unhalt_wants(&roots->trusted, by);

		/* SIGNED, AND NOT YET SO, sec 2034: the estate's k wants more of those in charge to press it. */
		if (wants)
			ROOTS_LOG(roots, "node/roots", FLOG_WARNING,
			          on ? "a halt signed by " KEY_FMT ": nothing is halted until %zu more of the devices in charge press it"
			             : "the halt's lift signed by " KEY_FMT ": it stands until %zu more who pressed it take it back",
			          KEY_ARG(by), wants);
		else if (err == FZN_NODE_ROOTS_OK)
			ROOTS_LOG(roots, "node/roots", FLOG_WARNING,
			          on ? "halted by " KEY_FMT ": nobody has a say in who is in charge until two devices, or one and the spare, lift it"
			             : "the halt taken back by " KEY_FMT ", which pressed it",
			          KEY_ARG(by));
		return err;
	}
	case FZN_NODE_TRUSTED_ALREADY:
		return FZN_NODE_ROOTS_OK;
	case FZN_NODE_TRUSTED_NOT_ONE:
		return FZN_NODE_ROOTS_NOT_ROOT;
	default:
		ROOTS_LOG(roots, "node/roots", FLOG_ERR, "%s: the record would not be made", on ? "not halted" : "the halt not taken back");
		return FZN_NODE_ROOTS_REFUSED;
	}
}

fzn_node_roots_err_t fzn_node_roots_fallback(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, const uint8_t subject[FZN_PUBKEY_LEN],
                                             const uint8_t identity[FZN_PUBKEY_LEN], const fzn_sign_ops_t *identity_sign)
{
	uint8_t record[FZN_NODE_TRUSTED_MAX];
	const fzn_sign_ops_t *sign = NULL;
	const uint8_t *by = NULL;
	size_t len = 0;

	if (!roots || !store || !subject || !roots->trusted.now)
		return FZN_NODE_ROOTS_MALFORMED;
	if (!trusted_signer(roots, identity, identity_sign, 0, &by, &sign)) {
		ROOTS_LOG(roots, "node/roots", FLOG_INFO, "key " KEY_FMT " not put in as a fallback: no key of this host has a say", KEY_ARG(subject));
		return FZN_NODE_ROOTS_NOT_ROOT;
	}
	switch (fzn_node_trusted_make_fallback(&roots->trusted, subject, by, sign, roots->hash, record, &len)) {
	case FZN_NODE_TRUSTED_MADE:
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE, "key " KEY_FMT " to be a fallback in charge, signed by " KEY_FMT,
		          KEY_ARG(subject), KEY_ARG(by));
		return trusted_out(roots, store, by, sign, record, len);
	case FZN_NODE_TRUSTED_ALREADY:
		return FZN_NODE_ROOTS_OK;
	case FZN_NODE_TRUSTED_NOT_ONE:
		return FZN_NODE_ROOTS_NOT_ROOT;
	case FZN_NODE_TRUSTED_WAS_ONE:
		return FZN_NODE_ROOTS_WAS_ONE;
	default:
		return FZN_NODE_ROOTS_REFUSED;
	}
}

fzn_node_roots_err_t fzn_node_roots_trusted_k(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, uint8_t k,
                                              const uint8_t identity[FZN_PUBKEY_LEN], const fzn_sign_ops_t *identity_sign)
{
	uint8_t record[FZN_NODE_TRUSTED_MAX];
	const fzn_sign_ops_t *sign = NULL;
	const uint8_t *by = NULL;
	size_t len = 0;

	if (!roots || !store || !roots->trusted.now)
		return FZN_NODE_ROOTS_MALFORMED;
	if (!trusted_signer(roots, identity, identity_sign, 0, &by, &sign)) {
		ROOTS_LOG(roots, "node/roots", FLOG_INFO, "k not made %u: no key of this host has a say in who is in charge", (unsigned)k);
		return FZN_NODE_ROOTS_NOT_ROOT;
	}
	switch (fzn_node_trusted_k(&roots->trusted, k, by, sign, record, &len)) {
	case FZN_NODE_TRUSTED_MADE:
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE, "k to be %u of %zu, as it was %u, signed by " KEY_FMT, (unsigned)k,
		          roots->trusted.now->member_count, (unsigned)roots->trusted.now->k, KEY_ARG(by));
		return trusted_out(roots, store, by, sign, record, len);
	case FZN_NODE_TRUSTED_ALREADY:
		return FZN_NODE_ROOTS_OK;
	case FZN_NODE_TRUSTED_NOT_ONE:
		return FZN_NODE_ROOTS_NOT_ROOT;
	default:
		ROOTS_LOG(roots, "node/roots", FLOG_INFO, "k not made %u: one to %zu, as many as are in charge", (unsigned)k,
		          roots->trusted.now->member_count);
		return FZN_NODE_ROOTS_MALFORMED;
	}
}

fzn_node_roots_err_t fzn_node_roots_halt(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, const uint8_t identity[FZN_PUBKEY_LEN],
                                         const fzn_sign_ops_t *identity_sign)
{
	return halt_out(roots, store, 1, identity, identity_sign);
}

fzn_node_roots_err_t fzn_node_roots_unhalt(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                                           const uint8_t identity[FZN_PUBKEY_LEN], const fzn_sign_ops_t *identity_sign)
{
	return halt_out(roots, store, 0, identity, identity_sign);
}

size_t fzn_node_roots_halt_wants(const fzn_node_roots_t *roots, int on, const uint8_t identity[FZN_PUBKEY_LEN],
                                 const fzn_sign_ops_t *identity_sign)
{
	const fzn_sign_ops_t *sign = NULL;
	const uint8_t *by = NULL;

	if (!roots || !roots->trusted.now || !trusted_signer(roots, identity, identity_sign, 1, &by, &sign))
		return 0;
	return on ? fzn_node_trusted_halt_wants(&roots->trusted, NULL, NULL) : fzn_node_trusted_unhalt_wants(&roots->trusted, by);
}

int fzn_node_roots_halted(const fzn_node_roots_t *roots, uint8_t by[FZN_PUBKEY_LEN])
{
	const fzn_trusted_set_record_t *const h = roots ? fzn_node_trusted_halted(&roots->trusted) : NULL;

	if (h && by && h->signature_count)
		memcpy(by, h->signatures, FZN_PUBKEY_LEN);
	return h != NULL;
}

int fzn_node_roots_halt_cut(const fzn_node_roots_t *roots, const uint8_t key[FZN_PUBKEY_LEN], uint8_t cut[FZN_ROOT_ACT_ID_LEN])
{
	static const uint8_t NONE[FZN_ROOT_ACT_ID_LEN] = { 0 };
	const fzn_trusted_set_record_t *const h = roots ? fzn_node_trusted_halted(&roots->trusted) : NULL;
	const uint8_t *const at = h ? fzn_trusted_set_cut(h, key) : NULL;

	if (!at || !cut || memcmp(at, NONE, sizeof(NONE)) == 0)
		return 0;
	memcpy(cut, at, FZN_ROOT_ACT_ID_LEN);
	return 1;
}

size_t fzn_node_roots_settle_as(fzn_node_roots_t *roots, const fzn_persist_ops_t *store, const uint8_t id[FZN_TRUSTED_SET_ID_LEN])
{
	struct settling s = { roots, store };
	size_t n;

	if (!roots || !store || !store->save || !id)
		return 0;
	n = fzn_node_trusted_settle_to(&roots->trusted, id, settled_saved, &s);
	if (n) {
		settle(roots);
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
		          "%zu record(s) of the trusted set settled on the word of the host that let this one in", n);
	}
	return n;
}

int fzn_node_roots_settled_id(const fzn_node_roots_t *roots, uint8_t id[FZN_TRUSTED_SET_ID_LEN])
{
	return roots && id && fzn_node_trusted_settled_id(&roots->trusted, id);
}

int fzn_node_roots_streams_read(fzn_node_roots_t *roots)
{
	/* A STREAM OF A KEY MARKED LOST READ NOW AND NOT AT THE LAST JUDGING, as after a start: what
	 * lay under its line could not be told, and is now (sec 1937). */
	if (!roots || !roots->hands_used || hands_heads(roots) == roots->hands_heads)
		return 0;
	ROOTS_LOG(roots, "node/roots", FLOG_INFO, "the streams of the %zu key(s) marked lost here read otherwise now: who is in "
	                                         "charge judged again", roots->hands_used);
	settle(roots);
	return 1;
}

size_t fzn_node_roots_tend(fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
                           const uint8_t identity[FZN_PUBKEY_LEN], const fzn_sign_ops_t *identity_sign,
                           const fzn_random_ops_t *rng)
{
	struct settling s = { roots, store };
	size_t i, n = 0, settled;

	if (!roots || !store || !store->save)
		return 0;
	if (!set_rules(roots))
		n += (size_t)found(roots, store, identity, identity_sign, rng);
	if (!set_rules(roots))
		return n;
	/* WHAT THIS HOST CHANGED AND IS NOT SO: two changes were made at one moment and the
	 * other went, or the founding came from a host that had not heard of it. The root log
	 * keeps what was asked. Never in a fight, where it has been said. */
	for (i = 0; !roots->trusted.in_doubt && i < roots->set.used; i++) {
		const fzn_root_change_t c = roots->set.changes[i];
		const int mine = (identity && fzn_ct_memeq(c.signer, identity, FZN_PUBKEY_LEN))
		                 || (roots->key_held && fzn_ct_memeq(c.signer, roots->key, FZN_PUBKEY_LEN));
		const int out = c.object == (uint8_t)FZN_OBJECT_ROOT_REMOVE;

		if (!mine || !fzn_node_roots_stands(roots, c.signer)
		    || (out ? !fzn_trusted_set_member(roots->trusted.now, c.subject) : fzn_node_trusted_member(&roots->trusted, c.subject)))
			continue;
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE, "key " KEY_FMT " was %s here and the trusted set does not have it: asked again",
		          KEY_ARG(c.subject), out ? "taken out" : "put in charge");
		n += (size_t)(trusted_change(roots, store, identity, identity_sign, out, c.subject, out ? c.cut : NULL) == FZN_NODE_ROOTS_OK);
	}
	(void)fzn_node_roots_streams_read(roots);
	/* A HALT PRESSED HERE BESIDE ANOTHER pressed elsewhere at the same moment, sec 2034: each
	 * made its own, and neither had the k it takes. The one every presser signs is signed here
	 * too, as it would have been had it come first. */
	if (roots->trusted.now && !fzn_node_trusted_halted(&roots->trusted)) {
		const fzn_sign_ops_t *sign = NULL;
		const uint8_t *by = NULL;
		int signed_it = 0;

		if (trusted_signer(roots, identity, identity_sign, 1, &by, &sign) && fzn_node_trusted_pressed(&roots->trusted, by)
		    && fzn_node_trusted_halt_wants(&roots->trusted, by, &signed_it) && !signed_it) {
			ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
			          "a halt pressed here and another pressed elsewhere: signed beside the one the others sign");
			n += (size_t)(halt_out(roots, store, 1, identity, identity_sign) == FZN_NODE_ROOTS_OK);
		}
	}
	/* WHAT FALLBACKS ALONE SIGNED, judged again as its week passes (sec 1939). */
	if (fzn_node_trusted_slow_pending(&roots->trusted, NULL)) {
		const fzn_trusted_set_record_t *was = roots->trusted.now;

		settle(roots);
		if (roots->trusted.now != was)
			ROOTS_LOG(roots, "node/roots", FLOG_WARNING,
			          "what a fallback alone signed has stood a week unanswered, and %zu key(s) are in charge now",
			          roots->trusted.now ? roots->trusted.now->member_count : (size_t)0);
	}
	/* AND WHAT IT ASKED SINCE THE ROOT LOG WAS RETIRED, in the same way (sec 1937). */
	for (i = 0; !roots->trusted.in_doubt && i < roots->asked_used; i++) {
		const struct fzn_node_roots_asked *const a = &roots->asked[i];
		const fzn_sign_ops_t *sign = NULL;
		const uint8_t *by = NULL;

		/* NOBODY HERE HAS A SAY ANY MORE, or not the key that asked: nothing to ask with. */
		if (!trusted_signer(roots, identity, identity_sign, a->remove, &by, &sign) || !fzn_ct_memeq(by, a->by, FZN_PUBKEY_LEN)
		    || !fzn_node_roots_stands(roots, a->by))
			continue;
		if (a->remove ? !fzn_trusted_set_member(roots->trusted.now, a->subject) : fzn_node_trusted_member(&roots->trusted, a->subject))
			continue;
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE, "key " KEY_FMT " was %s here and the trusted set does not have it: asked again",
		          KEY_ARG(a->subject), a->remove ? "taken out" : "put in charge");
		n += (size_t)(trusted_change(roots, store, identity, identity_sign, a->remove, a->subject, a->has_cut ? a->cut : NULL)
		              == FZN_NODE_ROOTS_OK);
	}
	/* A KEY THAT PUT THIS HOST OUT, TAKEN OUT BY ANOTHER: signed beside, sec 2032, so that a
	 * contact who heard both sides -- the thief's taking the others out and theirs taking it
	 * out -- finds one side with more of the estate behind it. In a fight too, which is when
	 * it counts. Each row once at the most, every signature making the next look anew. */
	for (i = 0; i < roots->trusted.count; i++) {
		uint8_t record[FZN_NODE_TRUSTED_MAX];
		const fzn_sign_ops_t *sign = NULL;
		const uint8_t *by = NULL;
		size_t len = 0;
		long at;

		if (!trusted_signer(roots, identity, identity_sign, 1, &by, &sign)
		    || (at = fzn_node_trusted_put_out_answer(&roots->trusted, by)) < 0)
			break;
		if (fzn_node_trusted_sign_beside(&roots->trusted, (size_t)at, by, sign, record, &len) != FZN_NODE_TRUSTED_MADE) {
			ROOTS_LOG(roots, "node/roots", FLOG_WARNING,
			          "a change taking out a key that put " KEY_FMT " out was not signed by it: the record would not be made",
			          KEY_ARG(by));
			break;
		}
		ROOTS_LOG(roots, "node/roots", FLOG_NOTE,
		          "a change taking out a key that put " KEY_FMT " out is signed by it too, so its side has more behind it",
		          KEY_ARG(by));
		if (trusted_out(roots, store, by, sign, record, len) != FZN_NODE_ROOTS_OK)
			break;
		n++;
	}
	if (roots->clock_us && (!roots->may_settle || roots->may_settle())) {
		settled = fzn_node_trusted_settle(&roots->trusted, roots->clock_us(), settled_saved, &s);
		if (settled)
			ROOTS_LOG(roots, "node/roots", FLOG_INFO, "%zu record(s) of the trusted set have stood long enough and are settled here",
			          settled);
	}
	return n;
}

/* A path of accepted adds from `from` to `to`, at most `left` long, as change
 * indices into `path` from position `depth`; its length, or 0 with none. An
 * add is followed only where the settled view accepted it, so a proof never
 * rests on an add this node judged its signer could not make. */
static size_t find_path(const fzn_node_roots_t *roots, const uint8_t *from, const uint8_t *to,
                        size_t depth, size_t left, size_t path[FZN_PROVISION_PROOF_MAX])
{
	size_t i, n;

	for (i = 0; left && i < roots->set.used; i++) {
		const fzn_root_change_t *c = &roots->set.changes[i];

		if (c->object != (uint8_t)FZN_OBJECT_ROOT_ADD
		    /* OR BOTH IN THE TRUSTED SET, which may have given back what the log let fall. */
		    || (!roots->view.add_ok[i]
		        && !(set_rules(roots) && fzn_node_roots_member(roots, c->signer) && fzn_node_roots_member(roots, c->subject)))
		    || !fzn_ct_memeq(c->signer, from, FZN_PUBKEY_LEN))
			continue;
		path[depth] = i;
		if (fzn_ct_memeq(c->subject, to, FZN_PUBKEY_LEN))
			return depth + 1u;
		n = find_path(roots, c->subject, to, depth + 1u, left - 1u, path);
		if (n)
			return n;
	}
	return 0;
}

/* THE PROOF THAT `target` IS A ROOT: the adds from the genesis to it, from the
 * store's copies -- the set keeps their fields and not their signatures.
 * None for the genesis itself. */
static fzn_node_roots_err_t build_proof(const fzn_node_roots_t *roots,
                                        const fzn_persist_ops_t *store,
                                        const uint8_t target[FZN_PUBKEY_LEN],
                                        uint8_t proof[FZN_PROVISION_PROOF_MAX]
                                                    [FZN_PROVISION_PROOF_ITEM_LEN],
                                        size_t *count)
{
	size_t path[FZN_PROVISION_PROOF_MAX];
	size_t i;

	*count = 0;
	/* BY THE SET, sec 1937: no proof at all. The device pins the key it was handed, and the
	 * set it is told of says whether that key is in charge. */
	if (set_rules(roots))
		return FZN_NODE_ROOTS_OK;
	if (!fzn_ct_memeq(roots->set.genesis, target, FZN_PUBKEY_LEN)) {
		*count = find_path(roots, roots->set.genesis, target, 0, FZN_PROVISION_PROOF_MAX,
		                   path);
		if (!*count)
			return FZN_NODE_ROOTS_NO_PROOF;
	}
	for (i = 0; i < *count; i++) {
		uint8_t blob[CHANGE_BLOB_MAX];
		size_t len = 0;

		if (!store->load(store->ctx, FZN_PERSIST_ROOT_CHANGE, roots->set.changes[path[i]].id,
		                 blob, sizeof(blob), &len)
		    || len != (size_t)FZN_PERSIST_HEAD_LEN + FZN_ROOT_ADD_LEN
		    || fzn_persist_head_check(blob, len, FZN_ROOT_ADD_LEN,
		                              (uint8_t)FZN_PERSIST_BLOB_ROOT_ADD) != FZN_PERSIST_OK)
			return FZN_NODE_ROOTS_STORE;
		memcpy(proof[i], blob + FZN_PERSIST_HEAD_LEN, FZN_ROOT_ADD_LEN);
	}
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_identity_root(fzn_node_roots_t *roots,
                                                  const fzn_persist_ops_t *store,
                                                  const uint8_t identity[FZN_PUBKEY_LEN],
                                                  uint8_t proof[FZN_PROVISION_PROOF_MAX]
                                                              [FZN_PROVISION_PROOF_ITEM_LEN],
                                                  fzn_node_authority_t *authority)
{
	size_t count = 0;
	fzn_node_roots_err_t err;

	if (!roots || !store || !store->load || !identity || !proof || !authority)
		return FZN_NODE_ROOTS_MALFORMED;
	/* THE GENESIS NEEDS NO PROOF and pairs as it always has. */
	if (fzn_ct_memeq(roots->set.genesis, identity, FZN_PUBKEY_LEN)
	    || !fzn_node_roots_stands(roots, identity))
		return FZN_NODE_ROOTS_NOT_ROOT;
	err = build_proof(roots, store, identity, proof, &count);
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	memset(authority, 0, sizeof(*authority));
	authority->proof = (const uint8_t (*)[FZN_PROVISION_PROOF_ITEM_LEN])proof;
	authority->proof_count = count;
	authority->by_set = count == 0u;
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_self_grant(fzn_node_roots_t *roots,
                                               const fzn_persist_ops_t *store,
                                               const uint8_t identity[FZN_PUBKEY_LEN],
                                               const fzn_cap_id_t *cap,
                                               uint8_t hop[FZN_HOP_LEN],
                                               uint8_t proof[FZN_PROVISION_PROOF_MAX]
                                                           [FZN_PROVISION_PROOF_ITEM_LEN],
                                               fzn_node_authority_t *authority)
{
	uint8_t act[FZN_ROOT_ACT_ID_LEN], head[FZN_ROOT_ACT_ID_LEN];
	size_t count = 0;
	int logged;
	fzn_node_roots_err_t err;

	if (!roots || !store || !store->load || !identity || !cap || !hop || !proof || !authority)
		return FZN_NODE_ROOTS_MALFORMED;
	if (!roots->key_held || !fzn_node_roots_stands(roots, roots->key))
		return FZN_NODE_ROOTS_NOT_ROOT;

	err = build_proof(roots, store, roots->key, proof, &count);
	if (err != FZN_NODE_ROOTS_OK)
		return err;

	/* THE GRANT, logged once. */
	if (fzn_chain_mint(roots->key, identity, cap, 0u, FZN_NO_EXPIRY, 1, roots->key_sign, hop)
	            != FZN_CHAIN_OK
	    || !roots->hash->hash(roots->hash->ctx, act, sizeof(act), hop, FZN_HOP_LEN))
		return FZN_NODE_ROOTS_REFUSED;
	/* ONCE: already in the key's stream, it is not appended again. */
	logged = roots->journal && fzn_node_journal_head(roots->journal, roots->key, head)
	         && fzn_node_journal_stands(roots->journal, roots->key, head, act);
	if (!logged) {
		err = fzn_node_roots_log_act(roots, store, roots->key, roots->key_sign,
		                             (uint8_t)FZN_ROOT_ACT_GRANT, hop, FZN_HOP_LEN);
		if (err != FZN_NODE_ROOTS_OK)
			return err;
	}

	memset(authority, 0, sizeof(*authority));
	authority->hops = (const uint8_t (*)[FZN_HOP_LEN])hop;
	authority->hop_count = 1u;
	authority->proof = (const uint8_t (*)[FZN_PROVISION_PROOF_ITEM_LEN])proof;
	authority->proof_count = count;
	authority->by_set = count == 0u && !fzn_ct_memeq(roots->set.genesis, roots->key, FZN_PUBKEY_LEN);
	return FZN_NODE_ROOTS_OK;
}

/* ---- the estate's k, sec 418 ----------------------------------------- */

uint8_t fzn_node_roots_quorum(const fzn_node_roots_t *roots, uint8_t fallback)
{
	uint8_t k = 0;

	if (!roots || roots->settings_used == 0u)
		return fallback;
	return fzn_quorum_winner_with((const uint8_t *)roots->settings, roots->settings_used,
	                              &roots->ops, roots->hash, &roots->scratch, &k, NULL)
	       ? k
	       : fallback;
}

fzn_node_roots_err_t fzn_node_roots_set_quorum(fzn_node_roots_t *roots,
                                               const fzn_persist_ops_t *store,
                                               const uint8_t identity[FZN_PUBKEY_LEN],
                                               const fzn_sign_ops_t *identity_sign, uint8_t k)
{
	uint8_t record[FZN_QUORUM_SET_LEN], replaces[FZN_ROOT_ACT_ID_LEN];
	const uint8_t *as = NULL, *follows = NULL;
	const fzn_sign_ops_t *sign = NULL;
	uint8_t current = 0;
	fzn_node_roots_err_t err;

	if (!roots || !store || k == 0u)
		return FZN_NODE_ROOTS_MALFORMED;
	if (!fzn_node_roots_acting(roots, identity, identity_sign, &as, &sign))
		return FZN_NODE_ROOTS_NOT_ROOT;
	/* WHAT IT REPLACES: the setting that wins now, so the change supersedes
	 * what this root saw -- lowering k included. */
	if (roots->settings_used
	    && fzn_quorum_winner_with((const uint8_t *)roots->settings, roots->settings_used,
	                              &roots->ops, roots->hash, &roots->scratch, &current,
	                              replaces))
		follows = replaces;
	if (fzn_quorum_set_issue(as, k, follows, sign, record) != FZN_ROOT_LOG_OK)
		return FZN_NODE_ROOTS_REFUSED;
	/* LOGGED FIRST, then learned, as a root change is. */
	err = fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_SETTING, record,
	                             sizeof(record));
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	return fzn_node_roots_learn(roots, store, record, sizeof(record));
}

/* ---- the estate's retention rules, sec 476 ------------------------------ */

struct gather {
	fzn_retain_rule_t *out;
	size_t cap, count, unread;
	/* For a removal: the canonical text sought, and the record found. */
	const char *seek;
	int found;
	uint8_t id[FZN_ROOT_ACT_ID_LEN];
};

static void gather_one(void *ctx, const char *text, size_t len,
                       const uint8_t id[FZN_ROOT_ACT_ID_LEN])
{
	struct gather *g = ctx;
	fzn_retain_rule_t rule;

	if (g->seek) {
		if (!g->found && strcmp(text, g->seek) == 0) {
			g->found = 1;
			memcpy(g->id, id, FZN_ROOT_ACT_ID_LEN);
		}
		return;
	}
	if (fzn_retain_parse(text, len, &rule) != FZN_RETAIN_OK) {
		g->unread++;
		return;
	}
	if (g->count < g->cap)
		g->out[g->count] = rule;
	g->count++;
}

fzn_node_roots_err_t fzn_node_roots_retention(const fzn_node_roots_t *roots,
                                              fzn_retain_rule_t *out, size_t cap, size_t *count,
                                              size_t *unread)
{
	struct gather g;

	if (!roots || (!out && cap) || !count || !unread)
		return FZN_NODE_ROOTS_MALFORMED;
	memset(&g, 0, sizeof(g));
	g.out = out;
	g.cap = cap;
	if (fzn_retention_current_with((const uint8_t *)roots->retention, roots->retention_used,
	                               &roots->judge, roots->hash, &roots->scratch, gather_one, &g)
	    < 0)
		return FZN_NODE_ROOTS_STORE;
	/* PASSED OVER, not dropped unseen: a rule past `cap` counts with one
	 * that will not read. */
	*count = g.count < cap ? g.count : cap;
	*unread = g.unread + (g.count - *count);
	return FZN_NODE_ROOTS_OK;
}

/* A RULE ADDED AGAIN after its removal must not be the record it was the
 * first time: signatures are deterministic, so the same setter, text and
 * `replaces` mint the same bytes, which its removal already replaces, and
 * the add would change nothing. So an add follows the removal of the same
 * text, when one stands unreplaced, and names it. sec 479. */
static int follows_removal(const fzn_node_roots_t *roots, const char *text, size_t len,
                           uint8_t id[FZN_ROOT_ACT_ID_LEN])
{
	uint8_t (*ids)[FZN_ROOT_ACT_ID_LEN] = roots->scratch.ids;
	size_t i, j, k;

	if (roots->retention_used > roots->scratch.capacity)
		return 0;

	for (i = 0; i < roots->retention_used; i++)
		if (!roots->hash->hash(roots->hash->ctx, ids[i], FZN_ROOT_ACT_ID_LEN,
		                       roots->retention[i], FZN_RETENTION_SET_LEN))
			return 0;
	for (i = 0; i < roots->retention_used; i++) {
		const uint8_t *r = roots->retention[i];
		int replaced = 0;

		/* A REMOVAL: no text. */
		if (r[FZN_RETENTION_SET_OFF_TEXT] != 0u)
			continue;
		for (k = 0; k < roots->retention_used && !replaced; k++)
			replaced = memcmp(roots->retention[k] + FZN_RETENTION_SET_OFF_REPLACES, ids[i],
			                  FZN_ROOT_ACT_ID_LEN)
			           == 0;
		if (replaced)
			continue;
		/* OF THIS TEXT: the record it removed carries it. */
		for (j = 0; j < roots->retention_used; j++) {
			const uint8_t *t = roots->retention[j] + FZN_RETENTION_SET_OFF_TEXT;

			if (memcmp(ids[j], r + FZN_RETENTION_SET_OFF_REPLACES, FZN_ROOT_ACT_ID_LEN) == 0
			    && memcmp(t, text, len) == 0 && (len == FZN_RETENTION_SET_TEXT_MAX || t[len] == 0u)) {
				memcpy(id, ids[i], FZN_ROOT_ACT_ID_LEN);
				return 1;
			}
		}
	}
	return 0;
}

fzn_node_roots_err_t fzn_node_roots_set_retention(fzn_node_roots_t *roots,
                                                  const fzn_persist_ops_t *store,
                                                  const uint8_t identity[FZN_PUBKEY_LEN],
                                                  const fzn_sign_ops_t *identity_sign,
                                                  const fzn_retain_rule_t *rule, int add)
{
	uint8_t record[FZN_RETENTION_SET_LEN];
	char text[FZN_RETAIN_TEXT_MAX];
	const uint8_t *as = NULL, *follows = NULL;
	const fzn_sign_ops_t *sign = NULL;
	struct gather g;
	size_t len = 0;
	fzn_node_roots_err_t err;

	if (!roots || !store || !rule
	    || fzn_retain_text(rule, text, sizeof(text), &len) != FZN_RETAIN_OK
	    || len >= FZN_RETENTION_SET_TEXT_MAX)
		return FZN_NODE_ROOTS_MALFORMED;
	if (!fzn_node_roots_acting(roots, identity, identity_sign, &as, &sign))
		return FZN_NODE_ROOTS_NOT_ROOT;
	/* IS IT CURRENT: by its canonical text, which is how it was minted. */
	memset(&g, 0, sizeof(g));
	g.seek = text;
	if (fzn_retention_current_with((const uint8_t *)roots->retention, roots->retention_used,
	                               &roots->judge, roots->hash, &roots->scratch, gather_one, &g)
	    < 0)
		return FZN_NODE_ROOTS_STORE;
	if (add && g.found)
		return FZN_NODE_ROOTS_HELD;
	if (!add && !g.found)
		return FZN_NODE_ROOTS_REFUSED;
	if (roots->retention_used >= roots->retention_capacity) {
		roots->retention_wanted = roots->retention_used + 1u;
		return FZN_NODE_ROOTS_FULL;
	}
	/* A REMOVAL REPLACES THE RECORD THAT CARRIES THE RULE, with no text;
	 * an add again follows the removal it undoes. */
	if (add && follows_removal(roots, text, len, g.id))
		follows = g.id;
	else if (!add)
		follows = g.id;
	if (fzn_retention_set_issue(as, add ? text : NULL, add ? len : 0u, follows, sign, record)
	    != FZN_ROOT_LOG_OK)
		return FZN_NODE_ROOTS_REFUSED;
	/* LOGGED FIRST, then learned, as a setting of k is. */
	err = fzn_node_roots_log_act(roots, store, as, sign, (uint8_t)FZN_ROOT_ACT_SETTING, record,
	                             sizeof(record));
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	return fzn_node_roots_learn(roots, store, record, sizeof(record));
}

/* ---- an admin's retention records, sec 479 ------------------------------ */

#define ADMIN_HOPS_MAX ((size_t)FZN_CHAIN_MAX_HOPS - 1u)
#define ADMIN_RETENTION_BODY(n) ((size_t)FZN_RETENTION_SET_LEN + 1u + ((size_t)(n) * FZN_HOP_LEN))
#define ADMIN_RETENTION_BLOB_MAX ((size_t)FZN_PERSIST_HEAD_LEN + ADMIN_RETENTION_BODY(ADMIN_HOPS_MAX))

/* Keep one record in memory, once. */
static fzn_root_log_err_t keep_retention(fzn_node_roots_t *roots, const uint8_t *record)
{
	size_t i;

	for (i = 0; i < roots->retention_used; i++)
		if (memcmp(roots->retention[i], record, FZN_RETENTION_SET_LEN) == 0)
			return FZN_ROOT_LOG_OK;
	if (roots->retention_used >= roots->retention_capacity) {
		roots->retention_wanted = roots->retention_used + 1u;
		return FZN_ROOT_LOG_ERR_FULL;
	}
	memcpy(roots->retention[roots->retention_used++], record, FZN_RETENTION_SET_LEN);
	return FZN_ROOT_LOG_OK;
}

/* Check one, admit its chain, and keep it in memory. */
static fzn_node_roots_err_t admit_admin_retention(fzn_node_roots_t *roots, const uint8_t *record,
                                                  size_t len, const uint8_t (*hops)[FZN_HOP_LEN],
                                                  size_t hop_count,
                                                  const uint8_t root[FZN_PUBKEY_LEN])
{
	fzn_chain_hop_t opened[FZN_CHAIN_MAX_HOPS];
	size_t i;

	if (!roots->revocations || !hops || hop_count == 0u || hop_count > ADMIN_HOPS_MAX)
		return FZN_NODE_ROOTS_REFUSED;
	if (fzn_retention_set_check(record, len, roots->sign) != FZN_ROOT_LOG_OK)
		return FZN_NODE_ROOTS_REFUSED;
	for (i = 0; i < hop_count; i++)
		if (fzn_hop_open(hops[i], FZN_HOP_LEN, &opened[i]) != FZN_CHAIN_OK)
			return FZN_NODE_ROOTS_REFUSED;
	/* THE CHAIN NAMES THE SETTER: `fzn_revocation_admin_admit` holds the
	 * chain's grantee to the key given, which is the record's setter. */
	if (fzn_revocation_admin_admit(roots->revocations, record + FZN_RETENTION_SET_OFF_SETTER,
	                               opened, hop_count, root, roots->sign)
	    != FZN_CHAIN_OK)
		return FZN_NODE_ROOTS_REFUSED;
	{
		fzn_root_log_err_t err = keep_retention(roots, record);

		if (err == FZN_ROOT_LOG_ERR_FULL)
			return FZN_NODE_ROOTS_FULL;
		if (err != FZN_ROOT_LOG_OK)
			return FZN_NODE_ROOTS_REFUSED;
	}
	return FZN_NODE_ROOTS_OK;
}

static fzn_node_roots_err_t save_admin_retention(const fzn_node_roots_t *roots,
                                                 const fzn_persist_ops_t *store,
                                                 const uint8_t *record,
                                                 const uint8_t (*hops)[FZN_HOP_LEN],
                                                 size_t hop_count)
{
	static uint8_t blob[ADMIN_RETENTION_BLOB_MAX];
	uint8_t id[FZN_ROOT_ACT_ID_LEN];
	uint32_t wrote = 0;

	/* THE BODY BUILT BY THE GENERATED BUILDER, sec 1397, the hops as
	 * they are held. */
	if (!store->save || hop_count > ADMIN_HOPS_MAX
	    || !roots->hash->hash(roots->hash->ctx, id, sizeof(id), record, FZN_RETENTION_SET_LEN)
	    || fzn_persist_head_write(blob, sizeof(blob), ADMIN_RETENTION_BODY(hop_count),
	                              FZN_PERSIST_BLOB_ADMIN_RETENTION)
	               != FZN_PERSIST_OK
	    || fzn_persist_wire_fzn_persist_admin_retention_body_build(
	               blob + FZN_PERSIST_HEAD_LEN, (uint32_t)ADMIN_RETENTION_BODY(hop_count), record,
	               hop_count ? &hops[0][0] : NULL, (uint32_t)(hop_count * FZN_HOP_LEN), &wrote)
	               != SITU_OK)
		return FZN_NODE_ROOTS_NOT_SAVED;
	/* FILED UNDER THE RECORD'S OWN ID, as a root record is. */
	if (!store->save(store->ctx, FZN_PERSIST_ADMIN_RETENTION, id, blob,
	                 FZN_PERSIST_HEAD_LEN + ADMIN_RETENTION_BODY(hop_count)))
		return FZN_NODE_ROOTS_NOT_SAVED;
	return FZN_NODE_ROOTS_OK;
}

int fzn_node_roots_admin_retention_get(const fzn_persist_ops_t *store,
                                       const uint8_t subject[FZN_PUBKEY_LEN],
                                       uint8_t record[FZN_RETENTION_SET_LEN],
                                       uint8_t (*hops)[FZN_HOP_LEN], size_t *hop_count)
{
	static uint8_t blob[ADMIN_RETENTION_BLOB_MAX];
	const uint8_t *body = blob + FZN_PERSIST_HEAD_LEN;
	size_t len = 0, n;
	situ_msg_t m;
	situ_view_t b, e;
	uint32_t need = 0;

	/* READ AS THE SCHEMA SAYS, sec 1397: one to seven hops, EXACTLY THEM. */
	if (!store || !store->load || !subject || !record || !hops || !hop_count
	    || !store->load(store->ctx, FZN_PERSIST_ADMIN_RETENTION, subject, blob, sizeof(blob),
	                    &len)
	    || len < FZN_PERSIST_HEAD_LEN + ADMIN_RETENTION_BODY(1)
	    || fzn_persist_wire_fzn_persist_admin_retention_body_required(body, (uint32_t)(len - FZN_PERSIST_HEAD_LEN),
	                                                                  &need)
	               != SITU_OK
	    || fzn_persist_head_check(blob, len, need, FZN_PERSIST_BLOB_ADMIN_RETENTION) != FZN_PERSIST_OK)
		return 0;
	situ_msg_init(&m, blob, (uint32_t)len);
	if (fzn_persist_wire_fzn_persist_admin_retention_body_view(&m, FZN_PERSIST_HEAD_LEN, need, &b) != SITU_OK
	    || fzn_persist_wire_fzn_persist_admin_retention_body_validate(b) != SITU_OK)
		return 0;
	n = fzn_persist_wire_fzn_persist_admin_retention_body_hop_count_get(b);
	if (n == 0u || n > ADMIN_HOPS_MAX
	    || fzn_persist_wire_fzn_persist_admin_retention_body_hops_at(b, 0u, &e) != SITU_OK)
		return 0;
	memcpy(record, fzn_persist_wire_fzn_persist_admin_retention_body_record_ptr(b), FZN_RETENTION_SET_LEN);
	memcpy(hops, situ_base(e), n * FZN_HOP_LEN);
	*hop_count = n;
	return 1;
}

fzn_node_roots_err_t fzn_node_roots_learn_admin_retention(
        fzn_node_roots_t *roots, const fzn_persist_ops_t *store, const uint8_t *record,
        size_t len, const uint8_t (*hops)[FZN_HOP_LEN], size_t hop_count,
        const uint8_t root[FZN_PUBKEY_LEN])
{
	fzn_node_roots_err_t err;

	if (!roots || !store || !record || !root)
		return FZN_NODE_ROOTS_MALFORMED;
	err = admit_admin_retention(roots, record, len, hops, hop_count, root);
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	return save_admin_retention(roots, store, record, hops, hop_count);
}

fzn_node_roots_err_t fzn_node_roots_load_admin_retention(fzn_node_roots_t *roots,
                                                         const fzn_persist_ops_t *store,
                                                         const uint8_t root[FZN_PUBKEY_LEN],
                                                         size_t *count)
{
	static uint8_t own[FZN_NODE_ROOT_RETENTION_MAX * FZN_PUBKEY_LEN];
	static uint8_t hops[ADMIN_HOPS_MAX][FZN_HOP_LEN];
	uint8_t record[FZN_RETENTION_SET_LEN];
	uint8_t *subjects;
	size_t found = 0, i, n = 0, room;

	if (!roots || !store || !store->list || !root || !count)
		return FZN_NODE_ROOTS_MALFORMED;
	subjects = roots->subjects ? roots->subjects : own;
	room = roots->subjects ? roots->subjects_capacity : FZN_NODE_ROOT_RETENTION_MAX;
	*count = 0;
	if (!store->list(store->ctx, FZN_PERSIST_ADMIN_RETENTION, subjects, room, &found))
		return FZN_NODE_ROOTS_STORE;
	for (i = 0; i < found; i++) {
		fzn_node_roots_err_t err;

		if (!fzn_node_roots_admin_retention_get(store, subjects + (i * (size_t)FZN_PUBKEY_LEN),
		                                        record, hops, &n))
			return FZN_NODE_ROOTS_STORE;
		err = admit_admin_retention(roots, record, sizeof(record),
		                            (const uint8_t (*)[FZN_HOP_LEN])hops, n, root);
		if (err == FZN_NODE_ROOTS_FULL)
			return err;
		if (err != FZN_NODE_ROOTS_OK)
			return FZN_NODE_ROOTS_STORE;
		(*count)++;
	}
	return FZN_NODE_ROOTS_OK;
}

fzn_node_roots_err_t fzn_node_roots_set_retention_as_admin(
        fzn_node_roots_t *roots, const fzn_persist_ops_t *store,
        const uint8_t identity[FZN_PUBKEY_LEN], const fzn_sign_ops_t *identity_sign,
        const uint8_t (*hops)[FZN_HOP_LEN], size_t hop_count, const uint8_t root[FZN_PUBKEY_LEN],
        const fzn_retain_rule_t *rule, int add)
{
	uint8_t record[FZN_RETENTION_SET_LEN];
	char text[FZN_RETAIN_TEXT_MAX];
	struct gather g;
	size_t len = 0, before;
	fzn_node_roots_err_t err;

	if (!roots || !store || !identity || !identity_sign || !hops || !hop_count || !root || !rule
	    || fzn_retain_text(rule, text, sizeof(text), &len) != FZN_RETAIN_OK
	    || len >= FZN_RETENTION_SET_TEXT_MAX)
		return FZN_NODE_ROOTS_MALFORMED;
	memset(&g, 0, sizeof(g));
	g.seek = text;
	if (fzn_retention_current_with((const uint8_t *)roots->retention, roots->retention_used,
	                               &roots->judge, roots->hash, &roots->scratch, gather_one, &g)
	    < 0)
		return FZN_NODE_ROOTS_STORE;
	if (add && g.found)
		return FZN_NODE_ROOTS_HELD;
	if (!add && !g.found)
		return FZN_NODE_ROOTS_REFUSED;
	if (fzn_retention_set_issue(identity, add ? text : NULL, add ? len : 0u,
	                            (!add || follows_removal(roots, text, len, g.id)) ? g.id : NULL,
	                            identity_sign, record)
	    != FZN_ROOT_LOG_OK)
		return FZN_NODE_ROOTS_REFUSED;
	before = roots->retention_used;
	err = admit_admin_retention(roots, record, sizeof(record), hops, hop_count, root);
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	/* STANDING, not merely holding a chain: a record by an admin the
	 * revocations do not stand up would be minted and count for nothing.
	 * The chain admitted stays; the record kept is let go. */
	if (!fzn_revocation_admin_stands(roots->revocations, identity)) {
		roots->retention_used = before;
		return FZN_NODE_ROOTS_NOT_ROOT;
	}
	err = save_admin_retention(roots, store, record, hops, hop_count);
	if (err != FZN_NODE_ROOTS_OK)
		return err;
	/* AND LOGGED AS THE ADMIN'S ACT, sec 505, which puts it in the
	 * admin's journal: the vote stream carried it until the journal took
	 * over, and nothing logged it, so with the stream gone it would never
	 * have left this node. */
	return fzn_node_roots_log_act(roots, store, identity, identity_sign,
	                              (uint8_t)FZN_ROOT_ACT_SETTING, record, sizeof(record));
}
