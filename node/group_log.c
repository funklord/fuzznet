/* A group's log: project.md sec 626, and the header. */
#include "group_log.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "../wire/bytes.h"
#include "../wire/generated/group_act_record_build.h"
#include "scratch.h"
#include "types.h"

/* A GROUP'S ROOM, allocated at its function's first call and kept (sec
 * 1826): fzn_group_t is 7 MiB, and a static one each in the daemon's
 * functions made its statics too large to start where memory is smaller.
 * NULL when there is no memory, which each caller refuses. */
static inline fzn_group_t *group_room(fzn_group_t **room)
{
	/* GIVEN BACK when idle (sec 1828): each caller loads it before reading. */
	return fzn_scratch((void **)room, sizeof(**room));
}

void fzn_group_copy(fzn_group_t *to, const fzn_group_t *from)
{
	memcpy(to, from, offsetof(fzn_group_t, members));
	memcpy(to->members, from->members, from->n_members * sizeof(from->members[0]));
	memcpy(&to->n_members, &from->n_members,
	       offsetof(fzn_group_t, hosts) - offsetof(fzn_group_t, n_members));
	memcpy(to->hosts, from->hosts, from->n_hosts * sizeof(from->hosts[0]));
	memcpy(&to->n_hosts, &from->n_hosts, offsetof(fzn_group_t, outs) - offsetof(fzn_group_t, n_hosts));
	memcpy(to->outs, from->outs, from->n_outs * sizeof(from->outs[0]));
}

/* A GROUP EMPTIED, its two tables as far as nothing: what a replay starts from. */
static void group_clear(fzn_group_t *g)
{
	memset(g, 0, offsetof(fzn_group_t, members));
	memset(&g->n_members, 0, offsetof(fzn_group_t, hosts) - offsetof(fzn_group_t, n_members));
	memset(&g->n_hosts, 0, offsetof(fzn_group_t, outs) - offsetof(fzn_group_t, n_hosts));
}

const char *fzn_group_log_err_str(fzn_group_log_err_t err)
{
	switch (err) {
	case FZN_GROUP_LOG_OK:
		return "ok";
	case FZN_GROUP_LOG_ERR_MALFORMED:
		return "malformed";
	case FZN_GROUP_LOG_ERR_REFUSED:
		return "not an act, or its signature does not hold";
	case FZN_GROUP_LOG_ERR_NOT_NEXT:
		return "it does not follow the log";
	case FZN_GROUP_LOG_ERR_DENIED:
		return "its signer may not make it";
	case FZN_GROUP_LOG_ERR_MOOT:
		return "it changes nothing";
	case FZN_GROUP_LOG_ERR_FULL:
		return "full";
	case FZN_GROUP_LOG_ERR_ABSENT:
		return "no such group or act";
	case FZN_GROUP_LOG_ERR_GAP:
		return "acts before it are missing";
	case FZN_GROUP_LOG_ERR_BACKEND:
		return "the store refused";
	case FZN_GROUP_LOG_ERR_OUT:
		return "its signer's person took that device out";
	}
	return "unknown";
}

/* ---- the group an act log says ------------------------------------------ */

static size_t find(const uint8_t (*keys)[FZN_PUBKEY_LEN], size_t n, const uint8_t *key)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (memcmp(keys[i], key, FZN_PUBKEY_LEN) == 0)
			return i;
	return n;
}

static void drop_at(uint8_t (*keys)[FZN_PUBKEY_LEN], size_t *n, size_t i)
{
	memmove(keys[i], keys[i + 1u], (*n - i - 1u) * FZN_PUBKEY_LEN);
	(*n)--;
}

int fzn_group_outweighs(const fzn_group_weight_t *a, const fzn_group_weight_t *b)
{
	if (a->admins_out != b->admins_out)
		return a->admins_out > b->admins_out ? 1 : -1;
	if (a->members_out != b->members_out)
		return a->members_out > b->members_out ? 1 : -1;
	return 0;
}

int fzn_group_is_member(const fzn_group_t *g, const uint8_t root[FZN_PUBKEY_LEN])
{
	return g && root
	       && find((const uint8_t (*)[FZN_PUBKEY_LEN])g->members, g->n_members, root)
	                  < g->n_members;
}

int fzn_group_is_admin(const fzn_group_t *g, const uint8_t root[FZN_PUBKEY_LEN])
{
	return g && root
	       && find((const uint8_t (*)[FZN_PUBKEY_LEN])g->admins, g->n_admins, root)
	                  < g->n_admins;
}

const fzn_group_host_t *fzn_group_host(const fzn_group_t *g, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!g || !key)
		return NULL;
	for (i = 0; i < g->n_hosts; i++)
		if (memcmp(g->hosts[i].key, key, FZN_PUBKEY_LEN) == 0)
			return &g->hosts[i];
	return NULL;
}

const fzn_group_out_t *fzn_group_out(const fzn_group_t *g, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!g || !key)
		return NULL;
	for (i = 0; i < g->n_outs; i++)
		if (memcmp(g->outs[i].key, key, FZN_PUBKEY_LEN) == 0)
			return &g->outs[i];
	return NULL;
}

const fzn_group_out_t *fzn_group_out_of(const fzn_group_t *g, const uint8_t owner[FZN_PUBKEY_LEN],
                                        const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!g || !owner || !key)
		return NULL;
	for (i = 0; i < g->n_outs; i++)
		if (memcmp(g->outs[i].key, key, FZN_PUBKEY_LEN) == 0 && memcmp(g->outs[i].owner, owner, FZN_PUBKEY_LEN) == 0)
			return &g->outs[i];
	return NULL;
}

const uint8_t *fzn_group_commit(const fzn_group_t *g, uint32_t epoch)
{
	const fzn_group_commit_t *c;

	if (!g || epoch == 0u)
		return NULL;
	c = &g->commits[epoch % FZN_GROUP_EPOCHS_KEPT];
	return c->epoch == epoch ? c->commit : NULL;
}

int fzn_group_epoch_commit(const fzn_hash_ops_t *hash, const uint8_t id[FZN_GROUP_ID_LEN],
                           uint32_t epoch, const uint8_t secret[FZN_GROUP_SECRET_LEN],
                           uint8_t out[32])
{
	static const char label[] = "fuzznet group epoch";
	uint8_t in[sizeof(label) - 1u + FZN_GROUP_ID_LEN + 4u + FZN_GROUP_SECRET_LEN];
	int ok;

	if (!hash || !hash->hash || !id || !secret || !out)
		return 0;
	memcpy(in, label, sizeof(label) - 1u);
	memcpy(in + sizeof(label) - 1u, id, FZN_GROUP_ID_LEN);
	fzn_put_be32(in + sizeof(label) - 1u + FZN_GROUP_ID_LEN, epoch);
	memcpy(in + sizeof(label) - 1u + FZN_GROUP_ID_LEN + 4u, secret, FZN_GROUP_SECRET_LEN);
	ok = hash->hash(hash->ctx, out, 32u, in, sizeof(in));
	memset(in, 0, sizeof(in));
	return ok;
}

/* A MEMBER'S HOSTS GO WITH THEM: removed or left, none is sealed another
 * epoch. */
static void drop_hosts_of(fzn_group_t *g, const uint8_t *owner)
{
	size_t i = 0;

	while (i < g->n_hosts) {
		if (memcmp(g->hosts[i].owner, owner, FZN_PUBKEY_LEN) != 0) {
			i++;
			continue;
		}
		memmove(&g->hosts[i], &g->hosts[i + 1u], (g->n_hosts - i - 1u) * sizeof(g->hosts[0]));
		g->n_hosts--;
	}
}

static fzn_group_log_err_t add_host(fzn_group_t *g, const uint8_t *owner, const uint8_t *key,
                                    uint32_t seq)
{
	fzn_group_host_t *h;

	if (fzn_group_host(g, key))
		return FZN_GROUP_LOG_ERR_MOOT;
	if (g->n_hosts == FZN_GROUP_HOSTS_MAX)
		return FZN_GROUP_LOG_ERR_FULL;
	h = &g->hosts[g->n_hosts++];
	memcpy(h->owner, owner, FZN_PUBKEY_LEN);
	memcpy(h->key, key, FZN_PUBKEY_LEN);
	h->seq = seq;
	h->joined_epoch = g->epoch;
	h->keyed_epoch = 0u;
	h->backfilled_to = g->epoch;
	return FZN_GROUP_LOG_OK;
}

/* A HOST TAKEN OUT, or let back, sec 2052: by an admin, or by a host of its
 * own member's that is not itself out. Out, it is unlisted, kept among the
 * outs, and a new epoch begins that is sealed to everyone else; let back, it
 * leaves the outs and names itself again, as any host does. OUT AS THE
 * MEMBER'S IT WAS LISTED FOR, sec 2221, and no other's: one listed for somebody
 * whose device it is not was taken out by them, and could then never be named
 * by its own person. An admin lets it back whoever's it was taken out as, its
 * own person as theirs. */
static fzn_group_log_err_t host_out(fzn_group_t *g, const fzn_group_act_t *a)
{
	const uint8_t *by = a->signer.owner;
	const fzn_group_host_t *listed = fzn_group_host(g, a->subject);
	const int admin = fzn_group_is_admin(g, by);
	size_t i, was = 0, back = 0;

	if (a->value > 1u)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (!fzn_group_is_member(g, by) || fzn_group_out_of(g, by, fzn_contact_device_key(&a->signer)))
		return FZN_GROUP_LOG_ERR_DENIED;
	if (!a->value) {
		for (i = 0; i < g->n_outs;) {
			if (memcmp(g->outs[i].key, a->subject, FZN_PUBKEY_LEN) != 0) {
				i++;
				continue;
			}
			was++;
			if (!admin && memcmp(g->outs[i].owner, by, FZN_PUBKEY_LEN) != 0) {
				i++;
				continue;
			}
			memmove(&g->outs[i], &g->outs[i + 1u], (g->n_outs - i - 1u) * sizeof(g->outs[0]));
			g->n_outs--;
			back++;
		}
		return back ? FZN_GROUP_LOG_OK : was || (listed && !admin && memcmp(by, listed->owner, FZN_PUBKEY_LEN) != 0)
		                                         ? FZN_GROUP_LOG_ERR_DENIED
		                                         : FZN_GROUP_LOG_ERR_MOOT;
	}
	if (!listed)
		return !fzn_group_out(g, a->subject) || admin || fzn_group_out_of(g, by, a->subject) ? FZN_GROUP_LOG_ERR_MOOT
		                                                                                     : FZN_GROUP_LOG_ERR_DENIED;
	if (!admin && memcmp(by, listed->owner, FZN_PUBKEY_LEN) != 0)
		return FZN_GROUP_LOG_ERR_DENIED;
	if (!fzn_group_out_of(g, listed->owner, a->subject)) {
		if (g->n_outs == FZN_GROUP_HOSTS_MAX)
			return FZN_GROUP_LOG_ERR_FULL;
		memcpy(g->outs[g->n_outs].owner, listed->owner, FZN_PUBKEY_LEN);
		memcpy(g->outs[g->n_outs].key, listed->key, FZN_PUBKEY_LEN);
		g->n_outs++;
	}
	i = (size_t)(listed - g->hosts);
	memmove(&g->hosts[i], &g->hosts[i + 1u], (g->n_hosts - i - 1u) * sizeof(g->hosts[0]));
	g->n_hosts--;
	g->epoch++;
	return FZN_GROUP_LOG_OK;
}

/* A LISTED HOST NAMED AGAIN, sec 803: its entry points at the act at `seq`,
 * whose prekey later boxes are sealed to. `holds` keeps what the log gave
 * it; otherwise it is given the current epoch and the older ones again.
 *
 * LISTED FOR ANOTHER, sec 2221, it is `owner`'s from here on: this act is
 * signed by the host's own key and names whose it is, where the listing may be
 * an ADD's, which is the adder's word -- anybody signs a chain to any key, so a
 * member's estate could name somebody else's device as its own. The epochs the
 * group gave the other member before its owner joined are not owed to it. */
static fzn_group_log_err_t rename_host(fzn_group_t *g, const uint8_t *owner, const uint8_t *key,
                                       uint32_t seq, int holds)
{
	fzn_group_host_t *h = (fzn_group_host_t *)fzn_group_host(g, key);

	if (!h)
		return FZN_GROUP_LOG_ERR_MOOT;
	if (memcmp(h->owner, owner, FZN_PUBKEY_LEN) != 0) {
		memcpy(h->owner, owner, FZN_PUBKEY_LEN);
		h->joined_epoch = g->epoch;
	}
	h->seq = seq;
	if (!holds) {
		h->keyed_epoch = 0u;
		h->backfilled_to = g->epoch;
	}
	return FZN_GROUP_LOG_OK;
}

uint32_t fzn_group_backfill_next(const fzn_group_t *g, const fzn_group_host_t *h)
{
	uint32_t e;

	if (!g || !h)
		return 0u;
	for (e = h->backfilled_to; e > 1u;)
		if (fzn_group_commit(g, --e))
			return e;
	return 0u;
}

/* AN EPOCH'S SECRET SEALED TO HOSTS, sec 627. The first KEYS act for the
 * current epoch fixes its commitment; every later one, for that epoch or a
 * kept older one, must carry the same. Each box is for a listed host: for
 * the current epoch one not yet given it, for an older one a host that
 * joined after it, and only while the group backfills. */
static fzn_group_log_err_t keys(fzn_group_t *g, const fzn_group_act_t *a)
{
	uint32_t e = (uint32_t)a->value;
	const uint8_t *commit = fzn_group_commit(g, e);
	size_t n = a->payload_len / FZN_GROUP_KEY_ENTRY_LEN, i, fresh = 0;
	fzn_group_host_t *h;

	if (!fzn_group_is_member(g, a->signer.owner)
	    || !fzn_group_host(g, fzn_contact_device_key(&a->signer)))
		return FZN_GROUP_LOG_ERR_DENIED;
	if (a->value == 0u || a->value > g->epoch || n == 0u || n > FZN_GROUP_KEYS_PER_ACT
	    || a->payload_len % FZN_GROUP_KEY_ENTRY_LEN != 0u)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (commit ? memcmp(commit, a->subject, 32u) != 0 : e != g->epoch)
		return FZN_GROUP_LOG_ERR_DENIED;
	for (i = 0; i < n; i++) {
		h = (fzn_group_host_t *)fzn_group_host(g, a->payload + i * FZN_GROUP_KEY_ENTRY_LEN);
		if (!h)
			return FZN_GROUP_LOG_ERR_DENIED;
		/* AN EPOCH BEFORE IT JOINED only while the group backfills; one of
		 * its own, which a host named again may have lost (sec 803),
		 * always. */
		if (e < g->epoch && !g->backfill && e < h->joined_epoch)
			return FZN_GROUP_LOG_ERR_DENIED;
		if (e == g->epoch && h->keyed_epoch != e) {
			h->keyed_epoch = e;
			fresh++;
		} else if (e < g->epoch) {
			/* NEWEST FIRST, one epoch at a time: an epoch it holds is
			 * moot, one skipped is refused. */
			if (e >= h->backfilled_to)
				return FZN_GROUP_LOG_ERR_MOOT;
			/* THE NEXT ONE WITH A SECRET TO GIVE, sec 1523: an epoch never
			 * keyed between is stepped over. Refusing the step left a host
			 * listed again after a fork without the epochs before a gap --
			 * fuzzypickles' dag, at 4, never given 2 past an unkeyed 3. */
			if (e != fzn_group_backfill_next(g, h))
				return FZN_GROUP_LOG_ERR_DENIED;
			h->backfilled_to = e;
			fresh++;
		}
	}
	if (!commit) {
		g->commits[e % FZN_GROUP_EPOCHS_KEPT].epoch = e;
		memcpy(g->commits[e % FZN_GROUP_EPOCHS_KEPT].commit, a->subject, 32u);
		fresh++;
	}
	return !fresh ? FZN_GROUP_LOG_ERR_MOOT : FZN_GROUP_LOG_OK;
}

/* MORE THAN HALF of the admins: 1 of 1, 2 of 2, 2 of 3, 3 of 4. */
static size_t majority(const fzn_group_t *g)
{
	return g->n_admins / 2u + 1u;
}

/* A PROPOSAL CARRIED: the admin set changed -- if its subject still fits --
 * and every open proposal ended. */
static void enact(fzn_group_t *g, const fzn_group_proposal_t *p)
{
	size_t i = find((const uint8_t (*)[FZN_PUBKEY_LEN])g->admins, g->n_admins, p->subject);

	if (p->kind == FZN_GROUP_ACT_ADMIN_ADD) {
		if (i == g->n_admins && fzn_group_is_member(g, p->subject)
		    && g->n_admins < FZN_GROUP_ADMINS_MAX)
			memcpy(g->admins[g->n_admins++], p->subject, FZN_PUBKEY_LEN);
	} else if (i < g->n_admins && g->n_admins > 1u) {
		drop_at(g->admins, &g->n_admins, i);
	}
	g->n_proposals = 0;
}

/* AN APPROVAL BY `who` of proposal `k`, carried when it reaches a
 * majority. */
static fzn_group_log_err_t approve(fzn_group_t *g, size_t k, const uint8_t *who)
{
	fzn_group_proposal_t *p = &g->proposals[k];

	if (find((const uint8_t (*)[FZN_PUBKEY_LEN])p->approvals, p->n_approvals, who)
	    < p->n_approvals)
		return FZN_GROUP_LOG_ERR_MOOT;
	memcpy(p->approvals[p->n_approvals++], who, FZN_PUBKEY_LEN);
	if (p->n_approvals >= majority(g)) {
		fzn_group_proposal_t carried = *p;

		enact(g, &carried);
	}
	return FZN_GROUP_LOG_OK;
}

static fzn_group_log_err_t judge(fzn_group_t *g, const fzn_group_act_t *a, const uint8_t *hash)
{
	const uint8_t *by = a->signer.owner;
	size_t i, k;

	switch (a->kind) {
	case FZN_GROUP_ACT_ADD:
		if (!fzn_group_is_admin(g, by))
			return FZN_GROUP_LOG_ERR_DENIED;
		if (fzn_group_is_member(g, a->subject))
			return FZN_GROUP_LOG_ERR_MOOT;
		if (g->n_members == FZN_GROUP_MEMBERS_MAX)
			return FZN_GROUP_LOG_ERR_FULL;
		memcpy(g->members[g->n_members++], a->subject, FZN_PUBKEY_LEN);
		g->epoch++;
		/* THE MEMBER'S HOSTS THE ADDER KNEW, named with them at the new epoch
		 * (sec 2040), each as its own HOST act would have named it; one listed
		 * already is passed over. */
		{
			static fzn_contact_device_t h;
			size_t hosts = fzn_group_act_hosts_count(a);
			fzn_group_log_err_t err;

			for (i = 0; i < hosts; i++) {
				if (fzn_group_act_host_at(a, i, &h) != FZN_GROUP_ACT_OK
				    || memcmp(h.owner, a->subject, FZN_PUBKEY_LEN) != 0)
					return FZN_GROUP_LOG_ERR_MALFORMED;
				/* ONE TAKEN OUT stays out, sec 2052: the adder's entry for it
				 * may be older than the act that took it out. Whoever's it was
				 * taken out as: its own HOST act says otherwise (sec 2221). */
				if (fzn_group_out(g, fzn_contact_device_key(&h)))
					continue;
				err = add_host(g, a->subject, fzn_contact_device_key(&h), a->seq);
				if (err != FZN_GROUP_LOG_OK && err != FZN_GROUP_LOG_ERR_MOOT)
					return err;
			}
		}
		return FZN_GROUP_LOG_OK;
	case FZN_GROUP_ACT_REMOVE:
	case FZN_GROUP_ACT_LEAVE:
		if (a->kind == FZN_GROUP_ACT_REMOVE ? !fzn_group_is_admin(g, by)
		                                    : memcmp(by, a->subject, FZN_PUBKEY_LEN) != 0)
			return FZN_GROUP_LOG_ERR_DENIED;
		i = find((const uint8_t (*)[FZN_PUBKEY_LEN])g->members, g->n_members, a->subject);
		if (i == g->n_members)
			return FZN_GROUP_LOG_ERR_MOOT;
		if (fzn_group_is_admin(g, a->subject)) {
			/* AN ADMIN is removed as an admin first, by a majority; and
			 * the last one may not leave while others are in the group.
			 * ALONE, it may, sec 1096: the group ends, and a host that
			 * held it learns so -- a delete that wrote nothing let a
			 * member's old copy give the group back. */
			if (a->kind == FZN_GROUP_ACT_REMOVE || (g->n_admins == 1u && g->n_members > 1u))
				return FZN_GROUP_LOG_ERR_DENIED;
			drop_at(g->admins, &g->n_admins,
			        find((const uint8_t (*)[FZN_PUBKEY_LEN])g->admins, g->n_admins,
			             a->subject));
			g->n_proposals = 0;
		}
		drop_at(g->members, &g->n_members, i);
		drop_hosts_of(g, a->subject);
		g->epoch++;
		return FZN_GROUP_LOG_OK;
	case FZN_GROUP_ACT_ADMIN_ADD:
	case FZN_GROUP_ACT_ADMIN_REMOVE:
		if (!fzn_group_is_admin(g, by))
			return FZN_GROUP_LOG_ERR_DENIED;
		if (a->kind == FZN_GROUP_ACT_ADMIN_ADD
		            ? !fzn_group_is_member(g, a->subject) || fzn_group_is_admin(g, a->subject)
		            : !fzn_group_is_admin(g, a->subject) || g->n_admins == 1u)
			return FZN_GROUP_LOG_ERR_MOOT;
		/* THE SAME CHANGE PROPOSED AGAIN is an approval of the first. */
		for (k = 0; k < g->n_proposals; k++)
			if (g->proposals[k].kind == a->kind
			    && memcmp(g->proposals[k].subject, a->subject, FZN_PUBKEY_LEN) == 0)
				return approve(g, k, by);
		if (a->kind == FZN_GROUP_ACT_ADMIN_ADD && g->n_admins == FZN_GROUP_ADMINS_MAX)
			return FZN_GROUP_LOG_ERR_FULL;
		if (g->n_proposals == FZN_GROUP_PROPOSALS_MAX)
			return FZN_GROUP_LOG_ERR_FULL;
		k = g->n_proposals++;
		memset(&g->proposals[k], 0, sizeof(g->proposals[k]));
		memcpy(g->proposals[k].hash, hash, 32u);
		g->proposals[k].kind = a->kind;
		memcpy(g->proposals[k].subject, a->subject, FZN_PUBKEY_LEN);
		return approve(g, k, by);
	case FZN_GROUP_ACT_APPROVE:
		if (!fzn_group_is_admin(g, by))
			return FZN_GROUP_LOG_ERR_DENIED;
		for (k = 0; k < g->n_proposals; k++)
			if (memcmp(g->proposals[k].hash, a->subject, 32u) == 0)
				return approve(g, k, by);
		return FZN_GROUP_LOG_ERR_MOOT;
	case FZN_GROUP_ACT_SET:
		if (!fzn_group_is_admin(g, by))
			return FZN_GROUP_LOG_ERR_DENIED;
		/* ITS NAME, sec 2142. ITS LENGTH ALONE JUDGED: every host must read the
		 * log alike, and which signs a name may hold is each host's rule, which
		 * may change; one that cannot show the name keeps its own. */
		if (a->setting == FZN_GROUP_SETTING_NAME) {
			const size_t n = a->payload_len ? a->payload_len - 1u : 0u;

			if (a->value || !n || n > FZN_GROUP_NAME_MAX || a->payload[0] != FZN_GROUP_NAME_VERSION)
				return FZN_GROUP_LOG_ERR_MALFORMED;
			if (g->name_len == n && memcmp(g->name, a->payload + 1, n) == 0)
				return FZN_GROUP_LOG_ERR_MOOT;
			memset(g->name, 0, sizeof(g->name));
			memcpy(g->name, a->payload + 1, n);
			g->name_len = (uint8_t)n;
			return FZN_GROUP_LOG_OK;
		}
		/* ITS PICTURE, sec 2265, by its hash: whether anybody has the bytes is
		 * nothing the log is judged by. */
		if (a->setting == FZN_GROUP_SETTING_PICTURE) {
			if (a->value || a->payload_len != 1u + FZN_GROUP_PICTURE_LEN || a->payload[0] != FZN_GROUP_PICTURE_VERSION)
				return FZN_GROUP_LOG_ERR_MALFORMED;
			if (memcmp(g->picture, a->payload + 1, FZN_GROUP_PICTURE_LEN) == 0)
				return FZN_GROUP_LOG_ERR_MOOT;
			memcpy(g->picture, a->payload + 1, FZN_GROUP_PICTURE_LEN);
			return FZN_GROUP_LOG_OK;
		}
		if (a->setting != FZN_GROUP_SETTING_BACKFILL || a->value > 1u)
			return FZN_GROUP_LOG_ERR_MALFORMED;
		if (g->backfill == (uint8_t)a->value)
			return FZN_GROUP_LOG_ERR_MOOT;
		g->backfill = (uint8_t)a->value;
		return FZN_GROUP_LOG_OK;
	case FZN_GROUP_ACT_HOST:
		if (!fzn_group_is_member(g, by))
			return FZN_GROUP_LOG_ERR_DENIED;
		if (a->value > 1u)
			return FZN_GROUP_LOG_ERR_MALFORMED;
		/* TAKEN OUT, sec 2052: never listed again by its own act -- a stolen
		 * device would name itself back the next round. As that member's. */
		if (fzn_group_out_of(g, by, fzn_contact_device_key(&a->signer)))
			return FZN_GROUP_LOG_ERR_DENIED;
		/* NAMED AGAIN, its prekey rotated (sec 803). */
		if (fzn_group_host(g, fzn_contact_device_key(&a->signer)))
			return rename_host(g, by, fzn_contact_device_key(&a->signer), a->seq,
			                   a->value != 0u);
		return add_host(g, by, fzn_contact_device_key(&a->signer), a->seq);
	case FZN_GROUP_ACT_KEYS:
		return keys(g, a);
	case FZN_GROUP_ACT_HOST_OUT:
		return host_out(g, a);
	}
	return FZN_GROUP_LOG_ERR_MALFORMED;
}

fzn_group_log_err_t fzn_group_apply(fzn_group_t *g, const fzn_group_act_t *a,
                                    const uint8_t hash[32])
{
	static fzn_group_t *next_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const next = group_room(&next_room);
	static const uint8_t zero[32];
	fzn_group_log_err_t err;

	if (!g || !a || !hash)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (!next)
		return FZN_GROUP_LOG_ERR_BACKEND;
	if (a->kind == FZN_GROUP_ACT_CREATE) {
		if (a->seq != 0u || memcmp(a->group, zero, 32u) != 0 || memcmp(a->prev, zero, 32u) != 0)
			return FZN_GROUP_LOG_ERR_NOT_NEXT;
		group_clear(g);
		memcpy(g->id, hash, FZN_GROUP_ID_LEN);
		memcpy(g->head, hash, 32u);
		g->seq = 1u;
		g->epoch = 1u;
		g->backfill = 1u;
		memcpy(g->members[0], a->signer.owner, FZN_PUBKEY_LEN);
		memcpy(g->admins[0], a->signer.owner, FZN_PUBKEY_LEN);
		g->n_members = g->n_admins = 1u;
		/* ITS MAKER'S HOST is its first host. */
		return add_host(g, a->signer.owner, fzn_contact_device_key(&a->signer), 0u);
	}
	if (g->seq == 0u || a->seq != g->seq || memcmp(a->group, g->id, FZN_GROUP_ID_LEN) != 0
	    || memcmp(a->prev, g->head, 32u) != 0)
		return FZN_GROUP_LOG_ERR_NOT_NEXT;
	/* AS FAR AS ITS TABLES ARE FILLED, both ways: a whole copy is 7 MiB, and two a
	 * place made a replay of a log of hundreds held the loop for seconds (sec 2040). */
	fzn_group_copy(next, g);
	err = judge(next, a, hash);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	/* WHAT IT ADDS TO THE LINE'S WEIGHT, sec 2230. An admin's own leaving is no taking
	 * out, nor is a removal by a device the group was told is out. */
	if (a->kind == FZN_GROUP_ACT_REMOVE)
		next->weight.members_out += !fzn_group_out_of(g, a->signer.owner, fzn_contact_device_key(&a->signer));
	else if (a->kind != FZN_GROUP_ACT_LEAVE)
		next->weight.admins_out += next->n_admins < g->n_admins;
	memcpy(next->head, hash, 32u);
	next->seq++;
	fzn_group_copy(g, next);
	return FZN_GROUP_LOG_OK;
}

/* ---- the group, as the store keeps it ----------------------------------- */

/* 3 adds the hosts taken out (sec 2052) at the end; a 2 is read as having
 * none. 4 is 3's layout, written by a build that reads an ADD's hosts (sec
 * 2040): a group kept at 2 or 3 is read anew from its acts once, sec 2076.
 * 5 adds the name an admin gave it (sec 2142) at the end; a 4 has none, no
 * build that wrote one having taken such an act, and is not read anew.
 * 6 adds what the line weighs (sec 2230) at the end; one before it is read
 * anew, its acts being what says.
 * 7 adds its picture's hash (sec 2265) at the end; a 6 has none, no build that
 * wrote one having taken such an act, and is not read anew. */
#define GROUP_VERSION 7u
#define GROUP_VERSION_REREAD 6u
#define HOST_LEN (2u * FZN_PUBKEY_LEN + 4u * 4u)
#define PROPOSAL_LEN (32u + 1u + FZN_PUBKEY_LEN + 1u + FZN_GROUP_ADMINS_MAX * FZN_PUBKEY_LEN)
#define GROUP_BYTES_MAX                                                                    \
	(1u + FZN_GROUP_ID_LEN + 4u + 32u + 4u + 1u + 2u + FZN_GROUP_MEMBERS_MAX * FZN_PUBKEY_LEN \
	 + 1u + FZN_GROUP_ADMINS_MAX * FZN_PUBKEY_LEN + 1u + FZN_GROUP_PROPOSALS_MAX * PROPOSAL_LEN \
	 + 2u + FZN_GROUP_HOSTS_MAX * HOST_LEN + 1u + FZN_GROUP_EPOCHS_KEPT * (4u + 32u)            \
	 + 2u + FZN_GROUP_HOSTS_MAX * 2u * FZN_PUBKEY_LEN + 1u + FZN_GROUP_NAME_MAX + 2u * 4u                     \
	 + FZN_GROUP_PICTURE_LEN)

static size_t group_encode(const fzn_group_t *g, uint8_t *out)
{
	size_t at = 0, k, n;

	out[at++] = GROUP_VERSION;
	memcpy(out + at, g->id, FZN_GROUP_ID_LEN);
	at += FZN_GROUP_ID_LEN;
	fzn_put_be32(out + at, g->seq);
	at += 4u;
	memcpy(out + at, g->head, 32u);
	at += 32u;
	fzn_put_be32(out + at, g->epoch);
	at += 4u;
	out[at++] = g->backfill;
	fzn_put_be16(out + at, (uint16_t)g->n_members);
	at += 2u;
	memcpy(out + at, g->members, g->n_members * FZN_PUBKEY_LEN);
	at += g->n_members * FZN_PUBKEY_LEN;
	out[at++] = (uint8_t)g->n_admins;
	memcpy(out + at, g->admins, g->n_admins * FZN_PUBKEY_LEN);
	at += g->n_admins * FZN_PUBKEY_LEN;
	out[at++] = (uint8_t)g->n_proposals;
	for (k = 0; k < g->n_proposals; k++) {
		const fzn_group_proposal_t *p = &g->proposals[k];

		memcpy(out + at, p->hash, 32u);
		at += 32u;
		out[at++] = p->kind;
		memcpy(out + at, p->subject, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN;
		out[at++] = (uint8_t)p->n_approvals;
		memcpy(out + at, p->approvals, p->n_approvals * FZN_PUBKEY_LEN);
		at += p->n_approvals * FZN_PUBKEY_LEN;
	}
	fzn_put_be16(out + at, (uint16_t)g->n_hosts);
	at += 2u;
	for (k = 0; k < g->n_hosts; k++) {
		memcpy(out + at, g->hosts[k].owner, FZN_PUBKEY_LEN);
		memcpy(out + at + FZN_PUBKEY_LEN, g->hosts[k].key, FZN_PUBKEY_LEN);
		fzn_put_be32(out + at + 2u * FZN_PUBKEY_LEN, g->hosts[k].seq);
		fzn_put_be32(out + at + 2u * FZN_PUBKEY_LEN + 4u, g->hosts[k].joined_epoch);
		fzn_put_be32(out + at + 2u * FZN_PUBKEY_LEN + 8u, g->hosts[k].keyed_epoch);
		fzn_put_be32(out + at + 2u * FZN_PUBKEY_LEN + 12u, g->hosts[k].backfilled_to);
		at += HOST_LEN;
	}
	/* ONLY THE SLOTS IN USE: a new group has one. */
	n = 0;
	for (k = 0; k < FZN_GROUP_EPOCHS_KEPT; k++)
		n += g->commits[k].epoch != 0u;
	out[at++] = (uint8_t)n;
	for (k = 0; k < FZN_GROUP_EPOCHS_KEPT; k++)
		if (g->commits[k].epoch) {
			fzn_put_be32(out + at, g->commits[k].epoch);
			memcpy(out + at + 4u, g->commits[k].commit, 32u);
			at += 4u + 32u;
		}
	fzn_put_be16(out + at, (uint16_t)g->n_outs);
	at += 2u;
	for (k = 0; k < g->n_outs; k++) {
		memcpy(out + at, g->outs[k].owner, FZN_PUBKEY_LEN);
		memcpy(out + at + FZN_PUBKEY_LEN, g->outs[k].key, FZN_PUBKEY_LEN);
		at += 2u * FZN_PUBKEY_LEN;
	}
	out[at++] = g->name_len;
	memcpy(out + at, g->name, g->name_len);
	at += g->name_len;
	fzn_put_be32(out + at, g->weight.admins_out);
	fzn_put_be32(out + at + 4u, g->weight.members_out);
	at += 2u * 4u;
	memcpy(out + at, g->picture, FZN_GROUP_PICTURE_LEN);
	at += FZN_GROUP_PICTURE_LEN;
	return at;
}

static int group_decode(const uint8_t *in, size_t len, fzn_group_t *g, uint8_t *kept_at)
{
	size_t at = 0, k, n;
	uint8_t version;

	/* ALL BUT THE TWO TABLES, sec 930, which are read as far as their counts: a
	 * group is read often, and they are 13 MB to clear. */
	group_clear(g);
#define NEED(x)                         \
	do {                            \
		if (len - at < (size_t)(x)) \
			return 0;       \
	} while (0)
	NEED(1u + FZN_GROUP_ID_LEN + 4u + 32u + 4u + 1u + 2u);
	version = in[at++];
	if (version < 2u || version > GROUP_VERSION)
		return 0;
	if (kept_at)
		*kept_at = version;
	memcpy(g->id, in + at, FZN_GROUP_ID_LEN);
	at += FZN_GROUP_ID_LEN;
	g->seq = fzn_get_be32(in + at);
	at += 4u;
	memcpy(g->head, in + at, 32u);
	at += 32u;
	g->epoch = fzn_get_be32(in + at);
	at += 4u;
	g->backfill = in[at++];
	n = fzn_get_be16(in + at);
	at += 2u;
	if (n > FZN_GROUP_MEMBERS_MAX)
		return 0;
	NEED(n * FZN_PUBKEY_LEN + 1u);
	memcpy(g->members, in + at, n * FZN_PUBKEY_LEN);
	g->n_members = n;
	at += n * FZN_PUBKEY_LEN;
	n = in[at++];
	if (n > FZN_GROUP_ADMINS_MAX)
		return 0;
	NEED(n * FZN_PUBKEY_LEN + 1u);
	memcpy(g->admins, in + at, n * FZN_PUBKEY_LEN);
	g->n_admins = n;
	at += n * FZN_PUBKEY_LEN;
	g->n_proposals = in[at++];
	if (g->n_proposals > FZN_GROUP_PROPOSALS_MAX)
		return 0;
	for (k = 0; k < g->n_proposals; k++) {
		fzn_group_proposal_t *p = &g->proposals[k];

		NEED(32u + 1u + FZN_PUBKEY_LEN + 1u);
		memcpy(p->hash, in + at, 32u);
		at += 32u;
		p->kind = in[at++];
		memcpy(p->subject, in + at, FZN_PUBKEY_LEN);
		at += FZN_PUBKEY_LEN;
		n = in[at++];
		if (n > FZN_GROUP_ADMINS_MAX)
			return 0;
		NEED(n * FZN_PUBKEY_LEN);
		memcpy(p->approvals, in + at, n * FZN_PUBKEY_LEN);
		p->n_approvals = n;
		at += n * FZN_PUBKEY_LEN;
	}
	NEED(2u);
	n = fzn_get_be16(in + at);
	at += 2u;
	if (n > FZN_GROUP_HOSTS_MAX)
		return 0;
	NEED(n * HOST_LEN + 1u);
	for (k = 0; k < n; k++) {
		memcpy(g->hosts[k].owner, in + at, FZN_PUBKEY_LEN);
		memcpy(g->hosts[k].key, in + at + FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
		g->hosts[k].seq = fzn_get_be32(in + at + 2u * FZN_PUBKEY_LEN);
		g->hosts[k].joined_epoch = fzn_get_be32(in + at + 2u * FZN_PUBKEY_LEN + 4u);
		g->hosts[k].keyed_epoch = fzn_get_be32(in + at + 2u * FZN_PUBKEY_LEN + 8u);
		g->hosts[k].backfilled_to = fzn_get_be32(in + at + 2u * FZN_PUBKEY_LEN + 12u);
		at += HOST_LEN;
	}
	g->n_hosts = n;
	n = in[at++];
	if (n > FZN_GROUP_EPOCHS_KEPT)
		return 0;
	NEED(n * (4u + 32u));
	for (k = 0; k < n; k++) {
		uint32_t e = fzn_get_be32(in + at);
		fzn_group_commit_t *c = &g->commits[e % FZN_GROUP_EPOCHS_KEPT];

		if (e == 0u || c->epoch != 0u)
			return 0;
		c->epoch = e;
		memcpy(c->commit, in + at + 4u, 32u);
		at += 4u + 32u;
	}
	if (version >= 3u) {
		NEED(2u);
		n = fzn_get_be16(in + at);
		at += 2u;
		if (n > FZN_GROUP_HOSTS_MAX)
			return 0;
		NEED(n * 2u * FZN_PUBKEY_LEN);
		for (k = 0; k < n; k++) {
			memcpy(g->outs[k].owner, in + at, FZN_PUBKEY_LEN);
			memcpy(g->outs[k].key, in + at + FZN_PUBKEY_LEN, FZN_PUBKEY_LEN);
			at += 2u * FZN_PUBKEY_LEN;
		}
		g->n_outs = n;
	}
	if (version >= 5u) {
		NEED(1u);
		n = in[at++];
		if (n > FZN_GROUP_NAME_MAX)
			return 0;
		NEED(n);
		memcpy(g->name, in + at, n);
		g->name_len = (uint8_t)n;
		at += n;
	}
	if (version >= 6u) {
		NEED(2u * 4u);
		g->weight.admins_out = fzn_get_be32(in + at);
		g->weight.members_out = fzn_get_be32(in + at + 4u);
		at += 2u * 4u;
	}
	if (version >= 7u) {
		NEED(FZN_GROUP_PICTURE_LEN);
		memcpy(g->picture, in + at, FZN_GROUP_PICTURE_LEN);
		at += FZN_GROUP_PICTURE_LEN;
	}
#undef NEED
	return at == len;
}

/* A GROUP'S BYTES, read or written, 7 MiB at most: allocated once a group is
 * there to read or write (sec 1826), and shared -- neither use runs inside
 * the other. */
static uint8_t *group_bytes_room;

static uint8_t *group_bytes(void)
{
	/* SCRATCH, given back idle (sec 1828): encoded into or loaded into
	 * before every read. */
	return fzn_scratch((void **)&group_bytes_room, GROUP_BYTES_MAX);
}

static fzn_group_log_err_t group_save(const fzn_persist_ops_t *store, const fzn_group_t *g)
{
	uint8_t *const bytes = group_bytes();
	size_t n;

	if (!bytes)
		return FZN_GROUP_LOG_ERR_BACKEND;
	n = group_encode(g, bytes);

	return store->save(store->ctx, FZN_PERSIST_GROUP, g->id, bytes, n) ? FZN_GROUP_LOG_OK
	                                                                    : FZN_GROUP_LOG_ERR_BACKEND;
}

fzn_group_log_err_t fzn_group_log_put(const fzn_persist_ops_t *store, const fzn_group_t *g)
{
	if (!store || !store->save || !g || g->n_members > FZN_GROUP_MEMBERS_MAX
	    || g->n_admins > FZN_GROUP_ADMINS_MAX || g->n_proposals > FZN_GROUP_PROPOSALS_MAX
	    || g->n_hosts > FZN_GROUP_HOSTS_MAX)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	return group_save(store, g);
}

fzn_group_log_err_t fzn_group_log_get(const fzn_persist_ops_t *store,
                                      const uint8_t id[FZN_GROUP_ID_LEN], fzn_group_t *out)
{
	uint8_t *bytes, none[FZN_GROUP_ID_LEN];
	size_t n = 0, held = 0;

	if (!store || !store->load || !id || !out)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	/* NO GROUP HELD, NO BUFFER (sec 1826): a lookup asks this for any key --
	 * whether a contact is a group -- and a store with no group lists none
	 * in no room at all. */
	if (!group_bytes_room && store->list
	    && store->list(store->ctx, FZN_PERSIST_GROUP, none, 0u, &held) && !held)
		return FZN_GROUP_LOG_ERR_ABSENT;
	if (!(bytes = group_bytes()))
		return FZN_GROUP_LOG_ERR_BACKEND;
	if (!store->load(store->ctx, FZN_PERSIST_GROUP, id, bytes, GROUP_BYTES_MAX, &n))
		return FZN_GROUP_LOG_ERR_ABSENT;
	return group_decode(bytes, n, out, NULL) ? FZN_GROUP_LOG_OK : FZN_GROUP_LOG_ERR_BACKEND;
}

fzn_group_log_err_t fzn_group_log_list(const fzn_persist_ops_t *store,
                                       uint8_t (*ids)[FZN_GROUP_ID_LEN], size_t cap,
                                       size_t *count)
{
	if (!store || !ids || !count)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	*count = 0;
	if (!store->list)
		return FZN_GROUP_LOG_ERR_BACKEND;
	return store->list(store->ctx, FZN_PERSIST_GROUP, (uint8_t *)ids, cap, count)
	               ? FZN_GROUP_LOG_OK
	               : FZN_GROUP_LOG_ERR_BACKEND;
}

/* A GROUP'S ID IS ITS ROW'S SUBJECT, so a walk copies one into the other. */
_Static_assert(FZN_GROUP_ID_LEN == FZN_PUBKEY_LEN, "a group id is a store subject");

struct held_walk {
	fzn_group_held_t *held;
	int short_of_memory;
};

static int held_walked(void *arg, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct held_walk *w = arg;
	fzn_group_held_t *h = w->held;

	if (h->n == h->cap) {
		size_t cap = h->cap ? h->cap * 2u : 64u;
		uint8_t (*more)[FZN_GROUP_ID_LEN] = realloc(h->ids, cap * sizeof(*h->ids));

		if (!more) {
			w->short_of_memory = 1;
			return 0;
		}
		h->ids = more;
		h->cap = cap;
	}
	memcpy(h->ids[h->n++], subject, FZN_GROUP_ID_LEN);
	return 1;
}

fzn_group_log_err_t fzn_group_log_held_in(const fzn_persist_ops_t *store, fzn_persist_slot_t slot,
                                          fzn_group_held_t *held)
{
	struct held_walk w;

	if (!store || !held)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	held->n = 0;
	w.held = held;
	w.short_of_memory = 0;
	if (!fzn_persist_each(store, slot, held_walked, &w) || w.short_of_memory)
		return FZN_GROUP_LOG_ERR_BACKEND;
	return FZN_GROUP_LOG_OK;
}

fzn_group_log_err_t fzn_group_log_held(const fzn_persist_ops_t *store, fzn_group_held_t *held)
{
	return fzn_group_log_held_in(store, FZN_PERSIST_GROUP, held);
}

void fzn_group_held_free(fzn_group_held_t *held)
{
	if (!held)
		return;
	free(held->ids);
	held->ids = NULL;
	held->n = held->cap = 0;
}

/* ---- the acts, as the store keeps them ---------------------------------- */

/* WHERE AN ACT IS FILED: the hash of its group's id and its place, so a
 * log is walked forward with nothing but the group. */
static int act_subject(const fzn_group_log_ops_t *ops, const uint8_t *id, uint32_t seq,
                       uint8_t out[FZN_PUBKEY_LEN])
{
	uint8_t in[FZN_GROUP_ID_LEN + 4u];

	memcpy(in, id, FZN_GROUP_ID_LEN);
	fzn_put_be32(in + FZN_GROUP_ID_LEN, seq);
	return ops->hash->hash(ops->hash->ctx, out, FZN_PUBKEY_LEN, in, sizeof(in));
}

fzn_group_log_err_t fzn_group_log_host_device(const fzn_group_log_ops_t *ops, const fzn_group_t *g,
                                              const fzn_group_host_t *h, fzn_contact_device_t *out)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	size_t len = 0, i, hosts;
	fzn_group_log_err_t err;

	if (!ops || !g || !h || !out)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	err = fzn_group_log_act(ops, g->id, h->seq, bytes, sizeof(bytes), &len);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	if (fzn_group_act_decode(bytes, len, &a) != FZN_GROUP_ACT_OK)
		return FZN_GROUP_LOG_ERR_BACKEND;
	/* ITS OWN ACT, or the creator's: the act's signer. */
	if (memcmp(fzn_contact_device_key(&a.signer), h->key, FZN_PUBKEY_LEN) == 0) {
		*out = a.signer;
		return FZN_GROUP_LOG_OK;
	}
	/* NAMED BY AN ADD, sec 2040: the entry the adder carried for it. */
	hosts = fzn_group_act_hosts_count(&a);
	for (i = 0; i < hosts; i++)
		if (fzn_group_act_host_at(&a, i, out) == FZN_GROUP_ACT_OK
		    && memcmp(fzn_contact_device_key(out), h->key, FZN_PUBKEY_LEN) == 0)
			return FZN_GROUP_LOG_OK;
	return FZN_GROUP_LOG_ERR_ABSENT;
}

fzn_group_log_err_t fzn_group_log_act(const fzn_group_log_ops_t *ops,
                                      const uint8_t id[FZN_GROUP_ID_LEN], uint32_t seq,
                                      uint8_t *out, size_t cap, size_t *len)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	if (!ops || !ops->store || !ops->store->load || !ops->hash || !id || !out || !len)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (!act_subject(ops, id, seq, subject))
		return FZN_GROUP_LOG_ERR_BACKEND;
	return ops->store->load(ops->store->ctx, FZN_PERSIST_GROUP_ACT, subject, out, cap, len)
	               ? FZN_GROUP_LOG_OK
	               : FZN_GROUP_LOG_ERR_ABSENT;
}

static fzn_group_log_err_t act_save(const fzn_group_log_ops_t *ops, const uint8_t *id,
                                    uint32_t seq, const uint8_t *bytes, size_t len)
{
	uint8_t subject[FZN_PUBKEY_LEN];

	if (!act_subject(ops, id, seq, subject)
	    || !ops->store->save(ops->store->ctx, FZN_PERSIST_GROUP_ACT, subject, bytes, len))
		return FZN_GROUP_LOG_ERR_BACKEND;
	return FZN_GROUP_LOG_OK;
}

/* THE GROUP AS ITS FIRST `upto` ACTS SAY, replayed from the store: what a
 * fork is judged against. */
static fzn_group_log_err_t replay(const fzn_group_log_ops_t *ops, const uint8_t *id,
                                  uint32_t upto, fzn_group_t *g)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	uint8_t hash[32];
	size_t n = 0;
	uint32_t s;

	group_clear(g);
	for (s = 0; s < upto; s++)
		if (fzn_group_log_act(ops, id, s, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(bytes, n, &a) != FZN_GROUP_ACT_OK
		    || fzn_group_act_hash(&a, ops->hash, hash) != FZN_GROUP_ACT_OK
		    || fzn_group_apply(g, &a, hash) != FZN_GROUP_LOG_OK)
			return FZN_GROUP_LOG_ERR_BACKEND;
	return FZN_GROUP_LOG_OK;
}

/* WHEN THE ACT `a` STANDS ON says it was made, as the log held has it; 0 for none. */
static uint64_t made_before(const fzn_group_log_ops_t *ops, const fzn_group_act_t *a)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t before;
	size_t n = 0;

	return a->kind != FZN_GROUP_ACT_CREATE && a->seq > 0u
	                       && fzn_group_log_act(ops, a->group, a->seq - 1u, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_OK
	                       && fzn_group_act_decode(bytes, n, &before) == FZN_GROUP_ACT_OK
	               ? before.at
	               : 0u;
}

/* WHETHER `a` IS PAST WHERE ITS SIGNER WAS TAKEN OUT, sec 2051: its person's records took
 * the device out at `since`, and the act was made then or later, or stands on one that
 * was -- an act cannot have been made before the one it names. Each host that holds the
 * records judges alike, and a log that is all from before reads to a member joining
 * later. A device taken out at no known time: refused where it is offered new, and never
 * as one `held`, which then stands as any. `before` is when the act it stands on says it
 * was made, 0 for none. */
static int signer_out(const fzn_group_log_ops_t *ops, const fzn_group_act_t *a, uint64_t before, int held)
{
	uint64_t since = 0;

	if (!ops->out || !ops->out(ops->judge_ctx, &a->signer, &since))
		return 0;
	if (!since)
		return !held;
	return a->at >= since || before >= since;
}

/* THE FIRST ACT OF GROUP `id` PAST ITS SIGNER'S CUT, from place `floor` up to `end`: `end`
 * for none. A signer found standing is not asked again for the acts of its that follow. */
static uint32_t first_out(const fzn_group_log_ops_t *ops, const uint8_t *id, uint32_t floor, uint32_t end)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	uint8_t stood[FZN_PUBKEY_LEN];
	uint64_t since = 0;
	uint32_t s;
	size_t n = 0;
	int standing = 0;

	if (!ops->out)
		return end;
	for (s = floor; s < end; s++) {
		if (fzn_group_log_act(ops, id, s, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(bytes, n, &a) != FZN_GROUP_ACT_OK
		    || (standing && memcmp(fzn_contact_device_key(&a.signer), stood, FZN_PUBKEY_LEN) == 0))
			continue;
		if (!ops->out(ops->judge_ctx, &a.signer, &since)) {
			memcpy(stood, fzn_contact_device_key(&a.signer), FZN_PUBKEY_LEN);
			standing = 1;
		} else if (signer_out(ops, &a, made_before(ops, &a), 1)) {
			return s;
		}
	}
	return end;
}

fzn_group_log_err_t fzn_group_log_cut_out(const fzn_group_log_ops_t *ops, const uint8_t id[FZN_GROUP_ID_LEN],
                                          uint32_t floor, size_t *cut, uint32_t *judged)
{
	static fzn_group_t *g_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const g = group_room(&g_room);
	static fzn_group_t *rolled_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const rolled = group_room(&rolled_room);
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	uint8_t subject[FZN_PUBKEY_LEN];
	uint32_t s, first;
	size_t n = 0;
	fzn_group_log_err_t err;

	if (!ops || !ops->store || !ops->store->load || !ops->store->save || !ops->hash || !id || !cut || !judged)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	*cut = 0;
	if (!g || !rolled)
		return FZN_GROUP_LOG_ERR_BACKEND;
	err = fzn_group_log_get(ops->store, id, g);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	*judged = g->seq;
	if (!ops->out)
		return FZN_GROUP_LOG_OK;
	/* FROM THE FLOOR UP: the place 0 act makes the group, and a group its maker made past
	 * their cut is nobody's to cut. */
	first = first_out(ops, id, floor ? floor : 1u, g->seq);
	if (first == g->seq)
		return FZN_GROUP_LOG_OK;
	/* ROLLED BACK FIRST, then the tail removed: as a fork's, every cut leaves a log
	 * that agrees with its acts. */
	err = replay(ops, id, first, rolled);
	if (err == FZN_GROUP_LOG_OK)
		err = group_save(ops->store, rolled);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	for (s = first; s < g->seq; s++) {
		if (ops->dropped && fzn_group_log_act(ops, id, s, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_OK)
			ops->dropped(ops->dropped_ctx, bytes, n);
		if (ops->store->remove && act_subject(ops, id, s, subject))
			(void)ops->store->remove(ops->store->ctx, FZN_PERSIST_GROUP_ACT, subject);
	}
	*cut = g->seq - first;
	*judged = first;
	return FZN_GROUP_LOG_OK;
}

int fzn_group_log_host_by_itself(const fzn_group_log_ops_t *ops, const fzn_group_t *g, const fzn_group_host_t *h)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	size_t n = 0;

	return ops && g && h && fzn_group_log_act(ops, g->id, h->seq, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_OK
	       && fzn_group_act_decode(bytes, n, &a) == FZN_GROUP_ACT_OK && a.kind != FZN_GROUP_ACT_ADD;
}

fzn_group_log_err_t fzn_group_log_reread(const fzn_group_log_ops_t *ops, const uint8_t id[FZN_GROUP_ID_LEN],
                                         fzn_group_t *was, fzn_group_t *now, fzn_group_reread_t *did,
                                         uint32_t *at, size_t *cut)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	static fzn_group_act_t a;
	uint8_t *kept, subject[FZN_PUBKEY_LEN], hash[32], version = 0;
	size_t n = 0;
	uint32_t s;
	fzn_group_log_err_t err = FZN_GROUP_LOG_OK;

	if (!ops || !ops->store || !ops->store->load || !ops->store->save || !ops->hash || !id || !was || !now
	    || !did || !at || !cut)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	*did = FZN_GROUP_REREAD_NONE;
	*at = 0;
	*cut = 0;
	if (!(kept = group_bytes()))
		return FZN_GROUP_LOG_ERR_BACKEND;
	if (!ops->store->load(ops->store->ctx, FZN_PERSIST_GROUP, id, kept, GROUP_BYTES_MAX, &n))
		return FZN_GROUP_LOG_ERR_ABSENT;
	if (!group_decode(kept, n, was, &version))
		return FZN_GROUP_LOG_ERR_BACKEND;
	if (version >= GROUP_VERSION_REREAD)
		return FZN_GROUP_LOG_OK;
	/* EVERY ACT AGAIN, from the first, as a fork is judged: the group as these
	 * rules read its log. An act not held, or not read, keeps the group as it
	 * was kept -- a log is not cut for a store's fault. */
	group_clear(now);
	for (s = 0; s < was->seq; s++) {
		if (fzn_group_log_act(ops, id, s, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK
		    || fzn_group_act_decode(bytes, n, &a) != FZN_GROUP_ACT_OK
		    || fzn_group_act_hash(&a, ops->hash, hash) != FZN_GROUP_ACT_OK) {
			*did = FZN_GROUP_REREAD_KEPT;
			*at = s;
			was->weight = now->weight;
			return group_save(ops->store, was);
		}
		if ((err = fzn_group_apply(now, &a, hash)) != FZN_GROUP_LOG_OK)
			break;
	}
	*at = s;
	if (s == was->seq) {
		*did = FZN_GROUP_REREAD_READ;
		return group_save(ops->store, now);
	}
	/* AN ACT THESE RULES REFUSE, taken by the build before: the log cut back to
	 * the act before it, as a fork lost there is, and every act from it on
	 * reported to `ops->dropped` -- this host's own made again on the head kept,
	 * the others' fetched again as the group's hosts hold them. */
	if (s == 0u) {
		*did = FZN_GROUP_REREAD_KEPT;
		return group_save(ops->store, was);
	}
	err = group_save(ops->store, now);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	*did = FZN_GROUP_REREAD_CUT;
	for (; s < was->seq; s++) {
		if (ops->dropped && fzn_group_log_act(ops, id, s, bytes, sizeof(bytes), &n) == FZN_GROUP_LOG_OK)
			ops->dropped(ops->dropped_ctx, bytes, n);
		if (ops->store->remove && act_subject(ops, id, s, subject))
			(void)ops->store->remove(ops->store->ctx, FZN_PERSIST_GROUP_ACT, subject);
		(*cut)++;
	}
	return FZN_GROUP_LOG_OK;
}

/* ---- another line of the log, sec 2230 ----------------------------------- */

void fzn_group_tail_free(fzn_group_tail_t *tail)
{
	if (!tail)
		return;
	free(tail->g);
	free(tail->bytes);
	memset(tail, 0, sizeof(*tail));
}

/* `a` PUT ON THE TAIL, which it follows. */
static fzn_group_log_err_t tail_add(const fzn_group_log_ops_t *ops, fzn_group_tail_t *tail, const fzn_group_act_t *a,
                                    const uint8_t hash[32], const uint8_t *bytes, size_t len)
{
	fzn_group_log_err_t err;

	if (signer_out(ops, a, tail->at, 0))
		return FZN_GROUP_LOG_ERR_OUT;
	if (tail->len + 2u + len > FZN_GROUP_TAIL_MAX)
		return FZN_GROUP_LOG_ERR_FULL;
	if (tail->len + 2u + len > tail->cap) {
		const size_t cap = 2u * tail->cap + 2u + FZN_GROUP_ACT_MAX;
		uint8_t *more = realloc(tail->bytes, cap);

		if (!more)
			return FZN_GROUP_LOG_ERR_BACKEND;
		tail->bytes = more;
		tail->cap = cap;
	}
	err = fzn_group_apply(tail->g, a, hash);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	fzn_put_be16(tail->bytes + tail->len, (uint16_t)len);
	memcpy(tail->bytes + tail->len + 2u, bytes, len);
	tail->len += 2u + len;
	tail->held++;
	tail->at = a->at;
	return FZN_GROUP_LOG_OK;
}

fzn_group_log_err_t fzn_group_log_take(const fzn_group_log_ops_t *ops, fzn_group_tail_t *tail,
                                       const uint8_t *bytes, size_t len, fzn_group_offer_t *did)
{
	static fzn_group_act_t a;
	static fzn_group_t *g_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const g = group_room(&g_room);
	static uint8_t held[FZN_GROUP_ACT_MAX];
	uint8_t hash[32];
	size_t n = 0;
	fzn_group_log_err_t err;

	if (!ops || !ops->store || !ops->store->load || !ops->store->save || !ops->hash
	    || !ops->sign || !ops->member || !tail || !bytes || !did || len > FZN_GROUP_ACT_MAX)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (!g)
		return FZN_GROUP_LOG_ERR_BACKEND;
	if (fzn_group_act_decode(bytes, len, &a) != FZN_GROUP_ACT_OK
	    || fzn_group_act_verify_judged(&a, ops->sign, ops->member, ops->device, ops->judge_ctx)
	               != FZN_GROUP_ACT_OK
	    || fzn_group_act_hash(&a, ops->hash, hash) != FZN_GROUP_ACT_OK)
		return FZN_GROUP_LOG_ERR_REFUSED;
	if (a.kind == FZN_GROUP_ACT_CREATE) {
		if (fzn_group_log_get(ops->store, hash, g) == FZN_GROUP_LOG_OK) {
			*did = FZN_GROUP_OFFER_HELD;
			return FZN_GROUP_LOG_OK;
		}
		if (signer_out(ops, &a, 0u, 0))
			return FZN_GROUP_LOG_ERR_OUT;
		err = fzn_group_apply(g, &a, hash);
		if (err == FZN_GROUP_LOG_OK)
			err = act_save(ops, g->id, 0u, bytes, len);
		if (err == FZN_GROUP_LOG_OK)
			err = group_save(ops->store, g);
		if (err == FZN_GROUP_LOG_OK)
			*did = FZN_GROUP_OFFER_TAKEN;
		return err;
	}
	/* ON THE LINE BEING READ, whatever the log held has there by now. */
	if (tail->on && memcmp(tail->g->id, a.group, FZN_GROUP_ID_LEN) == 0 && a.seq >= tail->from) {
		if (tail->ended || a.seq < tail->g->seq)
			return FZN_GROUP_LOG_ERR_NOT_NEXT;
		if (a.seq > tail->g->seq)
			return FZN_GROUP_LOG_ERR_GAP;
		err = tail_add(ops, tail, &a, hash, bytes, len);
		/* WHAT COMES BEFORE AN ACT THAT MAY NOT STAND is a line still, and all
		 * of it there is. */
		if (err != FZN_GROUP_LOG_OK)
			tail->ended = 1;
		else
			*did = FZN_GROUP_OFFER_ASIDE;
		return err;
	}
	err = fzn_group_log_get(ops->store, a.group, g);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	if (a.seq > g->seq)
		return FZN_GROUP_LOG_ERR_GAP;
	if (a.seq == g->seq) {
		/* A DEVICE ITS PERSON TOOK OUT acts as them no more, sec 2051: a member who
		 * heard it was taken out refuses it however the act reaches them -- a member
		 * who has not heard yet takes it from the device and hands it on. */
		if (signer_out(ops, &a, made_before(ops, &a), 0))
			return FZN_GROUP_LOG_ERR_OUT;
		err = fzn_group_apply(g, &a, hash);
		if (err == FZN_GROUP_LOG_OK)
			err = act_save(ops, g->id, a.seq, bytes, len);
		if (err == FZN_GROUP_LOG_OK)
			err = group_save(ops->store, g);
		if (err == FZN_GROUP_LOG_OK)
			*did = FZN_GROUP_OFFER_TAKEN;
		return err;
	}
	/* AT A PLACE ALREADY FILLED: the same act, or where another line parts. */
	if (a.seq == 0u || fzn_group_log_act(ops, a.group, a.seq, held, sizeof(held), &n) != FZN_GROUP_LOG_OK)
		return FZN_GROUP_LOG_ERR_BACKEND;
	if (n == len && memcmp(held, bytes, len) == 0) {
		*did = FZN_GROUP_OFFER_HELD;
		return FZN_GROUP_LOG_OK;
	}
	/* ONE LINE IS READ AT A TIME: the caller settles the other group's first. */
	if (tail->on)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	if (!(tail->g = malloc(sizeof(*tail->g))))
		return FZN_GROUP_LOG_ERR_BACKEND;
	tail->from = a.seq;
	tail->at = made_before(ops, &a);
	err = replay(ops, a.group, a.seq, tail->g);
	if (err == FZN_GROUP_LOG_OK)
		err = tail_add(ops, tail, &a, hash, bytes, len);
	if (err != FZN_GROUP_LOG_OK) {
		fzn_group_tail_free(tail);
		return err;
	}
	tail->on = 1;
	*did = FZN_GROUP_OFFER_ASIDE;
	return FZN_GROUP_LOG_OK;
}

/* THE LOG HELD MADE THE TAIL'S LINE from place `p`, where they part, `at` its first act's
 * offset there; `g` the group held.
 *
 * THIS HOST'S OWN ACTS KEPT FIRST, to be made again: a stop after it leaves them made twice
 * over at worst, which the log calls moot. THEN THE GROUP ROLLED BACK TO THE PLACE, then the
 * acts of the line that stands and the group it says, then what is past its end: an act past
 * the head is never read, and is overwritten when its place is filled again. So every cut
 * leaves a log that agrees with its acts -- shorter, or whole -- and the line offered again
 * is taken from there (sec 844). Written the kept act first, a crash before the group left
 * it stored under the group of the act it replaced: offered again it read as held, and this
 * host served a chain whose tail named a head it no longer had. */
static fzn_group_log_err_t tail_stands(const fzn_group_log_ops_t *ops, const fzn_group_tail_t *tail,
                                       const fzn_group_t *g, uint32_t p, size_t at)
{
	static fzn_group_t *rolled_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const rolled = group_room(&rolled_room);
	static uint8_t held[FZN_GROUP_ACT_MAX];
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t n = 0;
	uint32_t s;
	fzn_group_log_err_t err = FZN_GROUP_LOG_OK;

	if (!rolled)
		return FZN_GROUP_LOG_ERR_BACKEND;
	for (s = p; ops->dropped && s < g->seq; s++)
		if (fzn_group_log_act(ops, g->id, s, held, sizeof(held), &n) == FZN_GROUP_LOG_OK)
			ops->dropped(ops->dropped_ctx, held, n);
	if (p < g->seq) {
		err = replay(ops, g->id, p, rolled);
		if (err == FZN_GROUP_LOG_OK)
			err = group_save(ops->store, rolled);
	}
	for (s = p; err == FZN_GROUP_LOG_OK && s < tail->g->seq; s++) {
		n = fzn_get_be16(tail->bytes + at);
		err = act_save(ops, g->id, s, tail->bytes + at + 2u, n);
		at += 2u + n;
	}
	if (err == FZN_GROUP_LOG_OK)
		err = group_save(ops->store, tail->g);
	for (s = tail->g->seq; err == FZN_GROUP_LOG_OK && s < g->seq; s++)
		if (ops->store->remove && act_subject(ops, g->id, s, subject))
			(void)ops->store->remove(ops->store->ctx, FZN_PERSIST_GROUP_ACT, subject);
	return err;
}

/* WHETHER THE TAIL'S LINE IS THE BETTER, as far as it is read, parting from the log held at
 * `p` with the act whose hash is `hash`: the heavier, and of two as heavy the lower hash
 * there. THE LOG HELD COUNTS UP TO AN ACT ITS SIGNER MADE PAST THEIR CUT, sec 2051, as
 * `fzn_group_log_cut_out` cuts it, so a host that took one before it heard comes to the
 * line the others kept. */
static fzn_group_log_err_t tail_better(const fzn_group_log_ops_t *ops, const fzn_group_tail_t *tail,
                                       const fzn_group_t *g, uint32_t p, const uint8_t hash[32], int *better)
{
	static fzn_group_t *cut_room; /* 7 MiB, allocated at first use (sec 1826) */
	static uint8_t held[FZN_GROUP_ACT_MAX];
	const uint32_t end = first_out(ops, g->id, p, g->seq);
	uint8_t held_hash[32];
	size_t n = 0;
	int weighs;

	*better = 1;
	/* NOTHING OF THE LOG HELD past where they part. */
	if (end == p)
		return FZN_GROUP_LOG_OK;
	if (end < g->seq) {
		fzn_group_t *const cut = group_room(&cut_room);
		const fzn_group_log_err_t err = cut ? replay(ops, g->id, end, cut) : FZN_GROUP_LOG_ERR_BACKEND;

		if (err != FZN_GROUP_LOG_OK)
			return err;
		weighs = fzn_group_outweighs(&tail->g->weight, &cut->weight);
	} else {
		weighs = fzn_group_outweighs(&tail->g->weight, &g->weight);
	}
	if (weighs) {
		*better = weighs > 0;
		return FZN_GROUP_LOG_OK;
	}
	if (fzn_group_log_act(ops, g->id, p, held, sizeof(held), &n) != FZN_GROUP_LOG_OK
	    || !ops->hash->hash(ops->hash->ctx, held_hash, sizeof(held_hash), held, n))
		return FZN_GROUP_LOG_ERR_BACKEND;
	*better = memcmp(hash, held_hash, 32u) < 0;
	return FZN_GROUP_LOG_OK;
}

fzn_group_log_err_t fzn_group_log_settle(const fzn_group_log_ops_t *ops, fzn_group_tail_t *tail, int whole,
                                         fzn_group_offer_t *did, uint32_t *from, size_t *dropped)
{
	static fzn_group_t *g_room; /* 7 MiB, allocated at first use (sec 1826) */
	fzn_group_t *const g = group_room(&g_room);
	static fzn_group_act_t first;
	static uint8_t held[FZN_GROUP_ACT_MAX];
	uint8_t hash[32];
	size_t n = 0, len = 0, at = 0;
	uint32_t p;
	int better = 0;
	fzn_group_log_err_t err;

	if (!ops || !ops->store || !ops->store->load || !ops->store->save || !ops->hash || !tail || !tail->on
	    || !did || !from || !dropped)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	*dropped = 0;
	*from = tail->from;
	if (!g)
		return FZN_GROUP_LOG_ERR_BACKEND;
	err = fzn_group_log_get(ops->store, tail->g->id, g);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	/* WHAT IT STANDS ON MAY BE GONE: another host's line taken meanwhile, parting before
	 * this one does. Then it is of a line not held at all, to be read again from where
	 * that one is. */
	if (fzn_group_act_decode(tail->bytes + 2u, fzn_get_be16(tail->bytes), &first) != FZN_GROUP_ACT_OK
	    || g->seq < tail->from
	    || fzn_group_log_act(ops, g->id, tail->from - 1u, held, sizeof(held), &n) != FZN_GROUP_LOG_OK
	    || !ops->hash->hash(ops->hash->ctx, hash, sizeof(hash), held, n) || memcmp(hash, first.prev, 32u) != 0) {
		*did = FZN_GROUP_OFFER_LOST;
		fzn_group_tail_free(tail);
		return FZN_GROUP_LOG_OK;
	}
	/* WHERE THEY PART NOW, which may be further on for the same reason. */
	for (p = tail->from; p < tail->g->seq && p < g->seq; p++) {
		len = fzn_get_be16(tail->bytes + at);
		if (fzn_group_log_act(ops, g->id, p, held, sizeof(held), &n) != FZN_GROUP_LOG_OK)
			return FZN_GROUP_LOG_ERR_BACKEND;
		if (n != len || memcmp(held, tail->bytes + at + 2u, len) != 0)
			break;
		at += 2u + len;
	}
	*from = p;
	if (p == tail->g->seq) {
		*did = FZN_GROUP_OFFER_HELD;
		if (whole || tail->ended)
			fzn_group_tail_free(tail);
		return FZN_GROUP_LOG_OK;
	}
	len = fzn_get_be16(tail->bytes + at);
	if (!ops->hash->hash(ops->hash->ctx, hash, sizeof(hash), tail->bytes + at + 2u, len))
		return FZN_GROUP_LOG_ERR_BACKEND;
	err = tail_better(ops, tail, g, p, hash, &better);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	if (!better) {
		*did = whole || tail->ended ? FZN_GROUP_OFFER_LOST : FZN_GROUP_OFFER_ASIDE;
		if (*did == FZN_GROUP_OFFER_LOST)
			fzn_group_tail_free(tail);
		return FZN_GROUP_LOG_OK;
	}
	err = tail_stands(ops, tail, g, p, at);
	if (err != FZN_GROUP_LOG_OK)
		return err;
	*dropped = g->seq - p;
	*did = p == g->seq ? FZN_GROUP_OFFER_TAKEN : FZN_GROUP_OFFER_REPLACED;
	fzn_group_tail_free(tail);
	return FZN_GROUP_LOG_OK;
}

fzn_group_log_err_t fzn_group_log_offer(const fzn_group_log_ops_t *ops, const uint8_t *bytes,
                                        size_t len, fzn_group_offer_t *did, size_t *dropped)
{
	fzn_group_tail_t tail;
	uint32_t from = 0;
	fzn_group_log_err_t err;

	if (!did || !dropped)
		return FZN_GROUP_LOG_ERR_MALFORMED;
	*dropped = 0;
	memset(&tail, 0, sizeof(tail));
	err = fzn_group_log_take(ops, &tail, bytes, len, did);
	if (err == FZN_GROUP_LOG_OK && tail.on)
		err = fzn_group_log_settle(ops, &tail, 1, did, &from, dropped);
	fzn_group_tail_free(&tail);
	return err;
}

/* ---- another host's line, asked for and answered, sec 2230 ---------------- */

#define PLACE_LEN 36u

size_t fzn_group_log_ask_write(const fzn_group_log_ask_t *ask, uint8_t *out, size_t cap)
{
	uint8_t run[FZN_GROUP_LOG_PLACES_MAX * PLACE_LEN];
	uint32_t wrote = 0;
	size_t i;

	if (!ask || !out || !ask->n || ask->n > FZN_GROUP_LOG_PLACES_MAX || cap > UINT32_MAX)
		return 0;
	for (i = 0; i < ask->n; i++) {
		fzn_put_be32(run + i * PLACE_LEN, ask->places[i].place);
		memcpy(run + i * PLACE_LEN + 4u, ask->places[i].hash, 32u);
	}
	return fzn_group_act_record_fzn_group_log_ask_build(out, (uint32_t)cap, FZN_CMD_GROUPS, FZN_SUBCMD_GROUPS_LOG_ASK, 1u,
	                                                    ask->group, ask->weight.admins_out, ask->weight.members_out, run,
	                                                    (uint32_t)(ask->n * PLACE_LEN), &wrote)
	                       == SITU_OK
	               ? wrote
	               : 0u;
}

int fzn_group_log_ask_read(const uint8_t *bytes, size_t len, fzn_group_log_ask_t *out)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;
	const uint8_t *at;
	size_t i;

	if (!bytes || !out || len > UINT32_MAX
	    || fzn_group_act_record_fzn_group_log_ask_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_act_record_fzn_group_log_ask_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_group_act_record_fzn_group_log_ask_validate(v) != SITU_OK)
		return 0;
	memcpy(out->group, fzn_group_act_record_fzn_group_log_ask_group_ptr(v), FZN_GROUP_ID_LEN);
	out->weight.admins_out = fzn_group_act_record_fzn_group_log_ask_admins_out_get(v);
	out->weight.members_out = fzn_group_act_record_fzn_group_log_ask_members_out_get(v);
	out->n = fzn_group_act_record_fzn_group_log_ask_count_get(v);
	at = bytes + len - out->n * PLACE_LEN;
	for (i = 0; i < out->n; i++, at += PLACE_LEN) {
		out->places[i].place = fzn_get_be32(at);
		memcpy(out->places[i].hash, at + 4u, 32u);
	}
	return 1;
}

size_t fzn_group_log_part_write(const fzn_group_log_part_t *part, uint8_t *out, size_t cap)
{
	uint32_t wrote = 0;

	if (!part || !out || part->n > FZN_GROUP_LOG_ACTS_MAX || (part->acts_len && !part->acts) || cap > UINT32_MAX
	    || part->acts_len > UINT32_MAX)
		return 0;
	return fzn_group_act_record_fzn_group_log_part_build(out, (uint32_t)cap, FZN_CMD_GROUPS, FZN_SUBCMD_GROUPS_LOG_PART,
	                                                     1u, part->group, part->seq, part->head, part->weight.admins_out,
	                                                     part->weight.members_out, part->acts, (uint32_t)part->acts_len, &wrote)
	                       == SITU_OK
	               ? wrote
	               : 0u;
}

int fzn_group_log_part_read(const uint8_t *bytes, size_t len, fzn_group_log_part_t *out)
{
	situ_msg_t m;
	situ_view_t v;
	uint32_t need = 0;

	if (!bytes || !out || len > UINT32_MAX
	    || fzn_group_act_record_fzn_group_log_part_required(bytes, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_group_act_record_fzn_group_log_part_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_group_act_record_fzn_group_log_part_validate(v) != SITU_OK)
		return 0;
	memcpy(out->group, fzn_group_act_record_fzn_group_log_part_group_ptr(v), FZN_GROUP_ID_LEN);
	out->seq = fzn_group_act_record_fzn_group_log_part_seq_get(v);
	memcpy(out->head, fzn_group_act_record_fzn_group_log_part_head_ptr(v), 32u);
	out->weight.admins_out = fzn_group_act_record_fzn_group_log_part_admins_out_get(v);
	out->weight.members_out = fzn_group_act_record_fzn_group_log_part_members_out_get(v);
	out->n = fzn_group_act_record_fzn_group_log_part_count_get(v);
	out->acts = bytes + FZN_GROUP_LOG_PART_HEAD;
	out->acts_len = len - FZN_GROUP_LOG_PART_HEAD;
	return 1;
}

int fzn_group_log_place_of(const fzn_group_log_ops_t *ops, const uint8_t id[FZN_GROUP_ID_LEN], uint32_t place,
                           fzn_group_log_place_t *out)
{
	static uint8_t bytes[FZN_GROUP_ACT_MAX];
	size_t n = 0;

	if (!out || !place || fzn_group_log_act(ops, id, place - 1u, bytes, sizeof(bytes), &n) != FZN_GROUP_LOG_OK)
		return 0;
	out->place = place;
	return ops->hash->hash(ops->hash->ctx, out->hash, 32u, bytes, n);
}

size_t fzn_group_log_places(const fzn_group_log_ops_t *ops, const fzn_group_t *g,
                            fzn_group_log_place_t places[FZN_GROUP_LOG_PLACES_MAX])
{
	uint32_t back = 1u;
	size_t n = 0;

	if (!g || !places || !fzn_group_log_place_of(ops, g->id, g->seq, &places[n]))
		return 0;
	for (n = 1u; n < FZN_GROUP_LOG_PLACES_MAX && back < g->seq; n++, back *= 2u)
		if (!fzn_group_log_place_of(ops, g->id, g->seq - back, &places[n]))
			break;
	return n;
}
