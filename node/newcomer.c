/* See newcomer.h. */

#include "newcomer.h"

#include "../constant_time/constant_time.h"

#include <string.h>

fzn_node_newcomer_verdict_t fzn_node_newcomer_take(fzn_node_apply_t *ap, const uint8_t (*hops)[FZN_HOP_LEN],
                                                   size_t hop_count, const uint8_t record[FZN_PREKEY_LEN_TOTAL])
{
	fzn_node_apply_tally_t tally = { 0 };
	fzn_prekey_record_t opened;
	size_t i;

	if (!ap || !hops || !record || !ap->sign || !ap->capability || fzn_prekey_open(record, FZN_PREKEY_LEN_TOTAL, &opened) != FZN_PREKEY_OK
	    || !fzn_node_apply_proves(ap, opened.host, hops, hop_count, ap->capability)
	    || fzn_prekey_verify(opened, ap->sign) != FZN_PREKEY_OK)
		return FZN_NODE_NEWCOMER_REFUSED;
	/* FROM THE ROOT, as each is taken only from somebody who stands here (sec 700). */
	for (i = 0; i < hop_count; i++)
		if (fzn_node_apply_object(ap, hops[i], FZN_HOP_LEN, &tally) != FZN_NODE_APPLY_APPLIED)
			return FZN_NODE_NEWCOMER_NOT_KEPT;
	if (fzn_node_apply_object(ap, record, FZN_PREKEY_LEN_TOTAL, &tally) != FZN_NODE_APPLY_APPLIED)
		return FZN_NODE_NEWCOMER_NOT_KEPT;
	return FZN_NODE_NEWCOMER_TAKEN;
}

const fzn_node_newcomer_t *fzn_node_newcomers_find(const fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; i < all->n; i++)
		if (fzn_ct_memeq(all->at[i].key, key, FZN_PUBKEY_LEN))
			return &all->at[i];
	return NULL;
}

int fzn_node_newcomers_note(fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN], uint64_t now_ms)
{
	if (fzn_node_newcomers_find(all, key))
		return 1;
	if (all->n == FZN_NODE_NEWCOMERS_MAX)
		return 0;
	memcpy(all->at[all->n].key, key, FZN_PUBKEY_LEN);
	all->at[all->n++].since_ms = now_ms;
	return 1;
}

void fzn_node_newcomers_drop(fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN])
{
	const fzn_node_newcomer_t *const gone = fzn_node_newcomers_find(all, key);

	if (gone)
		all->at[gone - all->at] = all->at[--all->n];
}

int fzn_node_newcomer_waits(const fzn_node_newcomers_t *all, const uint8_t key[FZN_PUBKEY_LEN], int served, int restored,
                            uint64_t now_ms, uint64_t wait_ms)
{
	const fzn_node_newcomer_t *it;

	if (served)
		return 0;
	if (restored)
		return 1;
	it = fzn_node_newcomers_find(all, key);
	return it && now_ms - it->since_ms < wait_ms;
}
