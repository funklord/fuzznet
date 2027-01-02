/* See load_watch.h. */

#include "load_watch.h"

#include <stdlib.h>
#include <string.h>

#include "../wire/cmd.h"
#include "../wire/generated/load_wire.h"
#include "../wire/generated/load_wire_build.h"

/* A WHOLE MESSAGE of the family that reads, and nothing after it: 1 with its view. */
static int message_read(const uint8_t *msg, size_t len, situ_msg_t *m, situ_view_t *v)
{
	uint32_t need = 0;

	if (!msg || len > UINT32_MAX || fzn_load_wire_message_required(msg, (uint32_t)len, &need) != SITU_OK || need != len)
		return 0;
	situ_msg_init(m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	return fzn_load_wire_message_view(m, 0u, (uint32_t)len, v) == SITU_OK
	       && fzn_load_wire_message_validate(*v) == SITU_OK;
}

size_t fzn_load_watch_write(unsigned every_s, unsigned for_s, uint8_t *out, size_t cap)
{
	uint8_t body[FZN_LOAD_WATCH_LEN];
	uint32_t n = 0, wrote = 0;

	if (!out || cap > UINT32_MAX || every_s > FZN_LOAD_EVERY_MAX_S || for_s > FZN_LOAD_FOR_MAX_S
	    || fzn_load_wire_watch_build(body, sizeof(body), (uint8_t)every_s, (uint16_t)for_s, &n) != SITU_OK
	    || fzn_load_wire_message_build_watch(out, (uint32_t)cap, FZN_CMD_TELEMETRY, body, n, &wrote) != SITU_OK)
		return 0;
	return wrote;
}

int fzn_load_watch_read(const uint8_t *msg, size_t len, unsigned *every_s, unsigned *for_s)
{
	situ_msg_t m;
	situ_view_t v, b;

	if (!message_read(msg, len, &m, &v) || fzn_load_wire_message_op_get(v) != FZN_LOAD_WIRE_OP_WATCH
	    || fzn_load_wire_message_body_watch_view(v, &b) != SITU_OK)
		return 0;
	*every_s = fzn_load_wire_watch_every_s_get(b);
	*for_s = fzn_load_wire_watch_for_s_get(b);
	return 1;
}

size_t fzn_load_sample_write(const fzn_machine_load_t *load, uint8_t *out, size_t cap)
{
	uint8_t cpus[FZN_LOAD_CPUS_MAX], cards[FZN_MACHINE_LOAD_CARDS_MAX * 18u], body[FZN_LOAD_SAMPLE_MAX];
	uint32_t n_cpus = 0, n_cards = 0, n = 0, wrote = 0;
	size_t i;

	if (!load || !out || cap > UINT32_MAX)
		return 0;
	memset(cpus, (int)FZN_MACHINE_LOAD_UNKNOWN, sizeof(cpus));
	for (i = 0; i < load->cpu_count; i++) {
		if (load->cpus[i].number >= FZN_LOAD_CPUS_MAX)
			continue;
		cpus[load->cpus[i].number] = load->cpus[i].busy;
		if (load->cpus[i].number >= n_cpus)
			n_cpus = load->cpus[i].number + 1u;
	}
	for (i = 0; i < load->card_count && i < FZN_MACHINE_LOAD_CARDS_MAX; i++) {
		const fzn_machine_card_t *c = &load->cards[i];

		if (c->number > UINT8_MAX)
			continue;
		if (fzn_load_wire_card_build(cards + n_cards, (uint32_t)sizeof(cards) - n_cards, (uint8_t)c->number, c->busy,
		                             c->memory, c->memory_used, &n)
		    != SITU_OK)
			return 0;
		n_cards += n;
	}
	if (fzn_load_wire_sample_build(body, sizeof(body), load->load_100, load->total.busy, load->memory, load->memory_used,
	                               cpus, n_cpus, cards, n_cards, &n)
	            != SITU_OK
	    || fzn_load_wire_message_build_sample(out, (uint32_t)cap, FZN_CMD_TELEMETRY, body, n, &wrote) != SITU_OK)
		return 0;
	return wrote;
}

int fzn_load_sample_ok(const uint8_t *msg, size_t len)
{
	situ_msg_t m;
	situ_view_t v;

	return len <= FZN_LOAD_SAMPLE_MAX && message_read(msg, len, &m, &v)
	       && fzn_load_wire_message_op_get(v) == FZN_LOAD_WIRE_OP_SAMPLE;
}

/* ---- who watches here ---- */

int fzn_load_watchers_take(fzn_load_watchers_t *w, const uint8_t key[FZN_PUBKEY_LEN], unsigned every_s,
                           unsigned for_s, uint64_t now_ms)
{
	fzn_load_watcher_t *r;
	size_t i;

	for (i = 0; i < w->count && memcmp(w->rows[i].key, key, FZN_PUBKEY_LEN) != 0; i++)
		;
	if (!for_s) {
		if (i < w->count)
			w->rows[i] = w->rows[--w->count];
		return 1;
	}
	if (i == w->room) {
		const size_t room = w->room ? 2u * w->room : 4u;
		fzn_load_watcher_t *more = realloc(w->rows, room * sizeof(*more));

		if (!more)
			return 0;
		w->rows = more;
		w->room = room;
	}
	r = &w->rows[i];
	if (i == w->count) {
		memcpy(r->key, key, FZN_PUBKEY_LEN);
		w->count++;
	}
	r->every_s = every_s ? every_s : 1u;
	r->until_ms = now_ms + for_s * 1000u;
	/* ITS ANSWER IS ONE, so the next is a whole interval on. */
	r->next_ms = now_ms + r->every_s * 1000u;
	return 1;
}

const fzn_load_watcher_t *fzn_load_watchers_due(fzn_load_watchers_t *w, uint64_t now_ms)
{
	size_t i = 0;

	while (i < w->count) {
		fzn_load_watcher_t *r = &w->rows[i];

		if (now_ms >= r->until_ms) {
			*r = w->rows[--w->count];
			continue;
		}
		if (now_ms >= r->next_ms) {
			/* FROM NOW, not from when it was due: a node held up sends one, and
			 * not all it missed. */
			r->next_ms = now_ms + r->every_s * 1000u;
			return r;
		}
		i++;
	}
	return NULL;
}

void fzn_load_watchers_free(fzn_load_watchers_t *w)
{
	free(w->rows);
	memset(w, 0, sizeof(*w));
}

/* ---- whom this host watches ---- */

void fzn_load_hosts_looked(fzn_load_hosts_t *h, unsigned every_s, uint64_t now_ms)
{
	const unsigned every = !every_s ? 1u : every_s > FZN_LOAD_EVERY_MAX_S ? FZN_LOAD_EVERY_MAX_S : every_s;
	size_t i;

	/* THE SOONEST OF SEVERAL WHO LOOK, until none does. One sooner than what the
	 * hosts were asked for has them asked again. */
	if (!fzn_load_hosts_wanted(h, now_ms) || every < h->every_s) {
		h->every_s = every;
		for (i = 0; i < h->count; i++)
			if (!h->rows[i].silences && !h->rows[i].old)
				h->rows[i].asked_ms = 0;
	}
	h->looked_ms = now_ms ? now_ms : 1u;
}

int fzn_load_hosts_wanted(const fzn_load_hosts_t *h, uint64_t now_ms)
{
	/* LONGER FOR WHO LOOKS SELDOM, or their watch ends between two looks. */
	return h->looked_ms && now_ms < h->looked_ms + FZN_LOAD_LOOKED_MS + 2u * 1000u * h->every_s;
}

fzn_load_host_t *fzn_load_hosts_of(fzn_load_hosts_t *h, const uint8_t key[FZN_PUBKEY_LEN], int make)
{
	size_t i;

	for (i = 0; i < h->count; i++)
		if (memcmp(h->rows[i].key, key, FZN_PUBKEY_LEN) == 0)
			return &h->rows[i];
	if (!make)
		return NULL;
	if (h->count == h->room) {
		const size_t room = h->room ? 2u * h->room : 8u;
		fzn_load_host_t *more = realloc(h->rows, room * sizeof(*more));

		if (!more)
			return NULL;
		h->rows = more;
		h->room = room;
	}
	memset(&h->rows[h->count], 0, sizeof(h->rows[0]));
	memcpy(h->rows[h->count].key, key, FZN_PUBKEY_LEN);
	return &h->rows[h->count++];
}

int fzn_load_host_due(const fzn_load_hosts_t *h, const fzn_load_host_t *host, uint64_t now_ms)
{
	const uint64_t every = h->every_s * 1000u;
	uint64_t wait;
	unsigned i;

	if (!fzn_load_hosts_wanted(h, now_ms) || host->waiting)
		return 0;
	if (!host->asked_ms)
		return 1;
	if (host->old)
		return now_ms >= host->asked_ms + FZN_LOAD_OLD_MS;
	/* TWICE AS LONG AFTER EACH SILENCE, so a host switched off is hardly asked. */
	for (wait = every, i = 0; i < host->silences && wait < FZN_LOAD_QUIET_MAX_MS; i++)
		wait *= 2u;
	if (host->silences)
		return now_ms >= host->asked_ms + (wait < FZN_LOAD_QUIET_MAX_MS ? wait : FZN_LOAD_QUIET_MAX_MS);
	/* ASKED FOR ONLY SO LONG; or what it sends does not come. */
	return now_ms >= host->asked_ms + FZN_LOAD_FOR_S * 1000u / 2u || now_ms >= host->heard_ms + 2u * every + every / 2u;
}

void fzn_load_host_asked(fzn_load_host_t *host, uint64_t now_ms)
{
	host->asked_ms = now_ms ? now_ms : 1u;
	host->waiting = 1;
}

int fzn_load_host_said(fzn_load_host_t *host, const uint8_t *msg, size_t len, uint64_t now_ms)
{
	uint8_t *kept;

	host->waiting = 0;
	if (!msg) {
		host->silences++;
		return 0;
	}
	host->silences = 0;
	host->old = !fzn_load_sample_ok(msg, len);
	if (host->old || !(kept = realloc(host->sample, len)))
		return 0;
	memcpy(kept, msg, len);
	host->sample = kept;
	host->sample_len = len;
	host->heard_ms = now_ms ? now_ms : 1u;
	return 1;
}

void fzn_load_hosts_free(fzn_load_hosts_t *h)
{
	size_t i;

	for (i = 0; i < h->count; i++)
		free(h->rows[i].sample);
	free(h->rows);
	memset(h, 0, sizeof(*h));
}
