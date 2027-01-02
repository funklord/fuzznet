/* A screen shown in a call, less the pixels: media/screen.h, sec 2182. */
#include "screen.h"

#include "../wire/bytes.h"
#include "../wire/generated/screen_wire.h"
#include "../wire/generated/screen_wire_build.h"

#include <string.h>

/* WHAT MAY GO AT ONCE, in ms of the rate: a burst no longer than this, as the
 * call's sound goes the same way. */
#define BURST_MS 100
/* SLOWED, and not again until what stood in the queues had time to go. */
#define SLOWED_REST_MS 2000u
/* A TILE ASKED FOR this soon after it went was lost on its way, not late to
 * somebody who has just joined. */
#define LOST_WITHIN_MS 3000u
#define LOST_LEAST 4u

size_t fzn_screen_tiles(unsigned width, unsigned height)
{
	if (!width || !height || width > FZN_SCREEN_SIDE_MAX || height > FZN_SCREEN_SIDE_MAX)
		return 0;
	return (size_t)((width + FZN_SCREEN_TILE_W - 1u) / FZN_SCREEN_TILE_W)
	       * ((height + FZN_SCREEN_TILE_H - 1u) / FZN_SCREEN_TILE_H);
}

void fzn_screen_tile_at(unsigned width, unsigned height, size_t number, unsigned *x, unsigned *y, unsigned *w,
                        unsigned *h)
{
	const unsigned across = (width + FZN_SCREEN_TILE_W - 1u) / FZN_SCREEN_TILE_W;

	*x = *y = *w = *h = 0;
	if (number >= fzn_screen_tiles(width, height))
		return;
	*x = (unsigned)(number % across) * FZN_SCREEN_TILE_W;
	*y = (unsigned)(number / across) * FZN_SCREEN_TILE_H;
	*w = width - *x < FZN_SCREEN_TILE_W ? width - *x : FZN_SCREEN_TILE_W;
	*h = height - *y < FZN_SCREEN_TILE_H ? height - *y : FZN_SCREEN_TILE_H;
}

int fzn_screen_read(const uint8_t *bytes, size_t len, fzn_screen_word_t *out)
{
	situ_msg_t m;
	situ_view_t v, b;

	if (!bytes || !out || len > UINT32_MAX)
		return 0;
	memset(out, 0, sizeof(*out));
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_screen_wire_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_screen_wire_message_validate(v) != SITU_OK)
		return 0;
	out->kind = (fzn_screen_kind_t)fzn_screen_wire_message_kind_get(v);
	out->share = fzn_screen_wire_message_share_get(v);
	switch (out->kind) {
	case FZN_SCREEN_STATE:
		if (fzn_screen_wire_message_body_state_view(v, &b) != SITU_OK)
			return 0;
		out->width = fzn_screen_wire_state_width_get(b);
		out->height = fzn_screen_wire_state_height_get(b);
		out->versions = fzn_screen_wire_state_versions_ptr(b);
		/* ONE A TILE, which the layout cannot say. */
		return fzn_screen_wire_state_versions_len(b) == fzn_screen_tiles(out->width, out->height);
	case FZN_SCREEN_TILE:
		if (fzn_screen_wire_message_body_tile_view(v, &b) != SITU_OK)
			return 0;
		out->width = fzn_screen_wire_tile_width_get(b);
		out->height = fzn_screen_wire_tile_height_get(b);
		out->number = fzn_screen_wire_tile_number_get(b);
		out->version = fzn_screen_wire_tile_version_get(b);
		out->picture = fzn_screen_wire_tile_picture_ptr(b);
		out->picture_len = fzn_screen_wire_tile_picture_len(b);
		return out->picture_len > 0u && out->number < fzn_screen_tiles(out->width, out->height);
	case FZN_SCREEN_SEEN:
		if (fzn_screen_wire_message_body_seen_view(v, &b) != SITU_OK)
			return 0;
		out->waited_ms = fzn_screen_wire_seen_waited_ms_get(b);
		out->missing = fzn_screen_wire_seen_missing_ptr(b);
		out->missing_n = fzn_screen_wire_seen_missing_len(b) / 2u;
		return fzn_screen_wire_seen_missing_len(b) % 2u == 0u && out->missing_n <= FZN_SCREEN_TILES_MAX;
	case FZN_SCREEN_OVER:
		/* AND NOTHING AFTER IT, which the layout cannot say. */
		return len == FZN_SCREEN_WIRE_MESSAGE_SIZE_MIN;
	default:
		return 0;
	}
}

size_t fzn_screen_write(const fzn_screen_word_t *w, uint8_t *out, size_t cap)
{
	const uint32_t at = FZN_SCREEN_WIRE_MESSAGE_SIZE_MIN;
	uint32_t body = 0, room;
	situ_err_t err = SITU_OK;
	situ_msg_t m;
	situ_view_t v;
	fzn_screen_word_t back;

	if (!w || !out || cap < at || cap > UINT32_MAX)
		return 0;
	room = (uint32_t)cap - at;
	switch (w->kind) {
	case FZN_SCREEN_STATE:
		if (!w->versions)
			return 0;
		err = fzn_screen_wire_state_build(out + at, room, w->width, w->height, w->versions,
		                                  (uint32_t)fzn_screen_tiles(w->width, w->height), &body);
		break;
	case FZN_SCREEN_TILE:
		if (!w->picture || !w->picture_len || w->picture_len > cap)
			return 0;
		err = fzn_screen_wire_tile_build(out + at, room, w->width, w->height, w->number, w->version, w->picture,
		                                 (uint32_t)w->picture_len, &body);
		break;
	case FZN_SCREEN_SEEN:
		if ((w->missing_n && !w->missing) || w->missing_n > FZN_SCREEN_TILES_MAX)
			return 0;
		err = fzn_screen_wire_seen_build(out + at, room, w->waited_ms, w->missing, (uint32_t)(2u * w->missing_n),
		                                 &body);
		break;
	case FZN_SCREEN_OVER:
		break;
	default:
		return 0;
	}
	if (err != SITU_OK)
		return 0;
	/* THE KIND FIRST, which the message's view is sized by. */
	out[0] = (uint8_t)w->kind;
	situ_msg_init(&m, out, at + body);
	if (fzn_screen_wire_message_view(&m, 0u, at + body, &v) != SITU_OK)
		return 0;
	fzn_screen_wire_message_share_set(v, w->share);
	/* NOTHING WRITTEN that the other end would not read. */
	return fzn_screen_read(out, at + body, &back) ? at + body : 0u;
}

/* ---- the end that shows ---- */

/* EVERY TILE to be sent, as nobody holds any of them. */
static void out_afresh(fzn_screen_out_t *o)
{
	o->at = 0;
	memset(o->version, 0, sizeof(o->version));
	memset(o->wanted, 0, sizeof(o->wanted));
	memset(o->sent_ms, 0, sizeof(o->sent_ms));
	memset(o->changed, 1, sizeof(o->changed));
	/* THE STATE AT ONCE, so that who looks knows the size. */
	o->state_ms = 0;
	o->since = 0;
}

void fzn_screen_out_begin(fzn_screen_out_t *o, uint8_t share)
{
	memset(o, 0, sizeof(*o));
	o->share = share;
	o->rate = FZN_SCREEN_RATE_FIRST;
	out_afresh(o);
}

int fzn_screen_out_size(fzn_screen_out_t *o, unsigned width, unsigned height)
{
	const size_t tiles = fzn_screen_tiles(width, height);

	if (!tiles || tiles > FZN_SCREEN_TILES_MAX)
		return -1;
	if (width == o->width && height == o->height)
		return 0;
	o->width = (uint16_t)width;
	o->height = (uint16_t)height;
	o->tiles = tiles;
	o->share++;
	out_afresh(o);
	return 1;
}

void fzn_screen_out_changed(fzn_screen_out_t *o, size_t number)
{
	if (number < o->tiles)
		o->changed[number] = 1;
}

/* WHAT THE RATE LETS GO, up to now: no more saved up than a burst, and what
 * went over it owed. */
static void out_may(fzn_screen_out_t *o, uint64_t now_ms)
{
	const int64_t most = (int64_t)o->rate * BURST_MS;

	if (!o->may_ms)
		o->may = most;
	else if (now_ms > o->may_ms)
		o->may += (int64_t)(now_ms - o->may_ms > 60000u ? 60000u : now_ms - o->may_ms) * o->rate;
	if (o->may > most)
		o->may = most;
	o->may_ms = now_ms;
}

int fzn_screen_out_next(fzn_screen_out_t *o, uint64_t now_ms)
{
	size_t i;

	out_may(o, now_ms);
	/* IN TURN, so that a part which never stands still -- a film, a clock --
	 * does not keep the rest from being sent. */
	for (i = 0; i < o->tiles; i++) {
		const size_t t = (o->at + i) % o->tiles;

		if (!o->changed[t] && !o->wanted[t])
			continue;
		if (o->may <= 0) {
			o->short_of = 1;
			return -1;
		}
		return (int)t;
	}
	return -1;
}

uint8_t fzn_screen_out_version(const fzn_screen_out_t *o, size_t number)
{
	uint8_t v;

	if (number >= o->tiles)
		return 0;
	v = o->version[number];
	if (!o->changed[number] && v)
		return v; /* what they had once, sent again */
	return v == 255u ? 1u : (uint8_t)(v + 1u);
}

void fzn_screen_out_sent(fzn_screen_out_t *o, size_t number, size_t bytes, uint64_t now_ms)
{
	if (number >= o->tiles)
		return;
	o->version[number] = fzn_screen_out_version(o, number);
	o->changed[number] = o->wanted[number] = 0;
	o->sent_ms[number] = now_ms;
	o->at = number + 1u;
	o->since++;
	fzn_screen_out_spent(o, bytes);
}

void fzn_screen_out_spent(fzn_screen_out_t *o, size_t bytes) { o->may -= (int64_t)bytes * 1000; }

size_t fzn_screen_out_state(fzn_screen_out_t *o, uint64_t now_ms, uint8_t *out, size_t cap)
{
	fzn_screen_word_t w;
	size_t n;

	if (!o->tiles || (o->state_ms && now_ms - o->state_ms < FZN_SCREEN_STATE_MS))
		return 0;
	memset(&w, 0, sizeof(w));
	w.kind = FZN_SCREEN_STATE;
	w.share = o->share;
	w.width = o->width;
	w.height = o->height;
	w.versions = o->version;
	n = fzn_screen_write(&w, out, cap);
	if (n) {
		o->state_ms = now_ms;
		fzn_screen_out_spent(o, n);
	}
	return n;
}

int fzn_screen_out_heard(fzn_screen_out_t *o, const fzn_screen_word_t *seen, uint64_t now_ms)
{
	size_t i, lost = 0;

	if (seen->kind != FZN_SCREEN_SEEN || seen->share != o->share || !o->tiles)
		return 0;
	o->seen_ms = now_ms;
	for (i = 0; i < seen->missing_n; i++) {
		const size_t t = fzn_get_be16(seen->missing + 2u * i);

		if (t >= o->tiles || !o->version[t])
			continue;
		o->wanted[t] = 1;
		if (now_ms - o->sent_ms[t] < LOST_WITHIN_MS)
			lost++;
	}
	if (seen->waited_ms > FZN_SCREEN_WAITED_MS || (lost >= LOST_LEAST && 2u * lost > o->since)) {
		if (!o->slowed_ms || now_ms - o->slowed_ms >= SLOWED_REST_MS) {
			o->rate = o->rate / 2u < FZN_SCREEN_RATE_LEAST ? FZN_SCREEN_RATE_LEAST : o->rate / 2u;
			o->slowed_ms = now_ms;
		}
	} else if (o->short_of && (!o->slowed_ms || now_ms - o->slowed_ms >= SLOWED_REST_MS)) {
		o->rate = o->rate + o->rate / 4u > FZN_SCREEN_RATE_MOST ? FZN_SCREEN_RATE_MOST : o->rate + o->rate / 4u;
	}
	o->short_of = 0;
	o->since = 0;
	return 1;
}

/* ---- the end that looks ---- */

int fzn_screen_in_live(const fzn_screen_in_t *in, uint64_t now_ms)
{
	return in->live && now_ms - in->heard_ms < FZN_SCREEN_SILENT_MS;
}

int fzn_screen_in_take(fzn_screen_in_t *in, const fzn_screen_word_t *w, uint32_t at_ms, uint64_t now_ms)
{
	int took = FZN_SCREEN_TOOK_WORD;

	if (w->kind == FZN_SCREEN_OVER) {
		/* THIS SHOWING, or a later one never seen here, as its size may
		 * change just before: the one there is ended either way. That of
		 * one before, late, is nothing, and no sign of life. */
		const int was = in->live;

		if (was && (uint8_t)(w->share - in->share) >= 128u)
			return FZN_SCREEN_TOOK_NOTHING;
		/* ITS TILES STILL ON THEIR WAY are nothing from here on. */
		in->over = 1;
		in->over_share = w->share;
		in->over_ms = now_ms;
		in->live = 0;
		return was ? FZN_SCREEN_TOOK_OVER : FZN_SCREEN_TOOK_NOTHING;
	}
	if ((w->kind != FZN_SCREEN_STATE && w->kind != FZN_SCREEN_TILE)
	    || (in->over && (w->share == in->over_share || (uint8_t)(w->share - in->over_share) >= 128u)
	        && now_ms - in->over_ms < FZN_SCREEN_SILENT_MS))
		return FZN_SCREEN_TOOK_NOTHING;
	if (!in->live || in->share != w->share || in->width != w->width || in->height != w->height) {
		/* ONE OF THE SHOWING BEFORE, late: numbers go on, round past 255.
		 * One not heard of any more is not before anything. */
		if (fzn_screen_in_live(in, now_ms) && (uint8_t)(w->share - in->share) >= 128u)
			return FZN_SCREEN_TOOK_NOTHING;
		/* EACH IS A PICTURE MADE, of up to 26 MB, for ten bytes of a
		 * peer's: another size only under a number of its own, as every
		 * sender gives it, and those a few a second. The state, said once
		 * a second, begins what was put off. */
		if ((fzn_screen_in_live(in, now_ms) && in->share == w->share)
		    || (in->new_ms && now_ms - in->new_ms < FZN_SCREEN_NEW_MS))
			return FZN_SCREEN_TOOK_NOTHING;
		in->new_ms = now_ms;
		in->live = 1;
		in->over = 0;
		in->share = w->share;
		in->width = w->width;
		in->height = w->height;
		in->tiles = fzn_screen_tiles(w->width, w->height);
		memset(in->held, 0, sizeof(in->held));
		in->timed = 0;
		took |= FZN_SCREEN_TOOK_NEW;
	}
	in->heard_ms = now_ms;
	in->newest = (int64_t)now_ms - (int64_t)at_ms;
	if (!in->timed || in->newest < in->quickest)
		in->quickest = in->newest;
	in->timed = 1;
	return took;
}

void fzn_screen_in_another(fzn_screen_in_t *in)
{
	const uint64_t new_ms = in->new_ms, second_ms = in->second_ms;
	const uint32_t unpacked = in->unpacked;

	memset(in, 0, sizeof(*in));
	in->new_ms = new_ms;
	in->second_ms = second_ms;
	in->unpacked = unpacked;
}

int fzn_screen_in_may(fzn_screen_in_t *in, uint64_t now_ms)
{
	if (now_ms - in->second_ms >= 1000u) {
		in->second_ms = now_ms;
		in->unpacked = 0;
	}
	if (in->unpacked >= FZN_SCREEN_TILES_A_SECOND)
		return 0;
	in->unpacked++;
	return 1;
}

int fzn_screen_in_news(const fzn_screen_in_t *in, const fzn_screen_word_t *tile)
{
	const uint8_t held = tile->number < in->tiles ? in->held[tile->number] : tile->version;

	return tile->kind == FZN_SCREEN_TILE && in->live && tile->share == in->share && held != tile->version
	       && (!held || (uint8_t)(tile->version - held) < 128u);
}

void fzn_screen_in_drew(fzn_screen_in_t *in, const fzn_screen_word_t *tile)
{
	if (fzn_screen_in_news(in, tile))
		in->held[tile->number] = tile->version;
}

size_t fzn_screen_in_seen(const fzn_screen_in_t *in, const fzn_screen_word_t *state, uint8_t *out, size_t cap)
{
	uint8_t missing[2u * FZN_SCREEN_TILES_MAX];
	const int64_t waited = in->newest - in->quickest;
	fzn_screen_word_t w;
	size_t i;

	if (state->kind != FZN_SCREEN_STATE || !in->live || state->share != in->share)
		return 0;
	memset(&w, 0, sizeof(w));
	w.kind = FZN_SCREEN_SEEN;
	w.share = in->share;
	w.waited_ms = (uint16_t)(waited > 0xffff ? 0xffff : waited);
	w.missing = missing;
	for (i = 0; i < in->tiles; i++) {
		const uint8_t held = in->held[i], now = state->versions[i];

		/* NOT SENT YET is not missing, and one newer than the state says
		 * overtook it. */
		if (!now || held == now || (held && (uint8_t)(now - held) >= 128u))
			continue;
		fzn_put_be16(missing + 2u * w.missing_n++, (uint16_t)i);
	}
	return fzn_screen_write(&w, out, cap);
}
