/* A call's words and its table. node/live.h says what and why. */
#include "live.h"

#include <stdlib.h>
#include <string.h>

#include "types.h"
#include "../wire/bytes.h"
#include "../wire/generated/call.h"
#include "../wire/generated/call_build.h"

int fzn_live_is_word(const uint8_t *bytes, size_t len)
{
	return bytes && len >= FZN_LIVE_HEAD_LEN && bytes[0] == FZN_CMD_CALL;
}

/* THE BODY'S SIZE FOR A KIND whose body is fixed, from the schema: the message's
 * whole length must be its head and this, nothing after it. */
static size_t fixed_body(fzn_live_kind_t kind)
{
	switch (kind) {
	case FZN_LIVE_RING:
		return FZN_CALL_RING_SIZE_MAX;
	case FZN_LIVE_REPORT:
		return FZN_CALL_REPORT_SIZE_MAX;
	case FZN_LIVE_PARTICIPANT:
		return FZN_CALL_PARTICIPANT_SIZE_MAX;
	case FZN_LIVE_HERE:
		return FZN_CALL_HERE_SIZE_MAX;
	case FZN_LIVE_CARRIED:
		return FZN_CALL_CARRIED_SIZE_MAX;
	case FZN_LIVE_BRING:
		return FZN_CALL_BRING_SIZE_MAX;
	case FZN_LIVE_VOUCH:
		return FZN_CALL_VOUCH_SIZE_MAX;
	default:
		return FZN_CALL_NOTHING_SIZE_MAX;
	}
}

/* A WORD'S GROUP, or NULL for a call of none into `*group`: 0 where it says that
 * there is none and names one beside it, which no host writes (sec 2430). */
static int group_read(uint8_t has, const uint8_t *at, const uint8_t **group)
{
	static const uint8_t none[FZN_LIVE_GROUP_LEN];

	*group = has ? at : NULL;
	return has || memcmp(at, none, sizeof(none)) == 0;
}

/* READ BY THE READER node/call.situ GENERATES, sec 1068: its view and its
 * validation say what the bytes are, where this file once counted offsets by
 * hand. What the schema cannot say yet stays here: a piece within its pieces,
 * and a fixed body's message carrying nothing after it. */
int fzn_live_read(const uint8_t *bytes, size_t len, fzn_live_word_t *out)
{
	situ_msg_t msg;
	situ_view_t v, b;

	if (!out || !fzn_live_is_word(bytes, len) || len > UINT32_MAX)
		return 0;
	/* A RING OF NO GROUP, the short form, sec 2021: every ring a host from
	 * before sec 1984 says, and every ring of no group said since. The long
	 * form is the short with HAS_GROUP and GROUP after it, so the short is
	 * read as the long with both zero -- by the schema's reader, over a copy
	 * the group's 33 zero bytes long -- and WHOM pointed back into BYTES.
	 * By its length, the old ring carrying no version to tell it by. */
	if (len == FZN_LIVE_RING_SHORT_LEN && bytes[1] == (uint8_t)FZN_LIVE_RING) {
		uint8_t whole[FZN_LIVE_RING_LEN];

		memset(whole, 0, sizeof(whole));
		memcpy(whole, bytes, len);
		if (!fzn_live_read(whole, sizeof(whole), out) || out->group)
			return 0;
		out->whom = bytes + (out->whom - whole);
		return 1;
	}
	situ_msg_init(&msg, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_call_message_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_call_message_validate(v) != SITU_OK)
		return 0;
	memset(out, 0, sizeof(*out));
	out->kind = (fzn_live_kind_t)fzn_call_message_kind_get(v);
	memcpy(out->call, fzn_call_message_call_ptr(v), FZN_LIVE_CALL_LEN);
	if (out->kind != FZN_LIVE_FRAME && out->kind != FZN_LIVE_OTHERS && out->kind != FZN_LIVE_GOING
	    && out->kind != FZN_LIVE_CARRIERS && len != FZN_LIVE_HEAD_LEN + fixed_body(out->kind))
		return 0;
	switch (out->kind) {
	case FZN_LIVE_RING:
		if (fzn_call_message_body_ring_view(v, &b) != SITU_OK)
			return 0;
		out->kinds = fzn_call_ring_kinds_get(b);
		out->whom = fzn_call_ring_whom_ptr(b);
		return group_read(fzn_call_ring_has_group_get(b), fzn_call_ring_group_ptr(b), &out->group);
	case FZN_LIVE_ANSWER:
	case FZN_LIVE_DECLINE:
	case FZN_LIVE_HANGUP:
	case FZN_LIVE_RINGING:
	case FZN_LIVE_NO_ANSWER:
	case FZN_LIVE_BUSY:
	case FZN_LIVE_ANSWERED_ELSEWHERE:
	case FZN_LIVE_DECLINED_ELSEWHERE:
		return 1;
	case FZN_LIVE_REPORT:
		if (fzn_call_message_body_report_view(v, &b) != SITU_OK)
			return 0;
		out->stream = fzn_call_report_stream_get(b);
		out->received = fzn_call_report_received_get(b);
		out->lost = fzn_call_report_lost_get(b);
		out->jitter_ms = fzn_call_report_jitter_ms_get(b);
		out->last_at_ms = fzn_call_report_last_at_ms_get(b);
		out->held_ms = fzn_call_report_held_ms_get(b);
		return 1;
	case FZN_LIVE_PARTICIPANT:
		if (fzn_call_message_body_participant_view(v, &b) != SITU_OK)
			return 0;
		out->from = fzn_call_participant_index_get(b);
		out->whom = fzn_call_participant_whom_ptr(b);
		return 1;
	case FZN_LIVE_OTHERS:
		/* WHOLE USERS, at least one and no more than TOTAL says: what the
		 * schema cannot say of a run of bytes. */
		if (fzn_call_message_body_others_view(v, &b) != SITU_OK)
			return 0;
		out->others_total = fzn_call_others_total_get(b);
		out->others = fzn_call_others_whom_ptr(b);
		out->others_n = fzn_call_others_whom_len(b) / FZN_PUBKEY_LEN;
		return fzn_call_others_whom_len(b) % FZN_PUBKEY_LEN == 0u && out->others_n
		       && out->others_n <= out->others_total;
	case FZN_LIVE_GOING:
		/* WHOLE PEOPLE, at least one, and none past TOTAL. */
		if (fzn_call_message_body_going_view(v, &b) != SITU_OK)
			return 0;
		out->kinds = fzn_call_going_kinds_get(b);
		if (!group_read(fzn_call_going_has_group_get(b), fzn_call_going_group_ptr(b), &out->group))
			return 0;
		out->up_s = fzn_call_going_up_s_get(b);
		out->people_total = fzn_call_going_total_get(b);
		out->people_first = fzn_call_going_first_get(b);
		out->people = fzn_call_going_people_ptr(b);
		out->people_n = fzn_call_going_people_len(b) / FZN_LIVE_PERSON_LEN;
		return fzn_call_going_people_len(b) % FZN_LIVE_PERSON_LEN == 0u && out->people_n
		       && out->people_first + out->people_n <= out->people_total;
	case FZN_LIVE_CARRIERS:
		/* WHOLE DEVICES, at least one, and none past TOTAL. */
		if (fzn_call_message_body_carriers_view(v, &b) != SITU_OK)
			return 0;
		out->turn = fzn_call_carriers_turn_get(b);
		out->from = fzn_call_carriers_mine_get(b);
		out->hosts_total = fzn_call_carriers_total_get(b);
		out->hosts_first = fzn_call_carriers_first_get(b);
		out->hosts = fzn_call_carriers_hosts_ptr(b);
		out->hosts_n = fzn_call_carriers_hosts_len(b) / FZN_LIVE_CARRIER_LEN;
		return fzn_call_carriers_hosts_len(b) % FZN_LIVE_CARRIER_LEN == 0u && out->hosts_n
		       && out->hosts_first + out->hosts_n <= out->hosts_total;
	case FZN_LIVE_HERE:
		if (fzn_call_message_body_here_view(v, &b) != SITU_OK)
			return 0;
		out->asks = fzn_call_here_asks_get(b);
		out->turn = fzn_call_here_turn_get(b);
		out->from = fzn_call_here_index_get(b);
		out->power = fzn_call_here_power_get(b);
		out->reaches = fzn_call_here_reaches_get(b);
		out->quiet_ms = fzn_call_here_quiet_ms_get(b);
		return 1;
	case FZN_LIVE_CARRIED:
		if (fzn_call_message_body_carried_view(v, &b) != SITU_OK)
			return 0;
		out->how = fzn_call_carried_how_get(b);
		out->turn = fzn_call_carried_turn_get(b);
		out->from = fzn_call_carried_index_get(b);
		out->host = fzn_call_carried_host_ptr(b);
		return 1;
	case FZN_LIVE_BRING:
		if (fzn_call_message_body_bring_view(v, &b) != SITU_OK)
			return 0;
		out->whom = fzn_call_bring_whom_ptr(b);
		return 1;
	case FZN_LIVE_VOUCH:
		if (fzn_call_message_body_vouch_view(v, &b) != SITU_OK)
			return 0;
		out->have = fzn_call_vouch_have_get(b);
		out->tells = fzn_call_vouch_tells_get(b);
		out->host = fzn_call_vouch_host_ptr(b);
		/* THE THREE IN A ROW, as the session ask they are the body of. */
		out->half = fzn_call_vouch_random_ptr(b);
		out->family = fzn_call_vouch_family_get(b);
		out->port = fzn_call_vouch_port_get(b);
		out->address = fzn_call_vouch_address_ptr(b);
		return !out->family || out->family == 4u || out->family == 6u;
	case FZN_LIVE_FRAME:
		if (fzn_call_message_body_frame_view(v, &b) != SITU_OK)
			return 0;
		out->stream = fzn_call_frame_stream_get(b);
		out->from = fzn_call_frame_from_get(b);
		out->seq = fzn_call_frame_seq_get(b);
		out->at_ms = fzn_call_frame_at_ms_get(b);
		out->piece = fzn_call_frame_piece_get(b);
		out->pieces = fzn_call_frame_pieces_get(b);
		out->media = fzn_call_frame_media_ptr(b);
		out->media_len = fzn_call_frame_media_len(b);
		return out->piece < out->pieces;
	default:
		return 0;
	}
}

int fzn_live_person_read(const fzn_live_word_t *w, size_t i, fzn_live_person_t *out)
{
	situ_msg_t msg;
	situ_view_t v;

	if (!w || !out || i >= w->people_n)
		return 0;
	situ_msg_init(&msg, (uint8_t *)(uintptr_t)(w->people + i * FZN_LIVE_PERSON_LEN), FZN_LIVE_PERSON_LEN);
	if (fzn_call_person_view(&msg, 0u, &v) != SITU_OK || fzn_call_person_validate(v) != SITU_OK)
		return 0;
	out->index = fzn_call_person_index_get(v);
	out->state = fzn_call_person_state_get(v);
	if (out->state > FZN_LIVE_OUT)
		out->state = FZN_LIVE_OUT;
	out->lost_pct = fzn_call_person_lost_pct_get(v);
	memcpy(out->whom, fzn_call_person_whom_ptr(v), FZN_PUBKEY_LEN);
	return 1;
}

int fzn_live_person_write(const fzn_live_person_t *p, uint8_t *out)
{
	uint32_t n = 0;
	uint8_t state;

	if (!p || !out)
		return 0;
	/* WHY IS FOR THE HUB'S OWN USER: who is lost has left, to the others, and every
	 * other reason is that they are not in it. */
	state = p->state == FZN_LIVE_LOST ? FZN_LIVE_LEFT : p->state > FZN_LIVE_OUT ? FZN_LIVE_OUT : p->state;
	return fzn_call_person_build(out, FZN_LIVE_PERSON_LEN, p->index, state, p->lost_pct, p->whom, &n) == SITU_OK
	       && n == FZN_LIVE_PERSON_LEN;
}

/* ---- the call carried on, sec 2390 ---- */

int fzn_live_carrier_read(const fzn_live_word_t *w, size_t i, fzn_live_carrier_t *out)
{
	situ_msg_t msg;
	situ_view_t v;

	if (!w || !out || i >= w->hosts_n)
		return 0;
	situ_msg_init(&msg, (uint8_t *)(uintptr_t)(w->hosts + i * FZN_LIVE_CARRIER_LEN), FZN_LIVE_CARRIER_LEN);
	if (fzn_call_carrier_host_view(&msg, 0u, &v) != SITU_OK || fzn_call_carrier_host_validate(v) != SITU_OK)
		return 0;
	out->index = fzn_call_carrier_host_index_get(v);
	out->may = fzn_call_carrier_host_may_get(v);
	memcpy(out->host, fzn_call_carrier_host_host_ptr(v), FZN_PUBKEY_LEN);
	memcpy(out->whom, fzn_call_carrier_host_whom_ptr(v), FZN_PUBKEY_LEN);
	return 1;
}

int fzn_live_carrier_write(const fzn_live_carrier_t *c, uint8_t *out)
{
	uint32_t n = 0;

	return c && out
	       && fzn_call_carrier_host_build(out, FZN_LIVE_CARRIER_LEN, c->index, c->may, c->host, c->whom, &n) == SITU_OK
	       && n == FZN_LIVE_CARRIER_LEN;
}

int fzn_live_heir_order(const fzn_live_heir_t *a, const fzn_live_heir_t *b)
{
	static const uint8_t POWER[] = { 1, 2, 0 }; /* by fzn_live_power_t, the least first */
	const fzn_live_heir_t *const of[2] = { a, b };
	unsigned is[2][4], i, k;

	for (i = 0; i < 2u; i++) {
		const fzn_live_heir_t *const h = of[i];

		is[i][0] = h->may != FZN_LIVE_MAY_TAKE;
		is[i][1] = h->reaches == FZN_LIVE_REACHES_UNKNOWN || h->reaches >= h->of ? 0u : (unsigned)(h->of - h->reaches);
		is[i][2] = h->power < sizeof(POWER) ? POWER[h->power] : 1u;
		is[i][3] = h->bad_line != 0;
	}
	for (k = 0; k < 4u; k++)
		if (is[0][k] != is[1][k])
			return is[0][k] < is[1][k] ? -1 : 1;
	return a->index < b->index ? -1 : a->index > b->index;
}

uint16_t fzn_live_reaches(int known, size_t heard, size_t others, size_t without)
{
	const size_t n = known ? heard : others > without ? others - without : 0u;

	if (!known && !without)
		return FZN_LIVE_REACHES_UNKNOWN;
	return (uint16_t)(n < FZN_LIVE_REACHES_UNKNOWN ? n : FZN_LIVE_REACHES_UNKNOWN - 1u);
}

int fzn_live_takes(size_t place, uint64_t quiet_ms, size_t answered, size_t hears_it)
{
	return quiet_ms >= FZN_LIVE_TAKE_MS + (uint64_t)place * FZN_LIVE_TAKE_STEP_MS && answered && !hears_it;
}

int fzn_live_senior(uint32_t turn, uint16_t index, uint32_t other_turn, uint16_t other_index)
{
	return turn != other_turn ? turn < other_turn : index < other_index;
}

int fzn_live_stands_over(const fzn_live_stand_t *s)
{
	if (!s || !s->others || s->turn > s->here)
		return 0;
	if (s->led && s->turn <= s->led_turn)
		return s->turn == s->led_turn && !s->led_done;
	return s->turn > s->former && fzn_live_senior(s->turn, s->index, s->here, s->mine);
}

fzn_live_meet_t fzn_live_meets(int senior, size_t with, size_t heard, uint64_t ms)
{
	if (with ? !heard && ms >= FZN_LIVE_MEET_MS : senior || ms >= FZN_LIVE_MEET_JUNIOR_MS)
		return FZN_LIVE_MEET_JOIN;
	return senior && heard && ms >= FZN_LIVE_MEET_MS ? FZN_LIVE_MEET_STAND : FZN_LIVE_MEET_WAIT;
}

int fzn_live_read_local(const uint8_t *bytes, size_t len, fzn_live_word_t *out)
{
	situ_msg_t msg;
	situ_view_t v, b;

	if (!out || !fzn_live_is_word(bytes, len) || len > UINT32_MAX)
		return 0;
	situ_msg_init(&msg, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_call_message_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_call_message_validate(v) != SITU_OK)
		return 0;
	memset(out, 0, sizeof(*out));
	out->kind = (fzn_live_kind_t)fzn_call_message_kind_get(v);
	memcpy(out->call, fzn_call_message_call_ptr(v), FZN_LIVE_CALL_LEN);
	if (out->kind == FZN_LIVE_MEDIA_OPEN)
		return len == FZN_LIVE_HEAD_LEN;
	if (out->kind != FZN_LIVE_MEDIA || fzn_call_message_body_media_view(v, &b) != SITU_OK)
		return 0;
	out->stream = fzn_call_whole_stream_get(b);
	out->from = fzn_call_whole_from_get(b);
	out->seq = fzn_call_whole_seq_get(b);
	out->at_ms = fzn_call_whole_at_ms_get(b);
	out->media = fzn_call_whole_media_ptr(b);
	out->media_len = fzn_call_whole_media_len(b);
	return out->media_len <= FZN_LIVE_MEDIA_MAX;
}

/* WRITTEN BY THE BUILDERS node/call.situ GENERATES, sec 1083, as it is read by
 * its reader (sec 1068): the arm's body built in place after the head, the head
 * set through the message's own setters, and the whole validated -- no offset
 * counted here. What the schema cannot say stays: a piece within its pieces, and
 * media with no bytes behind it. */
size_t fzn_live_write(const fzn_live_word_t *w, uint8_t *out, size_t cap)
{
	const uint32_t at = FZN_CALL_MESSAGE_SIZE_MIN;
	uint32_t body = 0, room;
	situ_err_t err = SITU_OK;
	situ_msg_t msg;
	situ_view_t v;

	if (!w || !out || cap < at || cap > UINT32_MAX)
		return 0;
	room = (uint32_t)cap - at;
	switch (w->kind) {
	case FZN_LIVE_RING:
		if (!w->whom)
			return 0;
		{
			static const uint8_t none[FZN_LIVE_GROUP_LEN];

			err = fzn_call_ring_build(out + at, room, w->kinds, w->whom, w->group ? 1u : 0u,
			                          w->group ? w->group : none, &body);
		}
		break;
	case FZN_LIVE_ANSWER:
	case FZN_LIVE_DECLINE:
	case FZN_LIVE_HANGUP:
	case FZN_LIVE_RINGING:
	case FZN_LIVE_NO_ANSWER:
	case FZN_LIVE_BUSY:
	case FZN_LIVE_ANSWERED_ELSEWHERE:
	case FZN_LIVE_DECLINED_ELSEWHERE:
		break;
	case FZN_LIVE_FRAME:
		if (w->piece >= w->pieces || (w->media_len && !w->media) || w->media_len > UINT32_MAX)
			return 0;
		err = fzn_call_frame_build(out + at, room, w->stream, w->from, w->seq, w->at_ms, w->piece,
		                           w->pieces, w->media, (uint32_t)w->media_len, &body);
		break;
	case FZN_LIVE_REPORT:
		err = fzn_call_report_build(out + at, room, w->stream, w->received, w->lost, w->jitter_ms,
		                            w->last_at_ms, w->held_ms, &body);
		break;
	case FZN_LIVE_PARTICIPANT:
		if (!w->whom)
			return 0;
		err = fzn_call_participant_build(out + at, room, w->from, w->whom, &body);
		break;
	case FZN_LIVE_OTHERS:
		if (!w->others || !w->others_n || w->others_n > FZN_LIVE_OTHERS_MAX || w->others_n > w->others_total)
			return 0;
		err = fzn_call_others_build(out + at, room, w->others_total, w->others,
		                            (uint32_t)(w->others_n * FZN_PUBKEY_LEN), &body);
		break;
	case FZN_LIVE_GOING: {
		static const uint8_t none[FZN_LIVE_GROUP_LEN];

		if (!w->people || !w->people_n || w->people_n > FZN_LIVE_PEOPLE_MAX
		    || w->people_first + w->people_n > w->people_total)
			return 0;
		err = fzn_call_going_build(out + at, room, 1u, w->kinds, w->group ? 1u : 0u, w->group ? w->group : none,
		                           w->up_s, w->people_total, w->people_first, w->people,
		                           (uint32_t)(w->people_n * FZN_LIVE_PERSON_LEN), &body);
		break;
	}
	case FZN_LIVE_CARRIERS:
		if (!w->hosts || !w->hosts_n || w->hosts_n > FZN_LIVE_CARRIERS_MAX || w->hosts_first + w->hosts_n > w->hosts_total)
			return 0;
		err = fzn_call_carriers_build(out + at, room, 1u, w->turn, w->from, w->hosts_total, w->hosts_first, w->hosts,
		                              (uint32_t)(w->hosts_n * FZN_LIVE_CARRIER_LEN), &body);
		break;
	case FZN_LIVE_HERE:
		err = fzn_call_here_build(out + at, room, 1u, w->asks, w->turn, w->from, w->power, w->reaches, w->quiet_ms, &body);
		break;
	case FZN_LIVE_CARRIED: {
		static const uint8_t nobody[FZN_PUBKEY_LEN];

		if (!w->host && w->how != FZN_LIVE_GONE)
			return 0;
		err = fzn_call_carried_build(out + at, room, 1u, w->how, w->turn, w->from, w->host ? w->host : nobody, &body);
		break;
	}
	case FZN_LIVE_BRING:
		if (!w->whom)
			return 0;
		err = fzn_call_bring_build(out + at, room, 1u, w->whom, &body);
		break;
	case FZN_LIVE_VOUCH: {
		static const uint8_t nowhere[FZN_LIVE_ADDRESS_LEN];

		if (!w->host || !w->half || (w->family && !w->address))
			return 0;
		err = fzn_call_vouch_build(out + at, room, 1u, w->have, w->tells, w->host, w->half, fzn_get_be32(w->half + 16u),
		                           w->half + 20u, w->family, w->port, w->family ? w->address : nowhere, &body);
		break;
	}
	/* THE LOCAL LEG'S, sec 1113: a channel asked for, and a whole frame. */
	case FZN_LIVE_MEDIA_OPEN:
		break;
	case FZN_LIVE_MEDIA:
		if ((w->media_len && !w->media) || w->media_len > FZN_LIVE_MEDIA_MAX)
			return 0;
		err = fzn_call_whole_build(out + at, room, w->stream, w->from, w->seq, w->at_ms, w->media,
		                           (uint32_t)w->media_len, &body);
		break;
	default:
		return 0;
	}
	if (err != SITU_OK)
		return 0;
	situ_msg_init(&msg, out, at + body);
	if (fzn_call_message_view(&msg, 0u, at + body, &v) != SITU_OK)
		return 0;
	fzn_call_message_cmd_set(v, FZN_CMD_CALL);
	fzn_call_message_kind_set(&msg, v, (fzn_call_kind_t)w->kind);
	if (fzn_call_message_view(&msg, 0u, at + body, &v) != SITU_OK)
		return 0;
	memcpy(fzn_call_message_call_ptr(v), w->call, FZN_LIVE_CALL_LEN);
	if (fzn_call_message_validate(v) != SITU_OK)
		return 0;
	/* A RING OF NO GROUP SAID SHORT, sec 2021: built and checked whole, then
	 * cut before HAS_GROUP, the form a host from before sec 1984 reads -- it
	 * holds a ring's length strictly, and refused every long one unrung. A
	 * group's ring stays long, which such a host refuses still. */
	if (w->kind == FZN_LIVE_RING && !w->group)
		return FZN_LIVE_RING_SHORT_LEN;
	return at + body;
}

void fzn_live_count(fzn_live_stats_t *st, uint32_t seq, uint32_t at_ms, uint64_t now_ms)
{
	int64_t transit, d;

	if (!st)
		return;
	if (!st->started) {
		st->started = 1;
		st->highest = seq;
		st->highest_at = at_ms;
		st->seen = 1u;
	} else if (seq < st->highest && st->highest - seq >= 64u && (int32_t)(at_ms - st->highest_at) > 0) {
		/* BEGUN AGAIN, not late: each of its frames took one off the count
		 * lost, and none missing was counted. */
		st->highest = seq;
		st->highest_at = at_ms;
		st->seen = 1u;
	} else if (seq > st->highest) {
		const uint32_t ahead = seq - st->highest;

		st->lost += ahead - 1u;
		st->highest = seq;
		st->highest_at = at_ms;
		st->seen = ahead >= 64u ? 1u : st->seen << ahead | 1u;
	} else {
		const uint32_t back = st->highest - seq;

		/* COUNTED ALREADY: a copy, or another piece of it. */
		if (back < 64u && (st->seen >> back & 1u))
			return;
		if (back < 64u)
			st->seen |= (uint64_t)1u << back;
		/* LATE, filling a gap counted lost. */
		if (st->lost)
			st->lost--;
	}
	st->received++;
	transit = (int64_t)(now_ms & 0xffffffffu) - (int64_t)at_ms;
	if (st->received > 1u) {
		d = transit - st->last_transit;
		if (d < 0)
			d = -d;
		/* J += (|D| - J) / 16, kept times 16. */
		st->jitter16 = (uint32_t)((int64_t)st->jitter16 + d - (int64_t)((st->jitter16 + 8u) / 16u));
	}
	st->last_transit = transit;
	st->last_at = at_ms;
	st->last_arrival_ms = now_ms;
}

fzn_live_call_t *fzn_live_find(fzn_live_calls_t *t, const uint8_t call[FZN_LIVE_CALL_LEN])
{
	size_t i;

	if (!t || !call)
		return NULL;
	for (i = 0; i < t->cap; i++)
		if (t->rows[i].used && memcmp(t->rows[i].call, call, FZN_LIVE_CALL_LEN) == 0)
			return &t->rows[i];
	return NULL;
}

fzn_live_call_t *fzn_live_open(fzn_live_calls_t *t, const uint8_t call[FZN_LIVE_CALL_LEN])
{
	fzn_live_call_t *c, *more;
	size_t i, cap;

	if (!t || !call)
		return NULL;
	if ((c = fzn_live_find(t, call)) != NULL)
		return c;
	if (fzn_live_ended(t, call))
		return NULL;
	for (i = 0; i < t->cap && t->rows[i].used; i++)
		;
	if (i == t->cap) {
		cap = t->cap ? t->cap * 2u : 8u;
		if (!(more = realloc(t->rows, cap * sizeof(*more))))
			return NULL;
		memset(more + t->cap, 0, (cap - t->cap) * sizeof(*more));
		t->rows = more;
		t->cap = cap;
	}
	c = &t->rows[i];
	memset(c, 0, sizeof(*c));
	memcpy(c->call, call, FZN_LIVE_CALL_LEN);
	c->used = 1;
	t->n++;
	return c;
}

int fzn_live_ended(const fzn_live_calls_t *t, const uint8_t call[FZN_LIVE_CALL_LEN])
{
	size_t i;

	for (i = 0; t && call && i < FZN_LIVE_ENDED; i++)
		if (memcmp(t->ended[i], call, FZN_LIVE_CALL_LEN) == 0)
			return 1;
	return 0;
}

fzn_live_call_t *fzn_live_reopen(fzn_live_calls_t *t, const uint8_t call[FZN_LIVE_CALL_LEN])
{
	size_t i;

	for (i = 0; t && call && i < FZN_LIVE_ENDED; i++)
		if (memcmp(t->ended[i], call, FZN_LIVE_CALL_LEN) == 0)
			memset(t->ended[i], 0, FZN_LIVE_CALL_LEN);
	return fzn_live_open(t, call);
}

void fzn_live_end(fzn_live_calls_t *t, fzn_live_call_t *c)
{
	if (!t || !c || !c->used)
		return;
	memcpy(t->ended[t->ended_next], c->call, FZN_LIVE_CALL_LEN);
	t->ended_next = (t->ended_next + 1u) % FZN_LIVE_ENDED;
	memset(c, 0, sizeof(*c));
	t->n--;
}

size_t fzn_live_expire(fzn_live_calls_t *t, uint64_t now_s,
                       void (*gone)(void *ctx, const fzn_live_call_t *c), void *ctx)
{
	size_t i, n = 0;

	if (!t)
		return 0;
	for (i = 0; i < t->cap; i++) {
		fzn_live_call_t *c = &t->rows[i];
		uint64_t limit = c->state == FZN_LIVE_UP ? FZN_LIVE_IDLE_S
		                 : c->ring_s                ? c->ring_s
		                                            : FZN_LIVE_RING_S;
		uint64_t from = c->state == FZN_LIVE_UP ? c->heard_s : c->since_s;

		if (!c->used || now_s < from + limit)
			continue;
		if (gone)
			gone(ctx, c);
		fzn_live_end(t, c);
		n++;
	}
	return n;
}

void fzn_live_release(fzn_live_calls_t *t)
{
	if (!t)
		return;
	free(t->rows);
	t->rows = NULL;
	t->cap = t->n = 0;
}

/* ---- a frame whole, sec 1113 ---------------------------------------------- */

size_t fzn_live_pieces_of(size_t media_len)
{
	if (!media_len || media_len > FZN_LIVE_MEDIA_MAX)
		return 0;
	return (media_len + FZN_LIVE_PIECE_MEDIA - 1u) / FZN_LIVE_PIECE_MEDIA;
}

int fzn_live_join(fzn_live_join_t *j, const fzn_live_word_t *w, fzn_live_word_t *whole)
{
	fzn_live_join_slot_t *s = NULL, *oldest = NULL;
	size_t i, at;

	if (!j || !w || !whole || w->kind != FZN_LIVE_FRAME || !w->pieces || w->piece >= w->pieces
	    || w->pieces > FZN_LIVE_PIECES_MAX)
		return -1;
	/* ONE PIECE IS THE FRAME, joined by nothing. */
	if (w->pieces == 1u) {
		if (w->media_len > FZN_LIVE_MEDIA_MAX)
			return -1;
		*whole = *w;
		return 1;
	}
	/* A PIECE THE SPLIT DID NOT MAKE: not the last and short, or any too long. */
	if (w->media_len > FZN_LIVE_PIECE_MEDIA
	    || (w->piece + 1u < w->pieces && w->media_len != FZN_LIVE_PIECE_MEDIA))
		return -1;
	at = (size_t)w->piece * FZN_LIVE_PIECE_MEDIA;
	if (at + w->media_len > FZN_LIVE_MEDIA_MAX)
		return -1;
	for (i = 0; i < FZN_LIVE_JOIN_SLOTS && !s; i++) {
		fzn_live_join_slot_t *c = &j->slot[i];

		if (c->used && c->stream == w->stream && c->from == w->from && c->seq == w->seq)
			s = c;
	}
	/* ELSE A FREE SLOT, or failing one the oldest frame's. */
	for (i = 0; i < FZN_LIVE_JOIN_SLOTS && !s; i++) {
		fzn_live_join_slot_t *c = &j->slot[i];

		if (!c->used) {
			oldest = c;
			break;
		}
		if (!oldest || c->taken < oldest->taken)
			oldest = c;
	}
	if (!s) {
		/* A FREE SLOT, or the oldest frame's, which is lost now. */
		s = oldest;
		memset(s, 0, offsetof(fzn_live_join_slot_t, media));
		s->used = 1;
		s->stream = w->stream;
		s->from = w->from;
		s->seq = w->seq;
		s->pieces = w->pieces;
		s->taken = ++j->takes;
	}
	if (s->pieces != w->pieces)
		return -1;
	s->at_ms = w->at_ms;
	memcpy(s->media + at, w->media, w->media_len);
	s->have |= (uint16_t)(1u << w->piece);
	if (w->piece + 1u == w->pieces)
		s->len = at + w->media_len;
	if (s->have != (uint16_t)((1u << s->pieces) - 1u))
		return 0;
	*whole = *w;
	whole->stream = s->stream;
	whole->from = s->from;
	whole->seq = s->seq;
	whole->at_ms = s->at_ms;
	whole->piece = 0;
	whole->pieces = 1;
	whole->media = s->media;
	whole->media_len = s->len;
	s->used = 0;
	return 1;
}

