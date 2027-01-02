/* A call's sound through the node: local/call_sound.h, fuzznet sec 1235. */
#include "call_sound.h"
#include "per_thread.h"

#include <stdlib.h>
#include <string.h>

static void speaker_init(fzn_call_speaker_t *p, uint16_t from, const fzn_call_codec_t *codec)
{
	memset(p, 0, sizeof(*p));
	p->from = from;
	fzn_jitter_init(&p->jitter);
	fzn_jitter_init(&p->coded);
	(void)fzn_conceal_init(&p->conceal, 8000u);
	(void)fzn_conceal_init(&p->conceal_coded, codec ? codec->rate : 8000u);
}

static size_t speakers(const fzn_call_sound_t *s) { return 1u + s->n_more; }
static fzn_call_speaker_t *speaker_at(fzn_call_sound_t *s, size_t i) { return i ? s->more[i - 1u] : &s->first; }

static void decoder_gone(const fzn_call_sound_t *s, fzn_call_speaker_t *p)
{
	if (p->decoder && s->codec && s->codec->let_go)
		s->codec->let_go(p->decoder);
	p->decoder = NULL;
}

/* WHO SENT IT, sec 2350, a place made for one not heard before: NULL where there
 * is no room for more, and they are not heard. The first has the codec's own
 * decoder, each other one of theirs. */
static fzn_call_speaker_t *speaker_of(fzn_call_sound_t *s, uint16_t from)
{
	fzn_call_speaker_t *p;
	size_t i;

	if (!s->first.used) {
		s->first.used = 1;
		s->first.from = from;
	}
	for (i = 0; i < speakers(s); i++)
		if (speaker_at(s, i)->from == from)
			return speaker_at(s, i);
	if (speakers(s) >= FZN_CALL_SOUND_SPEAKERS_MAX)
		return NULL;
	if (s->n_more == s->more_cap) {
		const size_t cap = s->more_cap ? 2u * s->more_cap : 4u;
		fzn_call_speaker_t **more = realloc(s->more, cap * sizeof(*more));

		if (!more)
			return NULL;
		s->more = more;
		s->more_cap = cap;
	}
	if (!(p = malloc(sizeof(*p))))
		return NULL;
	speaker_init(p, from, s->codec);
	p->used = 1;
	if (s->codec && s->codec->decoder)
		p->decoder = s->codec->decoder(s->codec->ctx);
	s->more[s->n_more++] = p;
	return p;
}

/* THOSE GONE QUIET FOR GOOD let go; the first's place stays, as its decoder is
 * the codec's own. */
static void speakers_tend(fzn_call_sound_t *s)
{
	size_t i, k = 0;

	for (i = 0; i < s->n_more; i++) {
		if (s->more[i]->idle < FZN_CALL_SOUND_GONE_PLAYS) {
			s->more[k++] = s->more[i];
			continue;
		}
		decoder_gone(s, s->more[i]);
		free(s->more[i]);
	}
	s->n_more = k;
}

void fzn_call_sound_stop(fzn_call_sound_t *s)
{
	size_t i;

	if (!s)
		return;
	for (i = 0; i < s->n_more; i++) {
		decoder_gone(s, s->more[i]);
		free(s->more[i]);
	}
	free(s->more);
	s->more = NULL;
	s->n_more = s->more_cap = 0;
}

int fzn_call_sound_start(fzn_call_sound_t *s, const char *id, uint64_t now_ms)
{
	size_t i;

	if (!s || !id || strlen(id) != FZN_RPC_ID_HEX)
		return -1;
	for (i = 0; i < FZN_RPC_ID_HEX; i++)
		if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f')))
			return -1;
	memset(s, 0, sizeof(*s));
	memcpy(s->id, id, FZN_RPC_ID_HEX);
	s->started_ms = now_ms;
	s->trip_ms = -1;
	speaker_init(&s->first, 0u, NULL);
	return 0;
}

int fzn_call_sound_codec(fzn_call_sound_t *s, const fzn_call_codec_t *codec)
{
	if (!s || (codec
	           && (!codec->encode || !codec->decode || !codec->rate || codec->rate % 8000u
	               || codec->frame != codec->rate / 50u || codec->frame > FZN_CALL_SOUND_FRAME_MAX)))
		return -1;
	/* THE OTHERS' DECODERS are the codec's that made them. */
	fzn_call_sound_stop(s);
	s->codec = codec;
	s->pending_n = 0;
	fzn_jitter_init(&s->first.coded);
	(void)fzn_conceal_init(&s->first.conceal_coded, codec ? codec->rate : 8000u);
	return 0;
}

int fzn_call_sound_over(const fzn_rpc_t *c)
{
	static const char ended[] = "the call ended";

	if (!c || !c->error[0])
		return 0;
	return !strncmp(c->error, ended, sizeof(ended) - 1u) || !strcmp(c->error, "no such call");
}

unsigned fzn_call_sound_rate(const fzn_call_sound_t *s) { return s && s->codec ? s->codec->rate : 8000u; }

size_t fzn_call_sound_frame(const fzn_call_sound_t *s)
{
	return s && s->codec ? (size_t)s->codec->frame : (size_t)FZN_ULAW_FRAME_SAMPLES;
}

int fzn_call_sound_send(fzn_call_sound_t *s, fzn_rpc_t *c, const int16_t *pcm, size_t n,
                        uint64_t now_ms)
{
	uint8_t frame[FZN_JITTER_FRAME_MAX];
	const size_t want = fzn_call_sound_frame(s);
	size_t i, len;
	int sent = 0;

	if (!s || !c || (n && !pcm))
		return FZN_RPC_ERR_MALFORMED;
	for (i = 0; i < n; i++) {
		int taken = 0, rc;

		s->pending[s->pending_n++] = s->muted ? 0 : pcm[i];
		if (s->pending_n < want)
			continue;
		s->pending_n = 0;
		if (s->codec) {
			/* A PACKET, or none yet: a codec may hold a frame back. */
			/* AT MOST WHAT ONE `add frame` CARRIES: an Opus packet at
			 * 24 kbit/s is 60 to 90 bytes. */
			const int got = s->codec->encode(s->codec->ctx, s->pending, want, frame, FZN_RPC_FRAME_MAX);

			if (got < 0 || (size_t)got > FZN_RPC_FRAME_MAX)
				return FZN_RPC_ERR_MALFORMED;
			if (!got)
				continue;
			len = (size_t)got;
		} else {
			fzn_ulaw_encode_frame(s->pending, FZN_ULAW_FRAME_SAMPLES, frame);
			len = FZN_ULAW_FRAME_SAMPLES;
		}
		/* AT, this end's own clock from the call's start: what the other
		 * end's report gives back, for the round trip. */
		rc = fzn_rpc_frame_add(c, s->id, s->codec ? FZN_CALL_SOUND_CODED_STREAM : FZN_CALL_SOUND_ULAW_STREAM,
		                       s->seq, (uint32_t)(now_ms - s->started_ms), frame, len, &taken);
		if (rc != FZN_RPC_OK)
			return rc;
		/* THE ONE BEFORE, AGAIN (sec 1793): after this one, so the two
		 * copies of a frame are 20 ms apart on the way. */
		if (s->redundant && s->last_len) {
			int again = 0;

			rc = fzn_rpc_frame_add(c, s->id,
			                       s->codec ? FZN_CALL_SOUND_CODED_STREAM : FZN_CALL_SOUND_ULAW_STREAM,
			                       s->last_seq, s->last_at, s->last, s->last_len, &again);
			if (rc != FZN_RPC_OK)
				return rc;
		}
		memcpy(s->last, frame, len);
		s->last_len = len;
		s->last_seq = s->seq;
		s->last_at = (uint32_t)(now_ms - s->started_ms);
		/* NUMBERED WHETHER OR NOT IT WENT: a frame `ok lost` is a gap the
		 * other end counts, not one to fill by renumbering. */
		s->seq++;
		sent++;
	}
	return sent;
}

int fzn_call_sound_receive(fzn_call_sound_t *s, fzn_rpc_t *c)
{
	static FZN_PER_THREAD fzn_rpc_frame_t got[32]; /* ten people's, for a stall of a few turns */
	int reads, taken = 0;

	if (!s || !c)
		return FZN_RPC_ERR_MALFORMED;
	/* A FEW READS AT MOST A TICK: a reply holds a few frames, and a tick
	 * that read until the node ran dry could be kept past its 20 ms. */
	for (reads = 0; reads < 4; reads++) {
		size_t n = 0, i;
		uint64_t next = s->from;
		const int rc = fzn_rpc_frames(c, s->id, s->from, got, sizeof(got) / sizeof(got[0]), &n, &next);

		if (rc != FZN_RPC_OK)
			return taken ? taken : rc;
		for (i = 0; i < n; i++) {
			const fzn_rpc_frame_t *f = &got[i];
			fzn_call_speaker_t *p;

			/* MU-LAW ON STREAM 0, THE CODEC'S ON 1 where this end has
			 * one, each whole: a frame of another stream or in pieces is
			 * another reader's. */
			if (f->pieces != 1u
			    || (f->stream != FZN_CALL_SOUND_ULAW_STREAM && f->stream != FZN_CALL_SOUND_CODED_STREAM
			        && f->stream != FZN_CALL_SOUND_WORD_STREAM)
			    || !(p = speaker_of(s, f->sender)))
				continue;
			p->idle = 0;
			if ((f->stream == FZN_CALL_SOUND_ULAW_STREAM && fzn_jitter_take(&p->jitter, f->seq, f->media, f->len))
			    || (f->stream == FZN_CALL_SOUND_CODED_STREAM && s->codec
			        && fzn_jitter_take(&p->coded, f->seq, f->media, f->len)))
				taken++;
			/* A WORD (secs 2105, 2350), not sound: one it does not know is
			 * passed by, as an end from before passes these. */
			else if (f->stream == FZN_CALL_SOUND_WORD_STREAM && f->len >= 1u && f->media[0] == FZN_CALL_SOUND_WORD_AWAY)
				p->away_new = 1;
			else if (f->stream == FZN_CALL_SOUND_WORD_STREAM && f->len >= 1u && f->media[0] == FZN_CALL_SOUND_WORD_MUTED)
				p->muted_new = 1;
		}
		if (next == s->from)
			break;
		s->from = next;
	}
	return taken;
}

/* THE NEXT 20 MS OF ONE OF THEM: 1 with it in `out`, 0 while buffering. */
static int speaker_play(fzn_call_sound_t *s, fzn_call_speaker_t *p, int16_t *out)
{
	uint8_t frame[FZN_JITTER_FRAME_MAX];
	int16_t low[FZN_ULAW_FRAME_SAMPLES];
	size_t len = 0, i, k, times;

	/* THE CODEC'S STREAM WHILE IT ARRIVES: once it is held or playing. A
	 * frame that did not come is the codec's to conceal. */
	if (s->codec && (p->coded.playing || fzn_jitter_held(&p->coded))) {
		int got;

		if (!fzn_jitter_pull(&p->coded, frame, sizeof(frame), &len))
			return 0;
		memset(out, 0, s->codec->frame * sizeof(out[0]));
		got = s->codec->decode(p->decoder ? p->decoder : s->codec->ctx, len ? frame : NULL, len, out, s->codec->frame);
		/* NOTHING MADE OF IT -- a frame that did not come, and a codec that
		 * conceals none, or one that would not decode: concealed here. */
		if (got <= 0)
			fzn_conceal_lost(&p->conceal_coded, out, s->codec->frame);
		else
			fzn_conceal_heard(&p->conceal_coded, out, s->codec->frame);
		return 1;
	}
	if (!fzn_jitter_pull(&p->jitter, frame, sizeof(frame), &len))
		return 0;
	/* CONCEALED where a frame did not come (sec 1792); one short, silence
	 * past its end. */
	memset(low, 0, sizeof(low));
	if (!len) {
		fzn_conceal_lost(&p->conceal, low, FZN_ULAW_FRAME_SAMPLES);
	} else {
		fzn_ulaw_decode_frame(frame, len < FZN_ULAW_FRAME_SAMPLES ? len : FZN_ULAW_FRAME_SAMPLES, low);
		fzn_conceal_heard(&p->conceal, low, FZN_ULAW_FRAME_SAMPLES);
	}
	/* AT THE CODEC'S RATE, each sample repeated: what the devices run at. */
	times = fzn_call_sound_rate(s) / 8000u;
	for (i = 0; i < FZN_ULAW_FRAME_SAMPLES; i++)
		for (k = 0; k < times; k++)
			out[i * times + k] = low[i];
	return 1;
}

int fzn_call_sound_play(fzn_call_sound_t *s, int16_t *out)
{
	int16_t one[FZN_CALL_SOUND_FRAME_MAX];
	int32_t all[FZN_CALL_SOUND_FRAME_MAX];
	size_t i, k, n;
	int played = 0;

	if (!s || !out)
		return 0;
	n = fzn_call_sound_frame(s);
	for (i = 0; i < speakers(s); i++) {
		fzn_call_speaker_t *p = speaker_at(s, i);
		uint32_t loud = 0;

		if (p->idle < FZN_CALL_SOUND_GONE_PLAYS)
			p->idle++;
		if (!speaker_play(s, p, one))
			continue;
		if (!played++)
			memset(all, 0, n * sizeof(all[0]));
		for (k = 0; k < n; k++) {
			const int32_t v = one[k];

			all[k] += v;
			loud += v < 0 ? (uint32_t)-v : (uint32_t)v;
		}
		if (n && loud / n >= FZN_CALL_SOUND_SPEAKS)
			p->spoke_new = 1;
	}
	speakers_tend(s);
	if (!played)
		return 0;
	for (k = 0; k < n; k++)
		out[k] = (int16_t)(all[k] > 32767 ? 32767 : all[k] < -32768 ? -32768 : all[k]);
	return 1;
}

/* A WORD OF THIS END'S to the others: 1 when the node took it, 0 when it did not
 * go on, or a negative FZN_RPC_ code. */
static int say_word(fzn_call_sound_t *s, fzn_rpc_t *c, uint8_t word, uint64_t now_ms)
{
	int taken = 0, rc;

	if (!s || !c)
		return FZN_RPC_ERR_MALFORMED;
	rc = fzn_rpc_frame_add(c, s->id, FZN_CALL_SOUND_WORD_STREAM, s->word_seq++, (uint32_t)(now_ms - s->started_ms),
	                       &word, 1u, &taken);
	return rc != FZN_RPC_OK ? rc : taken ? 1 : 0;
}

int fzn_call_sound_say_away(fzn_call_sound_t *s, fzn_rpc_t *c, uint64_t now_ms)
{
	return say_word(s, c, FZN_CALL_SOUND_WORD_AWAY, now_ms);
}

int fzn_call_sound_say_muted(fzn_call_sound_t *s, fzn_rpc_t *c, uint64_t now_ms)
{
	return say_word(s, c, FZN_CALL_SOUND_WORD_MUTED, now_ms);
}

static int within(uint8_t *fresh, uint8_t *seen, uint64_t *at, uint64_t now_ms, uint64_t most)
{
	if (*fresh) {
		*fresh = 0;
		*seen = 1;
		*at = now_ms;
	}
	return *seen && now_ms - *at < most;
}

int fzn_call_sound_away(fzn_call_sound_t *s, uint64_t now_ms)
{
	size_t i;
	int any = 0;

	for (i = 0; s && i < speakers(s); i++) {
		fzn_call_speaker_t *p = speaker_at(s, i);

		any |= within(&p->away_new, &p->away_seen, &p->away_at, now_ms, FZN_CALL_SOUND_AWAY_MS);
	}
	return any;
}

size_t fzn_call_sound_heard(fzn_call_sound_t *s, uint64_t now_ms, fzn_call_heard_t *out, size_t cap)
{
	size_t i, n = 0;

	for (i = 0; s && out && i < speakers(s) && n < cap; i++) {
		fzn_call_speaker_t *p = speaker_at(s, i);

		if (!p->used)
			continue;
		memset(&out[n], 0, sizeof(out[n]));
		out[n].from = p->from;
		out[n].away = (uint8_t)within(&p->away_new, &p->away_seen, &p->away_at, now_ms, FZN_CALL_SOUND_AWAY_MS);
		out[n].speaking = (uint8_t)within(&p->spoke_new, &p->spoke_seen, &p->spoke_at, now_ms, FZN_CALL_SOUND_SPOKE_MS);
		/* HEARD SINCE THEY SAID IT, they are muted no more, before the time is out. */
		if (within(&p->muted_new, &p->muted_seen, &p->muted_at, now_ms, FZN_CALL_SOUND_AWAY_MS))
			out[n].muted = !(out[n].speaking && p->spoke_at > p->muted_at);
		n++;
	}
	return n;
}

int fzn_call_sound_quality(fzn_call_sound_t *s, fzn_rpc_t *c, uint64_t now_ms)
{
	fzn_rpc_quality_t q;
	uint64_t heard, since;
	int rc;

	if (!s || !c)
		return FZN_RPC_ERR_MALFORMED;
	memset(&q, 0, sizeof(q));
	/* OF THE STREAM THIS END SENDS. */
	rc = fzn_rpc_quality(c, s->id, s->codec ? FZN_CALL_SOUND_CODED_STREAM : FZN_CALL_SOUND_ULAW_STREAM, &q);
	if (rc != FZN_RPC_OK)
		return rc;
	if (!q.have_sent)
		return 0;
	heard = q.sent_received + q.sent_lost;
	s->loss_pct = heard ? (unsigned)(100u * q.sent_lost / heard) : 0u;
	/* LOSS REPORTED: each frame said twice from now on (sec 1793). */
	if (s->loss_pct >= FZN_CALL_SOUND_REDUNDANT_PCT)
		s->redundant = 1;
	/* THE ROUND TRIP ON THIS END'S OWN CLOCK (sec 1026): now, less the AT
	 * of the newest frame the other end had, less how long it held it. */
	since = now_ms - s->started_ms;
	s->trip_ms = since >= q.last_at + q.held_ms ? (long)(since - q.last_at - q.held_ms) : -1;
	s->have_quality = 1;
	return 1;
}
