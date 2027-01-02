/* See serve.h. */

#define _POSIX_C_SOURCE 200809L /* clock_gettime */

#include "ages.h"
#include "serve.h"
#include "offer.h"
#include "visit.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "local.h"
#include "sessions.h"
#include "types.h"
#include "../fault/fault.h"
#include "../local/socket.h"
#include "../net/udp.h"
#include "../wire/bytes.h"
#include "../wire/seal.h"
#include "../session/box.h" /* FZN_BOX_MARK, and nothing to link */
#include "../wire/cmd.h"
#include "../wire/generated/want.h"

const fzn_node_peer_t *fzn_node_find_peer(const fzn_node_peer_t *peers,
                                          size_t count,
                                          const uint8_t sender[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!peers || !sender)
		return NULL;
	for (i = 0; i < count; i++)
		if (memcmp(peers[i].sender, sender, FZN_PUBKEY_LEN) == 0)
			return &peers[i];
	return NULL;
}


/* WHETHER `frame` IS SEALED FOR THIS NODE by `sender`, one of its peers:
 * opened on a copy, so the frame goes on whole if it is not. sec 871. */
int fzn_node_frame_opens(const fzn_node_state_t *state, const fzn_node_peer_t *peer,
                         const uint8_t *frame, size_t flen)
{
	static uint8_t trial[FZN_UDP_DATAGRAM_MAX];
	const fzn_node_fresh_pair_t *anew;
	fzn_opened_t opened;

	if (!state || !peer || !frame || !state->hash || !state->aead || flen > sizeof(trial))
		return 0;
	memcpy(trial, frame, flen);
	anew = fzn_node_fresh_of(fzn_node_fresh_row(state->fresh, peer->recv_key, 0), frame, flen, state->hash);
	return fzn_seal_open(trial, flen, anew ? anew->key : peer->recv_key, anew ? anew->ckey : peer->recv_ckey,
	                     state->hash, state->aead, &opened)
	       == FZN_SEAL_OK;
}

static int opens_here(const fzn_node_state_t *state, const uint8_t *frame, size_t flen,
                      const uint8_t *sender)
{
	return fzn_node_frame_opens(state, fzn_node_find_peer(state->peers, state->peer_count, sender),
	                            frame, flen);
}

/* A LOCAL CONNECTION WAITING FOR ITS REQUEST, sec 903. Reading it at once, as
 * this did, let a client that opened and said nothing hold the node for 5 s,
 * and everyone behind it: a hundred such were eight minutes of a daemon not
 * answering. So it waits here, polled with the rest, and is served when its
 * line has come whole. */
#define WAITING_MS 5000u

struct fzn_node_waiting {
	int fd;
	fzn_peer_t peer;
	uint64_t since_ms;
	/* Its line is whole and waits for a pass, sec 1740: not looked at again
	 * in a wait, whose poll it would end at once every time. */
	int deferred;
};

static uint64_t monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void waiting_drop(fzn_node_state_t *state, size_t i)
{
	state->waiting[i] = state->waiting[--state->n_waiting];
}

static void serve_connection(fzn_node_state_t *state, int cfd, const fzn_peer_t *peer)
{
	int subscribed = 0, held = 0, taken;
	const int was_taking = state->local_taking, was_fd = state->local_fd, was_taken = state->local_taken;

	/* ITS HANDLER MAY TAKE IT, sec 2020; and one served in a wait inside
	 * another's handler leaves the other's as it was. */
	state->local_taking = 1;
	state->local_fd = cfd;
	state->local_taken = 0;
	(void)fzn_node_serve_local_taken(&state->config, cfd, peer, state->on_local,
	                                 state->on_local_ctx, state->events ? &subscribed : NULL,
	                                 state->on_local_denied, state->on_local_denied_ctx,
	                                 state->hears, state->hears_ctx, &held, &state->local_taken);
	taken = state->local_taken;
	state->local_taking = was_taking;
	state->local_fd = was_fd;
	state->local_taken = was_taken;
	if (taken)
		return;
	if (subscribed
	    && (held ? fzn_node_events_add_held(state->events, cfd)
	             : fzn_node_events_add(state->events, cfd)))
		return;
	(void)close(cfd);
}

/* WAITING CONNECTION `i`: served once its line is whole, or a line's room is
 * full, which the request's reader refuses; closed when it hung up. */
static void waiting_step(fzn_node_state_t *state, size_t i, int in_wait)
{
	static uint8_t peek[2u + FZN_LOCAL_BINARY_MAX];
	size_t total = 0;
	int binary;
	struct fzn_node_waiting w = state->waiting[i];
	ssize_t n;

	if (in_wait && w.deferred)
		return;
	n = recv(w.fd, peek, sizeof(peek), MSG_PEEK | MSG_DONTWAIT);
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return;
	waiting_drop(state, i);
	if (n <= 0) {
		(void)close(w.fd);
		return;
	}
	/* A BINARY MESSAGE, sec 1113: waited for whole, then taken off the socket
	 * and handed on with its sender's origin; one the node cannot read, or
	 * one with nobody to take it, closes the connection. */
	binary = fzn_local_binary(peek, (size_t)n, &total);
	if (binary < 0) {
		(void)close(w.fd);
		return;
	}
	if (binary) {
		if (!total || (size_t)n < total) {
			state->waiting[state->n_waiting++] = w;
			return;
		}
		if (in_wait && state->defers && state->defers(state->defers_ctx, peek, total)) {
			w.deferred = 1;
			state->waiting[state->n_waiting++] = w;
			return;
		}
		if (recv(w.fd, peek, total, MSG_DONTWAIT) != (ssize_t)total || !state->on_binary
		    || !state->on_binary(state->on_binary_ctx, w.fd,
		                         fzn_node_local_origin(&state->config, &w.peer), &w.peer,
		                         peek + 2u, total - 2u))
			(void)close(w.fd);
		return;
	}
	if ((size_t)n > FZN_REQUEST_MAX + 1u)
		n = (ssize_t)(FZN_REQUEST_MAX + 1u);
	if (!memchr(peek, '\n', (size_t)n) && (size_t)n < FZN_REQUEST_MAX + 1u) {
		state->waiting[state->n_waiting++] = w;
		return;
	}
	if (in_wait && state->defers && state->defers(state->defers_ctx, peek, (size_t)n)) {
		w.deferred = 1;
		state->waiting[state->n_waiting++] = w;
		return;
	}
	{
		uint64_t began = monotonic_ms(), took;

		serve_connection(state, w.fd, &w.peer);
		took = monotonic_ms() - began;
		if (took >= state->held_what_ms) {
			size_t at = 0, words = 0;

			/* THE VERB AND ITS SUBJECT, printable, two words at most. */
			while (at < (size_t)n && at + 1u < sizeof(state->held_what)) {
				uint8_t c = peek[at];

				if (c == ' ' && ++words == 2u)
					break;
				if (c < 0x20u || c >= 0x7fu)
					break;
				state->held_what[at++] = (char)c;
			}
			state->held_what[at] = '\0';
			state->held_what_ms = took;
		}
	}
}

/* SEVERAL OF THE CONNECTIONS THE LISTENER HOLDS, not one a pass: a pass polls everything
 * open, so one at a time is that cost for each of thousands. AND NOT AS MANY AS COME, sec
 * 1922: a client that asks again as soon as it is answered was served without end, and the
 * pass that sees to everything else -- other hosts, a table that must grow before it is
 * full -- waited for it. Fewer than the smallest table has left when it is next grown, 16
 * of 64; the listener is readable still, so the next pass begins at once. */
#define LOCAL_A_PASS 15u
static void serve_ready_local(fzn_node_state_t *state, int in_wait)
{
	int cfd, flags = fcntl(state->listen_fd, F_GETFL);
	unsigned served = 0;
	fzn_peer_t peer;

	if (flags >= 0 && !(flags & O_NONBLOCK))
		(void)fcntl(state->listen_fd, F_SETFL, flags | O_NONBLOCK);
	while (served++ < LOCAL_A_PASS && !state->hold_accepts && fzn_socket_accept(state->listen_fd, &cfd, &peer) == FZN_SOCKET_OK) {
		if (state->n_waiting == state->waiting_cap) {
			size_t cap = state->waiting_cap ? state->waiting_cap * 2u : 16u;
			struct fzn_node_waiting *more = realloc(state->waiting, cap * sizeof(*more));

			if (!more) {
				(void)close(cfd);
				return;
			}
			state->waiting = more;
			state->waiting_cap = cap;
		}
		state->waiting[state->n_waiting].fd = cfd;
		state->waiting[state->n_waiting].peer = peer;
		state->waiting[state->n_waiting].since_ms = monotonic_ms();
		state->waiting[state->n_waiting].deferred = 0;
		state->n_waiting++;
		waiting_step(state, state->n_waiting - 1u, in_wait);
	}
}

/* Call the consumer's handler and send whatever it answers.
 *
 * ONE REPLY SITE, and it became a function when step 8 gave the datagram
 * path a second way to reach it. A chunked request and a single-frame one
 * must be answered identically; two copies of this would be two places for
 * the reply's bound, its sealing and its chunking to drift apart -- which is
 * the argument sec 362 already makes one layer down about sealing a
 * one-piece reply through the same plan as a twenty-piece one. */
/* SEAL AND SEND `reply` back to where the datagram came from, under the
 * peer's session, in as many pieces as it takes; `on_replied` told how
 * many went. */
static void send_reply(fzn_node_state_t *state, const fzn_node_peer_t *peer,
                       const fzn_udp_addr_t *from, const fzn_opened_t *opened,
                       const uint8_t *reply, size_t reply_len, int kept)
{
	uint8_t reply_frame[FZN_UDP_DATAGRAM_MAX];
	size_t reply_frame_len;
	fzn_split_t plan;
	uint16_t i;
	unsigned sent = 0;

	if (reply_len == 0u || !state->rng)
		return;
	FZN_FAULT_DAMAGE(reply, reply_len);
	/* IN THE SESSION IT CAME IN, where it fits; in pieces otherwise, as a
	 * session frame is one unit and a peer holding a session still opens full
	 * frames. */
	if (state->answering && reply_len <= FZN_SESSION_FRAME_PAYLOAD_MAX) {
		fzn_node_session_t *s = &state->sessions->table[state->answering - 1u];

		if (fzn_session_frame_seal(&s->end, opened->msg, 0u, reply, reply_len, reply_frame,
		                           sizeof(reply_frame), &reply_frame_len, state->aead)
		    == FZN_SESSION_FRAME_OK) {
			if (fzn_udp_send(state->udp_fd, from, reply_frame, reply_frame_len) == FZN_UDP_OK)
				sent = 1u;
			if (state->on_replied)
				state->on_replied(state->on_replied_ctx, opened, reply_len, sent, 1u, kept,
				                  from);
			return;
		}
	}
	/* ONE PLAN FOR BOTH CASES. A reply that fits in a frame
	 * plans as one piece, so there is no short path here to
	 * disagree with the long one -- which is where a
	 * single-frame reply and a first chunk would come to be
	 * sealed differently. `fzn_split_plan` refuses a reply
	 * larger than a receiver will reassemble, so a plan that
	 * plans is a reply that can arrive. */
	if (fzn_split_plan(reply_len, FZN_SPLIT_MAX_PAYLOAD, &plan) != FZN_SPLIT_OK)
		return;
	for (i = 0; i < plan.chunks; i++) {
		size_t off = 0, len = 0;

		if (fzn_split_at(&plan, i, &off, &len) != FZN_SPLIT_OK)
			break;
		if (fzn_node_seal_reply_chunk(peer, state->node_pubkey, reply + off, len,
		                              opened->msg, i, plan.chunks, 0u, state->hash,
		                              state->rng, state->aead, reply_frame,
		                              sizeof(reply_frame), &reply_frame_len)
		    != 0)
			break;
		/* Best effort per piece, as the single frame was:
		 * this is a datagram protocol and a lost piece is
		 * the retransmission layer's problem, not a reason
		 * to abandon the pieces that would have arrived. */
		if (fzn_udp_send(state->udp_fd, from, reply_frame, reply_frame_len) == FZN_UDP_OK)
			sent++;
	}
	if (state->on_replied)
		state->on_replied(state->on_replied_ctx, opened, reply_len, sent, plan.chunks, kept,
		                  from);
}

static int may_again(const fzn_node_state_t *state, const uint8_t *sender, const fzn_udp_addr_t *from, size_t len)
{
	return !state->on_again || state->on_again(state->on_again_ctx, sender, from, len);
}

/* A KEPT REPLY'S MISSING PIECES, ASKED AGAIN, sec 1214: `opened` names a
 * reply this node sent its sender and the runs of pieces missing; those
 * alone go again, sealed under the reply's own number so they join the
 * pieces already held. Nothing answers the asking itself. Bounded three
 * ways: never a piece past the reply's, never more pieces than the reply
 * has in one asking, and a kept reply at most FZN_NODE_REPLIES_WANTS_MAX
 * times; and only to where its request came from (sec 900). 1 when
 * `opened` was such an asking, whether or not anything was sent. */
static int serve_want(fzn_node_state_t *state, const fzn_node_peer_t *peer,
                      const fzn_udp_addr_t *from, const fzn_opened_t *opened, uint64_t now)
{
	uint8_t copy[2u + 4u + 1u + 16u * 4u], reply_frame[FZN_UDP_DATAGRAM_MAX];
	situ_msg_t m;
	situ_view_t v, b, r;
	const uint8_t *kept;
	size_t kept_len = 0, reply_frame_len, sent = 0;
	fzn_split_t plan;
	uint32_t msg, n, k;

	if (!opened->payload || opened->payload_len < 2u || opened->payload[0] != FZN_CMD_WANT)
		return 0;
	if (opened->payload_len > sizeof(copy) || !state->replies || !state->rng)
		return 1;
	memcpy(copy, opened->payload, opened->payload_len);
	situ_msg_init(&m, copy, (uint32_t)opened->payload_len);
	if (fzn_want_message_view(&m, 0u, (uint32_t)opened->payload_len, &v) != SITU_OK
	    || fzn_want_message_validate(v) != SITU_OK || fzn_want_message_op_get(v) != FZN_WANT_OP_PIECES
	    || fzn_want_message_body_pieces_view(v, &b) != SITU_OK)
		return 1;
	msg = fzn_want_pieces_msg_get(b);
	kept = fzn_node_replies_find_wanted(state->replies, opened->sender, msg, now, &kept_len);
	if (!kept || !fzn_node_replies_answers(state->replies, kept, from->storage, from->len)
	    || fzn_split_plan(kept_len, FZN_SPLIT_MAX_PAYLOAD, &plan) != FZN_SPLIT_OK || !may_again(state, opened->sender, from, kept_len))
		return 1;
	n = fzn_want_pieces_n_get(b);
	for (k = 0; k < n && sent < plan.chunks; k++) {
		uint32_t first, count, i;

		if (fzn_want_pieces_ranges_at(b, k, &r) != SITU_OK)
			break;
		first = fzn_want_range_first_get(r);
		count = fzn_want_range_count_get(r);
		for (i = first; i < first + count && i < plan.chunks && sent < plan.chunks; i++) {
			size_t off = 0, len = 0;

			if (fzn_split_at(&plan, (uint16_t)i, &off, &len) != FZN_SPLIT_OK
			    || fzn_node_seal_reply_chunk(peer, state->node_pubkey, kept + off, len, msg,
			                                 (uint16_t)i, plan.chunks, 0u, state->hash, state->rng,
			                                 state->aead, reply_frame, sizeof(reply_frame),
			                                 &reply_frame_len)
			               != 0)
				return 1;
			(void)fzn_udp_send(state->udp_fd, from, reply_frame, reply_frame_len);
			sent++;
		}
	}
	state->wants_answered++;
	state->pieces_sent_again += sent;
	return 1;
}

static void serve_reply(fzn_node_state_t *state, const fzn_node_peer_t *peer,
                        const fzn_udp_addr_t *from,
                        fzn_node_remote_result_t result,
                        const fzn_opened_t *opened, uint64_t now)
{
	uint8_t own[FZN_NODE_REPLY_MAX];
	/* The consumer's buffer where it supplied one, the node's own
	 * otherwise. A consumer answering more than 512 bytes sets
	 * `reply`/`reply_cap`; serve.h says why the default stays small. */
	uint8_t *reply = state->reply ? state->reply : own;
	size_t reply_cap = state->reply ? state->reply_cap : sizeof(own);
	size_t reply_len;
	const uint8_t *kept;

	if (!state->on_remote || !reply || reply_cap == 0)
		return;
	if (serve_want(state, peer, from, opened, now))
		return;
	/* A REQUEST RESENT, sec 737: answered as it was the first time, its
	 * handler not run again. */
	if (state->replies
	    && (kept = fzn_node_replies_find(state->replies, opened->sender, opened->msg,
	                                     opened->payload, opened->payload_len, now,
	                                     &reply_len))
	               != NULL) {
		if (fzn_node_replies_answers(state->replies, kept, from->storage, from->len) && may_again(state, opened->sender, from, reply_len))
			send_reply(state, peer, from, opened, kept, reply_len, 1);
		return;
	}
	state->asking_from = from;
	memcpy(state->asked_of, opened->sender, sizeof(state->asked_of));
	state->asked_type[0] = opened->payload_len ? opened->payload[0] : 0u;
	state->asked_type[1] = opened->payload_len > 1u ? opened->payload[1] : 0u;
	state->asked = 1;
	reply_len = state->on_remote(state->on_remote_ctx, result, opened,
	                             reply, reply_cap);
	state->asking_from = NULL;
	state->asking_hops = 0;
	/* A handler claiming more than it was given wrote nothing this
	 * loop may send -- the same refusal the local seam makes, and for
	 * the same reason: sending `reply_cap` of it would be a different
	 * reply rather than a shorter one. */
	if (reply_len > reply_cap)
		reply_len = 0;
	if (reply_len > 0 && state->replies) {
		fzn_node_replies_keep(state->replies, opened->sender, opened->msg, opened->expires_at,
		                      opened->payload, opened->payload_len, now, reply, reply_len);
		fzn_node_replies_where(state->replies, opened->sender, opened->msg, from->storage,
		                       from->len);
	}
	send_reply(state, peer, from, opened, reply, reply_len, 0);
}

/* A PEER ASKS FOR A SESSION, its full frame having opened and passed: granted, in
 * a full frame, or not answered at all, when it stays on full frames. */
static void serve_session_ask(fzn_node_state_t *state, const fzn_node_peer_t *peer,
                              const uint8_t lasting[FZN_AEAD_KEY_LEN], const fzn_udp_addr_t *from, const fzn_opened_t *opened, uint64_t now)
{
	uint8_t grant[2u + FZN_SESSION_GRANT_MAX];
	uint64_t now_ms = state->clock_ms ? state->clock_ms() : now * 1000u;
	const uint8_t *ask = fzn_node_session_ask_body(opened->payload, opened->payload_len);
	const uint8_t *once = fzn_node_session_ask_once(ask, opened->payload, opened->payload_len);
	fzn_node_session_t *s;

	grant[0] = FZN_CMD_SESSION;
	grant[1] = FZN_SUBCMD_SESSION_GRANT;
	if (!ask
	    || !fzn_node_sessions_grant_once(state->sessions, peer->sender, opened->capability, lasting,
	                                     ask, once, now_ms, state->hash, state->rng, state->agree,
	                                     grant + 2u, grant + 2u + FZN_SESSION_GRANT_LEN))
		return;
	/* WHEN IT WAS MADE, which how long its keys are kept is judged by. */
	s = fzn_node_sessions_find(state->sessions, fzn_get_be32(grant + 2u + FZN_SESSION_RANDOM_LEN));
	if (s && !s->made_ms)
		s->made_ms = monotonic_ms();
	send_reply(state, peer, from, opened, grant, once ? sizeof(grant) : 2u + FZN_SESSION_GRANT_LEN, 0);
}

/* KEYS ASKED FOR, sec 2245, by a peer whose frame opened and passed: this end's half, under
 * the key the ask came under. `lasting` is the pair's own. Not answered, it stays with what
 * it has. */
static void serve_fresh_ask(fzn_node_state_t *state, const fzn_node_peer_t *peer, const uint8_t lasting[FZN_AEAD_KEY_LEN],
                            const fzn_udp_addr_t *from, const fzn_opened_t *opened, const uint8_t *once)
{
	uint8_t grant[2u + FZN_NODE_FRESH_GRANT_LEN];
	fzn_node_fresh_row_t *row = fzn_node_fresh_row(state->fresh, lasting, 1);

	grant[0] = FZN_CMD_SESSION;
	grant[1] = FZN_SUBCMD_SESSION_FRESH_GRANT;
	if (!row || !fzn_node_fresh_grant(row, once, state->hash, state->rng, state->agree, monotonic_ms(), grant + 2u))
		return;
	if (state->on_fresh)
		state->on_fresh(state->on_fresh_ctx, peer->sender, 0);
	send_reply(state, peer, from, opened, grant, sizeof(grant), 0);
}

/* WHETHER `who` MAY BE TOLD ONCE MORE THIS SECOND that a frame did not open. */
static int may_be_told(fzn_node_state_t *state, const uint8_t who[FZN_PUBKEY_LEN], uint64_t now)
{
	struct fzn_node_untold *row = NULL;
	size_t i;

	for (i = 0; i < FZN_NODE_NOTICES_A_SECOND; i++) {
		if (state->unopened[i].n && state->unopened[i].at == now && memcmp(state->unopened[i].sender, who, FZN_PUBKEY_LEN) == 0) {
			row = &state->unopened[i];
			break;
		}
		if (!row && (!state->unopened[i].n || state->unopened[i].at != now))
			row = &state->unopened[i];
	}
	if (!row)
		return 0;
	if (i == FZN_NODE_NOTICES_A_SECOND) {
		memcpy(row->sender, who, FZN_PUBKEY_LEN);
		row->at = now;
		row->n = 0;
	}
	return row->n++ < FZN_NODE_UNOPENED_A_SECOND;
}

/* WHETHER A HELLO IS TAKEN, sec 2276: one that answers a probe only where this node sent it. */
static int hello_taken(const fzn_node_state_t *state, const fzn_opened_t *o)
{
	size_t i;

	if (!o->payload_len)
		return 1;
	for (i = 0; o->payload_len == FZN_NODE_PROBE_NONCE_LEN && i < 2u; i++)
		if (monotonic_ms() < state->probed[i].until_ms && memcmp(o->payload, state->probed[i].nonce, FZN_NODE_PROBE_NONCE_LEN) == 0)
			return 1;
	return 0;
}

void fzn_node_probe_sent(fzn_node_state_t *s, const uint8_t nonce[FZN_NODE_PROBE_NONCE_LEN])
{
	if (!s || !nonce)
		return;
	s->probed[1] = s->probed[0];
	memcpy(s->probed[0].nonce, nonce, FZN_NODE_PROBE_NONCE_LEN);
	s->probed[0].until_ms = monotonic_ms() + FZN_NODE_PROBE_ANSWER_MS;
}

int fzn_node_answers_known(const uint8_t *frame, size_t len)
{
	return frame && len
	       && (frame[0] == FZN_SESSION_FRAME_MARK || frame[0] == FZN_VISIT_MARK || frame[0] == FZN_VISIT_OUTSIDE_MARK
	           || (frame[0] < 0xF0u && len > FZN_SEAL_OVERHEAD + FZN_NODE_PROBE_NONCE_LEN
	               && len != FZN_SEAL_OVERHEAD + 2u + FZN_AEAD_NONCE_LEN));
}

/* A PEER'S FRAME UNDER A KEY THIS NODE HAS NOT, sec 2245: having started again, most likely.
 * Told so under the lasting key, with the frame's nonce, by which the peer knows it for one
 * it sent; and a few a second at most, as anybody may name a peer in a frame of rubbish. */
static void fresh_unopened(fzn_node_state_t *state, const fzn_node_peer_t *peer, const fzn_udp_addr_t *from,
                           const uint8_t *frame, size_t flen, uint64_t now)
{
	uint8_t said[2u + FZN_AEAD_NONCE_LEN], out[FZN_UDP_DATAGRAM_MAX];
	size_t out_len = 0;
	fzn_peek_t head;

	/* NEVER TO ONE OF THESE, sec 2271, known by its length, what it says being sealed: two
	 * hosts that open nothing of each other answered each other's for good, 32 a second, and
	 * no third host was told anything meanwhile. One datagram with a host's address forged on
	 * it was enough to begin it. */
	if (flen == FZN_SEAL_OVERHEAD + sizeof(said))
		return;
	/* ONCE A MESSAGE, by its first piece, which is also all the asker remembers. */
	if (!state->fresh || !state->rng || fzn_seal_peek(frame, flen, &head) != FZN_SEAL_OK || head.index != 0u)
		return;
	if (!may_be_told(state, peer->sender, now))
		return;
	said[0] = FZN_CMD_SESSION;
	said[1] = FZN_SUBCMD_SESSION_FRESH_UNOPENED;
	memcpy(said + 2, head.nonce, FZN_AEAD_NONCE_LEN);
	if (fzn_node_seal_reply(peer, state->node_pubkey, said, sizeof(said), head.msg, 0u, state->hash, state->rng,
	                        state->aead, out, sizeof(out), &out_len) != 0
	    || fzn_udp_send(state->udp_fd, from, out, out_len) != FZN_UDP_OK)
		return;
	if (state->on_fresh)
		state->on_fresh(state->on_fresh_ctx, peer->sender, 1);
}

/* A SESSION FRAME, sec 932. What its handle finds says who it is from; the
 * rest is a full frame's way, with the peer as it stands now: gone, or paired
 * afresh, and the session is too, and a capability is judged here, each frame.
 * Nothing is said to what does not open: nobody can be named to say it to. */
static void serve_session_frame(fzn_node_state_t *state, uint8_t *frame, size_t flen,
                                const fzn_udp_addr_t *from)
{
	fzn_node_sessions_t *sessions = state->sessions;
	fzn_session_opened_t got;
	fzn_node_session_t *s;
	const fzn_node_peer_t *found;
	fzn_node_peer_t held;
	fzn_opened_t opened;
	fzn_node_remote_result_t result;
	uint8_t nonce[FZN_AEAD_NONCE_LEN];
	uint8_t sender[FZN_PUBKEY_LEN], capability[FZN_CAP_ID_LEN];
	uint32_t handle;
	uint64_t now;

	if (!sessions || !state->aead || !fzn_session_frame_handle(frame, flen, &handle))
		return;
	if (!(s = fzn_node_sessions_find(sessions, handle))) {
		/* A SESSION RELAYED, sec 1045: no session of this host's own holds the
		 * handle, and a way stands for it from where the frame came -- sent on,
		 * unread. A frame of this host's own is never forwarded: its handle
		 * finds its session first. */
		fzn_udp_addr_t to;
		uint8_t owner[FZN_PUBKEY_LEN];

		if (state->on_link && state->on_link(state->on_link_ctx, handle, frame, flen, from))
			return;
		if (state->relay && state->udp_fd >= 0
		    && fzn_node_relay_session_to(state->relay, from, handle,
		                                 state->clock ? state->clock() : 0u, &to, owner)
		    /* ON ITS ASKER'S QUOTA, sec 1050: a way once asked forwarded
		     * whatever came, so one request bought unlimited relaying. */
		    && (!state->relay_charge
		        || state->relay_charge(state->relay_charge_ctx, owner, flen)))
			(void)fzn_udp_send(state->udp_fd, &to, frame, flen);
		return;
	}
	found = fzn_node_find_peer(state->peers, state->peer_count, s->sender);
	/* A SESSION THIS HOST ASKED, sec 1018, is rooted in the key it sends under,
	 * which between two hosts of an estate is the key its peer row holds:
	 * measured, so the same check stands for both ends. */
	if (!found || memcmp(found->recv_key, s->root, FZN_AEAD_KEY_LEN) != 0) {
		fzn_node_sessions_drop(s);
		return;
	}
	held = *found;
	if (fzn_session_frame_open(&s->end, frame, flen, state->aead, &got) != FZN_SESSION_FRAME_OK)
		return;
	now = state->clock ? state->clock() : 0u;
	/* THE FULL FRAME'S EXPIRY, read after the seal as it was sealed: a frame
	 * held back and let go later is refused as one would be. The counter
	 * has done the replay's work. BEFORE IT SAYS ANYTHING of the session: one held
	 * back says neither which one the other end speaks in, nor where it is. */
	if (!state->replay || got.expires_at <= now || got.expires_at > now + state->replay->max_ahead) {
		if (state->on_stale && state->replay)
			state->on_stale(state->on_stale_ctx, held.sender, got.expires_at, now,
			                state->replay->max_ahead);
		return;
	}
	fzn_node_sessions_confirm(sessions, s, got.expires_at);
	s->heard_ms = monotonic_ms();
	if (from->len <= sizeof(s->from)) {
		memcpy(s->from, from->storage, from->len);
		s->from_len = from->len;
	}
	/* HELD BY VALUE, as a handler may grow nothing here but may reload peers,
	 * and the table is read again by slot when the answer goes. */
	memcpy(sender, s->sender, sizeof(sender));
	memcpy(capability, s->capability, sizeof(capability));
	memset(nonce, 0, sizeof(nonce));
	fzn_put_be32(nonce + sizeof(nonce) - 4u, got.counter);
	memset(&opened, 0, sizeof(opened));
	opened.sender = sender;
	opened.capability = capability;
	opened.nonce = nonce;
	opened.payload = got.payload;
	opened.payload_len = got.payload_len;
	opened.expires_at = got.expires_at;
	opened.msg = got.msg;
	opened.chunks = 1u;
	opened.kind = FZN_KIND_UNIT;
	result = fzn_node_serve_authorise(&state->config, &held, state->sign, now, &opened);
	state->asking_hops = 0;
	/* SAID, sec 935: nothing to answer, and nothing kept. */
	if (got.msg == 0u) {
		if (result == FZN_NODE_REMOTE_GRANTED && state->on_said)
			state->on_said(state->on_said_ctx, &opened);
		return;
	}
	state->answering = (size_t)(s - sessions->table) + 1u;
	serve_reply(state, &held, from, result, &opened, now);
	state->answering = 0;
}

int fzn_node_serve_say(fzn_node_state_t *state, const uint8_t sender[FZN_PUBKEY_LEN],
                       const uint8_t *payload, size_t len)
{
	return fzn_node_serve_say_marked(state, sender, payload, len, 0u);
}

int fzn_node_serve_say_marked(fzn_node_state_t *state, const uint8_t sender[FZN_PUBKEY_LEN],
                              const uint8_t *payload, size_t len, uint8_t dscp)
{
	return fzn_node_serve_say_ways(state, sender, payload, len, dscp, NULL, 0u, NULL);
}

int fzn_node_serve_say_ways(fzn_node_state_t *state, const uint8_t sender[FZN_PUBKEY_LEN],
                            const uint8_t *payload, size_t len, uint8_t dscp,
                            const fzn_udp_addr_t *ways, size_t n_ways, size_t *also)
{
	uint8_t frame[FZN_SESSION_FRAME_MAX];
	fzn_node_session_t *s;
	fzn_udp_addr_t to;
	size_t frame_len = 0, i;
	int sent;
	uint64_t now = state && state->clock ? state->clock() : 0u, ahead = 30u;

	/* AN EXPIRY A HOST TAKES, sec 1018: 0 was taken by a device, which reads
	 * none, and refused by a host as expired. */
	if (state && state->replay && state->replay->max_ahead < ahead)
		ahead = state->replay->max_ahead;
	FZN_FAULT_DAMAGE(payload, len);
	if (!state || !state->aead || !(s = fzn_node_sessions_of(state->sessions, sender))
	    || !s->from_len
	    || fzn_session_frame_seal(&s->end, 0u, (uint32_t)(now + ahead), payload, len, frame,
	                              sizeof(frame), &frame_len, state->aead)
	               != FZN_SESSION_FRAME_OK)
		return 0;
	memcpy(to.storage, s->from, s->from_len);
	to.len = s->from_len;
	sent = fzn_udp_send_marked(state->udp_fd, &to, frame, frame_len, dscp) == FZN_UDP_OK;
	/* THE SAME FRAME AT EACH OTHER WAY, sec 2014: the far end opens whichever comes first and
	 * takes a second as its counter has it, so where two ways are both live nothing is said
	 * twice to anybody who reads it. */
	if (also)
		*also = 0;
	for (i = 0; ways && i < n_ways; i++) {
		if (ways[i].len == to.len && memcmp(ways[i].storage, to.storage, to.len) == 0)
			continue;
		if (fzn_udp_send_marked(state->udp_fd, &ways[i], frame, frame_len, dscp) == FZN_UDP_OK) {
			sent = 1;
			if (also)
				(*also)++;
		}
	}
	return sent;
}

static void serve_ready_datagram(fzn_node_state_t *state)
{
	uint8_t frame[FZN_UDP_DATAGRAM_MAX];
	size_t flen;
	fzn_udp_addr_t from;
	const uint8_t *sender;
	const fzn_node_peer_t *peer;
	fzn_node_peer_t held;
	fzn_opened_t opened;
	fzn_node_remote_result_t result;
	uint64_t now;
	const fzn_node_fresh_pair_t *anew;
	uint8_t lasting[FZN_AEAD_KEY_LEN];
	const uint8_t *once;

	uint8_t dscp = 0;

	/* NEVER WAITED FOR, sec 1739: a local request served earlier in this
	 * pass may have asked a peer, and its wait reads this socket too. */
	if (fzn_udp_recv_ready(state->udp_fd, frame, sizeof(frame), &flen, &from, &dscp)
	    != FZN_UDP_OK)
		return;
	state->marks_rx[dscp == FZN_UDP_DSCP_EF     ? 0
	                : dscp == FZN_UDP_DSCP_AF41 ? 1
	                : dscp                      ? 2
	                                            : 3]++;
	/* A BOX IS NO FRAME: its first byte is one no frame's version is, so
	 * it goes to its own handler before any frame check reads it. */
	if (flen && frame[0] == FZN_BOX_MARK) {
		if (state->on_box)
			state->on_box(state->on_box_ctx, frame, flen, &from);
		return;
	}
	/* A VISITOR'S LINE, sec 1835, the same way. */
	if (flen && (frame[0] == FZN_VISIT_MARK || frame[0] == FZN_VISIT_OUTSIDE_MARK)) {
		if (state->on_visit)
			state->on_visit(state->on_visit_ctx, frame, flen, &from);
		return;
	}
	/* A SESSION FRAME, the same way. */
	if (flen && frame[0] == FZN_SESSION_FRAME_MARK) {
		serve_session_frame(state, frame, flen, &from);
		return;
	}
	/* A LAN PROBE, sec 624, the same way. */
	if (flen && frame[0] == FZN_NODE_PROBE_MARK) {
		if (state->on_probe)
			state->on_probe(state->on_probe_ctx, frame, flen, &from);
		return;
	}
	/* AN ANSWER TO A JOIN PROBE, sec 1288, the same way. */
	if (flen && frame[0] == FZN_OFFER_ANSWER_MARK) {
		if (state->on_offer_answer)
			state->on_offer_answer(state->on_offer_answer_ctx, frame, flen, &from);
		return;
	}
	if (flen && frame[0] == FZN_AGE_MARK) {
		if (state->on_age)
			state->on_age(state->on_age_ctx, frame, flen, &from);
		return;
	}
	now = state->clock ? state->clock() : 0u;
	/* A FUZZNET OF ANOTHER GENERATION, sec 1759, told so: nothing it says
	 * can be read here, and it would see only silence. */
	{
		uint8_t notice[FZN_AGE_NOTICE_LEN];
		const size_t n = fzn_age_notice(frame, flen, notice);

		if (n) {
			if (state->notices_at != now) {
				state->notices_at = now;
				state->notices = 0;
			}
			if (state->notices < FZN_NODE_NOTICES_A_SECOND) {
				state->notices++;
				(void)fzn_udp_send(state->udp_fd, &from, notice, n);
			}
			return;
		}
	}
	/* AN ANSWER TO A FRAME THIS NODE RELAYED, sec 622: sent back, unread,
	 * to whoever asked for the relay -- unless the frame is this node's
	 * own, sec 871. A route keys on the sender and the message id, and a
	 * peer's frame to THIS node under the same id within the route's life
	 * was sent to the asker, who could not open it, and lost here. The
	 * head names no recipient, so the frame says whose it is by opening:
	 * tried on a copy under the sender's session with this node, which an
	 * answer sealed for the asker does not open (a wrong key fails at the
	 * commitment, before any AEAD). */
	if (state->relay) {
		fzn_peek_t head;
		fzn_udp_addr_t back;

		if (fzn_seal_peek(frame, flen, &head) == FZN_SEAL_OK
		    && fzn_node_relay_back(state->relay, head.sender, head.msg, now, &back)
		    /* THIS HOST'S OWN ROUTE, sec 1031: an answer to its own ask, which
		     * opens here and is still for the socket awaiting it. */
		    && (fzn_node_relay_owns(state->relay, head.sender, head.msg, now)
		        || !opens_here(state, frame, flen, head.sender))) {
			(void)fzn_udp_send(state->udp_fd, &back, frame, flen);
			return;
		}
	}
	if (fzn_seal_peek_sender(frame, flen, &sender) != FZN_SEAL_OK)
		return;
	/* An unprovisioned sender is dropped: no session, nothing to open
	 * the frame with. */
	peer = fzn_node_find_peer(state->peers, state->peer_count, sender);
	if (!peer) {
		/* OR LOOKED AT BY ONE THAT KNOWS IT ANOTHER WAY, sec 2058. */
		if (state->on_unserved)
			state->on_unserved(state->on_unserved_ctx, sender, frame, flen);
		return;
	}
	/* THE PEER BY VALUE, for the whole request, its reply included: a
	 * handler that pairs or unpairs reloads the running set in place, and
	 * a pointer into it then names whichever peer the reload left at that
	 * slot -- measured in sec 614, a contact's offer answered under the
	 * session of the device it offered, which the asker could not open. A
	 * peer copied by value is self-contained (`remote.h`). */
	held = *peer;
	peer = &held;
	/* UNDER KEYS MADE ANEW, sec 2245, where the frame says so: the copy's are those from here,
	 * so its answer goes under what it came under. */
	memcpy(lasting, held.recv_key, sizeof(lasting));
	anew = fzn_node_fresh_of(fzn_node_fresh_row(state->fresh, lasting, 0), frame, flen, state->hash);
	if (anew) {
		memcpy(held.recv_key, anew->key, sizeof(held.recv_key));
		memcpy(held.recv_ckey, anew->ckey, sizeof(held.recv_ckey));
	}
	memset(&opened, 0, sizeof(opened));
	result = fzn_node_serve_datagram(&state->config, peer, state->hash,
	                                 state->aead, state->sign, state->replay,
	                                 now, frame, flen, &opened);
	/* DROPPED WITH AN EXPIRY OPENED: the seal opened, so it is the peer's
	 * own frame, and freshness refused it. Its clock, if the expiry is
	 * outside the window either way; a replay inside it says nothing. */
	if (result == FZN_NODE_REMOTE_DROPPED && opened.expires_at && state->on_stale && state->replay
	    && (opened.expires_at <= now || opened.expires_at > now + state->replay->max_ahead))
		state->on_stale(state->on_stale_ctx, peer->sender, opened.expires_at, now,
		                state->replay->max_ahead);
	if (result == FZN_NODE_REMOTE_DROPPED && !opened.expires_at) {
		if (!anew)
			fresh_unopened(state, peer, &from, frame, flen, now);
		if (state->on_shut)
			state->on_shut(state->on_shut_ctx, peer->sender);
	}
	if (anew && result != FZN_NODE_REMOTE_DROPPED)
		fzn_node_fresh_heard(fzn_node_fresh_row(state->fresh, lasting, 0), held.recv_ckey, monotonic_ms());
	/* THE HOP BYTE, outside the seal and so still as it came, for the
	 * handler (sec 622). */
	state->asking_hops = flen > 1u ? frame[1] : 0u;
	/* HEARD, whatever the frame asks (sec 1826). */
	if (result != FZN_NODE_REMOTE_DROPPED && state->on_heard)
		state->on_heard(state->on_heard_ctx, peer->sender);
	if (result != FZN_NODE_REMOTE_DROPPED && opened.kind == FZN_KIND_NOP && !hello_taken(state, &opened)) {
		state->asking_hops = 0;
		return;
	}
	if (result != FZN_NODE_REMOTE_DROPPED && state->on_heard_at && !state->asking_hops)
		state->on_heard_at(state->on_heard_ctx, peer->sender, &from);
	/* A HELLO, sec 622: a NOP that opened says where its sender is, from
	 * the socket it serves on -- a host behind a NAT keeping that socket's
	 * mapping open to the node that relays for it. Noted, and never
	 * answered: a NOP asks nothing. Only a hello is noted, since a host's
	 * other frames come from sockets nothing serves. */
	if (result != FZN_NODE_REMOTE_DROPPED && opened.kind == FZN_KIND_NOP) {
		if (state->relay)
			fzn_node_relay_saw(state->relay, peer->sender, &from, now);
		state->asking_hops = 0;
		return;
	}
	/* A SESSION ASKED FOR, sec 932: by a caller that stands, and answered by
	 * nothing else. A denied one is told nothing. */
	if (result != FZN_NODE_REMOTE_DROPPED
	    && fzn_node_session_ask_body(opened.payload, opened.payload_len)) {
		if (result == FZN_NODE_REMOTE_GRANTED && state->sessions)
			serve_session_ask(state, peer, lasting, &from, &opened, now);
		state->asking_hops = 0;
		return;
	}
	/* KEYS ASKED FOR, sec 2245, the same way. A denied one is told nothing. Where this node
	 * keeps none the ask goes on as any it does not know, and is refused as one. */
	if (result != FZN_NODE_REMOTE_DROPPED && state->fresh
	    && (once = fzn_node_fresh_ask_body(opened.payload, opened.payload_len)) != NULL) {
		if (result == FZN_NODE_REMOTE_GRANTED)
			serve_fresh_ask(state, peer, lasting, &from, &opened, once);
		state->asking_hops = 0;
		return;
	}
	/* STEP 8. Every piece has passed steps 1 to 7 by now, which is what
	 * makes it safe to let one occupy a slot.
	 *
	 * A REQUEST OF ONE FRAME SKIPS THE TABLE ENTIRELY rather than being
	 * planned through it. That is the opposite of the reply side, where
	 * sec 362 deliberately sends a one-frame answer through the same plan
	 * as a twenty-frame one -- and the asymmetry is not an oversight. The
	 * reply side had two SEALING sites to keep in step; here there is one
	 * receive path either way, and routing every single-frame request
	 * through a table would make a node that takes no chunked requests
	 * need a table anyway. `chunks == 1` is the whole request already.
	 *
	 * A CHUNKED REQUEST WITH NO TABLE IS DROPPED, not handed up. A
	 * fragment is not the request anybody sent, and passing one to a
	 * handler that cannot tell it from a whole message is how a partial
	 * command gets executed. */
	if (result != FZN_NODE_REMOTE_DROPPED && opened.chunks > 1u) {
		fzn_partial_t *done = NULL;

		if (!state->reassembly)
			return;
		/* DENIED CHUNKS ARE NOT REASSEMBLED. A caller the node has
		 * refused must not be able to occupy slots by sending pieces,
		 * and the handler is told once -- on the first piece -- so it
		 * can answer a denial rather than one per chunk. */
		if (result == FZN_NODE_REMOTE_DENIED) {
			if (opened.index != 0u)
				return;
		} else {
			const uint8_t *kept;
			size_t kept_len;
			fzn_reasm_err_t rerr;

			/* A PIECE OF A REQUEST ANSWERED ALREADY, sec 741: a resend's,
			 * or one late from the first sending. Reassembled, a late one
			 * opened a partial nothing finished, and its sender's one
			 * slot was held for the whole hold: every chunked request it
			 * sent next was refused. The first piece is answered with
			 * the kept reply, once per sending rather than once a piece;
			 * the others are dropped. */
			if (state->replies
			    && (kept = fzn_node_replies_find_piece(state->replies, opened.sender,
			                                           opened.msg, opened.expires_at,
			                                           now, &kept_len))
			               != NULL) {
				if (opened.index == 0u
				    && fzn_node_replies_answers(state->replies, kept, from.storage, from.len)
				    && may_again(state, opened.sender, &from, kept_len))
					send_reply(state, peer, &from, &opened, kept, kept_len, 1);
				return;
			}
			rerr = fzn_reasm_accept(state->reassembly, opened.sender, opened.msg,
			                        opened.index, opened.chunks, opened.payload,
			                        opened.payload_len, opened.expires_at, now, &done);
			if (rerr != FZN_REASM_OK) {
				/* SAID, sec 741: a refused piece was silence at both
				 * ends, and a sender over its quota looked like a node
				 * that had stopped answering. */
				if (state->on_refused)
					state->on_refused(state->on_refused_ctx, &opened, rerr, &from);
				return;
			}
			if (!done)
				return;	/* accepted, not yet whole */
			/* The handler sees the WHOLE message: the same head the
			 * last piece carried, with the payload pointing at the
			 * reassembled bytes. They live in the slot, so it is
			 * released after the handler returns and not before. */
			opened.payload = done->buf;
			opened.payload_len = done->bytes;
		}
		serve_reply(state, peer, &from, result, &opened, now);
		if (done)
			fzn_reasm_release(done);
		return;
	}

	/* A DROPPED FRAME NEVER AUTHENTICATED -- nothing to hand a handler.
	 * This guard was lost for one build when `serve_reply` was extracted:
	 * the call replaced an `if (result != DROPPED && state->on_remote)`
	 * block and kept only the second half of the condition. The replay
	 * case caught it, which is what a test asserting that a handler did
	 * NOT run is for -- nothing else in the suite would have noticed a
	 * handler being called too often. */
	if (result != FZN_NODE_REMOTE_DROPPED)
		serve_reply(state, peer, &from, result, &opened, now);
}

void fzn_node_serve_release(fzn_node_state_t *state)
{
	size_t i;

	if (!state)
		return;
	for (i = 0; i < state->n_waiting; i++)
		(void)close(state->waiting[i].fd);
	free(state->waiting);
	free(state->polled);
	free(state->wait_polled);
	free(state->polled_subscribers);
	state->waiting = NULL;
	state->polled = NULL;
	state->wait_polled = NULL;
	state->polled_subscribers = NULL;
	state->n_waiting = state->waiting_cap = state->polled_cap = state->wait_polled_cap = 0;
}

/* THE SERVING SOCKET DRAINED A BATCH AT A TIME, sec 1594: what is waiting,
 * up to `datagrams_a_pass` of it or FZN_NODE_DATAGRAMS_PASS_MS, whichever
 * comes first. One datagram a pass was what the socket was read at, and a
 * daemon's pass runs every tick it has between reads: a reply of 67 pieces
 * relayed back through this socket to the socket awaiting it (sec 1036)
 * overflowed the socket's buffer while the loop went round, and a file's
 * fetch lived on resends -- 83 s for 4 MB on loopback, 12,000 datagrams
 * dropped, where from the awaiting socket itself it took two seconds
 * (fuzzypickles' inbox 20261201T1121Z). Bounded, so a flood still leaves
 * the pass its turn. How many were read. */
static unsigned serve_ready_datagrams(fzn_node_state_t *state, uint64_t began)
{
	const unsigned most = state->datagrams_a_pass ? state->datagrams_a_pass
	                                              : FZN_NODE_DATAGRAMS_A_PASS;
	unsigned n = 0;
	struct pollfd more;

	do {
		const uint64_t from_ms = monotonic_ms();
		uint64_t took;

		state->asked = 0;
		serve_ready_datagram(state);
		took = monotonic_ms() - from_ms;
		if (took >= state->held_what_ms) {
			if (state->asked)
				(void)snprintf(state->held_what, sizeof(state->held_what), "request %u.%u of %02x%02x%02x%02x",
				               state->asked_type[0], state->asked_type[1], state->asked_of[0], state->asked_of[1],
				               state->asked_of[2], state->asked_of[3]);
			else
				memcpy(state->held_what, "a datagram", sizeof("a datagram"));
			state->held_what_ms = took;
		}
		more.fd = state->udp_fd;
		more.events = POLLIN;
		more.revents = 0;
	} while (++n < most && more.fd >= 0 && monotonic_ms() - began < FZN_NODE_DATAGRAMS_PASS_MS
	         && poll(&more, 1, 0) == 1 && (more.revents & POLLIN));
	return n;
}

int fzn_node_run_once(fzn_node_state_t *state, int timeout_ms)
{
	struct pollfd *fds;
	int *subscribers, awaited[FZN_NODE_ASKS_MAX], own[FZN_NODE_OWN_FDS_MAX];
	nfds_t nfds = 0, first_sub, first_ask, first_own, first_wait;
	size_t n_sub = 0, n_ask = 0, n_own = 0, n_wait, s, want;
	int li = -1, ui = -1, handled = 0, r;
	uint64_t now_ms;

	if (!state)
		return 0;
	/* ROOM FOR EVERY DESCRIPTOR, however many are open, sec 903. */
	want = 2u + (state->events ? state->events->n : 0u) + state->n_waiting + FZN_NODE_ASKS_MAX
	       + FZN_NODE_OWN_FDS_MAX;
	if (want > state->polled_cap) {
		size_t cap = want * 2u;
		struct pollfd *more = realloc(state->polled, cap * sizeof(*more));
		int *subs;

		if (!more)
			return 0;
		state->polled = more;
		subs = realloc(state->polled_subscribers, cap * sizeof(*subs));
		if (!subs)
			return 0;
		state->polled_subscribers = subs;
		state->polled_cap = cap;
	}
	fds = state->polled;
	subscribers = state->polled_subscribers;
	/* A CONNECTION THAT SAID NOTHING IN TIME goes, as it went by its read's
	 * timeout. Backward, as dropping one moves the last into its place. */
	now_ms = monotonic_ms();
	for (s = state->n_waiting; s > 0u; s--)
		if (!state->waiting[s - 1u].deferred
		    && now_ms - state->waiting[s - 1u].since_ms >= WAITING_MS) {
			(void)close(state->waiting[s - 1u].fd);
			waiting_drop(state, s - 1u);
		}
	if (state->listen_fd >= 0 && !state->hold_accepts) {
		fds[nfds].fd = state->listen_fd;
		fds[nfds].events = POLLIN;
		fds[nfds].revents = 0;
		li = (int)nfds;
		nfds++;
	}
	if (state->udp_fd >= 0) {
		fds[nfds].fd = state->udp_fd;
		fds[nfds].events = POLLIN;
		fds[nfds].revents = 0;
		ui = (int)nfds;
		nfds++;
	}
	/* EACH SUBSCRIBER, for hanging up or speaking out of turn. Copied, for
	 * dropping one while walking the poll's answers moves the rest. */
	first_sub = nfds;
	if (state->events)
		for (s = 0; s < state->events->n; s++) {
			subscribers[n_sub++] = state->events->fds[s];
			fds[nfds].fd = state->events->fds[s];
			fds[nfds].events = POLLIN;
			fds[nfds].revents = 0;
			nfds++;
		}
	/* EACH LOCAL CONNECTION STILL SAYING ITS REQUEST, sec 903. */
	first_wait = nfds;
	n_wait = state->n_waiting;
	for (s = 0; s < n_wait; s++) {
		fds[nfds].fd = state->waiting[s].fd;
		fds[nfds].events = POLLIN;
		fds[nfds].revents = 0;
		nfds++;
	}
	/* EACH SOCKET A REQUEST AWAITS ITS ANSWER ON, sec 636. */
	first_ask = nfds;
	if (state->asks) {
		n_ask = fzn_node_asks_fds(state->asks, awaited, FZN_NODE_ASKS_MAX);
		for (s = 0; s < n_ask; s++) {
			fds[nfds].fd = awaited[s];
			fds[nfds].events = POLLIN;
			fds[nfds].revents = 0;
			nfds++;
		}
	}
	/* A DAEMON'S OWN, sec 831, asked again each pass so they may change. */
	first_own = nfds;
	if (state->own_fds && state->own_ready) {
		n_own = state->own_fds(state->own_ctx, own, FZN_NODE_OWN_FDS_MAX);
		if (n_own > FZN_NODE_OWN_FDS_MAX)
			n_own = FZN_NODE_OWN_FDS_MAX;
		for (s = 0; s < n_own; s++) {
			fds[nfds].fd = own[s];
			fds[nfds].events = POLLIN;
			fds[nfds].revents = 0;
			nfds++;
		}
	}
	if (nfds == 0)
		return 0;
	/* NO LONGER THAN THE ASKS' NEXT RESEND OR DEADLINE, sec 1165: they are
	 * served only when the poll returns. */
	if (state->asks) {
		long due = fzn_node_asks_due_in(state->asks);

		if (due >= 0 && (timeout_ms < 0 || due < (long)timeout_ms))
			timeout_ms = (int)due;
	}

	r = poll(fds, nfds, timeout_ms);
	now_ms = monotonic_ms();
	state->held_ms = 0;
	state->held_what[0] = '\0';
	state->held_what_ms = 0;
	/* WHAT HAS COME IS TAKEN FIRST: an answer that lay in its socket through a long step of the
	 * loop is one, though its deadline passed in that step. Then what is past its deadline,
	 * whatever the poll said. */
	for (s = 0; r > 0 && s < n_ask; s++)
		if (fds[first_ask + s].revents & POLLIN)
			handled += (int)fzn_node_asks_ready(state->asks, awaited[s]);
	if (state->asks)
		handled += (int)fzn_node_asks_expire(state->asks);
	if (r <= 0)
		return handled;	/* a timeout or an interrupted poll; the caller loops */
	for (s = 0; s < n_own; s++)
		if (fds[first_own + s].revents & (POLLIN | POLLHUP | POLLERR)) {
			state->own_ready(state->own_ctx, own[s]);
			handled++;
		}

	/* SUBSCRIBERS FIRST: one dropped here frees its descriptor, and a
	 * connection accepted after could be given the same number -- taken
	 * for the one that hung up, were the order the other way. */
	for (s = 0; s < n_sub; s++)
		if (fds[first_sub + s].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
			(void)fzn_node_events_ready(state->events, subscribers[s]);
			handled++;
		}
	/* BACKWARD, so a connection dropped moves only one already looked at. */
	for (s = n_wait; s > 0u; s--)
		if (fds[first_wait + s - 1u].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
			waiting_step(state, s - 1u, 0);
			handled++;
		}
	if (li >= 0 && (fds[li].revents & POLLIN)) {
		serve_ready_local(state, 0);
		handled++;
	}
	if (ui >= 0 && (fds[ui].revents & POLLIN)) {
		handled += (int)serve_ready_datagrams(state, monotonic_ms());
	}
	state->held_ms = monotonic_ms() - now_ms;
	return handled;
}

static uint64_t since_boot_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int wait_answering(fzn_node_state_t *state, int fd, unsigned timeout_ms, int local);

/* NOTHING TAKEN IN THE WAIT that was the handler's to take, sec 2020: a
 * datagram served there is no local line. */
int fzn_node_wait_answering(fzn_node_state_t *state, int fd, unsigned timeout_ms, int local)
{
	int taking, heard;

	if (!state)
		return wait_answering(state, fd, timeout_ms, local);
	taking = state->local_taking;
	state->local_taking = 0;
	heard = wait_answering(state, fd, timeout_ms, local);
	state->local_taking = taking;
	return heard;
}

static int wait_answering(fzn_node_state_t *state, int fd, unsigned timeout_ms, int local)
{
	uint64_t until = since_boot_ms() + timeout_ms;

	if (fd < 0)
		return 0;
	for (;;) {
		struct pollfd base[3u + FZN_NODE_OWN_FDS_MAX], *fds = base;
		int own[FZN_NODE_OWN_FDS_MAX], own_said[FZN_NODE_OWN_FDS_MAX];
		nfds_t nfds = 1, first_own, first_wait, at;
		size_t n_own = 0, n_wait = local && state ? state->n_waiting : 0u, s;
		int ui = -1, li = -1, r, udp_said, local_said, parked_said = 0;
		uint64_t now = since_boot_ms();

		if (now >= until)
			return 0;
		if (n_wait) {
			size_t want = 3u + FZN_NODE_OWN_FDS_MAX + n_wait;

			if (want > state->wait_polled_cap) {
				struct pollfd *more = realloc(state->wait_polled, want * 2u * sizeof(*more));

				if (more) {
					state->wait_polled = more;
					state->wait_polled_cap = want * 2u;
				}
			}
			/* NO ROOM: the parked wait for a pass, as they did. */
			if (want <= state->wait_polled_cap)
				fds = state->wait_polled;
			else
				n_wait = 0;
		}
		fds[0].fd = fd;
		fds[0].events = POLLIN;
		fds[0].revents = 0;
		if (state && state->udp_fd >= 0) {
			fds[nfds].fd = state->udp_fd;
			fds[nfds].events = POLLIN;
			fds[nfds].revents = 0;
			ui = (int)nfds++;
		}
		if (local && state && state->listen_fd >= 0 && !state->hold_accepts) {
			fds[nfds].fd = state->listen_fd;
			fds[nfds].events = POLLIN;
			fds[nfds].revents = 0;
			li = (int)nfds++;
		}
		/* A DAEMON'S OWN, sec 835, as a pass polls them: a wait of 3 s is
		 * not a reason for its descriptors to wait. */
		first_own = nfds;
		if (state && state->own_fds && state->own_ready) {
			n_own = state->own_fds(state->own_ctx, own, FZN_NODE_OWN_FDS_MAX);
			if (n_own > FZN_NODE_OWN_FDS_MAX)
				n_own = FZN_NODE_OWN_FDS_MAX;
			for (s = 0; s < n_own; s++) {
				fds[nfds].fd = own[s];
				fds[nfds].events = POLLIN;
				fds[nfds].revents = 0;
				nfds++;
			}
		}
		/* EACH LOCAL CONNECTION STILL SAYING ITS REQUEST, as a pass polls them:
		 * connect and write are two calls, so one accepted in a wait is often
		 * parked, and a round's waits for silent peers run one after another,
		 * past what a client waits. Sec 949. */
		first_wait = nfds;
		for (s = 0; s < n_wait; s++) {
			fds[nfds].fd = state->waiting[s].deferred ? -1 : state->waiting[s].fd;
			fds[nfds].events = POLLIN;
			fds[nfds].revents = 0;
			nfds++;
		}
		r = poll(fds, nfds, (int)(until - now));
		if (r < 0)
			continue; /* interrupted: the deadline still bounds it */
		if (r == 0)
			return 0;
		if (fds[0].revents & (POLLIN | POLLERR | POLLHUP))
			return 1;
		/* ALL OF IT READ BEFORE ANYTHING IS SERVED: a handler may ask a peer, and
		 * that wait fills `wait_polled` again. */
		for (s = 0; s < n_own; s++)
			own_said[s] = (fds[first_own + s].revents & (POLLIN | POLLHUP | POLLERR)) != 0;
		udp_said = ui >= 0 && (fds[ui].revents & POLLIN);
		local_said = li >= 0 && (fds[li].revents & POLLIN);
		for (at = first_wait; at < first_wait + n_wait; at++)
			parked_said |= (fds[at].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0;
		for (s = 0; s < n_own; s++)
			if (own_said[s])
				state->own_ready(state->own_ctx, own[s]);
		/* EACH PARKED CONNECTION LOOKED AT, one with nothing to say left as it is.
		 * BACKWARD, so one dropped moves only one already looked at, and against
		 * the count as it now stands, as what is served may serve others. */
		if (parked_said)
			for (s = state->n_waiting; s > 0u; s--)
				if (s <= state->n_waiting)
					waiting_step(state, s - 1u, 1);
		if (udp_said)
			serve_ready_datagram(state);
		if (local_said)
			serve_ready_local(state, 1);
	}
}

void fzn_node_run(fzn_node_state_t *state)
{
	for (;;)
		(void)fzn_node_run_once(state, -1);
}
