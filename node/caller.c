/* See caller.h. */

#define _POSIX_C_SOURCE 200809L /* clock_gettime */

#include "ages.h"
#include "caller.h"
#include "types.h"
#include "../fault/fault.h"

#include "../wire/cmd.h"
#include "../wire/generated/want.h"
#include "../wire/generated/want_build.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>

static uint64_t since_boot_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Whether a frame carries no capability, as an answer does. */
static int no_capability(const uint8_t *capability)
{
	size_t i;

	if (!capability)
		return 1;
	for (i = 0; i < FZN_CAP_ID_LEN; i++)
		if (capability[i])
			return 0;
	return 1;
}

/* Wall-clock seconds, at least 1, so a clock that reads nothing is not
 * the 0 that never expires a partial. */
static uint64_t wall_s(void)
{
	time_t t = time(NULL);

	return t > 0 ? (uint64_t)t : 1u;
}

/* The socket's receive timeout set to `ms`, at least one. */
static void wait_at_most(int fd, uint64_t ms)
{
	struct timeval tv;

	if (ms == 0u)
		ms = 1u;
	tv.tv_sec = (time_t)(ms / 1000u);
	tv.tv_usec = (suseconds_t)((ms % 1000u) * 1000u);
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

const char *fzn_caller_err_str(fzn_caller_err_t err)
{
	switch (err) {
	case FZN_CALLER_OK:
		return "ok";
	case FZN_CALLER_ERR_MALFORMED:
		return "malformed";
	case FZN_CALLER_ERR_REQUEST_TOO_LONG:
		return "request too long";
	case FZN_CALLER_ERR_SEAL:
		return "seal";
	case FZN_CALLER_ERR_SEND:
		return "send";
	case FZN_CALLER_ERR_TIMEOUT:
		return "timeout";
	case FZN_CALLER_ERR_REASSEMBLY:
		return "reassembly";
	case FZN_CALLER_ERR_REPLY_TOO_LONG:
		return "reply too long";
	}
	/* Never NULL, including for a value outside the enum, so a caller may
	 * hand this straight to a printf. */
	return "unknown";
}

/* `expires_at`, by this caller's clock, in the node's terms: moved by the
 * whole seconds of `clock_offset_ms`, held inside the range rather than
 * wrapped -- an expiry moved below 1 is 1, long past, and one moved past
 * the top is the top. */
static uint64_t in_their_terms(const fzn_caller_t *caller, uint64_t expires_at)
{
	int64_t s = caller->clock_offset_ms / 1000;

	if (s >= 0)
		return expires_at > UINT64_MAX - (uint64_t)s ? UINT64_MAX : expires_at + (uint64_t)s;
	/* -s cannot overflow: a quotient by 1000 is far from INT64_MIN. */
	return expires_at > (uint64_t)-s ? expires_at - (uint64_t)-s : 1u;
}

/* The other way, sec 737: an expiry the node stamped, in this caller's
 * terms, held in range the same way. 0, no expiry, stays 0. */
static uint64_t in_our_terms(const fzn_caller_t *caller, uint64_t expires_at)
{
	int64_t s = caller->clock_offset_ms / 1000;

	if (expires_at == 0u)
		return 0u;
	if (s >= 0)
		return expires_at > (uint64_t)s ? expires_at - (uint64_t)s : 1u;
	return expires_at > UINT64_MAX - (uint64_t)-s ? UINT64_MAX : expires_at + (uint64_t)-s;
}

static fzn_caller_err_t send_as(fzn_caller_t *caller, const uint8_t *payload, size_t payload_len,
                                uint64_t expires_at, uint32_t msg);
static fzn_caller_err_t send_sealed(fzn_caller_t *caller, const uint8_t *payload, size_t payload_len,
                                    uint64_t expires_at, uint32_t msg, int wrap);
static void settle(fzn_caller_t *caller, uint32_t msg);
static int forgotten(fzn_caller_t *caller, uint32_t msg, int drop);

fzn_caller_err_t fzn_caller_resend(fzn_caller_t *caller, const uint8_t *payload,
                                   size_t payload_len, uint64_t expires_at, uint32_t msg)
{
	return send_as(caller, payload, payload_len, expires_at, msg);
}

/* A CALLER NOT YET NUMBERING STARTS SOMEWHERE OF ITS OWN, sec 910. Numbered
 * from 0, a host started again was the last run by sender, number and bytes
 * wherever it repeated its first request: answered that run's kept reply, or
 * since sec 900, from its new port, dropped as a stranger's copy. Never 0, which
 * says not yet. A source that fails leaves it so, and the seal then refuses. */
static void start_numbering(fzn_caller_t *caller)
{
	uint8_t bytes[sizeof(caller->next_msg)];

	if (caller->next_msg != 0u || !caller->rng || !caller->rng->fill
	    || !caller->rng->fill(caller->rng->ctx, bytes, sizeof(bytes)))
		return;
	memcpy(&caller->next_msg, bytes, sizeof(bytes));
	if (caller->next_msg == 0u)
		caller->next_msg = 1u;
}

fzn_caller_err_t fzn_caller_send(fzn_caller_t *caller, const uint8_t *payload,
                                 size_t payload_len, uint64_t expires_at,
                                 uint32_t *msg)
{
	if (!caller || !msg)
		return FZN_CALLER_ERR_MALFORMED;
	start_numbering(caller);
	*msg = caller->next_msg++;
	return send_as(caller, payload, payload_len, expires_at, *msg);
}

/* THE REQUEST `msg`, sealed and sent: the first time, or again (sec 737),
 * each time under a fresh nonce. */
static fzn_caller_err_t send_as(fzn_caller_t *caller, const uint8_t *payload, size_t payload_len,
                                uint64_t expires_at, uint32_t msg)
{
	return send_sealed(caller, payload, payload_len, expires_at, msg, 1);
}

size_t fzn_caller_missing(const fzn_caller_t *caller, uint32_t msg)
{
	fzn_reasm_range_t runs[FZN_CALLER_WANT_RUNS];
	size_t n = 0, i, missing = 0;

	if (!caller || !caller->reasm || !caller->answerer_known
	    || fzn_reasm_plan_want(caller->reasm, caller->answerer, msg, UINT16_MAX, runs,
	                           FZN_CALLER_WANT_RUNS, &n)
	               != FZN_REASM_OK)
		return 0;
	for (i = 0; i < n && i < FZN_CALLER_WANT_RUNS; i++)
		missing += runs[i].count;
	return missing;
}

fzn_caller_err_t fzn_caller_want(fzn_caller_t *caller, uint32_t msg, uint64_t expires_at,
                                 size_t *missing)
{
	fzn_reasm_range_t runs[FZN_CALLER_WANT_RUNS];
	uint8_t ranges[FZN_CALLER_WANT_RUNS * 4u], pieces[4u + 1u + sizeof(ranges)], out[2u + sizeof(pieces)];
	uint32_t ranges_len = 0, pieces_len = 0, out_len = 0, w = 0;
	size_t n = 0, i;
	uint32_t asked;
	fzn_caller_err_t err;

	if (!caller || !missing)
		return FZN_CALLER_ERR_MALFORMED;
	*missing = 0;
	/* THE RUNS MISSING, from this caller's own table: nothing held, nothing
	 * to ask after. A run is at most a reply's whole, so no bound per run. */
	if (!caller->reasm || !caller->answerer_known
	    || fzn_reasm_plan_want(caller->reasm, caller->answerer, msg, UINT16_MAX, runs,
	                           FZN_CALLER_WANT_RUNS, &n)
	               != FZN_REASM_OK
	    || n == 0u)
		return FZN_CALLER_ERR_MALFORMED;
	if (n > FZN_CALLER_WANT_RUNS)
		n = FZN_CALLER_WANT_RUNS;
	for (i = 0; i < n; i++) {
		if (fzn_want_range_build(ranges + ranges_len, (uint32_t)(sizeof(ranges) - ranges_len), runs[i].first,
		                         runs[i].count, &w)
		    != SITU_OK)
			return FZN_CALLER_ERR_MALFORMED;
		ranges_len += w;
		*missing += runs[i].count;
	}
	if (fzn_want_pieces_build(pieces, sizeof(pieces), msg, ranges, ranges_len, &pieces_len) != SITU_OK
	    || fzn_want_message_build_pieces(out, sizeof(out), (uint8_t)FZN_CMD_WANT, pieces, pieces_len,
	                                     &out_len)
	               != SITU_OK)
		return FZN_CALLER_ERR_MALFORMED;
	start_numbering(caller);
	asked = caller->next_msg++;
	/* BARE: the far end reads its first byte as the command, and a cause
	 * envelope would hide it. */
	err = send_sealed(caller, out, out_len, expires_at, asked, 0);
	/* NOTHING ANSWERS IT but the pieces, under the reply's number; a host
	 * that reads no want may answer the asking, and that is dropped. */
	settle(caller, asked);
	return err;
}

/* WHAT GOES UNDER THE LASTING KEY whatever else there is, sec 2245, as the other end has that:
 * an ask for such keys itself, which is of public halves alone; and a time ask, which alone
 * passes a host whose clock is off, and without which none of the rest would again. */
static int under_the_lasting(const uint8_t *payload, size_t len)
{
	return payload && len > 1u
	       && (payload[0] == FZN_CMD_TIME || (payload[0] == FZN_CMD_SESSION && payload[1] == FZN_SUBCMD_SESSION_FRESH_ASK));
}

/* WHAT TO SEAL UNDER, sec 2245: the pair in use of those made anew, or the lasting one. */
static int sealing_under(const fzn_caller_t *caller, int lasting, const uint8_t **key, const uint8_t **ckey)
{
	if (!lasting && caller->keys && caller->keys->nth(caller->keys->ctx, caller->send_key, 0u, key, ckey))
		return 1;
	*key = caller->send_key;
	*ckey = caller->send_ckey;
	return 0;
}

/* A FRAME WENT UNDER ONE OF THOSE: its nonce kept, as the other end may say it has none. */
static void sealed_under(const fzn_caller_t *caller, const uint8_t *frame, size_t len)
{
	fzn_peek_t head;

	if (fzn_seal_peek(frame, len, &head) == FZN_SEAL_OK && head.index == 0u)
		caller->keys->sent(caller->keys->ctx, caller->send_key, head.nonce);
}

/* A FRAME OPENED under any key the pair of `lasting` has: those made anew, then that one,
 * when `*by_lasting` is 1. One whose commitment is another key's is as it came. */
static fzn_seal_err_t open_any(const fzn_caller_t *caller, uint8_t *in, size_t len, const uint8_t *lasting,
                               const uint8_t *lasting_ckey, fzn_opened_t *opened, int *by_lasting)
{
	const uint8_t *key, *ckey;
	fzn_seal_err_t err;
	unsigned n;

	*by_lasting = 0;
	for (n = 0; caller->keys && caller->keys->nth(caller->keys->ctx, lasting, n, &key, &ckey); n++)
		if ((err = fzn_seal_open(in, len, key, ckey, caller->hash, caller->aead, opened)) != FZN_SEAL_ERR_COMMITMENT) {
			if (err == FZN_SEAL_OK)
				caller->keys->heard(caller->keys->ctx, lasting);
			return err;
		}
	*by_lasting = 1;
	return fzn_seal_open(in, len, lasting, lasting_ckey, caller->hash, caller->aead, opened);
}

/* AN ANSWER UNDER THE LASTING KEY: told, and 1 where it is a word about the keys alone. */
static int about_the_keys(const fzn_caller_t *caller, const uint8_t *lasting, const fzn_opened_t *opened)
{
	return caller->keys && caller->keys->lasting(caller->keys->ctx, lasting, opened->payload, opened->payload_len);
}

static fzn_caller_err_t send_sealed(fzn_caller_t *caller, const uint8_t *payload, size_t payload_len,
                                    uint64_t expires_at, uint32_t msg, int wrap)
{
	const int lasting = under_the_lasting(payload, payload_len);
	const uint8_t *key, *ckey;
	int anew;
	uint8_t frame[FZN_UDP_DATAGRAM_MAX];
	size_t frame_len = 0;
	fzn_send_t what;
	fzn_split_t plan;
	uint16_t i;

	if (!caller || caller->fd < 0 || !caller->hash || !caller->aead ||
	    !caller->rng)
		return FZN_CALLER_ERR_MALFORMED;
	if (!payload && payload_len)
		return FZN_CALLER_ERR_MALFORMED;
	FZN_FAULT_DAMAGE(payload, payload_len);
	/* THE WRAP, sec 465: what goes is what it writes, when it writes
	 * anything. One buffer for the process, a caller being used from one
	 * thread. Not round a want (sec 1214), whose command must show. */
	if (wrap && caller->wrap && payload_len) {
		static uint8_t wrapped[1u << 17];
		size_t n = caller->wrap(caller->wrap_ctx, caller, payload, payload_len, wrapped,
		                        sizeof(wrapped));

		if (n > sizeof(wrapped))
			return FZN_CALLER_ERR_MALFORMED;
		if (n) {
			payload = wrapped;
			payload_len = n;
		}
	}
	/* PLANNED, NOT REFUSED, SINCE sec 370 gave the node step 8. Until then
	 * this refused anything past one frame, because the node reassembled
	 * nothing and an over-large request was dropped at the far end and
	 * came back as a TIMEOUT -- an error about the network for a fault in
	 * the request. Now it chunks, and what remains refused is a request
	 * past what a RECEIVER will reassemble: `fzn_split_plan` caps the
	 * count at FZN_REASM_MAX_CHUNKS, so a plan that plans is a request
	 * that can arrive. */
	if (fzn_split_plan(payload_len ? payload_len : 1u,
	                   (size_t)FZN_SPLIT_MAX_PAYLOAD, &plan) != FZN_SPLIT_OK)
		return FZN_CALLER_ERR_REQUEST_TOO_LONG;

	/* ONE PLAN FOR BOTH CASES, as `node/serve.c` does for a reply: a
	 * request that fits plans as one piece and goes through the same loop,
	 * so there is no second sealing site to drift from the first. A
	 * zero-length request is one empty piece -- `fzn_split_plan` refuses a
	 * total of zero, so the length is nudged to 1 for the PLAN and the
	 * payload sent is still what the caller gave. */
	anew = sealing_under(caller, lasting, &key, &ckey);
	for (i = 0; i < plan.chunks; i++) {
		size_t off = 0, len = 0;

		if (fzn_split_at(&plan, i, &off, &len) != FZN_SPLIT_OK)
			return FZN_CALLER_ERR_SEAL;
		memset(&what, 0, sizeof(what));
		what.sender = caller->sender;
		what.capability = caller->capability.b;
		what.payload = payload_len ? payload + off : NULL;
		what.payload_len = payload_len ? len : 0u;
		what.expires_at = in_their_terms(caller, expires_at);
		what.msg = msg;
		what.index = i;
		what.chunks = plan.chunks;
		/* DERIVED FROM THE COUNT, never passed -- the same rule
		 * `fzn_node_seal_reply_chunk` follows, so a CHUNK frame
		 * claiming to be alone cannot be built from either side. */
		what.kind = (plan.chunks == 1u) ? FZN_KIND_UNIT : FZN_KIND_CHUNK;
		what.hops = caller->hops;
		if (fzn_seal_build(frame, sizeof(frame), &frame_len, &what,
		                   key, ckey, caller->hash,
		                   caller->rng, caller->aead) != FZN_SEAL_OK)
			return FZN_CALLER_ERR_SEAL;
		if (anew)
			sealed_under(caller, frame, frame_len);
		/* BY ANOTHER WAY where one is set, sec 1036. */
		if (caller->out ? !caller->out(caller->out_ctx, caller, msg, frame, frame_len)
		                : fzn_udp_send(caller->fd, &caller->node, frame, frame_len)
		                          != FZN_UDP_OK)
			return FZN_CALLER_ERR_SEND;
	}
	caller->sends++;
	/* ASKED AGAIN, so awaited again, sec 737. */
	(void)forgotten(caller, msg, 1);
	if (caller->sent)
		caller->sent(caller->traffic_ctx, caller, msg, payload, payload_len);
	return FZN_CALLER_OK;
}

static fzn_caller_err_t receive(fzn_caller_t *caller, int any, uint32_t *msg, uint8_t *reply,
                                size_t reply_cap, size_t *reply_len, unsigned timeout_ms);

fzn_caller_err_t fzn_caller_recv(fzn_caller_t *caller, uint32_t msg,
                                 uint8_t *reply, size_t reply_cap,
                                 size_t *reply_len, unsigned timeout_ms)
{
	fzn_caller_err_t err = receive(caller, 0, &msg, reply, reply_cap, reply_len, timeout_ms);

	/* GIVEN UP ON, ITS REPLY FORGOTTEN, sec 708: one piece lost, the rest
	 * held its slot for the table's whole hold, and the next reply from the
	 * same node found no room. */
	if (err == FZN_CALLER_ERR_TIMEOUT)
		fzn_caller_forget(caller, msg);
	return err;
}

fzn_caller_err_t fzn_caller_recv_for(fzn_caller_t *caller, uint32_t msg, uint8_t *reply,
                                     size_t reply_cap, size_t *reply_len, unsigned timeout_ms)
{
	return receive(caller, 0, &msg, reply, reply_cap, reply_len, timeout_ms);
}

/* Whether `msg` is among the messages given up on, and taken off when
 * `drop`. */
static int forgotten(fzn_caller_t *caller, uint32_t msg, int drop)
{
	unsigned i;

	for (i = 0; i < caller->forgotten_used; i++) {
		if (caller->forgotten[i] != msg)
			continue;
		/* TAKEN OFF by moving the last remembered into its place: the
		 * order is nothing but which goes next once the ring is full. */
		if (drop) {
			caller->forgotten[i] = caller->forgotten[--caller->forgotten_used];
			if (caller->forgotten_next > caller->forgotten_used)
				caller->forgotten_next = caller->forgotten_used;
		}
		return 1;
	}
	return 0;
}

/* `msg` SETTLED, sec 737 -- given up on or answered -- and remembered, so
 * a piece of it arriving after is dropped rather than taking a slot. */
static void settle(fzn_caller_t *caller, uint32_t msg)
{
	if (forgotten(caller, msg, 0))
		return;
	if (caller->forgotten_used < FZN_CALLER_FORGOTTEN) {
		caller->forgotten[caller->forgotten_used++] = msg;
	} else {
		caller->forgotten[caller->forgotten_next] = msg;
		caller->forgotten_next = (caller->forgotten_next + 1u) % FZN_CALLER_FORGOTTEN;
	}
}

void fzn_caller_forget(fzn_caller_t *caller, uint32_t msg)
{
	if (!caller)
		return;
	/* REMEMBERED FIRST, sec 737, whether or not anything of it is held:
	 * the piece that would take the slot is the one still to come. */
	settle(caller, msg);
	/* NOTHING OPENED UNDER THIS SESSION YET, nothing of it held. */
	if (caller->reasm && caller->answerer_known)
		(void)fzn_reasm_forget(caller->reasm, caller->answerer, msg);
}

int fzn_caller_holds_part(const fzn_caller_t *caller, uint32_t msg)
{
	fzn_reasm_range_t missing[1];
	size_t n = 0;

	return caller && caller->reasm && caller->answerer_known
	       && fzn_reasm_plan_want(caller->reasm, caller->answerer, msg, 1u, missing, 1u, &n)
	                  == FZN_REASM_OK
	       && n > 0u;
}

void fzn_caller_carry(fzn_caller_t *to, const fzn_caller_t *from)
{
	if (!to || !from || to == from)
		return;
	to->next_msg = from->next_msg;
	memcpy(to->forgotten, from->forgotten, sizeof(to->forgotten));
	to->forgotten_used = from->forgotten_used;
	to->forgotten_next = from->forgotten_next;
}

void fzn_caller_branch(fzn_caller_t *to, const fzn_caller_t *from, int fd, fzn_reasm_t *reasm)
{
	/* A QUARTER OF THE NUMBERS either side of `from`'s next: far more than
	 * any caller asks in a session's life, so neither runs into the other. */
	const uint32_t apart = 1u << 30;

	if (!to || !from || to == from)
		return;
	*to = *from;
	to->fd = fd;
	to->reasm = reasm;
	to->sends = to->heard = to->unopened = to->unasked = to->elsewhere = 0;
	to->pieces = to->refused = to->late = 0;
	memset(to->forgotten, 0, sizeof(to->forgotten));
	to->forgotten_used = to->forgotten_next = 0;
	to->next_msg = 0;
	start_numbering(to);
	if (to->next_msg && from->next_msg && (uint32_t)(to->next_msg - from->next_msg + apart) < 2u * apart)
		to->next_msg += 2u * apart;
	if (!to->next_msg)
		to->next_msg = from->next_msg + 2u * apart;
	if (!to->next_msg)
		to->next_msg = 1u;
}

fzn_caller_err_t fzn_caller_recv_any(fzn_caller_t *caller, uint32_t *msg, uint8_t *reply,
                                     size_t reply_cap, size_t *reply_len, unsigned timeout_ms)
{
	if (!msg)
		return FZN_CALLER_ERR_MALFORMED;
	return receive(caller, 1, msg, reply, reply_cap, reply_len, timeout_ms);
}

static fzn_caller_err_t receive(fzn_caller_t *caller, int any, uint32_t *msg, uint8_t *reply,
                                size_t reply_cap, size_t *reply_len, unsigned timeout_ms)
{
	/* THE WAIT IS A DEADLINE THAT ONLY PROGRESS MOVES, sec 726: a piece
	 * of the awaited reply gives it `timeout_ms` again, and nothing else
	 * does. The socket's own timeout restarted with every datagram, so a
	 * late answer to another question on the same socket, or anyone's
	 * packet to it, kept a caller waiting well past its timeout -- 5.1 s
	 * on a 3 s wait, measured, with a client unanswered meanwhile. */
	uint64_t until = 0;

	if (!caller || caller->fd < 0 || !caller->hash || !caller->aead ||
	    !caller->reasm || !reply || reply_cap == 0 || !reply_len)
		return FZN_CALLER_ERR_MALFORMED;
	if (timeout_ms)
		until = since_boot_ms() + timeout_ms;
	/* WAITED FOR AGAIN, so not given up on, sec 737. */
	if (!any)
		(void)forgotten(caller, *msg, 1);

	for (;;) {
		uint8_t in[FZN_UDP_DATAGRAM_MAX];
		size_t in_len = 0;
		fzn_udp_addr_t from;
		fzn_opened_t opened;
		fzn_partial_t *done = NULL;
		fzn_reasm_err_t rerr;
		const uint8_t *whole;
		size_t whole_len;
		int by_lasting;

		if (timeout_ms) {
			uint64_t now = since_boot_ms();

			if (now >= until)
				return FZN_CALLER_ERR_TIMEOUT;
			wait_at_most(caller->fd, until - now);
		}
		memset(&from, 0, sizeof(from));
		if (fzn_udp_recv(caller->fd, in, sizeof(in), &in_len, &from) !=
		    FZN_UDP_OK)
			return FZN_CALLER_ERR_TIMEOUT;
		caller->heard++;
		if (in_len && in[0] == FZN_AGE_MARK) {
			if (caller->noticed)
				caller->noticed(caller->noticed_ctx, in, in_len);
			continue;
		}
		/* SKIPPED, NOT FATAL. This socket can receive a late reply to an
		 * earlier question, a retransmission, or a stranger's datagram.
		 * Failing on the first would let anyone able to send a packet to
		 * this port turn every request into an error; the timeout is
		 * what bounds the wait instead. */
		if (open_any(caller, in, in_len, caller->send_key, caller->send_ckey, &opened, &by_lasting) != FZN_SEAL_OK) {
			/* THE RELAY ANSWERING FOR THE TARGET, sec 754: its refusal, one
			 * piece under its own session, is the answer awaited. Not
			 * named the answerer: nothing of it is held for reassembly. */
			if (caller->via_set
			    && open_any(caller, in, in_len, caller->via_key, caller->via_ckey, &opened, &by_lasting)
			               == FZN_SEAL_OK
			    && !(by_lasting && no_capability(opened.capability) && about_the_keys(caller, caller->via_key, &opened))
			    && opened.kind != FZN_KIND_NOP && no_capability(opened.capability)
			    && opened.msg == caller->via_msg && opened.chunks == 1u
			    && opened.index == 0u && opened.payload_len
			    && (any || caller->as_msg == *msg)) {
				/* NOT SETTLED: the target's own answer may still come, a
				 * relay that forwarded saying `ok` first. */
				caller->via_set = 0;
				if (opened.payload_len > reply_cap)
					return FZN_CALLER_ERR_REPLY_TOO_LONG;
				memcpy(reply, opened.payload, opened.payload_len);
				*reply_len = opened.payload_len;
				*msg = caller->as_msg;
				return FZN_CALLER_OK;
			}
			caller->unopened++;
			continue;
		}
		/* NO ANSWER AT ALL, sec 737: a hello (a NOP frame) or the peer's
		 * own request. The session key is one key both ways, so either
		 * opens here when it reaches this socket -- a peer that learned
		 * this caller's address from where it said hello sends both to it.
		 * An answer is sealed by `fzn_node_seal_reply_chunk` as data under
		 * no capability, and a request carries its caller's. Taken, a
		 * hello's empty payload was refused by reassembly and ended a
		 * blocking wait, and a request under the awaited number would
		 * have been its answer. Checked before `answerer` is set, which
		 * names whoever answers. */
		if (opened.kind == FZN_KIND_NOP || !no_capability(opened.capability)) {
			caller->unasked++;
			continue;
		}
		if (by_lasting && about_the_keys(caller, caller->send_key, &opened)) {
			caller->unasked++;
			continue;
		}
		/* ANOTHER QUESTION'S ANSWER: skipped by a caller waiting for one,
		 * taken by one waiting for any of its own (sec 494). */
		memcpy(caller->answerer, opened.sender, FZN_SENDER_LEN);
		caller->answerer_known = 1;
		caller->answered_from = from;
		if (!any && opened.msg != *msg) {
			caller->elsewhere++;
			continue;
		}
		/* A MESSAGE GIVEN UP ON, sec 737: its piece is dropped here, before
		 * it can take a slot that no ask is left to release. */
		if (forgotten(caller, opened.msg, 0)) {
			caller->late++;
			continue;
		}

		/* A REPLY OF ONE PIECE SKIPS THE TABLE, sec 742, as a request of
		 * one frame does at the node (`node/serve.c`, step 8). It went
		 * through reassembly once, so the two paths could not differ --
		 * and a round target's table has one slot, so while another
		 * message's reply was short a piece, this one was refused at
		 * the sender's quota, every resend of it alike. Measured at 20
		 * per cent loss: a 26-byte answer refused twice behind a 2-piece
		 * one that had lost a piece, and the peer passed over for the
		 * round. An empty one still goes to the table, which refuses it. */
		if (opened.chunks == 1u && opened.index == 0u && opened.payload_len) {
			whole = opened.payload;
			whole_len = opened.payload_len;
			caller->pieces++;
			goto answered;
		}
		/* THE TIME, NOT 0, sec 737, in seconds as frames' expiries are.
		 * With 0 nothing in the table ever expired, so a partial left by a
		 * piece that came after its ask was forgotten held its sender's
		 * slot for good, and a one-slot table refused that peer's every
		 * reply after it.
		 *
		 * THIS NODE'S CLOCK, NOT THE ANSWERER'S, and the frame's expiry
		 * moved into it instead. A table can be shared by callers whose
		 * peers' clocks differ -- the contact hosts' table, the fetch
		 * links' -- and its sweep and its deadlines take one `now`, so in
		 * each caller's own peer's terms one that is 60 s ahead released
		 * another's partials (review, 2026-10-28). */
		rerr = fzn_reasm_accept(caller->reasm, opened.sender, opened.msg, opened.index,
		                        opened.chunks, opened.payload, opened.payload_len,
		                        in_our_terms(caller, opened.expires_at), wall_s(), &done);
		if (rerr != FZN_REASM_OK) {
			caller->refused++;
			caller->refused_err = (int)rerr;
			caller->refused_msg = opened.msg;
			caller->refused_index = opened.index;
			caller->refused_chunks = opened.chunks;
			caller->refused_len = opened.payload_len;
			return FZN_CALLER_ERR_REASSEMBLY;
		}
		caller->pieces++;
		if (!done) {
			/* PROGRESS: a piece of the awaited reply, so the rest is
			 * waited for as long again. */
			if (timeout_ms)
				until = since_boot_ms() + timeout_ms;
			continue;
		}

		whole = done->buf;
		whole_len = done->bytes;
	answered:
		if (whole_len > reply_cap) {
			/* A prefix of a reply is a different reply. The slot is
			 * released either way, or a refused answer would hold it
			 * until the table expired it. */
			if (done)
				fzn_reasm_release(done);
			return FZN_CALLER_ERR_REPLY_TOO_LONG;
		}
		memcpy(reply, whole, whole_len);
		*reply_len = whole_len;
		*msg = opened.msg;
		if (done)
			fzn_reasm_release(done);
		/* ANSWERED, SO SETTLED, sec 737: a resend's kept reply sends every
		 * piece again, and one arriving after the answer would start a
		 * partial nothing finishes or forgets, holding a one-slot table's
		 * slot for its whole hold. */
		settle(caller, opened.msg);
		if (caller->answered)
			caller->answered(caller->traffic_ctx, caller, *msg, *reply_len);
		return FZN_CALLER_OK;
	}
}

fzn_caller_err_t fzn_caller_ask(fzn_caller_t *caller, const uint8_t *payload,
                                size_t payload_len, uint64_t expires_at,
                                uint8_t *reply, size_t reply_cap,
                                size_t *reply_len, unsigned timeout_ms)
{
	uint32_t msg = 0;
	fzn_caller_err_t err;

	uint64_t until;
	unsigned resends = 0;

	/* A CALL RATHER THAN A COPY, so the two cannot come to disagree about
	 * what a request looks like or which replies belong to it. */
	err = fzn_caller_send(caller, payload, payload_len, expires_at, &msg);
	if (err != FZN_CALLER_OK || !timeout_ms)
		return err != FZN_CALLER_OK ? err
		                            : fzn_caller_recv(caller, msg, reply, reply_cap, reply_len,
		                                              timeout_ms);
	/* RESENT WITHIN THE WAIT, sec 737, the holder's choice: a slice with
	 * no piece of the reply sends the request again, the same message
	 * under a fresh nonce, a few times before the deadline. One lost
	 * datagram passed a peer over for its whole round before (sec 736).
	 * A node keeping its replies answers a resend without running it
	 * again (`node/replies.h`). */
	until = since_boot_ms() + timeout_ms;
	for (;;) {
		uint64_t now = since_boot_ms(), left = now < until ? until - now : 0u;
		unsigned slice;

		if (!left)
			break;
		slice = resends < FZN_CALLER_RESENDS && left > FZN_CALLER_RESEND_MS
		                ? FZN_CALLER_RESEND_MS
		                : (unsigned)left;
		err = receive(caller, 0, &msg, reply, reply_cap, reply_len, slice);
		if (err != FZN_CALLER_ERR_TIMEOUT)
			return err;
		if (resends >= FZN_CALLER_RESENDS || since_boot_ms() >= until)
			break;
		err = send_as(caller, payload, payload_len, expires_at, msg);
		if (err != FZN_CALLER_OK)
			return err;
		resends++;
	}
	/* GIVEN UP ON, ITS REPLY FORGOTTEN, as `fzn_caller_recv` does. */
	fzn_caller_forget(caller, msg);
	return FZN_CALLER_ERR_TIMEOUT;
}

static fzn_caller_err_t seal_one(fzn_caller_t *caller, const uint8_t *payload,
                                 size_t payload_len, uint64_t expires_at, int given,
                                 uint32_t *msg, uint8_t *out, size_t cap, size_t *out_len);

fzn_caller_err_t fzn_caller_seal(fzn_caller_t *caller, const uint8_t *payload, size_t payload_len,
                                 uint64_t expires_at, uint32_t *msg, uint8_t *out, size_t cap,
                                 size_t *out_len)
{
	return seal_one(caller, payload, payload_len, expires_at, 0, msg, out, cap, out_len);
}

fzn_caller_err_t fzn_caller_seal_as(fzn_caller_t *caller, const uint8_t *payload,
                                    size_t payload_len, uint64_t expires_at, uint32_t msg,
                                    uint8_t *out, size_t cap, size_t *out_len)
{
	fzn_caller_err_t err = seal_one(caller, payload, payload_len, expires_at, 1, &msg, out, cap,
	                                out_len);

	/* SEALED AGAIN, so awaited again, as a resend is (sec 737). */
	if (err == FZN_CALLER_OK)
		(void)forgotten(caller, msg, 1);
	return err;
}

/* One request sealed, under the next message or -- `given` -- `*msg`. */
static fzn_caller_err_t seal_one(fzn_caller_t *caller, const uint8_t *payload,
                                 size_t payload_len, uint64_t expires_at, int given,
                                 uint32_t *msg, uint8_t *out, size_t cap, size_t *out_len)
{
	const int lasting = under_the_lasting(payload, payload_len);
	const uint8_t *key, *ckey;
	fzn_send_t what;
	int anew;

	if (!caller || !caller->hash || !caller->aead || !caller->rng || !msg || !out || !out_len
	    || (!payload && payload_len))
		return FZN_CALLER_ERR_MALFORMED;
	FZN_FAULT_DAMAGE(payload, payload_len);
	/* THE WRAP, as `fzn_caller_send` puts it round, sec 465. */
	if (caller->wrap && payload_len) {
		static uint8_t wrapped[1u << 17];
		size_t n = caller->wrap(caller->wrap_ctx, caller, payload, payload_len, wrapped,
		                        sizeof(wrapped));

		if (n > sizeof(wrapped))
			return FZN_CALLER_ERR_MALFORMED;
		if (n) {
			payload = wrapped;
			payload_len = n;
		}
	}
	if (payload_len > (size_t)FZN_SPLIT_MAX_PAYLOAD)
		return FZN_CALLER_ERR_REQUEST_TOO_LONG;
	start_numbering(caller);
	if (!given)
		*msg = caller->next_msg++;
	memset(&what, 0, sizeof(what));
	what.sender = caller->sender;
	what.capability = caller->capability.b;
	what.payload = payload_len ? payload : NULL;
	what.payload_len = payload_len;
	what.expires_at = in_their_terms(caller, expires_at);
	what.msg = *msg;
	what.index = 0;
	what.chunks = 1;
	what.kind = FZN_KIND_UNIT;
	what.hops = caller->hops;
	anew = sealing_under(caller, lasting, &key, &ckey);
	if (fzn_seal_build(out, cap, out_len, &what, key, ckey, caller->hash, caller->rng, caller->aead) != FZN_SEAL_OK)
		return FZN_CALLER_ERR_SEAL;
	if (anew)
		sealed_under(caller, out, *out_len);
	if (caller->sent)
		caller->sent(caller->traffic_ctx, caller, *msg, payload, payload_len);
	return FZN_CALLER_OK;
}

uint32_t fzn_caller_number(fzn_caller_t *caller)
{
	if (!caller)
		return 0;
	start_numbering(caller);
	return caller->next_msg++;
}

/* UNDER THE LASTING KEY, sec 2245, as it says nothing but where its sender is: one that a host
 * started again could not open would leave it not knowing that. */
static fzn_caller_err_t hello_send(fzn_caller_t *caller, int fd, uint64_t expires_at, const uint8_t *asked, size_t len)
{
	uint8_t frame[FZN_UDP_DATAGRAM_MAX];
	size_t frame_len = 0;
	fzn_send_t what;

	if (!caller || fd < 0 || !caller->hash || !caller->aead || !caller->rng)
		return FZN_CALLER_ERR_MALFORMED;
	memset(&what, 0, sizeof(what));
	what.sender = caller->sender;
	what.capability = caller->capability.b;
	what.expires_at = in_their_terms(caller, expires_at);
	start_numbering(caller);
	what.msg = caller->next_msg++;
	what.chunks = 1;
	what.kind = FZN_KIND_NOP;
	what.payload = asked;
	what.payload_len = (uint16_t)len;
	what.hops = 0;
	if (fzn_seal_build(frame, sizeof(frame), &frame_len, &what, caller->send_key,
	                   caller->send_ckey, caller->hash, caller->rng, caller->aead)
	    != FZN_SEAL_OK)
		return FZN_CALLER_ERR_SEAL;
	return fzn_udp_send(fd, &caller->node, frame, frame_len) == FZN_UDP_OK
	               ? FZN_CALLER_OK
	               : FZN_CALLER_ERR_SEND;
}

fzn_caller_err_t fzn_caller_hello(fzn_caller_t *caller, int fd, uint64_t expires_at)
{
	return hello_send(caller, fd, expires_at, NULL, 0u);
}

fzn_caller_err_t fzn_caller_hello_asked(fzn_caller_t *caller, int fd, uint64_t expires_at, const uint8_t asked[8])
{
	return asked ? hello_send(caller, fd, expires_at, asked, 8u) : FZN_CALLER_ERR_MALFORMED;
}
