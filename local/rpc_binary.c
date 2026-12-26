/* One request in binary on the local leg: local/rpc_binary.h, sec 1152. */
#define _POSIX_C_SOURCE 200809L /* clock_gettime */
#include "rpc_binary.h"

#include "client.h"
#include "rpc_err.h"
#include "per_thread.h"
#include "vocabulary.h"
#include "../wire/status.h"

#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* HOW LONG A NODE MAY TAKE to answer each message, as the text leg waits: 10 s. It was
 * 5 s, and a page of 256 notes taking 1.6 s on a loaded machine ended an import
 * (fuzzypickles, 2026-12-24). */
#define BINARY_WAIT_MS 10000

int fzn_rpc_poll_in(int fd, int ms)
{
	struct timespec t0, t1;
	int left = ms;

	(void)clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		struct pollfd p = { fd, POLLIN, 0 };
		int r = poll(&p, 1, left);
		long gone;

		if (r > 0)
			return 1;
		if (r == 0 || errno != EINTR)
			return 0;
		/* A SIGNAL to the client -- a terminal resized -- is no silence of the node's: the
		 * wait goes on with what is left of it (fuzzypickles, 2026-12-24: an import stopped
		 * after 256 of 1500 notes, the node having done what was asked). */
		(void)clock_gettime(CLOCK_MONOTONIC, &t1);
		gone = (long)(t1.tv_sec - t0.tv_sec) * 1000L + (long)(t1.tv_nsec - t0.tv_nsec) / 1000000L;
		if (gone >= ms)
			return 0;
		left = ms - (int)gone;
	}
}

void fzn_rpc_connect_words(const fzn_rpc_t *c, fzn_client_err_t err, char *out, size_t cap)
{
	/* NAMING THE SOCKET ASKED, as the line path does (sec 364, 1426): the
	 * half a person needs when the client asked the wrong place. */
	const char *what = err == FZN_CLIENT_ERR_CONNECT ? "is not running -- nothing answers there"
	                   : err == FZN_CLIENT_ERR_PATH  ? "is not at a usable socket path"
	                                                 : fzn_client_err_str(err);

	(void)snprintf(out, cap, "the node at %s %s", c ? c->node_socket : "", what);
}

#ifndef FZN_RPC_LOG_OFF
void fzn_rpc_log(const fzn_rpc_t *c, fzn_entry_level_t level, const char *fmt, ...)
{
	char text[sizeof(c->error) + 256u];
	va_list ap;

	if (!c || !c->log)
		return;
	va_start(ap, fmt);
	(void)vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	c->log(c->log_ctx, level, "local/rpc", text);
}

void fzn_rpc_log_failure(const fzn_rpc_t *c)
{
	const char *where = c->node_socket[0] ? c->node_socket : "a node reached by this program";
	const int silent = !c->answered
	                   && (c->error_code == FZN_RPC_ERR_SEND_FAILED || c->error_code == FZN_RPC_ERR_NO_PEER_TRANSPORT
	                       || c->error_code == FZN_RPC_ERR_TIMEOUT);

	if (!c->asked[0])
		fzn_rpc_log(c, FZN_ENTRY_WARNING, "a request to %s was not sent: %s (%d)", where, c->error, c->error_code);
	else if (silent)
		fzn_rpc_log(c, FZN_ENTRY_ERROR, "`%s` got no answer from %s: %s (%d)", c->asked, where, c->error, c->error_code);
	else if (c->unreadable || c->error_code == FZN_RPC_ERR_MALFORMED)
		fzn_rpc_log(c, FZN_ENTRY_WARNING, "`%s` went wrong at %s: %s (%d, %s)", c->asked, where, c->error,
		            c->error_code, c->answered ? "answered" : "not answered");
	else
		fzn_rpc_log(c, FZN_ENTRY_NOTE, "`%s` was refused by %s: %s (%d)", c->asked, where, c->error, c->error_code);
}
#endif

static int binary_fail(fzn_rpc_t *c, int code, const char *text)
{
	c->error_code = code;
	snprintf(c->error, sizeof(c->error), "%s", text);
	FZN_RPC_LOG_FAILURE(c);
	return code;
}

/* The framed messages in `buf`, each handed on; 0 when one is cut short. A
 * STATUS malformed as the FIRST answer is a node that does not read this
 * request -- one from before its category -- and asks for text. */
static int hand_on(fzn_rpc_t *c, const uint8_t *buf, size_t len, fzn_rpc_binary_each_t each,
                   void *ctx, int *text, int *first)
{
	size_t at = 0;

	while (at < len) {
		size_t n;
		fzn_status_t code;
		const uint8_t *why = NULL;
		size_t why_len = 0;

		if (len - at < 2u || (n = ((size_t)buf[at] << 8) | buf[at + 1u]) == 0 || len - at - 2u < n)
			return 0;
		if (*first && fzn_status_read(buf + at + 2u, n, &code, &why, &why_len)
		    && code == FZN_STATUS_MALFORMED) {
			*text = 1;
			return 1;
		}
		*first = 0;
		c->answered = 1;
		FZN_RPC_LOG(c, FZN_ENTRY_TRACE, "`%s` is answered a message of %zu bytes", c->asked, n);
		each(ctx, buf + at + 2u, n);
		at += 2u + n;
	}
	return 1;
}

int fzn_rpc_binary(fzn_rpc_t *c, const uint8_t *msg, size_t len, fzn_rpc_binary_each_t each,
                   void *ctx, int *text)
{
	static FZN_PER_THREAD uint8_t buf[2u * FZN_LOCAL_BINARY_MAX + 4u];
	uint8_t head[2];
	struct iovec io[2];
	struct msghdr m;
	size_t have = 0;
	int fd = -1, first = 1;
	ssize_t n;

	if (!c || !text || !each)
		return FZN_RPC_ERR_MALFORMED;
	*text = 0;
	c->error[0] = '\0';
	c->error_code = 0;
	c->answered = 0;
	c->unreadable = 0;
	c->asked[0] = '\0';
	/* WHAT IT IS ABOUT, by its category and act: two bytes, no argument. */
	if (msg && len)
		(void)snprintf(c->asked, sizeof(c->asked), "binary %02x %02x", msg[0], len > 1u ? msg[1] : 0u);
	if (!msg || !len || len > FZN_LOCAL_BINARY_MAX)
		return binary_fail(c, FZN_RPC_ERR_MALFORMED, "a binary request out of size");
	/* A SCRIPTED NODE: binary where it speaks binary, text where it does not. */
	if (c->binary_answer || c->answer) {
		size_t got = 0;
		int rc;

		if (!c->binary_answer) {
			*text = 1;
			return FZN_RPC_OK;
		}
		rc = c->binary_answer(c->binary_ctx, msg, len, buf, sizeof(buf), &got);
		if (rc != FZN_RPC_OK)
			return binary_fail(c, rc, "the node did not answer");
		return hand_on(c, buf, got, each, ctx, text, &first)
		               ? FZN_RPC_OK
		               : binary_fail(c, FZN_RPC_ERR_MALFORMED, "the node's answer was cut short");
	}
	if (!c->node_socket[0])
		return binary_fail(c, FZN_RPC_ERR_NO_PEER_TRANSPORT, "no node is set for this client");
	{
		const fzn_client_err_t err = fzn_client_connect(c->node_socket, &fd);

		if (err != FZN_CLIENT_OK) {
			char words[sizeof(c->error)];

			fzn_rpc_connect_words(c, err, words, sizeof(words));
			return binary_fail(c, FZN_RPC_ERR_SEND_FAILED, words);
		}
	}
	FZN_RPC_LOG(c, FZN_ENTRY_DEBUG, "`%s` asked of %s in %zu bytes", c->asked, c->node_socket, len);
	head[0] = (uint8_t)(len >> 8);
	head[1] = (uint8_t)len;
	io[0].iov_base = head;
	io[0].iov_len = 2u;
	io[1].iov_base = (void *)(uintptr_t)msg;
	io[1].iov_len = len;
	memset(&m, 0, sizeof(m));
	m.msg_iov = io;
	m.msg_iovlen = 2;
	do
		n = sendmsg(fd, &m, MSG_NOSIGNAL);
	while (n < 0 && errno == EINTR);
	if (n != (ssize_t)(2u + len)) {
		(void)close(fd);
		return binary_fail(c, FZN_RPC_ERR_SEND_FAILED, "the node did not take the request");
	}
	/* EVERY ANSWER, handed on as each is whole, until the node closes. */
	for (;;) {
		size_t used = 0;

		if (!fzn_rpc_poll_in(fd, c->wait_ms ? (int)c->wait_ms : BINARY_WAIT_MS)) {
			char words[sizeof(c->error)];

			(void)close(fd);
			/* SILENCE AFTER THE REQUEST WENT, sec 2027: no refusal, since the
			 * node may be doing it -- a send asked again by its id is done once. */
			(void)snprintf(words, sizeof(words), "the node at %s is there and did not answer in time",
			               c->node_socket);
			return binary_fail(c, FZN_RPC_ERR_TIMEOUT, words);
		}
		n = recv(fd, buf + have, sizeof(buf) - have, 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0) {
			(void)close(fd);
			return binary_fail(c, FZN_RPC_ERR_SEND_FAILED, "the node's answer was lost");
		}
		if (n == 0)
			break;
		have += (size_t)n;
		/* THE WHOLE MESSAGES SO FAR handed on, a part kept for the next read. */
		while (have - used >= 2u) {
			size_t one = ((size_t)buf[used] << 8) | buf[used + 1u];

			if (!one || one > FZN_LOCAL_BINARY_MAX) {
				(void)close(fd);
				return binary_fail(c, FZN_RPC_ERR_MALFORMED, "the node's answer did not parse");
			}
			if (have - used - 2u < one)
				break;
			if (!hand_on(c, buf + used, 2u + one, each, ctx, text, &first) || *text) {
				(void)close(fd);
				return FZN_RPC_OK;
			}
			used += 2u + one;
		}
		memmove(buf, buf + used, have - used);
		have -= used;
	}
	(void)close(fd);
	if (have)
		return binary_fail(c, FZN_RPC_ERR_MALFORMED, "the node's answer was cut short");
	if (first)
		return binary_fail(c, FZN_RPC_ERR_SEND_FAILED, "the node closed without an answer");
	return FZN_RPC_OK;
}
