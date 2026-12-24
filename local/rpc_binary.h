/*
 * One request in binary on the local leg, the typed client's half of fuzznet
 * sec 1152 (the holder's sec 1101 A, its pilot named objects): a message as
 * between hosts, framed by two bytes of length (sec 1113), sent on its own
 * connection; each answer message handed on as it comes, until the node
 * closes. The calls that speak it fall back to the text verbs where the node
 * cannot: one from before the category answers any binary request but a
 * media channel's with a STATUS malformed, and a client whose `answer` hook
 * speaks text alone (a test's scripted node) has no binary path at all.
 */
#ifndef FZN_LOCAL_RPC_BINARY_H
#define FZN_LOCAL_RPC_BINARY_H

#include <stddef.h>
#include <stdint.h>

#include "rpc.h"
#include "client.h"

/* Each answer message, whole, in the order the node wrote them. */
typedef void (*fzn_rpc_binary_each_t)(void *ctx, const uint8_t *msg, size_t len);

/* FZN_RPC_OK once the node answered and closed, each message handed to
 * `each`; *text 1 instead when this node or this client speaks text alone
 * for it, the call to be made by its verb. Otherwise the failure, said in
 * c->error. */
int fzn_rpc_binary(fzn_rpc_t *c, const uint8_t *msg, size_t len, fzn_rpc_binary_each_t each,
                   void *ctx, int *text);

/* THE WORDS FOR A CONNECT THAT FAILED, naming the socket asked, as the line
 * path words them (sec 1426): "the node at SOCKET is not running -- nothing
 * answers there", or why else not. */
void fzn_rpc_connect_words(const fzn_rpc_t *c, fzn_client_err_t err, char *out, size_t cap);

/* ONE ENTRY into `c->log`, where it has one; and the failure just noted in `c`,
 * as rpc.h says of it. FZN_RPC_LOG_OFF compiles every one out; without it they
 * are in, as they need nothing but the caller's callback. They were under
 * FZN_FLOG_ON, which says that flog is here and which a consumer building from
 * `make manifest` has no reason to define: it set a log and heard nothing
 * (fuzzypickles, inbox 20261215T1136Z). */
#ifndef FZN_RPC_LOG_OFF
void fzn_rpc_log(const fzn_rpc_t *c, fzn_entry_level_t level, const char *fmt, ...)
#if defined(__GNUC__)
        __attribute__((format(printf, 3, 4)))
#endif
        ;
void fzn_rpc_log_failure(const fzn_rpc_t *c);

/* WHETHER `fd` HAS SOMETHING TO READ within `ms`: 1, or 0 for a wait run out or a fault. A
 * signal to the client goes on waiting with what is left of `ms`. */
int fzn_rpc_poll_in(int fd, int ms);
#define FZN_RPC_LOG(...) fzn_rpc_log(__VA_ARGS__)
#define FZN_RPC_LOG_FAILURE(c) fzn_rpc_log_failure(c)
#else
#define FZN_RPC_LOG(...) ((void)0)
#define FZN_RPC_LOG_FAILURE(c) ((void)0)
#endif

#endif /* FZN_LOCAL_RPC_BINARY_H */
