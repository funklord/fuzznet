/* The local access methods over the AF_UNIX listener: serve one accepted
 * connection. The kernel has already authenticated the peer -- its uid and
 * groups are on the descriptor -- so this determines SAME_USER or LOCAL from
 * `node.h`, reads one request line through `local/line.h`, authorises, and
 * writes a one-line status. The daemon (fuzznetd) accepts and calls this;
 * the sealed remote method is node/remote.h.
 *
 * The request line is READ, SPLIT INTO A VERB AND AN ARGUMENT, and handed on
 * as a `fzn_request_t`. The verbs are fuzznet's -- `local/vocabulary.h` --
 * because everything required to use fuzznet is part of fuzznet, and three
 * consumers that each invented `get` would spell it three ways. What the
 * ARGUMENT means is still the consumer's: the node does not tokenise past
 * the first space.
 *
 * An earlier version of this comment said the line was never parsed because
 * verbs were "sec 5's line and stay outside this library". Sec 5's own
 * opening records that claim as overturned on 2026-08-26 and warns against
 * quoting it as current; sec 298 names `local/vocabulary.c` as where the
 * reversal lands. sec 361.
 *
 * With no handler the node answers with its own status.
 */

#ifndef FZN_NODE_LOCAL_H
#define FZN_NODE_LOCAL_H

#include <stddef.h>

#include "node.h"
#include "../local/peer.h"
#include "../local/vocabulary.h"

/* Build the one-line status response for a decided caller into out[cap],
 * newline included. Returns the length written, or 0 if it would not fit.
 * Pure: no descriptor, so it is tested directly.
 *
 * NUL-TERMINATED AS WELL AS LENGTH-RETURNING, so `out` is usable as a C
 * string -- which it has been since this was a `snprintf` and which callers
 * rely on. One byte of `cap` is reserved for it, so the longest LINE this
 * writes is `cap - 1`. The line itself speaks `local/vocabulary.h`'s reply
 * vocabulary: `ok` with the detail after it, or a bare `denied`. */
size_t fzn_node_status_line(fzn_authz_verdict_t verdict, fzn_origin_t origin,
                            char *out, size_t cap);

/* The largest reply a local handler may write: the reply grammar's own bound
 * AND ITS TERMINATOR, because a local reply IS a line of that grammar and the
 * handler writes the newline. FZN_REPLY_MAX excludes the terminator, so a
 * buffer of exactly FZN_REPLY_MAX could never hold a longest reply -- which
 * was true of the old 512 and 512 as well, and was found by an assertion in
 * `node/admin.c` rather than by a reply. It was 512 to match the remote
 * seam's FZN_NODE_REPLY_MAX, which sec 362 has since made caller-sized, so the
 * match it was keeping had already gone. sec 378. */
#define FZN_NODE_LOCAL_REPLY_MAX (FZN_REPLY_MAX + 1u)

/* A consumer's local handler -- the seam sec 5 has always pointed at.
 *
 * WHY IT EXISTS. `node/serve.h` gave the REMOTE access method `on_remote`,
 * "where a consumer's handler -- its verbs -- plugs in", and the local method
 * had no equivalent. It read a request line, bounded it, framed it and threw
 * it away: the body carried a literal `(void)line;`. So the one access method
 * whose peer the KERNEL has already named was the one with nowhere to put a
 * verb, and a consumer wanting `local/vocabulary.h`'s gid-to-verb bound --
 * raidcfgd's requirement, and the reason that module exists at all -- could
 * not reach it from the node.
 *
 * WHAT IT HANDS OVER. `request->parsed` is the verb as one of fuzznet's, or
 * FZN_VERB_NONE for one it does not offer -- which is a consumer's own verb
 * rather than an error, and sec 298 sanctions exactly that until fuzznet
 * gains it. `request->verb` is the text as it arrived, which is what
 * `fzn_vocabulary_admit` bounds, and `request->arg` is the rest of the line
 * untouched.
 *
 * `verdict` and `origin` are what the node decided, so a handler refusing on
 * its own account need not re-derive them, and `peer` is the kernel's
 * credentials -- which is precisely what a vocabulary check needs.
 *
 * Return the bytes written into `reply`, or 0 to let the node answer with its
 * status line. A handler claiming more than `reply_cap` is treated as having
 * written nothing, on `fzn_node_status_line`'s principle: a reply that does
 * not fit is not truncated into a different reply.
 *
 * NOT CALLED ON A DENIAL, and that diverges from `on_remote` on purpose. The
 * remote loop calls its handler for any result that is not DROPPED, a denied
 * one included, and seals whatever comes back. Here a denial is the node's
 * whole answer; letting a handler write to a caller the node has just refused
 * would let a seam widen the decision it was given to observe. The cost is
 * that a handler cannot log its own denials, which is the cheaper of the two
 * -- the other direction costs a denial its meaning. */
typedef size_t (*fzn_node_local_handler_t)(void *ctx,
                                           fzn_authz_verdict_t verdict,
                                           fzn_origin_t origin,
                                           const fzn_peer_t *peer,
                                           const fzn_request_t *request,
                                           char *reply, size_t reply_cap);

/* Serve one accepted local connection. `peer` is the credentials
 * fzn_socket_accept returned with `fd`. Reads one request line (under a
 * receive timeout so an idle client cannot wedge the caller), authorises the
 * peer's origin, hands the line to `on_local` when there is one and the
 * caller was not denied, and writes the reply -- the handler's if it wrote
 * one, the node's status line otherwise. `on_local` may be NULL, with `ctx`
 * then unused. OK and DENIED both wrote a response. */
fzn_node_serve_err_t fzn_node_serve_local(const fzn_node_config_t *config,
                                          int fd, const fzn_peer_t *peer,
                                          fzn_node_local_handler_t on_local,
                                          void *ctx);

/* THE SAME, AND A SUBSCRIPTION, sec 609. Given `subscribed`, a `get events`
 * from this node's own user (FZN_ORIGIN_SAME_USER, not denied) is answered
 * `ok events` by the node itself -- no handler sees it -- and `*subscribed`
 * set: the caller then keeps `fd` as an events subscriber
 * (`node/events.h`) rather than closing it. Events tell what changed, so
 * nobody else is told. NULL serves as `fzn_node_serve_local` does, which
 * hands `get events` to the handler like any request. */
fzn_node_serve_err_t fzn_node_serve_local_kept(const fzn_node_config_t *config, int fd,
                                               const fzn_peer_t *peer,
                                               fzn_node_local_handler_t on_local,
                                               void *ctx, int *subscribed);

/* THE SAME, AND A CALLER IT WOULD DENY JUDGED BY `on_denied`, sec 852: a
 * local caller this node's policy refuses -- another user, not of its
 * group -- is handed, with its credentials and FZN_ORIGIN_NONE, to
 * `on_denied` alone: never to `on_local`, and never subscribed. Its reply
 * is the answer; 0, or a reply that is not one line of the reply
 * vocabulary, answers the denial as before. NULL serves as `..._kept`.
 * fuzznetd's judge is the node's own user's grants (`node/permit.h`), so a
 * root daemon's GUI and operators reach the subjects granted them and
 * nothing else. */
/* THE SAME, AND `get events` TAKEN FROM ONE `hears` LETS, sec 899, who is no user
 * of this node: `*subscribed` 1 with `*held` 1. */
typedef int (*fzn_node_local_hears_t)(void *ctx, const fzn_peer_t *peer);
fzn_node_serve_err_t fzn_node_serve_local_held(const fzn_node_config_t *config, int fd,
                                               const fzn_peer_t *peer,
                                               fzn_node_local_handler_t on_local, void *ctx,
                                               int *subscribed,
                                               fzn_node_local_handler_t on_denied,
                                               void *denied_ctx, fzn_node_local_hears_t hears,
                                               void *hears_ctx, int *held);

/* THE SAME, AND THE LINE TAKEN, sec 2020: where the handler has set `*taken`
 * by the time it returns, nothing is written and the caller leaves `fd` open,
 * the handler's to answer and close later. NULL takes none. */
fzn_node_serve_err_t fzn_node_serve_local_taken(const fzn_node_config_t *config, int fd,
                                                const fzn_peer_t *peer,
                                                fzn_node_local_handler_t on_local, void *ctx,
                                                int *subscribed,
                                                fzn_node_local_handler_t on_denied,
                                                void *denied_ctx, fzn_node_local_hears_t hears,
                                                void *hears_ctx, int *held, int *taken);

fzn_node_serve_err_t fzn_node_serve_local_judged(const fzn_node_config_t *config, int fd,
                                                 const fzn_peer_t *peer,
                                                 fzn_node_local_handler_t on_local, void *ctx,
                                                 int *subscribed,
                                                 fzn_node_local_handler_t on_denied,
                                                 void *denied_ctx);

#endif
