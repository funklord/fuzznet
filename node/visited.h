/*
 * WHERE SOMEBODY HERE HAS LOGGED IN, sec 1845. A machine's code is 130 letters
 * nobody remembers, and whoever looks after somebody else's machine goes there
 * again: so each one that let them in is kept, with its code, who they are there
 * and what they call it, and the next time takes the password alone. THE
 * PASSWORD IS NEVER KEPT. Each local user has their own list, and sees no other.
 *
 *     list visited [FROM]         ->  ok FROM SHOWN MORE, then
 *                                     HOST,PRINCIPAL,WHERE:PORT,AT,NAME
 *     set visited HOST [NAME]     ->  ok     what they call it; none, its address
 *     remove visited HOST|all     ->  ok N   forgotten
 *
 * AT is when it last let them in, in seconds since 1970. PRINCIPAL and NAME are
 * escaped (`local/escape.h`), and NAME is `-` for none.
 */
#ifndef FZN_NODE_VISITED_H
#define FZN_NODE_VISITED_H

#include <stddef.h>
#include <stdint.h>

#include "../local/vocabulary.h"
#include "../persist/persist.h"
#include "../session/commitment.h"
#include "visit.h"

#define FZN_VISITED_NAME_MAX 64u

/* LET IN at `code`'s machine as `principal`: kept, over what was there, its name
 * the same. 1 when it is. */
int fzn_node_visited_keep(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, uint32_t uid,
                          const fzn_visit_code_t *code, const char *principal, uint64_t now_s);

/* THE CODE of a machine `uid` was let in at, and as whom into `principal`, which may
 * be NULL: 1 with them, 0 for one not known. */
int fzn_node_visited_find(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, uint32_t uid,
                          const uint8_t host[FZN_PUBKEY_LEN], fzn_visit_code_t *code,
                          char principal[FZN_AUTH_PRINCIPAL_MAX + 1u]);

/* The answer to `request`, one of the above and allowed, for `uid`; 0 for any
 * other. */
size_t fzn_node_visited_local(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash, uint32_t uid,
                              const fzn_request_t *request, char *reply, size_t cap);

#endif /* FZN_NODE_VISITED_H */
