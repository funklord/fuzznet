/*
 * WHAT A PERSON TYPED AND HAS NOT SENT, sec 1760. A line begun to one contact
 * is there again when that conversation is opened again: after another one, a
 * closed window, or Android ending the app behind their back. Kept by this
 * host for its own screens, and told to no other.
 *
 *     set draft PLACE TEXT        ->  ok             replacing what was there
 *     add draft PLACE FROM TEXT   ->  ok             more of it, FROM bytes in
 *     get draft PLACE [FROM]      ->  ok AT LEN FROM TEXT | ok none
 *     remove draft PLACE          ->  ok             there or not
 *     list draft [FROM]           ->  ok TOTAL FROM PLACE,AT,LEN ...
 *
 * PLACE is the client's own name for where it was typed, as `chat/ada`: at most
 * FZN_DRAFT_PLACE_MAX bytes. It and TEXT are escaped (`local/escape.h`). A
 * request and a reply each hold a piece, so a long text is set and then added
 * to, and got a piece at a time. `add draft` is refused where FROM is not what
 * is held: a piece sent twice is not put in twice. AT is when it was last
 * changed, in seconds. The node's own user's alone.
 */
#ifndef FZN_NODE_DRAFTS_H
#define FZN_NODE_DRAFTS_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/authz.h"
#include "../local/vocabulary.h"
#include "../persist/persist.h"
#include "../session/commitment.h"

#define FZN_DRAFT_PLACE_MAX 128u
/* Every letter a line's field holds, at four bytes each. */
#define FZN_DRAFT_TEXT_MAX 131072u

/* The answer to `request` if it is one of the above, its length; 0 for any
 * other. `*changed` is set when what is kept moved. */
size_t fzn_node_drafts_local(const fzn_persist_ops_t *store, const fzn_hash_ops_t *hash,
                             fzn_origin_t origin, const fzn_request_t *request, uint64_t now_us,
                             char *reply, size_t cap, int *changed);

#endif /* FZN_NODE_DRAFTS_H */
