/* A spare put away: a key that is in charge of the estate and that no device keeps, as the
 * line of text somebody writes down. project.md sec 1870.
 *
 * WHAT THE TEXT SAYS: `FZS1:` and base32, upper case with no padding, of the key's seed and
 * four bytes by which a letter copied wrong is found. Read with whatever spaces, dashes and
 * small letters it was written with. It is the key itself: whoever reads it has a say in
 * who is in charge, so it is shown once and kept nowhere.
 */
#ifndef FZN_NODE_SPARE_H
#define FZN_NODE_SPARE_H

#include <stddef.h>
#include <stdint.h>

#include "../chain/chain.h"
#include "../session/commitment.h"

#define FZN_SPARE_PREFIX "FZS1:"
#define FZN_SPARE_TEXT_LEN 63u /* the prefix and 58 of base32 */
/* Where an estate says that a key in charge is a spare, and since when: this and the first
 * 16 hex digits of it, seconds since 1970 its value. */
#define FZN_SPARE_SETTING "spare/"
/* How long one typed in is kept in hand, for the removals asked for meanwhile. */
#define FZN_SPARE_IN_HAND_S 600u

/* `seed` as text, with its NUL. 0 where the hash would not run. */
int fzn_spare_write(const uint8_t seed[FZN_SIGN_SEED_LEN], const fzn_hash_ops_t *hash, char out[FZN_SPARE_TEXT_LEN + 1u]);

/* AND BACK. NULL, or why not, in words for whoever typed it. */
const char *fzn_spare_read(const char *text, size_t len, const fzn_hash_ops_t *hash, uint8_t seed[FZN_SIGN_SEED_LEN]);

#endif /* FZN_NODE_SPARE_H */
