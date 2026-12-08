/*
 * A PASSWORD'S VERIFIER for node/auth.h, sec 1737: Argon2id (RFC 9106) by
 * Monocypher, spelled as one printable word so it is an estate setting's
 * value:
 *
 *     argon2id$m=KIB$t=PASSES$SALTHEX$HASHHEX
 *
 * 16 bytes of salt, 32 of hash. The cost is in the word, so a verifier
 * made at one cost is checked at that cost after the default moves.
 * FZN_PASSWORD_MONOCYPHER_KIB and _PASSES are RFC 9106's second recommendation's
 * memory at OWASP's passes for it: 19 MiB, two passes.
 */

#ifndef FZN_NODE_PASSWORD_MONOCYPHER_H
#define FZN_NODE_PASSWORD_MONOCYPHER_H

#include <stddef.h>
#include <stdint.h>

#define FZN_PASSWORD_MONOCYPHER_KIB 19456u
#define FZN_PASSWORD_MONOCYPHER_PASSES 2u
#define FZN_PASSWORD_MONOCYPHER_SALT 16u
/* The longest a verifier is: well under a setting's value. */
#define FZN_PASSWORD_MONOCYPHER_MAX 160u
/* Below this a verifier is refused when checked, so a row written past
 * the verbs cannot make a guess cheap. Tests make theirs at it. */
#define FZN_PASSWORD_MONOCYPHER_KIB_MIN 8u

/* MAKE a verifier of `password` under `salt`, at `kib` and `passes`, into
 * `out`: its length, or 0 (a cost out of bounds, no memory, no room). */
size_t fzn_password_monocypher_make(const uint8_t *password, size_t len,
                            const uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT], uint32_t kib,
                            uint32_t passes, char *out, size_t cap);

/* 1 when `password` is the one `verifier` was made from, compared in
 * constant time; 0 otherwise, a verifier out of shape included. */
int fzn_password_monocypher_check(const uint8_t *verifier, size_t verifier_len, const uint8_t *password,
                          size_t len);

#endif /* FZN_NODE_PASSWORD_MONOCYPHER_H */
