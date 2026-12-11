/*
 * A PASSWORD'S VERIFIER for node/auth.h, sec 1737: Argon2id (RFC 9106) by
 * Monocypher, spelled as one printable word so it is a setting's value:
 *
 *     a2$KIB$PASSES$SALT$HASH
 *
 * SALT 16 bytes and HASH 24, each base64url without padding (RFC 4648 sec
 * 5): at most 66 bytes, inside the 76 a value sealed to a host may hold
 * (sec 874), which is how a verifier is kept off the hosts that do not
 * decide (sec 1737 stage 5). 192 bits of hash leave nothing to guess at.
 * The cost is in the word, so a verifier made at one cost is checked at
 * that cost after the default moves. FZN_PASSWORD_MONOCYPHER_KIB and
 * _PASSES are RFC 9106's second recommendation's memory at OWASP's passes
 * for it: 19 MiB, two passes.
 *
 * The first form, `argon2id$m=KIB$t=PASSES$SALTHEX$HASHHEX` with 32 bytes
 * of hash, is still read, so a verifier written before stays good.
 */

#ifndef FZN_NODE_PASSWORD_MONOCYPHER_H
#define FZN_NODE_PASSWORD_MONOCYPHER_H

#include <stddef.h>
#include <stdint.h>

#define FZN_PASSWORD_MONOCYPHER_KIB 19456u
#define FZN_PASSWORD_MONOCYPHER_PASSES 2u
#define FZN_PASSWORD_MONOCYPHER_SALT 16u
/* The longest a verifier made is: inside a sealed value's 76. */
#define FZN_PASSWORD_MONOCYPHER_MAX 72u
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

/* `password` STRETCHED INTO A KEY, sec 1761, by the same Argon2id: 1, or 0 for
 * no memory or a cost past what this takes. A backup's passphrase. */
int fzn_password_monocypher_key(const uint8_t *password, size_t len,
                                const uint8_t salt[FZN_PASSWORD_MONOCYPHER_SALT], uint32_t kib,
                                uint32_t passes, uint8_t key[32]);

#endif /* FZN_NODE_PASSWORD_MONOCYPHER_H */
