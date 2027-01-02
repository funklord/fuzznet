/* THE NUMBER TWO CONTACTS COMPARE, to know that nobody stands between them: project.md
 * sec 1873, asked for by fuzzypickles.
 *
 * A contact is made by a card sent by some other way, and whoever carries that may put their
 * own in its place, at both ends, and pass on what is said. Then A holds M's key as B's and
 * B holds M's as A's. The number is of the two people's names, the first keys of their
 * estates, so it is one number at both ends where each holds the other's and two where
 * somebody is between; and it stays through every change of their devices.
 *
 * SIXTY DIGITS, which is 199 bits: who stands between chooses both keys they show, so what
 * has to be hard is finding two pairs that agree, the square root of that, 2^99.
 *
 * CHECKED is kept as `SECONDS DIGITS`, the number it was checked as beside when: an estate
 * or a contact that goes by another key has another number, and is not checked.
 *
 * Reads, and keeps nothing. */
#ifndef FZN_NODE_CONTACT_CHECK_H
#define FZN_NODE_CONTACT_CHECK_H

#include <stddef.h>
#include <stdint.h>

#include "../session/commitment.h"
#include "../chain/chain.h"

#define FZN_CONTACT_CHECK_DIGITS 60u
/* The estate's setting: `contact/checked/` and the first 32 hex of the contact's key. */
#define FZN_CONTACT_CHECKED_KEY_PREFIX "contact/checked/"
/* A host's own word on it, sec 2410, or `off`: of these and the estate's the latest stands. */
#define FZN_CONTACT_COMPARED_KEY_PREFIX "contact/compared/"
#define FZN_CONTACT_CHECKED_VALUE_MAX (20u + 1u + FZN_CONTACT_CHECK_DIGITS)

/* THE NUMBER of `mine` and `theirs`, in either order, into `digits` with a NUL: 1, or 0 for
 * one key twice, which is nobody to compare with, or a hash that failed. */
int fzn_contact_check_digits(const uint8_t mine[FZN_PUBKEY_LEN], const uint8_t theirs[FZN_PUBKEY_LEN],
                             const fzn_hash_ops_t *hash, char digits[FZN_CONTACT_CHECK_DIGITS + 1u]);

/* WHEN `value` says `digits` was checked, seconds since 1970; 0 for another number, or for
 * what does not read. */
uint64_t fzn_contact_checked_read(const uint8_t *value, size_t len, const char *digits);
/* The value for it, its length, or 0 for no room or no time. */
size_t fzn_contact_checked_write(uint64_t seconds, const char *digits, char *out, size_t cap);

#endif /* FZN_NODE_CONTACT_CHECK_H */
