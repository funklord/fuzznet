/* Sums by bucket: what two hosts compare before they list anything.
 * project.md sec 2075.
 *
 * AN EXCHANGE THAT NAMED EVERYTHING cost each host a round as much as the
 * estate was large, and the estate's sum its square (sec 2067): the journal's
 * digest named every stream the peer held, the members' answer every member
 * with its chain. Here a set is cut into BUCKETS buckets by a key each item
 * already carries, and a bucket's sum is its items' 16-byte values added
 * modulo 2^128. Two hosts holding the same items send each other the sums and
 * nothing more; a bucket whose sums differ is the only one listed.
 *
 * ADDED, NOT HASHED IN ORDER, so neither side sorts and a host's sums need no
 * order of its own: the shape `node/buckets.h` took for its months (sec 564),
 * whose ids sum modulo 2^256. A sum can be made to agree by a peer that lies,
 * which a peer can do with a whole digest as well; what it costs is that the
 * peer's own news does not reach the asker by this exchange.
 *
 * Header only: the journal (`record/exchange.c`) and the members
 * (`node/members.c`) sum their own items with it. */

#ifndef FZN_BUCKET_SUM_H
#define FZN_BUCKET_SUM_H

#include <stddef.h>
#include <stdint.h>

#define FZN_BUCKET_SUM_LEN 16u
/* The most buckets a sum is asked in: 16 KiB of sums, one answer's page. */
#define FZN_BUCKET_SUM_MAX 1024u
/* Bytes of a bitmap naming any of FZN_BUCKET_SUM_MAX buckets. */
#define FZN_BUCKET_SUM_WANTED_LEN (FZN_BUCKET_SUM_MAX / 8u)

/* A power of two from 1 to `max`. */
static inline int fzn_buckets_valid(uint32_t buckets, uint32_t max)
{
	return buckets >= 1u && buckets <= max && (buckets & (buckets - 1u)) == 0u;
}

/* HOW MANY BUCKETS for `n` items that take `each` bytes to list, where few
 * differ, sec 2174: as many as make the sums and one bucket's items about the
 * same bytes, so one that differs costs by the square root of `n`, where a fixed
 * number of items a bucket cost by `n`. A power of two from 1 to `max`. */
static inline uint32_t fzn_buckets_even(size_t n, size_t each, uint32_t max)
{
	uint32_t b = 1u;

	while (b < max && (uint64_t)b * b * FZN_BUCKET_SUM_LEN < (uint64_t)n * each)
		b *= 2u;
	return b;
}

/* HOW MANY BUCKETS for `n` items, about `per` a bucket: the smallest power
 * of two at least n / per, from 1 to `max`. */
static inline uint32_t fzn_buckets_for(size_t n, size_t per, uint32_t max)
{
	uint32_t b = 1u;

	while (b < max && (size_t)b * per < n)
		b *= 2u;
	return b;
}

/* AN ITEM'S BUCKET, by a 32-byte key and a number beside it (a stream; 0
 * where there is none). Keys here are public keys, so their first bytes are
 * already even; the number is mixed in so one issuer's streams spread. */
static inline uint32_t fzn_bucket_of(const uint8_t key[32], uint32_t number, uint32_t buckets)
{
	uint32_t k = ((uint32_t)key[0] << 24) | ((uint32_t)key[1] << 16) | ((uint32_t)key[2] << 8)
	             | (uint32_t)key[3];

	return (k ^ (number * 0x9e3779b1u)) & (buckets - 1u);
}

/* `sum` += `item`, both big-endian, modulo 2^128. */
static inline void fzn_bucket_sum_add(uint8_t sum[FZN_BUCKET_SUM_LEN],
                                      const uint8_t item[FZN_BUCKET_SUM_LEN])
{
	unsigned carry = 0;
	size_t i = FZN_BUCKET_SUM_LEN;

	while (i--) {
		unsigned v = (unsigned)sum[i] + (unsigned)item[i] + carry;

		sum[i] = (uint8_t)(v & 0xffu);
		carry = v >> 8;
	}
}

static inline int fzn_bucket_wanted(const uint8_t *wanted, uint32_t bucket)
{
	return (wanted[bucket / 8u] >> (7u - (bucket % 8u))) & 1u;
}

static inline void fzn_bucket_want(uint8_t *wanted, uint32_t bucket)
{
	wanted[bucket / 8u] = (uint8_t)(wanted[bucket / 8u] | (1u << (7u - (bucket % 8u))));
}

#endif /* FZN_BUCKET_SUM_H */
