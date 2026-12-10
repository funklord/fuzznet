/* The `mschap` form of a login's challenge. node/challenge_mschap.h. */

#include "challenge_mschap.h"

#include <string.h>

#include "../constant_time/constant_time.h"

/* ---- MD4, RFC 1320 ---- */

typedef struct md4 {
	uint32_t s[4];
	uint8_t block[64];
	uint64_t len;
} md4_t;

static uint32_t rol(uint32_t v, unsigned n)
{
	return v << n | v >> (32u - n);
}

static void md4_block(md4_t *m)
{
	static const uint8_t ORDER[3][16] = {
		{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
		{ 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 },
		{ 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 },
	};
	static const uint8_t SHIFT[3][4] = { { 3, 7, 11, 19 }, { 3, 5, 9, 13 }, { 3, 9, 11, 15 } };
	static const uint32_t ADD[3] = { 0u, 0x5a827999u, 0x6ed9eba1u };
	uint32_t x[16], a = m->s[0], b = m->s[1], c = m->s[2], d = m->s[3];
	unsigned round, i;

	for (i = 0; i < 16u; i++)
		x[i] = (uint32_t)m->block[4u * i] | (uint32_t)m->block[4u * i + 1u] << 8
		       | (uint32_t)m->block[4u * i + 2u] << 16 | (uint32_t)m->block[4u * i + 3u] << 24;
	for (round = 0; round < 3u; round++)
		for (i = 0; i < 16u; i++) {
			const uint32_t f = round == 0 ? (b & c) | (~b & d)
			                   : round == 1 ? (b & c) | (b & d) | (c & d)
			                                : b ^ c ^ d,
			               t = rol(a + f + x[ORDER[round][i]] + ADD[round], SHIFT[round][i % 4u]);

			a = d;
			d = c;
			c = b;
			b = t;
		}
	m->s[0] += a;
	m->s[1] += b;
	m->s[2] += c;
	m->s[3] += d;
	fzn_wipe(x, sizeof(x));
}

static void md4_add(md4_t *m, uint8_t byte)
{
	m->block[m->len++ % 64u] = byte;
	if (m->len % 64u == 0)
		md4_block(m);
}

static void md4_begin(md4_t *m)
{
	static const uint32_t FIRST[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };

	memset(m, 0, sizeof(*m));
	memcpy(m->s, FIRST, sizeof(FIRST));
}

static void md4_end(md4_t *m, uint8_t out[16])
{
	const uint64_t bits = m->len * 8u;
	unsigned i;

	md4_add(m, 0x80u);
	while (m->len % 64u != 56u)
		md4_add(m, 0);
	for (i = 0; i < 8u; i++)
		md4_add(m, (uint8_t)(bits >> (8u * i)));
	for (i = 0; i < 16u; i++)
		out[i] = (uint8_t)(m->s[i / 4u] >> (8u * (i % 4u)));
	fzn_wipe(m, sizeof(*m));
}

/* ---- DES, FIPS 46-3, one block enciphered ---- */

/* `n` bits of `in` (`width` wide, its first bit 1) as `table` names them. */
static uint64_t permuted(uint64_t in, unsigned width, const uint8_t *table, unsigned n)
{
	uint64_t out = 0;
	unsigned i;

	for (i = 0; i < n; i++)
		out = out << 1 | (in >> (width - table[i]) & 1u);
	return out;
}

static uint64_t des(uint64_t key, uint64_t block)
{
	static const uint8_t IP[64] = { 58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
		                        62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
		                        57, 49, 41, 33, 25, 17, 9,  1, 59, 51, 43, 35, 27, 19, 11, 3,
		                        61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7 };
	static const uint8_t FP[64] = { 40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
		                        38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
		                        36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
		                        34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9,  49, 17, 57, 25 };
	static const uint8_t E[48] = { 32, 1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,  8,  9,  10, 11,
		                       12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
		                       22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1 };
	static const uint8_t P[32] = { 16, 7, 20, 21, 29, 12, 28, 17, 1,  15, 23, 26, 5,  18, 31, 10,
		                       2,  8, 24, 14, 32, 27, 3,  9,  19, 13, 30, 6,  22, 11, 4,  25 };
	static const uint8_t PC1[56] = { 57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18, 10, 2,  59, 51, 43,
		                         35, 27, 19, 11, 3,  60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7,  62, 54,
		                         46, 38, 30, 22, 14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4 };
	static const uint8_t PC2[48] = { 14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10, 23, 19, 12, 4,
		                         26, 8,  16, 7,  27, 20, 13, 2,  41, 52, 31, 37, 47, 55, 30, 40,
		                         51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32 };
	static const uint8_t TURN[16] = { 1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1 };
	static const uint8_t S[8][64] = {
		{ 14, 4,  13, 1, 2,  15, 11, 8,  3,  10, 6,  12, 5,  9,  0, 7, 0,  15, 7, 4, 14, 2,
		  13, 1,  10, 6, 12, 11, 9,  5,  3,  8,  4,  1,  14, 8,  13, 6, 2, 11, 15, 12, 9, 7,
		  3,  10, 5,  0, 15, 12, 8,  2,  4,  9,  1,  7,  5,  11, 3, 14, 10, 0, 6, 13 },
		{ 15, 1,  8, 14, 6,  11, 3, 4,  9,  7,  2,  13, 12, 0,  5, 10, 3,  13, 4, 7, 15, 2,
		  8,  14, 12, 0, 1,  10, 6, 9,  11, 5,  0,  14, 7,  11, 10, 4, 13, 1, 5, 8, 12, 6,
		  9,  3,  2, 15, 13, 8,  10, 1, 3,  15, 4,  2,  11, 6,  7, 12, 0, 5, 14, 9 },
		{ 10, 0,  9, 14, 6, 3,  15, 5,  1,  13, 12, 7,  11, 4,  2, 8,  13, 7, 0, 9, 3, 4,
		  6,  10, 2, 8,  5, 14, 12, 11, 15, 1,  13, 6,  4,  9,  8, 15, 3, 0, 11, 1, 2, 12,
		  5,  10, 14, 7, 1, 10, 13, 0,  6,  9,  8,  7,  4,  15, 14, 3, 11, 5, 2, 12 },
		{ 7,  13, 14, 3, 0,  6, 9,  10, 1,  2,  8,  5,  11, 12, 4, 15, 13, 8, 11, 5, 6, 15,
		  0,  3,  4,  7, 2,  12, 1, 10, 14, 9,  10, 6,  9,  0,  12, 11, 7, 13, 15, 1, 3, 14,
		  5,  2,  8,  4, 3,  15, 0, 6,  10, 1,  13, 8,  9,  4,  5, 11, 12, 7, 2, 14 },
		{ 2,  12, 4, 1,  7,  10, 11, 6, 8,  5,  3,  15, 13, 0,  14, 9, 14, 11, 2, 12, 4, 7,
		  13, 1,  5, 0,  15, 10, 3, 9,  8,  6,  4,  2,  1,  11, 10, 13, 7, 8, 15, 9, 12, 5,
		  6,  3,  0, 14, 11, 8,  12, 7, 1,  14, 2,  13, 6,  15, 0, 9, 10, 4, 5, 3 },
		{ 12, 1, 10, 15, 9, 2,  6, 8,  0,  13, 3,  4,  14, 7,  5, 11, 10, 15, 4, 2, 7, 12,
		  9,  5, 6,  1,  13, 14, 0, 11, 3,  8,  9,  14, 15, 5,  2, 8, 12, 3, 7, 0, 4, 10,
		  1,  13, 11, 6, 4, 3,  2, 12, 9,  5,  15, 10, 11, 14, 1, 7, 6, 0, 8, 13 },
		{ 4,  11, 2, 14, 15, 0, 8,  13, 3,  12, 9,  7,  5,  10, 6, 1, 13, 0, 11, 7, 4, 9,
		  1,  10, 14, 3, 5,  12, 2, 15, 8,  6,  1,  4,  11, 13, 12, 3, 7, 14, 10, 15, 6, 8,
		  0,  5,  9, 2,  6,  11, 13, 8, 1,  4,  10, 7,  9,  5,  0, 15, 14, 2, 3, 12 },
		{ 13, 2,  8, 4,  6,  15, 11, 1, 10, 9,  3,  14, 5,  0,  12, 7, 1, 15, 13, 8, 10, 3,
		  7,  4,  12, 5, 6,  11, 0, 14, 9,  2,  7,  11, 4,  1,  9, 12, 14, 2, 0, 6, 10, 13,
		  15, 3,  5, 8,  2,  1,  14, 7, 4,  10, 8,  13, 15, 12, 9, 0, 3, 5, 6, 11 },
	};
	const uint32_t half = 0x0fffffffu;
	uint64_t k = permuted(key, 64u, PC1, 56u), v = permuted(block, 64u, IP, 64u);
	uint32_t c = (uint32_t)(k >> 28), d = (uint32_t)k & half, l = (uint32_t)(v >> 32), r = (uint32_t)v;
	unsigned round, i;

	for (round = 0; round < 16u; round++) {
		const unsigned t = TURN[round];
		uint32_t f = 0, was = r;
		uint64_t x;

		c = (c << t | c >> (28u - t)) & half;
		d = (d << t | d >> (28u - t)) & half;
		x = permuted(r, 32u, E, 48u) ^ permuted((uint64_t)c << 28 | d, 56u, PC2, 48u);
		for (i = 0; i < 8u; i++) {
			const unsigned six = (unsigned)(x >> (42u - 6u * i)) & 63u;

			/* Its outer bits the row, its inner four the column. */
			f = f << 4 | S[i][(six & 32u) | (six & 1u) << 4 | (six >> 1 & 15u)];
		}
		r = l ^ (uint32_t)permuted(f, 32u, P, 32u);
		l = was;
	}
	return permuted((uint64_t)r << 32 | l, 64u, FP, 64u);
}

/* SEVEN BYTES AS A DES KEY, a parity bit, never read, after each seven. */
static uint64_t des_key(const uint8_t seven[7])
{
	uint64_t in = 0, out = 0;
	unsigned i;

	for (i = 0; i < 7u; i++)
		in = in << 8 | seven[i];
	for (i = 0; i < 8u; i++)
		out = out << 8 | (in >> (49u - 7u * i) & 127u) << 1;
	return out;
}

/* ---- the form ---- */

/* ONE CHARACTER of UTF-8 off `*at`: 1 with it, or 0 for what is none --
 * overlong, a surrogate, past U+10FFFF, or cut short. */
static int character(const uint8_t **at, size_t *left, uint32_t *out)
{
	const uint8_t first = **at;
	const unsigned more = first < 0x80u ? 0u : first >= 0xf0u ? 3u : first >= 0xe0u ? 2u : 1u;
	static const uint32_t LEAST[4] = { 0u, 0x80u, 0x800u, 0x10000u };
	uint32_t v = more ? first & (0x3fu >> more) : first;
	unsigned i;

	if ((first >= 0x80u && first < 0xc2u) || first > 0xf4u || *left <= more)
		return 0;
	for (i = 1; i <= more; i++) {
		if (((*at)[i] & 0xc0u) != 0x80u)
			return 0;
		v = v << 6 | ((*at)[i] & 0x3fu);
	}
	if (v < LEAST[more] || (v >= 0xd800u && v < 0xe000u) || v > 0x10ffffu)
		return 0;
	*at += more + 1u;
	*left -= more + 1u;
	*out = v;
	return 1;
}

/* THE SECRET: the MD4 of the password in UTF-16LE (RFC 2759 sec 8.3). */
static int secret(const uint8_t *password, size_t len, uint8_t *out)
{
	md4_t m;

	md4_begin(&m);
	while (len) {
		uint32_t c;

		if (!character(&password, &len, &c)) {
			fzn_wipe(&m, sizeof(m));
			return 0;
		}
		if (c >= 0x10000u) {
			const uint32_t high = 0xd800u + ((c - 0x10000u) >> 10);

			md4_add(&m, (uint8_t)high);
			md4_add(&m, (uint8_t)(high >> 8));
			c = 0xdc00u + ((c - 0x10000u) & 0x3ffu);
		}
		md4_add(&m, (uint8_t)c);
		md4_add(&m, (uint8_t)(c >> 8));
	}
	md4_end(&m, out);
	return 1;
}

static int check(const uint8_t *hash, const uint8_t *challenge, const uint8_t *answer, uint8_t *proof)
{
	uint8_t keys[21], want[FZN_CHALLENGE_MSCHAP_ANSWER];
	uint64_t block = 0;
	md4_t m;
	unsigned i, k;
	int right;

	memset(keys, 0, sizeof(keys));
	memcpy(keys, hash, FZN_CHALLENGE_MSCHAP_SECRET);
	for (i = 0; i < FZN_CHALLENGE_MSCHAP_CHALLENGE; i++)
		block = block << 8 | challenge[i];
	for (k = 0; k < 3u; k++) {
		const uint64_t part = des(des_key(keys + 7u * k), block);

		for (i = 0; i < 8u; i++)
			want[8u * k + i] = (uint8_t)(part >> (56u - 8u * i));
	}
	right = fzn_ct_memeq(want, answer, sizeof(want));
	md4_begin(&m);
	for (i = 0; i < FZN_CHALLENGE_MSCHAP_SECRET; i++)
		md4_add(&m, hash[i]);
	md4_end(&m, proof);
	if (!right)
		fzn_wipe(proof, FZN_CHALLENGE_MSCHAP_PROOF);
	fzn_wipe(keys, sizeof(keys));
	fzn_wipe(want, sizeof(want));
	return right;
}

const fzn_node_auth_form_t fzn_challenge_mschap = {
	"mschap",
	FZN_CHALLENGE_MSCHAP_SECRET,
	FZN_CHALLENGE_MSCHAP_CHALLENGE,
	FZN_CHALLENGE_MSCHAP_ANSWER,
	FZN_CHALLENGE_MSCHAP_PROOF,
	secret,
	check,
};
