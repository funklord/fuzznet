/*
 * Ciphers that keep nobody out, for the fuzz harnesses, sec 2430: what a
 * stranger writes is read behind a seal or a signature that they can make as
 * well as anybody, so a harness that had to guess one would test nothing behind
 * it. A seal leaves its text as it is, every signature holds, and the numbers
 * drawn are the same in every case.
 */
#ifndef FZN_WIRE_TEST_FUZZ_OPS_H
#define FZN_WIRE_TEST_FUZZ_OPS_H

#include <string.h>

#include "../../chain/chain.h"
#include "../../session/aead.h"
#include "../../session/agree.h"
#include "../../session/commitment.h"
#include "../../session/random.h"

static uint64_t fuzz_drawn;

static inline int fuzz_fill(void *ctx, uint8_t *out, size_t len)
{
	(void)ctx;
	while (len--)
		*out++ = (uint8_t)((++fuzz_drawn * 0x9e3779b97f4a7c15ull) >> 56);
	return 1;
}

static inline int fuzz_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0xcbf29ce484222325ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
	return 1;
}

static inline int fuzz_seal(void *ctx, const uint8_t key[FZN_AEAD_KEY_LEN], const uint8_t nonce[FZN_AEAD_NONCE_LEN],
                            const uint8_t *aad, size_t aad_len, uint8_t *text, size_t text_len,
                            uint8_t tag[FZN_AEAD_TAG_LEN])
{
	(void)ctx;
	(void)key;
	(void)nonce;
	(void)aad;
	(void)aad_len;
	(void)text;
	(void)text_len;
	memset(tag, 0x5a, FZN_AEAD_TAG_LEN);
	return 1;
}

static inline int fuzz_open(void *ctx, const uint8_t key[FZN_AEAD_KEY_LEN], const uint8_t nonce[FZN_AEAD_NONCE_LEN],
                            const uint8_t *aad, size_t aad_len, uint8_t *text, size_t text_len,
                            const uint8_t tag[FZN_AEAD_TAG_LEN])
{
	(void)ctx;
	(void)key;
	(void)nonce;
	(void)aad;
	(void)aad_len;
	(void)text;
	(void)text_len;
	(void)tag;
	return 1;
}

static inline int fuzz_public_of(void *ctx, uint8_t out[FZN_AGREE_PUBLIC_LEN], const uint8_t secret[FZN_AGREE_SECRET_LEN])
{
	(void)ctx;
	memcpy(out, secret, FZN_AGREE_PUBLIC_LEN);
	return 1;
}

static inline int fuzz_agree(void *ctx, uint8_t shared[FZN_AGREE_SHARED_LEN], const uint8_t secret[FZN_AGREE_SECRET_LEN],
                             const uint8_t peer[FZN_AGREE_PUBLIC_LEN])
{
	size_t i;

	(void)ctx;
	for (i = 0; i < FZN_AGREE_SHARED_LEN; i++)
		shared[i] = secret[i] ^ peer[i] ^ 0x33u;
	return 1;
}

static inline int fuzz_verify(void *ctx, const uint8_t key[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                              const uint8_t sig[FZN_SIG_LEN])
{
	(void)ctx;
	(void)key;
	(void)msg;
	(void)len;
	(void)sig;
	return 1;
}

static inline int fuzz_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	return fuzz_hash(ctx, sig, FZN_SIG_LEN, msg, len);
}

static const fzn_random_ops_t FUZZ_RNG = { fuzz_fill, NULL };
static const fzn_hash_ops_t FUZZ_HASH = { fuzz_hash, NULL };
static const fzn_aead_ops_t FUZZ_AEAD = { fuzz_seal, fuzz_open, NULL };
static const fzn_agree_ops_t FUZZ_AGREE = { fuzz_public_of, fuzz_agree, NULL };
static const fzn_sign_ops_t FUZZ_SIGN = { fuzz_verify, fuzz_sign, NULL };

#endif /* FZN_WIRE_TEST_FUZZ_OPS_H */
