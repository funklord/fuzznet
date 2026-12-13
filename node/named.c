/* See named.h. */

#define _POSIX_C_SOURCE 200809L /* O_CLOEXEC, fsync */

#include "named.h"
#include "../hex/hex.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* ---- SHA-256 ------------------------------------------------------------- */

static const uint32_t K[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static uint32_t ror(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static void compress(uint32_t h[8], const uint8_t b[64])
{
	uint32_t w[64], a, bb, c, d, e, f, g, hh, t1, t2;
	unsigned i;

	for (i = 0; i < 16u; i++)
		w[i] = (uint32_t)b[4u * i] << 24 | (uint32_t)b[4u * i + 1u] << 16 | (uint32_t)b[4u * i + 2u] << 8
		       | (uint32_t)b[4u * i + 3u];
	for (i = 16; i < 64u; i++)
		w[i] = (ror(w[i - 2u], 17) ^ ror(w[i - 2u], 19) ^ (w[i - 2u] >> 10)) + w[i - 7u]
		       + (ror(w[i - 15u], 7) ^ ror(w[i - 15u], 18) ^ (w[i - 15u] >> 3)) + w[i - 16u];
	a = h[0];
	bb = h[1];
	c = h[2];
	d = h[3];
	e = h[4];
	f = h[5];
	g = h[6];
	hh = h[7];
	for (i = 0; i < 64u; i++) {
		t1 = hh + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
		t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & bb) ^ (a & c) ^ (bb & c));
		hh = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = bb;
		bb = a;
		a = t1 + t2;
	}
	h[0] += a;
	h[1] += bb;
	h[2] += c;
	h[3] += d;
	h[4] += e;
	h[5] += f;
	h[6] += g;
	h[7] += hh;
}

void fzn_sha256_init(fzn_sha256_t *s)
{
	static const uint32_t H0[8] = { 0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
		                        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u };

	memcpy(s->h, H0, sizeof(H0));
	s->used = 0;
	s->bytes = 0;
}

void fzn_sha256_update(fzn_sha256_t *s, const void *in, size_t n)
{
	const uint8_t *p = in;

	s->bytes += n;
	while (n) {
		size_t take = 64u - s->used < n ? 64u - s->used : n;

		memcpy(s->block + s->used, p, take);
		s->used += take;
		p += take;
		n -= take;
		if (s->used == 64u) {
			compress(s->h, s->block);
			s->used = 0;
		}
	}
}

void fzn_sha256_final(fzn_sha256_t *s, uint8_t out[FZN_SHA256_LEN])
{
	const uint64_t bits = s->bytes * 8u;
	unsigned i;

	s->block[s->used++] = 0x80u;
	if (s->used > 56u) {
		memset(s->block + s->used, 0, 64u - s->used);
		compress(s->h, s->block);
		s->used = 0;
	}
	memset(s->block + s->used, 0, 56u - s->used);
	for (i = 0; i < 8u; i++)
		s->block[56u + i] = (uint8_t)(bits >> (56u - 8u * i));
	compress(s->h, s->block);
	for (i = 0; i < 8u; i++) {
		out[4u * i] = (uint8_t)(s->h[i] >> 24);
		out[4u * i + 1u] = (uint8_t)(s->h[i] >> 16);
		out[4u * i + 2u] = (uint8_t)(s->h[i] >> 8);
		out[4u * i + 3u] = (uint8_t)s->h[i];
	}
}

void fzn_sha256(const void *in, size_t n, uint8_t out[FZN_SHA256_LEN])
{
	fzn_sha256_t s;

	fzn_sha256_init(&s);
	fzn_sha256_update(&s, in, n);
	fzn_sha256_final(&s, out);
}

int fzn_sha256_file(const char *path, uint8_t out[FZN_SHA256_LEN], uint64_t *length)
{
	uint8_t buf[65536];
	fzn_sha256_t s;
	ssize_t got;
	int fd;

	if (!path || (fd = open(path, O_RDONLY | O_CLOEXEC)) < 0)
		return -1;
	fzn_sha256_init(&s);
	for (;;) {
		got = read(fd, buf, sizeof(buf));
		if (got < 0 && errno == EINTR)
			continue;
		if (got <= 0)
			break;
		fzn_sha256_update(&s, buf, (size_t)got);
	}
	close(fd);
	if (got < 0)
		return -1;
	if (length)
		*length = s.bytes;
	fzn_sha256_final(&s, out);
	return 0;
}

/* ---- a name and its pointer ------------------------------------------------ */

int fzn_named_name_ok(const char *name, size_t n)
{
	size_t i;

	if (!name || !n || n > FZN_NAMED_NAME_MAX)
		return 0;
	for (i = 0; i < n; i++)
		if (!((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= '0' && name[i] <= '9') || name[i] == '_'
		      || name[i] == '-' || name[i] == '.'))
			return 0;
	return 1;
}

static int hex_into(const uint8_t *w, size_t n, uint8_t *out, size_t len)
{
	size_t i;

	if (n != 2u * len)
		return 0;
	for (i = 0; i < len; i++) {
		int hi = fzn_hex_digit(w[2u * i]), lo = fzn_hex_digit(w[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return 1;
}

int fzn_named_parse(const uint8_t *value, size_t len, fzn_named_t *out)
{
	const size_t ref_hex = 2u * FZN_NODE_FILE_REF_LEN;
	uint8_t ref[FZN_NODE_FILE_REF_LEN];
	size_t i, at;
	uint64_t length = 0;

	if (!value || !out || len < ref_hex + 1u + 2u * FZN_SHA256_LEN + 2u || value[ref_hex] != ' '
	    || value[ref_hex + 1u + 2u * FZN_SHA256_LEN] != ' ' || !hex_into(value, ref_hex, ref, sizeof(ref))
	    || !hex_into(value + ref_hex + 1u, 2u * FZN_SHA256_LEN, out->sha256, FZN_SHA256_LEN))
		return 0;
	at = ref_hex + 2u + 2u * FZN_SHA256_LEN;
	if (at >= len || len - at > 19u)
		return 0;
	for (i = at; i < len; i++) {
		if (value[i] < '0' || value[i] > '9')
			return 0;
		length = length * 10u + (uint64_t)(value[i] - '0');
	}
	for (i = 0; i < ref_hex; i++)
		out->ref[i] = (char)(value[i] >= 'A' && value[i] <= 'F' ? value[i] + 32 : value[i]);
	out->ref[ref_hex] = '\0';
	out->length = length;
	return 1;
}

size_t fzn_named_format(const fzn_named_t *n, char *out, size_t cap)
{
	char sha[2u * FZN_SHA256_LEN + 1u];
	size_t i;
	int c;

	for (i = 0; i < FZN_SHA256_LEN; i++)
		fzn_hex_byte(n->sha256[i], sha + 2u * i);
	sha[2u * FZN_SHA256_LEN] = '\0';
	c = snprintf(out, cap, "%s %s %llu", n->ref, sha, (unsigned long long)n->length);
	return c > 0 && (size_t)c < cap ? (size_t)c : 0u;
}

/* ---- landing --------------------------------------------------------------- */

static int path_with(const char *path, const char *suffix, char *out, size_t cap)
{
	const int c = snprintf(out, cap, "%s%s", path, suffix);

	return c > 0 && (size_t)c < cap;
}

int fzn_named_landed(const char *path, uint8_t sha256[FZN_SHA256_LEN])
{
	char p[4096];
	uint8_t text[2u * FZN_SHA256_LEN];
	ssize_t got;
	int fd;

	if (!path || !path_with(path, ".sha256", p, sizeof(p)) || (fd = open(p, O_RDONLY | O_CLOEXEC)) < 0)
		return 0;
	got = read(fd, text, sizeof(text));
	close(fd);
	return got == (ssize_t)sizeof(text) && hex_into(text, sizeof(text), sha256, FZN_SHA256_LEN);
}

fzn_named_land_err_t fzn_named_land(const char *fresh, const char *path, const uint8_t sha256[FZN_SHA256_LEN])
{
	uint8_t got[FZN_SHA256_LEN];
	char sha_path[4096], sha_new[4096], text[2u * FZN_SHA256_LEN + 1u];
	size_t i;
	int fd;

	if (!fresh || !path || !path_with(path, ".sha256", sha_path, sizeof(sha_path))
	    || !path_with(path, ".sha256.fzn-new", sha_new, sizeof(sha_new)))
		return FZN_NAMED_IO;
	if (fzn_sha256_file(fresh, got, NULL) != 0)
		return FZN_NAMED_IO;
	/* NOT WHAT IT SAYS IT IS: never put where a consumer reads. */
	if (memcmp(got, sha256, FZN_SHA256_LEN) != 0) {
		(void)unlink(fresh);
		return FZN_NAMED_MISMATCH;
	}
	/* ON THE DISK BEFORE IT IS NAMED: a crash after the rename must not leave
	 * a consumer a file of holes under the right name. */
	if ((fd = open(fresh, O_RDONLY | O_CLOEXEC)) < 0)
		return FZN_NAMED_IO;
	if (fsync(fd) != 0) {
		close(fd);
		return FZN_NAMED_IO;
	}
	close(fd);
	if (rename(fresh, path) != 0)
		return FZN_NAMED_IO;
	for (i = 0; i < FZN_SHA256_LEN; i++)
		fzn_hex_byte(sha256[i], text + 2u * i);
	if ((fd = open(sha_new, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)) < 0)
		return FZN_NAMED_IO;
	if (write(fd, text, 2u * FZN_SHA256_LEN) != (ssize_t)(2u * FZN_SHA256_LEN) || fsync(fd) != 0) {
		close(fd);
		(void)unlink(sha_new);
		return FZN_NAMED_IO;
	}
	close(fd);
	return rename(sha_new, sha_path) == 0 ? FZN_NAMED_LANDED : FZN_NAMED_IO;
}
