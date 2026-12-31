/* pack_test -- closed log segments packed with zstd and chained by their
 * trailers. sec 459. The prune and keep rules over entries, repacking a
 * segment without some of its lines, sec 474.
 *
 * THE HASH IS A TOY, a 32-byte FNV variant: what is under test is the chain
 * and the packing, not the primitive, and the library takes the hash as an
 * interface. The chain is recomputed here by a loop of this file's own, so
 * the packer is not checked against itself.
 *
 * In a scratch directory of its own that it leaves empty. */

#define _POSIX_C_SOURCE 200809L

#include "../pack.h"
#include "../entry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zstd.h>

static int checks, failures;

#define CHECK(cond, what)                                                                      \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL pack_test.c:%d: %s\n", __LINE__, what);        \
		}                                                                              \
	} while (0)

static int toy(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	size_t w, i;

	(void)ctx;
	for (w = 0; w < out_len; w++) {
		uint32_t h = 2166136261u ^ (uint32_t)(w * 0x9e3779b9u);

		for (i = 0; i < in_len; i++)
			h = (h ^ in[i]) * 16777619u;
		out[w] = (uint8_t)(h ^ (h >> 13) ^ (h >> 24));
	}
	return 1; /* nonzero is success, as the seam says */
}

static const fzn_hash_ops_t HASH = { toy, NULL };

static int refusing(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	(void)ctx;
	(void)in;
	(void)in_len;
	memset(out, 0, out_len);
	return 0;
}

static const fzn_hash_ops_t REFUSING = { refusing, NULL };

/* A TOY SIGNER, sec 482: a signature is the toy hash of the key and the
 * message, so it verifies only under the key it was made with and only over
 * the bytes it covered. The key is the signer's context. */
static uint8_t toy_key[32];

static int toy_sig(const uint8_t *key, const uint8_t *msg, size_t n, uint8_t sig[FZN_SIG_LEN])
{
	static uint8_t buf[32u + 1024u];

	if (n > 1024u)
		return 0;
	memcpy(buf, key, 32u);
	memcpy(buf + 32, msg, n);
	return toy(NULL, sig, FZN_SIG_LEN, buf, 32u + n);
}

static int toy_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t n)
{
	return toy_sig((const uint8_t *)ctx, msg, n, sig);
}

static int toy_verify(void *ctx, const uint8_t pub[FZN_PUBKEY_LEN], const uint8_t *msg, size_t n,
                      const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	return toy_sig(pub, msg, n, want) && memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static fzn_sign_ops_t SIGN = { toy_verify, toy_sign, toy_key };
static char top[64];
static uint8_t seg[300000 + 64], back[400000];

/* The chain over `n` bytes from `prev`, by this test's own loop. */
static void chain(const uint8_t *b, size_t n, const uint8_t prev[32], uint8_t out[32])
{
	static uint8_t buf[32u + FZN_LOG_PACK_CHUNK];
	size_t at = 0;

	memcpy(out, prev, 32u);
	while (at < n) {
		size_t c = n - at < FZN_LOG_PACK_CHUNK ? n - at : FZN_LOG_PACK_CHUNK;

		memcpy(buf, out, 32u);
		memcpy(buf + 32, b + at, c);
		(void)toy(NULL, out, 32u, buf, 32u + c);
		at += c;
	}
}

/* A segment of `n` bytes of whole lines. */
static size_t make_segment(const char *path, size_t n)
{
	FILE *f = fopen(path, "wb");
	size_t i;

	for (i = 0; i < n; i++)
		seg[i] = (i + 1u) % 97u == 0u ? '\n' : (uint8_t)('a' + (i % 26u));
	if (n)
		seg[n - 1u] = '\n';
	if (!f || fwrite(seg, 1u, n, f) != n || fclose(f) != 0)
		return 0;
	return n;
}

static size_t unzstd(const char *path, uint8_t *out, size_t cap)
{
	static uint8_t z[400000];
	FILE *f = fopen(path, "rb");
	size_t n, r;

	if (!f)
		return 0;
	n = fread(z, 1u, sizeof(z), f);
	(void)fclose(f);
	r = ZSTD_decompress(out, cap, z, n);
	return ZSTD_isError(r) ? 0u : r;
}

static int flip(const char *path, long at)
{
	FILE *f = fopen(path, "r+b");
	int c, ok;

	if (!f)
		return 0;
	ok = fseek(f, at, SEEK_SET) == 0 && (c = fgetc(f)) != EOF && fseek(f, at, SEEK_SET) == 0
	     && fputc(c ^ 0x20, f) != EOF;
	return (fclose(f) == 0) && ok;
}

static int exists(const char *p)
{
	struct stat st;

	return stat(p, &st) == 0;
}

/* The line that says `name`, put after the `n` bytes in `seg`: its length. */
static size_t name_after(size_t n, const char *name)
{
	const int k = snprintf((char *)seg + n, 64u, "#fuzznet-log-name %s\n", name);

	return k > 0 ? (size_t)k : 0u;
}

static void test_one_segment(void)
{
	static const size_t SIZES[] = { 1u, 97u, FZN_LOG_PACK_CHUNK, 2u * FZN_LOG_PACK_CHUNK,
		                        (2u * FZN_LOG_PACK_CHUNK) + 5000u };
	uint8_t zero[32] = { 0 }, prev[32], h[32], want[32], other[32];
	char log[160], zst[160], expect_tr[200];
	size_t i, n, got;

	memset(prev, 0x77, sizeof(prev));
	snprintf(log, sizeof(log), "%s/one.log", top);
	snprintf(zst, sizeof(zst), "%s/one.log.zst", top);
	for (i = 0; i < sizeof(SIZES) / sizeof(SIZES[0]); i++) {
		n = make_segment(log, SIZES[i]);
		/* WHAT IS PACKED is the segment and the line that says its name, sec 2210. */
		n += name_after(n, "one.log.zst");
		chain(seg, n, prev, want);
		CHECK(n && fzn_log_pack_segment(log, zst, prev, &HASH, NULL, h) == FZN_LOG_PACK_OK
		              && memcmp(h, want, 32u) == 0,
		      "a segment packs, and its hash is the chain this test computes");
		CHECK(fzn_log_pack_verify(zst, prev, &HASH, h) == FZN_LOG_PACK_OK
		              && memcmp(h, want, 32u) == 0,
		      "and verifies, at one byte, a line, one chunk, two chunks and past them");
	}
	/* WHAT zstdcat WOULD SHOW: the segment, then the trailer line. */
	got = unzstd(zst, back, sizeof(back));
	{
		char ph[65], hh[65];
		size_t k;

		for (k = 0; k < 32u; k++) {
			snprintf(ph + (k * 2u), 3u, "%02x", prev[k]);
			snprintf(hh + (k * 2u), 3u, "%02x", want[k]);
		}
		snprintf(expect_tr, sizeof(expect_tr), "#fuzznet-log-trailer 1 prev=%s hash=%s\n", ph, hh);
	}
	CHECK(got == n + strlen(expect_tr) && memcmp(back, seg, n) == 0
	              && memcmp(back + n, expect_tr, strlen(expect_tr)) == 0,
	      "decompressed, it is the segment's bytes and then the trailer, as the header says");
	CHECK(fzn_log_pack_verify(zst, zero, &HASH, other) == FZN_LOG_PACK_ERR_CHAIN,
	      "verified from another prev, the chain does not hold");
	CHECK(flip(zst, 40L) && fzn_log_pack_verify(zst, prev, &HASH, other) != FZN_LOG_PACK_OK,
	      "a byte flipped in the packed file is found");
	/* A TRAILER WITH THE RIGHT PREV AND A WRONG HASH, made by hand: only
	 * the hash comparison can refuse it. */
	{
		static uint8_t plain[1000], z[2000];
		char line[200], ph[65];
		size_t k, zn;
		FILE *f;

		for (k = 0; k < 32u; k++)
			snprintf(ph + (k * 2u), 3u, "%02x", prev[k]);
		memcpy(plain, "a line\n", 7u);
		snprintf(line, sizeof(line), "#fuzznet-log-trailer 1 prev=%s hash=%064x\n", ph, 0);
		memcpy(plain + 7, line, strlen(line));
		zn = ZSTD_compress(z, sizeof(z), plain, 7u + strlen(line), 3);
		f = fopen(zst, "wb");
		CHECK(!ZSTD_isError(zn) && f && fwrite(z, 1u, zn, f) == zn && fclose(f) == 0,
		      "fixture: a packed file whose trailer has the right prev and a wrong hash");
		CHECK(fzn_log_pack_verify(zst, prev, &HASH, other) == FZN_LOG_PACK_ERR_CHAIN,
		      "a trailer whose hash is not the chain over the bytes is refused");
	}
	/* A HASH THAT REFUSES packs nothing and verifies nothing: the seam's
	 * zero is failure. */
	n = make_segment(log, 97u);
	CHECK(n && fzn_log_pack_segment(log, zst, prev, &REFUSING, NULL, h) == FZN_LOG_PACK_ERR_CHAIN,
	      "a hash that refuses packs nothing");
	CHECK(fzn_log_pack_segment(log, zst, prev, &HASH, NULL, h) == FZN_LOG_PACK_OK
	              && fzn_log_pack_verify(zst, prev, &REFUSING, other) == FZN_LOG_PACK_ERR_CHAIN,
	      "and verifies nothing");
	(void)remove(log);
	(void)remove(zst);
}

static void test_a_directory(void)
{
	static const uint64_t SETTLE = 10u * 1000000u;
	char a[160], b[160], cur[160], late[160], chain_path[160], z[200], text[80];
	uint8_t zero[32] = { 0 }, h1[32], h2[32], h3[32], ch[32];
	size_t packed = 9;
	FILE *f;

	snprintf(a, sizeof(a), "%s/netcfgd.1000000.10.log", top);
	snprintf(b, sizeof(b), "%s/netcfgd.2000000.11.log", top);
	snprintf(late, sizeof(late), "%s/netcfgd.9000000.12.log", top);
	snprintf(cur, sizeof(cur), "%s/netcfgd.log", top);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", top);
	CHECK(make_segment(b, 3000u) && make_segment(a, 5000u) && make_segment(late, 100u)
	              && make_segment(cur, 200u),
	      "fixture: two settled segments, one just closed, and the current file");
	CHECK(fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, 2000000u + SETTLE, SETTLE, &packed)
	                      == FZN_LOG_PACK_OK
	              && packed == 2u,
	      "the two settled segments are packed, and the just-closed one is not");
	CHECK(!exists(a) && !exists(b) && exists(late) && exists(cur),
	      "the packed segments are removed; the unsettled one and the current file stay");
	snprintf(z, sizeof(z), "%s.zst", a);
	CHECK(fzn_log_pack_verify(z, zero, &HASH, h1) == FZN_LOG_PACK_OK,
	      "the older is first in the chain, from zero");
	snprintf(z, sizeof(z), "%s.zst", b);
	CHECK(fzn_log_pack_verify(z, h1, &HASH, h2) == FZN_LOG_PACK_OK,
	      "the newer chains from the older");
	f = fopen(chain_path, "r");
	CHECK(f && fgets(text, sizeof(text), f) && strlen(text) == 65u, "the chain file holds a hash");
	if (f)
		(void)fclose(f);
	{
		size_t k;

		for (k = 0; k < 32u; k++) {
			unsigned v = 0;

			(void)sscanf(text + (k * 2u), "%2x", &v);
			ch[k] = (uint8_t)v;
		}
	}
	CHECK(memcmp(ch, h2, 32u) == 0, "and it is the newest segment's");
	CHECK(fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, 2000000u + SETTLE, SETTLE, &packed)
	                      == FZN_LOG_PACK_OK
	              && packed == 0u,
	      "a second pass at the same time packs nothing");
	CHECK(fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE, &packed)
	                      == FZN_LOG_PACK_OK
	              && packed == 1u && !exists(late),
	      "once settled, the late one is packed");
	snprintf(z, sizeof(z), "%s.zst", late);
	CHECK(fzn_log_pack_verify(z, h2, &HASH, h3) == FZN_LOG_PACK_OK,
	      "and continues the chain across passes, from the hash the chain file kept");

	/* A CLOCK SET BACK, sec 470: a segment closed while the clock read
	 * years later is settled, not left until the clock reaches it; one a
	 * few seconds ahead -- skew -- still waits. */
	{
		char ahead[160], skew[160];
		uint8_t h4[32];

		snprintf(ahead, sizeof(ahead), "%s/netcfgd.900000000000.14.log", top);
		snprintf(skew, sizeof(skew), "%s/netcfgd.22000000.15.log", top);
		CHECK(make_segment(ahead, 300u) && make_segment(skew, 200u),
		      "fixture: a segment stamped years ahead, and one three seconds ahead");
		CHECK(fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE, &packed)
		                      == FZN_LOG_PACK_OK
		              && packed == 1u && !exists(ahead) && exists(skew),
		      "the one years ahead is packed, and the one within the settle period waits");
		snprintf(z, sizeof(z), "%s.zst", ahead);
		CHECK(fzn_log_pack_verify(z, h3, &HASH, h4) == FZN_LOG_PACK_OK,
		      "and it continues the chain");
		(void)remove(z);
		(void)remove(ahead);
		(void)remove(skew);
		/* AND ITS PACKED FORM, which only a broken settle check makes. */
		snprintf(z, sizeof(z), "%s.zst", skew);
		(void)remove(z);
	}
	CHECK(fzn_log_pack_dir(top, "a/b", &HASH, NULL, 0u, 0u, &packed) == FZN_LOG_PACK_ERR_MALFORMED,
	      "a program with a slash is refused");
	snprintf(z, sizeof(z), "%s.zst", a);
	(void)remove(z);
	snprintf(z, sizeof(z), "%s.zst", b);
	(void)remove(z);
	snprintf(z, sizeof(z), "%s.zst", late);
	(void)remove(z);
	/* EACH SEGMENT TOO, packed or not, so a failed pass leaves nothing. */
	(void)remove(a);
	(void)remove(b);
	(void)remove(late);
	(void)remove(cur);
	(void)remove(chain_path);
}

/* ---- the rules over entries, sec 474 ------------------------------------ */

#define DAY (86400ull * 1000000ull)

struct line_spec {
	fzn_entry_level_t level;
	const char *subsystem;
	const char *text;
	uint64_t time_us;
};

/* A segment of a header and classic lines. */
static int write_classic(const char *path, const struct line_spec *l, size_t n, uint64_t pos)
{
	static char line[FZN_ENTRY_LINE_MAX];
	FILE *f = fopen(path, "w");
	size_t i;
	int ok;

	if (!f)
		return 0;
	ok = fputs("#fuzznet-log 1 machine=00000000000000000000000000000000 host=h\n", f) >= 0;
	for (i = 0; i < n && ok; i++) {
		fzn_entry_t e;
		size_t len = 0;

		memset(&e, 0, sizeof(e));
		strcpy(e.name.user, "root");
		strcpy(e.name.program, "netcfgd");
		e.name.pid = 7u;
		e.name.start_ms = 1u;
		e.name.position = pos + i;
		e.time_us = l[i].time_us;
		e.level = l[i].level;
		strcpy(e.subsystem, l[i].subsystem);
		e.text = (const uint8_t *)l[i].text;
		e.text_len = strlen(l[i].text);
		ok = fzn_entry_classic(&e, "h", line, sizeof(line), &len) == FZN_ENTRY_OK
		     && fwrite(line, 1u, len, f) == len;
	}
	return (fclose(f) == 0) && ok;
}

/* What the packed segment `path` holds, NUL-terminated in `back`. */
static const char *packed_text(const char *path)
{
	size_t n = unzstd(path, back, sizeof(back) - 1u);

	back[n] = '\0';
	return (const char *)back;
}

static int retain(const char *const *lines, size_t n, uint64_t now, size_t *removed,
                  size_t *repacked)
{
	fzn_retain_rule_t rules[4];
	size_t i;

	for (i = 0; i < n; i++)
		if (fzn_retain_parse(lines[i], strlen(lines[i]), &rules[i]) != FZN_RETAIN_OK)
			return 0;
	return fzn_log_pack_retain(top, "netcfgd", rules, n, &HASH, NULL, now, removed, repacked)
	       == FZN_LOG_PACK_OK;
}

static void test_entry_rules(void)
{
	const uint64_t now = 100u * DAY;
	const struct line_spec old_lines[] = {
		{ FZN_ENTRY_INFO, "apply", "old info", now - (41u * DAY) },
		{ FZN_ENTRY_DEBUG, "apply", "old debug", now - (41u * DAY) },
		{ FZN_ENTRY_ERROR, "apply", "old error", now - (41u * DAY) },
	};
	const struct line_spec new_lines[] = {
		{ FZN_ENTRY_DEBUG, "apply", "new debug", now - DAY - 1000u },
		{ FZN_ENTRY_INFO, "notes/sync", "new info", now - DAY - 1000u },
	};
	char a[160], b[160], c[160], za[200], zb[200], chain_path[160], want[100];
	uint8_t zero[32] = { 0 }, ha[32], hb[32], carry[32];
	size_t packed = 0, removed = 9, repacked = 9, k;

	snprintf(a, sizeof(a), "%s/netcfgd.%llu.20.log", top, (unsigned long long)(now - 40u * DAY));
	snprintf(b, sizeof(b), "%s/netcfgd.%llu.21.log", top, (unsigned long long)(now - DAY));
	snprintf(c, sizeof(c), "%s/netcfgd.%llu.22.log", top, (unsigned long long)(now - 1000u));
	snprintf(za, sizeof(za), "%s.zst", a);
	snprintf(zb, sizeof(zb), "%s.zst", b);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", top);
	CHECK(write_classic(a, old_lines, 3u, 0u) && write_classic(b, new_lines, 2u, 3u)
	              && fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, now - 10000u, 1000u, &packed)
	                         == FZN_LOG_PACK_OK
	              && packed == 2u && fzn_log_pack_verify(za, zero, &HASH, ha) == FZN_LOG_PACK_OK
	              && fzn_log_pack_verify(zb, ha, &HASH, hb) == FZN_LOG_PACK_OK,
	      "fixture: a segment forty days old and one a day old, packed and chained");
	for (k = 0; k < 32u; k++)
		snprintf(want + (k * 2u), 3u, "%02x", ha[k]);

	{
		const char *const r[] = { "prune netcfgd level=DT age 2d" };

		CHECK(retain(r, 1u, now, &removed, &repacked) && removed == 0u && repacked == 1u,
		      "debug older than two days: the old segment is repacked, nothing removed");
	}
	CHECK(strstr(packed_text(za), "old info") && strstr((char *)back, "old error")
	              && !strstr((char *)back, "old debug")
	              && strstr((char *)back, "#fuzznet-log-trailer 2 prev=")
	              && strstr((char *)back, "dropped=1\n") && strstr((char *)back, want)
	              && strstr((char *)back, "#fuzznet-log 1 machine="),
	      "the old debug line is gone, the rest and the header stay, under a version-2 "
	      "trailer naming the old hash and one line dropped");
	CHECK(fzn_log_pack_verify(za, zero, &HASH, carry) == FZN_LOG_PACK_OK
	              && memcmp(carry, ha, 32u) == 0
	              && fzn_log_pack_verify(zb, ha, &HASH, hb) == FZN_LOG_PACK_OK
	              && strstr(packed_text(zb), "new debug"),
	      "it verifies and carries its first hash, so the next still chains; the new debug "
	      "line, a day old, stays");

	{
		const char *const r[] = { "prune netcfgd age 30d", "keep netcfgd level=E age 90d" };

		CHECK(retain(r, 2u, now, &removed, &repacked) && removed == 0u && repacked == 1u
		              && !strstr(packed_text(za), "old info") && strstr((char *)back, "old error")
		              && strstr((char *)back, "dropped=2\n") && strstr((char *)back, want),
		      "a segment rule prunes the old segment and an entry rule keeps its error line, "
		      "so it is repacked again, two dropped in all, the first hash still named");
	}
	CHECK(fzn_log_pack_verify(za, zero, &HASH, carry) == FZN_LOG_PACK_OK
	              && memcmp(carry, ha, 32u) == 0,
	      "and still carries the hash it was first packed with");

	{
		const char *const r[] = { "prune netcfgd subsystem=notes count 0" };

		CHECK(retain(r, 1u, now, &removed, &repacked) && repacked == 1u
		              && !strstr(packed_text(zb), "new info") && strstr((char *)back, "new debug")
		              && fzn_log_pack_verify(zb, ha, &HASH, carry) == FZN_LOG_PACK_OK
		              && memcmp(carry, hb, 32u) == 0,
		      "a count over a subsystem drops the newer segment's notes line, which still "
		      "chains from the older");
	}

	/* A PACKED SEGMENT THAT DOES NOT VERIFY is kept whole, unread. */
	{
		const struct line_spec probe[] = {
			{ FZN_ENTRY_DEBUG, "probe", "a probe", now - DAY },
		};
		static uint8_t plain[1000], z[2000];
		char bad[160], line[200], hex[65];
		size_t zn, len = 0;
		struct stat before, after;
		FILE *f;

		snprintf(bad, sizeof(bad), "%s/netcfgd.%llu.23.log.zst", top,
		         (unsigned long long)(now - 50u * DAY));
		CHECK(write_classic(c, probe, 1u, 9u), "fixture: a debug line of its own subsystem");
		f = fopen(c, "rb");
		len = f ? fread(plain, 1u, 500u, f) : 0u;
		if (f)
			(void)fclose(f);
		memset(hex, '0', 64u);
		hex[64] = '\0';
		snprintf(line, sizeof(line), "#fuzznet-log-trailer 1 prev=%s hash=%s\n", hex, hex);
		memcpy(plain + len, line, strlen(line));
		zn = ZSTD_compress(z, sizeof(z), plain, len + strlen(line), 3);
		f = fopen(bad, "wb");
		CHECK(!ZSTD_isError(zn) && f && fwrite(z, 1u, zn, f) == zn && fclose(f) == 0
		              && stat(bad, &before) == 0,
		      "fixture: a packed segment whose trailer's hash is wrong");
		{
			const char *const r[] = { "prune netcfgd subsystem=probe age 0" };

			CHECK(retain(r, 1u, now, &removed, &repacked) && stat(bad, &after) == 0
			              && after.st_size == before.st_size && !exists(c),
			      "it is neither repacked nor removed; and the unpacked segment, its only "
			      "entry dropped, is removed");
		}
		(void)remove(bad);
	}
	CHECK(!exists(c), "the unpacked segment whose every entry went is gone");

	/* PART OF AN UNPACKED SEGMENT waits for its packing. */
	{
		const struct line_spec two[] = {
			{ FZN_ENTRY_DEBUG, "apply", "a debug", now - (5u * DAY) },
			{ FZN_ENTRY_INFO, "apply", "an info", now - (5u * DAY) },
		};
		/* Three days: the five-day-old debug line, not the newer segment's. */
		const char *const r[] = { "prune netcfgd level=D age 3d" };
		struct stat before, after;

		CHECK(write_classic(c, two, 2u, 10u) && stat(c, &before) == 0
		              && retain(r, 1u, now, &removed, &repacked) && stat(c, &after) == 0
		              && after.st_size == before.st_size,
		      "an unpacked segment some of whose lines go is left whole until it is packed");
	}

	/* EVERY ENTRY GONE: the segment is removed, and the newer still verifies. */
	{
		const char *const r[] = { "prune netcfgd level=E age 2d" };

		CHECK(retain(r, 1u, now, &removed, &repacked) && removed == 1u && !exists(za)
		              && fzn_log_pack_verify(zb, ha, &HASH, carry) == FZN_LOG_PACK_OK,
		      "the old segment, its last entry pruned, is removed; the newer verifies from "
		      "the prev it names");
	}
	/* NO ENTRY RULE: segments go whole, unread. */
	{
		const char *const r[] = { "prune netcfgd count 0" };

		CHECK(retain(r, 1u, now, &removed, &repacked) && removed == 2u && repacked == 0u
		              && !exists(zb) && !exists(c),
		      "with no entry rule, a segment rule removes whole segments");
	}
	CHECK(fzn_log_pack_retain(top, "a/b", NULL, 0u, &HASH, NULL, now, &removed, &repacked)
	              == FZN_LOG_PACK_ERR_MALFORMED,
	      "a program with a slash is refused");
	(void)remove(za);
	(void)remove(zb);
	(void)remove(c);
	(void)remove(a);
	(void)remove(b);
	(void)remove(chain_path);
}

/* ---- signed trailers, sec 482 ------------------------------------------- */

/* ---- thinned by the step, sec 1615 -------------------------------------- */

#define THIN_LINES 18u

/* How many times `needle` is in `hay`. */
static size_t times_in(const char *hay, const char *needle)
{
	size_t n = 0;

	while ((hay = strstr(hay, needle)) != NULL) {
		n++;
		hay++;
	}
	return n;
}

static void test_thinning(void)
{
	const uint64_t now = 100u * DAY, t0 = 59u * DAY, second = 1000000u;
	static char text[THIN_LINES * 2u][64];
	struct line_spec l[(THIN_LINES * 2u) + 2u];
	char a[160], za[200], chain_path[160], want[512];
	uint8_t zero[32] = { 0 }, ha[32], carry[32];
	size_t packed = 0, removed = 9, repacked = 9, i, n = 0;

	/* TWO LEGS, a line each ten seconds for three minutes: a latency and a
	 * loss that move -- the first leg's falling within each minute, so its
	 * least is not its first -- a count sent that only grows, and a field
	 * never measured. And an error line of the same subsystem a keep rule holds,
	 * and a line of another subsystem. */
	for (i = 0; i < THIN_LINES; i++) {
		(void)snprintf(text[i], sizeof(text[i]), "10.0.0.1:6290,%u,%u,%u,-",
		               (unsigned)(((i / 6u) * 60u) + 60u - ((i % 6u) * 10u)), (unsigned)(i % 3u),
		               (unsigned)(100u + i));
		l[n++] = (struct line_spec){ FZN_ENTRY_INFO, "metric/leg", text[i], t0 + (i * 10u * second) };
		(void)snprintf(text[THIN_LINES + i], sizeof(text[0]), "10.0.0.2:6290,%u,0,%u,-",
		               (unsigned)(5u + i), (unsigned)(7u * i));
		l[n++] = (struct line_spec){ FZN_ENTRY_INFO, "metric/leg", text[THIN_LINES + i],
		                             t0 + (i * 10u * second) + 1u };
	}
	l[n++] = (struct line_spec){ FZN_ENTRY_ERROR, "metric/leg", "10.0.0.1:6290,999,9,9,-",
	                             t0 + (5u * second) };
	l[n++] = (struct line_spec){ FZN_ENTRY_INFO, "apply", "kept as written", t0 + (6u * second) };
	snprintf(a, sizeof(a), "%s/netcfgd.%llu.30.log", top, (unsigned long long)(t0 + DAY));
	snprintf(za, sizeof(za), "%s.zst", a);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", top);
	CHECK(write_classic(a, l, n, 0u)
	              && fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, now - 10000u, 1000u, &packed)
	                         == FZN_LOG_PACK_OK
	              && packed == 1u && fzn_log_pack_verify(za, zero, &HASH, ha) == FZN_LOG_PACK_OK,
	      "fixture: two legs' figures every ten seconds for three minutes, forty days old");

	{
		const char *const r[] = { "thin netcfgd subsystem=metric age 1d every 1m",
			                  "keep netcfgd level=E age 90d" };

		CHECK(retain(r, 2u, now, &removed, &repacked) && removed == 0u && repacked == 1u,
		      "a thin rule by the minute repacks the segment");
	}
	(void)packed_text(za);
	CHECK(times_in((char *)back, " thin n=6 every=60 ") == 6u
	              && times_in((char *)back, "metric/leg") == 7u,
	      "each leg's six lines of each minute are one summary: six in all, and the error line");
	/* THE FIRST MINUTE OF THE FIRST LEG: latencies 60 down to 10, losses 0,1,2,0,1,2,
	 * sent 100..105, and the field never measured. */
	(void)snprintf(want, sizeof(want),
	               "10.0.0.1:6290,35,1,102,- thin n=6 every=60 from=%llu to=%llu min=10,0,100,- "
	               "max=60,2,105,- sum=210,6,615,- count=6,6,6,-",
	               (unsigned long long)t0, (unsigned long long)(t0 + (50u * second)));
	CHECK(strstr((char *)back, want) != NULL,
	      "a summary says each figure's mean, min, max, sum and count, and a field with none "
	      "as it was");
	CHECK(strstr((char *)back, "10.0.0.1:6290,999,9,9,-") && strstr((char *)back, "kept as written")
	              && !strstr((char *)back, "10.0.0.1:6290,50,1,101,-"),
	      "the line a keep rule holds stays as written, and so does another subsystem's; a "
	      "summed-up line is gone");
	CHECK(fzn_log_pack_verify(za, zero, &HASH, carry) == FZN_LOG_PACK_OK && memcmp(carry, ha, 32u) == 0
	              && strstr((char *)back, "dropped=30\n"),
	      "it verifies, carries its first hash, and counts the thirty lines fewer");

	{
		const char *const r[] = { "thin netcfgd subsystem=metric age 1d every 1m",
			                  "keep netcfgd level=E age 90d" };

		CHECK(retain(r, 2u, now, &removed, &repacked) && removed == 0u && repacked == 0u,
		      "thinned again by the same rule, nothing changes");
	}
	{
		const char *const r[] = { "thin netcfgd subsystem=metric age 1d every 1m",
			                  "thin netcfgd subsystem=metric age 30d every 1h",
			                  "keep netcfgd level=E age 90d" };

		CHECK(retain(r, 3u, now, &removed, &repacked) && repacked == 1u,
		      "a second rung, by the hour past thirty days, repacks it again");
	}
	(void)packed_text(za);
	/* THE HOUR OF THE FIRST LEG, summed up from the three minutes' summaries,
	 * says exactly what one sum over its eighteen lines would. */
	(void)snprintf(want, sizeof(want),
	               "10.0.0.1:6290,95,1,108,- thin n=18 every=3600 from=%llu to=%llu "
	               "min=10,0,100,- max=180,2,117,- sum=1710,18,1953,- count=18,18,18,-",
	               (unsigned long long)t0, (unsigned long long)(t0 + (170u * second)));
	CHECK(strstr((char *)back, want) != NULL && times_in((char *)back, " thin n=18 every=3600 ") == 2u
	              && times_in((char *)back, " thin ") == 2u,
	      "the coarser step's summary of summaries is exact: one per leg for the hour");
	(void)snprintf(want, sizeof(want),
	               "10.0.0.2:6290,13,0,59,- thin n=18 every=3600 from=%llu to=%llu "
	               "min=5,0,0,- max=22,0,119,- sum=243,0,1071,- count=18,18,18,-",
	               (unsigned long long)(t0 + 1u), (unsigned long long)(t0 + (170u * second) + 1u));
	CHECK(strstr((char *)back, want) != NULL, "and the second leg's");
	CHECK(fzn_log_pack_verify(za, zero, &HASH, carry) == FZN_LOG_PACK_OK && memcmp(carry, ha, 32u) == 0
	              && strstr((char *)back, "dropped=34\n"),
	      "and it still verifies from its first hash, thirty-four lines fewer");

	(void)remove(za);
	(void)remove(a);
	(void)remove(chain_path);
}

static void test_signed_trailers(void)
{
	static const uint64_t SETTLE = 10u * 1000000u;
	char a[160], b[160], c[160], za[200], zb[200], zc[200], chain_path[160];
	uint8_t zero[32] = { 0 }, h[32], other[32], key[32];
	fzn_log_pack_signer_t signer;
	fzn_log_pack_report_t report;
	size_t packed = 0, n;
	int is_signed = 0;

	memset(toy_key, 0x5a, sizeof(toy_key));
	memcpy(signer.key, toy_key, 32u);
	signer.sign = &SIGN;
	snprintf(a, sizeof(a), "%s/netcfgd.1000000.30.log", top);
	snprintf(b, sizeof(b), "%s/netcfgd.2000000.31.log", top);
	snprintf(za, sizeof(za), "%s.zst", a);
	snprintf(zb, sizeof(zb), "%s.zst", b);
	snprintf(c, sizeof(c), "%s/netcfgd.3000000.32.log", top);
	snprintf(zc, sizeof(zc), "%s.zst", c);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", top);

	/* THE OLDER UNSIGNED, as a segment packed before signing was; THE NEWER
	 * SIGNED. One chain through both. */
	CHECK(make_segment(a, 3000u)
	              && fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, 1000000u + SETTLE, SETTLE,
	                                  &packed) == FZN_LOG_PACK_OK
	              && packed == 1u && make_segment(b, 4000u)
	              && fzn_log_pack_dir(top, "netcfgd", &HASH, &signer, 2000000u + SETTLE, SETTLE,
	                                  &packed) == FZN_LOG_PACK_OK
	              && packed == 1u,
	      "fixture: an unsigned segment and a signed one after it");
	n = unzstd(zb, back, sizeof(back) - 1u);
	back[n] = '\0';
	CHECK(strstr((char *)back, " key=5a5a5a") && strstr((char *)back, " sig="),
	      "the signed trailer carries the key and a signature");
	CHECK(fzn_log_pack_verify_signed(za, zero, &HASH, &SIGN, h, &is_signed, key)
	                      == FZN_LOG_PACK_OK
	              && !is_signed
	              && fzn_log_pack_verify_signed(zb, h, &HASH, &SIGN, other, &is_signed, key)
	                         == FZN_LOG_PACK_OK
	              && is_signed && memcmp(key, toy_key, 32u) == 0,
	      "the unsigned one verifies unsigned, the signed one signed by its key");
	CHECK(fzn_log_pack_verify(zb, h, &HASH, other) == FZN_LOG_PACK_OK,
	      "a reader that does not check signatures still reads a signed trailer");
	/* WITHIN A BOUND, sec 750: the segment as unpacked, trailer and all,
	 * verifies within its own length, and a byte less is too large. A
	 * frame that unpacks far past its bound is stopped as too large. */
	{
		static uint8_t flood[4u << 20], z[1u << 16];
		size_t zn;
		FILE *f;

		n = unzstd(zb, back, sizeof(back) - 1u);
		CHECK(n > 4000u
		              && fzn_log_pack_verify_signed_within(zb, h, &HASH, &SIGN, n, other,
		                                                   &is_signed, key)
		                         == FZN_LOG_PACK_OK
		              && is_signed
		              && fzn_log_pack_verify_signed_within(zb, h, &HASH, &SIGN, n - 1u, other,
		                                                   &is_signed, key)
		                         == FZN_LOG_PACK_ERR_TOO_LARGE,
		      "a segment did not verify within its unpacked length, or did within a byte less");
		/* IN STEPS, sec 751: 1000 bytes at a time, as many steps as the
		 * length says, and the answer the whole check gives. Let go part
		 * way, it closes, and may be let go again. */
		{
			static fzn_log_pack_verifying_t v;
			uint8_t stepped[32];
			size_t steps = 0;
			int done = 0, signed_step = 0;
			fzn_log_pack_err_t e;

			e = fzn_log_pack_verify_begin(&v, zb, h, &HASH, &SIGN, n);
			while (e == FZN_LOG_PACK_OK && !done && steps < 100000u) {
				e = fzn_log_pack_verify_step(&v, 1000u, &done, stepped, &signed_step, key);
				steps++;
			}
			CHECK(e == FZN_LOG_PACK_OK && done && signed_step && memcmp(stepped, other, 32u) == 0
			              && steps >= n / 1000u && steps <= n / 1000u + 2u,
			      "a segment verified in steps of 1000 did not take as many, or ended otherwise");
			CHECK(fzn_log_pack_verify_begin(&v, zb, h, &HASH, &SIGN, n) == FZN_LOG_PACK_OK
			              && fzn_log_pack_verify_step(&v, 1000u, &done, stepped, &signed_step, key)
			                         == FZN_LOG_PACK_OK
			              && !done,
			      "fixture: a verification one step in");
			fzn_log_pack_verify_end(&v);
			fzn_log_pack_verify_end(&v);
			CHECK(v.in == NULL && v.dc == NULL
			              && fzn_log_pack_verify_step(&v, 1000u, &done, stepped, &signed_step, key)
			                         == FZN_LOG_PACK_ERR_MALFORMED,
			      "a verification let go was still open, or stepped");
		}
		memset(flood, 'a', sizeof(flood));
		zn = ZSTD_compress(z, sizeof(z), flood, sizeof(flood), 19);
		f = fopen(zc, "wb");
		CHECK(!ZSTD_isError(zn) && zn < 4096u && f && fwrite(z, 1u, zn, f) == zn
		              && fclose(f) == 0,
		      "fixture: 4 MiB packed into a few hundred bytes");
		CHECK(fzn_log_pack_verify_signed_within(zc, h, &HASH, &SIGN, 1u << 20, other, &is_signed,
		                                        key)
		                      == FZN_LOG_PACK_ERR_TOO_LARGE
		              && fzn_log_pack_verify_signed(zc, h, &HASH, &SIGN, other, &is_signed, key)
		                         == FZN_LOG_PACK_ERR_CHAIN,
		      "a flood was not stopped as too large, or unbounded read as anything but no trailer");
		(void)remove(zc);
	}
	CHECK(fzn_log_pack_check(top, "netcfgd", &HASH, &SIGN, &report) == FZN_LOG_PACK_OK
	              && report.segments == 2u && report.signed_count == 1u && !report.signers_differ
	              && memcmp(report.signer, toy_key, 32u) == 0,
	      "the directory's chain holds, one of two signed, by the key");

	/* THE OLDEST HELD, UNDER ANOTHER'S NAME, sec 2210: nothing before it proves its place,
	 * and only the line that says its name can. */
	{
		char moved[200];

		snprintf(moved, sizeof(moved), "%s/netcfgd.900000.30.log.zst", top);
		CHECK(rename(za, moved) == 0
		              && fzn_log_pack_check(top, "netcfgd", &HASH, &SIGN, &report) == FZN_LOG_PACK_ERR_CHAIN
		              && strstr(report.broken, "netcfgd.900000.30") && rename(moved, za) == 0,
		      "the oldest segment under another's name was reported sound");
	}

	/* A THIRD SEGMENT SIGNED BY ANOTHER KEY: the chain holds, and the
	 * report says two keys signed. */
	{
		static uint8_t key2[32];
		static fzn_sign_ops_t SIGN2 = { toy_verify, toy_sign, key2 };
		fzn_log_pack_signer_t second;

		memset(key2, 0x6b, sizeof(key2));
		memcpy(second.key, key2, 32u);
		second.sign = &SIGN2;
		CHECK(make_segment(c, 2000u)
		              && fzn_log_pack_dir(top, "netcfgd", &HASH, &second, 3000000u + SETTLE,
		                                  SETTLE, &packed) == FZN_LOG_PACK_OK
		              && packed == 1u
		              && fzn_log_pack_check(top, "netcfgd", &HASH, &SIGN, &report)
		                         == FZN_LOG_PACK_OK
		              && report.segments == 3u && report.signed_count == 2u
		              && report.signers_differ,
		      "a segment signed by a second key did not read as two signers");
	}

	/* A SIGNATURE CHANGED, the chain untouched: only the signature can
	 * refuse it. */
	{
		static uint8_t z[400000];
		char *sig;
		size_t zn;
		FILE *f;

		n = unzstd(zb, back, sizeof(back) - 1u);
		back[n] = '\0';
		sig = strstr((char *)back, " sig=");
		CHECK(sig != NULL, "fixture: the signature is there to change");
		if (sig)
			sig[5] = sig[5] == '0' ? '1' : '0';
		zn = ZSTD_compress(z, sizeof(z), back, n, 3);
		f = fopen(zb, "wb");
		CHECK(!ZSTD_isError(zn) && f && fwrite(z, 1u, zn, f) == zn && fclose(f) == 0,
		      "fixture: the segment written back with its signature changed");
		CHECK(fzn_log_pack_verify(zb, h, &HASH, other) == FZN_LOG_PACK_OK
		              && fzn_log_pack_verify_signed(zb, h, &HASH, &SIGN, other, &is_signed, key)
		                         == FZN_LOG_PACK_ERR_SIGNATURE,
		      "a changed signature is refused, though the chain still holds");
		CHECK(fzn_log_pack_check(top, "netcfgd", &HASH, &SIGN, &report)
		                      == FZN_LOG_PACK_ERR_SIGNATURE
		              && report.segments == 1u && strstr(report.broken, "netcfgd.2000000.31"),
		      "the directory check stops at the changed one and names it");
	}
	CHECK(fzn_log_pack_check(top, "a/b", &HASH, &SIGN, &report) == FZN_LOG_PACK_ERR_MALFORMED,
	      "a program with a slash is refused");
	(void)remove(za);
	(void)remove(zb);
	(void)remove(zc);
	(void)remove(a);
	(void)remove(b);
	(void)remove(c);
	(void)remove(chain_path);
}

/* The archive test's caller, letting every fossil go but the oldest. */
static int not_the_oldest(void *ctx, const char *name)
{
	(void)ctx;
	return strstr(name, "netcfgd.1000000.") == NULL;
}

/* THE FOSSIL CLASS, sec 588: packed segments an archive rule marks and no
 * keep rule keeps, moved into the archive, where they verify alone; a plain
 * segment waits to be packed. */
static void test_archive(void)
{
	static const uint64_t SETTLE = 10u * 1000000u;
	static const char *const NAME[4] = { "netcfgd.1000000.40.log", "netcfgd.2000000.41.log",
		                             "netcfgd.3000000.42.log", "netcfgd.4000000.43.log" };
	char path[4][200], zpath[4][220], fossil[3][260], archive[100], chain_path[160];
	fzn_retain_rule_t rules[2];
	fzn_log_pack_report_t report;
	size_t packed = 0, archived = 9, i;
	int ok = 1;

	snprintf(archive, sizeof(archive), "%s/archive", top);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", top);
	for (i = 0; i < 4u; i++) {
		snprintf(path[i], sizeof(path[i]), "%s/%s", top, NAME[i]);
		snprintf(zpath[i], sizeof(zpath[i]), "%s.zst", path[i]);
	}
	for (i = 0; i < 3u; i++) {
		snprintf(fossil[i], sizeof(fossil[i]), "%s/%s.zst", archive, NAME[i]);
		ok = ok && make_segment(path[i], 2000u + i)
		     && fzn_log_pack_dir(top, "netcfgd", &HASH, NULL, (i + 1u) * 1000000u + SETTLE,
		                         SETTLE, &packed) == FZN_LOG_PACK_OK
		     && packed == 1u;
	}
	CHECK(ok && make_segment(path[3], 1000u), "fixture: three packed segments and a plain one");

	CHECK(fzn_retain_parse("archive * count 1", 17u, &rules[0]) == FZN_RETAIN_OK
	              && fzn_retain_parse("keep * count 3", 14u, &rules[1]) == FZN_RETAIN_OK
	              && fzn_log_pack_archive(top, "netcfgd", rules, 2u, archive, 5000000u, &archived)
	                         == FZN_LOG_PACK_OK
	              && archived == 1u && access(fossil[0], F_OK) == 0
	              && access(zpath[0], F_OK) != 0 && access(zpath[1], F_OK) == 0,
	      "a keep rule did not hold the segments it covers, or the oldest was not moved");
	CHECK(fzn_log_pack_archive(top, "netcfgd", rules, 1u, archive, 5000000u, &archived)
	                      == FZN_LOG_PACK_OK
	              && archived == 2u && access(fossil[1], F_OK) == 0
	              && access(fossil[2], F_OK) == 0 && access(path[3], F_OK) == 0,
	      "the packed segments past the limit were not moved, or the plain one was");
	CHECK(fzn_log_pack_check(archive, "netcfgd", &HASH, &SIGN, &report) == FZN_LOG_PACK_OK
	              && report.segments == 3u,
	      "the archive did not verify alone, its three segments one chain");
	CHECK(fzn_retain_parse("archive * count 0", 17u, &rules[0]) == FZN_RETAIN_OK
	              && fzn_log_pack_archive(top, "netcfgd", rules, 1u, archive, 5000000u, &archived)
	                         == FZN_LOG_PACK_OK
	              && archived == 0u && access(path[3], F_OK) == 0,
	      "a plain segment an archive rule marks was moved before it was packed");
	CHECK(fzn_log_pack_archive(top, "netcfgd", rules, 1u, "", 5000000u, &archived)
	              == FZN_LOG_PACK_ERR_MALFORMED,
	      "an archive of no name was taken");
	/* THE PLAN, AND A FOSSIL HELD BACK, sec 592: every fossil the rule
	 * removes named, none removed; then all go but the one refused. */
	{
		static char names[4][FZN_LOG_PACK_NAME_MAX];
		size_t n_names = 0, gone = 0, repacked = 0;

		CHECK(fzn_retain_parse("prune * count 0", 15u, &rules[0]) == FZN_RETAIN_OK
		              && fzn_log_pack_plan(archive, "netcfgd", rules, 1u, 5000000u, names, 4u,
		                                   &n_names)
		                         == FZN_LOG_PACK_OK
		              && n_names == 3u && access(fossil[0], F_OK) == 0,
		      "the plan did not name the three fossils, or removed one");
		CHECK(fzn_log_pack_retain_held(archive, "netcfgd", rules, 1u, &HASH, NULL, 5000000u,
		                               not_the_oldest, NULL, &gone, &repacked)
		                      == FZN_LOG_PACK_OK
		              && gone == 2u && access(fossil[0], F_OK) == 0
		              && access(fossil[1], F_OK) != 0 && access(fossil[2], F_OK) != 0,
		      "a fossil the caller held back was removed, or the others were not");
		snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", archive);
		(void)remove(chain_path);
		snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", top);
	}
	for (i = 0; i < 3u; i++)
		(void)remove(fossil[i]);
	(void)remove(path[3]);
	/* AND THE PLAIN ONE IN THE ARCHIVE, where a run that moves it -- the
	 * sabotage of the packed-only guard -- leaves it. */
	{
		char plain[260];

		snprintf(plain, sizeof(plain), "%s/%s", archive, NAME[3]);
		(void)remove(plain);
	}
	(void)remove(chain_path);
	CHECK(rmdir(archive) == 0, "the archive held something else, or would not go");
}

/* THREE HUNDRED SEGMENTS, sec 704: packed in one pass, the chain checked
 * whole, and a count rule keeping exactly the newest ten. Each pass read
 * the first 256 the directory listed, in no order: past that the chain
 * read as broken and the count ranked a subset. */
static void test_three_hundred_segments(void)
{
	static const uint64_t SETTLE = 10u * 1000000u;
	char dir[128], path[200], chain_path[160];
	fzn_retain_rule_t rule;
	fzn_log_pack_report_t report;
	size_t packed = 0, removed = 0, repacked = 0, i, left = 0;
	int made = 1;

	snprintf(dir, sizeof(dir), "%s/many", top);
	CHECK(mkdir(dir, 0700) == 0, "fixture: a directory of its own");
	for (i = 0; i < 300u && made; i++) {
		snprintf(path, sizeof(path), "%s/netcfgd.%zu.%zu.log", dir, 1000000u + i * 1000u, i);
		made = make_segment(path, 200u) != 0u;
	}
	CHECK(made, "fixture: 300 segments");
	CHECK(fzn_log_pack_dir(dir, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE, &packed)
	                      == FZN_LOG_PACK_OK
	              && packed == 300u,
	      "the 300 settled segments were not all packed in one pass");
	CHECK(fzn_log_pack_check(dir, "netcfgd", &HASH, &SIGN, &report) == FZN_LOG_PACK_OK
	              && report.segments == 300u,
	      "the chain over 300 segments did not hold whole");
	CHECK(fzn_retain_parse("prune * count 10", 16u, &rule) == FZN_RETAIN_OK
	              && fzn_log_pack_retain(dir, "netcfgd", &rule, 1u, &HASH, NULL, 9000000u,
	                                     &removed, &repacked)
	                         == FZN_LOG_PACK_OK
	              && removed == 290u,
	      "a count rule over 300 segments did not prune all but ten");
	for (i = 0; i < 300u; i++) {
		snprintf(path, sizeof(path), "%s/netcfgd.%zu.%zu.log.zst", dir, 1000000u + i * 1000u, i);
		if (exists(path)) {
			left += i >= 290u;
			(void)remove(path);
		}
	}
	CHECK(left == 10u, "the ten kept are not the newest ten");
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", dir);
	(void)remove(chain_path);
	CHECK(rmdir(dir) == 0, "the directory of 300 did not empty");
}

/* THE PASS IN STEPS, sec 2085: three segments of 300000 bytes packed a
 * budget at a time, the same chain as one call makes; each step bounded,
 * so a daemon's loop answers between them; the chain locked against
 * another instance between steps; and a pass let go part way leaves the
 * segment under way unpacked and whole, for the next pass. */
static void test_steps(void)
{
	static const uint64_t SETTLE = 10u * 1000000u;
	static const size_t SIZE = 300000u;
	static fzn_log_pack_stepping_t s;
	char dir[96], path[3][160], z[3u * 160u + 8u], chain_path[128], text[80];
	uint8_t zero[32] = { 0 }, h[3][32], want[32], prev[32];
	size_t packed = 0, i, steps = 0, longest = 0;
	int done = 0, all_made = 1, first_done = -1;
	fzn_log_pack_err_t err;
	FILE *f;

	snprintf(dir, sizeof(dir), "%s/steps", top);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", dir);
	CHECK(mkdir(dir, 0700) == 0, "fixture: a directory of its own");
	for (i = 0; i < 3u; i++) {
		snprintf(path[i], sizeof(path[i]), "%s/netcfgd.%zu.%zu.log", dir, 1000000u + i * 1000u, i);
		all_made &= make_segment(path[i], SIZE) == SIZE;
	}
	CHECK(all_made, "fixture: three segments of 300000 bytes");

	/* LET GO PART WAY: nothing packed, nothing part-written, the lock back. */
	CHECK(fzn_log_pack_dir_begin(&s, dir, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE)
	              == FZN_LOG_PACK_OK
	              && fzn_log_pack_dir_step(&s, FZN_LOG_PACK_CHUNK, &done, &packed) == FZN_LOG_PACK_OK
	              && !done && packed == 0u,
	      "a pass begun takes one step and is not done");
	CHECK(fzn_log_pack_dir_begin(&s, dir, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE)
	              == FZN_LOG_PACK_ERR_MALFORMED,
	      "a second pass on the same struct is refused while one is on");
	/* ANOTHER INSTANCE, a process of its own, finds the chain locked
	 * between the steps and packs nothing. */
	{
		pid_t child = fork();

		if (child == 0) {
			size_t other = 9;

			_exit(fzn_log_pack_dir(dir, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE, &other)
			                      == FZN_LOG_PACK_OK
			              && other == 0u
			      ? 0
			      : 1);
		} else {
			int st = 0;

			CHECK(child > 0 && waitpid(child, &st, 0) == child && WIFEXITED(st)
			              && WEXITSTATUS(st) == 0,
			      "another instance packs nothing while a stepped pass holds the chain");
		}
	}
	fzn_log_pack_dir_end(&s);
	snprintf(z, sizeof(z), "%s.zst.new", path[0]);
	CHECK(exists(path[0]) && !exists(z) && s.on == 0,
	      "a pass let go part way leaves the segment whole and no part-written file");

	/* THE WHOLE PASS, a chunk a step. */
	err = fzn_log_pack_dir_begin(&s, dir, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE);
	done = 0;
	while (err == FZN_LOG_PACK_OK && !done && steps < 1000u) {
		const size_t was = packed;

		err = fzn_log_pack_dir_step(&s, FZN_LOG_PACK_CHUNK, &done, &packed);
		steps++;
		if (packed > was && first_done < 0)
			first_done = (int)steps;
		if (packed - was > longest)
			longest = packed - was;
	}
	CHECK(err == FZN_LOG_PACK_OK && done && packed == 3u, "the stepped pass packed all three");
	/* EACH STEP BOUNDED: a segment is read once and unpacked once, about
	 * twice its size in work, and a step does a chunk, so packing the
	 * first took some ten steps; a step that ignored its budget would have
	 * packed it, or all three, in one. */
	CHECK(first_done >= (int)((2u * SIZE) / FZN_LOG_PACK_CHUNK) && longest == 1u
	              && steps >= (6u * SIZE) / FZN_LOG_PACK_CHUNK,
	      "a step did more than its budget");
	memcpy(prev, zero, sizeof(prev));
	for (i = 0; i < 3u; i++) {
		snprintf(z, sizeof(z), "%s.zst", path[i]);
		chain(seg, SIZE + name_after(SIZE, strrchr(z, '/') + 1), prev, want);
		CHECK(!exists(path[i]) && fzn_log_pack_verify(z, prev, &HASH, h[i]) == FZN_LOG_PACK_OK
		              && memcmp(h[i], want, 32u) == 0,
		      "each segment packed in steps chains from the one before, as in one call");
		memcpy(prev, h[i], sizeof(prev));
		(void)remove(z);
	}
	f = fopen(chain_path, "r");
	CHECK(f && fgets(text, sizeof(text), f) && strlen(text) == 65u, "the chain file holds a hash");
	if (f)
		(void)fclose(f);
	{
		char hex[65];
		size_t k;

		for (k = 0; k < 32u; k++)
			snprintf(hex + 2u * k, 3u, "%02x", h[2][k]);
		CHECK(strncmp(text, hex, 64u) == 0, "and it is the newest segment's, kept as the steps went");
	}
	CHECK(fzn_log_pack_dir_step(&s, FZN_LOG_PACK_CHUNK, &done, &packed) == FZN_LOG_PACK_OK && done,
	      "a step after the pass is done answers done");
	(void)remove(chain_path);
	CHECK(rmdir(dir) == 0, "the directory of the steps did not empty");
}

/* `from` as `to`, whole. */
static int copied(const char *from, const char *to)
{
	static uint8_t b[400000];
	FILE *in = fopen(from, "rb"), *out = fopen(to, "wb");
	size_t n = in ? fread(b, 1u, sizeof(b), in) : 0u;
	int ok = in && out && n < sizeof(b) && fwrite(b, 1u, n, out) == n;

	if (in)
		(void)fclose(in);
	return out && fclose(out) == 0 && ok;
}

/* A PASS CUT SHORT, sec 2219: between the packed file's renaming and the
 * chain, or between that and the segment's removal, and one whose removal
 * failed. Packed again, the segment named itself as the one before it, and
 * the chain was broken there for good. */
static void test_cut_short(void)
{
	static const uint64_t SETTLE = 10u * 1000000u;
	static fzn_log_pack_stepping_t s;
	fzn_log_pack_report_t report;
	char dir[96], path[5][160], z[5][168], aside[128], chain_path[128], chain_was[128];
	size_t packed = 0, i, steps = 0;
	int done = 0;
	fzn_log_pack_err_t err;

	snprintf(dir, sizeof(dir), "%s/cut", top);
	snprintf(aside, sizeof(aside), "%s/aside", dir);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", dir);
	snprintf(chain_was, sizeof(chain_was), "%s/chain-was", dir);
	CHECK(mkdir(dir, 0700) == 0, "fixture: a directory of its own");
	for (i = 0; i < 5u; i++) {
		snprintf(path[i], sizeof(path[i]), "%s/netcfgd.%zu.%zu.log", dir, 1000000u + i * 1000u, i);
		snprintf(z[i], sizeof(z[i]), "%s/netcfgd.%zu.%zu.log.zst", dir, 1000000u + i * 1000u, i);
	}
#define PASS() fzn_log_pack_dir(dir, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE, &packed)
#define HELD(n)                                                                                \
	(fzn_log_pack_check(dir, "netcfgd", &HASH, &SIGN, &report) == FZN_LOG_PACK_OK          \
	 && report.segments == (n))
	CHECK(make_segment(path[0], 30000u) && copied(path[0], aside) && PASS() == FZN_LOG_PACK_OK && packed == 1u
	              && rename(aside, path[0]) == 0 && make_segment(path[1], 200u),
	      "fixture: one packed and in the chain, its segment left, and another after it");
	err = fzn_log_pack_dir_begin(&s, dir, "netcfgd", &HASH, NULL, 9000000u + SETTLE, SETTLE);
	while (err == FZN_LOG_PACK_OK && !done && ++steps < 100u)
		err = fzn_log_pack_dir_step(&s, 1000u, &done, &packed);
	CHECK(err == FZN_LOG_PACK_OK && done && packed == 1u && s.found == 1u && steps > 20u,
	      "the one packed already was packed again, or checked in one step");
	CHECK(!exists(path[0]) && !exists(path[1]) && HELD(2u), "after a removal cut short the chain does not hold");

	CHECK(copied(chain_path, chain_was) && make_segment(path[2], 300u) && copied(path[2], aside)
	              && PASS() == FZN_LOG_PACK_OK && rename(aside, path[2]) == 0 && rename(chain_was, chain_path) == 0
	              && make_segment(path[3], 400u),
	      "fixture: one packed that the chain has not come to");
	CHECK(PASS() == FZN_LOG_PACK_OK && packed == 1u && !exists(path[2]) && !exists(path[3]) && HELD(4u),
	      "after a pass cut short before the chain, it does not hold");

	/* NOT WHOLE, or packed as another: packed afresh. */
	CHECK(make_segment(path[4], 500u) && copied(z[3], z[4]) && PASS() == FZN_LOG_PACK_OK && packed == 1u
	              && !exists(path[4]) && HELD(5u) && strstr(packed_text(z[4]), "netcfgd.1004000.4.log.zst"),
	      "another segment's packed file was taken for this one's");
	CHECK(make_segment(path[4], 500u) && truncate(z[4], 40) == 0 && PASS() == FZN_LOG_PACK_OK && packed == 1u
	              && !exists(path[4]) && packed_text(z[4])[0] == 'a',
	      "a packed file that is not whole was taken for the segment");
#undef PASS
#undef HELD
	for (i = 0; i < 5u; i++) {
		(void)remove(path[i]);
		(void)remove(z[i]);
	}
	(void)remove(chain_path);
	CHECK(rmdir(dir) == 0, "the directory of the passes cut short did not empty");
}

/* THE RULES WHERE SOMETHING IS DUE, sec 2219: a segment is read once, and
 * again only as a line of it falls due, as it changes, or as the rules do;
 * in steps that each do a budget's worth; and what goes is what goes in one
 * call. */
static int rules_pass(const char *dir, fzn_log_pack_judged_t *judged, const char *const *lines, size_t n,
                      uint64_t now, uint64_t budget, size_t *steps, fzn_log_pack_retained_t *got)
{
	fzn_retain_rule_t rules[4];
	fzn_log_pack_retaining_t *pass;
	fzn_log_pack_err_t err;
	int done = 0;
	size_t i;

	memset(got, 0, sizeof(*got));
	for (i = 0; i < n; i++)
		if (fzn_retain_parse(lines[i], strlen(lines[i]), &rules[i]) != FZN_RETAIN_OK)
			return 0;
	err = fzn_log_pack_retain_begin(&pass, dir, "netcfgd", rules, n, &HASH, NULL, now, NULL, NULL, judged);
	for (*steps = 0; err == FZN_LOG_PACK_OK && !done && *steps < 100000u; ++*steps)
		err = fzn_log_pack_retain_step(pass, budget, &done, got);
	fzn_log_pack_retain_end(pass);
	return err == FZN_LOG_PACK_OK && done;
}

static void test_rules_where_due(void)
{
	static struct line_spec many[2000];
	const uint64_t now = 100u * DAY, hour = DAY / 24u;
	const char *const debug[] = { "prune netcfgd level=D age 10d" };
	const char *const info[] = { "prune netcfgd level=I age 60d" };
	const char *const counted[] = { "prune netcfgd level=D age 10d", "prune netcfgd level=I count 3000" };
	fzn_log_pack_judged_t *judged = fzn_log_pack_judged_new();
	fzn_log_pack_retained_t got;
	fzn_log_pack_report_t report;
	fzn_log_pack_retaining_t *pass;
	fzn_retain_rule_t rule;
	char dir[96], path[4][160], z[4][168], chain_path[128], part[180];
	size_t packed = 0, steps = 0, i, k;
	const uint64_t closed[4] = { now - 40u * DAY, now - 5u * DAY, now - DAY, now - 2u * hour };
	int ok = 1, done = 0;

	snprintf(dir, sizeof(dir), "%s/due", top);
	snprintf(chain_path, sizeof(chain_path), "%s/netcfgd.chain", dir);
	CHECK(judged && mkdir(dir, 0700) == 0, "fixture: a directory of its own");
	for (i = 0; i < 4u; i++) {
		snprintf(path[i], sizeof(path[i]), "%s/netcfgd.%llu.%zu.log", dir, (unsigned long long)closed[i], i);
		snprintf(z[i], sizeof(z[i]), "%s/netcfgd.%llu.%zu.log.zst", dir, (unsigned long long)closed[i], i);
	}
#define SEGMENT(at)                                                                            \
	do {                                                                                   \
		for (k = 0; k < 2000u; k++) {                                                  \
			many[k].level = k % 2u ? FZN_ENTRY_INFO : FZN_ENTRY_DEBUG;             \
			many[k].subsystem = "apply";                                           \
			many[k].text = k % 2u ? "an info" : "a debug";                         \
			many[k].time_us = closed[at] - 1000000u + k;                           \
		}                                                                              \
		ok = ok && write_classic(path[at], many, 2000u, 0u);                           \
	} while (0)
	for (i = 0; i < 3u; i++)
		SEGMENT(i);
	CHECK(ok && fzn_log_pack_dir(dir, "netcfgd", &HASH, NULL, now, 1000u, &packed) == FZN_LOG_PACK_OK && packed == 3u,
	      "fixture: three segments, forty days old, five and one");

	/* LET GO PART WAY, as it packs one again: nothing left, and nothing known. */
	CHECK(fzn_retain_parse(debug[0], strlen(debug[0]), &rule) == FZN_RETAIN_OK
	              && fzn_log_pack_retain_begin(&pass, dir, "netcfgd", &rule, 1u, &HASH, NULL, now, NULL, NULL, judged)
	                         == FZN_LOG_PACK_OK,
	      "a pass begun");
	snprintf(part, sizeof(part), "%s/netcfgd.%llu.0.log.zst.new", dir, (unsigned long long)closed[0]);
	while (!done && !exists(part) && fzn_log_pack_retain_step(pass, 1000u, &done, &got) == FZN_LOG_PACK_OK)
		;
	CHECK(!done && exists(part), "fixture: the oldest part packed again");
	fzn_log_pack_retain_end(pass);
	CHECK(!exists(part) && exists(z[0]) && strstr(packed_text(z[0]), "a debug"), "a pass let go part way left something");

	CHECK(rules_pass(dir, judged, debug, 1u, now, 1000u, &steps, &got) && got.read == 3u && got.repacked == 1u
	              && !got.removed,
	      "not every segment was read the first time");
	CHECK(steps > 500u, "a step did more than its budget");
	CHECK(!strstr(packed_text(z[0]), "a debug") && strstr((char *)back, "an info")
	              && strstr((char *)back, "dropped=1000\n") && strstr(packed_text(z[1]), "a debug"),
	      "in steps, other lines went than in one call");
	CHECK(fzn_log_pack_check(dir, "netcfgd", &HASH, &SIGN, &report) == FZN_LOG_PACK_OK && report.segments == 3u,
	      "the chain does not hold after a pass in steps");
	CHECK(rules_pass(dir, judged, debug, 1u, now + 1000u, 1000u, &steps, &got) && !got.read && got.passed == 3u
	              && steps == 1u,
	      "with nothing due, segments were read");
	/* TEN DAYS after the second's lines, and an hour's lag. */
	CHECK(rules_pass(dir, judged, debug, 1u, now + 5u * DAY + hour / 2u, 1000u, &steps, &got) && !got.read,
	      "a segment was read for its first line due, and would be for each of them");
	CHECK(rules_pass(dir, judged, debug, 1u, now + 5u * DAY + hour + 1u, 1000u, &steps, &got) && got.read == 1u
	              && got.passed == 2u && got.repacked == 1u && !strstr(packed_text(z[1]), "a debug")
	              && strstr(packed_text(z[2]), "a debug"),
	      "a segment was not read when a line of it was due, or others were");
	CHECK(rules_pass(dir, judged, info, 1u, now, 1000u, &steps, &got) && got.read == 3u, "other rules were not applied");
	CHECK(rules_pass(dir, judged, counted, 2u, now, 1000u, &steps, &got) && got.read == 3u && !got.repacked,
	      "rules that count were not applied");
	CHECK(rules_pass(dir, judged, counted, 2u, now, 1000u, &steps, &got) && !got.read, "nor remembered");
	SEGMENT(3);
	CHECK(ok && rules_pass(dir, judged, counted, 2u, now, 1000u, &steps, &got) && got.read == 4u && got.removed == 1u
	              && !exists(z[0]),
	      "a new segment did not move the count over the older ones");
	CHECK(rules_pass(dir, judged, debug, 1u, now, 1000u, &steps, &got) && got.read == 3u
	              && fzn_log_pack_dir(dir, "netcfgd", &HASH, NULL, now, 1000u, &packed) == FZN_LOG_PACK_OK && packed == 1u
	              && rules_pass(dir, judged, debug, 1u, now, 1000u, &steps, &got) && got.read == 1u && got.passed == 2u,
	      "one packed since was not read, or the others were");
	fzn_log_pack_judged_free(judged);
#undef SEGMENT
	for (i = 0; i < 4u; i++) {
		(void)remove(path[i]);
		(void)remove(z[i]);
	}
	(void)remove(chain_path);
	CHECK(rmdir(dir) == 0, "the directory of the rules did not empty");
}

int main(void)
{
	(void)snprintf(top, sizeof(top), "/tmp/fzn-pack-test-XXXXXX");
	if (!mkdtemp(top)) {
		fprintf(stderr, "  FAIL pack_test.c: no scratch directory\n");
		return 1;
	}
	test_one_segment();
	test_a_directory();
	test_entry_rules();
	test_thinning();
	test_signed_trailers();
	test_archive();
	test_three_hundred_segments();
	test_steps();
	test_cut_short();
	test_rules_where_due();
	CHECK(rmdir(top) == 0, "the scratch directory is empty, and goes");

	if (failures) {
		fprintf(stderr, "pack_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("pack_test: all %d checks passed\n", checks);
	return 0;
}
