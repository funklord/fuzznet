/* See pack.h. */

#define _POSIX_C_SOURCE 200809L

#include "pack.h"
#include "entry.h"
#include "thin.h"
#include "../hex/hex.h"

#include <dirent.h>
#include <stddef.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zstd.h>

#define PATH_MAX_ 512u

/* One chunk read and one zstd buffer out, held for the process: a packer
 * runs one segment at a time. */
static uint8_t chunk[FZN_LOG_PACK_CHUNK];
static uint8_t fold[FZN_LOG_PACK_HASH_LEN + FZN_LOG_PACK_CHUNK];

const char *fzn_log_pack_err_str(fzn_log_pack_err_t err)
{
	switch (err) {
	case FZN_LOG_PACK_OK:
		return "ok";
	case FZN_LOG_PACK_ERR_MALFORMED:
		return "malformed";
	case FZN_LOG_PACK_ERR_FILE:
		return "a log file would not read, write or rename";
	case FZN_LOG_PACK_ERR_ZSTD:
		return "zstd refused, or the packed bytes are not a frame";
	case FZN_LOG_PACK_ERR_CHAIN:
		return "the trailer is missing or does not verify";
	case FZN_LOG_PACK_ERR_SIGNATURE:
		return "a trailer's signature would not sign, or does not hold";
	case FZN_LOG_PACK_ERR_TOO_LARGE:
		return "a packed segment unpacks past its bound";
	}
	return "unknown";
}

static void to_hex(const uint8_t *in, size_t n, char *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		fzn_hex_byte(in[i], out + i * 2u);
	}
	out[n * 2u] = '\0';
}

static int from_hex(const char *t, uint8_t *out, size_t n)
{
	size_t i;

	for (i = 0; i < n * 2u; i++) {
		const int h = fzn_hex_digit_lower(t[i]);

		if (h < 0)
			return 0;
		if (i % 2u == 0u)
			out[i / 2u] = (uint8_t)(h << 4);
		else
			out[i / 2u] = (uint8_t)(out[i / 2u] | (uint8_t)h);
	}
	return 1;
}

/* state = H(state || c). NONZERO IS SUCCESS on this seam, as
 * `session/commitment.h` says; read the other way, every real hash refused
 * the first chunk and nothing ever packed. */
static int fold_chunk(const fzn_hash_ops_t *hash, uint8_t state[FZN_LOG_PACK_HASH_LEN],
                      const uint8_t *c, size_t n)
{
	memcpy(fold, state, FZN_LOG_PACK_HASH_LEN);
	memcpy(fold + FZN_LOG_PACK_HASH_LEN, c, n);
	return hash->hash(hash->ctx, state, FZN_LOG_PACK_HASH_LEN, fold, FZN_LOG_PACK_HASH_LEN + n)
	       != 0;
}

/* ---- signing a trailer, sec 482 ----------------------------------------- */

/* A trailer's signature suffix: ` key=HEX sig=HEX`, 202 characters. */
#define SIG_SUFFIX_LEN (5u + 64u + 5u + 128u)
#define SIG_LABEL "fuzznet.log.trailer"

/* `base`, a trailer line without its newline, signed by `signer` as
 * `SIG_LABEL\0 || base`, its suffix into `out` (SIG_SUFFIX_LEN + 1). */
static int sign_line(const fzn_log_pack_signer_t *signer, const char *base, size_t n,
                     char *out)
{
	static uint8_t msg[sizeof(SIG_LABEL) + 640u];
	uint8_t sig[FZN_SIG_LEN];

	if (!signer || !signer->sign || !signer->sign->sign || n > sizeof(msg) - sizeof(SIG_LABEL))
		return 0;
	memcpy(msg, SIG_LABEL, sizeof(SIG_LABEL));
	memcpy(msg + sizeof(SIG_LABEL), base, n);
	if (!signer->sign->sign(signer->sign->ctx, sig, msg, sizeof(SIG_LABEL) + n))
		return 0;
	memcpy(out, " key=", 5u);
	to_hex(signer->key, 32u, out + 5u);
	memcpy(out + 69u, " sig=", 5u);
	to_hex(sig, FZN_SIG_LEN, out + 74u);
	return 1;
}

/* ---- packing one segment -------------------------------------------------- */

static int compress_into(ZSTD_CCtx *cc, FILE *out, const uint8_t *in, size_t n,
                         ZSTD_EndDirective end)
{
	static uint8_t buf[1u << 16];
	ZSTD_inBuffer src = { in, n, 0 };
	size_t left;

	do {
		ZSTD_outBuffer dst = { buf, sizeof(buf), 0 };

		left = ZSTD_compressStream2(cc, &dst, &src, end);
		if (ZSTD_isError(left) || fwrite(buf, 1u, dst.pos, out) != dst.pos)
			return 0;
	} while (end == ZSTD_e_end ? left != 0u : src.pos < src.size);
	return 1;
}

/* ONE SEGMENT BEING PACKED: its files, its zstd stream and the chain's
 * state so far, so a packer may stop between chunks and go on (sec 2085). */
struct packing {
	FILE *in, *out;
	ZSTD_CCtx *cc;
	uint8_t prev[FZN_LOG_PACK_HASH_LEN], state[FZN_LOG_PACK_HASH_LEN];
};

static void packing_close(struct packing *p)
{
	ZSTD_freeCCtx(p->cc);
	if (p->in)
		(void)fclose(p->in);
	if (p->out)
		(void)fclose(p->out);
	p->cc = NULL;
	p->in = p->out = NULL;
}

static fzn_log_pack_err_t packing_open(struct packing *p, const char *log_path, const char *zst_path,
                                       const uint8_t prev[FZN_LOG_PACK_HASH_LEN])
{
	p->in = fopen(log_path, "rb");
	p->out = p->in ? fopen(zst_path, "wb") : NULL;
	p->cc = ZSTD_createCCtx();
	if (!p->in || !p->out) {
		packing_close(p);
		return FZN_LOG_PACK_ERR_FILE;
	}
	if (!p->cc || ZSTD_isError(ZSTD_CCtx_setParameter(p->cc, ZSTD_c_checksumFlag, 1))) {
		packing_close(p);
		return FZN_LOG_PACK_ERR_ZSTD;
	}
	memcpy(p->prev, prev, sizeof(p->prev));
	memcpy(p->state, prev, sizeof(p->state));
	return FZN_LOG_PACK_OK;
}

#define NAME_LINE "#fuzznet-log-name "

/* THE LINE THAT SAYS THE SEGMENT'S NAME, sec 2210, for the end of the one at `log_path`:
 * its length, 0 for a name that cannot be said. Begun on a line of its own, also
 * where the segment was cut short in the middle of one. */
static size_t name_line(FILE *in, const char *log_path, char out[FZN_LOG_PACK_NAME_MAX + 32u])
{
	const char *slash = strrchr(log_path, '/'), *name = slash ? slash + 1 : log_path;
	int k, c = '\n';

	if (strlen(name) + 5u > FZN_LOG_PACK_NAME_MAX || strpbrk(name, "\r\n"))
		return 0;
	if (fseek(in, -1L, SEEK_END) == 0)
		c = fgetc(in);
	k = snprintf(out, FZN_LOG_PACK_NAME_MAX + 32u, "%s" NAME_LINE "%s.zst\n", c == '\n' ? "" : "\n", name);
	return k > 0 && (size_t)k < FZN_LOG_PACK_NAME_MAX + 32u ? (size_t)k : 0u;
}

/* AT MOST `budget` MORE BYTES of the segment read, folded and compressed,
 * a chunk at a time, so a step may run over by less than one; `*ended` once
 * the segment has been read to its end. `*worked` gains what was read. */
static fzn_log_pack_err_t packing_more(struct packing *p, const char *log_path, const fzn_hash_ops_t *hash,
                                       uint64_t budget, int *ended, uint64_t *worked)
{
	char line[FZN_LOG_PACK_NAME_MAX + 32u];
	uint64_t done = 0;
	size_t n, said = 0, at = 0, more;

	*ended = 0;
	/* ONCE ENDED, what is left of the name's line is folded too, whatever the budget:
	 * a chunk is a chunk of the segment with that line on it. */
	while (at < said || (!*ended && done < budget)) {
		n = *ended ? 0u : fread(chunk, 1u, sizeof(chunk), p->in);
		if (!*ended && n < sizeof(chunk)) {
			if (ferror(p->in))
				return FZN_LOG_PACK_ERR_FILE;
			*ended = 1;
			said = name_line(p->in, log_path, line);
		}
		more = said - at < sizeof(chunk) - n ? said - at : sizeof(chunk) - n;
		memcpy(chunk + n, line + at, more);
		at += more;
		n += more;
		if (!n)
			break;
		if (!fold_chunk(hash, p->state, chunk, n))
			return FZN_LOG_PACK_ERR_CHAIN;
		if (!compress_into(p->cc, p->out, chunk, n, ZSTD_e_continue))
			return FZN_LOG_PACK_ERR_ZSTD;
		done += n;
		*worked += n;
	}
	return FZN_LOG_PACK_OK;
}

/* THE TRAILER written, the frame ended and the file synced and closed; the
 * segment's hash in `hash_out`. The packing is closed whatever the answer. */
static fzn_log_pack_err_t packing_finish(struct packing *p, const fzn_log_pack_signer_t *signer,
                                         uint8_t hash_out[FZN_LOG_PACK_HASH_LEN])
{
	char trailer[64u + (4u * FZN_LOG_PACK_HASH_LEN) + SIG_SUFFIX_LEN + 2u],
	        ph[(FZN_LOG_PACK_HASH_LEN * 2u) + 1u],
	        hh[(FZN_LOG_PACK_HASH_LEN * 2u) + 1u];
	fzn_log_pack_err_t err = FZN_LOG_PACK_ERR_ZSTD;
	FILE *out;
	int k;

	to_hex(p->prev, FZN_LOG_PACK_HASH_LEN, ph);
	to_hex(p->state, FZN_LOG_PACK_HASH_LEN, hh);
	k = snprintf(trailer, sizeof(trailer), "#fuzznet-log-trailer 1 prev=%s hash=%s", ph, hh);
	if (k <= 0 || (size_t)k + SIG_SUFFIX_LEN + 2u > sizeof(trailer))
		goto done;
	/* SIGNED WHEN A SIGNER IS GIVEN, sec 482. */
	if (signer) {
		if (!sign_line(signer, trailer, (size_t)k, trailer + k)) {
			err = FZN_LOG_PACK_ERR_SIGNATURE;
			goto done;
		}
		k += (int)SIG_SUFFIX_LEN;
	}
	trailer[k++] = '\n';
	if (!compress_into(p->cc, p->out, (const uint8_t *)trailer, (size_t)k, ZSTD_e_end))
		goto done;
	err = FZN_LOG_PACK_ERR_FILE;
	if (fflush(p->out) != 0 || fsync(fileno(p->out)) != 0)
		goto done;
	out = p->out;
	p->out = NULL;
	if (fclose(out) != 0)
		goto done;
	memcpy(hash_out, p->state, FZN_LOG_PACK_HASH_LEN);
	err = FZN_LOG_PACK_OK;
done:
	packing_close(p);
	return err;
}

fzn_log_pack_err_t fzn_log_pack_segment(const char *log_path, const char *zst_path,
                                        const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                        const fzn_hash_ops_t *hash,
                                        const fzn_log_pack_signer_t *signer,
                                        uint8_t hash_out[FZN_LOG_PACK_HASH_LEN])
{
	struct packing p = { NULL, NULL, NULL, { 0 }, { 0 } };
	fzn_log_pack_err_t err;
	uint64_t worked = 0;
	int ended = 0;

	if (!log_path || !zst_path || !prev || !hash || !hash->hash || !hash_out)
		return FZN_LOG_PACK_ERR_MALFORMED;
	err = packing_open(&p, log_path, zst_path, prev);
	if (err == FZN_LOG_PACK_OK)
		err = packing_more(&p, log_path, hash, UINT64_MAX, &ended, &worked);
	if (err != FZN_LOG_PACK_OK || !ended) {
		packing_close(&p);
		return err != FZN_LOG_PACK_OK ? err : FZN_LOG_PACK_ERR_FILE;
	}
	return packing_finish(&p, signer, hash_out);
}

/* ---- trailers ---------------------------------------------------------- */

/* The longest trailer: version 2 with every field at its widest. */
#define TRAILER_MAX FZN_LOG_PACK_TRAILER_MAX

typedef struct trailer {
	uint8_t prev[FZN_LOG_PACK_HASH_LEN];
	uint8_t hash[FZN_LOG_PACK_HASH_LEN];
	/* VERSION 2, sec 474: a segment repacked without some of its lines.
	 * `was` is its hash as first packed, which the next segment's `prev`
	 * names, so the chain still runs through it. */
	int repacked;
	uint8_t was[FZN_LOG_PACK_HASH_LEN];
	uint64_t dropped;
	/* SIGNED, sec 482: by `key`, over the line before ` key=`. */
	int has_sig;
	uint8_t key[32];
	uint8_t sig[FZN_SIG_LEN];
	char base[TRAILER_MAX];
	size_t base_len;
} trailer_t;

static int parse_base(const uint8_t *t, size_t len, trailer_t *out);

/* `t`, `len` bytes ending in its newline, as a trailer of either version,
 * signed or not. */
static int parse_trailer(const uint8_t *t, size_t len, trailer_t *out)
{
	uint8_t line[TRAILER_MAX + 1u];
	size_t k, base;
	int has_sig = 0;
	uint8_t key[32], sig[FZN_SIG_LEN];

	if (len < 2u || len > TRAILER_MAX || t[len - 1u] != '\n')
		return 0;
	base = len - 1u;
	for (k = 0; k + 5u <= len; k++)
		if (memcmp(t + k, " key=", 5u) == 0)
			break;
	if (k + 5u <= len) {
		if (k + SIG_SUFFIX_LEN != len - 1u || !from_hex((const char *)t + k + 5u, key, 32u)
		    || memcmp(t + k + 69u, " sig=", 5u) != 0
		    || !from_hex((const char *)t + k + 74u, sig, FZN_SIG_LEN))
			return 0;
		base = k;
		has_sig = 1;
	}
	memcpy(line, t, base);
	line[base] = '\n';
	if (!parse_base(line, base + 1u, out))
		return 0;
	out->has_sig = has_sig;
	if (has_sig) {
		memcpy(out->key, key, sizeof(key));
		memcpy(out->sig, sig, sizeof(sig));
	}
	memcpy(out->base, t, base);
	out->base_len = base;
	return 1;
}

/* The line before any signature, newline-terminated. */
static int parse_base(const uint8_t *t, size_t len, trailer_t *out)
{
	static const char V1[] = "#fuzznet-log-trailer 1 prev=";
	static const char V2[] = "#fuzznet-log-trailer 2 prev=";
	const size_t head = sizeof(V1) - 1u, v1_len = head + 64u + 6u + 64u + 1u;
	size_t at, i;

	memset(out, 0, sizeof(*out));
	if (len < v1_len || t[len - 1u] != '\n')
		return 0;
	if (memcmp(t, V1, head) == 0)
		out->repacked = 0;
	else if (memcmp(t, V2, head) == 0)
		out->repacked = 1;
	else
		return 0;
	if (!from_hex((const char *)t + head, out->prev, 32u)
	    || memcmp(t + head + 64u, " hash=", 6u) != 0
	    || !from_hex((const char *)t + head + 70u, out->hash, 32u))
		return 0;
	at = head + 134u;
	if (!out->repacked)
		return len == v1_len;
	if (len < at + 5u + 64u + 9u + 2u || memcmp(t + at, " was=", 5u) != 0
	    || !from_hex((const char *)t + at + 5u, out->was, 32u)
	    || memcmp(t + at + 69u, " dropped=", 9u) != 0)
		return 0;
	at += 78u;
	if (len - 1u - at > 20u || len - 1u == at)
		return 0;
	for (i = at; i < len - 1u; i++) {
		unsigned d = (unsigned)(t[i] - '0');

		if (t[i] < '0' || t[i] > '9' || out->dropped > (UINT64_MAX - d) / 10u)
			return 0;
		out->dropped = (out->dropped * 10u) + d;
	}
	return 1;
}

/* What the next segment's prev names: the hash as first packed. */
static const uint8_t *carried(const trailer_t *t)
{
	return t->repacked ? t->was : t->hash;
}

/* ---- verifying one ------------------------------------------------------- */

/* A trailer's signature over its line. */
static int signature_holds(const trailer_t *tr, const fzn_sign_ops_t *sign)
{
	static uint8_t msg[sizeof(SIG_LABEL) + TRAILER_MAX];

	if (!tr->has_sig || !sign || !sign->verify || tr->base_len > TRAILER_MAX)
		return 0;
	memcpy(msg, SIG_LABEL, sizeof(SIG_LABEL));
	memcpy(msg + sizeof(SIG_LABEL), tr->base, tr->base_len);
	return sign->verify(sign->ctx, tr->key, msg, sizeof(SIG_LABEL) + tr->base_len, tr->sig);
}

void fzn_log_pack_verify_end(fzn_log_pack_verifying_t *v)
{
	if (!v)
		return;
	if (v->dc)
		ZSTD_freeDCtx((ZSTD_DCtx *)v->dc);
	if (v->in)
		(void)fclose((FILE *)v->in);
	v->dc = NULL;
	v->in = NULL;
}

fzn_log_pack_err_t fzn_log_pack_verify_begin(fzn_log_pack_verifying_t *v, const char *zst_path,
                                             const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                             const fzn_hash_ops_t *hash,
                                             const fzn_sign_ops_t *sign, uint64_t unpacked_max)
{
	if (!v)
		return FZN_LOG_PACK_ERR_MALFORMED;
	memset(v, 0, offsetof(fzn_log_pack_verifying_t, inbuf));
	if (!zst_path || !prev || !hash || !hash->hash)
		return FZN_LOG_PACK_ERR_MALFORMED;
	v->in = fopen(zst_path, "rb");
	if (!v->in)
		return FZN_LOG_PACK_ERR_FILE;
	v->dc = ZSTD_createDCtx();
	if (!v->dc) {
		fzn_log_pack_verify_end(v);
		return FZN_LOG_PACK_ERR_ZSTD;
	}
	v->hash = hash;
	v->sign = sign;
	v->unpacked_max = unpacked_max;
	v->last = 1u;
	memcpy(v->prev, prev, sizeof(v->prev));
	memcpy(v->state, prev, sizeof(v->state));
	return FZN_LOG_PACK_OK;
}

/* THE NAME THE LINE BEFORE THE TRAILER SAYS, sec 2210: the window's first `end` bytes, the
 * last of the segment, hold it whole wherever it is. Empty for a line that says none. */
static void named_from(const fzn_log_pack_verifying_t *v, size_t end, char out[FZN_LOG_PACK_NAME_MAX])
{
	const size_t head = sizeof(NAME_LINE) - 1u;
	size_t at;

	out[0] = '\0';
	if (end < 2u || v->pending[end - 1u] != '\n')
		return;
	for (at = end - 1u; at > 0u && v->pending[at - 1u] != '\n'; at--)
		;
	if ((at == 0u && v->folded) || end - at <= head + 1u || memcmp(v->pending + at, NAME_LINE, head) != 0
	    || end - 1u - at - head >= FZN_LOG_PACK_NAME_MAX)
		return;
	memcpy(out, v->pending + at + head, end - 1u - at - head);
	out[end - 1u - at - head] = '\0';
}

/* THE LAST LINE, once the frame has ended: after the newline before the
 * final one, which a segment folded already must have left in the window.
 * The rest is folded in the same chunks the packer folded, at most two. */
static fzn_log_pack_err_t verify_finish(fzn_log_pack_verifying_t *v,
                                        uint8_t hash_out[FZN_LOG_PACK_HASH_LEN], int *is_signed,
                                        uint8_t signer_out[FZN_LOG_PACK_HASH_LEN])
{
	char named[FZN_LOG_PACK_NAME_MAX];
	trailer_t tr;
	size_t start;

	/* A FRAME CUT SHORT leaves zstd wanting more. */
	if (ferror((FILE *)v->in) || v->last != 0u)
		return FZN_LOG_PACK_ERR_ZSTD;
	if (v->have < 2u)
		return FZN_LOG_PACK_ERR_CHAIN;
	for (start = v->have - 1u; start > 0u && v->pending[start - 1u] != '\n'; start--)
		;
	if ((start == 0u && v->folded) || v->have - start > TRAILER_MAX
	    || !parse_trailer(v->pending + start, v->have - start, &tr))
		return FZN_LOG_PACK_ERR_CHAIN;
	named_from(v, start, named);
	if (start > FZN_LOG_PACK_CHUNK) {
		if (!fold_chunk(v->hash, v->state, v->pending, FZN_LOG_PACK_CHUNK)
		    || !fold_chunk(v->hash, v->state, v->pending + FZN_LOG_PACK_CHUNK,
		                   start - FZN_LOG_PACK_CHUNK))
			return FZN_LOG_PACK_ERR_CHAIN;
	} else if (start && !fold_chunk(v->hash, v->state, v->pending, start)) {
		return FZN_LOG_PACK_ERR_CHAIN;
	}
	if (memcmp(tr.prev, v->prev, FZN_LOG_PACK_HASH_LEN) != 0
	    || memcmp(tr.hash, v->state, FZN_LOG_PACK_HASH_LEN) != 0)
		return FZN_LOG_PACK_ERR_CHAIN;
	memcpy(hash_out, carried(&tr), FZN_LOG_PACK_HASH_LEN);
	memcpy(v->named, named, sizeof(v->named));
	if (!v->sign || !tr.has_sig)
		return FZN_LOG_PACK_OK;
	/* A SIGNATURE THAT DOES NOT HOLD is worse than none: somebody changed a
	 * signed line, and the chain alone could not tell. */
	if (!signature_holds(&tr, v->sign))
		return FZN_LOG_PACK_ERR_SIGNATURE;
	*is_signed = 1;
	if (signer_out)
		memcpy(signer_out, tr.key, sizeof(tr.key));
	return FZN_LOG_PACK_OK;
}

/* The trailer is the last line, and it is held back from the chain: the
 * stream's bytes are folded in chunks only once more than the longest
 * trailer and the line before it follow them, so they cannot be either. Each step unpacks
 * into the window until it has unpacked `budget` more bytes, or the frame
 * has ended. */
fzn_log_pack_err_t fzn_log_pack_verify_step(fzn_log_pack_verifying_t *v, uint64_t budget,
                                            int *done, uint8_t hash_out[FZN_LOG_PACK_HASH_LEN],
                                            int *is_signed,
                                            uint8_t signer_out[FZN_LOG_PACK_HASH_LEN])
{
	uint64_t until;
	fzn_log_pack_err_t err = FZN_LOG_PACK_OK;

	if (!v || !done || !hash_out || !is_signed || !v->in || !v->dc)
		return FZN_LOG_PACK_ERR_MALFORMED;
	*done = 0;
	*is_signed = 0;
	until = v->unpacked + budget < v->unpacked ? UINT64_MAX : v->unpacked + budget;
	while (v->unpacked < until) {
		ZSTD_inBuffer src;
		ZSTD_outBuffer dst;

		/* MORE IN only once zstd has given out all it holds: a call that
		 * filled the window may hold more for the next. */
		if (v->in_pos == v->in_size && !v->out_full) {
			if (v->ended)
				break;
			v->in_size = fread(v->inbuf, 1u, sizeof(v->inbuf), (FILE *)v->in);
			v->in_pos = 0;
			if (v->in_size == 0u) {
				v->ended = 1;
				break;
			}
		}
		src.src = v->inbuf;
		src.size = v->in_size;
		src.pos = v->in_pos;
		dst.dst = v->pending + v->have;
		dst.size = sizeof(v->pending) - v->have;
		/* NO MORE THAN THE BUDGET LEFT, so a step is the size it says. */
		if (until - v->unpacked < dst.size)
			dst.size = (size_t)(until - v->unpacked);
		dst.pos = 0;
		v->last = ZSTD_decompressStream((ZSTD_DCtx *)v->dc, &dst, &src);
		if (ZSTD_isError(v->last)) {
			err = FZN_LOG_PACK_ERR_ZSTD;
			break;
		}
		v->in_pos = src.pos;
		v->out_full = dst.pos == dst.size;
		v->have += dst.pos;
		v->unpacked += dst.pos;
		/* PAST ITS BOUND, stopped here, before more is hashed (sec 750). */
		if (v->unpacked > v->unpacked_max) {
			err = FZN_LOG_PACK_ERR_TOO_LARGE;
			break;
		}
		if (v->have == sizeof(v->pending)) {
			if (!fold_chunk(v->hash, v->state, v->pending, FZN_LOG_PACK_CHUNK)) {
				err = FZN_LOG_PACK_ERR_CHAIN;
				break;
			}
			memmove(v->pending, v->pending + FZN_LOG_PACK_CHUNK,
			        v->have - FZN_LOG_PACK_CHUNK);
			v->have -= FZN_LOG_PACK_CHUNK;
			v->folded = 1;
		}
	}
	if (err == FZN_LOG_PACK_OK && !v->ended)
		return FZN_LOG_PACK_OK;
	if (err == FZN_LOG_PACK_OK)
		err = verify_finish(v, hash_out, is_signed, signer_out);
	*done = 1;
	fzn_log_pack_verify_end(v);
	return err;
}

/* ONE CALL, steps without a budget: the verifier is large, so one is kept
 * for the calls that do not step. */
static fzn_log_pack_err_t verify_whole(const char *zst_path, const uint8_t *prev,
                                       const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                                       uint64_t unpacked_max,
                                       uint8_t hash_out[FZN_LOG_PACK_HASH_LEN], int *is_signed,
                                       uint8_t signer_out[FZN_LOG_PACK_HASH_LEN],
                                       char named[FZN_LOG_PACK_NAME_MAX])
{
	static fzn_log_pack_verifying_t v;
	fzn_log_pack_err_t err;
	int done = 0;

	err = fzn_log_pack_verify_begin(&v, zst_path, prev, hash, sign, unpacked_max);
	while (err == FZN_LOG_PACK_OK && !done)
		err = fzn_log_pack_verify_step(&v, UINT64_MAX, &done, hash_out, is_signed, signer_out);
	if (named)
		memcpy(named, v.named, sizeof(v.named));
	fzn_log_pack_verify_end(&v);
	return err;
}

fzn_log_pack_err_t fzn_log_pack_verify(const char *zst_path,
                                       const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                       const fzn_hash_ops_t *hash,
                                       uint8_t hash_out[FZN_LOG_PACK_HASH_LEN])
{
	int is_signed = 0;

	if (!prev || !hash_out)
		return FZN_LOG_PACK_ERR_MALFORMED;
	return verify_whole(zst_path, prev, hash, NULL, UINT64_MAX, hash_out, &is_signed, NULL, NULL);
}

fzn_log_pack_err_t fzn_log_pack_verify_signed(const char *zst_path,
                                              const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                              const fzn_hash_ops_t *hash,
                                              const fzn_sign_ops_t *sign,
                                              uint8_t hash_out[FZN_LOG_PACK_HASH_LEN],
                                              int *is_signed,
                                              uint8_t signer_out[FZN_LOG_PACK_HASH_LEN])
{
	return fzn_log_pack_verify_signed_within(zst_path, prev, hash, sign, UINT64_MAX, hash_out,
	                                         is_signed, signer_out);
}

fzn_log_pack_err_t fzn_log_pack_verify_signed_within(const char *zst_path,
                                                     const uint8_t prev[FZN_LOG_PACK_HASH_LEN],
                                                     const fzn_hash_ops_t *hash,
                                                     const fzn_sign_ops_t *sign,
                                                     uint64_t unpacked_max,
                                                     uint8_t hash_out[FZN_LOG_PACK_HASH_LEN],
                                                     int *is_signed,
                                                     uint8_t signer_out[FZN_LOG_PACK_HASH_LEN])
{
	if (!sign || !is_signed || !hash_out)
		return FZN_LOG_PACK_ERR_MALFORMED;
	*is_signed = 0;
	return verify_whole(zst_path, prev, hash, sign, unpacked_max, hash_out, is_signed,
	                    signer_out, NULL);
}

/* ---- packing a directory ------------------------------------------------- */

/* `PROGRAM.TIME.PID.log`: the closing time, or 0 for any other name. */
static uint64_t closed_at(const char *name, const char *program)
{
	size_t plen = strlen(program), i;
	const char *t, *dot;
	uint64_t v = 0;

	if (strncmp(name, program, plen) != 0 || name[plen] != '.')
		return 0;
	t = name + plen + 1u;
	dot = strchr(t, '.');
	if (!dot || dot == t)
		return 0;
	for (i = 0; t + i < dot; i++) {
		if (t[i] < '0' || t[i] > '9' || v > (UINT64_MAX - 9u) / 10u)
			return 0;
		v = (v * 10u) + (uint64_t)(t[i] - '0');
	}
	t = dot + 1;
	dot = strchr(t, '.');
	if (!dot || dot == t || strcmp(dot, ".log") != 0)
		return 0;
	for (; t < dot; t++)
		if (*t < '0' || *t > '9')
			return 0;
	return v;
}

struct segment {
	uint64_t at;
	char name[256];
};

static int by_time(const void *a, const void *b)
{
	const struct segment *x = a, *y = b;

	if (x->at != y->at)
		return x->at < y->at ? -1 : 1;
	return strcmp(x->name, y->name);
}

static int read_chain(int fd, uint8_t prev[FZN_LOG_PACK_HASH_LEN])
{
	char t[(FZN_LOG_PACK_HASH_LEN * 2u) + 2u];
	ssize_t n = pread(fd, t, sizeof(t), 0);

	if (n == 0) {
		memset(prev, 0, FZN_LOG_PACK_HASH_LEN);
		return 1;
	}
	/* 64 HEX DIGITS AND A NEWLINE, and nothing after: the buffer is one
	 * longer, so a longer file reads as one. */
	return n == 65 && t[64] == '\n' && from_hex(t, prev, 32u);
}

static int write_chain(int fd, const uint8_t hash[FZN_LOG_PACK_HASH_LEN])
{
	char t[(FZN_LOG_PACK_HASH_LEN * 2u) + 2u];

	to_hex(hash, FZN_LOG_PACK_HASH_LEN, t);
	t[64] = '\n';
	return pwrite(fd, t, 65u, 0) == 65 && ftruncate(fd, 65) == 0 && fsync(fd) == 0;
}

/* THE PASS LET GO: the segment under way closed and its part-written file
 * removed, the chain's lock given back, the list freed. */
void fzn_log_pack_dir_end(fzn_log_pack_stepping_t *s)
{
	struct packing p;
	struct flock lk;

	if (!s)
		return;
	if (s->on && s->phase == 1) {
		p.in = s->in;
		p.out = s->out;
		p.cc = s->cc;
		packing_close(&p);
	}
	if (s->on && (s->phase == 2 || s->phase == 3))
		fzn_log_pack_verify_end(&s->check);
	if (s->on && s->phase != 0 && s->at < s->n) {
		char tmp[PATH_MAX_];

		if (snprintf(tmp, sizeof(tmp), "%s/%s.zst.new", s->dir, s->names[s->at]) < (int)sizeof(tmp))
			(void)remove(tmp);
	}
	if (s->on && !s->idle && s->fd >= 0) {
		memset(&lk, 0, sizeof(lk));
		lk.l_type = F_UNLCK;
		lk.l_whence = SEEK_SET;
		(void)fcntl(s->fd, F_SETLK, &lk);
		(void)close(s->fd);
	}
	free(s->names);
	s->names = NULL;
	s->cap = s->n = s->at = 0;
	s->in = s->out = s->cc = NULL;
	s->fd = -1;
	s->phase = 0;
	s->on = 0;
}

fzn_log_pack_err_t fzn_log_pack_dir_begin(fzn_log_pack_stepping_t *s, const char *dir,
                                          const char *program, const fzn_hash_ops_t *hash,
                                          const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                          uint64_t settle_us)
{
	struct segment *segs = NULL;
	size_t cap = 0, n = 0, i;
	char chain_path[PATH_MAX_];
	fzn_log_pack_err_t err = FZN_LOG_PACK_OK;
	struct flock lk;
	struct dirent *e;
	DIR *d;
	int k;

	if (!s || s->on || !dir || !program || !program[0] || strchr(program, '/') || !hash
	    || !hash->hash || strlen(dir) >= sizeof(s->dir))
		return FZN_LOG_PACK_ERR_MALFORMED;
	memset(s, 0, offsetof(fzn_log_pack_stepping_t, check));
	s->fd = -1;
	k = snprintf(chain_path, sizeof(chain_path), "%s/%s.chain", dir, program);
	if (k <= 0 || (size_t)k >= sizeof(chain_path))
		return FZN_LOG_PACK_ERR_MALFORMED;
	strcpy(s->dir, dir);
	s->hash = hash;
	if (signer) {
		s->signer = *signer;
		s->has_signer = 1;
	}
	s->fd = open(chain_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (s->fd < 0)
		return FZN_LOG_PACK_ERR_FILE;
	memset(&lk, 0, sizeof(lk));
	lk.l_type = F_WRLCK;
	lk.l_whence = SEEK_SET;
	/* ANOTHER INSTANCE PACKING is not an error: it will pack these. */
	if (fcntl(s->fd, F_SETLK, &lk) != 0) {
		const int busy = errno == EACCES || errno == EAGAIN;

		(void)close(s->fd);
		s->fd = -1;
		if (!busy)
			return FZN_LOG_PACK_ERR_FILE;
		s->on = s->idle = 1;
		return FZN_LOG_PACK_OK;
	}
	s->on = 1;
	if (!read_chain(s->fd, s->prev)) {
		fzn_log_pack_dir_end(s);
		return FZN_LOG_PACK_ERR_CHAIN;
	}
	d = opendir(dir);
	if (!d) {
		fzn_log_pack_dir_end(s);
		return FZN_LOG_PACK_ERR_FILE;
	}
	while ((e = readdir(d)) != NULL) {
		uint64_t at = closed_at(e->d_name, program);

		if (at == 0u || strlen(e->d_name) >= sizeof(segs[0].name))
			continue;
		/* NOT YET SETTLED: a line may still be on its way in. A closing
		 * time more than a settle period AHEAD of the clock was stamped by
		 * a clock since set back, and is settled: waiting for it would
		 * leave the segment unpacked for as long as the clock was wrong.
		 * sec 470. */
		if (at <= now_us + settle_us && (now_us < at || now_us - at < settle_us))
			continue;
		if (n == cap) {
			size_t more = cap ? 2u * cap : 64u;
			struct segment *grown = realloc(segs, more * sizeof(*grown));

			if (!grown) {
				err = FZN_LOG_PACK_ERR_FILE;
				break;
			}
			segs = grown;
			cap = more;
		}
		segs[n].at = at;
		strcpy(segs[n].name, e->d_name);
		n++;
	}
	(void)closedir(d);
	if (err == FZN_LOG_PACK_OK && n) {
		/* OLDEST FIRST, so the chain runs in time order however many. */
		qsort(segs, n, sizeof(segs[0]), by_time);
		s->names = malloc(n * sizeof(*s->names));
		if (!s->names)
			err = FZN_LOG_PACK_ERR_FILE;
		for (i = 0; s->names && i < n; i++)
			memcpy(s->names[i], segs[i].name, sizeof(s->names[i]));
		s->n = s->cap = s->names ? n : 0u;
	}
	free(segs);
	if (err != FZN_LOG_PACK_OK)
		fzn_log_pack_dir_end(s);
	return err;
}

/* WHETHER `packed` IS TO BE CHECKED before its segment is packed again: there, under a trailer
 * whose prev is put in `s->state`, and not found wanting already. The one read that is not in
 * steps, and made only after a pass was cut short. */
static int packed_before(fzn_log_pack_stepping_t *s, const char *packed)
{
	return !s->unsound && access(packed, F_OK) == 0
	       && fzn_log_pack_trailer_prev(packed, s->state) == FZN_LOG_PACK_OK
	       && fzn_log_pack_verify_begin(&s->check, packed, s->state, s->hash, NULL, UINT64_MAX)
	                  == FZN_LOG_PACK_OK;
}

/* AND FOUND SOUND, `carry` what the next segment is to name: the chain moved on to it where the
 * pass was cut short before that, and only then the segment removed. */
static fzn_log_pack_err_t packed_before_kept(fzn_log_pack_stepping_t *s, const char *from,
                                             const uint8_t carry[FZN_LOG_PACK_HASH_LEN])
{
	if (memcmp(s->state, s->prev, FZN_LOG_PACK_HASH_LEN) == 0) {
		if (!write_chain(s->fd, carry))
			return FZN_LOG_PACK_ERR_FILE;
		memcpy(s->prev, carry, sizeof(s->prev));
	}
	if (remove(from) != 0)
		return FZN_LOG_PACK_ERR_FILE;
	s->at++;
	s->found++;
	return FZN_LOG_PACK_OK;
}

fzn_log_pack_err_t fzn_log_pack_dir_step(fzn_log_pack_stepping_t *s, uint64_t budget, int *done,
                                         size_t *packed)
{
	char from[PATH_MAX_], to[PATH_MAX_], tmp[PATH_MAX_] = "";
	fzn_log_pack_err_t err = FZN_LOG_PACK_OK;
	uint64_t worked = 0;

	if (!s || !done || !packed)
		return FZN_LOG_PACK_ERR_MALFORMED;
	*done = 0;
	*packed = s->packed;
	if (!s->on) {
		*done = 1;
		return FZN_LOG_PACK_OK;
	}
	while (!s->idle && s->at < s->n && worked < budget) {
		if (snprintf(from, sizeof(from), "%s/%s", s->dir, s->names[s->at]) >= (int)sizeof(from)
		    || snprintf(to, sizeof(to), "%s/%s.zst", s->dir, s->names[s->at]) >= (int)sizeof(to)
		    || snprintf(tmp, sizeof(tmp), "%s/%s.zst.new", s->dir, s->names[s->at]) >= (int)sizeof(tmp)) {
			err = FZN_LOG_PACK_ERR_MALFORMED;
			break;
		}
		if (s->phase == 0 && packed_before(s, to)) {
			s->phase = 3;
		} else if (s->phase == 0) {
			struct packing p;

			err = packing_open(&p, from, tmp, s->prev);
			if (err != FZN_LOG_PACK_OK)
				break;
			s->in = p.in;
			s->out = p.out;
			s->cc = p.cc;
			memcpy(s->state, p.state, sizeof(s->state));
			s->phase = 1;
		} else if (s->phase == 1) {
			struct packing p;
			int ended = 0;

			p.in = s->in;
			p.out = s->out;
			p.cc = s->cc;
			memcpy(p.prev, s->prev, sizeof(p.prev));
			memcpy(p.state, s->state, sizeof(p.state));
			err = packing_more(&p, from, s->hash, budget - worked, &ended, &worked);
			memcpy(s->state, p.state, sizeof(s->state));
			if (err == FZN_LOG_PACK_OK && ended) {
				s->in = s->out = s->cc = NULL;
				err = packing_finish(&p, s->has_signer ? &s->signer : NULL, s->next);
				/* THE PACKED FILE CHECKED, unpacked against the chain,
				 * before anything moves: in steps of its own. */
				if (err == FZN_LOG_PACK_OK)
					err = fzn_log_pack_verify_begin(&s->check, tmp, s->prev, s->hash, NULL,
					                                UINT64_MAX);
				s->phase = 2;
			}
			if (err != FZN_LOG_PACK_OK)
				break;
		} else if (s->phase == 3) {
			uint8_t carry[FZN_LOG_PACK_HASH_LEN];
			const uint64_t before = s->check.unpacked;
			const char *name = strrchr(to, '/') + 1;
			int checked_done = 0, is_signed = 0, sound;

			sound = fzn_log_pack_verify_step(&s->check, budget - worked, &checked_done, carry, &is_signed,
			                                 NULL)
			        == FZN_LOG_PACK_OK;
			worked += s->check.unpacked - before;
			if (sound && !checked_done)
				continue;
			sound = sound && (!s->check.named[0] || strcmp(s->check.named, name) == 0);
			fzn_log_pack_verify_end(&s->check);
			s->phase = 0;
			/* NOT WHOLE, or another's: packed afresh, over it. */
			s->unsound = !sound;
			if (sound && (err = packed_before_kept(s, from, carry)) != FZN_LOG_PACK_OK)
				break;
		} else {
			uint8_t checked[FZN_LOG_PACK_HASH_LEN];
			const uint64_t before = s->check.unpacked;
			int checked_done = 0, is_signed = 0;

			err = fzn_log_pack_verify_step(&s->check, budget - worked, &checked_done, checked, &is_signed,
			                               NULL);
			worked += s->check.unpacked - before;
			if (err == FZN_LOG_PACK_OK && checked_done
			    && memcmp(checked, s->next, FZN_LOG_PACK_HASH_LEN) != 0)
				err = FZN_LOG_PACK_ERR_CHAIN;
			/* A PACKED FILE THAT DOES NOT CHECK is the chain's failure,
			 * whatever the check stopped at. */
			if (err != FZN_LOG_PACK_OK) {
				err = FZN_LOG_PACK_ERR_CHAIN;
				break;
			}
			if (!checked_done)
				continue;
			/* THE CHAIN MOVES ONLY WITH THE FILE: renamed into place, the
			 * chain written, and only then the segment removed. */
			s->phase = 0;
			if (rename(tmp, to) != 0 || !write_chain(s->fd, s->next) || remove(from) != 0) {
				err = FZN_LOG_PACK_ERR_FILE;
				break;
			}
			memcpy(s->prev, s->next, sizeof(s->prev));
			s->unsound = 0;
			s->at++;
			s->packed++;
		}
	}
	*packed = s->packed;
	if (err == FZN_LOG_PACK_OK && !s->idle && s->at < s->n)
		return FZN_LOG_PACK_OK;
	/* A SEGMENT THAT FAILED leaves no part-written file behind. */
	if (err != FZN_LOG_PACK_OK && tmp[0])
		(void)remove(tmp);
	*done = 1;
	fzn_log_pack_dir_end(s);
	return err;
}

fzn_log_pack_err_t fzn_log_pack_dir(const char *dir, const char *program,
                                    const fzn_hash_ops_t *hash,
                                    const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                    uint64_t settle_us, size_t *packed)
{
	/* ONE CALL, steps without a budget: the pass is large, so one is kept
	 * for the calls that do not step. */
	static fzn_log_pack_stepping_t s;
	fzn_log_pack_err_t err;
	int done = 0;

	if (!packed)
		return FZN_LOG_PACK_ERR_MALFORMED;
	*packed = 0;
	err = fzn_log_pack_dir_begin(&s, dir, program, hash, signer, now_us, settle_us);
	while (err == FZN_LOG_PACK_OK && !done)
		err = fzn_log_pack_dir_step(&s, UINT64_MAX, &done, packed);
	fzn_log_pack_dir_end(&s);
	return err;
}

/* ---- the rules over entries, sec 474 ------------------------------------- */

/* `PROGRAM.TIME.PID.log` or its `.zst`: the closing time, or 0. */
static uint64_t segment_at(const char *name, const char *program, int *packed)
{
	char plain[256];
	size_t n = strlen(name);

	*packed = n > 4u && strcmp(name + n - 4u, ".zst") == 0;
	if (n >= sizeof(plain))
		return 0;
	memcpy(plain, name, n + 1u);
	if (*packed)
		plain[n - 4u] = '\0';
	return closed_at(plain, program);
}

/* A whole segment into a buffer of its own, decompressed when packed: at
 * most FZN_LOG_PACK_RETAIN_READ_MAX. 0, and nothing held, otherwise. */
static int read_all(const char *path, int packed, uint8_t **out, size_t *len)
{
	static uint8_t inbuf[1u << 16];
	size_t cap = 1u << 16, have = 0, n, last = 0;
	ZSTD_DCtx *dc = NULL;
	uint8_t *buf = malloc(cap);
	FILE *in = fopen(path, "rb");
	int ok = 0;

	if (!buf || !in || (packed && !(dc = ZSTD_createDCtx())))
		goto done;
	while ((n = fread(inbuf, 1u, sizeof(inbuf), in)) > 0u) {
		ZSTD_inBuffer src = { inbuf, n, 0 };

		while (src.pos < src.size) {
			uint8_t *grown;

			if (have == cap) {
				if (cap >= FZN_LOG_PACK_RETAIN_READ_MAX)
					goto done;
				grown = realloc(buf, cap * 2u);
				if (!grown)
					goto done;
				buf = grown;
				cap *= 2u;
			}
			if (packed) {
				ZSTD_outBuffer dst = { buf + have, cap - have, 0 };

				last = ZSTD_decompressStream(dc, &dst, &src);
				if (ZSTD_isError(last))
					goto done;
				have += dst.pos;
			} else {
				size_t take = src.size - src.pos;

				if (take > cap - have)
					take = cap - have;
				memcpy(buf + have, inbuf + src.pos, take);
				src.pos += take;
				have += take;
			}
		}
	}
	ok = !ferror(in) && (!packed || last == 0u);
done:
	ZSTD_freeDCtx(dc);
	if (in)
		(void)fclose(in);
	if (!ok) {
		free(buf);
		return 0;
	}
	*out = buf;
	*len = have;
	return 1;
}

/* A VERSION-2 TRAILER as a line, its newline with it: its length, 0 when it will not be made. */
static size_t repacked_trailer(const trailer_t *tr, const fzn_log_pack_signer_t *signer,
                               char line[TRAILER_MAX])
{
	char ph[65], hh[65], wh[65];
	int k;

	to_hex(tr->prev, FZN_LOG_PACK_HASH_LEN, ph);
	to_hex(tr->hash, FZN_LOG_PACK_HASH_LEN, hh);
	to_hex(tr->was, FZN_LOG_PACK_HASH_LEN, wh);
	k = snprintf(line, TRAILER_MAX, "#fuzznet-log-trailer 2 prev=%s hash=%s was=%s dropped=%llu",
	             ph, hh, wh, (unsigned long long)tr->dropped);
	if (k <= 0 || (size_t)k + SIG_SUFFIX_LEN + 2u > TRAILER_MAX)
		return 0;
	/* RE-SIGNED BY THE REPACKER, sec 482: the old signature was over the
	 * old line, and the host that thinned its own log signs what is left. */
	if (signer && !sign_line(signer, line, (size_t)k, line + k))
		return 0;
	if (signer)
		k += (int)SIG_SUFFIX_LEN;
	line[k++] = '\n';
	return (size_t)k;
}

struct held {
	uint64_t at;
	uint64_t changed_ns; /* the file's own time */
	int packed;
	char name[256];
};

/* Newest first, ties by name so the order is total. */
static int newest_first(const void *a, const void *b)
{
	const struct held *x = a, *y = b;

	if (x->at != y->at)
		return x->at > y->at ? -1 : 1;
	return -strcmp(x->name, y->name);
}

/* EVERY SEGMENT OF `program` IN `dir`, newest first, with its size and the
 * marks `rules` give it at `now_us`: on the heap, as many as there are.
 * sec 704: a pass read the first 256 the directory listed, in no order, so
 * with more the oldest could escape every pass, and the rules ranked a
 * subset. FILE when the directory will not open (errno says why) or the
 * heap would not; MALFORMED when the rules will not plan. */
struct held_list {
	struct held *segs;
	fzn_retain_segment_t *sizes;
	uint8_t *marks;
	size_t n;
};

static void held_free(struct held_list *l)
{
	free(l->segs);
	free(l->sizes);
	free(l->marks);
	memset(l, 0, sizeof(*l));
}

static uint64_t changed_ns(const struct stat *st)
{
	return ((uint64_t)st->st_mtim.tv_sec * 1000000000u) + (uint64_t)st->st_mtim.tv_nsec;
}

static fzn_log_pack_err_t held_scan(const char *dir, const char *program,
                                    const fzn_retain_rule_t *rules, size_t n_rules,
                                    uint64_t now_us, struct held_list *l)
{
	char path[PATH_MAX_];
	struct dirent *e;
	size_t cap = 0, i;
	DIR *d;

	memset(l, 0, sizeof(*l));
	d = opendir(dir);
	if (!d)
		return FZN_LOG_PACK_ERR_FILE;
	while ((e = readdir(d)) != NULL) {
		struct held h;

		h.at = segment_at(e->d_name, program, &h.packed);
		if (h.at == 0u || strlen(e->d_name) >= sizeof(h.name))
			continue;
		h.changed_ns = 0;
		if (l->n == cap) {
			struct held *grown;

			cap = cap ? 2u * cap : 64u;
			grown = realloc(l->segs, cap * sizeof(*grown));
			if (!grown) {
				(void)closedir(d);
				held_free(l);
				errno = ENOMEM;
				return FZN_LOG_PACK_ERR_FILE;
			}
			l->segs = grown;
		}
		strcpy(h.name, e->d_name);
		l->segs[l->n++] = h;
	}
	(void)closedir(d);
	if (l->n)
		qsort(l->segs, l->n, sizeof(l->segs[0]), newest_first);
	l->sizes = malloc((l->n ? l->n : 1u) * sizeof(*l->sizes));
	l->marks = malloc(l->n ? l->n : 1u);
	if (!l->sizes || !l->marks) {
		held_free(l);
		errno = ENOMEM;
		return FZN_LOG_PACK_ERR_FILE;
	}
	for (i = 0; i < l->n; i++) {
		struct stat st;

		(void)snprintf(path, sizeof(path), "%s/%s", dir, l->segs[i].name);
		l->sizes[i].closed_us = l->segs[i].at;
		memset(&st, 0, sizeof(st));
		l->sizes[i].bytes = stat(path, &st) == 0 && st.st_size > 0 ? (uint64_t)st.st_size : 0u;
		l->segs[i].changed_ns = changed_ns(&st);
	}
	if (fzn_retain_marks(program, l->sizes, l->n, rules, n_rules, now_us, l->marks)
	    != FZN_RETAIN_OK) {
		held_free(l);
		return FZN_LOG_PACK_ERR_MALFORMED;
	}
	return FZN_LOG_PACK_OK;
}

/* ONE SEGMENT IN HAND: its bytes, its lines and what is said of each. */
struct segment_read {
	uint8_t *b;
	size_t len, cap, body; /* `body` without the trailer */
	size_t *starts, lines, cap_lines;
	uint8_t *drop;
	uint64_t *step; /* what a line that stays is thinned by, sec 1615 */
	char **repl;    /* a summary in its place */
	size_t *repl_len;
	size_t dropped, kept_other;
	trailer_t tr;
};

static void segment_read_free(struct segment_read *g)
{
	size_t i;

	for (i = 0; g->repl && i < g->lines; i++)
		free(g->repl[i]);
	free(g->repl);
	free(g->repl_len);
	free(g->step);
	free(g->drop);
	free(g->starts);
	free(g->b);
	memset(g, 0, sizeof(*g));
}

static size_t line_end(const struct segment_read *g, size_t i)
{
	return i + 1u < g->lines ? g->starts[i + 1u] : g->body;
}

/* The lines before `*at` judged, newest first, until `budget` bytes of them
 * are; `*at` is 0 once all are. Headers go only with the whole. */
static void judge(fzn_retain_walk_t *walk, uint8_t mark, struct segment_read *g, size_t *at,
                  uint64_t budget, uint64_t *worked)
{
	static uint8_t text[FZN_ENTRY_TEXT_MAX];
	static const uint8_t no_machine[FZN_ENTRY_MACHINE_LEN] = { 0 };
	const int whole = mark == FZN_RETAIN_MARK_PRUNED;

	while (*at > 0u && *worked < budget) {
		const size_t i = --*at, len = line_end(g, i) - g->starts[i];
		const char *line = (const char *)g->b + g->starts[i];
		char host[FZN_ENTRY_WORD_MAX + 1u];
		fzn_entry_t e;

		*worked += len;
		g->drop[i] = 0;
		g->step[i] = 0;
		if (line[0] == '#')
			continue;
		if (fzn_entry_classic_parse(line, len, no_machine, &e, host, text, sizeof(text))
		    == FZN_ENTRY_OK)
			g->drop[i] = (uint8_t)fzn_retain_walk_judge(walk, mark, e.time_us, e.level,
			                                            e.subsystem, e.text, e.text_len, len,
			                                            &g->step[i]);
		else
			g->drop[i] = (uint8_t)whole;
		if (g->drop[i])
			g->dropped++;
		else
			g->kept_other++;
	}
}

/* ---- thinning, sec 1615 ------------------------------------------------- */

/* ONE (STEP, SUBSYSTEM, KEY)'s run of lines in the step being summed up:
 * lines come oldest first, so a step's lines of one key are summed up
 * until a line of the next step arrives. */
struct thin_stream {
	uint64_t step, bucket;
	char subsystem[FZN_ENTRY_SUBSYSTEM_MAX + 1u];
	uint8_t key[FZN_THIN_KEY_MAX];
	size_t key_len;
	fzn_thin_t acc;
	size_t *members, n_members, cap_members;
};

struct thin_table {
	struct thin_stream **slot;
	size_t cap, used;
};

static uint64_t thin_hash(uint64_t step, const char *subsystem, const uint8_t *key, size_t key_len)
{
	uint64_t h = 1469598103934665603u ^ step;
	size_t i;

	for (i = 0; subsystem[i]; i++)
		h = (h ^ (uint8_t)subsystem[i]) * 1099511628211u;
	h = (h ^ 0xffu) * 1099511628211u;
	for (i = 0; i < key_len; i++)
		h = (h ^ key[i]) * 1099511628211u;
	return h;
}

static int thin_same(const struct thin_stream *t, uint64_t step, const char *subsystem,
                     const uint8_t *key, size_t key_len)
{
	return t->step == step && t->key_len == key_len && memcmp(t->key, key, key_len) == 0
	       && strcmp(t->subsystem, subsystem) == 0;
}

/* The stream of (step, subsystem, key), made where there is none; NULL
 * only when memory is short. */
static struct thin_stream *thin_find(struct thin_table *t, uint64_t step, const char *subsystem,
                                     const uint8_t *key, size_t key_len)
{
	size_t at;

	if (t->used * 2u >= t->cap) {
		size_t cap = t->cap ? t->cap * 2u : 64u, i;
		struct thin_stream **slot = calloc(cap, sizeof(*slot));

		if (!slot)
			return NULL;
		for (i = 0; i < t->cap; i++)
			if (t->slot[i]) {
				size_t j = (size_t)(thin_hash(t->slot[i]->step, t->slot[i]->subsystem,
				                              t->slot[i]->key, t->slot[i]->key_len)
				                    & (cap - 1u));

				while (slot[j])
					j = (j + 1u) & (cap - 1u);
				slot[j] = t->slot[i];
			}
		free(t->slot);
		t->slot = slot;
		t->cap = cap;
	}
	at = (size_t)(thin_hash(step, subsystem, key, key_len) & (t->cap - 1u));
	while (t->slot[at]) {
		if (thin_same(t->slot[at], step, subsystem, key, key_len))
			return t->slot[at];
		at = (at + 1u) & (t->cap - 1u);
	}
	t->slot[at] = calloc(1u, sizeof(**t->slot));
	if (!t->slot[at])
		return NULL;
	t->slot[at]->step = step;
	(void)snprintf(t->slot[at]->subsystem, sizeof(t->slot[at]->subsystem), "%s", subsystem);
	memcpy(t->slot[at]->key, key, key_len);
	t->slot[at]->key_len = key_len;
	t->used++;
	return t->slot[at];
}

static void thin_table_free(struct thin_table *t)
{
	size_t i;

	for (i = 0; i < t->cap; i++)
		if (t->slot[i]) {
			free(t->slot[i]->members);
			free(t->slot[i]);
		}
	free(t->slot);
	memset(t, 0, sizeof(*t));
}

/* THE STEP'S LINES, two or more, as one: its summary in place of the first,
 * the rest dropped. Fewer, or a summary past what a line holds, and the
 * lines stay as written. 0 only when memory is short. */
static int thin_flush(struct thin_stream *s, struct segment_read *g)
{
	static uint8_t text[FZN_ENTRY_TEXT_MAX];
	static char summary[FZN_ENTRY_TEXT_MAX + 1u], line[FZN_ENTRY_LINE_MAX + 1u];
	static const uint8_t no_machine[FZN_ENTRY_MACHINE_LEN] = { 0 };
	size_t first, end, n, k;
	char host[FZN_ENTRY_WORD_MAX + 1u];
	fzn_entry_t e;

	if (s->n_members < 2u) {
		s->n_members = 0;
		return 1;
	}
	first = s->members[0];
	end = line_end(g, first);
	if (fzn_thin_text(&s->acc, s->step, summary, sizeof(summary), &n)
	    && fzn_entry_classic_parse((const char *)g->b + g->starts[first], end - g->starts[first],
	                               no_machine, &e, host, text, sizeof(text))
	               == FZN_ENTRY_OK) {
		e.text = (const uint8_t *)summary;
		e.text_len = n;
		e.time_us = s->acc.from_us;
		if (fzn_entry_classic(&e, host, line, sizeof(line), &n) == FZN_ENTRY_OK) {
			if (!(g->repl[first] = malloc(n)))
				return 0;
			memcpy(g->repl[first], line, n);
			g->repl_len[first] = n;
			for (k = 1; k < s->n_members; k++)
				g->drop[s->members[k]] = 1;
			g->dropped += s->n_members - 1u;
		}
	}
	s->n_members = 0;
	return 1;
}

/* The lines `step` names from `*at` on summed up by it, oldest first, until
 * `budget` bytes are gone through: a summary written into `repl` for each step
 * of two lines or more, the rest set in `drop`. `*at` is past the last once
 * all are, and `t` let go of. 0 only when memory is short. */
static int thin_lines(struct thin_table *t, struct segment_read *g, size_t *at, uint64_t budget,
                      uint64_t *worked)
{
	static uint8_t text[FZN_ENTRY_TEXT_MAX];
	static const uint8_t no_machine[FZN_ENTRY_MACHINE_LEN] = { 0 };
	size_t k;

	for (; *at < g->lines && *worked < budget; ++*at) {
		const size_t i = *at, end = line_end(g, i);
		size_t key_len;
		char host[FZN_ENTRY_WORD_MAX + 1u];
		const uint8_t *key;
		struct thin_stream *s;
		fzn_entry_t e;
		uint64_t bucket;

		*worked += end - g->starts[i];
		if (!g->step[i] || g->drop[i]
		    || fzn_entry_classic_parse((const char *)g->b + g->starts[i], end - g->starts[i],
		                               no_machine, &e, host, text, sizeof(text))
		               != FZN_ENTRY_OK
		    || !fzn_thin_key(e.text, e.text_len, &key, &key_len))
			continue;
		if (!(s = thin_find(t, g->step[i], e.subsystem, key, key_len)))
			return 0;
		bucket = e.time_us / g->step[i];
		if (s->n_members && s->bucket != bucket && !thin_flush(s, g))
			return 0;
		if (!s->n_members) {
			fzn_thin_init(&s->acc);
			s->bucket = bucket;
		}
		if (!fzn_thin_add(&s->acc, e.text, e.text_len, e.time_us))
			continue;
		if (s->n_members == s->cap_members) {
			size_t cap = s->cap_members ? s->cap_members * 2u : 8u;
			size_t *m = realloc(s->members, cap * sizeof(*m));

			if (!m)
				return 0;
			s->members = m;
			s->cap_members = cap;
		}
		s->members[s->n_members++] = i;
	}
	if (*at < g->lines)
		return 1;
	for (k = 0; k < t->cap; k++)
		if (t->slot[k] && !thin_flush(t->slot[k], g))
			return 0;
	thin_table_free(t);
	return 1;
}

/* ---- what was judged, kept between passes, sec 2219 ---------------------- */

struct judged_segment {
	char name[256];
	uint64_t bytes, changed_ns, next_us;
	uint8_t mark;
};

struct judged_program {
	struct judged_program *next;
	char program[FZN_ENTRY_WORD_MAX + 1u];
	uint64_t rules;
	struct judged_segment *segs; /* newest first, as the pass went */
	size_t n;
};

struct fzn_log_pack_judged {
	struct judged_program *first;
};

fzn_log_pack_judged_t *fzn_log_pack_judged_new(void)
{
	return calloc(1u, sizeof(fzn_log_pack_judged_t));
}

void fzn_log_pack_judged_free(fzn_log_pack_judged_t *judged)
{
	while (judged && judged->first) {
		struct judged_program *p = judged->first;

		judged->first = p->next;
		free(p->segs);
		free(p);
	}
	free(judged);
}

/* The rules as one number, so that other rules are seen to be: a rule is
 * parsed into zeroed room and copied whole, so equal ones are equal bytes;
 * where they are not, everything is read once more. */
static uint64_t rules_print(const fzn_retain_rule_t *rules, size_t n)
{
	const uint8_t *b = (const uint8_t *)rules;
	uint64_t h = 1469598103934665603u;
	size_t i;

	for (i = 0; i < n * sizeof(*rules); i++)
		h = (h ^ b[i]) * 1099511628211u;
	return h;
}

static struct judged_program *judged_find(fzn_log_pack_judged_t *judged, const char *program)
{
	struct judged_program *p = judged ? judged->first : NULL;

	while (p && strcmp(p->program, program) != 0)
		p = p->next;
	return p;
}

/* ---- the pass over a program's segments ---------------------------------- */

enum retain_phase {
	RETAIN_NEXT,  /* the next segment, opened where it is to be read */
	RETAIN_READ,  /* its bytes */
	RETAIN_CHAIN, /* the chain over a packed one's */
	RETAIN_LINES, /* where its lines start */
	RETAIN_JUDGE, /* each judged */
	RETAIN_THIN,  /* those to be thinned summed up */
	RETAIN_WHOLE, /* it goes, stays, or is packed again */
	RETAIN_WRITE, /* what stays, beside it */
	RETAIN_CHECK, /* and unpacked again to be checked */
	RETAIN_THROUGH
};

struct fzn_log_pack_retaining {
	int fd; /* the chain's file, locked; -1 where another instance has it */
	char dir[PATH_MAX_], program[FZN_ENTRY_WORD_MAX + 1u];
	const fzn_retain_rule_t *rules;
	size_t n_rules;
	const fzn_hash_ops_t *hash;
	fzn_log_pack_signer_t signer;
	int has_signer;
	uint64_t now_us;
	fzn_log_pack_may_go_t may_go;
	void *may_go_ctx;
	fzn_log_pack_judged_t *judged;
	fzn_retain_walk_t walk;
	struct held_list l;
	uint8_t *due;        /* of each segment, whether it is read */
	uint64_t *next;      /* and when it is next to be */
	int entries;
	fzn_log_pack_retained_t report;

	enum retain_phase phase;
	size_t i; /* the segment in hand */
	char path[PATH_MAX_], tmp[PATH_MAX_];
	int readable, all;
	struct segment_read g;
	size_t at; /* how far the phase has come: bytes or lines */
	FILE *in, *out;
	ZSTD_DCtx *dc;
	ZSTD_CCtx *cc;
	size_t last, in_pos, in_size;
	int out_full; /* zstd may hold more than it had room to give */
	uint8_t state[FZN_LOG_PACK_HASH_LEN];
	struct thin_table thin;
	uint8_t *kept; /* what is packed again */
	size_t n_kept;
	int part; /* `tmp` is ours, and not in place yet */
	uint8_t inbuf[1u << 16];
	fzn_log_pack_verifying_t check;
};

/* The segment in hand let go of, and a part-written file with it. */
static void retain_let_go(fzn_log_pack_retaining_t *r)
{
	if (r->in)
		(void)fclose(r->in);
	if (r->out)
		(void)fclose(r->out);
	r->in = r->out = NULL;
	ZSTD_freeDCtx(r->dc);
	ZSTD_freeCCtx(r->cc);
	r->dc = NULL;
	r->cc = NULL;
	fzn_log_pack_verify_end(&r->check);
	if (r->part)
		(void)remove(r->tmp);
	r->part = 0;
	free(r->kept);
	r->kept = NULL;
	r->n_kept = 0;
	thin_table_free(&r->thin);
	segment_read_free(&r->g);
}

void fzn_log_pack_retain_end(fzn_log_pack_retaining_t *pass)
{
	struct flock lk;

	if (!pass)
		return;
	retain_let_go(pass);
	held_free(&pass->l);
	free(pass->due);
	free(pass->next);
	if (pass->fd >= 0) {
		memset(&lk, 0, sizeof(lk));
		lk.l_type = F_UNLCK;
		lk.l_whence = SEEK_SET;
		(void)fcntl(pass->fd, F_SETLK, &lk);
		(void)close(pass->fd);
	}
	free(pass);
}

/* WHICH SEGMENTS ARE READ: those of which nothing is known, or something is
 * due; all where one is and the rules count across them. */
static void retain_due(fzn_log_pack_retaining_t *r)
{
	const struct judged_program *known = judged_find(r->judged, r->program);
	int any;
	size_t i, k;

	if (known && known->rules != rules_print(r->rules, r->n_rules))
		known = NULL;
	any = !known || known->n != r->l.n;
	for (i = 0; i < r->l.n; i++) {
		const struct judged_segment *was = NULL;

		/* THE SAME PLACE, or a little on: both lists are newest first. */
		for (k = 0; known && !was && k < known->n; k++)
			if (!strcmp(known->segs[(i + k) % known->n].name, r->l.segs[i].name))
				was = &known->segs[(i + k) % known->n];
		r->due[i] = !was || was->bytes != r->l.sizes[i].bytes || was->changed_ns != r->l.segs[i].changed_ns
		            || was->mark != r->l.marks[i] || r->now_us >= was->next_us;
		r->next[i] = was ? was->next_us : 0;
		any |= r->due[i];
	}
	if (any && fzn_retain_counts_entries(r->program, r->rules, r->n_rules))
		memset(r->due, 1, r->l.n);
}

/* WHAT THIS PASS FOUND, for the next: only of a pass that got through. */
static void retain_remember(fzn_log_pack_retaining_t *r)
{
	struct judged_program *p = judged_find(r->judged, r->program);
	struct judged_segment *segs;
	size_t i, n = 0;

	if (!r->judged || !r->entries || !(segs = calloc(r->l.n ? r->l.n : 1u, sizeof(*segs))))
		return;
	if (!p) {
		if (!(p = calloc(1u, sizeof(*p)))) {
			free(segs);
			return;
		}
		(void)snprintf(p->program, sizeof(p->program), "%s", r->program);
		p->next = r->judged->first;
		r->judged->first = p;
	}
	for (i = 0; i < r->l.n; i++) {
		if (!r->l.segs[i].name[0])
			continue;
		memcpy(segs[n].name, r->l.segs[i].name, sizeof(segs[n].name));
		segs[n].bytes = r->l.sizes[i].bytes;
		segs[n].changed_ns = r->l.segs[i].changed_ns;
		segs[n].next_us = r->next[i];
		segs[n].mark = r->l.marks[i];
		n++;
	}
	free(p->segs);
	p->segs = segs;
	p->n = n;
	p->rules = rules_print(r->rules, r->n_rules);
}

fzn_log_pack_err_t fzn_log_pack_retain_begin(fzn_log_pack_retaining_t **out, const char *dir,
                                             const char *program, const fzn_retain_rule_t *rules,
                                             size_t n_rules, const fzn_hash_ops_t *hash,
                                             const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                             fzn_log_pack_may_go_t may_go, void *may_go_ctx,
                                             fzn_log_pack_judged_t *judged)
{
	fzn_log_pack_retaining_t *r;
	char chain_path[PATH_MAX_];
	fzn_log_pack_err_t err;
	struct flock lk;
	int k;

	if (out)
		*out = NULL;
	if (!out || !dir || !program || !program[0] || strchr(program, '/') || (!rules && n_rules) || !hash
	    || !hash->hash || strlen(dir) >= sizeof(r->dir) || strlen(program) >= sizeof(r->program))
		return FZN_LOG_PACK_ERR_MALFORMED;
	k = snprintf(chain_path, sizeof(chain_path), "%s/%s.chain", dir, program);
	if (k <= 0 || (size_t)k >= sizeof(chain_path))
		return FZN_LOG_PACK_ERR_MALFORMED;
	if (!(r = calloc(1u, sizeof(*r))))
		return FZN_LOG_PACK_ERR_FILE;
	strcpy(r->dir, dir);
	strcpy(r->program, program);
	r->rules = rules;
	r->n_rules = n_rules;
	r->hash = hash;
	if (signer) {
		r->signer = *signer;
		r->has_signer = 1;
	}
	r->now_us = now_us;
	r->may_go = may_go;
	r->may_go_ctx = may_go_ctx;
	r->judged = judged;
	r->fd = open(chain_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (r->fd < 0) {
		fzn_log_pack_retain_end(r);
		return FZN_LOG_PACK_ERR_FILE;
	}
	memset(&lk, 0, sizeof(lk));
	lk.l_type = F_WRLCK;
	lk.l_whence = SEEK_SET;
	if (fcntl(r->fd, F_SETLK, &lk) != 0) {
		const int busy = errno == EACCES || errno == EAGAIN;

		(void)close(r->fd);
		r->fd = -1;
		if (busy) {
			r->phase = RETAIN_THROUGH;
			*out = r;
			return FZN_LOG_PACK_OK;
		}
		fzn_log_pack_retain_end(r);
		return FZN_LOG_PACK_ERR_FILE;
	}
	err = held_scan(dir, program, rules, n_rules, now_us, &r->l);
	if (err == FZN_LOG_PACK_OK
	    && fzn_retain_walk_init(&r->walk, program, rules, n_rules, now_us) != FZN_RETAIN_OK)
		err = FZN_LOG_PACK_ERR_MALFORMED;
	if (err == FZN_LOG_PACK_OK) {
		r->due = calloc(r->l.n ? r->l.n : 1u, 1u);
		r->next = calloc(r->l.n ? r->l.n : 1u, sizeof(*r->next));
		if (!r->due || !r->next)
			err = FZN_LOG_PACK_ERR_FILE;
	}
	if (err != FZN_LOG_PACK_OK) {
		fzn_log_pack_retain_end(r);
		return err;
	}
	r->entries = fzn_retain_reads_entries(program, rules, n_rules);
	if (r->entries)
		retain_due(r);
	*out = r;
	return FZN_LOG_PACK_OK;
}

/* The next segment. */
static fzn_log_pack_err_t retain_next(fzn_log_pack_retaining_t *r)
{
	const struct held *h;

	if (r->i == r->l.n) {
		retain_remember(r);
		r->phase = RETAIN_THROUGH;
		return FZN_LOG_PACK_OK;
	}
	h = &r->l.segs[r->i];
	if (snprintf(r->path, sizeof(r->path), "%s/%s", r->dir, h->name) >= (int)sizeof(r->path)
	    || snprintf(r->tmp, sizeof(r->tmp), "%s/%s.new", r->dir, h->name) >= (int)sizeof(r->tmp))
		return FZN_LOG_PACK_ERR_MALFORMED;
	if (r->entries && !r->due[r->i]) {
		r->report.passed++;
		r->i++;
		return FZN_LOG_PACK_OK;
	}
	/* NO ENTRY RULE: the whole-segment plan, unread. */
	r->all = r->l.marks[r->i] == FZN_RETAIN_MARK_PRUNED;
	r->readable = 0;
	r->phase = RETAIN_WHOLE;
	r->next[r->i] = UINT64_MAX;
	if (!r->entries)
		return FZN_LOG_PACK_OK;
	r->report.read++;
	r->walk.next_us = UINT64_MAX;
	r->last = r->in_pos = r->in_size = 0;
	r->out_full = 0;
	r->g.cap = sizeof(r->inbuf);
	r->g.b = malloc(r->g.cap);
	r->in = fopen(r->path, "rb");
	if (h->packed)
		r->dc = ZSTD_createDCtx();
	if (r->g.b && r->in && (!h->packed || r->dc))
		r->phase = RETAIN_READ;
	return FZN_LOG_PACK_OK;
}

/* Its bytes, unpacked where it is packed, at most FZN_LOG_PACK_RETAIN_READ_MAX. */
static void retain_read(fzn_log_pack_retaining_t *r, uint64_t budget, uint64_t *worked)
{
	const int packed = r->l.segs[r->i].packed;
	struct segment_read *g = &r->g;

	r->phase = RETAIN_WHOLE; /* unread, unless it is read to its end */
	while (*worked < budget) {
		const size_t had = g->len;

		if (r->in_pos == r->in_size && !r->out_full) {
			r->in_size = fread(r->inbuf, 1u, sizeof(r->inbuf), r->in);
			r->in_pos = 0;
			if (!r->in_size) {
				if (ferror(r->in) || (packed && r->last != 0u))
					return;
				g->body = g->len;
				r->readable = 1;
				r->at = 0;
				r->phase = packed ? RETAIN_CHAIN : RETAIN_LINES;
				return;
			}
		}
		if (g->len == g->cap) {
			uint8_t *grown;

			if (g->cap >= FZN_LOG_PACK_RETAIN_READ_MAX || !(grown = realloc(g->b, g->cap * 2u)))
				return;
			g->b = grown;
			g->cap *= 2u;
		}
		if (packed) {
			ZSTD_inBuffer src = { r->inbuf, r->in_size, r->in_pos };
			ZSTD_outBuffer dst = { g->b + g->len, g->cap - g->len, 0 };

			if (dst.size > budget - *worked)
				dst.size = (size_t)(budget - *worked);
			r->last = ZSTD_decompressStream(r->dc, &dst, &src);
			if (ZSTD_isError(r->last))
				return;
			r->in_pos = src.pos;
			r->out_full = dst.pos == dst.size;
			g->len += dst.pos;
		} else {
			size_t take = r->in_size - r->in_pos;

			if (take > g->cap - g->len)
				take = g->cap - g->len;
			memcpy(g->b + g->len, r->inbuf + r->in_pos, take);
			r->in_pos += take;
			g->len += take;
		}
		*worked += g->len - had;
	}
	r->phase = RETAIN_READ;
}

/* A PACKED ONE IS READ ONLY WHOLE AND SOUND: its trailer the last line, the
 * chain over the rest from its own prev. */
static void retain_chain(fzn_log_pack_retaining_t *r, uint64_t budget, uint64_t *worked)
{
	struct segment_read *g = &r->g;

	if (!r->at) {
		for (g->body = g->len ? g->len - 1u : 0u; g->body > 0u && g->b[g->body - 1u] != '\n'; g->body--)
			;
		if (g->len < 2u || g->len - g->body > TRAILER_MAX
		    || !parse_trailer(g->b + g->body, g->len - g->body, &g->tr))
			goto unsound;
		memcpy(r->state, g->tr.prev, sizeof(r->state));
	}
	while (r->at < g->body && *worked < budget) {
		const size_t take = g->body - r->at < FZN_LOG_PACK_CHUNK ? g->body - r->at : FZN_LOG_PACK_CHUNK;

		if (!fold_chunk(r->hash, r->state, g->b + r->at, take))
			goto unsound;
		r->at += take;
		*worked += take;
	}
	if (r->at < g->body)
		return;
	if (memcmp(r->state, g->tr.hash, FZN_LOG_PACK_HASH_LEN) != 0)
		goto unsound;
	r->at = 0;
	r->phase = RETAIN_LINES;
	return;
unsound:
	r->readable = 0;
	r->phase = RETAIN_WHOLE;
}

/* Where each line starts. */
static void retain_lines(fzn_log_pack_retaining_t *r, uint64_t budget, uint64_t *worked)
{
	struct segment_read *g = &r->g;

	while (r->at < g->body && *worked < budget) {
		const uint8_t *nl = memchr(g->b + r->at, '\n', g->body - r->at);
		const size_t end = nl ? (size_t)(nl - g->b) + 1u : g->body;

		if (g->lines == g->cap_lines) {
			const size_t cap = g->cap_lines ? g->cap_lines * 2u : 1024u;
			size_t *grown = realloc(g->starts, cap * sizeof(*grown));

			if (!grown)
				goto unread;
			g->starts = grown;
			g->cap_lines = cap;
		}
		g->starts[g->lines++] = r->at;
		*worked += end - r->at;
		r->at = end;
	}
	if (r->at < g->body)
		return;
	g->drop = malloc(g->lines ? g->lines : 1u);
	g->step = malloc((g->lines ? g->lines : 1u) * sizeof(*g->step));
	if (g->drop && g->step) {
		r->at = g->lines;
		r->phase = RETAIN_JUDGE;
		return;
	}
unread:
	r->readable = 0;
	r->phase = RETAIN_WHOLE;
}

/* Every line judged: whether it all goes, and whether some is thinned. */
static fzn_log_pack_err_t retain_judged(fzn_log_pack_retaining_t *r)
{
	struct segment_read *g = &r->g;
	size_t j = 0;

	r->all = g->kept_other == 0u
	         && (g->dropped > 0u || r->l.marks[r->i] == FZN_RETAIN_MARK_PRUNED);
	r->phase = RETAIN_WHOLE;
	/* THINNED, sec 1615: a packed segment's lines a thin rule reached,
	 * summed up by their step. */
	while (!r->all && r->l.segs[r->i].packed && j < g->lines && !g->step[j])
		j++;
	if (r->all || !r->l.segs[r->i].packed || j == g->lines)
		return FZN_LOG_PACK_OK;
	g->repl = calloc(g->lines, sizeof(*g->repl));
	g->repl_len = calloc(g->lines, sizeof(*g->repl_len));
	r->at = j;
	r->phase = RETAIN_THIN;
	return g->repl && g->repl_len ? FZN_LOG_PACK_OK : FZN_LOG_PACK_ERR_FILE;
}

/* PACKED AGAIN without the lines dropped, and with a summary in place of each
 * line that has one: begun. */
static fzn_log_pack_err_t retain_repack(fzn_log_pack_retaining_t *r)
{
	struct segment_read *g = &r->g;
	size_t i, room = g->body;

	for (i = 0; g->repl && i < g->lines; i++)
		if (g->repl[i])
			room += g->repl_len[i];
	if (!(r->kept = malloc(room ? room : 1u)))
		return FZN_LOG_PACK_ERR_FILE;
	for (i = 0; i < g->lines; i++) {
		const size_t len = line_end(g, i) - g->starts[i];

		if (g->repl && g->repl[i]) {
			memcpy(r->kept + r->n_kept, g->repl[i], g->repl_len[i]);
			r->n_kept += g->repl_len[i];
		} else if (!g->drop[i]) {
			memcpy(r->kept + r->n_kept, g->b + g->starts[i], len);
			r->n_kept += len;
		}
	}
	r->out = fopen(r->tmp, "wb");
	r->part = r->out != NULL;
	r->cc = ZSTD_createCCtx();
	if (!r->out || !r->cc || ZSTD_isError(ZSTD_CCtx_setParameter(r->cc, ZSTD_c_checksumFlag, 1)))
		return FZN_LOG_PACK_ERR_FILE;
	memcpy(r->state, g->tr.prev, sizeof(r->state));
	r->at = 0;
	r->phase = RETAIN_WRITE;
	return FZN_LOG_PACK_OK;
}

static fzn_log_pack_err_t retain_write(fzn_log_pack_retaining_t *r, uint64_t budget, uint64_t *worked)
{
	char line[TRAILER_MAX];
	const trailer_t *old = &r->g.tr;
	trailer_t tr;
	size_t n;
	FILE *out;

	while (r->at < r->n_kept && *worked < budget) {
		const size_t take = r->n_kept - r->at < FZN_LOG_PACK_CHUNK ? r->n_kept - r->at : FZN_LOG_PACK_CHUNK;

		if (!fold_chunk(r->hash, r->state, r->kept + r->at, take))
			return FZN_LOG_PACK_ERR_CHAIN;
		if (!compress_into(r->cc, r->out, r->kept + r->at, take, ZSTD_e_continue))
			return FZN_LOG_PACK_ERR_FILE;
		r->at += take;
		*worked += take;
	}
	if (r->at < r->n_kept)
		return FZN_LOG_PACK_OK;
	memset(&tr, 0, sizeof(tr));
	tr.repacked = 1;
	memcpy(tr.prev, old->prev, FZN_LOG_PACK_HASH_LEN);
	memcpy(tr.hash, r->state, FZN_LOG_PACK_HASH_LEN);
	memcpy(tr.was, carried(old), FZN_LOG_PACK_HASH_LEN);
	tr.dropped = old->dropped + r->g.dropped;
	n = repacked_trailer(&tr, r->has_signer ? &r->signer : NULL, line);
	if (!n || !compress_into(r->cc, r->out, (const uint8_t *)line, n, ZSTD_e_end) || fflush(r->out) != 0
	    || fsync(fileno(r->out)) != 0)
		return FZN_LOG_PACK_ERR_FILE;
	out = r->out;
	r->out = NULL;
	if (fclose(out) != 0)
		return FZN_LOG_PACK_ERR_FILE;
	r->phase = RETAIN_CHECK;
	return fzn_log_pack_verify_begin(&r->check, r->tmp, tr.prev, r->hash, NULL, UINT64_MAX);
}

/* WRITTEN BESIDE, VERIFIED, RENAMED: the chain it carries must be the one it
 * carried before. */
static fzn_log_pack_err_t retain_check(fzn_log_pack_retaining_t *r, uint64_t budget, uint64_t *worked)
{
	uint8_t carry[FZN_LOG_PACK_HASH_LEN];
	const uint64_t before = r->check.unpacked;
	int done = 0, is_signed = 0;
	struct stat st;

	if (fzn_log_pack_verify_step(&r->check, budget - *worked, &done, carry, &is_signed, NULL) != FZN_LOG_PACK_OK)
		return FZN_LOG_PACK_ERR_CHAIN;
	*worked += r->check.unpacked - before;
	if (!done)
		return FZN_LOG_PACK_OK;
	if (memcmp(carry, carried(&r->g.tr), FZN_LOG_PACK_HASH_LEN) != 0)
		return FZN_LOG_PACK_ERR_CHAIN;
	if (rename(r->tmp, r->path) != 0)
		return FZN_LOG_PACK_ERR_FILE;
	r->part = 0;
	r->report.repacked++;
	/* AS IT IS NOW, for the next pass to know it by. */
	if (stat(r->path, &st) == 0) {
		r->l.sizes[r->i].bytes = (uint64_t)st.st_size;
		r->l.segs[r->i].changed_ns = changed_ns(&st);
	}
	r->phase = RETAIN_NEXT;
	return FZN_LOG_PACK_OK;
}

/* What becomes of it. */
static fzn_log_pack_err_t retain_whole(fzn_log_pack_retaining_t *r)
{
	if (r->readable)
		r->next[r->i] = r->walk.next_us;
	/* HELD BACK BY THE CALLER, sec 592: a fossil short of its replicas. It
	 * is asked of again at the next pass. */
	if (r->all && r->may_go && !r->may_go(r->may_go_ctx, r->l.segs[r->i].name)) {
		r->all = 0;
		r->next[r->i] = 0;
	}
	if (r->all) {
		/* GONE ALREADY is another instance's pass, and fine. */
		if (remove(r->path) != 0 && errno != ENOENT)
			return FZN_LOG_PACK_ERR_FILE;
		r->report.removed++;
		r->l.segs[r->i].name[0] = '\0';
	} else if (r->readable && r->g.dropped && r->l.segs[r->i].packed) {
		return retain_repack(r);
	}
	r->phase = RETAIN_NEXT;
	return FZN_LOG_PACK_OK;
}

fzn_log_pack_err_t fzn_log_pack_retain_step(fzn_log_pack_retaining_t *pass, uint64_t budget,
                                            int *done, fzn_log_pack_retained_t *report)
{
	fzn_log_pack_err_t err = FZN_LOG_PACK_OK;
	uint64_t worked = 0;

	if (!pass || !done || !report)
		return FZN_LOG_PACK_ERR_MALFORMED;
	while (err == FZN_LOG_PACK_OK && pass->phase != RETAIN_THROUGH && worked < budget) {
		const enum retain_phase was = pass->phase;

		switch (pass->phase) {
		case RETAIN_NEXT:
			err = retain_next(pass);
			break;
		case RETAIN_READ:
			retain_read(pass, budget, &worked);
			break;
		case RETAIN_CHAIN:
			retain_chain(pass, budget, &worked);
			break;
		case RETAIN_LINES:
			retain_lines(pass, budget, &worked);
			break;
		case RETAIN_JUDGE:
			judge(&pass->walk, pass->l.marks[pass->i], &pass->g, &pass->at, budget, &worked);
			if (!pass->at)
				err = retain_judged(pass);
			break;
		case RETAIN_THIN:
			if (!thin_lines(&pass->thin, &pass->g, &pass->at, budget, &worked))
				err = FZN_LOG_PACK_ERR_FILE;
			else if (pass->at == pass->g.lines)
				pass->phase = RETAIN_WHOLE;
			break;
		case RETAIN_WHOLE:
			err = retain_whole(pass);
			break;
		case RETAIN_WRITE:
			err = retain_write(pass, budget, &worked);
			break;
		case RETAIN_CHECK:
			err = retain_check(pass, budget, &worked);
			break;
		case RETAIN_THROUGH:
			break;
		}
		if (err != FZN_LOG_PACK_OK || (was != RETAIN_NEXT && pass->phase == RETAIN_NEXT)) {
			retain_let_go(pass);
			pass->i++;
		}
	}
	if (err != FZN_LOG_PACK_OK)
		pass->phase = RETAIN_THROUGH;
	*report = pass->report;
	*done = pass->phase == RETAIN_THROUGH;
	return err;
}

fzn_log_pack_err_t fzn_log_pack_retain(const char *dir, const char *program,
                                       const fzn_retain_rule_t *rules, size_t n_rules,
                                       const fzn_hash_ops_t *hash,
                                       const fzn_log_pack_signer_t *signer, uint64_t now_us,
                                       size_t *removed, size_t *repacked)
{
	return fzn_log_pack_retain_held(dir, program, rules, n_rules, hash, signer, now_us, NULL,
	                                NULL, removed, repacked);
}

/* ONE CALL: every segment read, in steps without a budget. */
fzn_log_pack_err_t fzn_log_pack_retain_held(const char *dir, const char *program,
                                            const fzn_retain_rule_t *rules, size_t n_rules,
                                            const fzn_hash_ops_t *hash,
                                            const fzn_log_pack_signer_t *signer,
                                            uint64_t now_us, fzn_log_pack_may_go_t may_go,
                                            void *may_go_ctx, size_t *removed,
                                            size_t *repacked)
{
	fzn_log_pack_retained_t report = { 0, 0, 0, 0 };
	fzn_log_pack_retaining_t *pass;
	fzn_log_pack_err_t err;
	int done = 0;

	if (!removed || !repacked)
		return FZN_LOG_PACK_ERR_MALFORMED;
	*removed = 0;
	*repacked = 0;
	err = fzn_log_pack_retain_begin(&pass, dir, program, rules, n_rules, hash, signer, now_us, may_go,
	                                may_go_ctx, NULL);
	while (err == FZN_LOG_PACK_OK && !done)
		err = fzn_log_pack_retain_step(pass, UINT64_MAX, &done, &report);
	fzn_log_pack_retain_end(pass);
	*removed = report.removed;
	*repacked = report.repacked;
	return err;
}

fzn_log_pack_err_t fzn_log_pack_plan(const char *dir, const char *program,
                                     const fzn_retain_rule_t *rules, size_t n_rules,
                                     uint64_t now_us, char (*names)[FZN_LOG_PACK_NAME_MAX],
                                     size_t max, size_t *count)
{
	struct held_list l;
	fzn_log_pack_err_t err;
	size_t i;

	if (!count)
		return FZN_LOG_PACK_ERR_MALFORMED;
	*count = 0;
	if (!dir || !program || !program[0] || strchr(program, '/') || (!rules && n_rules)
	    || (!names && max))
		return FZN_LOG_PACK_ERR_MALFORMED;
	err = held_scan(dir, program, rules, n_rules, now_us, &l);
	if (err != FZN_LOG_PACK_OK)
		return err == FZN_LOG_PACK_ERR_FILE && errno == ENOENT ? FZN_LOG_PACK_OK : err;
	for (i = 0; i < l.n && *count < max; i++)
		if (l.marks[i] == FZN_RETAIN_MARK_PRUNED) {
			(void)snprintf(names[*count], FZN_LOG_PACK_NAME_MAX, "%s", l.segs[i].name);
			(*count)++;
		}
	held_free(&l);
	return FZN_LOG_PACK_OK;
}

/* ---- the fossil class, sec 588 ------------------------------------------- */

/* `from` copied to `to` through `tmp`, synced and renamed into place. */
static int copy_whole(const char *from, const char *tmp, const char *to)
{
	static uint8_t buf[65536];
	ssize_t got;
	int in, out, ok = 1;

	in = open(from, O_RDONLY | O_CLOEXEC);
	if (in < 0)
		return 0;
	out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (out < 0) {
		(void)close(in);
		return 0;
	}
	while (ok && (got = read(in, buf, sizeof(buf))) != 0) {
		if (got < 0)
			ok = errno == EINTR;
		else
			ok = write(out, buf, (size_t)got) == got;
	}
	ok = ok && fsync(out) == 0;
	ok = (close(out) == 0) && ok;
	(void)close(in);
	if (!ok || rename(tmp, to) != 0) {
		(void)remove(tmp);
		return 0;
	}
	return 1;
}

fzn_log_pack_err_t fzn_log_pack_archive(const char *dir, const char *program,
                                        const fzn_retain_rule_t *rules, size_t n_rules,
                                        const char *archive, uint64_t now_us,
                                        size_t *archived)
{
	struct held_list l = { NULL, NULL, NULL, 0 };
	char chain_path[PATH_MAX_], path[PATH_MAX_], dest[PATH_MAX_], tmp[PATH_MAX_];
	fzn_log_pack_err_t err = FZN_LOG_PACK_OK;
	struct flock lk;
	size_t i;
	int fd, k;

	if (!dir || !program || !program[0] || strchr(program, '/') || (!rules && n_rules)
	    || !archive || !archive[0] || !archived)
		return FZN_LOG_PACK_ERR_MALFORMED;
	*archived = 0;
	k = snprintf(chain_path, sizeof(chain_path), "%s/%s.chain", dir, program);
	if (k <= 0 || (size_t)k >= sizeof(chain_path))
		return FZN_LOG_PACK_ERR_MALFORMED;
	fd = open(chain_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (fd < 0)
		return FZN_LOG_PACK_ERR_FILE;
	memset(&lk, 0, sizeof(lk));
	lk.l_type = F_WRLCK;
	lk.l_whence = SEEK_SET;
	if (fcntl(fd, F_SETLK, &lk) != 0) {
		(void)close(fd);
		return (errno == EACCES || errno == EAGAIN) ? FZN_LOG_PACK_OK : FZN_LOG_PACK_ERR_FILE;
	}
	err = held_scan(dir, program, rules, n_rules, now_us, &l);
	if (err != FZN_LOG_PACK_OK)
		goto done;
	for (i = 0; i < l.n && err == FZN_LOG_PACK_OK; i++) {
		if (!l.segs[i].packed || !(l.marks[i] & FZN_RETAIN_MARK_ARCHIVED)
		    || (l.marks[i] & FZN_RETAIN_MARK_KEPT))
			continue;
		if (snprintf(path, sizeof(path), "%s/%s", dir, l.segs[i].name) >= (int)sizeof(path)
		    || snprintf(dest, sizeof(dest), "%s/%s", archive, l.segs[i].name)
		               >= (int)sizeof(dest)
		    || snprintf(tmp, sizeof(tmp), "%s/%s.new", archive, l.segs[i].name)
		               >= (int)sizeof(tmp)) {
			err = FZN_LOG_PACK_ERR_MALFORMED;
			break;
		}
		if (mkdir(archive, 0700) != 0 && errno != EEXIST) {
			err = FZN_LOG_PACK_ERR_FILE;
			break;
		}
		if (rename(path, dest) == 0) {
			(*archived)++;
			continue;
		}
		/* GONE ALREADY is another instance's pass, and fine. */
		if (errno == ENOENT)
			continue;
		if (errno != EXDEV || !copy_whole(path, tmp, dest)
		    || (remove(path) != 0 && errno != ENOENT)) {
			err = FZN_LOG_PACK_ERR_FILE;
			break;
		}
		(*archived)++;
	}
done:
	held_free(&l);
	lk.l_type = F_UNLCK;
	(void)fcntl(fd, F_SETLK, &lk);
	(void)close(fd);
	return err;
}

/* ---- checking a directory's chain, sec 482 ------------------------------ */

fzn_log_pack_err_t fzn_log_pack_check(const char *dir, const char *program,
                                      const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                                      fzn_log_pack_report_t *report)
{
	/* EVERY PACKED SEGMENT, sec 704: in room kept and grown across calls.
	 * Over a subset of the first 256 listed, a whole chain read as broken. */
	static struct held *segs;
	static size_t segs_cap;
	static trailer_t tr;
	char path[PATH_MAX_];
	uint8_t prev[FZN_LOG_PACK_HASH_LEN], next[FZN_LOG_PACK_HASH_LEN];
	struct dirent *e;
	size_t n = 0, i;
	DIR *d;

	if (!dir || !program || !program[0] || strchr(program, '/') || !hash || !hash->hash || !sign
	    || !report)
		return FZN_LOG_PACK_ERR_MALFORMED;
	memset(report, 0, sizeof(*report));
	d = opendir(dir);
	if (!d)
		return FZN_LOG_PACK_ERR_FILE;
	while ((e = readdir(d)) != NULL) {
		struct held h;

		h.at = segment_at(e->d_name, program, &h.packed);
		if (h.at == 0u || !h.packed || strlen(e->d_name) >= sizeof(h.name))
			continue;
		if (n == segs_cap) {
			size_t cap = segs_cap ? 2u * segs_cap : 64u;
			struct held *grown = realloc(segs, cap * sizeof(*grown));

			if (!grown) {
				(void)closedir(d);
				return FZN_LOG_PACK_ERR_FILE;
			}
			segs = grown;
			segs_cap = cap;
		}
		strcpy(h.name, e->d_name);
		segs[n++] = h;
	}
	(void)closedir(d);
	/* OLDEST FIRST: the order the chain runs. */
	if (n)
		qsort(segs, n, sizeof(segs[0]), newest_first);
	for (i = 0; i < n / 2u; i++) {
		struct held t = segs[i];

		segs[i] = segs[n - 1u - i];
		segs[n - 1u - i] = t;
	}
	for (i = 0; i < n; i++) {
		fzn_log_pack_err_t err;
		int is_signed = 0;
		uint8_t key[FZN_LOG_PACK_HASH_LEN];
		char named[FZN_LOG_PACK_NAME_MAX];

		if (snprintf(path, sizeof(path), "%s/%s", dir, segs[i].name) >= (int)sizeof(path))
			return FZN_LOG_PACK_ERR_MALFORMED;
		/* THE OLDEST HELD starts from the prev its own trailer names:
		 * older segments may have been pruned, and the chain is
		 * verifiable from the oldest kept (sec 460). */
		if (i == 0u) {
			uint8_t *b = NULL;
			size_t len = 0, body;
			int ok;

			if (!read_all(path, 1, &b, &len)) {
				snprintf(report->broken, sizeof(report->broken), "%.255s", segs[i].name);
				return FZN_LOG_PACK_ERR_ZSTD;
			}
			for (body = len ? len - 1u : 0u; body > 0u && b[body - 1u] != '\n'; body--)
				;
			ok = len >= 2u && len - body <= TRAILER_MAX && parse_trailer(b + body, len - body, &tr);
			if (ok)
				memcpy(prev, tr.prev, sizeof(prev));
			free(b);
			if (!ok) {
				snprintf(report->broken, sizeof(report->broken), "%.255s", segs[i].name);
				return FZN_LOG_PACK_ERR_CHAIN;
			}
		}
		err = verify_whole(path, prev, hash, sign, UINT64_MAX, next, &is_signed, key, named);
		/* IN THE PLACE IT WAS PACKED FOR, sec 2210: the oldest held starts from the prev
		 * its own trailer names, so there the chain alone cannot say. */
		if (err == FZN_LOG_PACK_OK && named[0] && strcmp(named, segs[i].name) != 0)
			err = FZN_LOG_PACK_ERR_CHAIN;
		if (err != FZN_LOG_PACK_OK) {
			snprintf(report->broken, sizeof(report->broken), "%.255s", segs[i].name);
			return err;
		}
		report->segments++;
		if (is_signed) {
			/* WHO SIGNED: one key throughout is the ordinary case, and a
			 * second is said, since a host signs only its own. */
			if (report->signed_count && memcmp(key, report->signer, sizeof(key)) != 0)
				report->signers_differ = 1;
			if (!report->signed_count)
				memcpy(report->signer, key, sizeof(key));
			report->signed_count++;
		}
		memcpy(prev, next, sizeof(prev));
	}
	return FZN_LOG_PACK_OK;
}

fzn_log_pack_err_t fzn_log_pack_trailer_prev(const char *zst_path,
                                             uint8_t prev[FZN_LOG_PACK_HASH_LEN])
{
	static trailer_t tr;
	uint8_t *b = NULL;
	size_t len = 0, body;
	int ok;

	if (!zst_path || !prev)
		return FZN_LOG_PACK_ERR_MALFORMED;
	if (!read_all(zst_path, 1, &b, &len))
		return FZN_LOG_PACK_ERR_ZSTD;
	for (body = len ? len - 1u : 0u; body > 0u && b[body - 1u] != '\n'; body--)
		;
	ok = len >= 2u && len - body <= TRAILER_MAX && parse_trailer(b + body, len - body, &tr);
	free(b);
	if (!ok)
		return FZN_LOG_PACK_ERR_CHAIN;
	memcpy(prev, tr.prev, FZN_LOG_PACK_HASH_LEN);
	return FZN_LOG_PACK_OK;
}
