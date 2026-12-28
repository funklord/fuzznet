/* See record.h. */

#include "record.h"

#include "../session/commitment.h"
#include "../wire/generated/record_row.h"
#include "../wire/generated/record_row_build.h"

#include <string.h>

/* THE HEADER'S TABLE, CHECKED BY THE COMPILER. record.h states the layout
 * twice -- once as a table a reader consults and once as the running sum the
 * accessors index with -- and this is what stops the two drifting apart. It
 * is the only place the literal 124 appears in the code.
 *
 * The offsets are checked individually rather than only the total, because a
 * total is the one thing that survives two fields swapping widths. */
_Static_assert(FZN_RECORD_OFF_ISSUER == 2u, "record layout: issuer moved");
_Static_assert(FZN_RECORD_OFF_SUBJECT == 34u, "record layout: subject moved");
_Static_assert(FZN_RECORD_OFF_STREAM == 66u, "record layout: stream moved");
_Static_assert(FZN_RECORD_OFF_KIND == 70u, "record layout: kind moved");
_Static_assert(FZN_RECORD_OFF_SEQ == 74u, "record layout: seq moved");
_Static_assert(FZN_RECORD_OFF_PREV == 82u, "record layout: prev moved");
_Static_assert(FZN_RECORD_OFF_ISSUED_AT == 114u, "record layout: issued_at moved");
_Static_assert(FZN_RECORD_OFF_BODY_LEN == 122u, "record layout: body_len moved");
_Static_assert(FZN_RECORD_HEADER_LEN == 124u, "record layout: the header is not 124 bytes");
_Static_assert(FZN_RECORD_MIN_LEN == 188u, "record layout: an empty record is not 188 bytes");
_Static_assert(FZN_RECORD_MAX_LEN == 700u, "record layout: a full record is not 700 bytes");

/* `body_len` is written with fzn_put_be16 and read with fzn_get_be16, so a
 * body bound that did not fit sixteen bits would encode a length nobody could
 * read back. Cheap to state and it is the assertion that would fire if
 * somebody raised the bound for a consumer that wanted more. */
_Static_assert(FZN_RECORD_BODY_MAX <= 0xffffu, "a body length must fit the u16 that carries it");

/* All-zero, which is how "no predecessor" is spelled. Accumulated rather than
 * early-returned, as revocation.c's `all_zero` is; nothing here is secret. */
static int prev_is_zero(const uint8_t *p)
{
	uint8_t acc = 0;
	size_t i;

	for (i = 0; i < FZN_RECORD_ID_LEN; i++)
		acc |= p[i];
	return acc == 0u;
}

fzn_record_err_t fzn_record_open(const uint8_t *bytes, size_t len, fzn_record_t *out)
{
	situ_msg_t m;
	situ_view_t v;
	situ_err_t err;
	uint32_t which = 0, rule = 0;
	size_t rules = 0;

	if (!bytes || !out)
		return FZN_RECORD_ERR_MALFORMED;

	/* The floor first, because everything below reads the header. */
	if (len < FZN_RECORD_MIN_LEN || len > UINT32_MAX)
		return FZN_RECORD_ERR_SHAPE;

	/* READ AS THE SCHEMA SAYS (sec 1344): `record/record_row.situ`'s
	 * generated `check` refuses a version or object byte not a record's --
	 * THE TWO BYTES THE SIGNATURE COVERS BUT NOTHING ELSE READS, which stop
	 * one signed object being presented as another (wire/bytes.h) -- a body
	 * past its bound, and, as `when` rules, a sequence of zero (journal.h
	 * keeps it for "nothing seen yet") and a first record naming a
	 * predecessor (sec 500). `check` names the member it refused at, and
	 * `messages` the rule, so each keeps its own answer. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)bytes, (uint32_t)len);
	if (fzn_record_row_fzn_record_view(&m, 0u, (uint32_t)len, &v) != SITU_OK)
		return FZN_RECORD_ERR_SHAPE;
	err = fzn_record_row_fzn_record_check(v, &which);

	/* WHAT IT IS before how large: of another object `body_len` says nothing. */
	if (fzn_record_row_fzn_record_object_get(v) != (uint8_t)FZN_OBJECT_RECORD
	    && fzn_record_row_fzn_record_object_get(v) != (uint8_t)FZN_OBJECT_NOTHING)
		return FZN_RECORD_ERR_SHAPE;

	/* The bound BEFORE the length agreement, so that an oversized body is
	 * reported as the sizing decision it is rather than as a shapeless
	 * buffer. A consumer can act on BODY_TOO_LARGE -- split the statement,
	 * or raise the bound -- and can do nothing at all about SHAPE. */
	if (err != SITU_OK && which == FZN_RECORD_ROW_FZN_RECORD_BODY_LEN_CHECK)
		return FZN_RECORD_ERR_BODY_TOO_LARGE;

	/* THE LENGTH MUST AGREE WITH THE FIELD, EXACTLY. This is the half of
	 * the binding that the signature cannot supply on its own: a record
	 * whose `body_len` says 4 and whose buffer holds 64 body bytes would
	 * have a signature covering one range and a body occupying another, so
	 * the same signed bytes could be read back as two different records.
	 * Refusing anything but the exact length is what makes the encoding
	 * canonical, and canonical is what makes it signable. */
	if ((size_t)fzn_record_row_fzn_record_signature_offset(v) + FZN_SIG_LEN != len)
		return FZN_RECORD_ERR_SHAPE;

	/* Zero is refused here rather than in `fzn_record_verify`, so a record
	 * refused for its sequence has not reached a function that holds a
	 * key -- the ordering claim, made structural. */
	if (err != SITU_OK) {
		if (which == 0xFFFFFFFFu) {
			fzn_record_row_fzn_record_messages(v, &rule, 1u, &rules);
			if (rules && rule == FZN_RECORD_ROW_FZN_RECORD_SEQ_ZERO_MSG)
				return FZN_RECORD_ERR_SEQ_ZERO;
		}
		return FZN_RECORD_ERR_SHAPE;
	}

	out->base = bytes;
	out->len = len;

	return FZN_RECORD_OK;
}

fzn_record_err_t fzn_record_verify(fzn_record_t record, const fzn_sign_ops_t *sign)
{
	const uint8_t *at;
	size_t len;

	if (!sign || !sign->verify)
		return FZN_RECORD_ERR_MALFORMED;
	/* A view `fzn_record_open` did not fill. Its own answer rather than a
	 * read through whatever the caller had, and MALFORMED because it is
	 * the caller skipping a step rather than a bad record. */
	if (!fzn_record_is_open(record))
		return FZN_RECORD_ERR_MALFORMED;

	/* NOTHING IS RE-CHECKED HERE, and that is the design rather than an
	 * omission. Every layout question was answered by `open`, and every
	 * field lives inside the range below, so there is no decoded copy left
	 * to disagree with what is signed. */
	fzn_record_signed_bytes(record, &at, &len);
	if (!sign->verify(sign->ctx, fzn_record_issuer(record), at, len,
	                  fzn_record_signature(record)))
		return FZN_RECORD_ERR_UNSIGNED;

	return FZN_RECORD_OK;
}

static fzn_record_err_t sign_as(uint8_t object, const uint8_t issuer[FZN_PUBKEY_LEN],
                                const uint8_t subject[FZN_SUBJECT_LEN], uint32_t stream, uint32_t kind,
                                uint64_t seq, const uint8_t prev[FZN_RECORD_ID_LEN], uint64_t issued_at,
                                const uint8_t *body, size_t body_len, const fzn_sign_ops_t *sign,
                                uint8_t *out, size_t out_cap, size_t *out_len)
{
	size_t signed_len;

	if (!issuer || !subject || !sign || !sign->sign || !out || !out_len)
		return FZN_RECORD_ERR_MALFORMED;
	/* A body pointer and a length must agree. This is the last place the
	 * pair can disagree at all: past here the length lives in the bytes
	 * beside the body, and no consumer has to test for it again. */
	if (!body && body_len != 0)
		return FZN_RECORD_ERR_MALFORMED;
	if (body_len > FZN_RECORD_BODY_MAX)
		return FZN_RECORD_ERR_BODY_TOO_LARGE;
	/* Refused for the same reason `fzn_record_open` refuses it, and here
	 * as well as there so that this cannot mint what that will not read. */
	if (seq == 0)
		return FZN_RECORD_ERR_SEQ_ZERO;
	/* Nor what `open` refuses for a first record. */
	if (seq == 1u && prev && !prev_is_zero(prev))
		return FZN_RECORD_ERR_MALFORMED;

	signed_len = (size_t)FZN_RECORD_HEADER_LEN + body_len;
	if (out_cap < signed_len + FZN_SIG_LEN)
		return FZN_RECORD_ERR_MALFORMED;

	out[FZN_RECORD_OFF_VERSION] = (uint8_t)FZN_SIGNED_VERSION;
	out[FZN_RECORD_OFF_OBJECT] = object;
	memcpy(out + FZN_RECORD_OFF_ISSUER, issuer, FZN_PUBKEY_LEN);
	memcpy(out + FZN_RECORD_OFF_SUBJECT, subject, FZN_SUBJECT_LEN);
	fzn_put_be32(out + FZN_RECORD_OFF_STREAM, stream);
	fzn_put_be32(out + FZN_RECORD_OFF_KIND, kind);
	fzn_put_be64(out + FZN_RECORD_OFF_SEQ, seq);
	if (prev)
		memcpy(out + FZN_RECORD_OFF_PREV, prev, FZN_RECORD_ID_LEN);
	else
		memset(out + FZN_RECORD_OFF_PREV, 0, FZN_RECORD_ID_LEN);
	fzn_put_be64(out + FZN_RECORD_OFF_ISSUED_AT, issued_at);
	fzn_put_be16(out + FZN_RECORD_OFF_BODY_LEN, (uint16_t)body_len);
	if (body_len != 0)
		memcpy(out + FZN_RECORD_OFF_BODY, body, body_len);

	/* THE SIGNATURE GOES AFTER THE BODY AND COVERS EVERYTHING BEFORE IT,
	 * which is the same range `fzn_record_signed_bytes` hands a verifier.
	 * One expression of the range, used by both directions. */
	if (!sign->sign(sign->ctx, out + signed_len, out, signed_len)) {
		/* NO HALF-MADE RECORD. The header and body are already written,
		 * and the signature area is whatever the caller's buffer held --
		 * which, for a caller signing a series into one buffer, is the
		 * PREVIOUS RECORD'S SIGNATURE. Measured: sign one record, then
		 * ask a refusing signer for a second into the same buffer, and
		 * 64 bytes of the first record's signature are still there under
		 * the second record's header.
		 *
		 * Both siblings do this and both say why. `chain.c`: "a hop that
		 * failed to be signed must not carry a stale signature from the
		 * last one that was." Three parallel authors, two of three -- so
		 * the reason is recorded here too rather than left to whoever
		 * next compares the files. */
		memset(out + signed_len, 0, FZN_SIG_LEN);
		return FZN_RECORD_ERR_UNSIGNED;
	}

	*out_len = signed_len + FZN_SIG_LEN;

	return FZN_RECORD_OK;
}

fzn_record_err_t fzn_record_sign(const uint8_t issuer[FZN_PUBKEY_LEN],
                                 const uint8_t subject[FZN_SUBJECT_LEN], uint32_t stream,
                                 uint32_t kind, uint64_t seq,
                                 const uint8_t prev[FZN_RECORD_ID_LEN], uint64_t issued_at,
                                 const uint8_t *body, size_t body_len,
                                 const fzn_sign_ops_t *sign, uint8_t *out, size_t out_cap,
                                 size_t *out_len)
{
	/* Nor a predecessor that is not known, which `open` refuses. */
	if (prev && fzn_record_id_unknown(prev))
		return FZN_RECORD_ERR_MALFORMED;
	return sign_as((uint8_t)FZN_OBJECT_RECORD, issuer, subject, stream, kind, seq, prev, issued_at, body, body_len, sign,
	               out, out_cap, out_len);
}

/* ---- one that says nothing is here, sec 2178 ------------------------------------ */

_Static_assert(FZN_RECORD_GONE_LEN == FZN_RECORD_ROW_FZN_RECORD_GONE_SIZE_FIXED, "record layout: a gone one's body is not 40");
_Static_assert(FZN_RECORD_BRIDGE_LEN == FZN_RECORD_ROW_FZN_RECORD_BRIDGE_SIZE_FIXED, "record layout: a bridge's body is not 48");

const uint8_t FZN_RECORD_ID_UNKNOWN[FZN_RECORD_ID_LEN] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

static size_t nothing_body(uint32_t nothing)
{
	return nothing == FZN_RECORD_GONE ? FZN_RECORD_GONE_LEN : nothing == FZN_RECORD_BRIDGE ? FZN_RECORD_BRIDGE_LEN : 0u;
}

fzn_record_err_t fzn_record_sign_nothing(const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint32_t nothing,
                                         uint64_t seq, const uint8_t subject[FZN_SUBJECT_LEN],
                                         const uint8_t prev[FZN_RECORD_ID_LEN], uint64_t issued_at,
                                         const uint8_t *body, size_t body_len, const fzn_sign_ops_t *sign,
                                         uint8_t *out, size_t out_cap, size_t *out_len)
{
	if (nothing < FZN_RECORD_LOST || nothing > FZN_RECORD_BRIDGE || body_len != nothing_body(nothing))
		return FZN_RECORD_ERR_MALFORMED;
	return sign_as((uint8_t)FZN_OBJECT_NOTHING, issuer, subject, stream, nothing, seq, seq == 1u ? NULL : prev, issued_at,
	               body, body_len, sign, out, out_cap, out_len);
}

int fzn_record_id(fzn_record_t r, const struct fzn_hash_ops *hash, uint8_t id[FZN_RECORD_ID_LEN])
{
	if (fzn_record_nothing(r) == FZN_RECORD_LOST) {
		memcpy(id, fzn_record_subject(r), FZN_RECORD_ID_LEN);
		return 1;
	}
	return hash && hash->hash && hash->hash(hash->ctx, id, FZN_RECORD_ID_LEN, r.base, r.len);
}

int fzn_record_says_same(fzn_record_t a, fzn_record_t b)
{
	return fzn_record_nothing(a) == fzn_record_nothing(b) && fzn_record_kind(a) == fzn_record_kind(b)
	       && fzn_record_issued_at(a) == fzn_record_issued_at(b) && fzn_record_body_len(a) == fzn_record_body_len(b)
	       && memcmp(fzn_record_subject(a), fzn_record_subject(b), FZN_SUBJECT_LEN) == 0
	       && memcmp(fzn_record_body(a), fzn_record_body(b), fzn_record_body_len(a)) == 0;
}

void fzn_record_gone_write(uint64_t seq, const uint8_t before[FZN_RECORD_ID_LEN], uint8_t body[FZN_RECORD_GONE_LEN])
{
	uint32_t wrote = 0;

	(void)fzn_record_row_fzn_record_gone_build(body, FZN_RECORD_GONE_LEN, seq, before, &wrote);
}

int fzn_record_gone_read(fzn_record_t r, uint64_t *seq, uint8_t before[FZN_RECORD_ID_LEN])
{
	situ_msg_t m;
	situ_view_t v;

	if (fzn_record_nothing(r) != FZN_RECORD_GONE || fzn_record_body_len(r) != FZN_RECORD_GONE_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)fzn_record_body(r), FZN_RECORD_GONE_LEN);
	if (fzn_record_row_fzn_record_gone_view(&m, 0u, &v) != SITU_OK)
		return 0;
	*seq = fzn_record_row_fzn_record_gone_seq_get(v);
	memcpy(before, fzn_record_row_fzn_record_gone_before_ptr(v), FZN_RECORD_ID_LEN);
	return 1;
}

void fzn_record_bridge_write(uint64_t from, uint64_t last, const uint8_t before[FZN_RECORD_ID_LEN],
                             uint8_t body[FZN_RECORD_BRIDGE_LEN])
{
	uint32_t wrote = 0;

	(void)fzn_record_row_fzn_record_bridge_build(body, FZN_RECORD_BRIDGE_LEN, from, last, before, &wrote);
}

int fzn_record_bridge_read(fzn_record_t r, uint64_t *from, uint64_t *last, uint8_t before[FZN_RECORD_ID_LEN])
{
	situ_msg_t m;
	situ_view_t v;

	if (fzn_record_nothing(r) != FZN_RECORD_BRIDGE || fzn_record_body_len(r) != FZN_RECORD_BRIDGE_LEN)
		return 0;
	situ_msg_init(&m, (uint8_t *)(uintptr_t)fzn_record_body(r), FZN_RECORD_BRIDGE_LEN);
	if (fzn_record_row_fzn_record_bridge_view(&m, 0u, &v) != SITU_OK)
		return 0;
	*from = fzn_record_row_fzn_record_bridge_from_get(v);
	*last = fzn_record_row_fzn_record_bridge_last_get(v);
	memcpy(before, fzn_record_row_fzn_record_bridge_before_ptr(v), FZN_RECORD_ID_LEN);
	return *from && *last >= *from && *last < fzn_record_seq(r);
}

/* See record.h. No `default:` label, so -Wswitch notices a code added and not
 * rendered; the fallback sits after the switch for a value that is not an
 * enumerator at all. */
const char *fzn_record_err_str(fzn_record_err_t err)
{
	switch (err) {
	case FZN_RECORD_OK:
		return "ok";
	case FZN_RECORD_ERR_MALFORMED:
		return "malformed argument";
	case FZN_RECORD_ERR_UNSIGNED:
		return "signature does not check out";
	case FZN_RECORD_ERR_BODY_TOO_LARGE:
		return "body exceeds what a record carries";
	case FZN_RECORD_ERR_SEQ_ZERO:
		return "sequence zero is reserved";
	case FZN_RECORD_ERR_SHAPE:
		return "not the shape of a record";
	}

	return "unknown";
}
