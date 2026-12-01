/* png_decode.h, sec 1587: moved from fuzzypickles' tui/ (to its 2ccfa361). */
#include "png_decode.h"

#include <stdlib.h>
#include <string.h>

#include "../local/rpc_err.h"
#include "miniz.h" /* tinfl alone, from the vendored miniz (sec 1587) */

static const uint8_t PNG_SIG[8] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n' };

/* An IDAT stream this host will assemble. Generous for a sticker -- the
 * largest rendition fuzzypickles sec 15 records is 480x480 -- and a bound rather than a
 * guess, because the length comes from the file. */
#define PNG_IDAT_MAX (8u * 1024u * 1024u)

static uint32_t rd32(const uint8_t *p) {
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Channels per pixel for a colour type, or 0 for one that is not a colour
 * type at all. */
static unsigned channels_for(unsigned colour_type) {
	switch (colour_type) {
	case 0: return 1; /* greyscale */
	case 2: return 3; /* truecolour */
	case 3: return 1; /* palette index */
	case 4: return 2; /* greyscale + alpha */
	case 6: return 4; /* truecolour + alpha */
	default: return 0;
	}
}

/*
 * Header fields, shared by probe and decode so the two can never disagree
 * about what a file says -- which would show up as a picture sized from one
 * reading and drawn from another.
 */
typedef struct {
	unsigned w, h;
	unsigned depth, colour_type, interlace;
} png_hdr_t;

static int read_header(const uint8_t *data, size_t len, png_hdr_t *out, const char **why) {
	*why = "not a PNG";
	if (len < 8 + 8 + 13 + 4 || memcmp(data, PNG_SIG, sizeof(PNG_SIG)) != 0)
		return FZN_RPC_ERR_MALFORMED;
	if (rd32(data + 8) != 13 || memcmp(data + 12, "IHDR", 4) != 0) return FZN_RPC_ERR_MALFORMED;

	const uint8_t *ih = data + 16;
	out->w = rd32(ih);
	out->h = rd32(ih + 4);
	out->depth = ih[8];
	out->colour_type = ih[9];
	out->interlace = ih[12];
	if (out->w == 0 || out->h == 0) { *why = "zero-sized image"; return FZN_RPC_ERR_MALFORMED; }
	if (ih[10] != 0 || ih[11] != 0) { *why = "unknown compression or filter method"; return FZN_RPC_ERR_MALFORMED; }
	if (channels_for(out->colour_type) == 0) { *why = "unknown colour type"; return FZN_RPC_ERR_MALFORMED; }
	/* Named separately from the generic refusal above: "16-bit samples" and
	 * "interlaced" are things the file legitimately is, and a user told
	 * "malformed" about a perfectly valid PNG learns the wrong thing (fuzzypickles sec 14
	 * on diagnostics naming the wrong cause). */
	if (out->depth != 8) { *why = "not 8 bits per sample"; return FZN_RPC_ERR_MALFORMED; }
	if (out->interlace != 0) { *why = "interlaced"; return FZN_RPC_ERR_MALFORMED; }
	*why = NULL;
	return FZN_RPC_OK;
}

int fzn_png_probe(const uint8_t *data, size_t len, unsigned *w, unsigned *h, const char **why) {
	png_hdr_t hdr;
	int rc = read_header(data, len, &hdr, why);
	if (rc != FZN_RPC_OK) return rc;
	*w = hdr.w;
	*h = hdr.h;
	return FZN_RPC_OK;
}

/*
 * Reverses one scanline's filter, in place, per RFC 2083 section 6. `prev` is
 * the already-reconstructed line above, or NULL for the first.
 *
 * `bpp` is the filter's idea of a pixel -- bytes per complete pixel, at least
 * one -- and is what makes Sub and Paeth reference the pixel to the left
 * rather than the byte to the left.
 */
static int unfilter(uint8_t *line, const uint8_t *prev, size_t stride, unsigned bpp,
                    unsigned filter) {
	switch (filter) {
	case 0:
		break;
	case 1:
		for (size_t i = bpp; i < stride; i++) line[i] = (uint8_t)(line[i] + line[i - bpp]);
		break;
	case 2:
		if (prev)
			for (size_t i = 0; i < stride; i++) line[i] = (uint8_t)(line[i] + prev[i]);
		break;
	case 3:
		for (size_t i = 0; i < stride; i++) {
			unsigned left = i >= bpp ? line[i - bpp] : 0;
			unsigned up = prev ? prev[i] : 0;
			line[i] = (uint8_t)(line[i] + ((left + up) >> 1));
		}
		break;
	case 4:
		for (size_t i = 0; i < stride; i++) {
			int a = i >= bpp ? line[i - bpp] : 0;
			int b = prev ? prev[i] : 0;
			int c = (prev && i >= bpp) ? prev[i - bpp] : 0;
			int p = a + b - c;
			int pa = p > a ? p - a : a - p;
			int pb = p > b ? p - b : b - p;
			int pc = p > c ? p - c : c - p;
			int pred = (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
			line[i] = (uint8_t)(line[i] + pred);
		}
		break;
	default:
		return FZN_RPC_ERR_MALFORMED;
	}
	return FZN_RPC_OK;
}

int fzn_png_decode(const uint8_t *data, size_t len, unsigned max_pixels, fzn_png_t *out,
                   const char **why) {
	png_hdr_t hdr;
	int rc = read_header(data, len, &hdr, why);
	if (rc != FZN_RPC_OK) return rc;

	if ((uint64_t)hdr.w * hdr.h > max_pixels) {
		*why = "too large to draw";
		return FZN_RPC_ERR_BUFFER_TOO_SMALL;
	}

	unsigned nch = channels_for(hdr.colour_type);
	size_t stride = (size_t)hdr.w * nch;

	uint8_t palette[256][3];
	uint8_t palette_alpha[256];
	size_t palette_count = 0;
	memset(palette_alpha, 0xff, sizeof(palette_alpha));
	/* A single fully transparent colour, tRNS's form for the two colour types
	 * that have no alpha channel. Kept as a flag plus a value rather than
	 * folded into the pixel loop, since "no tRNS" and "tRNS for black" are
	 * different images. */
	int have_key = 0;
	uint8_t key[3] = { 0, 0, 0 };

	uint8_t *idat = NULL;
	size_t idat_len = 0, idat_cap = 0;

	/* Walk the chunks. Every length is checked against what is left before
	 * it is used, so a chunk header claiming more than the file holds ends
	 * the walk rather than reading past it. */
	size_t off = 8;
	int saw_end = 0;
	while (off + 8 <= len) {
		uint32_t clen = rd32(data + off);
		const uint8_t *ctype = data + off + 4;
		if (clen > len || off + 12 > len || clen > len - off - 12) break;
		const uint8_t *cdata = data + off + 8;

		if (memcmp(ctype, "PLTE", 4) == 0) {
			if (clen % 3 != 0 || clen / 3 > 256) { *why = "bad palette"; goto fail; }
			palette_count = clen / 3;
			memcpy(palette, cdata, clen);
		} else if (memcmp(ctype, "tRNS", 4) == 0) {
			if (hdr.colour_type == 3) {
				if (clen > 256) { *why = "bad transparency table"; goto fail; }
				memcpy(palette_alpha, cdata, clen);
			} else if (hdr.colour_type == 0 && clen >= 2) {
				have_key = 1;
				key[0] = key[1] = key[2] = cdata[1]; /* low byte; depth is 8 */
			} else if (hdr.colour_type == 2 && clen >= 6) {
				have_key = 1;
				key[0] = cdata[1];
				key[1] = cdata[3];
				key[2] = cdata[5];
			}
		} else if (memcmp(ctype, "IDAT", 4) == 0) {
			if (idat_len + clen > PNG_IDAT_MAX) { *why = "compressed data too large"; goto fail; }
			if (idat_len + clen > idat_cap) {
				size_t want = idat_cap ? idat_cap * 2 : 16384;
				while (want < idat_len + clen) want *= 2;
				uint8_t *grown = realloc(idat, want);
				if (!grown) { *why = "out of memory"; goto fail; }
				idat = grown;
				idat_cap = want;
			}
			/* An empty IDAT is legal, and the first one finds nothing
			 * allocated: memcpy's pointers must be valid even for no bytes
			 * (fuzzypickles sec 279, found by fuzzing under UBSan). */
			if (clen > 0) memcpy(idat + idat_len, cdata, clen);
			idat_len += clen;
		} else if (memcmp(ctype, "IEND", 4) == 0) {
			saw_end = 1;
			break;
		}
		off += 12 + clen;
	}

	if (!saw_end || idat_len == 0) { *why = "truncated PNG"; goto fail; }
	if (hdr.colour_type == 3 && palette_count == 0) { *why = "palette image with no palette"; goto fail; }

	/*
	 * Inflate into a buffer sized from the header, and require the stream to
	 * fill it exactly. Bounded output rather than tinfl's decompress-to-heap
	 * for the reason core states for the pack zip: the size would otherwise
	 * come from the compressed data, which is the classic decompression-bomb
	 * lever.
	 */
	size_t raw_len = (stride + 1) * hdr.h;
	uint8_t *raw = malloc(raw_len);
	if (!raw) { *why = "out of memory"; goto fail; }
	size_t got = tinfl_decompress_mem_to_mem(raw, raw_len, idat, idat_len,
	                                          TINFL_FLAG_PARSE_ZLIB_HEADER);
	free(idat);
	idat = NULL;
	if (got != raw_len) {
		free(raw);
		*why = "corrupt compressed data";
		return FZN_RPC_ERR_MALFORMED;
	}

	uint8_t *rgba = malloc((size_t)hdr.w * hdr.h * 4);
	if (!rgba) {
		free(raw);
		*why = "out of memory";
		return FZN_RPC_ERR_BUFFER_TOO_SMALL;
	}

	uint8_t *prev = NULL;
	for (unsigned y = 0; y < hdr.h; y++) {
		uint8_t *line = raw + (size_t)y * (stride + 1);
		unsigned filter = line[0];
		/* Shift the pixels over the filter byte so a reconstructed line is
		 * contiguous and can serve as `prev` for the next one. */
		memmove(line, line + 1, stride);
		if (unfilter(line, prev, stride, nch, filter) != FZN_RPC_OK) {
			free(raw);
			free(rgba);
			*why = "unknown scanline filter";
			return FZN_RPC_ERR_MALFORMED;
		}
		/* One stale byte is left in the gap after each reconstructed line --
		 * where its own last pixel byte used to sit. Nothing reads it: `prev`
		 * spans exactly `stride` reconstructed bytes, and the next line
		 * starts after the gap. */
		uint8_t *dst = rgba + (size_t)y * hdr.w * 4;
		for (unsigned x = 0; x < hdr.w; x++) {
			const uint8_t *s = line + (size_t)x * nch;
			uint8_t *d = dst + (size_t)x * 4;
			switch (hdr.colour_type) {
			case 0:
				d[0] = d[1] = d[2] = s[0];
				d[3] = (have_key && s[0] == key[0]) ? 0 : 0xff;
				break;
			case 2:
				d[0] = s[0]; d[1] = s[1]; d[2] = s[2];
				d[3] = (have_key && s[0] == key[0] && s[1] == key[1] && s[2] == key[2]) ? 0 : 0xff;
				break;
			case 3: {
				unsigned idx = s[0];
				if (idx >= palette_count) {
					free(raw);
					free(rgba);
					*why = "palette index out of range";
					return FZN_RPC_ERR_MALFORMED;
				}
				d[0] = palette[idx][0];
				d[1] = palette[idx][1];
				d[2] = palette[idx][2];
				d[3] = palette_alpha[idx];
				break;
			}
			case 4:
				d[0] = d[1] = d[2] = s[0];
				d[3] = s[1];
				break;
			default: /* 6 */
				d[0] = s[0]; d[1] = s[1]; d[2] = s[2]; d[3] = s[3];
				break;
			}
		}
		prev = line;
	}

	free(raw);
	out->w = hdr.w;
	out->h = hdr.h;
	out->rgba = rgba;
	*why = NULL;
	return FZN_RPC_OK;

fail:
	free(idat);
	return FZN_RPC_ERR_MALFORMED;
}

void fzn_png_free(fzn_png_t *p) {
	free(p->rgba);
	p->rgba = NULL;
	p->w = p->h = 0;
}
