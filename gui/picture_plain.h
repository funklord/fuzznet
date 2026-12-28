/*
 * WHAT A PICTURE FROM SOMEBODY ELSE UNPACKS TO, sec 2182: looked at before Qt's
 * readers are given it, as they work on the window's thread.
 *
 * A PNG HOLDS MORE THAN ITS PICTURE. Its texts (zTXt, iTXt) and its colour
 * profile (iCCP) are packed as the picture is, and each is unpacked, up to 8
 * MB, whether anybody asks for it or not: 8 KB of them held a window for half
 * a second, and a file may have a thousand. None is of use here: Qt draws the
 * same without the profile, and nothing shows the texts.
 *
 * NOR DOES THE PICTURE END WHERE IT SHOULD: what its own packing holds past its
 * last row is unpacked too, 200 MB from 200 KB. So how much is packed there is
 * counted first (`fzn_deflate_within`), which needs no room to unpack it in,
 * and stops as soon as it is more than the picture's size says.
 *
 * A JPEG'S PICTURE COMES IN SCANS, and each goes over the whole of it however
 * few bytes it is. What else it holds (EXIF, ICC, XMP), and a WebP's, is as
 * long as it says, unpacked by nobody. A GIF's packing is a PNG's fault again.
 *
 * ONLY WHAT IS KNOWN IS LET THROUGH, sec 2196: a part or an order of parts that
 * is not one of those below is refused in a call, and in a file left out of the
 * bytes the reader is given, which are what is measured. `gui/test/picture_load_test.cpp`
 * changes real files and times the readers.
 */
#ifndef FZN_GUI_PICTURE_PLAIN_H
#define FZN_GUI_PICTURE_PLAIN_H

#include <QByteArray>

#include <cstddef>
#include <cstdint>
#include <cstring>

/* MORE SCANS THAN ANY PROGRAM MAKES of a photograph: those that come in by
 * steps have about ten. */
#define FZN_PICTURE_SCANS_MAX 32
/* AND IN A CALL, where one comes every tenth of a second. */
#define FZN_PICTURE_CALL_SCANS_MAX 12
/* WHAT IS WRITTEN BESIDE A JPEG'S PICTURE, in so many parts: a profile or a
 * camera's words of megabytes come in 64 KB each. Each is put at the end of a
 * list that libjpeg walks for it, so 20000 empty ones are two seconds and a
 * file of nothing else is hours. */
#define FZN_PICTURE_BESIDE_MAX 256

/* The decoder for these bytes, by their first few; null for none of the four. */
static inline const char *fzn_picture_format(const QByteArray &bytes)
{
	return bytes.startsWith("\xff\xd8\xff")                                  ? "jpeg"
	       : bytes.startsWith("\x89PNG\r\n\x1a\n")                           ? "png"
	       : bytes.startsWith("GIF87a") || bytes.startsWith("GIF89a")        ? "gif"
	       : bytes.startsWith("RIFF") && bytes.mid(8, 4) == QByteArray("WEBP") ? "webp"
	                                                                         : nullptr;
}

static inline bool fzn_picture_is_png(const uint8_t *p, size_t len)
{
	return len >= 8u && !memcmp(p, "\x89PNG\r\n\x1a\n", 8);
}

/* WHETHER A CHUNK'S NAME, four bytes, is among those in `names`. */
static inline bool fzn_png_named(const uint8_t *type, const char *names)
{
	for (; *names; names += 4)
		if (!memcmp(type, names, 4))
			return true;
	return false;
}

/* THE CHUNK AT `at`, with its length and check: how far it reaches, or 0 where
 * it goes past the end. */
static inline size_t fzn_png_chunk(const uint8_t *p, size_t len, size_t at)
{
	if (len - at < 12u)
		return 0;
	const size_t n = (size_t)p[at] << 24 | (size_t)p[at + 1] << 16 | (size_t)p[at + 2] << 8 | p[at + 3];
	return n > len - at - 12u ? 0 : n + 12u;
}

/* BITS, the lowest of each byte first: 0 past the end. */
struct fzn_bits {
	const uint8_t *p;
	size_t len, at;
	uint64_t held = 0;
	int n = 0;

	fzn_bits(const uint8_t *from, size_t length, size_t first) : p(from), len(length), at(first) {}
	/* AT LEAST 48 HELD: a length and a distance with all that follows each. */
	void fill()
	{
		for (; n <= 56; n += 8, at++)
			held |= (at < len ? (uint64_t)p[at] : 0u) << n;
	}
	unsigned take(int bits)
	{
		const unsigned out = (unsigned)(held & ((1u << bits) - 1u));

		held >>= bits;
		n -= bits;
		return out;
	}
	bool past() const { return at > len + (size_t)(n / 8); }
	/* ON A BYTE, with none held. */
	void align()
	{
		at -= (size_t)(n / 8);
		held = 0;
		n = 0;
	}
};

/* A PREFIX CODE, by how many codes each length has and their symbols in order
 * (RFC 1951, section 3.2.2), and what the next nine bits begin with. Little to
 * make, as a stream may bring a new one every few bytes. */
struct fzn_prefix {
	uint16_t count[16], symbol[288];
	uint16_t quick[512]; /* symbol * 16 + length; 0 for a longer code */

	bool make(const uint8_t *length, int n)
	{
		uint16_t at[16], code[16];
		int left = 1;

		memset(count, 0, sizeof(count));
		memset(quick, 0, sizeof(quick));
		for (int i = 0; i < n; i++)
			count[length[i]]++;
		count[0] = 0;
		at[1] = code[1] = 0;
		for (int l = 1; l < 16; l++) {
			left = 2 * left - count[l];
			if (left < 0)
				return false;
			if (l < 15) {
				at[l + 1] = (uint16_t)(at[l] + count[l]);
				code[l + 1] = (uint16_t)((code[l] + count[l]) << 1);
			}
		}
		for (int i = 0; i < n; i++) {
			const int l = length[i];

			if (!l)
				continue;
			symbol[at[l]++] = (uint16_t)i;
			unsigned turned = 0; /* it comes its highest bit first */
			for (int k = 0; k < l; k++)
				turned |= ((unsigned)code[l] >> k & 1u) << (l - 1 - k);
			code[l]++;
			if (l <= 9)
				for (unsigned at_quick = turned; at_quick < 512u; at_quick += 1u << l)
					quick[at_quick] = (uint16_t)(i * 16 + l);
		}
		return true;
	}
	/* THE NEXT SYMBOL, or -1 for none of its codes. */
	int next(fzn_bits &b) const
	{
		int code = 0, first = 0, index = 0;
		uint64_t held = b.held;

		if (const uint16_t known = quick[held & 511u]) {
			(void)b.take(known & 15);
			return known >> 4;
		}
		for (int l = 1; l < 16; l++, held >>= 1) {
			code |= (int)(held & 1u);
			if (code - count[l] < first) {
				(void)b.take(l);
				return symbol[index + (code - first)];
			}
			index += count[l];
			first = (first + count[l]) << 1;
			code <<= 1;
		}
		return -1;
	}
};

/* WHETHER A ZLIB STREAM UNPACKS TO AT MOST `most` BYTES, counted and not
 * unpacked. One that is broken or cut short counts as far as it goes: a reader
 * goes no further. */
static inline bool fzn_deflate_within(const uint8_t *p, size_t len, uint64_t most)
{
	static const uint8_t order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
	static const uint16_t base[29] = { 3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
		                           31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
	static const uint8_t more[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
	fzn_bits b(p, len, 2); /* after zlib's own two */
	uint64_t made = 0;
	bool last = false;

	while (!last && !b.past()) {
		uint8_t length[320];
		fzn_prefix words, far;

		b.fill();
		last = b.take(1);
		const unsigned kind = b.take(2);

		if (kind == 3u)
			break;
		if (kind == 0u) {
			b.align();
			b.fill();
			const unsigned n = b.take(16);

			(void)b.take(16);
			b.align();
			b.at += n;
			made += n;
			if (made > most)
				return false;
			continue;
		}
		int words_n = 288, far_n = 30;
		if (kind == 1u) {
			for (int i = 0; i < 288; i++)
				length[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
			memset(length + 288, 5, 30);
		} else {
			fzn_prefix how;

			words_n = (int)b.take(5) + 257;
			far_n = (int)b.take(5) + 1;
			const int how_n = (int)b.take(4) + 4;

			memset(length, 0, sizeof(length));
			for (int i = 0; i < how_n; i++) {
				b.fill();
				length[order[i]] = (uint8_t)b.take(3);
			}
			if (words_n > 286 || !how.make(length, 19))
				break;
			memset(length, 0, sizeof(length));
			for (int i = 0; i < words_n + far_n && !b.past();) {
				b.fill();
				const int s = how.next(b);
				uint8_t again = 0;
				int times = 1;

				if (s < 0)
					return true;
				if (s < 16)
					again = (uint8_t)s;
				else if (s == 16)
					again = i ? length[i - 1] : 0, times = 3 + (int)b.take(2);
				else
					times = s == 17 ? 3 + (int)b.take(3) : 11 + (int)b.take(7);
				if (i + times > words_n + far_n)
					return true;
				while (times-- > 0)
					length[i++] = again;
			}
		}
		if (!words.make(length, words_n) || !far.make(length + words_n, far_n))
			break;
		while (!b.past()) {
			b.fill();
			const int s = words.next(b);

			if (s == 256)
				break;
			if (s < 0 || s > 285)
				return true;
			if (s < 256) {
				made++;
			} else {
				made += base[s - 257] + b.take(more[s - 257]);
				const int d = far.next(b);

				if (d < 0 || d > 29)
					return true;
				(void)b.take(d < 4 ? 0 : d / 2 - 1);
			}
			if (made > most)
				return false;
		}
	}
	return true;
}

/* WHAT A PNG OF THIS SIZE PACKS, at most: its rows, each with a byte before it,
 * and room for one that comes in seven passes. IHDR's thirteen bytes. */
static inline uint64_t fzn_png_most(const uint8_t *ihdr)
{
	static const uint8_t samples[7] = { 1, 0, 3, 1, 2, 0, 4 };
	const uint64_t w = (uint64_t)ihdr[0] << 24 | (uint64_t)ihdr[1] << 16 | (uint64_t)ihdr[2] << 8 | ihdr[3];
	const uint64_t h = (uint64_t)ihdr[4] << 24 | (uint64_t)ihdr[5] << 16 | (uint64_t)ihdr[6] << 8 | ihdr[7];
	const uint64_t bits = w * ihdr[8] * (ihdr[9] < 7u ? samples[ihdr[9]] : 4u);

	return 2u * h * (bits / 8u + 2u) + 65536u;
}

/* WHAT IS GIVEN TO A READER of a picture's bytes, and what they are. */
struct fzn_picture_sifted {
	QByteArray bytes;   /* nothing where it is not to be read */
	bool heavy = false; /* and this is why: it is more work than a picture is */
	bool whole = false; /* it ends as its format ends */
	int scans = 0;      /* a JPEG's, each over the whole of it */
};

/* WHAT IT IS SIFTED FOR. */
enum fzn_picture_use {
	FZN_SIFT_FILE,
	FZN_SIFT_CALL, /* a call's, from the other end */
	FZN_SIFT_OURS, /* one made here for a call: what Qt added is left out */
	FZN_SIFT_END,  /* a file about to be sent: is it whole. Nothing is counted */
};

/* THE CHUNKS A PNG IS READ FROM: these once each, before its picture (EXIF may
 * follow it), and an animated one's frames. */
#define FZN_PNG_ONCE "PLTEtRNSgAMAcHRMsRGBsBITbKGDpHYseXIfacTL"
#define FZN_PNG_FRAMES "fcTLfdAT"
#define FZN_PNG_ONCE_MAX 65536u

/* A PNG AS IT IS READ: its header first, then only the chunks named above, in the
 * order they come in, its picture's in one run, and nothing after its end. What
 * else it has is left out of the bytes given on, and what its picture packs is
 * counted in those. FOR A CALL, any of that is no picture of a call's, and nor is
 * one that comes in seven passes: nothing is given on.
 *
 * WHAT IS KNOWN IS LET THROUGH, sec 2196, and what is bad not looked for: the
 * count was once made only where the header came first, so one empty chunk before
 * it hid 200 MB. */
static inline fzn_picture_sifted fzn_png_sift(const QByteArray &bytes, fzn_picture_use use)
{
	const bool call = use == FZN_SIFT_CALL || use == FZN_SIFT_OURS;
	const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes.constData());
	const size_t len = (size_t)bytes.size();
	fzn_picture_sifted out;
	QByteArray packed; /* where the picture is in more chunks than one */
	const uint8_t *one = nullptr;
	size_t one_len = 0, kept = 0, end = len;
	int runs = 0; /* 1 in the picture's run, 2 past it */
	unsigned once = 0;
	bool other = false;

	if (!fzn_picture_is_png(p, len) || len < 33u || fzn_png_chunk(p, len, 8) != 25u || memcmp(p + 12, "IHDR", 4) || p[26] || p[27]
	    || p[28] > (call ? 0u : 1u))
		return out;
	for (size_t at = 33, n; at < len; at += n) {
		if (len - at < 8u) {
			end = at;
			break;
		}
		const uint8_t *type = p + at + 4;
		bool keep = false;

		n = fzn_png_chunk(p, len, at);
		if (!memcmp(type, "IDAT", 4)) {
			keep = runs < 2;
			if (keep) {
				if (runs)
					packed.append(reinterpret_cast<const char *>(one), packed.isEmpty() ? (qsizetype)one_len : 0);
				one = p + at + 8;
				one_len = n ? n - 12u : len - at - 8u;
				if (runs)
					packed.append(reinterpret_cast<const char *>(one), (qsizetype)one_len);
				runs = 1;
			}
		} else {
			runs = runs ? 2 : 0;
			if (n && !memcmp(type, "IEND", 4)) {
				out.whole = runs != 0;
				end = at + n;
				break;
			}
			for (unsigned k = 0; n && FZN_PNG_ONCE[4u * k]; k++)
				if (!memcmp(type, FZN_PNG_ONCE + 4u * k, 4)) {
					keep = !(once >> k & 1u) && n <= FZN_PNG_ONCE_MAX && (!runs || !memcmp(type, "eXIf", 4))
					       && (!call || k < 2u);
					once |= 1u << k;
				}
			keep = keep || (n && !call && fzn_png_named(type, FZN_PNG_FRAMES));
		}
		if (!keep) {
			other = true;
			out.bytes.append(bytes.constData() + kept, (qsizetype)(at - kept));
			kept = n ? at + n : len;
		}
		if (!n)
			break;
	}
	if (!runs || (use == FZN_SIFT_CALL && (other || !out.whole || end != len))) {
		out.bytes.clear();
		return out;
	}
	if (use == FZN_SIFT_END) {
		out.bytes = bytes;
		return out;
	}
	if (packed.isEmpty() ? !fzn_deflate_within(one, one_len, fzn_png_most(p + 16))
	                     : !fzn_deflate_within(reinterpret_cast<const uint8_t *>(packed.constData()), (size_t)packed.size(),
	                                           fzn_png_most(p + 16))) {
		out.bytes.clear();
		out.heavy = true;
		return out;
	}
	if (kept)
		out.bytes.append(bytes.constData() + kept, (qsizetype)(end > kept ? end - kept : 0));
	else
		out.bytes = bytes;
	return out;
}

/* A JPEG AS IT IS READ: its frame, its tables and its scans, by the markers
 * libjpeg reads it by; what a camera or a program wrote beside them is left as
 * it is, being as long as it says. A marker with no length (a restart, 01) and
 * bytes between two segments are left out of what is given on, as libjpeg steps
 * over them: 01 taken for one with a length hid every scan after it (sec 2196).
 * WHERE IT HOLDS ANY OTHER it ends, and is said not to be whole: what came before
 * is still its picture, where a scan did.
 *
 * What follows its end is not looked at. A phone's moving photograph has a film
 * there, whose bytes hold an ff da as often as not; and was said to be damaged
 * by the last of those.
 *
 * FOR A CALL: nothing but what a program writes that makes one for a call, and no
 * more of its scans. */
static inline fzn_picture_sifted fzn_jpeg_sift(const QByteArray &bytes, bool call)
{
	const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes.constData());
	const size_t len = (size_t)bytes.size();
	const int most = call ? FZN_PICTURE_CALL_SCANS_MAX : FZN_PICTURE_SCANS_MAX;
	fzn_picture_sifted out;
	size_t at = 2, kept = 0; /* as far as this is in OUT, or left out of it */
	bool frame = false, other = false;
	unsigned parts = 0, besides = 0;

	if (len < 4u || p[0] != 0xffu || p[1] != 0xd8u)
		return out;
	for (;;) {
		const size_t from = at;

		/* TO THE NEXT MARKER, past what libjpeg would step over. */
		while (at + 2u <= len && (p[at] != 0xffu || p[at + 1] == 0u || p[at + 1] == 0xffu || p[at + 1] == 1u
		                         || (p[at + 1] >= 0xd0u && p[at + 1] <= 0xd7u))) {
			if (p[at] == 0xffu) {
				at += p[at + 1] == 0xffu ? 1u : 2u;
				continue;
			}
			const void *next = memchr(p + at, 0xff, len - at);
			at = next ? (size_t)(static_cast<const uint8_t *>(next) - p) : len;
		}
		if (at != from) {
			other = true;
			out.bytes.append(bytes.constData() + kept, (qsizetype)(from - kept));
			kept = at;
		}
		if (at + 2u > len)
			break;
		const unsigned code = p[at + 1];
		if (code == 0xd9u) {
			out.whole = out.scans > 0;
			at += 2u;
			break;
		}
		const size_t n = at + 4u <= len ? (size_t)p[at + 2] << 8 | p[at + 3] : 0u;
		if (n < 2u || n > len - at - 2u)
			break;
		const bool beside = (code >= 0xe0u && code <= 0xefu) || code == 0xfeu;
		const bool known = call ? code == 0xe0u || code == 0xe2u || code == 0xeeu || code == 0xfeu : beside;
		if (code == 0xc0u || code == 0xc2u || (!call && (code == 0xc1u || code == 0xc9u || code == 0xcau))) {
			parts = n >= 8u ? p[at + 9] : 0u;
			if (frame || !parts || parts > 4u || n != 8u + 3u * parts || !(p[at + 5] | p[at + 6]) || !(p[at + 7] | p[at + 8]))
				break;
			frame = true;
		} else if (code == 0xdau) {
			const unsigned of = n >= 6u ? p[at + 4] : 0u;
			if (!frame || !of || of > parts || n != 6u + 2u * of)
				break;
			if (++out.scans > most) {
				out.bytes.clear();
				out.heavy = true;
				return out;
			}
			/* WHAT IT PACKED, in which an ff is followed by 0 or counts a
			 * restart. */
			at += 2u + n;
			while (at < len) {
				const void *next = memchr(p + at, 0xff, len - at);

				at = next ? (size_t)(static_cast<const uint8_t *>(next) - p) : len;
				if (at + 2u > len || (p[at + 1] && p[at + 1] != 0xffu && (p[at + 1] < 0xd0u || p[at + 1] > 0xd7u)))
					break;
				at += p[at + 1] == 0xffu ? 1u : 2u;
			}
			if (at + 2u > len)
				break;
			continue;
		} else if ((code == 0xdcu && !call) || (beside && ++besides > FZN_PICTURE_BESIDE_MAX)) {
			/* THE HEIGHT AGAIN, which libjpeg does not read; or one more of
			 * what is beside it than any program writes. */
			other = true;
			out.bytes.append(bytes.constData() + kept, (qsizetype)(at - kept));
			kept = at + 2u + n;
		} else if (!known && code != 0xdbu && code != 0xc4u && code != 0xddu && !(code == 0xccu && !call)) {
			break;
		}
		at += 2u + n;
	}
	if (!out.scans || (call && (other || !out.whole || at != len))) {
		out.bytes.clear();
		return out;
	}
	if (other || (!out.whole && at + 2u <= len)) {
		out.bytes.append(bytes.constData() + kept, (qsizetype)(at > kept ? at - kept : 0));
		if (!out.whole)
			out.bytes.append("\xff\xd9", 2);
	} else {
		out.bytes = bytes;
	}
	return out;
}

/* WHAT ONE OF A GIF'S PICTURES PACKS, its blocks from `*at` on, and `*at` past
 * them. Each code may be 4096 pixels, and a reader makes them all, past the last
 * row too: ten million codes in a file are a minute. */
enum fzn_gif_came {
	FZN_GIF_WELL,
	FZN_GIF_CUT,    /* the bytes end first */
	FZN_GIF_BROKEN, /* a code that is none there: `*at` is on it, in the block of `*block` */
	FZN_GIF_HEAVY,  /* more than `most` pixels */
};

static inline fzn_gif_came fzn_gif_picture(const uint8_t *p, size_t len, size_t *at, size_t *block, uint64_t most)
{
	uint16_t length[4096];
	const int least = *at < len ? p[*at] : 0;
	const int clear = least >= 1 && least <= 8 ? 1 << least : 0;
	int size = least + 1, next = clear + 2, before = -1;
	uint64_t made = 0;
	uint32_t held = 0;
	int bits = 0;
	bool over = false;

	*block = 0;
	if (!clear)
		return *at < len ? FZN_GIF_BROKEN : FZN_GIF_CUT;
	(*at)++;
	for (int i = 0; i < clear; i++)
		length[i] = 1;
	while (*at < len) {
		const size_t n = p[*at];

		*block = *at;
		(*at)++;
		if (!n)
			return FZN_GIF_WELL;
		for (size_t i = 0; i < n && *at + i < len && !over; i++) {
			held |= (uint32_t)p[*at + i] << bits;
			bits += 8;
			while (bits >= size && !over) {
				const int code = (int)(held & ((1u << size) - 1u));

				held >>= size;
				bits -= size;
				if (code == clear) {
					size = least + 1;
					next = clear + 2;
					before = -1;
					continue;
				}
				if (code == clear + 1) {
					over = true;
					continue;
				}
				/* A READER GOES ON FROM SUCH A ONE, making what it will. */
				if (before < 0 ? code > clear : code > next || code == 4096) {
					*at += i;
					return FZN_GIF_BROKEN;
				}
				const uint16_t is = code < next ? length[code] : (uint16_t)(length[before] + 1u);
				made += is;
				if (made > most)
					return FZN_GIF_HEAVY;
				if (before >= 0 && next < 4096) {
					length[next] = (uint16_t)(length[before] + 1u);
					if (++next == 1 << size && size < 12)
						size++;
				}
				before = code;
			}
		}
		if (n > len - *at)
			break;
		*at += n;
	}
	*at = len;
	return FZN_GIF_CUT;
}

/* A GIF AS IT IS READ: its screen, and then pictures, extensions and its end. One
 * that has anything else, a code of a picture's among it, ends there in what is
 * given on, and is not whole. */
static inline fzn_picture_sifted fzn_gif_sift(const QByteArray &bytes)
{
	const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes.constData());
	const size_t len = (size_t)bytes.size();
	fzn_picture_sifted out;
	size_t at = 13, block = 0;
	bool some = false;
	fzn_gif_came came = FZN_GIF_WELL;

	if (len < 14u)
		return out;
	const uint64_t screen = (uint64_t)(p[6] | (unsigned)p[7] << 8) * (p[8] | (unsigned)p[9] << 8);
	if (p[10] & 0x80u)
		at += 3u << ((p[10] & 7u) + 1u);
	while (at < len) {
		if (p[at] == ';') {
			out.whole = some;
			break;
		}
		if (p[at] == '!') {
			size_t to = at + 2u;
			while (to < len && p[to])
				to += 1u + p[to];
			if (to >= len)
				break;
			at = to + 1u;
			continue;
		}
		if (p[at] != ',' || len - at < 11u)
			break;
		const uint64_t picture = (uint64_t)(p[at + 5] | (unsigned)p[at + 6] << 8) * (p[at + 7] | (unsigned)p[at + 8] << 8);
		const unsigned colours = p[at + 9];
		const size_t before = at;

		at += 10u + (colours & 0x80u ? 3u << ((colours & 7u) + 1u) : 0u);
		came = screen && picture > 4u * screen + 65536u ? FZN_GIF_HEAVY
		                                                  : fzn_gif_picture(p, len, &at, &block, picture + 4096u);
		if (came == FZN_GIF_HEAVY) {
			out.heavy = true;
			return out;
		}
		some = some || block;
		if (!block && came == FZN_GIF_BROKEN) {
			/* NOTHING OF IT: the ones before it, then. */
			at = before;
			came = FZN_GIF_WELL;
			break;
		}
		if (came != FZN_GIF_WELL)
			break;
	}
	if (!some)
		return out;
	out.bytes = bytes.left((qsizetype)(at < len ? at : len));
	if (came == FZN_GIF_BROKEN) {
		/* THE BLOCK IT IS IN as long as what comes before it. */
		if (at == block + 1u)
			out.bytes.chop(1);
		else
			out.bytes[(qsizetype)block] = (char)(at - block - 1u);
		out.bytes.append('\0');
	}
	if (came != FZN_GIF_CUT)
		out.bytes.append(';');
	return out;
}

/* A FILE'S PICTURE AS IT IS READ, whichever of the four it is; a WebP's parts are
 * as long as they say, and its picture no more than its size. Nothing, and not
 * heavy, for one that is none of them, or has no picture that can be read. */
static inline fzn_picture_sifted fzn_picture_sift(const QByteArray &bytes, fzn_picture_use use = FZN_SIFT_FILE)
{
	const char *format = fzn_picture_format(bytes);
	fzn_picture_sifted out;

	if (!format)
		return out;
	if (!strcmp(format, "jpeg"))
		return fzn_jpeg_sift(bytes, false);
	if (!strcmp(format, "png"))
		return fzn_png_sift(bytes, use);
	if (!strcmp(format, "gif"))
		return fzn_gif_sift(bytes);
	const uint8_t *b = reinterpret_cast<const uint8_t *>(bytes.constData());
	out.bytes = bytes;
	out.whole = ((uint64_t)b[4] | (uint64_t)b[5] << 8 | (uint64_t)b[6] << 16 | (uint64_t)b[7] << 24) + 8u <= (uint64_t)bytes.size();
	return out;
}

/* A PICTURE AND NOTHING ELSE, as a program that makes them for a call makes
 * them: what holds more is no picture of a call's. */
static inline bool fzn_picture_is_plain(const uint8_t *p, size_t len)
{
	const QByteArray bytes = QByteArray::fromRawData(reinterpret_cast<const char *>(p), (qsizetype)len);

	return !(len > 2u && p[0] == 0xffu ? fzn_jpeg_sift(bytes, true) : fzn_png_sift(bytes, FZN_SIFT_CALL)).bytes.isEmpty();
}

/* A FILE'S BYTES AS THEY MAY BE UNPACKED: nothing where they may not. */
static inline QByteArray fzn_picture_plain(const QByteArray &bytes) { return fzn_picture_sift(bytes).bytes; }

#endif
