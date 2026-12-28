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
 * long as it says, unpacked by nobody.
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

/* WHETHER A PNG'S PICTURE, all its IDAT in turn, unpacks to no more than that. */
static inline bool fzn_png_within(const uint8_t *p, size_t len)
{
	QByteArray all;
	const uint8_t *one = nullptr; /* where there is but one, that */
	size_t one_len = 0, n;
	int count = 0;

	if (len < 33u || memcmp(p + 12, "IHDR", 4))
		return true; /* Qt's reader begins with it, or not at all */
	for (size_t at = 8; at + 8u <= len; at += n) {
		n = fzn_png_chunk(p, len, at);
		if (!memcmp(p + at + 4, "IDAT", 4)) {
			if (++count == 2)
				all.append(reinterpret_cast<const char *>(one), (qsizetype)one_len);
			one = p + at + 8;
			one_len = n ? n - 12u : len - at - 8u;
			if (count > 1)
				all.append(reinterpret_cast<const char *>(one), (qsizetype)one_len);
		}
		if (!n)
			break;
	}
	return !count
	       || (count == 1 ? fzn_deflate_within(one, one_len, fzn_png_most(p + 16))
	                      : fzn_deflate_within(reinterpret_cast<const uint8_t *>(all.constData()), (size_t)all.size(),
	                                           fzn_png_most(p + 16)));
}

/* THE SCANS of a JPEG, counted no further than `most` + 1. */
static inline int fzn_jpeg_scans(const uint8_t *p, size_t len, int most)
{
	int scans = 0;
	size_t at = 2;

	while (at + 4u <= len && scans <= most) {
		/* BETWEEN MARKERS is what a scan packed, in which an 0xff is
		 * followed by 0 or counts a restart. */
		if (p[at] != 0xffu || p[at + 1] == 0u || p[at + 1] == 0xffu || (p[at + 1] >= 0xd0u && p[at + 1] <= 0xd8u)) {
			const void *next = memchr(p + at + 1, 0xff, len - at - 1u);

			if (!next)
				break;
			at = (size_t)(static_cast<const uint8_t *>(next) - p);
			continue;
		}
		if (p[at + 1] == 0xd9u)
			break;
		scans += p[at + 1] == 0xdau;
		at += 2u + ((size_t)p[at + 2] << 8 | p[at + 3]);
	}
	return scans;
}

/* THE CHUNKS OF A PICTURE and nothing else. */
#define FZN_PNG_PICTURE "IHDRPLTEtRNSIDATIEND"

/* A PICTURE AND NOTHING ELSE, as a program that makes them for a call makes
 * them: what holds more is no picture of a call's. */
static inline bool fzn_picture_is_plain(const uint8_t *p, size_t len)
{
	if (len > 2u && p[0] == 0xffu && p[1] == 0xd8u)
		return fzn_jpeg_scans(p, len, FZN_PICTURE_SCANS_MAX) <= FZN_PICTURE_SCANS_MAX;
	if (!fzn_picture_is_png(p, len))
		return false;
	for (size_t at = 8, n; at < len; at += n) {
		if (!(n = fzn_png_chunk(p, len, at)) || !fzn_png_named(p + at + 4, FZN_PNG_PICTURE))
			return false;
		if (!memcmp(p + at + 4, "IEND", 4))
			return fzn_png_within(p, len);
	}
	return false;
}

/* A PNG WITH THE CHUNKS NAMED and no other: the same bytes where it has no
 * other. One cut short is cut short still. */
static inline QByteArray fzn_png_kept(const QByteArray &bytes, const char *names)
{
	const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes.constData());
	const size_t len = (size_t)bytes.size();
	QByteArray out;
	size_t kept = 0; /* as far as this is in OUT */

	for (size_t at = 8, n; at + 8u <= len; at += n) {
		n = fzn_png_chunk(p, len, at);
		if (!fzn_png_named(p + at + 4, names)) {
			out.append(bytes.constData() + kept, (qsizetype)(at - kept));
			kept = n ? at + n : len;
		}
		if (!n || !memcmp(p + at + 4, "IEND", 4))
			break;
	}
	return kept ? out.append(bytes.constData() + kept, (qsizetype)(len - kept)) : bytes;
}

/* WHAT A FILE'S PICTURE IS DRAWN FROM: an animated one's frames too, and what
 * says how it is drawn, each a few bytes; a camera's own words are packed by
 * nobody. */
#define FZN_PNG_DRAWN "IHDRPLTEtRNSIDATIENDacTLfcTLfdATgAMAcHRMsRGBsBITbKGDpHYseXIf"

/* A FILE'S BYTES WITHOUT WHAT UNPACKS BESIDE THE PICTURE: the same where there
 * is none, and nothing for a JPEG of more scans than any program makes, or a
 * PNG that packs more than its picture. */
static inline QByteArray fzn_picture_plain(const QByteArray &bytes)
{
	const uint8_t *p = reinterpret_cast<const uint8_t *>(bytes.constData());
	const size_t len = (size_t)bytes.size();

	if (len > 2u && p[0] == 0xffu && p[1] == 0xd8u)
		return fzn_jpeg_scans(p, len, FZN_PICTURE_SCANS_MAX) > FZN_PICTURE_SCANS_MAX ? QByteArray() : bytes;
	if (!fzn_picture_is_png(p, len))
		return bytes;
	return fzn_png_within(p, len) ? fzn_png_kept(bytes, FZN_PNG_DRAWN) : QByteArray();
}

#endif
