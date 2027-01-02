/* See attachment.h. */

#include "attachment.h"
#include "../wire/drawable.h"

#include "line.h"
#include "reply.h"

#include <stdio.h>
#include <string.h>

/* A REFERENCE FITS THE LINE THAT CARRIES IT, checked here rather than found
 * on the one send whose name was full length. */
_Static_assert(FZN_ATTACHMENT_REF_MAX <= FZN_MESSAGE_TEXT_MAX,
               "an attachment's reference must fit in a line");
_Static_assert(FZN_MESSAGE_REPLY_HEAD_LEN + FZN_ATTACHMENT_REF_MAX + 1u + FZN_ATTACHMENT_WORDS_MAX
                       == FZN_MESSAGE_TEXT_MAX,
               "a file's words must fit beside the longest reference in a reply");

static const char SCHEME[] = "fzn:file/";
static const char FZP_SCHEME[] = "fzp:file/";
#define SCHEME_LEN (sizeof(SCHEME) - 1u)

/* THE NAME'S SHAPE, all a reference asks of it but that nothing in it
 * hides (sec 2071). */
static int name_shaped(const char *name, size_t len)
{
	size_t i;

	if (len == 0u || len > FZN_ATTACHMENT_NAME_MAX || name[0] == '.' || name[0] == ' '
	    || name[len - 1u] == ' ')
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];

		if (c == '/' || c == '\\')
			return 0;
	}
	/* DRAWABLE, sec 1822: C1 and malformed UTF-8 too, which a terminal acts
	 * on. */
	return fzn_text_drawable((const unsigned char *)name, len);
}

/* AND SHOWN AS IT IS, sec 2071: nothing that turns the direction of writing
 * or draws nothing, which could show "fdp.xbap" as "pabx.pdf". */
static int name_carried(const char *name, size_t len)
{
	return name_shaped(name, len) && !fzn_text_hides((const unsigned char *)name, len);
}

static int nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* `n` bytes of hex at `*p`, then `end_with`. */
static int hex_field(const char **p, const char *end, uint8_t *out, size_t n, char end_with)
{
	size_t i;

	if ((size_t)(end - *p) < 2u * n + 1u)
		return 0;
	for (i = 0; i < n; i++) {
		int hi = nibble((*p)[2u * i]), lo = nibble((*p)[2u * i + 1u]);

		if (hi < 0 || lo < 0)
			return 0;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	if ((*p)[2u * n] != end_with)
		return 0;
	*p += 2u * n + 1u;
	return 1;
}

int fzn_attachment_format(const fzn_attachment_t *a, char *out, size_t cap, size_t *len)
{
	size_t at = SCHEME_LEN, i;
	int n;

	if (!a || !out || !len || !name_carried(a->name, a->name_len)
	    || cap < SCHEME_LEN + 2u * (FZN_ATTACHMENT_ROOT_LEN + FZN_ATTACHMENT_KEY_LEN) + 3u)
		return 0;
	memcpy(out, SCHEME, SCHEME_LEN);
	for (i = 0; i < FZN_ATTACHMENT_ROOT_LEN; i++, at += 2u)
		(void)snprintf(out + at, 3u, "%02x", a->root[i]);
	out[at++] = '/';
	for (i = 0; i < FZN_ATTACHMENT_KEY_LEN; i++, at += 2u)
		(void)snprintf(out + at, 3u, "%02x", a->key[i]);
	out[at++] = '/';
	n = snprintf(out + at, cap - at, "%llu %.*s", (unsigned long long)a->size,
	             (int)a->name_len, a->name);
	if (n < 0 || (size_t)n >= cap - at)
		return 0;
	*len = at + (size_t)n;
	return 1;
}

/* THE REFERENCE WITHOUT THE WORDS THAT COME WITH IT, sec 2290: its length, or 0 where a
 * newline has no words after it. */
static size_t reference_len(const char *text, size_t len)
{
	const char *line_end = text && len ? memchr(text, '\n', len) : NULL;

	if (!line_end)
		return len;
	return (size_t)(line_end - text) + 1u < len ? (size_t)(line_end - text) : 0u;
}

/* THE REFERENCE READ, its name held to `name_carried`, or only to
 * `name_shaped` where `hiding` -- which then says whether it hides. */
static int parse(const char *text, size_t len, fzn_attachment_t *out, int *hiding)
{
	const char *p, *end, *digits;
	uint64_t size = 0;
	size_t n_digits = 0, name_len;

	len = reference_len(text, len);
	if (!text || !out || len <= SCHEME_LEN || len > FZN_ATTACHMENT_REF_MAX
	    || (memcmp(text, SCHEME, SCHEME_LEN) != 0 && memcmp(text, FZP_SCHEME, SCHEME_LEN) != 0))
		return 0;
	memset(out, 0, sizeof(*out));
	p = text + SCHEME_LEN;
	end = text + len;
	if (!hex_field(&p, end, out->root, FZN_ATTACHMENT_ROOT_LEN, '/')
	    || !hex_field(&p, end, out->key, FZN_ATTACHMENT_KEY_LEN, '/'))
		return 0;
	/* THE SIZE, bounded by its digits: twenty is what a u64 holds, and the
	 * twenty-first is refused before it can wrap. No leading zero. */
	digits = p;
	while (p < end && *p >= '0' && *p <= '9') {
		if (++n_digits > 20u)
			return 0;
		size = size * 10u + (uint64_t)(*p - '0');
		p++;
	}
	if (n_digits == 0u || (n_digits > 1u && digits[0] == '0')
	    || (n_digits == 20u && memcmp(digits, "18446744073709551615", 20u) > 0) || p >= end
	    || *p != ' ')
		return 0;
	p++;
	name_len = (size_t)(end - p);
	if (hiding ? !name_shaped(p, name_len) : !name_carried(p, name_len))
		return 0;
	if (hiding)
		*hiding = fzn_text_hides((const unsigned char *)p, name_len);
	out->size = size;
	memcpy(out->name, p, name_len);
	out->name[name_len] = '\0';
	out->name_len = name_len;
	return 1;
}

int fzn_attachment_parse(const char *text, size_t len, fzn_attachment_t *out)
{
	return parse(text, len, out, NULL);
}

int fzn_attachment_hidden(const char *text, size_t len, fzn_attachment_hidden_t *out)
{
	fzn_attachment_t ref;
	int hiding = 0;
	size_t i = 0, o = 0;

	if (!out || !parse(text, len, &ref, &hiding) || !hiding)
		return 0;
	memset(out, 0, sizeof(*out));
	out->size = ref.size;
	/* EACH SIGN THAT DRAWS NOTHING WRITTEN OUT, every one `fzn_cp_unseen`
	 * names -- an emoji's joiner too, as this name is shown to be looked at,
	 * not opened. Four bytes of room for each byte of the name: a two-byte
	 * sign is the eight of `<U+00AD>`. */
	while (i < ref.name_len) {
		const size_t at = i;
		const uint32_t c = fzn_text_next_cp((const unsigned char *)ref.name, ref.name_len, &i);

		if (fzn_cp_unseen(c)) {
			char sign[12];
			int n = snprintf(sign, sizeof(sign), "<U+%04X>", (unsigned)c);

			if (n < 0 || o + (size_t)n > FZN_ATTACHMENT_NAME_SHOWN_MAX)
				return 0;
			memcpy(out->name_shown + o, sign, (size_t)n);
			o += (size_t)n;
		} else {
			if (o + (i - at) > FZN_ATTACHMENT_NAME_SHOWN_MAX)
				return 0;
			memcpy(out->name_shown + o, ref.name + at, i - at);
			o += i - at;
		}
	}
	out->name_shown[o] = '\0';
	out->name_shown_len = o;
	return 1;
}

/* `n` lower-case hex digits at `p`, then a `/`: `n` + 1 bytes read, no more. */
static int lower_hex_field(const char *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f')))
			return 0;
	return p[n] == '/';
}

int fzn_attachment_unreadable(const char *text, size_t len)
{
	fzn_attachment_t ref;
	int hiding = 0;
	const size_t key_at = SCHEME_LEN + 2u * FZN_ATTACHMENT_ROOT_LEN + 1u;

	/* A REFERENCE READ, a file or one whose name hides (sec 2089), is not
	 * one of these; nor is anything short of its two fields. */
	if (!text || parse(text, len, &ref, &hiding) || len < key_at + 2u * FZN_ATTACHMENT_KEY_LEN + 1u
	    || (memcmp(text, SCHEME, SCHEME_LEN) != 0 && memcmp(text, FZP_SCHEME, SCHEME_LEN) != 0))
		return 0;
	return lower_hex_field(text + SCHEME_LEN, 2u * FZN_ATTACHMENT_ROOT_LEN)
	       && lower_hex_field(text + key_at, 2u * FZN_ATTACHMENT_KEY_LEN);
}

const char *fzn_attachment_kind(const char *name, size_t len)
{
	static const struct {
		const char *ext, *kind;
	} kinds[] = {
		{ "jpg", "image/jpeg" },  { "jpeg", "image/jpeg" }, { "png", "image/png" },
		{ "gif", "image/gif" },   { "webp", "image/webp" }, { "heic", "image/heic" },
		{ "heif", "image/heif" }, { "avif", "image/avif" }, { "bmp", "image/bmp" },
		{ "tif", "image/tiff" },  { "tiff", "image/tiff" }, { "svg", "image/svg+xml" },
		{ "mp3", "audio/mpeg" },  { "flac", "audio/flac" }, { "ogg", "audio/ogg" },
		{ "oga", "audio/ogg" },   { "opus", "audio/ogg" },  { "m4a", "audio/mp4" },
		{ "aac", "audio/aac" },   { "wav", "audio/wav" },   { "mp4", "video/mp4" },
		{ "m4v", "video/mp4" },   { "mkv", "video/x-matroska" }, { "webm", "video/webm" },
		{ "mov", "video/quicktime" }, { "avi", "video/x-msvideo" },
		{ "pdf", "application/pdf" }, { "txt", "text/plain" }, { "md", "text/markdown" },
	};
	size_t dot, ext_len, i, k;

	if (!name)
		return NULL;
	for (dot = len; dot > 0u && name[dot - 1u] != '.'; dot--)
		;
	/* A NAME WITH NO EXTENSION, or one that is all extension (".png"). */
	if (dot < 2u || dot == len)
		return NULL;
	ext_len = len - dot;
	for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		if (strlen(kinds[i].ext) != ext_len)
			continue;
		for (k = 0; k < ext_len; k++) {
			char c = name[dot + k];

			if (c >= 'A' && c <= 'Z')
				c = (char)(c - 'A' + 'a');
			if (c != kinds[i].ext[k])
				break;
		}
		if (k == ext_len)
			return kinds[i].kind;
	}
	return NULL;
}

/* THE LENGTH OF THE UTF-8 CHARACTER BEFORE `end`, or 0 where there is none whole. */
static size_t char_before(const char *s, size_t end)
{
	size_t n = 1u;

	while (n <= 4u && n <= end && ((unsigned char)s[end - n] & 0xc0u) == 0x80u)
		n++;
	return n <= end && n <= 4u ? n : 0u;
}

int fzn_attachment_voice(const char *name, size_t len)
{
	size_t i;

	if (len < 13u || len > 16u || memcmp(name, "voice-", 6u) != 0 || memcmp(name + len - 6u, "s.opus", 6u) != 0)
		return 0;
	for (i = 6u; i < len - 6u; i++)
		if (name[i] < '0' || name[i] > '9')
			return 0;
	return 1;
}

size_t fzn_attachment_name_fit(const char *name, size_t len, size_t max, char *out, size_t cap)
{
	size_t dot = len, ext = 0, stem, i;

	if (!name || !out || !max || max > FZN_ATTACHMENT_NAME_MAX || cap < max || !fzn_text_drawable((const unsigned char *)name, len))
		return (size_t)-1;
	if (len <= max) {
		memcpy(out, name, len);
		return len;
	}
	/* AN EXTENSION is a short last part after a dot, not the whole name. */
	for (i = len; i-- > 1u;)
		if (name[i] == '.') {
			dot = i;
			break;
		}
	if (dot < len && len - dot <= 16u && len - dot < max)
		ext = len - dot;
	stem = ext ? dot : len;
	while (stem && stem > max - ext) {
		const size_t n = char_before(name, stem);

		if (!n)
			return (size_t)-1;
		stem -= n;
	}
	/* A NAME ENDS IN NO SPACE, and its stem in no dot or space. */
	while (stem && (name[stem - 1u] == ' ' || name[stem - 1u] == '.'))
		stem--;
	if (!stem) {
		/* NOTHING LEFT OF THE STEM: its first character, as the window keeps. */
		stem = 1u;
		while (stem < len && ((unsigned char)name[stem] & 0xc0u) == 0x80u)
			stem++;
		if (stem + ext > max)
			ext = 0;
	}
	memcpy(out, name, stem);
	memcpy(out + stem, name + len - ext, ext);
	return stem + ext;
}

