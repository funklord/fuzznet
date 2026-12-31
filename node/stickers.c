#define _POSIX_C_SOURCE 200809L

#include "stickers.h"
#include "../search/search.h"
#include "../wire/bytes.h"

#include "../local/escape.h"
#include "../sticker/pack.h"
#include "../hex/hex.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KEY_PREFIX "sticker/"
#define KEY_PREFIX_LEN 8u
/* 28 BYTES OF THE ROOT, 56 hex: the setting key's 64 less the prefix. */
#define KEY_ROOT_BYTES 28u
#define KEY_LEN (KEY_PREFIX_LEN + 2u * KEY_ROOT_BYTES)
#define REF_HEX (2u * FZN_NODE_FILE_REF_LEN)
/* THE LONGEST SPEC READ: as long as the pack it describes may be, sec 978.
 * It was 64 KiB, "a person's text", which refused a pack past about 400
 * stickers where sec 702 says no cap on stickers; a spec is read into room
 * of its own size, so this bounds only what one file may ask for. */
#define SPEC_MAX FZN_STICKER_PACK_MAX_LEN


static void hex_of(const uint8_t *b, size_t n, char *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		fzn_hex_byte(b[i], out + 2u * i);
	}
	out[2u * n] = '\0';
}

static int unhex(const uint8_t *in, size_t n, uint8_t *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		int v = in[i] >= '0' && in[i] <= '9'   ? in[i] - '0'
		        : in[i] >= 'a' && in[i] <= 'f' ? in[i] - 'a' + 10
		                                       : -1;

		if (v < 0)
			return 0;
		if (i % 2u == 0u)
			out[i / 2u] = (uint8_t)(v << 4);
		else
			out[i / 2u] = (uint8_t)(out[i / 2u] | v);
	}
	return 1;
}

static int next_word(const uint8_t **at, size_t *left, const uint8_t **w, size_t *n)
{
	while (*left && **at == ' ') {
		(*at)++;
		(*left)--;
	}
	if (!*left)
		return 0;
	*w = *at;
	while (*left && **at != ' ') {
		(*at)++;
		(*left)--;
	}
	*n = (size_t)(*at - *w);
	return 1;
}

static void cell_key(const uint8_t root[FZN_BLOB_HASH_LEN], uint8_t key[KEY_LEN])
{
	char hex[2u * KEY_ROOT_BYTES + 1u];

	memcpy(key, KEY_PREFIX, KEY_PREFIX_LEN);
	hex_of(root, KEY_ROOT_BYTES, hex);
	memcpy(key + KEY_PREFIX_LEN, hex, 2u * KEY_ROOT_BYTES);
}

/* A CELL's VALUE read: its reference, and its name escaped, `name` NUL
 * ended. 1, or 0 for one of no such shape. */
static int read_value(const uint8_t *v, size_t n, fzn_node_file_ref_t *ref, char *name,
                      size_t name_cap)
{
	uint8_t raw[FZN_NODE_FILE_REF_LEN];

	if (n < REF_HEX + 1u || v[REF_HEX] != ' ' || n - REF_HEX - 1u >= name_cap
	    || !unhex(v, REF_HEX, raw) || !fzn_node_file_ref_read(raw, ref))
		return 0;
	memcpy(name, v + REF_HEX + 1u, n - REF_HEX - 1u);
	name[n - REF_HEX - 1u] = '\0';
	return 1;
}

int fzn_node_stickers_saved(const fzn_node_stickers_t *st, const uint8_t root[FZN_BLOB_HASH_LEN],
                            fzn_node_file_ref_t *ref)
{
	uint8_t key[KEY_LEN], value[FZN_SETTING_VALUE_MAX];
	char name[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;

	if (!st || !st->settings || !root || !ref)
		return 0;
	cell_key(root, key);
	/* THE ESTATE'S FIRST, then this host's own. */
	if ((st->settings->estate
	     && fzn_node_settings_get(st->settings, FZN_SCOPE_ESTATE, st->settings->estate, key,
	                              sizeof(key), value, &len, &rank)
	     && read_value(value, len, ref, name, sizeof(name)))
	    || (st->host
	        && fzn_node_settings_get(st->settings, FZN_SCOPE_HOST, st->host, key, sizeof(key),
	                                 value, &len, &rank)
	        && read_value(value, len, ref, name, sizeof(name))))
		return memcmp(ref->root, root, FZN_BLOB_HASH_LEN) == 0;
	return 0;
}

/* ---- reading and writing whole files ---------------------------------- */

/* `path`'s bytes, at most `max`, into a buffer the caller frees: NULL for a
 * file absent, unreadable or longer. */
static uint8_t *slurp(const char *path, size_t max, size_t *len)
{
	struct stat sb;
	uint8_t *buf;
	size_t got = 0;
	FILE *f = fopen(path, "rb");

	if (!f)
		return NULL;
	if (fstat(fileno(f), &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size < 0
	    || (uint64_t)sb.st_size > max || !(buf = malloc(sb.st_size ? (size_t)sb.st_size : 1u))) {
		(void)fclose(f);
		return NULL;
	}
	while (got < (size_t)sb.st_size) {
		size_t n = fread(buf + got, 1u, (size_t)sb.st_size - got, f);

		if (!n)
			break;
		got += n;
	}
	(void)fclose(f);
	if (got != (size_t)sb.st_size) {
		free(buf);
		return NULL;
	}
	*len = got;
	return buf;
}

/* A PART OF A PACK READ AND WRITTEN IN THE CALL, at most: under 20 ms (sec 2179). */
#define PART_IN_CALL (1u << 20)

static int part_apart(const fzn_node_stickers_t *st, size_t len)
{
	return len > PART_IN_CALL && st->read_apart && st->read_apart(st->put_ctx);
}

/* A NEW FILE AT `path`, made exclusively, holding `len` bytes: 1, or 0
 * with nothing left behind. */
static int spill(const char *path, const uint8_t *bytes, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	size_t at = 0;

	if (fd < 0)
		return 0;
	while (at < len) {
		ssize_t n = write(fd, bytes + at, len - at);

		if (n <= 0) {
			(void)close(fd);
			(void)unlink(path);
			return 0;
		}
		at += (size_t)n;
	}
	if (close(fd) != 0) {
		(void)unlink(path);
		return 0;
	}
	return 1;
}

/* A WORKING NAME in the files' own directory, this process's. */
static void scratch_path(const fzn_node_stickers_t *st, char *out, size_t cap)
{
	static unsigned n;

	(void)snprintf(out, cap, "%s/.sticker.%ld.%u", st->files->dir, (long)getpid(), n++);
}

/* THE PACK `ref` NAMES, checked, and what it says of itself in `m`: its bytes,
 * freed by `pack_done`, or NULL when it is not held, or is no pack. Its
 * stickers are gone through by `fzn_sticker_pack_walk`, never kept all at
 * once (sec 2224): the pack is anybody's who sent a line. What it says of its
 * stickers alone is read, sec 2179: a pack is 64 MiB at most, a second to
 * open, and nearly all of it art. The buffer is the pack's length, the art's
 * part of it untouched until `pack_part` reads some. */
#define PACK_HEAD (64u * 1024u)

static uint8_t *pack_of(const fzn_node_stickers_t *st, const fzn_node_file_ref_t *ref,
                        fzn_sticker_manifest_t *m, const uint8_t **data, size_t *data_len)
{
	uint8_t *bytes;
	size_t len, have = 0, want = PACK_HEAD;
	uint64_t held = 0;

	memset(m, 0, sizeof(*m));
	if (ref->length == 0u || ref->length > FZN_STICKER_PACK_MAX_LEN
	    || fzn_node_files_held(st->files, ref->root, &held) != FZN_NODE_FILES_OK || held != ref->length)
		return NULL;
	len = (size_t)ref->length;
	if (!(bytes = calloc(1u, len)))
		return NULL;
	for (;;) {
		if (want > len)
			want = len;
		if (fzn_node_files_read_into(st->files, ref, have, want - have, bytes + have) != FZN_NODE_FILES_OK
		    || bytes[0] != FZN_STICKER_VERSION)
			break;
		have = want;
		/* READ NO FURTHER THAN WHAT IS HERE: past it are zeros, not the pack. */
		if (fzn_sticker_pack_walk(bytes, len, m, data, data_len, NULL, NULL) && (size_t)(*data - bytes) <= have)
			return bytes;
		memset(m, 0, sizeof(*m));
		if (have == len)
			break;
		want = 4u * have;
	}
	free(bytes);
	return NULL;
}

/* `len` BYTES OF ITS ART from `at`, read into their place in `bytes`: 1, or 0. */
static int pack_part(const fzn_node_stickers_t *st, const fzn_node_file_ref_t *ref, uint8_t *bytes,
                     const uint8_t *data, size_t at, size_t len)
{
	const size_t from = (size_t)(data - bytes) + at;

	return fzn_node_files_read_into(st->files, ref, from, len, bytes + from) == FZN_NODE_FILES_OK;
}

static void pack_done(fzn_sticker_manifest_t *m, uint8_t *bytes)
{
	free(m->entries);
	m->entries = NULL;
	m->cap = 0;
	free(bytes);
}

/* THE CHARACTERS IN `n` BYTES OF UTF-8: every byte that does not continue
 * one. Words that are not UTF-8 are refused when the reference is
 * written. */
static size_t characters(const char *s, size_t n)
{
	size_t i, c = 0;

	for (i = 0; i < n; i++)
		if (((unsigned char)s[i] & 0xc0u) != 0x80u)
			c++;
	return c;
}

/* ---- the verbs -------------------------------------------------------- */

#define REPLY(...) ((size_t)snprintf(reply, cap, __VA_ARGS__))

/* PACK, a saved pack's 64-hex root or any pack's 144-hex reference, into
 * `ref`: 1, or 0. */
static int pack_named(const fzn_node_stickers_t *st, const uint8_t *w, size_t n,
                      fzn_node_file_ref_t *ref)
{
	uint8_t raw[FZN_NODE_FILE_REF_LEN];

	if (n == 2u * FZN_BLOB_HASH_LEN && unhex(w, n, raw))
		return fzn_node_stickers_saved(st, raw, ref);
	return n == REF_HEX && unhex(w, n, raw) && fzn_node_file_ref_read(raw, ref);
}

/* SAVED: `REF NAME`, the name escaped, the estate's cell or this host's --
 * `ok ROOT`, or `ok ROOT host`. */
static size_t save_pack(const fzn_node_stickers_t *st, const fzn_node_file_ref_t *ref,
                        const char *pack_name, size_t pack_name_len, char *reply, size_t cap)
{
	char root_hex[2u * FZN_BLOB_HASH_LEN + 1u], ref_hex[REF_HEX + 1u];
	char name[3u * FZN_STICKER_NAME_MAX + 1u];
	uint8_t key[KEY_LEN], raw[FZN_NODE_FILE_REF_LEN], value[FZN_SETTING_VALUE_MAX];
	size_t name_len = 0, value_len, taken;
	fzn_node_settings_err_t serr;

	fzn_node_file_ref_write(ref, raw);
	hex_of(raw, sizeof(raw), ref_hex);
	/* THE NAME AS FAR AS THE CELL HOLDS IT, sec 1278: a setting's value is
	 * FZN_SETTING_VALUE_MAX bytes, the reference 144 of them, and a pack's
	 * name may be 255 -- so the cell keeps what fits, cut at a character's
	 * start, for the listing. The pack keeps the whole name; refusing to
	 * keep a pack for its name's length was a cap the pack does not have. */
	taken = fzn_escape((const uint8_t *)pack_name, pack_name_len, name,
	                   sizeof(value) - 1u - REF_HEX - 1u, &name_len);
	if (taken < pack_name_len) {
		while (taken && ((unsigned char)pack_name[taken] & 0xC0u) == 0x80u)
			taken--;
		(void)fzn_escape((const uint8_t *)pack_name, taken, name, sizeof(name) - 1u, &name_len);
	}
	name[name_len] = '\0';
	value_len = (size_t)snprintf((char *)value, sizeof(value), "%s %s", ref_hex, name);
	cell_key(ref->root, key);
	hex_of(ref->root, FZN_BLOB_HASH_LEN, root_hex);
	if (value_len >= sizeof(value))
		return REPLY("error the pack %s is here, and would not save\n", root_hex);
	serr = st->settings->estate
	       ? fzn_node_settings_write(st->settings, FZN_SCOPE_ESTATE, st->settings->estate, key,
	                                 sizeof(key), 1, value, value_len)
	       : FZN_NODE_SETTINGS_REFUSED;
	if (serr == FZN_NODE_SETTINGS_OK)
		return REPLY("ok %s\n", root_hex);
	if (serr != FZN_NODE_SETTINGS_REFUSED || !st->host
	    || fzn_node_settings_write(st->settings, FZN_SCOPE_HOST, st->host, key, sizeof(key), 1,
	                               value, value_len)
	               != FZN_NODE_SETTINGS_OK)
		return REPLY("error the pack %s is here, and would not save\n", root_hex);
	return REPLY("ok %s host\n", root_hex);
}

/* `add sticker REF`, sec 683: a pack held here -- one a message named and
 * the sweep fetched -- saved by its whole reference, its name read from the
 * pack. Receiving never saves; this is the user's deliberate keep. */
static size_t add_sticker(const fzn_node_stickers_t *st, const uint8_t *w, size_t n,
                          char *reply, size_t cap)
{
	fzn_sticker_manifest_t m;
	uint8_t raw[FZN_NODE_FILE_REF_LEN];
	fzn_node_file_ref_t ref;
	const uint8_t *data;
	size_t data_len;
	uint8_t *bytes;

	if (n != REF_HEX || !unhex(w, n, raw) || !fzn_node_file_ref_read(raw, &ref))
		return REPLY("malformed add sticker REF, the pack's reference in 144 hex\n");
	if (!(bytes = pack_of(st, &ref, &m, &data, &data_len)))
		return REPLY("error that pack is not here whole, or is no pack\n");
	pack_done(&m, bytes);
	return save_pack(st, &ref, m.name, m.name_len, reply, cap);
}

/* THE PACK'S KEY FROM ITS BYTES, sec 1278, the holder's of 2026-11-18:
 * BLAKE2b-256 over a word of this purpose and the pack's own BLAKE2b-256,
 * so the same pack put on any node is the same blob, its root the same,
 * and a friend already holding it fetches nothing. 1, or 0. */
#define PACK_KEY_WORD "fuzznet sticker pack key"

static int pack_key(const fzn_node_stickers_t *st, const uint8_t *pack, size_t len,
                    uint8_t key[FZN_BLOB_KEY_LEN])
{
	uint8_t in[sizeof(PACK_KEY_WORD) - 1u + 32u];

	if (!st->hash || !st->hash->hash
	    || st->hash->hash(st->hash->ctx, in + sizeof(PACK_KEY_WORD) - 1u, 32u, pack, len) != 1)
		return 0;
	memcpy(in, PACK_KEY_WORD, sizeof(PACK_KEY_WORD) - 1u);
	return st->hash->hash(st->hash->ctx, key, FZN_BLOB_KEY_LEN, in, sizeof(in)) == 1;
}

/* A BUILT PACK as `build` leaves it: written to `b->path` with its own key, to
 * be put. 1, or 0. */
static int pack_built(const fzn_node_stickers_t *st, const uint8_t *pack, size_t len, const char *name,
                      size_t name_len, fzn_node_sticker_built_t *b)
{
	if (name_len >= sizeof(b->name) || !pack_key(st, pack, len, b->key))
		return 0;
	memcpy(b->name, name, name_len);
	b->name[name_len] = '\0';
	b->name_len = name_len;
	return spill(b->path, pack, len);
}

/* `put sticker PATH` WHERE PATH IS A BUILT PACK, sec 1278: put under its
 * own key and kept. A pack of version 1 to 4 is refused, with the program
 * that converts one named. */
static size_t put_pack_file(const fzn_node_stickers_t *st, const uint8_t *bytes, size_t len,
                            fzn_node_sticker_built_t *b, char *reply, size_t cap)
{
	fzn_sticker_manifest_t m;
	const uint8_t *data;
	size_t data_len;

	/* CHECKED WHOLE, every sticker read. */
	if (!fzn_sticker_pack_walk(bytes, len, &m, &data, &data_len, NULL, NULL))
		return bytes[0] < FZN_STICKER_VERSION
		       ? REPLY("malformed that pack is of version %u; sticker_convert makes it %u\n",
		               (unsigned)bytes[0], FZN_STICKER_VERSION)
		       : REPLY("malformed that file is neither a spec nor a pack\n");
	if (!pack_built(st, bytes, len, m.name, m.name_len, b))
		return REPLY("error the pack would not be put\n");
	return 0;
}

/* WHAT the build of a pack HOLDS while it builds, each row one sticker's, freed
 * together. */
struct building {
	fzn_sticker_manifest_t m;
	const uint8_t *(*art)[FZN_STICKER_RENDITIONS_MAX];
	uint32_t (*art_len)[FZN_STICKER_RENDITIONS_MAX];
	const uint8_t **sound;
	uint32_t *sound_len;
	uint8_t **owned;
	size_t n_owned;
};

static void building_done(struct building *b)
{
	size_t i;

	for (i = 0; i < b->n_owned; i++)
		free(b->owned[i]);
	free(b->owned);
	free(b->art);
	free(b->art_len);
	free(b->sound);
	free(b->sound_len);
	free(b->m.entries);
	memset(b, 0, sizeof(*b));
}

size_t fzn_node_stickers_build(const fzn_node_stickers_t *st, const char *spec_path, fzn_node_sticker_built_t *built,
                               char *reply, size_t cap)
{
	struct building b;
	char dir[1024], file[1024 + FZN_STICKER_PATH_MAX + 2u], err[160];
	size_t spec_len = 0, pack_len = 0, largest = 0, i, r, k;
	uint64_t total = 0;
	uint8_t *spec, *pack = NULL;
	const char *slash, *why = NULL;
	int derive = 0;

	if (!(spec = slurp(spec_path, SPEC_MAX, &spec_len)))
		return REPLY("error the spec would not read\n");
	/* A BUILT PACK, sec 1278: its first byte its version, 1 to 5 -- a
	 * control character no spec, which is text, begins with. */
	if (spec_len && spec[0] >= 1u && spec[0] <= FZN_STICKER_VERSION) {
		size_t said = put_pack_file(st, spec, spec_len, built, reply, cap);

		free(spec);
		return said;
	}
	memset(&b, 0, sizeof(b));
	/* ROOM FOR AS MANY STICKERS AS IT NAMES, sec 702: counted with none,
	 * then read into room for them. */
	if (!fzn_sticker_spec_parse((const char *)spec, spec_len, &b.m, err, sizeof(err))
	    && FZN_STICKER_TOO_SMALL(&b.m)) {
		size_t count = b.m.count;

		b.m.entries = calloc(count, sizeof(b.m.entries[0]));
		b.m.cap = b.m.entries ? count : 0u;
		if (b.m.entries
		    && fzn_sticker_spec_parse((const char *)spec, spec_len, &b.m, err, sizeof(err)))
			err[0] = '\0';
		else if (!err[0])
			(void)snprintf(err, sizeof(err), "no memory for %zu stickers", count);
	}
	free(spec);
	if (!b.m.entries || err[0]) {
		building_done(&b);
		return REPLY("malformed the spec: %s\n", err);
	}
	k = b.m.count;
	b.art = calloc(k, sizeof(*b.art));
	b.art_len = calloc(k, sizeof(*b.art_len));
	b.sound = calloc(k, sizeof(*b.sound));
	b.sound_len = calloc(k, sizeof(*b.sound_len));
	b.owned = calloc(k * (FZN_STICKER_RENDITIONS_MAX + 1u), sizeof(*b.owned));
	if (!b.art || !b.art_len || !b.sound || !b.sound_len || !b.owned) {
		building_done(&b);
		return REPLY("error no memory for %zu stickers\n", k);
	}
	slash = strrchr(spec_path, '/');
	(void)snprintf(dir, sizeof(dir), "%.*s", (int)(slash - spec_path), spec_path);
	/* EVERY FILE THE SPEC NAMES, beside it -- its paths cannot climb out
	 * (`fzn_sticker_path_ok`) -- read, the whole bounded by a pack's. */
	for (i = 0; i < k && !why; i++) {
		fzn_sticker_entry_t *e = &b.m.entries[i];
		size_t one = 0;

		for (r = 0; r <= e->rendition_count && !why; r++) {
			const char *p = r < e->rendition_count ? e->renditions[r].path : e->audio_path;
			size_t got = 0;
			uint8_t *bytes;

			if (r == e->rendition_count && !e->audio_path_len)
				break;
			(void)snprintf(file, sizeof(file), "%s/%s", dir, p);
			if (!(bytes = slurp(file, FZN_STICKER_PACK_MAX_LEN - total, &got)) || !got) {
				free(bytes);
				why = p;
				break;
			}
			b.owned[b.n_owned++] = bytes;
			total += got;
			one += got;
			if (r < e->rendition_count) {
				b.art[i][r] = bytes;
				b.art_len[i][r] = (uint32_t)got;
			} else {
				b.sound[i] = bytes;
				b.sound_len[i] = (uint32_t)got;
			}
		}
		if (one > largest)
			largest = one;
		if (!e->id)
			derive = 1;
	}
	if (why) {
		/* SAID BEFORE IT GOES: `why` is the spec's own word, in what
		 * `building_done` frees (fuzzypickles, under ASan). */
		size_t said = REPLY("error %s would not read beside the spec\n", why);

		building_done(&b);
		return said;
	}
	/* AN ID FROM ITS ART for each sticker the spec gave none, sec 702: one
	 * sticker's files end to end in a scratch, the hash being one call.
	 * ALWAYS, since sec 859: the pack's own id is its art's too, and a pack
	 * is never built without one. */
	(void)derive;
	{
		uint8_t *one = st->hash ? malloc(largest ? largest : 1u) : NULL;
		int ok = one
		         && fzn_sticker_derive_ids(
		                 &b.m, (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])b.art,
		                 (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])b.art_len,
		                 (const uint8_t *const *)b.sound, b.sound_len, st->hash, one, largest);

		free(one);
		if (!ok) {
			building_done(&b);
			return REPLY("error the stickers' ids could not be taken from their art\n");
		}
	}
	if (fzn_sticker_pack_build(&b.m, (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])b.art,
	                           (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])b.art_len,
	                           (const uint8_t *const *)b.sound, b.sound_len, NULL, 0, &pack_len)
	    && (pack = malloc(pack_len))
	    && !fzn_sticker_pack_build(&b.m,
	                               (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])b.art,
	                               (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])b.art_len,
	                               (const uint8_t *const *)b.sound, b.sound_len, pack, pack_len,
	                               &pack_len)) {
		free(pack);
		pack = NULL;
	}
	if (!pack) {
		char reason[160];
		size_t said;

		/* WHICH STICKER, AND WHY, sec 980. */
		if (fzn_sticker_pack_why(&b.m,
		                         (const uint8_t *const(*)[FZN_STICKER_RENDITIONS_MAX])b.art,
		                         (const uint32_t(*)[FZN_STICKER_RENDITIONS_MAX])b.art_len,
		                         (const uint8_t *const *)b.sound, b.sound_len, reason,
		                         sizeof(reason))) {
			building_done(&b);
			said = (size_t)snprintf(reply, cap, "malformed the pack would not build: %s\n",
			                        reason);
			return said < cap ? said : 0u;
		}
		building_done(&b);
		return REPLY("malformed the pack would not build\n");
	}
	/* TO BE PUT UNDER ITS OWN KEY, sec 1278. */
	{
		const int ok = pack_built(st, pack, pack_len, b.m.name, b.m.name_len, built);

		free(pack);
		building_done(&b);
		return ok ? 0u : REPLY("error the pack would not be put\n");
	}
}

/* `put sticker PATH`: built, put and kept. The first two take three seconds of a
 * pack of 64 MiB, so a daemon does them apart and asks this again when they are
 * done (sec 2179); with nobody to do them, here. */
static size_t put_sticker(const fzn_node_stickers_t *st, const uint8_t *w, size_t n, char *reply, size_t cap)
{
	fzn_node_sticker_built_t b;
	fzn_node_file_ref_t ref;
	char spec_path[1024];
	size_t said;
	int ok;

	if (n >= sizeof(spec_path) || w[0] != '/')
		return REPLY("malformed the spec's path is absolute\n");
	memcpy(spec_path, w, n);
	spec_path[n] = '\0';
	memset(&b, 0, sizeof(b));
	switch (st->put_apart ? st->put_apart(st->put_ctx, spec_path, &b, &ref, reply, cap) : FZN_NODE_STICKERS_PUT_HERE) {
	case FZN_NODE_STICKERS_PUT_DONE:
		return save_pack(st, &ref, b.name, b.name_len, reply, cap);
	case FZN_NODE_STICKERS_PUT_REFUSED:
		return strlen(reply);
	case FZN_NODE_STICKERS_PUT_LATER:
		return REPLY("error the pack is being put\n");
	case FZN_NODE_STICKERS_PUT_HERE:
	default:
		break;
	}
	scratch_path(st, b.path, sizeof(b.path));
	if ((said = fzn_node_stickers_build(st, spec_path, &b, reply, cap)) != 0u)
		return said;
	ok = fzn_node_files_put_keyed(st->files, b.path, b.key, &ref) == FZN_NODE_FILES_OK;
	(void)unlink(b.path);
	return ok ? save_pack(st, &ref, b.name, b.name_len, reply, cap) : REPLY("error the pack would not be put\n");
}

/* A ROW AT ITS LONGEST: an id of 20 digits, a description of 255 bytes all
 * escaped (765, sec 1278), and the box's fourteen numbers (sec 864) --
 * under 900, so one row always fits a page of FZN_REPLY_MAX. */
#define ROW_MAX 912u
/* `ok TOTAL FROM` with two numbers of 20 digits, a newline and a NUL. */
#define SAVED_HEAD_MAX 48u

/* The saved packs' page, sec 2184: every one counted, the rows from `from`
 * on written while they fit in `room`. */
struct listing {
	const fzn_node_stickers_t *st;
	char *rows;
	size_t from, count, len, room;
	int full;
};

/* A PAGE of `rows`, `total` of them, from `from`: `ok TOTAL FROM ROW ...`
 * with as many as fit one reply -- the shape every listing here pages in
 * (`list grant`, `list device`, `list catalog`), since a local reply is
 * FZN_REPLY_MAX bytes. */
static size_t page(char (*rows)[ROW_MAX], size_t total, size_t from, char *reply, size_t cap)
{
	size_t at = (size_t)snprintf(reply, cap, "ok %zu %zu", total, from), i;

	for (i = from; i < total; i++) {
		size_t n = strlen(rows[i]);

		/* ROOM FOR THE ROW, its space and the newline. */
		if (at + 1u + n + 1u >= cap)
			break;
		reply[at++] = ' ';
		memcpy(reply + at, rows[i], n);
		at += n;
	}
	reply[at++] = '\n';
	reply[at] = '\0';
	return at;
}

/* A SETTING THAT IS A PACK SAVED for this user's estate or this host: its
 * reference and name (escaped, as stored), whether its file is whole here,
 * and whether it is the estate's. 0 for any other setting. sec 1172 for
 * the binary listing that shares it. */
static int saved_pack(const fzn_node_stickers_t *st, const fzn_setting_t *s, fzn_node_file_ref_t *ref,
                      char *name, size_t name_cap, int *held, int *estate)
{
	uint64_t held_len = 0;

	if (!s->set || s->key_len != KEY_LEN || memcmp(s->key, KEY_PREFIX, KEY_PREFIX_LEN) != 0)
		return 0;
	if (s->scope == FZN_SCOPE_ESTATE
	    && (!st->settings->estate || memcmp(s->about, st->settings->estate, FZN_PUBKEY_LEN) != 0))
		return 0;
	if (s->scope == FZN_SCOPE_HOST && (!st->host || memcmp(s->about, st->host, FZN_PUBKEY_LEN) != 0))
		return 0;
	if (s->scope != FZN_SCOPE_ESTATE && s->scope != FZN_SCOPE_HOST)
		return 0;
	if (!read_value(s->value, s->value_len, ref, name, name_cap))
		return 0;
	*held = fzn_node_files_held(st->files, ref->root, &held_len) == FZN_NODE_FILES_OK;
	*estate = s->scope == FZN_SCOPE_ESTATE;
	return 1;
}

static void list_one(void *ctx, const fzn_setting_t *s, fzn_setting_rank_t rank)
{
	struct listing *l = ctx;
	fzn_node_file_ref_t ref;
	char name[FZN_SETTING_VALUE_MAX], root_hex[2u * FZN_BLOB_HASH_LEN + 1u], row[ROW_MAX];
	int held, estate, k;

	(void)rank;
	if (!saved_pack(l->st, s, &ref, name, sizeof(name), &held, &estate))
		return;
	hex_of(ref.root, FZN_BLOB_HASH_LEN, root_hex);
	k = snprintf(row, sizeof(row), " %s,%llu,%s,%d,%s", root_hex, (unsigned long long)ref.length, name, held,
	             estate ? "estate" : "host");
	if (k <= 0 || (size_t)k >= sizeof(row) || l->count++ < l->from || l->full)
		return;
	if ((size_t)k > l->room - l->len) {
		l->full = 1;
		return;
	}
	memcpy(l->rows + l->len, row, (size_t)k);
	l->len += (size_t)k;
}

struct packs_walk {
	const fzn_node_stickers_t *st;
	void (*each)(void *ctx, const fzn_node_sticker_pack_t *pack);
	void *ctx;
};

static void pack_one(void *ctx, const fzn_setting_t *s, fzn_setting_rank_t rank)
{
	struct packs_walk *w = ctx;
	fzn_node_file_ref_t ref;
	char name[FZN_SETTING_VALUE_MAX];
	fzn_node_sticker_pack_t p;
	size_t raw_len = 0;
	int held, estate;

	(void)rank;
	if (!saved_pack(w->st, s, &ref, name, sizeof(name), &held, &estate))
		return;
	memset(&p, 0, sizeof(p));
	/* RAW, the stored name being its escaped form. */
	if (!fzn_unescape((const uint8_t *)name, strlen(name), (uint8_t *)p.name, sizeof(p.name) - 1u, &raw_len))
		return;
	p.name_len = raw_len;
	p.root = ref.root;
	p.length = ref.length;
	p.held = held;
	p.estate = estate;
	w->each(w->ctx, &p);
}

int fzn_node_stickers_each(const fzn_node_stickers_t *st,
                           void (*each)(void *ctx, const fzn_node_sticker_pack_t *pack), void *ctx)
{
	struct packs_walk w = { st, each, ctx };

	if (!st || !st->settings || !each)
		return 0;
	return fzn_node_settings_each(st->settings, pack_one, &w) == FZN_NODE_SETTINGS_OK;
}

static size_t list_saved(const fzn_node_stickers_t *st, size_t from, char *reply, size_t cap)
{
	char rows[FZN_REPLY_MAX];
	struct listing l;

	memset(&l, 0, sizeof(l));
	l.st = st;
	l.rows = rows;
	l.from = from;
	l.room = cap <= SAVED_HEAD_MAX ? 0u : cap - SAVED_HEAD_MAX < sizeof(rows) ? cap - SAVED_HEAD_MAX : sizeof(rows);
	if (fzn_node_settings_each(st->settings, list_one, &l) != FZN_NODE_SETTINGS_OK)
		return REPLY("error the settings would not list\n");
	return REPLY("ok %zu %zu%.*s\n", l.count, from, (int)l.len, rows);
}

/* One page of a pack's stickers as it is written: from `from`, `at` bytes of
 * `reply`'s `cap`. */
struct pack_page {
	size_t from, at, cap;
	char *reply;
};

static int pack_row(void *ctx, size_t i, const fzn_sticker_entry_t *e)
{
	struct pack_page *p = ctx;
	const fzn_sticker_rendition_t *mr = fzn_sticker_pick(e, FZN_STICKER_MAIN);
	char desc[3u * FZN_STICKER_DESC_MAX + 1u], row[ROW_MAX];
	size_t d = 0, n;

	if (i < p->from)
		return 1;
	(void)fzn_escape((const uint8_t *)e->description, e->description_len, desc, sizeof(desc) - 1u, &d);
	desc[d] = '\0';
	/* ITS BOX'S LIMIT LAST, sec 841, 0 for none: after the
	 * description, which is escaped, so a reader of four fields
	 * still reads its four. THEN THE BOX ITSELF, sec 864, appended
	 * so a reader of five still reads five: X Y W H in the main
	 * rendition's pixels, the fill and ink as the spec writes them,
	 * the turn, and the main rendition's size the box is measured
	 * against -- what a client needs to paint the sender's words
	 * onto the art. */
	(void)snprintf(row, sizeof(row), "%llu,%u,%u,%s,%u,%u,%u,%u,%u,%08lX,%08lX,%u,%u,%u",
	               (unsigned long long)e->id, (unsigned)e->type, (unsigned)e->flags, desc,
	               (unsigned)e->text_limit, (unsigned)e->text_x, (unsigned)e->text_y, (unsigned)e->text_w,
	               (unsigned)e->text_h, (unsigned long)e->text_fill, (unsigned long)e->text_ink,
	               (unsigned)e->text_turn, mr ? (unsigned)mr->width : 0u, mr ? (unsigned)mr->height : 0u);
	n = strlen(row);
	/* ROOM FOR THE ROW, its space and the newline, as `page` leaves it. */
	if (p->at + 1u + n + 1u >= p->cap)
		return 0;
	p->reply[p->at++] = ' ';
	memcpy(p->reply + p->at, row, n);
	p->at += n;
	return 1;
}

/* A ROW A STICKER, as many as it holds (sec 702), from `from` on those that
 * fit the reply. */
static size_t list_pack(const fzn_node_stickers_t *st, const fzn_node_file_ref_t *ref,
                        size_t from, char *reply, size_t cap)
{
	struct pack_page p = { from, 0, cap, reply };
	fzn_sticker_manifest_t m;
	const uint8_t *data;
	size_t data_len;
	uint8_t *bytes = pack_of(st, ref, &m, &data, &data_len);

	if (!bytes)
		return REPLY("error that pack is not here whole, or is no pack\n");
	p.at = REPLY("ok %zu %zu", m.count, from);
	(void)fzn_sticker_pack_walk(bytes, (size_t)ref->length, &m, &data, &data_len, pack_row, &p);
	pack_done(&m, bytes);
	reply[p.at++] = '\n';
	reply[p.at] = '\0';
	return p.at;
}

/* ---- the search while typing, sec 1272 --------------------------------- */

/* EACH KEPT PACK'S WORDS, held here by the pack's root: a pack does not
 * change under one, and reading every pack's file at every key a person
 * presses would export megabytes of art to read a few hundred phrases. A
 * pack no longer kept is let go at the next search. */
typedef struct said_sticker {
	uint64_t id;
	char *words;          /* the description, then each phrase, end to end */
	size_t desc_len;
	size_t count;         /* phrases */
	const char **phrases; /* into `words` */
	size_t *lens;
} said_sticker_t;

typedef struct said_pack {
	uint8_t root[FZN_BLOB_HASH_LEN];
	said_sticker_t *stickers;
	size_t count;
	int kept;
} said_pack_t;

static said_pack_t *said;
static size_t said_n, said_cap;

static void said_free(said_pack_t *p)
{
	size_t i;

	for (i = 0; i < p->count; i++) {
		free(p->stickers[i].words);
		free(p->stickers[i].phrases);
		free(p->stickers[i].lens);
	}
	free(p->stickers);
	memset(p, 0, sizeof(*p));
}

/* One sticker's words kept, into the pack `ctx`: `count` is how many are, so
 * that a pack given up part way frees those. */
static int said_sticker(void *ctx, size_t i, const fzn_sticker_entry_t *e)
{
	said_pack_t *out = ctx;
	said_sticker_t *w = &out->stickers[i];
	size_t total = e->description_len, at, k;

	for (k = 0; k < e->keyword_count; k++)
		total += e->keyword_lens[k];
	out->count = i + 1u;
	w->id = e->id;
	w->words = malloc(total ? total : 1u);
	w->phrases = calloc(e->keyword_count ? e->keyword_count : 1u, sizeof(*w->phrases));
	w->lens = calloc(e->keyword_count ? e->keyword_count : 1u, sizeof(*w->lens));
	if (!w->words || !w->phrases || !w->lens)
		return 0;
	memcpy(w->words, e->description, e->description_len);
	w->desc_len = e->description_len;
	at = e->description_len;
	for (k = 0; k < e->keyword_count; k++) {
		memcpy(w->words + at, e->keywords[k], e->keyword_lens[k]);
		w->phrases[k] = w->words + at;
		w->lens[k] = e->keyword_lens[k];
		at += e->keyword_lens[k];
	}
	w->count = e->keyword_count;
	return 1;
}

/* A PACK'S WORDS, read once from its file. 0 where it would not read. */
static int said_read(const fzn_node_stickers_t *st, const uint8_t root[FZN_BLOB_HASH_LEN], said_pack_t *out)
{
	fzn_node_file_ref_t ref;
	fzn_sticker_manifest_t m;
	const uint8_t *data;
	size_t data_len;
	uint8_t *bytes;
	int whole;

	memset(out, 0, sizeof(*out));
	memcpy(out->root, root, FZN_BLOB_HASH_LEN);
	if (!fzn_node_stickers_saved(st, root, &ref) || !(bytes = pack_of(st, &ref, &m, &data, &data_len)))
		return 0;
	if (!(out->stickers = calloc(m.count, sizeof(*out->stickers)))) {
		pack_done(&m, bytes);
		return 0;
	}
	/* WHOLE OR NOT AT ALL: with no memory for the last sticker's words, what
	 * was kept of the others is let go, and the next search reads it anew. */
	whole = fzn_sticker_pack_walk(bytes, (size_t)ref.length, &m, &data, &data_len, said_sticker, out)
	        && out->count == m.count && out->stickers[m.count - 1u].words
	        && out->stickers[m.count - 1u].phrases && out->stickers[m.count - 1u].lens;
	pack_done(&m, bytes);
	if (!whole)
		said_free(out);
	return whole;
}

struct said_walk {
	const fzn_node_stickers_t *st;
	int failed;
};

/* EACH KEPT PACK HELD WHOLE HERE, its words read where they are not yet. */
static void said_one(void *ctx, const fzn_node_sticker_pack_t *pack)
{
	struct said_walk *w = ctx;
	size_t i;

	if (!pack->held)
		return;
	for (i = 0; i < said_n; i++)
		if (!memcmp(said[i].root, pack->root, FZN_BLOB_HASH_LEN)) {
			said[i].kept = 1;
			return;
		}
	if (said_n == said_cap) {
		size_t room = said_cap ? 2u * said_cap : 8u;
		said_pack_t *grown = realloc(said, room * sizeof(*grown));

		if (!grown) {
			w->failed = 1;
			return;
		}
		said = grown;
		said_cap = room;
	}
	/* A PACK THAT WILL NOT READ is passed over, not the search refused. */
	if (said_read(w->st, pack->root, &said[said_n])) {
		said[said_n].kept = 1;
		said_n++;
	}
}

#define MATCH_SHOWN 20u

typedef struct match_hit {
	unsigned score;
	size_t pack, sticker;
} match_hit_t;

int fzn_node_stickers_match(const fzn_node_stickers_t *st, const char *typed, size_t typed_len,
                            void (*each)(void *ctx, const fzn_node_sticker_match_t *hit), void *ctx)
{
	return fzn_node_stickers_answer(st, NULL, 0, typed, typed_len, each, ctx);
}

int fzn_node_stickers_answer(const fzn_node_stickers_t *st, const char *context, size_t context_len,
                             const char *typed, size_t typed_len,
                             void (*each)(void *ctx, const fzn_node_sticker_match_t *hit), void *ctx)
{
	struct said_walk w = { st, 0 };
	match_hit_t hits[MATCH_SHOWN];
	size_t n = 0, i, j, k;

	if (!st || !st->settings || !st->files || (typed_len && !typed) || (context_len && !context) || !each)
		return 0;
	for (i = 0; i < said_n; i++)
		said[i].kept = 0;
	if (!fzn_node_stickers_each(st, said_one, &w) || w.failed)
		return 0;
	/* WHAT IS NO LONGER KEPT, let go. */
	for (i = 0, j = 0; i < said_n; i++) {
		if (said[i].kept)
			said[j++] = said[i];
		else
			said_free(&said[i]);
	}
	said_n = j;
	for (i = 0; i < said_n; i++)
		for (j = 0; j < said[i].count; j++) {
			const said_sticker_t *s = &said[i].stickers[j];
			/* WHAT IS TYPED COUNTS TWICE what is answered (sec 1321): the
			 * line being written says more than the line it answers. With
			 * nothing answered it counts once, so `match` scores as it
			 * always has, on the one search's scale (sec 1287). */
			const unsigned score =
			        (typed_len ? (context_len ? 2u : 1u)
			                             * fzn_sticker_match(typed, typed_len, s->phrases, s->lens, s->count,
			                                                 s->words, s->desc_len)
			                   : 0u)
			        + (context_len ? fzn_sticker_match(context, context_len, s->phrases, s->lens, s->count,
			                                           s->words, s->desc_len)
			                       : 0u);

			if (!score || (n == MATCH_SHOWN && score <= hits[n - 1u].score))
				continue;
			/* IN ORDER, the best first, the first held kept on a tie. */
			k = n < MATCH_SHOWN ? n++ : n - 1u;
			for (; k > 0 && hits[k - 1u].score < score; k--)
				hits[k] = hits[k - 1u];
			hits[k].score = score;
			hits[k].pack = i;
			hits[k].sticker = j;
		}
	for (i = 0; i < n; i++) {
		const said_sticker_t *s = &said[hits[i].pack].stickers[hits[i].sticker];
		fzn_node_sticker_match_t hit;

		hit.root = said[hits[i].pack].root;
		hit.id = s->id;
		hit.score = hits[i].score;
		hit.description = s->words;
		hit.description_len = s->desc_len;
		each(ctx, &hit);
	}
	return 1;
}

struct match_rows {
	char (*rows)[ROW_MAX];
	size_t n;
};

static void match_row(void *ctx, const fzn_node_sticker_match_t *hit)
{
	struct match_rows *r = ctx;
	char desc[3u * FZN_STICKER_DESC_MAX + 1u];
	size_t d = 0, at = 2u * FZN_BLOB_HASH_LEN, i;

	(void)fzn_escape((const uint8_t *)hit->description, hit->description_len, desc, sizeof(desc) - 1u, &d);
	desc[d] = '\0';
	for (i = 0; i < FZN_BLOB_HASH_LEN; i++)
		fzn_hex_byte(hit->root[i], r->rows[r->n] + 2u * i);
	(void)snprintf(r->rows[r->n] + at, ROW_MAX - at, ",%llu,%u,%s", (unsigned long long)hit->id, hit->score, desc);
	r->n++;
}

/* `list sticker match TEXT`, sec 1272: the stickers of every kept pack
 * held here that fit the line being typed, the best first, at most 20:
 * `ok COUNT 0 ROOT,ID,SCORE,DESCRIPTION ...`, TEXT the rest of the line. */
static size_t list_match(const fzn_node_stickers_t *st, const uint8_t *text, size_t text_len, char *reply,
                         size_t cap)
{
	static char rows[MATCH_SHOWN][ROW_MAX];
	struct match_rows r = { rows, 0 };

	if (!fzn_node_stickers_match(st, (const char *)text, text_len, match_row, &r))
		return REPLY("error the kept packs would not list\n");
	return page(rows, r.n, 0, reply, cap);
}

/* `list sticker recent`, sec 1317: `ok COUNT 0 ROOT,ID,DESC ...`, the
 * stickers this user sent lately as `recent` finds them. */
static size_t list_recent(const fzn_node_stickers_t *st, char *reply, size_t cap)
{
	static char rows[FZN_NODE_STICKERS_RECENT_MAX][ROW_MAX];
	static fzn_sticker_ref_t sent[FZN_NODE_STICKERS_RECENT_MAX];
	size_t n, i;

	if (!st->recent)
		return REPLY("error this node keeps no lines to find them in\n");
	n = st->recent(st->recent_ctx, sent, FZN_NODE_STICKERS_RECENT_MAX);
	for (i = 0; i < n; i++) {
		char desc[3u * FZN_STICKER_DESC_MAX + 1u];
		size_t d = 0, at = 2u * FZN_STICKER_ROOT_LEN, b;

		(void)fzn_escape((const uint8_t *)sent[i].description, sent[i].description_len, desc, sizeof(desc) - 1u, &d);
		desc[d] = '\0';
		for (b = 0; b < FZN_STICKER_ROOT_LEN; b++)
			fzn_hex_byte(sent[i].root[b], rows[i] + 2u * b);
		(void)snprintf(rows[i] + at, ROW_MAX - at, ",%llu,%s", (unsigned long long)sent[i].id, desc);
	}
	return page(rows, n, 0, reply, cap);
}

/* `list sticker answer CONTEXT [TEXT]`, sec 1321: as `match`, with the
 * line being answered as CONTEXT, escaped, one word. */
static size_t list_answer(const fzn_node_stickers_t *st, const uint8_t *at, size_t left, char *reply, size_t cap)
{
	static char rows[MATCH_SHOWN][ROW_MAX];
	static char context[FZN_STICKER_REF_SENT_MAX + 1u];
	struct match_rows r = { rows, 0 };
	const uint8_t *w;
	size_t n, context_len = 0;

	if (!next_word(&at, &left, &w, &n)
	    || !fzn_unescape(w, n, (uint8_t *)context, sizeof(context) - 1u, &context_len))
		return REPLY("malformed list sticker answer CONTEXT [TEXT], CONTEXT escaped\n");
	if (!fzn_node_stickers_answer(st, context, context_len, (const char *)at, left, match_row, &r))
		return REPLY("error the kept packs would not list\n");
	return page(rows, r.n, 0, reply, cap);
}

/* A WORD AS A PAGE'S START, at most ten digits: 1, or 0. */
static int from_of(const uint8_t *w, size_t n, size_t *from)
{
	size_t i;

	if (!n || n > 10u)
		return 0;
	*from = 0;
	for (i = 0; i < n; i++) {
		if (w[i] < '0' || w[i] > '9')
			return 0;
		*from = *from * 10u + (size_t)(w[i] - '0');
	}
	return 1;
}

/* The sticker looked for, and where it is copied. */
struct wanted {
	uint64_t id;
	fzn_sticker_entry_t *into;
	int found;
};

static int entry_is(void *ctx, size_t i, const fzn_sticker_entry_t *e)
{
	struct wanted *w = ctx;

	(void)i;
	if (e->id != w->id)
		return 1;
	*w->into = *e;
	w->found = 1;
	return 0;
}

/* THE STICKER OF `id` in the pack `bytes`, in room `pack_done` frees with the
 * rest of `m`; NULL where it has none, or there is no memory for one. */
static const fzn_sticker_entry_t *entry_of(fzn_sticker_manifest_t *m, const uint8_t *bytes, size_t len, uint64_t id)
{
	struct wanted w = { id, NULL, 0 };
	fzn_sticker_manifest_t head;
	const uint8_t *data;
	size_t data_len;

	if (!(w.into = m->entries = calloc(1u, sizeof(*m->entries))))
		return NULL;
	m->cap = 1u;
	(void)fzn_sticker_pack_walk(bytes, len, &head, &data, &data_len, entry_is, &w);
	return w.found ? w.into : NULL;
}

/* A STICKER'S ID, 64 bits since sec 702, as a reference spells it: no
 * leading zero, never 0, overflow refused. */
static int id_of(const uint8_t *w, size_t n, uint64_t *id)
{
	size_t i;

	if (!n || n > 20u || w[0] == '0')
		return 0;
	*id = 0;
	for (i = 0; i < n; i++) {
		unsigned d;

		if (w[i] < '0' || w[i] > '9')
			return 0;
		d = (unsigned)(w[i] - '0');
		if (*id > (UINT64_MAX - d) / 10u)
			return 0;
		*id = *id * 10u + d;
	}
	return 1;
}

static size_t get_sticker(const fzn_node_stickers_t *st, const fzn_node_file_ref_t *ref,
                          const uint8_t **at, size_t *left, char *reply, size_t cap)
{
	static const char *const ROLES[] = { "thumb", "inline", "main", "popup" };
	fzn_sticker_manifest_t m;
	const fzn_sticker_entry_t *e;
	const fzn_sticker_rendition_t *x;
	const uint8_t *w, *data;
	size_t n, data_len, i;
	uint64_t id;
	uint8_t *bytes;

	/* THE PACK'S OWN ID, `get sticker PACK`, sec 859: decimal, from its
	 * art; 0 for a pack built before version 3. */
	if (!*left) {
		if (!(bytes = pack_of(st, ref, &m, &data, &data_len)))
			return REPLY("error that pack is not here whole, or is no pack\n");
		id = m.id;
		pack_done(&m, bytes);
		return REPLY("ok %llu\n", (unsigned long long)id);
	}
	if (!next_word(at, left, &w, &n) || !id_of(w, n, &id))
		return REPLY("malformed get sticker PACK [ID [ROLE PATH]]\n");
	if (!(bytes = pack_of(st, ref, &m, &data, &data_len)))
		return REPLY("error that pack is not here whole, or is no pack\n");
	if (!(e = entry_of(&m, bytes, (size_t)ref->length, id))) {
		pack_done(&m, bytes);
		return REPLY("error that pack has no sticker %llu\n", (unsigned long long)id);
	}
	/* THE REFERENCE, what a message carries -- with the sender's words,
	 * `text WORDS`, for a sticker that takes them (sec 830), WORDS one word
	 * escaped as a message's text is. */
	{
		const uint8_t *word = NULL;
		size_t word_len = 0;
		int more = next_word(at, left, &w, &n);

		if (more && n == 4u && memcmp(w, "text", 4u) == 0) {
			const uint8_t *extra;
			size_t extra_len;

			if (!next_word(at, left, &word, &word_len)
			    || next_word(at, left, &extra, &extra_len)) {
				pack_done(&m, bytes);
				return REPLY("malformed get sticker PACK ID text WORDS\n");
			}
			more = 0;
		}
		if (!more) {
			fzn_sticker_ref_t sr;
			char text[FZN_STICKER_REF_MAX + 1u];
			size_t len = 0;

			memset(&sr, 0, sizeof(sr));
			if (word) {
				if (!e->text_limit) {
					pack_done(&m, bytes);
					return REPLY("error that sticker takes no words\n");
				}
				if (!fzn_unescape(word, word_len, (uint8_t *)sr.text, FZN_STICKER_TEXT_MAX,
				                  &sr.text_len)) {
					pack_done(&m, bytes);
					return REPLY("malformed words past %u bytes, or a bad escape\n",
					             (unsigned)FZN_STICKER_TEXT_MAX);
				}
				/* NO MORE THAN THE BOX HOLDS, in characters, as fzpd's
				 * sender refused (sec 841): a receiver handed more has
				 * nowhere to put it. */
				if (characters(sr.text, sr.text_len) > e->text_limit) {
					unsigned limit = e->text_limit;

					pack_done(&m, bytes);
					return REPLY("malformed more than the sticker holds: %u characters at "
					             "most\n",
					             limit);
				}
			}
			memcpy(sr.root, ref->root, FZN_BLOB_HASH_LEN);
			memcpy(sr.key, ref->key, FZN_STICKER_KEY_LEN);
			sr.length = ref->length;
			sr.id = e->id;
			memcpy(sr.description, e->description, e->description_len);
			sr.description_len = e->description_len;
			pack_done(&m, bytes);
			if (!fzn_sticker_ref_format(&sr, text, sizeof(text), &len))
				return REPLY(word ? "malformed words that are not text, or a reference past "
				                    "a message\n"
				                  : "error the reference would not write\n");
			return REPLY("ok %s\n", text);
		}
	}
	/* ITS SOUND, written out for a client to play (sec 1301): the bytes the
	 * pack carries, as a rendition's are. */
	if (n == 5u && memcmp(w, "sound", 5u) == 0) {
		const uint8_t *p;
		size_t p_len;
		char path[1024];
		unsigned long long sound_len;

		if (!next_word(at, left, &p, &p_len) || *left || p_len >= sizeof(path) || p[0] != '/') {
			pack_done(&m, bytes);
			return REPLY("malformed get sticker PACK ID sound PATH, PATH absolute\n");
		}
		if (!e->audio_len) {
			pack_done(&m, bytes);
			return REPLY("error that sticker has no sound\n");
		}
		memcpy(path, p, p_len);
		path[p_len] = '\0';
		sound_len = e->audio_len;
		if (part_apart(st, e->audio_len)) {
			pack_done(&m, bytes);
			return REPLY("error the sound is being written\n");
		}
		if (!pack_part(st, ref, bytes, data, e->audio_offset, e->audio_len)) {
			pack_done(&m, bytes);
			return REPLY("error the sound would not read\n");
		}
		if (!spill(path, data + e->audio_offset, e->audio_len)) {
			pack_done(&m, bytes);
			return REPLY("error the sound would not write: %s\n",
			             errno == EEXIST ? "the path exists" : "the path is not writable");
		}
		pack_done(&m, bytes);
		return REPLY("ok %llu\n", sound_len);
	}
	/* A RENDITION, written out for a client to draw. */
	for (i = 0; i < 4u && !(n == strlen(ROLES[i]) && memcmp(w, ROLES[i], n) == 0); i++)
		;
	{
		const uint8_t *p;
		size_t p_len;
		char path[1024];

		if (i == 4u || !next_word(at, left, &p, &p_len) || *left || p_len >= sizeof(path)
		    || p[0] != '/') {
			pack_done(&m, bytes);
			return REPLY("malformed get sticker PACK ID ROLE PATH, ROLE thumb, inline, main "
			             "or popup, PATH absolute\n");
		}
		memcpy(path, p, p_len);
		path[p_len] = '\0';
		x = fzn_sticker_pick(e, (fzn_sticker_role_t)(i + 1u));
		if (x && part_apart(st, x->len)) {
			pack_done(&m, bytes);
			return REPLY("error the rendition is being written\n");
		}
		if (x && !pack_part(st, ref, bytes, data, x->offset, x->len)) {
			pack_done(&m, bytes);
			return REPLY("error the rendition would not read\n");
		}
		if (!x || !spill(path, data + x->offset, x->len)) {
			pack_done(&m, bytes);
			return REPLY("error the rendition would not write: %s\n",
			             errno == EEXIST ? "the path exists" : "the path is not writable");
		}
		{
			/* READ BEFORE THE ROOM IT IS IN GOES. */
			unsigned format = x->format, width = x->width, height = x->height;

			pack_done(&m, bytes);
			return REPLY("ok %u %u %u\n", format, width, height);
		}
	}
}

static size_t remove_sticker(const fzn_node_stickers_t *st, const uint8_t *w, size_t n,
                             char *reply, size_t cap)
{
	uint8_t root[FZN_BLOB_HASH_LEN], key[KEY_LEN], value[FZN_SETTING_VALUE_MAX];
	fzn_setting_rank_t rank;
	size_t len = 0;
	int any = 0;

	if (n != 2u * FZN_BLOB_HASH_LEN || !unhex(w, n, root))
		return REPLY("malformed remove sticker ROOT\n");
	cell_key(root, key);
	/* EACH CELL THAT HOLDS IT, cleared: the estate's, and this host's. */
	if (st->settings->estate
	    && fzn_node_settings_get(st->settings, FZN_SCOPE_ESTATE, st->settings->estate, key,
	                             sizeof(key), value, &len, &rank)) {
		if (fzn_node_settings_write(st->settings, FZN_SCOPE_ESTATE, st->settings->estate, key,
		                            sizeof(key), 0, NULL, 0u) != FZN_NODE_SETTINGS_OK)
			return REPLY("error this host may not change the estate's stickers\n");
		any = 1;
	}
	if (st->host
	    && fzn_node_settings_get(st->settings, FZN_SCOPE_HOST, st->host, key, sizeof(key), value,
	                             &len, &rank)) {
		if (fzn_node_settings_write(st->settings, FZN_SCOPE_HOST, st->host, key, sizeof(key), 0,
		                            NULL, 0u) != FZN_NODE_SETTINGS_OK)
			return REPLY("error the pack would not be forgotten\n");
		any = 1;
	}
	return any ? REPLY("ok\n") : REPLY("error no such pack is saved\n");
}

size_t fzn_node_stickers_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                               char *reply, size_t cap)
{
	const fzn_node_stickers_t *st = ctx;
	const uint8_t *at = request->arg, *subject, *w;
	size_t left = request->arg_len, subject_len, n;
	fzn_node_file_ref_t ref;

	if (!at || !next_word(&at, &left, &subject, &subject_len) || subject_len != 7u
	    || memcmp(subject, "sticker", 7u) != 0)
		return 0;
	if (request->parsed != FZN_VERB_PUT && request->parsed != FZN_VERB_LIST
	    && request->parsed != FZN_VERB_GET && request->parsed != FZN_VERB_REMOVE
	    && request->parsed != FZN_VERB_ADD)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return REPLY("denied stickers are this node's own user's\n");
	if (!st || !st->files || !st->settings)
		return REPLY("error this node keeps no stickers\n");
	/* `list sticker [FROM]` and `list sticker PACK [FROM]`: a FROM is at
	 * most ten digits, a PACK 64 or 144 hex. */
	if (request->parsed == FZN_VERB_LIST) {
		size_t from = 0;

		if (!next_word(&at, &left, &w, &n))
			return list_saved(st, 0, reply, cap);
		if (n == 6u && !memcmp(w, "recent", 6u))
			return left ? REPLY("malformed list sticker recent\n") : list_recent(st, reply, cap);
		if (n == 6u && !memcmp(w, "answer", 6u))
			return list_answer(st, at, left, reply, cap);
		if (n == 5u && !memcmp(w, "match", 5u))
			return left ? list_match(st, at, left, reply, cap) : REPLY("malformed list sticker match TEXT\n");
		if (n <= 10u)
			return !left && from_of(w, n, &from) ? list_saved(st, from, reply, cap)
			                                     : REPLY("malformed list sticker [PACK] [FROM]\n");
		if (!pack_named(st, w, n, &ref))
			return REPLY("error no such pack\n");
		if (next_word(&at, &left, &w, &n) && (left || !from_of(w, n, &from)))
			return REPLY("malformed list sticker [PACK] [FROM]\n");
		return list_pack(st, &ref, from, reply, cap);
	}
	if (!next_word(&at, &left, &w, &n))
		return REPLY("malformed %s sticker ...\n", request->parsed == FZN_VERB_PUT   ? "put"
		                                           : request->parsed == FZN_VERB_GET ? "get"
		                                           : request->parsed == FZN_VERB_ADD ? "add"
		                                                                              : "remove");
	if (request->parsed == FZN_VERB_PUT)
		return left ? REPLY("malformed put sticker SPEC\n") : put_sticker(st, w, n, reply, cap);
	if (request->parsed == FZN_VERB_ADD)
		return left ? REPLY("malformed add sticker REF\n") : add_sticker(st, w, n, reply, cap);
	if (request->parsed == FZN_VERB_REMOVE)
		return left ? REPLY("malformed remove sticker ROOT\n")
		            : remove_sticker(st, w, n, reply, cap);
	if (!pack_named(st, w, n, &ref))
		return REPLY("error no such pack\n");
	return get_sticker(st, &ref, &at, &left, reply, cap);
}

struct items_walk {
	void (*each)(void *ctx, const struct fzn_sticker_entry *e, unsigned main_w, unsigned main_h);
	void *ctx;
};

static int item_of(void *ctx, size_t i, const fzn_sticker_entry_t *e)
{
	const struct items_walk *w = ctx;
	const fzn_sticker_rendition_t *mr = fzn_sticker_pick(e, FZN_STICKER_MAIN);

	(void)i;
	w->each(w->ctx, e, mr ? (unsigned)mr->width : 0u, mr ? (unsigned)mr->height : 0u);
	return 1;
}

int fzn_node_stickers_items(const fzn_node_stickers_t *st, const uint8_t root[FZN_BLOB_HASH_LEN],
                            void (*each)(void *ctx, const struct fzn_sticker_entry *e, unsigned main_w,
                                         unsigned main_h),
                            void *ctx)
{
	fzn_node_file_ref_t ref;
	struct items_walk w = { each, ctx };
	fzn_sticker_manifest_t m;
	const uint8_t *data;
	size_t data_len;
	uint8_t *bytes;

	if (!st || !root || !each || !st->files || !st->settings || !fzn_node_stickers_saved(st, root, &ref))
		return 0;
	if (!(bytes = pack_of(st, &ref, &m, &data, &data_len)))
		return -1;
	(void)fzn_sticker_pack_walk(bytes, (size_t)ref.length, &m, &data, &data_len, item_of, &w);
	pack_done(&m, bytes);
	return 1;
}

/* ---- the one search, sec 1287 ---------------------------------------- */

struct sticker_walk {
	fzn_search_emit_t emit;
	void *emit_ctx;
	const fzn_search_query_t *q;
};

static void sticker_one(void *ctx, const fzn_node_sticker_match_t *m)
{
	struct sticker_walk *w = ctx;
	fzn_search_hit_t h;

	memset(&h, 0, sizeof(h));
	memcpy(h.store, "stickers", 9u);
	memcpy(h.key, m->root, 32u);
	fzn_put_be64(h.key + 32u, m->id);
	h.key_len = 40u;
	h.score = m->score;
	fzn_search_snippet(w->q, m->description, m->description_len, &h);
	/* ITS PACK, a facet a filter can select by (sec 1319). */
	{
		char pack[64];
		size_t b;

		for (b = 0; b < 32u; b++)
			fzn_hex_byte(m->root[b], pack + 2u * b);
		(void)fzn_search_facet_add(&h, "pack", pack, sizeof(pack));
	}
	(void)w->emit(w->emit_ctx, &h);
}

/* THE KEPT PACKS' STICKERS, by the matcher a line being typed is matched
 * by (sec 1272): its phrases and description. The words asked, rejoined. */
int fzn_node_stickers_search(void *ctx, const fzn_search_query_t *q, const uint8_t *asker, fzn_search_emit_t emit,
                             void *emit_ctx)
{
	char typed[FZN_SEARCH_WORDS_BYTES + FZN_SEARCH_WORDS_MAX];
	struct sticker_walk w = { emit, emit_ctx, q };
	size_t n = 0, i;

	/* THIS USER'S KEPT PACKS ARE ITS OWN: whether a contact may search them
	 * is the sticker store's question, the holder's (sec 0). Nor are they in
	 * any conversation (sec 1400). */
	if (asker || q->within)
		return 1;
	for (i = 0; i < q->words.n && n + q->words.len[i] + 1u < sizeof(typed); i++) {
		if (n)
			typed[n++] = ' ';
		memcpy(typed + n, q->words.buf + q->words.at[i], q->words.len[i]);
		n += q->words.len[i];
	}
	return fzn_node_stickers_match(ctx, typed, n, sticker_one, &w);
}
