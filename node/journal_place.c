/* See journal_place.h. */

#define _POSIX_C_SOURCE 200809L

#include "journal_place.h"

#include "../wire/generated/journal_place_record.h"
#include "../wire/generated/journal_place_record_build.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FILE_VERSION 1u
#define FILE_HEAD_LEN 5u
#define ROW_LEN FZN_JOURNAL_PLACE_RECORD_FZN_JOURNAL_PLACE_ROW_SIZE_FIXED
#define BREAK_LEN FZN_JOURNAL_PLACE_RECORD_FZN_JOURNAL_PLACE_BREAK_SIZE_FIXED
#define BREAKS_HEAD_LEN 4u
#define HASH_LEN 32u

static int order_of(const uint8_t *key, uint32_t stream, const fzn_journal_place_t *b)
{
	const int c = memcmp(key, b->key, FZN_PUBKEY_LEN);

	return c ? c : (stream > b->stream) - (stream < b->stream);
}

static int by_stream(const void *a, const void *b)
{
	const fzn_journal_place_t *x = a;

	return order_of(x->key, x->stream, b);
}

void fzn_journal_places_sort(fzn_journal_place_t *rows, size_t n)
{
	if (rows && n > 1u)
		qsort(rows, n, sizeof(*rows), by_stream);
}

fzn_journal_place_t *fzn_journal_place_of(const fzn_journal_places_t *p, const uint8_t key[FZN_PUBKEY_LEN],
                                          uint32_t stream)
{
	size_t low = 0, high = p && key ? p->n : 0u;

	while (low < high) {
		const size_t mid = low + (high - low) / 2u;
		const int c = order_of(key, stream, &p->rows[mid]);

		if (c == 0)
			return &p->rows[mid];
		if (c < 0)
			high = mid;
		else
			low = mid + 1u;
	}
	return NULL;
}

fzn_journal_place_t *fzn_journal_place_add(fzn_journal_places_t *p, const uint8_t key[FZN_PUBKEY_LEN],
                                           uint32_t stream)
{
	fzn_journal_place_t *r = fzn_journal_place_of(p, key, stream);
	size_t low = 0, high = p ? p->n : 0u;

	if (r || !p || !key)
		return r;
	if (p->n >= p->room) {
		const size_t room = p->n < 16u ? 32u : 2u * p->n;

		if (!(r = realloc(p->rows, room * sizeof(*r))))
			return NULL;
		p->rows = r;
		p->room = room;
	}
	while (low < high) {
		const size_t mid = low + (high - low) / 2u;

		if (order_of(key, stream, &p->rows[mid]) < 0)
			high = mid;
		else
			low = mid + 1u;
	}
	r = p->rows + low;
	memmove(r + 1, r, (p->n - low) * sizeof(*r));
	memset(r, 0, sizeof(*r));
	memcpy(r->key, key, FZN_PUBKEY_LEN);
	r->stream = stream;
	p->n++;
	return r;
}

fzn_journal_break_t *fzn_journal_break_of(const fzn_journal_places_t *p, uint32_t stream, uint64_t seq)
{
	size_t i;

	for (i = 0; p && i < p->n_breaks; i++)
		if (p->breaks[i].stream == stream && seq >= p->breaks[i].from && seq - p->breaks[i].from < p->breaks[i].n)
			return &p->breaks[i];
	return NULL;
}

fzn_journal_break_t *fzn_journal_break_add(fzn_journal_places_t *p, uint32_t stream, uint64_t from, uint64_t n,
                                           const uint8_t before[FZN_RECORD_ID_LEN])
{
	fzn_journal_break_t *b = fzn_journal_break_of(p, stream, from);
	int said;

	if (!p || !before || !n)
		return NULL;
	said = b && b->from == from && b->n >= n && b->said;
	if (b)
		fzn_journal_breaks_drop(p, stream, b->from, b->from + 1u);
	fzn_journal_breaks_drop(p, stream, from, from + n);
	if (p->n_breaks >= p->breaks_room) {
		const size_t room = p->n_breaks < 8u ? 8u : 2u * p->n_breaks;

		if (!(b = realloc(p->breaks, room * sizeof(*b))))
			return NULL;
		p->breaks = b;
		p->breaks_room = room;
	}
	b = &p->breaks[p->n_breaks++];
	memset(b, 0, sizeof(*b));
	b->stream = stream;
	b->from = from;
	b->n = n;
	memcpy(b->before, before, sizeof(b->before));
	b->said = said;
	return b;
}

void fzn_journal_breaks_drop(fzn_journal_places_t *p, uint32_t stream, uint64_t from, uint64_t below)
{
	size_t i, n = 0;

	for (i = 0; p && i < p->n_breaks; i++)
		if (p->breaks[i].stream != stream || p->breaks[i].from < from || p->breaks[i].from >= below)
			p->breaks[n++] = p->breaks[i];
	if (p)
		p->n_breaks = n;
}

int fzn_journal_file_state_same(const fzn_journal_file_state_t *a, const fzn_journal_file_state_t *b)
{
	return a->inode == b->inode && a->size == b->size && a->modified == b->modified && a->changed == b->changed;
}

int fzn_journal_file_state_known(const fzn_journal_file_state_t *a)
{
	return a->changed != 0u;
}

/* `bytes` WHOLE AT `path`, by way of a temporary, synced. */
static int write_whole(const char *path, const uint8_t *bytes, size_t len)
{
	char temp[512];
	size_t at = 0;
	int fd, ok, wrote;

	wrote = snprintf(temp, sizeof(temp), "%s.tmp", path);
	if (wrote < 0 || (size_t)wrote >= sizeof(temp)
	    || (fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0)
		return 0;
	while (at < len) {
		const ssize_t n = write(fd, bytes + at, len - at);

		if (n <= 0)
			break;
		at += (size_t)n;
	}
	ok = at == len && fsync(fd) == 0;
	if (close(fd) != 0)
		ok = 0;
	if (!ok || rename(temp, path) != 0) {
		(void)unlink(temp);
		return 0;
	}
	return 1;
}

int fzn_journal_signed_write(const char *path, uint8_t *file, size_t len, const fzn_sign_ops_t *sign,
                             const fzn_hash_ops_t *hash)
{
	uint8_t hashed[HASH_LEN];
	const size_t body = len - FZN_SIG_LEN;

	return path && file && len > FZN_SIG_LEN && sign && sign->sign && hash
	       && hash->hash(hash->ctx, hashed, sizeof(hashed), file, body)
	       && sign->sign(sign->ctx, file + body, hashed, sizeof(hashed)) && write_whole(path, file, len);
}

uint8_t *fzn_journal_signed_read(const char *path, uint64_t least, uint64_t most, const uint8_t own[FZN_PUBKEY_LEN],
                                 const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash, size_t *len)
{
	FILE *f = path && own && sign && sign->verify && hash && len ? fopen(path, "rb") : NULL;
	uint8_t hashed[HASH_LEN];
	uint8_t *file = NULL;
	long n;

	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) > (long)FZN_SIG_LEN && (uint64_t)n >= least && (uint64_t)n <= most
	    && fseek(f, 0, SEEK_SET) == 0 && (file = malloc((size_t)n)) != NULL) {
		*len = (size_t)n;
		if (fread(file, 1u, *len, f) != *len
		    || !hash->hash(hash->ctx, hashed, sizeof(hashed), file, *len - FZN_SIG_LEN)
		    || !sign->verify(sign->ctx, own, hashed, sizeof(hashed), file + *len - FZN_SIG_LEN)) {
			free(file);
			file = NULL;
		}
	}
	(void)fclose(f);
	return file;
}

int fzn_journal_places_save(const fzn_journal_places_t *p, const char *path, const fzn_sign_ops_t *sign,
                            const fzn_hash_ops_t *hash)
{
	static const uint8_t unsigned_yet[FZN_SIG_LEN];
	uint32_t wrote = 0;
	uint8_t *file, *breaks;
	size_t i, len;
	int ok = 1;

	if (!p || !path || !sign || !sign->sign || !hash || p->n > FZN_JOURNAL_PLACES_MAX
	    || p->n_breaks > FZN_JOURNAL_PLACES_MAX)
		return 0;
	len = FILE_HEAD_LEN + p->n * ROW_LEN + BREAKS_HEAD_LEN + p->n_breaks * BREAK_LEN + FZN_SIG_LEN;
	if (!(file = malloc(len)))
		return 0;
	breaks = file + FILE_HEAD_LEN + p->n * ROW_LEN + BREAKS_HEAD_LEN;
	for (i = 0; ok && i < p->n; i++) {
		const fzn_journal_place_t *r = &p->rows[i];

		ok = fzn_journal_place_record_fzn_journal_place_row_build(
		             file + FILE_HEAD_LEN + i * ROW_LEN, ROW_LEN, r->key, r->stream, r->base, r->seq, r->id,
		             r->file.inode, r->file.size, r->file.modified, r->file.changed, r->whole, r->at,
		             r->before, &wrote)
		     == SITU_OK;
	}
	for (i = 0; ok && i < p->n_breaks; i++) {
		const fzn_journal_break_t *b = &p->breaks[i];

		ok = fzn_journal_place_record_fzn_journal_place_break_build(breaks + i * BREAK_LEN, BREAK_LEN, b->stream, b->from,
		                                                            b->n, b->before, b->said ? 1u : 0u, &wrote)
		     == SITU_OK;
	}
	/* THE ROWS WRITTEN WHERE THE FILE HOLDS THEM, and the file built round them, as
	 * the memo's is. */
	ok = ok
	     && fzn_journal_place_record_fzn_journal_place_file_build(
	                file, (uint32_t)len, FILE_VERSION, file + FILE_HEAD_LEN,
	                (uint32_t)(p->n * ROW_LEN), breaks, (uint32_t)(p->n_breaks * BREAK_LEN),
	                unsigned_yet, &wrote)
	                == SITU_OK
	     && fzn_journal_signed_write(path, file, len, sign, hash);
	free(file);
	return ok;
}

/* The rows out of `v`, which has validated: 1, or 0 for one out of its place. */
static int rows_read(situ_view_t v, fzn_journal_place_t *rows, uint32_t n)
{
	uint32_t i;

	for (i = 0; i < n; i++) {
		fzn_journal_place_t *r = &rows[i];
		situ_view_t row;

		if (fzn_journal_place_record_fzn_journal_place_file_rows_at(v, i, &row) != SITU_OK)
			return 0;
		memcpy(r->key, fzn_journal_place_record_fzn_journal_place_row_key_ptr(row), FZN_PUBKEY_LEN);
		r->stream = fzn_journal_place_record_fzn_journal_place_row_stream_get(row);
		r->base = fzn_journal_place_record_fzn_journal_place_row_base_get(row);
		r->seq = fzn_journal_place_record_fzn_journal_place_row_seq_get(row);
		memcpy(r->id, fzn_journal_place_record_fzn_journal_place_row_id_ptr(row), FZN_RECORD_ID_LEN);
		r->file.inode = fzn_journal_place_record_fzn_journal_place_row_inode_get(row);
		r->file.size = fzn_journal_place_record_fzn_journal_place_row_size_get(row);
		r->file.modified = fzn_journal_place_record_fzn_journal_place_row_modified_get(row);
		r->file.changed = fzn_journal_place_record_fzn_journal_place_row_changed_get(row);
		r->whole = fzn_journal_place_record_fzn_journal_place_row_whole_get(row);
		r->at = fzn_journal_place_record_fzn_journal_place_row_at_get(row);
		memcpy(r->before, fzn_journal_place_record_fzn_journal_place_row_before_ptr(row), FZN_RECORD_ID_LEN);
	}
	return 1;
}

static int breaks_read(situ_view_t v, fzn_journal_break_t *breaks, uint32_t n)
{
	uint32_t i;

	for (i = 0; i < n; i++) {
		fzn_journal_break_t *b = &breaks[i];
		situ_view_t row;

		if (fzn_journal_place_record_fzn_journal_place_file_breaks_at(v, i, &row) != SITU_OK)
			return 0;
		b->stream = fzn_journal_place_record_fzn_journal_place_break_stream_get(row);
		b->from = fzn_journal_place_record_fzn_journal_place_break_from_get(row);
		b->n = fzn_journal_place_record_fzn_journal_place_break_n_get(row);
		memcpy(b->before, fzn_journal_place_record_fzn_journal_place_break_before_ptr(row), FZN_RECORD_ID_LEN);
		b->said = fzn_journal_place_record_fzn_journal_place_break_said_get(row);
	}
	return 1;
}

size_t fzn_journal_places_load(fzn_journal_places_t *p, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                               const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	fzn_journal_place_t *rows = NULL;
	fzn_journal_break_t *breaks = NULL;
	situ_msg_t msg;
	situ_view_t v;
	uint32_t need = 0, n = 0, n_breaks = 0;
	uint8_t *file;
	size_t len = 0;
	int ok;

	/* THE SIGNATURE BEFORE ANYTHING IS BELIEVED, and then only all of it. */
	if (!p
	    || !(file = fzn_journal_signed_read(path, FILE_HEAD_LEN + BREAKS_HEAD_LEN + FZN_SIG_LEN,
	                                        FILE_HEAD_LEN + (uint64_t)FZN_JOURNAL_PLACES_MAX * (ROW_LEN + BREAK_LEN)
	                                                + BREAKS_HEAD_LEN + FZN_SIG_LEN,
	                                        own, sign, hash, &len)))
		return 0;
	situ_msg_init(&msg, file, (uint32_t)len);
	ok = fzn_journal_place_record_fzn_journal_place_file_required(file, (uint32_t)len, &need) == SITU_OK
	     && need == (uint32_t)len
	     && fzn_journal_place_record_fzn_journal_place_file_view(&msg, 0u, (uint32_t)len, &v) == SITU_OK
	     && fzn_journal_place_record_fzn_journal_place_file_validate(v) == SITU_OK
	     && (n = fzn_journal_place_record_fzn_journal_place_file_count_get(v)) != 0u
	     && (rows = calloc(n, sizeof(*rows))) != NULL && rows_read(v, rows, n);
	n_breaks = ok ? fzn_journal_place_record_fzn_journal_place_file_n_breaks_get(v) : 0u;
	ok = ok && (breaks = calloc((size_t)n_breaks + 1u, sizeof(*breaks))) != NULL && breaks_read(v, breaks, n_breaks);
	free(file);
	if (!ok) {
		free(rows);
		free(breaks);
		return 0;
	}
	fzn_journal_places_sort(rows, n);
	fzn_journal_places_free(p);
	p->rows = rows;
	p->n = p->room = n;
	p->breaks = breaks;
	p->n_breaks = n_breaks;
	p->breaks_room = (size_t)n_breaks + 1u;
	return n;
}

void fzn_journal_places_free(fzn_journal_places_t *p)
{
	if (!p)
		return;
	free(p->rows);
	free(p->breaks);
	memset(p, 0, sizeof(*p));
}
