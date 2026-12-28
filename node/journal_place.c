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

int fzn_journal_file_state_same(const fzn_journal_file_state_t *a, const fzn_journal_file_state_t *b)
{
	return a->inode == b->inode && a->size == b->size && a->modified == b->modified && a->changed == b->changed;
}

int fzn_journal_file_state_known(const fzn_journal_file_state_t *a)
{
	return a->changed != 0u;
}

/* THE DIRECTORY `path` IS IN synced, so that a power cut leaves the name with the new file. */
static int name_synced(const char *path)
{
	const char *const end = strrchr(path, '/');
	char dir[512];
	int fd, ok;

	if (end && (size_t)(end - path) >= sizeof(dir))
		return 0;
	(void)snprintf(dir, sizeof(dir), "%.*s", end ? (int)(end - path) + (end == path) : 1, end ? path : ".");
	if ((fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0)
		return 0;
	ok = fsync(fd) == 0;
	return close(fd) == 0 && ok;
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
	return name_synced(path);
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
	uint8_t *file;
	size_t i, len;
	int ok = 1;

	if (!p || !path || !sign || !sign->sign || !hash || p->n > FZN_JOURNAL_PLACES_MAX)
		return 0;
	len = FILE_HEAD_LEN + p->n * ROW_LEN + FZN_SIG_LEN;
	if (!(file = malloc(len)))
		return 0;
	for (i = 0; ok && i < p->n; i++) {
		const fzn_journal_place_t *r = &p->rows[i];
		/* ONE NOT READ THROUGH YET: read again at the next start, whatever its file looks like. */
		const fzn_journal_file_state_t as_read = r->checking ? (fzn_journal_file_state_t){ 0 } : r->file;

		ok = fzn_journal_place_record_fzn_journal_place_row_build(
		             file + FILE_HEAD_LEN + i * ROW_LEN, ROW_LEN, r->key, r->stream, r->base, r->seq, r->id,
		             as_read.inode, as_read.size, as_read.modified, as_read.changed, r->whole, r->at,
		             r->before, &wrote)
		     == SITU_OK;
	}
	/* THE ROWS WRITTEN WHERE THE FILE HOLDS THEM, and the file built round them, as
	 * the memo's is. */
	ok = ok
	     && fzn_journal_place_record_fzn_journal_place_file_build(
	                file, (uint32_t)len, FILE_VERSION, file + FILE_HEAD_LEN,
	                (uint32_t)(p->n * ROW_LEN), unsigned_yet, &wrote)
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

size_t fzn_journal_places_load(fzn_journal_places_t *p, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                               const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	fzn_journal_place_t *rows = NULL;
	situ_msg_t msg;
	situ_view_t v;
	uint32_t need = 0, n = 0;
	uint8_t *file;
	size_t len = 0;
	int ok;

	/* THE SIGNATURE BEFORE ANYTHING IS BELIEVED, and then only all of it. */
	if (!p
	    || !(file = fzn_journal_signed_read(path, FILE_HEAD_LEN + FZN_SIG_LEN,
	                                        FILE_HEAD_LEN + (uint64_t)FZN_JOURNAL_PLACES_MAX * ROW_LEN + FZN_SIG_LEN, own, sign, hash, &len)))
		return 0;
	situ_msg_init(&msg, file, (uint32_t)len);
	ok = fzn_journal_place_record_fzn_journal_place_file_required(file, (uint32_t)len, &need) == SITU_OK
	     && need == (uint32_t)len
	     && fzn_journal_place_record_fzn_journal_place_file_view(&msg, 0u, (uint32_t)len, &v) == SITU_OK
	     && fzn_journal_place_record_fzn_journal_place_file_validate(v) == SITU_OK
	     && (n = fzn_journal_place_record_fzn_journal_place_file_count_get(v)) != 0u
	     && (rows = calloc(n, sizeof(*rows))) != NULL && rows_read(v, rows, n);
	free(file);
	if (!ok) {
		free(rows);
		return 0;
	}
	fzn_journal_places_sort(rows, n);
	fzn_journal_places_free(p);
	p->rows = rows;
	p->n = p->room = n;
	return n;
}

void fzn_journal_places_free(fzn_journal_places_t *p)
{
	if (!p)
		return;
	free(p->rows);
	memset(p, 0, sizeof(*p));
}
