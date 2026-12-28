/* See file_names.h. */

#define _POSIX_C_SOURCE 200809L

#include "file_names.h"
#include "file_time.h"

#include "../wire/generated/file_names_record.h"
#include "../wire/generated/file_names_record_build.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_VERSION 1u
#define NAME_LEN FZN_FILE_NAMES_RECORD_FZN_FILE_NAME_SIZE_FIXED
#define DIGEST_LEN 32u
#define HEAD_LEN (FZN_FILE_NAMES_RECORD_FZN_FILE_NAMES_SIZE_MIN - DIGEST_LEN)
#define SLOTS (FZN_PERSIST_FILE_SLOT_MAX + 1u)

/* BEFORE THE STORE'S NEXT WRITE, which it will not have been written after. */
static void moving(void *ctx)
{
	fzn_file_names_file_t *f = ctx;

	(void)unlink(f->path);
	f->there = 0;
}

static uint8_t *read_whole(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	uint8_t *file = NULL;
	struct stat st;

	if (!f)
		return NULL;
	if (fstat(fileno(f), &st) == 0 && st.st_size >= (off_t)FZN_FILE_NAMES_RECORD_FZN_FILE_NAMES_SIZE_MIN
	    && st.st_size <= (off_t)FZN_FILE_NAMES_RECORD_FZN_FILE_NAMES_SIZE_MAX
	    && (file = malloc((size_t)st.st_size)) != NULL) {
		*len = (size_t)st.st_size;
		if (fread(file, 1u, *len, f) != *len) {
			free(file);
			file = NULL;
		}
	}
	(void)fclose(f);
	return file;
}

/* THE INDEX OUT OF `v`, which has validated and whose digest is right. */
static int taken(fzn_file_names_file_t *f, situ_view_t v)
{
	const uint32_t n = fzn_file_names_record_fzn_file_names_count_get(v);
	const fzn_persist_file_stand_t stand = { fzn_file_names_record_fzn_file_names_inode_get(v),
		                                 fzn_file_names_record_fzn_file_names_modified_get(v),
		                                 fzn_file_names_record_fzn_file_names_changed_get(v) };
	uint8_t *slots = malloc((size_t)n + 1u);
	uint8_t (*rows)[FZN_PUBKEY_LEN] = malloc(((size_t)n + 1u) * sizeof(*rows));
	situ_view_t name;
	uint32_t i;
	int ok = slots && rows;

	for (i = 0; ok && i < n; i++) {
		ok = fzn_file_names_record_fzn_file_names_names_at(v, i, &name) == SITU_OK;
		if (ok) {
			slots[i] = fzn_file_names_record_fzn_file_name_slot_get(name);
			memcpy(rows[i], fzn_file_names_record_fzn_file_name_subject_ptr(name), FZN_PUBKEY_LEN);
		}
	}
	ok = ok
	     && fzn_persist_file_index_take(f->store, &stand, fzn_file_names_record_fzn_file_names_known_ptr(v), slots,
	                                    (const uint8_t(*)[FZN_PUBKEY_LEN])rows, n);
	free(slots);
	free(rows);
	return ok;
}

int fzn_file_names_load(fzn_file_names_file_t *f, fzn_persist_file_t *store, const fzn_hash_ops_t *hash)
{
	uint8_t digest[DIGEST_LEN];
	situ_msg_t msg;
	situ_view_t v;
	uint32_t need = 0;
	size_t len = 0;
	uint8_t *file;
	int w;

	if (!f || !store || !hash)
		return 0;
	memset(f, 0, sizeof(*f));
	w = snprintf(f->path, sizeof(f->path), "%s/start", store->dir);
	if (w < 0 || (size_t)w + sizeof("/names.new") > sizeof(f->path))
		return 0;
	f->store = store;
	f->hash = hash;
	/* MADE BEFORE THE DIRECTORY'S TIMES ARE ASKED, as it moves them. */
	(void)mkdir(f->path, 0700);
	memcpy(f->path + w, "/names", sizeof("/names"));
	if (!(file = read_whole(f->path, &len)))
		return 0;
	situ_msg_init(&msg, file, (uint32_t)len);
	f->there = fzn_file_names_record_fzn_file_names_required(file, (uint32_t)len, &need) == SITU_OK
	           && need == (uint32_t)len
	           && fzn_file_names_record_fzn_file_names_view(&msg, 0u, (uint32_t)len, &v) == SITU_OK
	           && fzn_file_names_record_fzn_file_names_validate(v) == SITU_OK
	           && hash->hash(hash->ctx, digest, sizeof(digest), file, len - DIGEST_LEN)
	           && memcmp(digest, file + len - DIGEST_LEN, sizeof(digest)) == 0 && taken(f, v);
	free(file);
	if (f->there)
		fzn_persist_file_index_moving(store, moving, f);
	return f->there;
}

int fzn_file_names_save(fzn_file_names_file_t *f)
{
	static const uint8_t none[DIGEST_LEN];
	uint8_t known[SLOTS];
	fzn_persist_file_stand_t stand;
	const uint8_t (*rows)[FZN_PUBKEY_LEN];
	size_t n, k, total = 0, at = HEAD_LEN;
	char made[sizeof(f->path) + 4u];
	uint32_t wrote = 0;
	uint8_t *file;
	unsigned s;
	FILE *out;
	int ok;

	if (!f || !f->store || !fzn_persist_file_index_stands(f->store, &stand))
		return 0;
	if (f->there)
		return 1;
	/* A ROW MADE IN THE TICK THIS IS WRITTEN IN, by another program, would leave the
	 * directory's times as they are. */
	if (!fzn_file_time_wait(stand.changed) || !fzn_persist_file_index_stands(f->store, &stand))
		return 0;
	memset(known, 0, sizeof(known));
	for (s = 0; s < SLOTS; s++)
		if (fzn_persist_file_index_slot(f->store, s, &rows, &n) && total + n <= FZN_FILE_NAMES_MAX) {
			known[s] = 1u;
			total += n;
		}
	if (!(file = malloc(HEAD_LEN + total * NAME_LEN + DIGEST_LEN)))
		return 0;
	/* THE NAMES WRITTEN WHERE THE FILE HOLDS THEM, and the file built round them. */
	for (s = 0; s < SLOTS; s++) {
		if (!known[s] || !fzn_persist_file_index_slot(f->store, s, &rows, &n))
			continue;
		for (k = 0; k < n; k++, at += NAME_LEN)
			(void)fzn_file_names_record_fzn_file_name_build(file + at, NAME_LEN, (uint8_t)s, rows[k], &wrote);
	}
	ok = fzn_file_names_record_fzn_file_names_build(file, (uint32_t)(at + DIGEST_LEN), FILE_VERSION, stand.inode,
	                                         stand.modified, stand.changed, known, file + HEAD_LEN,
	                                         (uint32_t)(total * NAME_LEN), none, &wrote)
	             == SITU_OK
	     && wrote == at + DIGEST_LEN && f->hash->hash(f->hash->ctx, file + at, DIGEST_LEN, file, at);
	(void)snprintf(made, sizeof(made), "%s.new", f->path);
	if (ok && (out = fopen(made, "wb")) != NULL) {
		ok = fwrite(file, 1u, wrote, out) == wrote;
		ok = fclose(out) == 0 && ok && rename(made, f->path) == 0;
		if (!ok)
			(void)unlink(made);
	} else {
		ok = 0;
	}
	free(file);
	f->there = ok;
	if (ok)
		fzn_persist_file_index_moving(f->store, moving, f);
	return ok;
}
