/* See start_rows.h. */

#define _POSIX_C_SOURCE 200809L

#include "start_rows.h"
#include "file_time.h"

#include "../wire/generated/start_rows_record.h"
#include "../wire/generated/start_rows_record_build.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILE_VERSION 1u
#define CHECK_LEN 16u
#define CHECKED_FROM (1u + CHECK_LEN) /* the entry's `slot` and on */
#define HEAD_LEN FZN_START_ROWS_RECORD_FZN_START_ROW_SIZE_MIN
#define ENTRY_MAX FZN_START_ROWS_RECORD_FZN_START_ROW_SIZE_MAX

enum {
	NAMED = 0, /* a start reads it, and the file has it not as it is */
	HELD = 1,
	GONE = 2 /* let go of by the store; its place is used again if it comes back */
};

struct fzn_start_row_at {
	uint8_t subject[FZN_PUBKEY_LEN];
	uint64_t inode, changed;
	uint32_t at, len;   /* its entry in the file, and its bytes */
	uint32_t at_new;    /* in the one being written, 0 where it is not */
	uint8_t slot, state;
};

static uint64_t ms_now(void)
{
	struct timespec t;

	return clock_gettime(CLOCK_MONOTONIC, &t) == 0 ? (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u : 0u;
}

static size_t place_of(const fzn_start_rows_t *r, unsigned slot, const uint8_t subject[FZN_PUBKEY_LEN])
{
	uint64_t a, b;

	memcpy(&a, subject, sizeof(a));
	memcpy(&b, subject + 16u, sizeof(b));
	a = (a ^ (b << 1) ^ slot) * 0x9e3779b97f4a7c15u;
	return (size_t)(a >> 24) & (r->index_len - 1u);
}

static struct fzn_start_row_at *find(const fzn_start_rows_t *r, unsigned slot, const uint8_t subject[FZN_PUBKEY_LEN])
{
	size_t i;

	if (!r->index_len)
		return NULL;
	for (i = place_of(r, slot, subject); r->index[i]; i = (i + 1u) & (r->index_len - 1u)) {
		struct fzn_start_row_at *at = &r->rows[r->index[i] - 1u];

		if (at->slot == slot && memcmp(at->subject, subject, FZN_PUBKEY_LEN) == 0)
			return at;
	}
	return NULL;
}

static void index_put(fzn_start_rows_t *r, size_t k)
{
	size_t i = place_of(r, r->rows[k].slot, r->rows[k].subject);

	while (r->index[i])
		i = (i + 1u) & (r->index_len - 1u);
	r->index[i] = (uint32_t)(k + 1u);
}

static void index_anew(fzn_start_rows_t *r)
{
	size_t i;

	if (r->index)
		memset(r->index, 0, r->index_len * sizeof(*r->index));
	for (i = 0; i < r->n; i++)
		index_put(r, i);
}

/* ROOM FOR ONE MORE, the index never over half full. 0 for no memory. */
static int grow(fzn_start_rows_t *r)
{
	size_t i;

	if (r->n == r->room) {
		const size_t room = r->room ? r->room * 2u : 256u;
		struct fzn_start_row_at *more = realloc(r->rows, room * sizeof(*more));

		if (!more)
			return 0;
		r->rows = more;
		r->room = room;
	}
	if ((r->n + 1u) * 2u > r->index_len) {
		const size_t len = r->index_len ? r->index_len * 2u : 1024u;
		uint32_t *index = calloc(len, sizeof(*index));

		if (!index)
			return 0;
		free(r->index);
		r->index = index;
		r->index_len = len;
		for (i = 0; i < r->n; i++)
			index_put(r, i);
	}
	return 1;
}

/* THE ROW NAMED, as one the next start will read. */
static struct fzn_start_row_at *name(fzn_start_rows_t *r, unsigned slot, const uint8_t subject[FZN_PUBKEY_LEN])
{
	struct fzn_start_row_at *at = find(r, slot, subject);

	if (at && at->state != GONE)
		return at;
	if (!at) {
		if (!grow(r))
			return NULL;
		at = &r->rows[r->n++];
		memset(at, 0, sizeof(*at));
		at->slot = (uint8_t)slot;
		memcpy(at->subject, subject, FZN_PUBKEY_LEN);
		index_put(r, r->n - 1u);
	}
	at->state = NAMED;
	r->short_of++;
	return at;
}

/* THE ENTRY OVER in the file open at `fd`: it stands no more and its bytes are gone. */
static int blank(int fd, uint32_t from, const struct fzn_start_row_at *at)
{
	static const uint8_t none[FZN_START_ROW_MAX];
	static uint8_t entry[ENTRY_MAX];
	uint32_t wrote = 0;

	return fzn_start_rows_record_fzn_start_row_build(entry, sizeof(entry), 0u, none, at->slot, at->subject, at->inode,
	                                                 at->changed, none, at->len, &wrote)
	               == SITU_OK
	       && pwrite(fd, entry, wrote, (off_t)from) == (ssize_t)wrote;
}

/* THE NEXT FILE GIVEN UP, and no row in it. */
static int given_up(fzn_start_rows_t *r)
{
	char path[sizeof(r->path) + 4u];
	size_t i;

	if (r->out)
		(void)fclose(r->out);
	r->out = NULL;
	r->out_len = 0;
	for (i = 0; i < r->n; i++)
		r->rows[i].at_new = 0;
	(void)snprintf(path, sizeof(path), "%s.new", r->path);
	(void)unlink(path);
	return -1;
}

/* `at` BLANKED IN THE FILE IN USE. One that will not have it goes whole. */
static void blanked(fzn_start_rows_t *r, const struct fzn_start_row_at *at)
{
	if (r->fd < 0 || blank(r->fd, at->at, at))
		return;
	(void)unlink(r->path);
	(void)close(r->fd);
	r->fd = -1;
	r->lost = 1;
}

/* THE STORE HOLDS IT NO LONGER AS IT WAS: as `state` says now. */
static void moved(fzn_start_rows_t *r, struct fzn_start_row_at *at, uint8_t state)
{
	if (at->state == HELD) {
		r->held--;
		blanked(r, at);
	} else if (at->state == NAMED) {
		r->short_of--;
	}
	at->state = state;
	if (state == NAMED)
		r->short_of++;
	if (at->at_new) {
		if (!r->out || fflush(r->out) != 0 || !blank(fileno(r->out), at->at_new, at))
			(void)given_up(r);
		at->at_new = 0;
	}
}

static int rows_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	fzn_start_rows_t *r = ctx;
	const unsigned kind = (unsigned)slot <= FZN_PERSIST_FILE_SLOT_MAX ? r->kinds[slot] : 0u;
	const struct fzn_start_row_at *at;

	if (kind && subject && r->starting && r->bytes && len && (at = find(r, slot, subject)) != NULL && at->state == HELD
	    && at->len <= cap) {
		memcpy(out, r->bytes + at->at + HEAD_LEN, at->len);
		*len = at->len;
		r->served++;
		return 1;
	}
	if (!r->base->load(r->base->ctx, slot, subject, out, cap, len))
		return 0;
	if (kind && subject && *len <= FZN_START_ROW_MAX
	    && (r->starting || (kind == FZN_START_ROWS_GATHERED && r->gathering)))
		(void)name(r, slot, subject);
	return 1;
}

static int rows_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	fzn_start_rows_t *r = ctx;
	const unsigned kind = (unsigned)slot <= FZN_PERSIST_FILE_SLOT_MAX ? r->kinds[slot] : 0u;
	const uint64_t written = r->store->rows_written;
	const int ok = r->base->save(r->base->ctx, slot, subject, bytes, len);
	struct fzn_start_row_at *at;

	/* THE SAME BYTES WERE THERE, and the file is as it was. */
	if (!kind || !subject || r->store->rows_written == written)
		return ok;
	at = find(r, slot, subject);
	if (at && at->state != GONE)
		moved(r, at, len <= FZN_START_ROW_MAX ? NAMED : GONE);
	else if (ok && kind == FZN_START_ROWS_ALL && len <= FZN_START_ROW_MAX)
		(void)name(r, slot, subject);
	return ok;
}

static int rows_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	fzn_start_rows_t *r = ctx;
	struct fzn_start_row_at *at;

	if ((unsigned)slot <= FZN_PERSIST_FILE_SLOT_MAX && r->kinds[slot] && subject
	    && (at = find(r, slot, subject)) != NULL && at->state != GONE)
		moved(r, at, GONE);
	return r->base->remove(r->base->ctx, slot, subject);
}

static int rows_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	const fzn_start_rows_t *r = ctx;

	return r->base->list(r->base->ctx, slot, out, max, count);
}

static int rows_each(void *ctx, fzn_persist_slot_t slot, int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]),
                     void *arg)
{
	const fzn_start_rows_t *r = ctx;

	return r->base->each(r->base->ctx, slot, fn, arg);
}

static uint64_t rows_stamp(void *ctx, fzn_persist_slot_t slot)
{
	const fzn_start_rows_t *r = ctx;

	return r->base->stamp(r->base->ctx, slot);
}

static int by_inode(const void *a, const void *b)
{
	const struct fzn_start_row_at *x = a, *y = b;

	return x->inode < y->inode ? -1 : x->inode > y->inode;
}

/* THE CHECK OF THE ENTRY at `entry`, `len` long in all. */
static int check_of(const fzn_start_rows_t *r, uint8_t out[CHECK_LEN], const uint8_t *entry, size_t len)
{
	uint8_t digest[32];

	if (!r->hash->hash(r->hash->ctx, digest, sizeof(digest), entry + CHECKED_FROM, len - CHECKED_FROM))
		return 0;
	memcpy(out, digest, CHECK_LEN);
	return 1;
}

/* THE FILE AT `r->fd` READ, its entries named in `r->rows` as HELD where they are whole. What
 * follows an entry that is not is passed over, and it is -1; 0 where nothing of it was read. */
static int read_whole(fzn_start_rows_t *r)
{
	struct stat st;
	situ_msg_t msg;
	situ_view_t v;
	size_t len, got = 0, at = FZN_START_ROWS_RECORD_FZN_START_ROWS_SIZE_FIXED;

	if (fstat(r->fd, &st) != 0 || st.st_size < (off_t)at || st.st_size > (off_t)FZN_START_ROWS_FILE_MAX
	    || !(r->bytes = malloc(len = (size_t)st.st_size)))
		return 0;
	while (got < len) {
		const ssize_t n = pread(r->fd, r->bytes + got, len - got, (off_t)got);

		if (n <= 0)
			return 0;
		got += (size_t)n;
	}
	situ_msg_init(&msg, r->bytes, (uint32_t)len);
	if (fzn_start_rows_record_fzn_start_rows_view(&msg, 0u, &v) != SITU_OK
	    || fzn_start_rows_record_fzn_start_rows_validate(v) != SITU_OK)
		return 0;
	while (at < len) {
		struct fzn_start_row_at *row;
		uint8_t check[CHECK_LEN];
		uint32_t need = 0;
		unsigned slot;

		if (fzn_start_rows_record_fzn_start_row_required(r->bytes + at, (uint32_t)(len - at), &need) != SITU_OK
		    || need > len - at || fzn_start_rows_record_fzn_start_row_view(&msg, (uint32_t)at, need, &v) != SITU_OK
		    || fzn_start_rows_record_fzn_start_row_validate(v) != SITU_OK)
			break;
		slot = fzn_start_rows_record_fzn_start_row_slot_get(v);
		if (fzn_start_rows_record_fzn_start_row_stands_get(v) && slot <= FZN_PERSIST_FILE_SLOT_MAX && r->kinds[slot]) {
			if (!check_of(r, check, r->bytes + at, need)
			    || memcmp(check, fzn_start_rows_record_fzn_start_row_check_ptr(v), CHECK_LEN) != 0)
				break;
			if (!grow(r))
				break;
			row = &r->rows[r->n++];
			memset(row, 0, sizeof(*row));
			row->slot = (uint8_t)slot;
			memcpy(row->subject, fzn_start_rows_record_fzn_start_row_subject_ptr(v), FZN_PUBKEY_LEN);
			row->inode = fzn_start_rows_record_fzn_start_row_inode_get(v);
			row->changed = fzn_start_rows_record_fzn_start_row_changed_get(v);
			row->at = (uint32_t)at;
			row->len = fzn_start_rows_record_fzn_start_row_len_get(v);
			row->state = HELD;
		}
		at += need;
	}
	return at < len ? -1 : 1;
}

static void let_go(fzn_start_rows_t *r)
{
	free(r->bytes);
	r->bytes = NULL;
	if (r->fd >= 0)
		(void)close(r->fd);
	r->fd = -1;
}

void fzn_start_rows_open(fzn_start_rows_t *r, fzn_persist_file_t *store, const fzn_hash_ops_t *hash,
                         const uint8_t kinds[FZN_PERSIST_FILE_SLOT_MAX + 1u], fzn_persist_ops_t *ops)
{
	char old[sizeof(r->path) + 4u];
	size_t i, kept = 0;
	int w, all;

	memset(r, 0, sizeof(*r));
	r->store = store;
	r->base = &store->ops;
	r->hash = hash;
	r->fd = -1;
	r->starting = 1;
	memset(ops, 0, sizeof(*ops));
	ops->load = rows_load;
	ops->save = rows_save;
	ops->list = rows_list;
	ops->remove = rows_remove;
	ops->each = rows_each;
	ops->stamp = rows_stamp;
	ops->ctx = r;
	w = snprintf(r->path, sizeof(r->path), "%s/start", store->dir);
	if (w < 0 || (size_t)w + sizeof("/rows") > sizeof(r->path))
		return;
	memcpy(r->kinds, kinds, sizeof(r->kinds));
	(void)mkdir(r->path, 0700);
	memcpy(r->path + w, "/rows", sizeof("/rows"));
	(void)snprintf(old, sizeof(old), "%s.new", r->path);
	(void)unlink(old);
	r->fd = open(r->path, O_RDWR | O_CLOEXEC);
	if (r->fd < 0)
		return;
	/* ONE READ IN PART, OR NOT AT ALL, goes: what is in the rest of it could not be blanked
	 * once the store lets go of it. What was read of it stands for this start. */
	if (!(all = read_whole(r)) || all < 0) {
		(void)unlink(r->path);
		r->lost = 1;
	}
	if (!all) {
		r->n = 0;
		index_anew(r);
		let_go(r);
		return;
	}
	/* EACH HELD AGAINST ITS OWN FILE, in the order those lie on the disk. One that is not as its
	 * own file is, or has none, is blanked: the store holds it no more. */
	if (r->n)
		qsort(r->rows, r->n, sizeof(*r->rows), by_inode);
	for (i = 0; i < r->n; i++) {
		struct fzn_start_row_at *row = &r->rows[i];
		uint64_t inode = 0, changed = 0, len = 0;

		if (!fzn_persist_file_row_stands(store, (fzn_persist_slot_t)row->slot, row->subject, &inode, &changed, &len)) {
			blanked(r, row);
			continue;
		}
		if (inode != row->inode || changed != row->changed || len != row->len) {
			blanked(r, row);
			row->state = NAMED;
			r->short_of++;
		} else {
			r->held++;
		}
		r->rows[kept++] = *row;
	}
	r->n = kept;
	index_anew(r);
}

void fzn_start_rows_over(fzn_start_rows_t *r)
{
	r->starting = 0;
	free(r->bytes);
	r->bytes = NULL;
}

/* ONE ROW INTO IT, as the store has it. One that changed within this tick of the clock is
 * left out: another change now would leave its time as it is. 0 where the file will not be
 * written. */
static int write_one(fzn_start_rows_t *r, struct fzn_start_row_at *row)
{
	static uint8_t bytes[FZN_START_ROW_MAX], entry[ENTRY_MAX];
	static const uint8_t none[CHECK_LEN];
	uint64_t inode = 0, changed = 0, size = 0;
	uint32_t wrote = 0;
	situ_msg_t msg;
	situ_view_t v;
	size_t len = 0;

	if (!fzn_persist_file_row_stands(r->store, (fzn_persist_slot_t)row->slot, row->subject, &inode, &changed, &size)
	    || !size || size > FZN_START_ROW_MAX || fzn_file_time_of(changed) != FZN_FILE_TIME_PAST
	    || !r->base->load(r->base->ctx, (fzn_persist_slot_t)row->slot, row->subject, bytes, sizeof(bytes), &len)
	    || len != size || r->out_len + HEAD_LEN + len > FZN_START_ROWS_FILE_MAX)
		return 1;
	if (fzn_start_rows_record_fzn_start_row_build(entry, sizeof(entry), 1u, none, row->slot, row->subject, inode, changed,
	                                              bytes, (uint32_t)len, &wrote)
	            != SITU_OK)
		return 1;
	situ_msg_init(&msg, entry, wrote);
	if (fzn_start_rows_record_fzn_start_row_view(&msg, 0u, wrote, &v) != SITU_OK
	    || !check_of(r, fzn_start_rows_record_fzn_start_row_check_ptr(v), entry, wrote))
		return 0;
	if (fwrite(entry, 1u, wrote, r->out) != wrote)
		return 0;
	/* WHAT THE FILE IN USE SAYS OF IT stands until the other takes its place, but for what
	 * is blanked there by its place and length alone. */
	row->at_new = r->out_len;
	if (row->state != HELD) {
		row->inode = inode;
		row->changed = changed;
		row->len = (uint32_t)len;
	}
	r->out_len += wrote;
	return 1;
}

/* IT TAKES THE OLD ONE'S PLACE, and the rows let go of are forgotten. */
static int written(fzn_start_rows_t *r)
{
	char path[sizeof(r->path) + 4u];
	size_t i, kept = 0;
	FILE *out = r->out;
	int fd;

	(void)snprintf(path, sizeof(path), "%s.new", r->path);
	r->out = NULL;
	if (fclose(out) != 0 || rename(path, r->path) != 0)
		return given_up(r);
	fd = open(r->path, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		/* IT CANNOT BE BLANKED, and so is not kept. */
		(void)unlink(r->path);
		return given_up(r);
	}
	if (r->fd >= 0)
		(void)close(r->fd);
	r->fd = fd;
	r->held = 0;
	r->short_of = 0;
	r->lost = 0;
	for (i = 0; i < r->n; i++) {
		struct fzn_start_row_at row = r->rows[i];

		if (row.state == GONE)
			continue;
		row.state = row.at_new ? HELD : NAMED;
		row.at = row.at_new;
		row.at_new = 0;
		if (row.state == HELD)
			r->held++;
		else
			r->short_of++;
		r->rows[kept++] = row;
	}
	r->n = kept;
	index_anew(r);
	r->out_len = 0;
	return 0;
}

int fzn_start_rows_write(fzn_start_rows_t *r, unsigned budget_ms)
{
	const uint64_t began = ms_now();
	char path[sizeof(r->path) + 4u];
	uint8_t head[FZN_START_ROWS_RECORD_FZN_START_ROWS_SIZE_FIXED];
	uint32_t wrote = 0;
	int fd;

	if (!r->store || r->starting || !r->path[0])
		return -1;
	if (!r->out) {
		(void)snprintf(path, sizeof(path), "%s.new", r->path);
		r->next = 0;
		if (r->out_len)
			(void)given_up(r);
		if ((fd = open(path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) < 0)
			return -1;
		if (!(r->out = fdopen(fd, "r+b"))) {
			(void)close(fd);
			return given_up(r);
		}
		if (fzn_start_rows_record_fzn_start_rows_build(head, sizeof(head), FILE_VERSION, &wrote) != SITU_OK
		    || fwrite(head, 1u, wrote, r->out) != wrote)
			return given_up(r);
		r->out_len = wrote;
	}
	while (r->next < r->n) {
		struct fzn_start_row_at *row = &r->rows[r->next++];

		if (row->state != GONE && !write_one(r, row))
			return given_up(r);
		if (ms_now() - began >= budget_ms && r->next < r->n)
			return 1;
	}
	return written(r);
}

void fzn_start_rows_close(fzn_start_rows_t *r)
{
	if (!r || !r->store)
		return;
	if (r->out)
		(void)given_up(r);
	let_go(r);
	free(r->rows);
	free(r->index);
	r->rows = NULL;
	r->index = NULL;
	r->n = r->room = r->index_len = 0;
	r->held = r->short_of = 0;
	memset(r->kinds, 0, sizeof(r->kinds));
}
