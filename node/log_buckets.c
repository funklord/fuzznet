/* See log_buckets.h. */

#define _POSIX_C_SOURCE 200809L

#include "log_buckets.h"

#include "../log/copy.h"
#include "../log/pack.h"
#include "../messages/line.h"
#include "../hex/hex.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PATH_MAX_ 1024u
/* Of those let go of before sec 2261, how many a scan moves: each is a row or so written. */
#define HEADS_A_SCAN 64u


static void hex_of(const uint8_t *in, size_t n, char *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		fzn_hex_byte(in[i], out + 2u * i);
	}
	out[2u * n] = '\0';
}

int fzn_log_buckets_init(fzn_log_buckets_t *lb, const fzn_buckets_t *b, const char *dir,
                         const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                         const uint8_t self[32])
{
	size_t n;

	if (!lb || !b || !dir || !hash || !hash->hash || !sign || !self)
		return 0;
	n = strlen(dir);
	if (n == 0u || n >= sizeof(lb->dir))
		return 0;
	memset(lb, 0, sizeof(*lb));
	lb->b = b;
	memcpy(lb->dir, dir, n + 1u);
	lb->hash = hash;
	lb->sign = sign;
	memcpy(lb->self, self, 32u);
	lb->copy_floor = FZN_LOG_BUCKETS_COPY_FLOOR;
	lb->verify_step = FZN_LOG_BUCKETS_VERIFY_STEP;
	lb->sweep_most = FZN_LOG_BUCKETS_SWEEP_MOST;
	return 1;
}

uint64_t fzn_log_buckets_copy_max(const fzn_log_buckets_t *lb, const uint8_t subject[32])
{
	/* A STATED SIZE PAST WHAT A SETTING HOLDS is held to it, so the sum
	 * cannot wrap. */
	uint64_t stated = lb && lb->segment_of && subject ? lb->segment_of(lb->segment_ctx, subject)
	                                                  : 0u,
	         floor = lb ? lb->copy_floor : FZN_LOG_BUCKETS_COPY_FLOOR;

	if (stated > FZN_LOG_BUCKETS_STATED_MAX)
		stated = FZN_LOG_BUCKETS_STATED_MAX;
	return (stated > floor ? stated : floor) + FZN_ENTRY_LINE_MAX + FZN_LOG_PACK_TAIL_MAX;
}

void fzn_log_buckets_close(fzn_log_buckets_t *lb)
{
	if (!lb)
		return;
	fzn_buckets_let_go_free(&lb->let_go);
	free(lb->staging);
	lb->staging = NULL;
	lb->staging_cap = lb->staged = 0;
	if (lb->parked) {
		fzn_log_pack_verify_end(&lb->verifying);
		(void)remove(lb->parked_tmp);
		lb->parked = 0;
	}
}

/* ---- refs ------------------------------------------------------------------ */

/* A REF, read: its file's path into `path`, and the segment's name. `o/NAME`
 * is this host's own; `c/HOSTHEX/NAME` a copy. 0 for anything else. */
static int ref_path(const fzn_log_buckets_t *lb, const uint8_t *ref, size_t ref_len,
                    char path[PATH_MAX_], const char **name, size_t *name_len)
{
	char r[FZN_BUCKETS_REF_MAX + 1u];
	int k;

	if (ref_len == 0u || ref_len > FZN_BUCKETS_REF_MAX)
		return 0;
	memcpy(r, ref, ref_len);
	r[ref_len] = '\0';
	if (memchr(r, '\0', ref_len))
		return 0;
	if (ref_len > 2u && r[0] == 'o' && r[1] == '/') {
		*name = (const char *)ref + 2;
		*name_len = ref_len - 2u;
		if (!fzn_log_copy_packed_time(r + 2))
			return 0;
		k = snprintf(path, PATH_MAX_, "%s/%s", lb->dir, r + 2);
		/* ARCHIVED, sec 588: moved to the fossil class, still this
		 * host's and still held. */
		if (k > 0 && (size_t)k < PATH_MAX_ && lb->archive[0] && access(path, F_OK) != 0)
			k = snprintf(path, PATH_MAX_, "%s/%s", lb->archive, r + 2);
	} else if (ref_len > 67u && r[0] == 'c' && r[1] == '/' && r[66] == '/') {
		size_t i;

		for (i = 2; i < 66u; i++)
			if (fzn_hex_digit_lower(r[i]) < 0)
				return 0;
		*name = (const char *)ref + 67;
		*name_len = ref_len - 67u;
		if (!fzn_log_copy_packed_time(r + 67))
			return 0;
		r[66] = '\0';
		k = snprintf(path, PATH_MAX_, "%s/copy/%s/%s", lb->dir, r + 2, r + 67);
		/* A COPY ARCHIVED, sec 590: archive/copy/HOSTHEX/, still held. */
		if (k > 0 && (size_t)k < PATH_MAX_ && lb->archive[0] && access(path, F_OK) != 0)
			k = snprintf(path, PATH_MAX_, "%s/copy/%s/%s", lb->archive, r + 2, r + 67);
	} else {
		return 0;
	}
	return k > 0 && (size_t)k < PATH_MAX_ && *name_len <= FZN_LOG_BUCKETS_NAME_MAX;
}

/* ---- reading ------------------------------------------------------------------ */

/* `n` bytes of the item `ref` names from `offset`: its head -- the name's
 * length and the name -- then the file's bytes. The file read with pread on
 * each call: a piece is a few KiB, and nothing here outlives the call. */
static int item_read(void *ctx, const uint8_t *ref, size_t ref_len, uint64_t offset,
                     uint8_t *out, size_t n)
{
	fzn_log_buckets_t *lb = (fzn_log_buckets_t *)ctx;
	char path[PATH_MAX_];
	const char *name;
	size_t name_len, head;
	int fd;

	if (!lb || !out || !ref_path(lb, ref, ref_len, path, &name, &name_len))
		return 0;
	head = 1u + name_len;
	while (n && offset < head) {
		*out++ = offset == 0u ? (uint8_t)name_len : (uint8_t)name[offset - 1u];
		offset++;
		n--;
	}
	if (!n)
		return 1;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	while (n) {
		ssize_t got = pread(fd, out, n, (off_t)(offset - head));

		if (got <= 0) {
			(void)close(fd);
			return 0;
		}
		out += got;
		offset += (uint64_t)got;
		n -= (size_t)got;
	}
	return close(fd) == 0;
}

/* ---- this host's own segments ------------------------------------------------- */

/* The whole file at `path` after a head naming `name`, as an item, into a
 * buffer this allocates: its length in `*len`, NULL on failure or past
 * FZN_BUCKETS_LARGE_MAX. */
static uint8_t *item_of_file(const char *path, const char *name, size_t *len)
{
	size_t name_len = strlen(name), at, size;
	struct stat st;
	uint8_t *item;
	FILE *f;

	if (name_len > FZN_LOG_BUCKETS_NAME_MAX || stat(path, &st) != 0 || st.st_size < 0
	    || (uint64_t)st.st_size + 1u + name_len > FZN_BUCKETS_LARGE_MAX)
		return NULL;
	size = (size_t)st.st_size;
	item = malloc(1u + name_len + size + 1u);
	if (!item)
		return NULL;
	item[0] = (uint8_t)name_len;
	memcpy(item + 1, name, name_len);
	at = 1u + name_len;
	f = fopen(path, "rb");
	if (!f || fread(item + at, 1u, size, f) != size) {
		if (f)
			(void)fclose(f);
		free(item);
		return NULL;
	}
	(void)fclose(f);
	*len = at + size;
	return item;
}

/* EVERY ITEM WHOSE FILE IS GONE, let go, sec 572: a segment this host's rules removed, or a
 * copy the copy rules did. Its id stays in its bucket, served as not held.
 *
 * AS MANY AS `sweep_most` A SCAN, sec 2264, the next from where this one stopped: a host that
 * keeps a thousand others' logs asked after each of them, and of all it ever let go, every
 * round. A file found gone a round or some later costs a peer that asks for it an answer. */
static int sweep(fzn_log_buckets_t *lb, size_t *let_go)
{
	/* GROWN TO FIT, sec 791: a bucket per source a month accrues for ever. */
	static fzn_bucket_t *buckets;
	static size_t room;
	size_t n = 0, k, first = 0, left = lb->sweep_most, turn, n_gone = 0, cap_gone = 0, went = 0;
	uint8_t (*gone)[FZN_BUCKETS_ID_LEN] = NULL;
	int ok = 1;

	/* THE FILES OF THOSE LET GO BEFORE sec 2261, as the records' are. */
	if (lb->let_go.n_heads)
		(void)fzn_buckets_heads_move(lb->b, FZN_BUCKETS_LOGS, &lb->let_go, HEADS_A_SCAN, NULL);
	if (fzn_buckets_list_all(lb->b, FZN_BUCKETS_LOGS, &buckets, &room, &n) != FZN_BUCKETS_OK)
		return 0;
	for (k = 0; k < n; k++)
		if (buckets[k].month == lb->sweep_month && memcmp(buckets[k].subject, lb->sweep_subject, FZN_PUBKEY_LEN) == 0)
			first = k;
	/* THE FIRST ONE TWICE: from where the last scan stopped, and at the end what is before. */
	for (turn = 0; n && turn < n + (lb->sweep_at > 0u); turn++) {
		const fzn_bucket_t *const at = &buckets[(first + turn) % n];
		fzn_buckets_walk_t w;
		uint8_t id[FZN_BUCKETS_ID_LEN], ref[FZN_BUCKETS_REF_MAX];
		size_t ref_len = 0;
		int is;

		fzn_buckets_walk_begin(&w, FZN_BUCKETS_LOGS, at->subject, at->month, turn ? 0u : lb->sweep_at);
		while ((is = fzn_buckets_walk_ref(lb->b, &lb->let_go, &w, id, ref, &ref_len)) > 0) {
			char path[PATH_MAX_];
			const char *name;
			size_t name_len = 0;
			struct stat st;

			if (ref_path(lb, ref, ref_len, path, &name, &name_len) && stat(path, &st) != 0 && errno == ENOENT) {
				if (n_gone == cap_gone) {
					const size_t want = cap_gone ? cap_gone * 2u : 64u;
					uint8_t (*more)[FZN_BUCKETS_ID_LEN] = realloc(gone, want * sizeof(*more));

					/* NO ROOM: found again by a later scan. */
					if (!more) {
						ok = 0;
						goto over;
					}
					gone = more;
					cap_gone = want;
				}
				memcpy(gone[n_gone++], id, sizeof(id));
			}
			if (turn == n && w.at >= lb->sweep_at)
				break;
			if (left && !--left) {
				memcpy(lb->sweep_subject, at->subject, FZN_PUBKEY_LEN);
				lb->sweep_month = at->month;
				lb->sweep_at = w.at;
				goto over;
			}
		}
		if (is < 0)
			ok = 0;
	}
over:
	/* TOGETHER, sec 2261: a row written for each few and not for each. */
	if (fzn_buckets_let_go_many(lb->b, FZN_BUCKETS_LOGS, (const uint8_t (*)[FZN_BUCKETS_ID_LEN])gone, n_gone, &went) != FZN_BUCKETS_OK)
		ok = 0;
	if (let_go)
		*let_go += went;
	free(gone);
	return ok;
}

/* THIS HOST'S SEGMENTS IN `dir`, taken: the log directory, or the archive
 * (sec 597) -- a segment packed and archived in one log pass was never in
 * the log directory when a scan looked. 0 when the directory would not
 * read, ENOENT aside, or a store refused. */
static int scan_dir(fzn_log_buckets_t *lb, const char *dir, size_t *taken, size_t *let_go)
{
	struct dirent *e;
	DIR *d;
	int ok = 1;

	d = opendir(dir);
	if (!d)
		return errno == ENOENT;
	while ((e = readdir(d)) != NULL) {
		uint64_t closed = fzn_log_copy_packed_time(e->d_name), held = 0;
		char ref[FZN_BUCKETS_REF_MAX + 1u], path[PATH_MAX_];
		uint8_t id[FZN_BUCKETS_ID_LEN], *item;
		size_t name_len = strlen(e->d_name), len = 0;
		struct stat st;
		int added = 0;

		if (!closed || name_len > FZN_LOG_BUCKETS_NAME_MAX
		    || snprintf(ref, sizeof(ref), "o/%s", e->d_name) >= (int)sizeof(ref)
		    || snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >= (int)sizeof(path)
		    || stat(path, &st) != 0)
			continue;
		/* KNOWN, AT THIS LENGTH: not read again. KNOWN AT ANOTHER -- the
		 * segment repacked under its name (sec 474) -- the old id is let go
		 * before the new is taken, so its bucket never names a file that
		 * no longer hashes to it. sec 572. */
		if (fzn_buckets_by_ref(lb->b, FZN_BUCKETS_LOGS, (const uint8_t *)ref, strlen(ref), id,
		                       &held)
		    == FZN_BUCKETS_OK) {
			uint8_t was[FZN_BUCKETS_REF_MAX];
			size_t was_len = 0;
			uint64_t was_size = 0;
			fzn_buckets_err_t gone;

			/* AT THIS LENGTH AND STILL HELD: nothing new. LET GO, its file
			 * back -- a log directory moved away and back -- it is read
			 * again and, its bytes the same, restored by the taking below. */
			if (held == 1u + name_len + (uint64_t)st.st_size) {
				if (fzn_buckets_ref(lb->b, FZN_BUCKETS_LOGS, id, was, &was_len, &was_size)
				    == FZN_BUCKETS_OK)
					continue;
				goto read;
			}
			gone = fzn_buckets_let_go(lb->b, FZN_BUCKETS_LOGS, id);
			if (gone != FZN_BUCKETS_OK && gone != FZN_BUCKETS_ABSENT)
				ok = 0;
			if (let_go)
				(*let_go)++;
		}
	read:
		item = item_of_file(path, e->d_name, &len);
		if (!item)
			continue;
		if (!fzn_buckets_id(lb->hash, item, len, id)
		    || fzn_buckets_add_ref(lb->b, FZN_BUCKETS_LOGS, lb->self,
		                           fzn_message_epoch_of(closed / 1000u), id, len,
		                           (const uint8_t *)ref, strlen(ref), &added)
		               != FZN_BUCKETS_OK)
			ok = 0;
		free(item);
		if (taken && added)
			(*taken)++;
	}
	(void)closedir(d);
	return ok;
}

int fzn_log_buckets_scan(fzn_log_buckets_t *lb, size_t *taken, size_t *let_go)
{
	int ok;

	if (taken)
		*taken = 0;
	if (let_go)
		*let_go = 0;
	if (!lb || !lb->b)
		return 0;
	/* THE DIRECTORY ANOTHER KEEPS, sec 1993: its segments are the
	 * keeper's to offer, so only what is held is swept. */
	if (lb->kept_elsewhere)
		return sweep(lb, let_go);
	ok = scan_dir(lb, lb->dir, taken, let_go);
	if (lb->archive[0])
		ok = scan_dir(lb, lb->archive, taken, let_go) && ok;
	return sweep(lb, let_go) && ok;
}

/* ---- keeping another's, or this host's own come back ------------------------ */

/* A COPY'S CHECK ENDED: kept, renamed into place and taken, when it held
 * and its trailer is signed by its subject; its file let go otherwise. */
static fzn_node_apply_outcome_t verified(fzn_log_buckets_t *lb, fzn_log_pack_err_t err,
                                         const char *named, int is_signed, const uint8_t key[32],
                                         const uint8_t subject[32], uint32_t month,
                                         const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t len,
                                         const char *tmp, const char *path, const char *ref)
{
	/* NO SIGNER UNTIL ONE IS READ: an unsigned trailer writes none. NOR ANOTHER SEGMENT OF THE SAME HOST'S, sec 2210: true, signed, and put in the place
	 * of the one whose name it is offered under. */
	if (err != FZN_LOG_PACK_OK || !is_signed || memcmp(key, subject, 32u) != 0
	    || (named[0] && strcmp(named, strrchr(path, '/') + 1) != 0)) {
		(void)remove(tmp);
		return FZN_NODE_APPLY_REFUSED;
	}
	if (rename(tmp, path) != 0) {
		(void)remove(tmp);
		return FZN_NODE_APPLY_NOT_SAVED;
	}
	return fzn_buckets_add_ref(lb->b, FZN_BUCKETS_LOGS, subject, month, id, len,
	                           (const uint8_t *)ref, strlen(ref), NULL)
	                       == FZN_BUCKETS_OK
	               ? FZN_NODE_APPLY_APPLIED
	               : FZN_NODE_APPLY_NOT_SAVED;
}

int fzn_log_buckets_verify_step(fzn_log_buckets_t *lb, fzn_node_apply_outcome_t *outcome)
{
	uint8_t next[32], key[32];
	fzn_log_pack_err_t err;
	fzn_node_apply_outcome_t out;
	int is_signed = 0, done = 0;

	if (outcome)
		*outcome = FZN_NODE_APPLY_WAITING;
	if (!lb || !lb->parked)
		return 0;
	memset(key, 0, sizeof(key));
	err = fzn_log_pack_verify_step(&lb->verifying, lb->verify_step, &done, next,
	                               &is_signed, key);
	if (err == FZN_LOG_PACK_OK && !done)
		return 1;
	lb->parked = 0;
	out = verified(lb, err, lb->verifying.named, is_signed, key, lb->parked_subject, lb->parked_month,
	               lb->parked_id, lb->parked_len, lb->parked_tmp, lb->parked_path, lb->parked_ref);
	if (outcome)
		*outcome = out;
	return 0;
}

/* KEEP `item` -- a segment named in its head -- as `subject`'s, of `month`:
 * written beside the copies, checked signed by `subject`, renamed into
 * place and taken. Its id, `id`, the caller has checked. */
static fzn_node_apply_outcome_t keep(fzn_log_buckets_t *lb, const uint8_t subject[32],
                                     uint32_t month, const uint8_t *item, size_t len,
                                     const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	char name[FZN_LOG_BUCKETS_NAME_MAX + 1u], host[65], dir[PATH_MAX_], path[PATH_MAX_],
	        tmp[PATH_MAX_ + 8u], ref[FZN_BUCKETS_REF_MAX + 1u];
	static fzn_log_pack_verifying_t spare;
	fzn_log_pack_verifying_t *v;
	fzn_log_pack_err_t err;
	uint8_t prev[32], next[32], key[32];
	size_t name_len, body;
	uint64_t closed;
	int is_signed = 0, done = 0;
	FILE *f;

	if (len < 2u || (name_len = item[0]) == 0u || name_len > FZN_LOG_BUCKETS_NAME_MAX
	    || len <= 1u + name_len)
		return FZN_NODE_APPLY_REFUSED;
	memcpy(name, item + 1, name_len);
	name[name_len] = '\0';
	closed = fzn_log_copy_packed_time(name);
	/* A SEGMENT, OF THE MONTH IT WAS OFFERED UNDER. */
	if (!closed || memchr(name, '\0', name_len) || fzn_message_epoch_of(closed / 1000u) != month)
		return FZN_NODE_APPLY_REFUSED;
	hex_of(subject, 32u, host);
	if (snprintf(dir, sizeof(dir), "%s/copy/%s", lb->dir, host) >= (int)sizeof(dir)
	    || snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path)
	    || snprintf(tmp, sizeof(tmp), "%s/.%s.new", dir, name) >= (int)sizeof(tmp)
	    || snprintf(ref, sizeof(ref), "c/%s/%s", host, name) >= (int)sizeof(ref))
		return FZN_NODE_APPLY_REFUSED;
	/* THE COPY BEING VERIFIED, offered again -- or another under its name,
	 * whose file would be written over the one being read -- is waited
	 * for, not written. */
	if (lb->parked && (memcmp(lb->parked_id, id, FZN_BUCKETS_ID_LEN) == 0
	                   || strcmp(lb->parked_tmp, tmp) == 0))
		return FZN_NODE_APPLY_WAITING;
	if (!fzn_log_copy_make_dir(dir))
		return FZN_NODE_APPLY_NOT_SAVED;
	body = len - 1u - name_len;
	f = fopen(tmp, "wb");
	if (!f)
		return FZN_NODE_APPLY_NOT_SAVED;
	if (fwrite(item + 1u + name_len, 1u, body, f) != body || fflush(f) != 0
	    || fsync(fileno(f)) != 0) {
		(void)fclose(f);
		(void)remove(tmp);
		return FZN_NODE_APPLY_NOT_SAVED;
	}
	(void)fclose(f);
	/* SIGNED BY ITS SUBJECT, from the prev its own trailer names, and no
	 * larger unpacked than its subject could have written (sec 750): one
	 * step's worth here, the rest in steps (sec 751). A COPY BEING VERIFIED
	 * ALREADY keeps its place; this one is tried within a step on a
	 * verifier of its own, and let go if it needs more, to be offered
	 * again. */
	v = lb->parked ? &spare : &lb->verifying;
	if (fzn_log_pack_trailer_prev(tmp, prev) != FZN_LOG_PACK_OK
	    || fzn_log_pack_verify_begin(v, tmp, prev, lb->hash, lb->sign,
	                                 fzn_log_buckets_copy_max(lb, subject))
	               != FZN_LOG_PACK_OK) {
		(void)remove(tmp);
		return FZN_NODE_APPLY_REFUSED;
	}
	memset(key, 0, sizeof(key));
	err = fzn_log_pack_verify_step(v, lb->verify_step, &done, next, &is_signed, key);
	if (err == FZN_LOG_PACK_OK && !done) {
		if (v == &spare) {
			fzn_log_pack_verify_end(v);
			(void)remove(tmp);
			return FZN_NODE_APPLY_WAITING;
		}
		lb->parked = 1;
		memcpy(lb->parked_subject, subject, 32u);
		memcpy(lb->parked_id, id, FZN_BUCKETS_ID_LEN);
		lb->parked_month = month;
		lb->parked_len = len;
		snprintf(lb->parked_tmp, sizeof(lb->parked_tmp), "%s", tmp);
		snprintf(lb->parked_path, sizeof(lb->parked_path), "%s", path);
		snprintf(lb->parked_ref, sizeof(lb->parked_ref), "%s", ref);
		return FZN_NODE_APPLY_WAITING;
	}
	return verified(lb, err, v->named, is_signed, key, subject, month, id, len, tmp, path, ref);
}

static fzn_node_apply_outcome_t item_file(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
                                          uint32_t month, const uint8_t *item, size_t len)
{
	fzn_log_buckets_t *lb = (fzn_log_buckets_t *)ctx;
	uint8_t id[FZN_BUCKETS_ID_LEN];

	if (!lb || !fzn_buckets_id(lb->hash, item, len, id))
		return FZN_NODE_APPLY_REFUSED;
	return keep(lb, subject, month, item, len, id);
}

static int item_stage(void *ctx, const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t total,
                      uint64_t offset, const uint8_t *bytes, size_t n)
{
	fzn_log_buckets_t *lb = (fzn_log_buckets_t *)ctx;

	if (!lb || total == 0u || total > FZN_BUCKETS_LARGE_MAX)
		return 0;
	/* A PIECE AT 0 BEGINS AN ITEM afresh, whatever was staged. */
	if (offset == 0u) {
		if (lb->staging_cap < total) {
			uint8_t *grown = realloc(lb->staging, (size_t)total);

			if (!grown)
				return 0;
			lb->staging = grown;
			lb->staging_cap = (size_t)total;
		}
		memcpy(lb->stage_id, id, FZN_BUCKETS_ID_LEN);
		lb->stage_total = total;
		lb->staged = 0;
	}
	if (memcmp(lb->stage_id, id, FZN_BUCKETS_ID_LEN) != 0 || total != lb->stage_total
	    || offset != lb->staged || n > total - offset)
		return 0;
	memcpy(lb->staging + offset, bytes, n);
	lb->staged += n;
	return 1;
}

static fzn_node_apply_outcome_t item_finish(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
                                            uint32_t month, const uint8_t id[FZN_BUCKETS_ID_LEN],
                                            uint64_t total)
{
	fzn_log_buckets_t *lb = (fzn_log_buckets_t *)ctx;
	uint8_t got[FZN_BUCKETS_ID_LEN];

	/* THE WHOLE, ITS ID'S: this module holds the bytes, so the check is
	 * here. */
	if (!lb || lb->staged != total || lb->stage_total != total
	    || memcmp(lb->stage_id, id, FZN_BUCKETS_ID_LEN) != 0
	    || !fzn_buckets_id(lb->hash, lb->staging, lb->staged, got)
	    || memcmp(got, id, FZN_BUCKETS_ID_LEN) != 0)
		return FZN_NODE_APPLY_REFUSED;
	lb->staged = 0;
	return keep(lb, subject, month, lb->staging, (size_t)total, id);
}

/* ---- wanted -------------------------------------------------------------------- */

/* WHETHER A MONTH IS HELD BY `rules`, judged at the month's end by what
 * does not depend on the program: the log policy, an age prune of every
 * program, and any keep -- an age keep within its age, a count or size
 * keep counted as covering, since only the segments themselves could say
 * it does not. Entry rules thin a segment and never remove it whole. */
static int month_held(const fzn_retain_rule_t *rules, size_t n, uint32_t month, uint64_t now_us)
{
	uint64_t end_us = fzn_message_epoch_start(month + 1u) * 1000u;
	uint64_t age = now_us > end_us ? now_us - end_us : 0u;
	int kept = 0, pruned = 0;
	size_t i;

	for (i = 0; i < n; i++) {
		const fzn_retain_rule_t *r = &rules[i];

		if (r->kind == FZN_RETAIN_POLICY || r->data != FZN_RETAIN_LOG
		    || fzn_retain_rule_selects_entries(r))
			continue;
		if (r->kind == FZN_RETAIN_KEEP)
			kept |= r->limit != FZN_RETAIN_AGE || age <= r->value;
		else if (r->limit == FZN_RETAIN_AGE && age > r->value && strcmp(r->program, "*") == 0)
			pruned = 1;
	}
	return kept || (!pruned && !fzn_retain_policy_drops(rules, n, FZN_RETAIN_LOG));
}

static int item_wanted(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	static fzn_retain_rule_t source[FZN_RETAIN_RULES_MAX];
	fzn_log_buckets_t *lb = (fzn_log_buckets_t *)ctx;
	size_t n;

	if (!lb)
		return 1;
	/* NO COPY WANTED IN A DIRECTORY ANOTHER KEEPS, sec 1993, fetched or
	 * pushed: two programs landing one copy wrote one staging name over
	 * each other. */
	if (lb->kept_elsewhere)
		return 0;
	if (memcmp(subject, lb->self, 32u) == 0)
		return month_held(lb->own_rules, lb->own_rules ? lb->n_own : 0u, month, lb->now_us);
	if (!lb->copy_rules || lb->n_copy > FZN_RETAIN_RULES_MAX)
		return month_held(NULL, 0u, month, lb->now_us);
	n = fzn_retain_select_source(lb->copy_rules, lb->n_copy, subject, source);
	return month_held(source, n, month, lb->now_us);
}

int fzn_log_buckets_holder(const fzn_log_buckets_t *lb, const uint8_t subject[32], uint32_t month,
                           fzn_retain_rule_t *rule)
{
	static fzn_retain_rule_t source[FZN_RETAIN_RULES_MAX];
	const fzn_retain_rule_t *rules;
	uint64_t end_us, age;
	size_t i, reach;

	if (!lb || !subject || !rule)
		return 0;
	if (memcmp(subject, lb->self, 32u) == 0) {
		rules = lb->own_rules;
		reach = lb->own_rules ? lb->n_own : 0u;
	} else {
		if (!lb->copy_rules || lb->n_copy > FZN_RETAIN_RULES_MAX)
			return 0;
		reach = fzn_retain_select_source(lb->copy_rules, lb->n_copy, subject, source);
		rules = source;
	}
	/* AS `month_held` JUDGES IT, the keep first: a keep holds what a prune
	 * would let go. */
	end_us = fzn_message_epoch_start(month + 1u) * 1000u;
	age = lb->now_us > end_us ? lb->now_us - end_us : 0u;
	for (i = 0; i < reach; i++) {
		const fzn_retain_rule_t *r = &rules[i];

		if (r->kind == FZN_RETAIN_KEEP && r->data == FZN_RETAIN_LOG && !fzn_retain_rule_selects_entries(r)
		    && (r->limit != FZN_RETAIN_AGE || age <= r->value)) {
			*rule = *r;
			return 1;
		}
	}
	for (i = 0; i < reach; i++)
		if (rules[i].kind == FZN_RETAIN_POLICY && rules[i].data == FZN_RETAIN_LOG && !rules[i].drop) {
			*rule = rules[i];
			return 1;
		}
	return 0;
}

void fzn_log_buckets_filer(fzn_log_buckets_t *lb, fzn_reconcile_filer_t *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->file = item_file;
	out->wanted = item_wanted;
	out->ctx = lb;
	out->stage = item_stage;
	out->finish = item_finish;
	out->read = item_read;
}
