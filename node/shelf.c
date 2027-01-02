/* See shelf.h. */

#define _POSIX_C_SOURCE 200809L

#include "shelf.h"

#include "../fault/fault.h"
#include "../wire/bytes.h"
#include "../hex/hex.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

_Static_assert(FZN_NODE_SHELF_SPAN <= FZN_MSG_MAX_SPAN,
               "a shelf span is past what one DATA may carry");
_Static_assert(FZN_NODE_SHELF_WANTS > 0u, "a shelf remembers no wants");

#define ROOT_HEX (FZN_BLOB_HASH_LEN * 2u)
#define REF_HEX (FZN_NOTE_BLOB_REF_LEN * 2u)


/* A TEXT IN RAM, sec 919: a spool's slots and bitmap, as the disk would have them. */
typedef struct fzn_node_shelf_ram {
	struct fzn_node_shelf_ram *newer;
	uint8_t root[FZN_BLOB_HASH_LEN];
	uint64_t length;
	uint64_t leaves;
	int own; /* sealed here: no peer has it to send again */
	int asked; /* a fetch waits on a peer for more of it, sec 2193 */
	uint8_t present[FZN_NOTE_TEXT_PRESENT_LEN];
	fzn_spool_ops_t ops;
	size_t size;
	uint8_t slots[];
} ram_t;

/* One blob held open: the file or the text in RAM, the spool over it, its bitmap. */
typedef struct held {
	fzn_spool_file_t file;
	fzn_spool_t spool;
	ram_t *ram;
	uint8_t present[FZN_NOTE_TEXT_PRESENT_LEN];
	uint64_t length;
	uint64_t leaves;
	size_t last;
} held_t;

const char *fzn_node_shelf_err_str(fzn_node_shelf_err_t err)
{
	switch (err) {
	case FZN_NODE_SHELF_OK:
		return "ok";
	case FZN_NODE_SHELF_ERR_MALFORMED:
		return "malformed";
	case FZN_NODE_SHELF_ERR_ABSENT:
		return "not all here";
	case FZN_NODE_SHELF_ERR_STORE:
		return "the disk refused";
	case FZN_NODE_SHELF_ERR_NO_ANSWER:
		return "the peer did not answer";
	case FZN_NODE_SHELF_ERR_SHAPE:
		return "the peer's answer does not parse";
	case FZN_NODE_SHELF_ERR_UNVERIFIED:
		return "the peer's leaves do not prove";
	case FZN_NODE_SHELF_ERR_TEXT:
		return "the text refused";
	case FZN_NODE_SHELF_ERR_FULL:
		return "no room for another want";
	}
	return "unknown";
}

static void to_hex(const uint8_t *bytes, size_t len, char *out)
{
	size_t i;

	for (i = 0; i < len; i++) {
		fzn_hex_byte(bytes[i], out + i * 2u);
	}
	out[len * 2u] = '\0';
}

static int from_hex(const uint8_t *text, size_t text_len, uint8_t *out, size_t len)
{
	size_t i;

	if (text_len != len * 2u)
		return 0;
	for (i = 0; i < text_len; i++) {
		const int at = fzn_hex_digit_lower(text[i]);

		if (at < 0)
			return 0;
		if (i % 2u == 0u)
			out[i / 2u] = (uint8_t)(at << 4);
		else
			out[i / 2u] |= (uint8_t)at;
	}
	return 1;
}

/* `<dir>/<root hex><suffix>`. */
static int path_of(const fzn_node_shelf_t *shelf, const uint8_t root[FZN_BLOB_HASH_LEN],
                   const char *suffix, char out[FZN_SPOOL_FILE_PATH_MAX])
{
	char hex[ROOT_HEX + 1u];
	int n;

	to_hex(root, FZN_BLOB_HASH_LEN, hex);
	n = snprintf(out, FZN_SPOOL_FILE_PATH_MAX, "%s/%s%s", shelf->dir, hex, suffix);
	return n > 0 && (size_t)n < FZN_SPOOL_FILE_PATH_MAX;
}

static int read_length(const char *path, uint64_t *length)
{
	uint8_t bytes[8];
	FILE *f = fopen(path, "rb");
	size_t got;

	if (!f)
		return 0;
	got = fread(bytes, 1u, sizeof(bytes), f);
	(void)fclose(f);
	if (got != sizeof(bytes))
		return 0;
	*length = fzn_get_be64(bytes);
	return 1;
}

/* Written aside and renamed, so a reader never sees half a length. */
static int write_length(const fzn_node_shelf_t *shelf, const uint8_t root[FZN_BLOB_HASH_LEN],
                        uint64_t length)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], tmp[FZN_SPOOL_FILE_PATH_MAX];
	uint8_t bytes[8];
	int fd, ok;

	if (!path_of(shelf, root, ".len", path) || !path_of(shelf, root, ".len.new", tmp))
		return 0;
	fzn_put_be64(bytes, length);
	/* 0600, as the spool beside it is (`spool/spool_file.h`). */
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return 0;
	ok = write(fd, bytes, sizeof(bytes)) == (ssize_t)sizeof(bytes);
	ok = (close(fd) == 0) && ok;
	return ok && rename(tmp, path) == 0;
}

/* The text length's geometry, within what the shelf holds. */
static int geometry(uint64_t length, uint64_t *leaves, size_t *last)
{
	return length > 0u && length <= FZN_NOTE_TEXT_MAX
	       && fzn_blob_geometry(length, leaves, last) == FZN_BLOB_OK && *leaves > 0u
	       && *leaves <= FZN_NOTE_TEXT_LEAVES_MAX;
}

/* A leaf's true sealed length, which a spool does not keep. */
static size_t sealed_len_of(const held_t *h, uint64_t index)
{
	return (index + 1u == h->leaves ? h->last : (size_t)FZN_BLOB_LEAF_SIZE)
	       + FZN_BLOB_LEAF_OVERHEAD;
}

/* ---- texts in RAM, sec 919 ------------------------------------------------ */

static int ram_read(void *ctx, uint64_t offset, uint8_t *out, size_t len)
{
	const ram_t *r = ctx;

	if (offset > r->size || len > r->size - offset)
		return 0;
	memcpy(out, r->slots + offset, len);
	return 1;
}

static int ram_write(void *ctx, uint64_t offset, const uint8_t *bytes, size_t len)
{
	ram_t *r = ctx;

	if (offset > r->size || len > r->size - offset)
		return 0;
	memcpy(r->slots + offset, bytes, len);
	return 1;
}

static int ram_sync(void *ctx)
{
	(void)ctx;
	return 1;
}

static ram_t *ram_find(const fzn_node_shelf_t *shelf, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	ram_t *r;

	for (r = shelf->ram; r; r = r->newer)
		if (memcmp(r->root, root, FZN_BLOB_HASH_LEN) == 0)
			return r;
	return NULL;
}

/* Take `r`, whose elder is `before` or NULL, off the list and let it go. */
static void ram_drop(fzn_node_shelf_t *shelf, ram_t *before, ram_t *r)
{
	if (before)
		before->newer = r->newer;
	else
		shelf->ram = r->newer;
	if (shelf->ram_newest == r)
		shelf->ram_newest = before;
	shelf->ram_texts--;
	shelf->ram_bytes -= r->size;
	if (shelf->release)
		shelf->release(r);
	else
		free(r);
}

static void ram_forget(fzn_node_shelf_t *shelf, ram_t *gone)
{
	ram_t *r, *before = NULL;

	for (r = shelf->ram; r && r != gone; before = r, r = r->newer)
		;
	if (r)
		ram_drop(shelf, before, r);
}

/* The oldest text a peer can send again given up. 0 when none is here. */
static int ram_shed_one(fzn_node_shelf_t *shelf)
{
	ram_t *r, *before = NULL;

	for (r = shelf->ram; r; before = r, r = r->newer)
		if (!r->own && !r->asked) {
			ram_drop(shelf, before, r);
			shelf->ram_dropped++;
			return 1;
		}
	return 0;
}

/* ROOM FOR A TEXT of `length`, not yet on the list. `own` says it has no other copy. */
static ram_t *ram_new(fzn_node_shelf_t *shelf, uint64_t length, int own)
{
	size_t last = 0, size;
	uint64_t leaves = 0;
	ram_t *r = NULL;

	if (!geometry(length, &leaves, &last))
		return NULL;
	size = (size_t)leaves * FZN_BLOB_SEALED_MAX;
	while (shelf->ram_bytes + size > shelf->ram_budget)
		if (!ram_shed_one(shelf))
			return NULL;
	while (!FZN_FAULT_RAM()
	       || !(r = shelf->alloc ? shelf->alloc(sizeof(*r) + size)
	                             : malloc(sizeof(*r) + size)))
		if (!ram_shed_one(shelf))
			return NULL;
	memset(r, 0, sizeof(*r) + size);
	r->length = length;
	r->leaves = leaves;
	r->own = own;
	r->size = size;
	r->ops.read_at = ram_read;
	r->ops.write_at = ram_write;
	r->ops.sync = ram_sync;
	r->ops.ctx = r;
	return r;
}

static void ram_link(fzn_node_shelf_t *shelf, ram_t *r)
{
	if (shelf->ram_newest)
		shelf->ram_newest->newer = r;
	else
		shelf->ram = r;
	shelf->ram_newest = r;
	shelf->ram_texts++;
	shelf->ram_bytes += r->size;
}

/* A spool over `r`, into `h`. */
static int ram_hold(ram_t *r, held_t *h)
{
	h->ram = r;
	h->length = r->length;
	return geometry(r->length, &h->leaves, &h->last)
	       && fzn_spool_open(&h->spool, r->root, r->leaves, r->present, sizeof(r->present),
	                         &r->ops)
	                  == FZN_SPOOL_OK;
}

/* What a checkpoint is, for either home: a text in RAM has its bitmap there. */
static fzn_spool_err_t held_checkpoint(const held_t *h)
{
	return h->ram ? FZN_SPOOL_OK : fzn_spool_file_checkpoint(&h->file, &h->spool);
}

/* Open the blob `root` for reading, whole or not. ABSENT without opening
 * anything when there is no sidecar for it, or its length is missing or
 * disagrees with the sidecar about the leaf count. */
static fzn_node_shelf_err_t open_held(const fzn_node_shelf_t *shelf,
                                      const uint8_t root[FZN_BLOB_HASH_LEN], held_t *h)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], len_path[FZN_SPOOL_FILE_PATH_MAX];
	const fzn_spool_ops_t *ops;
	uint64_t leaves = 0;
	ram_t *r;

	memset(h, 0, sizeof(*h));
	h->file.fd = -1;
	if ((r = ram_find(shelf, root)) != NULL)
		return ram_hold(r, h) ? FZN_NODE_SHELF_OK : FZN_NODE_SHELF_ERR_STORE;
	if (!path_of(shelf, root, "", path) || !path_of(shelf, root, ".len", len_path))
		return FZN_NODE_SHELF_ERR_MALFORMED;
	if (fzn_spool_file_leaves(path, root, &leaves) != FZN_SPOOL_OK
	    || !read_length(len_path, &h->length) || !geometry(h->length, &h->leaves, &h->last)
	    || h->leaves != leaves)
		return FZN_NODE_SHELF_ERR_ABSENT;
	ops = fzn_spool_file_reopen(&h->file, path);
	if (!ops)
		return FZN_NODE_SHELF_ERR_STORE;
	(void)fzn_spool_file_resume(&h->file, root, leaves, h->present, sizeof(h->present));
	if (fzn_spool_open(&h->spool, root, leaves, h->present, sizeof(h->present), ops)
	    != FZN_SPOOL_OK) {
		fzn_spool_file_close(&h->file);
		return FZN_NODE_SHELF_ERR_STORE;
	}
	return FZN_NODE_SHELF_OK;
}

/* open_held, and only when every leaf is here. */
static fzn_node_shelf_err_t open_whole(const fzn_node_shelf_t *shelf,
                                       const uint8_t root[FZN_BLOB_HASH_LEN], held_t *h)
{
	fzn_node_shelf_err_t err = open_held(shelf, root, h);

	if (err != FZN_NODE_SHELF_OK)
		return err;
	if (!fzn_spool_complete(&h->spool)) {
		fzn_spool_file_close(&h->file);
		return FZN_NODE_SHELF_ERR_ABSENT;
	}
	return FZN_NODE_SHELF_OK;
}

fzn_node_shelf_err_t fzn_node_shelf_init(fzn_node_shelf_t *shelf, const char *dir,
                                         const fzn_hash_ops_t *hash, const fzn_aead_ops_t *aead,
                                         const fzn_random_ops_t *rng)
{
	size_t n;

	if (!shelf || !dir || !hash || !hash->hash || !aead || !rng)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	n = strlen(dir);
	if (n == 0u || n >= sizeof(shelf->dir))
		return FZN_NODE_SHELF_ERR_MALFORMED;
	memset(shelf, 0, sizeof(*shelf));
	memcpy(shelf->dir, dir, n + 1u);
	shelf->hash = hash;
	shelf->aead = aead;
	shelf->rng = rng;
	shelf->ram_budget = FZN_NODE_SHELF_RAM_BUDGET;
	if (mkdir(dir, 0700) != 0 && errno != EEXIST && errno != EROFS && errno != EACCES
	    && errno != ENOSPC && errno != EDQUOT)
		return FZN_NODE_SHELF_ERR_STORE;
	return FZN_NODE_SHELF_OK;
}

/* THE LENGTH, THEN THE LEAVES, THEN THE SIDECAR: a blob is held from the moment
 * its sidecar appears under its root, so that is last. */
static int publish(const fzn_node_shelf_t *shelf, const uint8_t root[FZN_BLOB_HASH_LEN],
                   uint64_t length, const char *work, const char *work_bits)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], bits[FZN_SPOOL_FILE_PATH_MAX];

	return path_of(shelf, root, "", path) && path_of(shelf, root, ".bits", bits)
	       && write_length(shelf, root, length) && rename(work, path) == 0
	       && rename(work_bits, bits) == 0;
}

/* The working names a text is written under until its root is known. */
static int work_names(const fzn_node_shelf_t *shelf, char work[FZN_SPOOL_FILE_PATH_MAX],
                      char work_bits[FZN_SPOOL_FILE_PATH_MAX])
{
	int n = snprintf(work, FZN_SPOOL_FILE_PATH_MAX, "%s/put", shelf->dir);
	int m = snprintf(work_bits, FZN_SPOOL_FILE_PATH_MAX, "%s/put.bits", shelf->dir);

	if (n <= 0 || (size_t)n >= FZN_SPOOL_FILE_PATH_MAX || m <= 0
	    || (size_t)m >= FZN_SPOOL_FILE_PATH_MAX)
		return 0;
	/* A WORKING NAME LEFT BY A CRASH is replaced, never resumed: it is a
	 * blob under a key nobody kept. */
	(void)remove(work);
	(void)remove(work_bits);
	return 1;
}

/* THE DISK WOULD NOT: sealed into RAM, under the same fresh key a disk's would be. */
static fzn_node_shelf_err_t put_in_ram(fzn_node_shelf_t *shelf, const uint8_t *text, size_t len,
                                       fzn_note_blob_ref_t *ref)
{
	fzn_spool_t spool;
	fzn_note_err_t err;
	ram_t *r = ram_new(shelf, len, 1);

	if (!r)
		return FZN_NODE_SHELF_ERR_STORE;
	err = fzn_note_text_seal(shelf->hash, shelf->aead, shelf->rng, text, len, &r->ops, r->present,
	                         sizeof(r->present), &spool, ref);
	if (err != FZN_NOTE_OK) {
		if (shelf->release)
			shelf->release(r);
		else
			free(r);
		return FZN_NODE_SHELF_ERR_TEXT;
	}
	memcpy(r->root, ref->root, FZN_BLOB_HASH_LEN);
	ram_link(shelf, r);
	return FZN_NODE_SHELF_OK;
}

fzn_node_shelf_err_t fzn_node_shelf_put(fzn_node_shelf_t *shelf, const uint8_t *text, size_t len,
                                        fzn_note_blob_ref_t *ref)
{
	static uint8_t present[FZN_NOTE_TEXT_PRESENT_LEN];
	char work[FZN_SPOOL_FILE_PATH_MAX], work_bits[FZN_SPOOL_FILE_PATH_MAX];
	fzn_spool_file_t file;
	fzn_spool_t spool;
	const fzn_spool_ops_t *ops;
	fzn_note_err_t err;

	if (!shelf || !text || !ref)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	if (!work_names(shelf, work, work_bits))
		return FZN_NODE_SHELF_ERR_MALFORMED;
	file.fd = -1;
	ops = fzn_spool_file_open(&file, work);
	if (!ops)
		return put_in_ram(shelf, text, len, ref);
	err = fzn_note_text_seal(shelf->hash, shelf->aead, shelf->rng, text, len, ops, present,
	                         sizeof(present), &spool, ref);
	if (err != FZN_NOTE_OK) {
		fzn_spool_file_close(&file);
		(void)remove(work);
		return err == FZN_NOTE_ERR_STORE ? put_in_ram(shelf, text, len, ref)
		                                 : FZN_NODE_SHELF_ERR_TEXT;
	}
	if (fzn_spool_file_checkpoint(&file, &spool) != FZN_SPOOL_OK) {
		fzn_spool_file_close(&file);
		(void)remove(work);
		(void)remove(work_bits);
		return put_in_ram(shelf, text, len, ref);
	}
	fzn_spool_file_close(&file);
	if (!publish(shelf, ref->root, len, work, work_bits)) {
		(void)remove(work);
		(void)remove(work_bits);
		return put_in_ram(shelf, text, len, ref);
	}
	return FZN_NODE_SHELF_OK;
}

fzn_node_shelf_err_t fzn_node_shelf_held(const fzn_node_shelf_t *shelf,
                                         const uint8_t root[FZN_BLOB_HASH_LEN],
                                         uint64_t *length)
{
	static held_t h;
	fzn_node_shelf_err_t err;

	if (!shelf || !root || !length)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	err = open_whole(shelf, root, &h);
	if (err != FZN_NODE_SHELF_OK)
		return err;
	*length = h.length;
	fzn_spool_file_close(&h.file);
	return FZN_NODE_SHELF_OK;
}

fzn_node_shelf_err_t fzn_node_shelf_open(const fzn_node_shelf_t *shelf,
                                         const fzn_note_blob_ref_t *ref, uint8_t *out,
                                         size_t out_cap, size_t *out_len,
                                         fzn_note_err_t *text_err)
{
	static held_t h;
	fzn_node_shelf_err_t err;
	fzn_note_err_t terr;

	if (!shelf || !ref || !out || !out_len || !text_err)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	*text_err = FZN_NOTE_OK;
	err = open_whole(shelf, ref->root, &h);
	if (err != FZN_NODE_SHELF_OK)
		return err;
	terr = fzn_note_text_open(shelf->hash, shelf->aead, &h.spool, ref, out, out_cap, out_len);
	fzn_spool_file_close(&h.file);
	if (terr != FZN_NOTE_OK) {
		*text_err = terr;
		return FZN_NODE_SHELF_ERR_TEXT;
	}
	return FZN_NODE_SHELF_OK;
}

/* ---- the server -------------------------------------------------------- */

static size_t say_absent(uint8_t *reply, size_t reply_cap)
{
	static const char ABSENT[] = "absent";

	if (reply_cap < sizeof(ABSENT) - 1u)
		return 0;
	memcpy(reply, ABSENT, sizeof(ABSENT) - 1u);
	return sizeof(ABSENT) - 1u;
}

static size_t answer_have(const fzn_node_shelf_t *shelf, const uint8_t root[FZN_BLOB_HASH_LEN],
                          uint8_t *reply, size_t reply_cap)
{
	static held_t h;
	/* THE COOKIE CARRIES NOTHING: the remote hop authenticated the asker
	 * under its session, so a spoofer cannot ask (shelf.h). */
	static const uint8_t cookie[FZN_MSG_COOKIE_LEN];
	fzn_spool_range_t all;
	size_t len = 0;

	if (open_whole(shelf, root, &h) != FZN_NODE_SHELF_OK)
		return say_absent(reply, reply_cap);
	all.first = 0;
	all.count = h.leaves;
	if (fzn_msg_have_encode(root, h.leaves, cookie, &all, 1u, reply, reply_cap, &len)
	    != FZN_MSG_OK)
		len = 0;
	fzn_spool_file_close(&h.file);
	return len;
}

static size_t answer_want(const fzn_node_shelf_t *shelf, const uint8_t *request,
                          size_t request_len, uint8_t *reply, size_t reply_cap)
{
	static held_t h;
	static uint8_t hashes[FZN_NOTE_TEXT_LEAVES_MAX][FZN_BLOB_HASH_LEN];
	static uint8_t leaves[FZN_NODE_SHELF_SPAN][FZN_BLOB_SEALED_MAX];
	const uint8_t *sealed[FZN_NODE_SHELF_SPAN];
	size_t sealed_len[FZN_NODE_SHELF_SPAN];
	uint8_t proof[FZN_MSG_MAX_PROOF * FZN_BLOB_HASH_LEN];
	uint8_t cookie[FZN_MSG_COOKIE_LEN], root[FZN_BLOB_HASH_LEN];
	uint8_t slot[FZN_BLOB_SEALED_MAX];
	uint64_t first = 0, count = 0, i, n;
	uint32_t transfer = 0;
	unsigned siblings = 0;
	size_t len = 0, got = 0;

	if (fzn_msg_want_parse(request, request_len, &transfer, cookie, root, &first, &count)
	    != FZN_MSG_OK)
		return 0;
	if (open_whole(shelf, root, &h) != FZN_NODE_SHELF_OK)
		return say_absent(reply, reply_cap);
	/* EVERY LEAF'S HASH, at its true length: the proof's siblings are
	 * hashes of leaves the asker did not ask for. */
	for (i = 0; i < h.leaves; i++)
		if (fzn_spool_read(&h.spool, i, slot, sizeof(slot), &got) != FZN_SPOOL_OK
		    || got < sealed_len_of(&h, i)
		    || fzn_blob_leaf_hash(shelf->hash, slot, sealed_len_of(&h, i), hashes[i])
		               != FZN_BLOB_OK)
			goto absent;
	/* THE LARGEST CANONICAL SPAN at `first` that the asker asked for, the
	 * shelf's span allows, and the reply holds -- halved until it fits. */
	n = fzn_blob_span_largest_at(h.leaves, first,
	                             count < FZN_NODE_SHELF_SPAN ? count : FZN_NODE_SHELF_SPAN);
	for (; n > 0u; n = fzn_blob_span_largest_at(h.leaves, first, n / 2u)) {
		fzn_msg_err_t err;

		for (i = 0; i < n; i++) {
			if (fzn_spool_read(&h.spool, first + i, leaves[i], sizeof(leaves[i]), &got)
			    != FZN_SPOOL_OK)
				goto absent;
			sealed[i] = leaves[i];
			sealed_len[i] = sealed_len_of(&h, first + i);
		}
		if (fzn_blob_span_proof_build(shelf->hash, (const uint8_t *)hashes, h.leaves, first,
		                              n, proof, sizeof(proof), &siblings)
		    != FZN_BLOB_OK)
			goto absent;
		err = fzn_msg_data_encode(transfer, first, n, proof, siblings, sealed, sealed_len,
		                          reply, reply_cap, &len);
		if (err == FZN_MSG_OK) {
			fzn_spool_file_close(&h.file);
			return len;
		}
		if (err != FZN_MSG_ERR_TOO_LARGE)
			break;
	}
absent:
	fzn_spool_file_close(&h.file);
	return say_absent(reply, reply_cap);
}

size_t fzn_node_shelf_answer(const fzn_node_shelf_t *shelf, const uint8_t *request,
                             size_t request_len, uint8_t *reply, size_t reply_cap)
{
	fzn_msg_type_t type;
	uint8_t root[FZN_BLOB_HASH_LEN];

	if (!shelf || !request || !reply
	    || fzn_msg_peek(request, request_len, &type) != FZN_MSG_OK)
		return 0;
	if (type == FZN_MSG_HAVE_QUERY) {
		if (fzn_msg_have_query_parse(request, request_len, root) != FZN_MSG_OK)
			return 0;
		return answer_have(shelf, root, reply, reply_cap);
	}
	if (type == FZN_MSG_WANT)
		return answer_want(shelf, request, request_len, reply, reply_cap);
	/* A HAVE or a DATA is an answer, not a question. */
	return 0;
}

size_t fzn_node_shelf_answer_permitted(const fzn_node_shelf_t *shelf,
                                       fzn_node_shelf_permit_t permit, void *permit_ctx,
                                       const uint8_t *request, size_t request_len,
                                       uint8_t *reply, size_t reply_cap)
{
	fzn_msg_type_t type;
	uint8_t root[FZN_BLOB_HASH_LEN], cookie[FZN_MSG_COOKIE_LEN];
	uint64_t first = 0, count = 0;
	uint32_t transfer = 0;

	if (!shelf || !permit || !request || !reply
	    || fzn_msg_peek(request, request_len, &type) != FZN_MSG_OK)
		return 0;
	if (type == FZN_MSG_HAVE_QUERY) {
		if (fzn_msg_have_query_parse(request, request_len, root) != FZN_MSG_OK)
			return 0;
	} else if (type == FZN_MSG_WANT) {
		if (fzn_msg_want_parse(request, request_len, &transfer, cookie, root, &first, &count)
		    != FZN_MSG_OK)
			return 0;
	} else {
		return 0;
	}
	if (!permit(permit_ctx, root))
		return 0;
	return fzn_node_shelf_answer(shelf, request, request_len, reply, reply_cap);
}

static int wanted(const fzn_node_shelf_t *shelf, const uint8_t root[FZN_BLOB_HASH_LEN])
{
	size_t i;

	for (i = 0; i < FZN_NODE_SHELF_WANTS; i++)
		if (shelf->wants[i].live
		    && memcmp(shelf->wants[i].root, root, FZN_BLOB_HASH_LEN) == 0)
			return 1;
	return 0;
}

fzn_node_shelf_err_t fzn_node_shelf_verify(fzn_node_shelf_t *shelf,
                                           const uint8_t root[FZN_BLOB_HASH_LEN], int *intact)
{
	static held_t h;
	uint8_t slot[FZN_BLOB_SEALED_MAX], leaf[FZN_BLOB_HASH_LEN], got[FZN_BLOB_HASH_LEN];
	fzn_blob_tree_t tree;
	fzn_node_shelf_err_t err;
	uint64_t i;
	size_t len = 0;
	int folds = 1;

	if (!shelf || !root || !intact)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	*intact = 0;
	err = open_whole(shelf, root, &h);
	if (err != FZN_NODE_SHELF_OK)
		return err;
	fzn_blob_tree_init(&tree);
	for (i = 0; i < h.leaves && folds; i++)
		folds = fzn_spool_read(&h.spool, i, slot, sizeof(slot), &len) == FZN_SPOOL_OK
		        && len >= sealed_len_of(&h, i)
		        && fzn_blob_leaf_hash(shelf->hash, slot, sealed_len_of(&h, i), leaf)
		                   == FZN_BLOB_OK
		        && fzn_blob_tree_push(shelf->hash, &tree, leaf) == FZN_BLOB_OK;
	folds = folds && fzn_blob_tree_root(shelf->hash, &tree, got) == FZN_BLOB_OK
	        && memcmp(got, root, FZN_BLOB_HASH_LEN) == 0;
	if (folds) {
		*intact = 1;
		fzn_spool_file_close(&h.file);
		return FZN_NODE_SHELF_OK;
	}
	/* EVERY LEAF BACK TO THE WANT-LIST, and the sidecar says so, so the
	 * blob is no longer held from this moment and across a restart. */
	(void)fzn_spool_forget(&h.spool, 0u, h.leaves);
	err = held_checkpoint(&h) == FZN_SPOOL_OK
	              ? FZN_NODE_SHELF_OK
	              : FZN_NODE_SHELF_ERR_STORE;
	fzn_spool_file_close(&h.file);
	return err;
}

fzn_node_shelf_err_t fzn_node_shelf_scrub_step(fzn_node_shelf_t *shelf, int *checked,
                                               int *dropped)
{
	uint8_t next[FZN_BLOB_HASH_LEN], first[FZN_BLOB_HASH_LEN];
	int have_next = 0, have_first = 0, intact = 0;
	fzn_node_shelf_err_t err;
	DIR *dir;
	struct dirent *e;

	if (!shelf || !checked || !dropped)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	*checked = 0;
	*dropped = 0;
	dir = opendir(shelf->dir);
	if (!dir)
		return FZN_NODE_SHELF_ERR_STORE;
	/* THE SMALLEST WHOLE BLOB PAST THE CURSOR, else the smallest of all:
	 * a directory's order is the filesystem's, so the walk is by root. */
	while ((e = readdir(dir)) != NULL) {
		uint8_t root[FZN_BLOB_HASH_LEN];
		uint64_t length = 0;

		if (strlen(e->d_name) != ROOT_HEX + 5u || strcmp(e->d_name + ROOT_HEX, ".bits") != 0
		    || !from_hex((const uint8_t *)e->d_name, ROOT_HEX, root, sizeof(root))
		    || fzn_node_shelf_held(shelf, root, &length) != FZN_NODE_SHELF_OK)
			continue;
		if (!have_first || memcmp(root, first, FZN_BLOB_HASH_LEN) < 0) {
			memcpy(first, root, FZN_BLOB_HASH_LEN);
			have_first = 1;
		}
		if (memcmp(root, shelf->scrub_after, FZN_BLOB_HASH_LEN) > 0
		    && (!have_next || memcmp(root, next, FZN_BLOB_HASH_LEN) < 0)) {
			memcpy(next, root, FZN_BLOB_HASH_LEN);
			have_next = 1;
		}
	}
	(void)closedir(dir);
	if (!have_first)
		return FZN_NODE_SHELF_OK;
	if (!have_next)
		memcpy(next, first, FZN_BLOB_HASH_LEN);
	memcpy(shelf->scrub_after, next, FZN_BLOB_HASH_LEN);
	err = fzn_node_shelf_verify(shelf, next, &intact);
	if (err != FZN_NODE_SHELF_OK)
		return err;
	*checked = 1;
	*dropped = !intact;
	return FZN_NODE_SHELF_OK;
}

/* Remove `path`, and say whether it is gone: absent already counts. */
static int gone(const char *path)
{
	return remove(path) == 0 || errno == ENOENT;
}

fzn_node_shelf_err_t fzn_node_shelf_collect(fzn_node_shelf_t *shelf, fzn_node_shelf_keep_t keep,
                                            void *keep_ctx, size_t *kept, size_t *removed)
{
	DIR *dir;
	struct dirent *e;
	fzn_node_shelf_err_t err = FZN_NODE_SHELF_OK;

	if (!shelf || !keep || !kept || !removed)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	*kept = 0;
	*removed = 0;
	dir = opendir(shelf->dir);
	if (!dir)
		return FZN_NODE_SHELF_ERR_STORE;
	while ((e = readdir(dir)) != NULL) {
		char bits[FZN_SPOOL_FILE_PATH_MAX], leaves[FZN_SPOOL_FILE_PATH_MAX];
		char len[FZN_SPOOL_FILE_PATH_MAX];
		uint8_t root[FZN_BLOB_HASH_LEN];

		/* ONE NAME A BLOB: its sidecar, `<root hex>.bits`. Anything else
		 * in the directory is not this function's. */
		if (strlen(e->d_name) != ROOT_HEX + 5u || strcmp(e->d_name + ROOT_HEX, ".bits") != 0
		    || !from_hex((const uint8_t *)e->d_name, ROOT_HEX, root, sizeof(root)))
			continue;
		/* A TEXT ASKED FOR is kept though no note names it yet: the note
		 * naming it is what made the want. */
		if (wanted(shelf, root) || memcmp(shelf->asking, root, FZN_BLOB_HASH_LEN) == 0 || keep(keep_ctx, root)) {
			(*kept)++;
			continue;
		}
		if (!path_of(shelf, root, ".bits", bits) || !path_of(shelf, root, "", leaves)
		    || !path_of(shelf, root, ".len", len) || !gone(bits) || !gone(leaves)
		    || !gone(len)) {
			err = FZN_NODE_SHELF_ERR_STORE;
			break;
		}
		(*removed)++;
	}
	(void)closedir(dir);
	return err;
}

fzn_node_shelf_err_t fzn_node_shelf_each(const fzn_node_shelf_t *shelf, fzn_node_shelf_keep_t fn, void *ctx)
{
	fzn_node_shelf_err_t err = FZN_NODE_SHELF_OK;
	const ram_t *r;
	struct dirent *e;
	uint64_t length;
	DIR *dir;

	if (!shelf || !fn)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	for (r = shelf->ram; r && err == FZN_NODE_SHELF_OK; r = r->newer)
		if (fzn_node_shelf_held(shelf, r->root, &length) == FZN_NODE_SHELF_OK && !fn(ctx, r->root))
			err = FZN_NODE_SHELF_ERR_STORE;
	if (err != FZN_NODE_SHELF_OK)
		return err;
	dir = opendir(shelf->dir);
	if (!dir)
		return FZN_NODE_SHELF_ERR_STORE;
	for (;;) {
		uint8_t root[FZN_BLOB_HASH_LEN];

		errno = 0;
		if (!(e = readdir(dir))) {
			if (errno)
				err = FZN_NODE_SHELF_ERR_STORE;
			break;
		}
		if (strlen(e->d_name) != ROOT_HEX + 5u || strcmp(e->d_name + ROOT_HEX, ".bits") != 0
		    || !from_hex((const uint8_t *)e->d_name, ROOT_HEX, root, sizeof(root))
		    || fzn_node_shelf_held(shelf, root, &length) != FZN_NODE_SHELF_OK)
			continue;
		if (!fn(ctx, root)) {
			err = FZN_NODE_SHELF_ERR_STORE;
			break;
		}
	}
	(void)closedir(dir);
	return err;
}

/* WRITE ONE WHOLE TEXT out of RAM, as a put would have: under the working name, its
 * sidecar last. */
static int ram_to_disk(fzn_node_shelf_t *shelf, ram_t *r)
{
	char work[FZN_SPOOL_FILE_PATH_MAX], work_bits[FZN_SPOOL_FILE_PATH_MAX];
	fzn_spool_file_t file;
	fzn_spool_t spool;
	const fzn_spool_ops_t *ops;
	int ok;

	if (!work_names(shelf, work, work_bits))
		return 0;
	file.fd = -1;
	ops = fzn_spool_file_open(&file, work);
	if (!ops)
		return 0;
	ok = ops->write_at(ops->ctx, 0u, r->slots, r->size)
	     && fzn_spool_open(&spool, r->root, r->leaves, r->present, sizeof(r->present), ops)
	                == FZN_SPOOL_OK
	     && fzn_spool_file_checkpoint(&file, &spool) == FZN_SPOOL_OK;
	fzn_spool_file_close(&file);
	ok = ok && publish(shelf, r->root, r->length, work, work_bits);
	if (!ok) {
		(void)remove(work);
		(void)remove(work_bits);
	}
	return ok;
}

size_t fzn_node_shelf_flush(fzn_node_shelf_t *shelf)
{
	ram_t *r, *next, *before = NULL;
	size_t went = 0;

	if (!shelf || !shelf->ram)
		return 0;
	(void)mkdir(shelf->dir, 0700);
	for (r = shelf->ram; r; r = next) {
		static held_t h;

		next = r->newer;
		/* A TEXT PART WAY THROUGH ARRIVING stays, as it would not be held on disk. */
		if (r->asked || !ram_hold(r, &h) || !fzn_spool_complete(&h.spool)) {
			before = r;
			continue;
		}
		if (!ram_to_disk(shelf, r))
			break;
		ram_drop(shelf, before, r);
		went++;
	}
	return went;
}

size_t fzn_node_shelf_shed(fzn_node_shelf_t *shelf)
{
	size_t went = 0;

	while (shelf && ram_shed_one(shelf))
		went++;
	return went;
}

void fzn_node_shelf_free(fzn_node_shelf_t *shelf)
{
	while (shelf && shelf->ram)
		ram_drop(shelf, NULL, shelf->ram);
}

size_t fzn_node_shelf_remote(void *ctx, const uint8_t *request, size_t request_len,
                             uint8_t *reply, size_t reply_cap)
{
	return fzn_node_shelf_answer((const fzn_node_shelf_t *)ctx, request, request_len, reply,
	                             reply_cap);
}

/* ---- the fetcher ------------------------------------------------------- */

/* Place one DATA's span, every leaf at the length the text's length gives
 * it, proved against the root before a byte is written. A fetch passes the
 * range it ASKED for, which the answer must be; a pushed span was asked for
 * by nobody and passes NULL. One path, so a fetched span and a pushed one
 * are held to the same proof. */
static fzn_node_shelf_err_t place_data(fzn_node_shelf_t *shelf, held_t *h, const uint8_t *data,
                                       size_t data_len, const fzn_spool_range_t *asked,
                                       uint32_t asked_transfer)
{
	const uint8_t *proof = NULL, *sealed[FZN_NODE_SHELF_SPAN];
	size_t sealed_len[FZN_NODE_SHELF_SPAN];
	uint64_t first = 0, count = 0, i;
	uint32_t transfer = 0;
	unsigned siblings = 0;

	if (fzn_msg_data_parse(data, data_len, &transfer, &first, &count, &proof, &siblings,
	                       sealed, sealed_len, FZN_NODE_SHELF_SPAN)
	            != FZN_MSG_OK
	    || count == 0u || first >= h->leaves || count > h->leaves - first
	    || (asked
	        && (transfer != asked_transfer || first != asked->first || count > asked->count)))
		return FZN_NODE_SHELF_ERR_SHAPE;
	/* EVERY LEAF AT THE LENGTH THE NOTE'S LENGTH GIVES IT. The proof
	 * binds the lengths the peer sent, so a span proving at these lengths
	 * proves the length this host wrote down -- which is what it will hash
	 * at when it serves the text on. */
	for (i = 0; i < count; i++)
		if (sealed_len[i] != sealed_len_of(h, first + i))
			return FZN_NODE_SHELF_ERR_UNVERIFIED;
	if (fzn_spool_place_span(&h->spool, shelf->hash, first, count, sealed, sealed_len, proof,
	                         siblings)
	    != FZN_SPOOL_OK)
		return FZN_NODE_SHELF_ERR_UNVERIFIED;
	if (held_checkpoint(h) != FZN_SPOOL_OK)
		return FZN_NODE_SHELF_ERR_STORE;
	return FZN_NODE_SHELF_OK;
}

/* `span`, where given, is the want's own (sec 839): the most a WANT asks,
 * halved when one goes unanswered and doubled when one is placed; NULL asks
 * FZN_NODE_SHELF_SPAN every time, as a fetch named directly always did. */
static fzn_node_shelf_err_t fetch_spans(fzn_node_shelf_t *shelf, held_t *h,
                                        const uint8_t root[FZN_BLOB_HASH_LEN],
                                        fzn_node_shelf_ask_t ask, void *ask_ctx, uint32_t *span)
{
	static uint8_t reply[FZN_NODE_SHELF_REPLY_MAX];
	fzn_spool_range_t ranges[1];
	uint8_t request[FZN_MSG_WANT_LEN];
	uint8_t cookie[FZN_MSG_COOKIE_LEN], their_root[FZN_BLOB_HASH_LEN];
	uint64_t their_leaves = 0, round;
	size_t len = 0, reply_len = 0, offered = 0;
	fzn_msg_type_t type;

	/* DO YOU HAVE IT: one question, so a peer holding nothing costs one
	 * round trip and not a WANT per span. */
	if (fzn_msg_have_query_encode(root, request, sizeof(request), &len) != FZN_MSG_OK)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	if (!ask(ask_ctx, request, len, reply, sizeof(reply), &reply_len))
		return FZN_NODE_SHELF_ERR_NO_ANSWER;
	if (fzn_msg_peek(reply, reply_len, &type) != FZN_MSG_OK)
		return FZN_NODE_SHELF_ERR_ABSENT;
	if (type != FZN_MSG_HAVE
	    || fzn_msg_have_parse(reply, reply_len, their_root, &their_leaves, cookie, ranges, 1u,
	                          &offered)
	               != FZN_MSG_OK
	    || memcmp(their_root, root, FZN_BLOB_HASH_LEN) != 0 || their_leaves != h->leaves)
		return FZN_NODE_SHELF_ERR_SHAPE;

	/* ONE SPAN A ROUND, at most one round a leaf: every DATA places at
	 * least one leaf or ends the fetch, so this bound is never the one
	 * that stops it. */
	for (round = 0; round < h->leaves; round++) {
		size_t planned = 0;
		fzn_node_shelf_err_t err;

		uint32_t most = span && *span && *span < FZN_NODE_SHELF_SPAN ? *span
		                                                             : FZN_NODE_SHELF_SPAN;

		if (fzn_spool_plan_want(&h->spool, 0, most, ranges, 1u, &planned) != FZN_SPOOL_OK)
			return FZN_NODE_SHELF_ERR_STORE;
		if (planned == 0u)
			return FZN_NODE_SHELF_OK;
		if (fzn_msg_want_encode((uint32_t)round, cookie, root, ranges[0].first,
		                        ranges[0].count, request, sizeof(request), &len)
		    != FZN_MSG_OK)
			return FZN_NODE_SHELF_ERR_MALFORMED;
		if (!ask(ask_ctx, request, len, reply, sizeof(reply), &reply_len)) {
			/* UNANSWERED: half as much asked next round -- half of what
			 * was asked, which the text's last leaves may make less
			 * than the most. */
			if (span)
				*span = ranges[0].count > 1u ? (uint32_t)(ranges[0].count / 2u) : 1u;
			return FZN_NODE_SHELF_ERR_NO_ANSWER;
		}
		if (fzn_msg_peek(reply, reply_len, &type) != FZN_MSG_OK)
			return FZN_NODE_SHELF_ERR_ABSENT;
		if (type != FZN_MSG_DATA)
			return FZN_NODE_SHELF_ERR_SHAPE;
		err = place_data(shelf, h, reply, reply_len, &ranges[0], (uint32_t)round);
		if (err != FZN_NODE_SHELF_OK)
			return err;
		if (span)
			*span = most * 2u < FZN_NODE_SHELF_SPAN ? most * 2u : FZN_NODE_SHELF_SPAN;
	}
	return fzn_spool_complete(&h->spool) ? FZN_NODE_SHELF_OK : FZN_NODE_SHELF_ERR_SHAPE;
}

/* Open `root` at `length` to receive leaves into, resumed, its length
 * written down: what a fetch and a pushed span both start from. OK with the
 * file open; HELD when the text is here whole already, and the file is not
 * opened then. */
#define HELD_ALREADY 1

/* THE DISK WOULD NOT TAKE THIS TEXT: begun in RAM, sec 919. */
static int receive_in_ram(fzn_node_shelf_t *shelf, held_t *h,
                          const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length,
                          fzn_node_shelf_err_t *err)
{
	ram_t *r = ram_new(shelf, length, 0);

	if (!r) {
		*err = FZN_NODE_SHELF_ERR_STORE;
		return 0;
	}
	memcpy(r->root, root, FZN_BLOB_HASH_LEN);
	ram_link(shelf, r);
	if (!ram_hold(r, h))
		*err = FZN_NODE_SHELF_ERR_STORE;
	return 0;
}

static int open_to_receive(fzn_node_shelf_t *shelf, held_t *h,
                           const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length,
                           fzn_node_shelf_err_t *err)
{
	char path[FZN_SPOOL_FILE_PATH_MAX], len_path[FZN_SPOOL_FILE_PATH_MAX];
	const fzn_spool_ops_t *ops;
	uint64_t have = 0, before = 0;
	int had_length;
	ram_t *r;

	*err = FZN_NODE_SHELF_OK;
	memset(h, 0, sizeof(*h));
	h->file.fd = -1;
	if (!geometry(length, &h->leaves, &h->last)) {
		*err = FZN_NODE_SHELF_ERR_MALFORMED;
		return 0;
	}
	if (fzn_node_shelf_held(shelf, root, &have) == FZN_NODE_SHELF_OK) {
		if (have != length)
			*err = FZN_NODE_SHELF_ERR_MALFORMED;
		return HELD_ALREADY;
	}
	h->length = length;
	if ((r = ram_find(shelf, root)) != NULL) {
		if (!ram_hold(r, h)) {
			*err = FZN_NODE_SHELF_ERR_STORE;
			return 0;
		}
		if (r->length == length)
			return 0;
		/* THE RULE BELOW, FOR A TEXT BEGUN IN RAM: a last leaf proved its length,
		 * and a length that proved nothing is begun again at the new one. */
		if (r->asked || fzn_spool_has(&h->spool, r->leaves - 1u)) {
			*err = FZN_NODE_SHELF_ERR_MALFORMED;
			return 0;
		}
		ram_forget(shelf, r);
		return receive_in_ram(shelf, h, root, length, err);
	}
	if (!path_of(shelf, root, "", path) || !path_of(shelf, root, ".len", len_path)) {
		*err = FZN_NODE_SHELF_ERR_MALFORMED;
		return 0;
	}
	had_length = read_length(len_path, &before);
	ops = fzn_spool_file_open(&h->file, path);
	if (!ops)
		return receive_in_ram(shelf, h, root, length, err);
	/* RESUMED, so a fetch cut off part way asks only for the rest. */
	(void)fzn_spool_file_resume(&h->file, root, h->leaves, h->present, sizeof(h->present));
	if (fzn_spool_open(&h->spool, root, h->leaves, h->present, sizeof(h->present), ops)
	    != FZN_SPOOL_OK) {
		fzn_spool_file_close(&h->file);
		*err = FZN_NODE_SHELF_ERR_STORE;
		return 0;
	}
	/* A LAST LEAF ALREADY HERE PROVED THE LENGTH IT WAS PLACED AT, so a
	 * note naming another length for the same root is wrong, and writing
	 * it down would have this host serve proofs that do not verify. A
	 * length written by a fetch that never placed the last leaf proved
	 * nothing and is replaced. */
	if (had_length && before != length && fzn_spool_has(&h->spool, h->leaves - 1u)) {
		fzn_spool_file_close(&h->file);
		*err = FZN_NODE_SHELF_ERR_MALFORMED;
		return 0;
	}
	if (!write_length(shelf, root, length)) {
		fzn_spool_file_close(&h->file);
		h->file.fd = -1;
		return receive_in_ram(shelf, h, root, length, err);
	}
	return 0;
}

fzn_node_shelf_err_t fzn_node_shelf_place(fzn_node_shelf_t *shelf,
                                          const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length,
                                          const uint8_t *data, size_t data_len, int *complete)
{
	static held_t h;
	fzn_node_shelf_err_t err;

	if (!shelf || !root || !data || !complete)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	*complete = 0;
	if (open_to_receive(shelf, &h, root, length, &err) == HELD_ALREADY) {
		*complete = err == FZN_NODE_SHELF_OK;
		return err;
	}
	if (err != FZN_NODE_SHELF_OK)
		return err;
	err = place_data(shelf, &h, data, data_len, NULL, 0u);
	*complete = err == FZN_NODE_SHELF_OK && fzn_spool_complete(&h.spool);
	fzn_spool_file_close(&h.file);
	return err;
}

fzn_node_shelf_err_t fzn_node_shelf_data_at(fzn_node_shelf_t *shelf,
                                            const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t first,
                                            uint8_t *out, size_t cap, size_t *out_len,
                                            uint64_t *count)
{
	uint8_t want[FZN_MSG_WANT_LEN], cookie[FZN_MSG_COOKIE_LEN];
	const uint8_t *proof = NULL, *sealed[FZN_NODE_SHELF_SPAN];
	size_t sealed_len[FZN_NODE_SHELF_SPAN], len = 0, got;
	uint64_t at = 0;
	uint32_t transfer = 0;
	unsigned siblings = 0;
	fzn_msg_type_t type;

	if (!shelf || !root || !out || !out_len || !count)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	*out_len = 0;
	*count = 0;
	/* THIS SHELF'S OWN ANSWER to a WANT, so a pushed span is exactly what
	 * a fetch of it would have been: the same span, the same proof. The
	 * cookie carries nothing here (see the header). */
	memset(cookie, 0, sizeof(cookie));
	if (fzn_msg_want_encode(0u, cookie, root, first, FZN_NODE_SHELF_SPAN, want, sizeof(want),
	                        &len)
	    != FZN_MSG_OK)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	got = fzn_node_shelf_answer(shelf, want, len, out, cap);
	if (got == 0u || fzn_msg_peek(out, got, &type) != FZN_MSG_OK || type != FZN_MSG_DATA
	    || fzn_msg_data_parse(out, got, &transfer, &at, count, &proof, &siblings, sealed,
	                          sealed_len, FZN_NODE_SHELF_SPAN)
	               != FZN_MSG_OK
	    || at != first || *count == 0u)
		return FZN_NODE_SHELF_ERR_ABSENT;
	*out_len = got;
	return FZN_NODE_SHELF_OK;
}

static fzn_node_shelf_err_t fetch_with(fzn_node_shelf_t *shelf,
                                       const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length,
                                       fzn_node_shelf_ask_t ask, void *ask_ctx, uint32_t *span)
{
	static held_t h;
	uint8_t of[FZN_BLOB_HASH_LEN];
	fzn_node_shelf_err_t err;

	if (!shelf || !root || !ask)
		return FZN_NODE_SHELF_ERR_MALFORMED;
	/* WHICH TEXT, COPIED, sec 2209: `root` may lie in a table that a client's verb,
	 * answered in the ask, fills again. */
	memcpy(of, root, sizeof(of));
	root = of;
	if (open_to_receive(shelf, &h, root, length, &err) == HELD_ALREADY || err != FZN_NODE_SHELF_OK)
		return err;
	/* HELD WHILE IT IS ASKED FOR, sec 2193: others are answered in the ask, and what
	 * they bring -- a text put, one pushed, a trash emptied -- lets go of texts. */
	if (h.ram)
		h.ram->asked = 1;
	memcpy(shelf->asking, root, FZN_BLOB_HASH_LEN);
	err = fetch_spans(shelf, &h, root, ask, ask_ctx, span);
	memset(shelf->asking, 0, FZN_BLOB_HASH_LEN);
	if (h.ram)
		h.ram->asked = 0;
	if (held_checkpoint(&h) != FZN_SPOOL_OK
	    && err == FZN_NODE_SHELF_OK)
		err = FZN_NODE_SHELF_ERR_STORE;
	fzn_spool_file_close(&h.file);
	return err;
}

fzn_node_shelf_err_t fzn_node_shelf_fetch(fzn_node_shelf_t *shelf,
                                          const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length,
                                          fzn_node_shelf_ask_t ask, void *ask_ctx)
{
	return fetch_with(shelf, root, length, ask, ask_ctx, NULL);
}

fzn_node_shelf_err_t fzn_node_shelf_want(fzn_node_shelf_t *shelf,
                                         const uint8_t root[FZN_BLOB_HASH_LEN], uint64_t length)
{
	uint64_t leaves = 0, have = 0;
	size_t last = 0, i, free_slot = FZN_NODE_SHELF_WANTS;

	if (!shelf || !root || !geometry(length, &leaves, &last))
		return FZN_NODE_SHELF_ERR_MALFORMED;
	if (fzn_node_shelf_held(shelf, root, &have) == FZN_NODE_SHELF_OK)
		return have == length ? FZN_NODE_SHELF_OK : FZN_NODE_SHELF_ERR_MALFORMED;
	for (i = 0; i < FZN_NODE_SHELF_WANTS; i++) {
		if (shelf->wants[i].live
		    && memcmp(shelf->wants[i].root, root, FZN_BLOB_HASH_LEN) == 0) {
			shelf->wants[i].length = length;
			return FZN_NODE_SHELF_OK;
		}
		if (!shelf->wants[i].live && free_slot == FZN_NODE_SHELF_WANTS)
			free_slot = i;
	}
	/* ONE THAT WAS ASKED FOR AND NOT HAD GIVES ITS PLACE, sec 2420: sixteen texts that nobody
	 * has any more held every place, and no other text was fetched again. */
	for (i = 0; i < FZN_NODE_SHELF_WANTS && free_slot == FZN_NODE_SHELF_WANTS; i++)
		if (shelf->wants[i].missed) {
			free_slot = i;
			shelf->passed++;
		}
	if (free_slot == FZN_NODE_SHELF_WANTS)
		return FZN_NODE_SHELF_ERR_FULL;
	memcpy(shelf->wants[free_slot].root, root, FZN_BLOB_HASH_LEN);
	shelf->wants[free_slot].length = length;
	shelf->wants[free_slot].live = 1;
	shelf->wants[free_slot].missed = 0;
	shelf->wants[free_slot].span = FZN_NODE_SHELF_SPAN;
	shelf->fresh = 1;
	return FZN_NODE_SHELF_OK;
}

size_t fzn_node_shelf_fetch_wants(fzn_node_shelf_t *shelf, fzn_node_shelf_ask_t ask,
                                  void *ask_ctx)
{
	size_t i, done = 0;

	if (!shelf || !ask)
		return 0;
	for (i = 0; i < FZN_NODE_SHELF_WANTS; i++) {
		fzn_node_shelf_want_t *w = &shelf->wants[i];

		uint8_t root[FZN_BLOB_HASH_LEN];
		fzn_node_shelf_err_t err;

		if (!w->live)
			continue;
		memcpy(root, w->root, sizeof(root));
		/* EACH WANT ITS OWN SPAN, carried from round to round (sec 839). */
		err = fetch_with(shelf, w->root, w->length, ask, ask_ctx, &w->span);
		/* ANOTHER TEXT HAS ITS PLACE, put there as this one was asked for: what came of this
		 * one is not that one's. */
		if (!w->live || memcmp(w->root, root, sizeof(root)) != 0) {
			done += err == FZN_NODE_SHELF_OK;
			continue;
		}
		if (err == FZN_NODE_SHELF_OK) {
			w->live = 0;
			done++;
		} else if (err == FZN_NODE_SHELF_ERR_ABSENT || err == FZN_NODE_SHELF_ERR_SHAPE
		           || err == FZN_NODE_SHELF_ERR_UNVERIFIED) {
			w->missed = 1;
		}
	}
	return done;
}

/* ---- the verbs --------------------------------------------------------- */

static size_t answer(char *reply, size_t cap, fzn_reply_t kind, const char *detail)
{
	size_t len = 0;

	if (fzn_reply_compose((uint8_t *)reply, cap, &len, kind, (const uint8_t *)detail,
	                      detail ? strlen(detail) : 0u)
	    != FZN_COMPOSE_OK)
		return 0;
	return len;
}

/* A reference from its hex: the bytes `notes/note.h` lays out, as a note's
 * meta carries them at FZN_NOTE_META_OFF_REF. */
static int ref_from_hex(const uint8_t *text, size_t text_len, fzn_note_blob_ref_t *ref)
{
	uint8_t bytes[FZN_NOTE_BLOB_REF_LEN];

	if (!from_hex(text, text_len, bytes, sizeof(bytes)))
		return 0;
	memcpy(ref->root, bytes + FZN_NOTE_REF_OFF_ROOT, FZN_BLOB_HASH_LEN);
	memcpy(ref->key, bytes + FZN_NOTE_REF_OFF_KEY, FZN_BLOB_KEY_LEN);
	ref->length = fzn_get_be64(bytes + FZN_NOTE_REF_OFF_LEN);
	return ref->length > 0u;
}

static size_t put_text(fzn_node_shelf_t *shelf, const uint8_t *arg, size_t arg_len, char *reply,
                       size_t cap)
{
	static uint8_t text[FZN_NOTE_TEXT_MAX + 1u];
	char path[FZN_SPOOL_FILE_PATH_MAX], hex[REF_HEX + 1u];
	uint8_t bytes[FZN_NOTE_BLOB_REF_LEN];
	fzn_note_blob_ref_t ref;
	fzn_node_shelf_err_t err;
	size_t len;
	FILE *f;

	if (arg_len == 0u || arg_len >= sizeof(path) || memchr(arg, '\0', arg_len))
		return answer(reply, cap, FZN_REPLY_MALFORMED, "put text PATH");
	memcpy(path, arg, arg_len);
	path[arg_len] = '\0';
	f = fopen(path, "rb");
	if (!f)
		return answer(reply, cap, FZN_REPLY_ERROR, "cannot read that file");
	len = fread(text, 1u, sizeof(text), f);
	(void)fclose(f);
	/* ONE BYTE PAST THE BOUND was read, so a file at the bound and a file
	 * past it are told apart. */
	if (len == 0u || len > FZN_NOTE_TEXT_MAX)
		return answer(reply, cap, FZN_REPLY_ERROR, "empty, or past 256 KiB");
	err = fzn_node_shelf_put(shelf, text, len, &ref);
	if (err != FZN_NODE_SHELF_OK)
		return answer(reply, cap, FZN_REPLY_ERROR, fzn_node_shelf_err_str(err));
	if (fzn_note_blob_ref_write(&ref, bytes) != FZN_NOTE_OK)
		return answer(reply, cap, FZN_REPLY_ERROR, "no reference");
	to_hex(bytes, sizeof(bytes), hex);
	return answer(reply, cap, FZN_REPLY_OK, hex);
}

static size_t get_text(const fzn_node_shelf_t *shelf, const fzn_note_blob_ref_t *ref,
                       char *reply, size_t cap)
{
	static uint8_t text[FZN_NOTE_TEXT_MAX];
	fzn_note_err_t text_err = FZN_NOTE_OK;
	fzn_node_shelf_err_t err;
	char detail[48];
	size_t len = 0;

	err = fzn_node_shelf_open(shelf, ref, text, sizeof(text), &len, &text_err);
	if (err == FZN_NODE_SHELF_ERR_ABSENT)
		return answer(reply, cap, FZN_REPLY_OK, "pending");
	if (err == FZN_NODE_SHELF_ERR_TEXT)
		return answer(reply, cap, FZN_REPLY_ERROR, fzn_note_err_str(text_err));
	if (err != FZN_NODE_SHELF_OK)
		return answer(reply, cap, FZN_REPLY_ERROR, fzn_node_shelf_err_str(err));
	(void)snprintf(detail, sizeof(detail), "here %zu", len);
	return answer(reply, cap, FZN_REPLY_OK, detail);
}

size_t fzn_node_shelf_local(void *ctx, fzn_origin_t origin, const fzn_request_t *request,
                            char *reply, size_t reply_cap)
{
	static const uint8_t TEXT[] = "text ";
	fzn_node_shelf_t *shelf = (fzn_node_shelf_t *)ctx;
	const uint8_t *arg;
	size_t arg_len;
	fzn_note_blob_ref_t ref;
	fzn_node_shelf_err_t err;

	if (!shelf || !request || !reply || !request->arg
	    || request->arg_len < sizeof(TEXT) - 1u
	    || memcmp(request->arg, TEXT, sizeof(TEXT) - 1u) != 0)
		return 0;
	if (request->parsed != FZN_VERB_PUT && request->parsed != FZN_VERB_FETCH
	    && request->parsed != FZN_VERB_GET)
		return 0;
	if (origin != FZN_ORIGIN_SAME_USER)
		return answer(reply, reply_cap, FZN_REPLY_DENIED, "a text needs this node's own user");
	arg = request->arg + sizeof(TEXT) - 1u;
	arg_len = request->arg_len - (sizeof(TEXT) - 1u);
	if (request->parsed == FZN_VERB_PUT)
		return put_text(shelf, arg, arg_len, reply, reply_cap);
	if (!ref_from_hex(arg, arg_len, &ref))
		return answer(reply, reply_cap, FZN_REPLY_MALFORMED, "a reference, in hex");
	if (request->parsed == FZN_VERB_GET)
		return get_text(shelf, &ref, reply, reply_cap);
	err = fzn_node_shelf_want(shelf, ref.root, ref.length);
	if (err != FZN_NODE_SHELF_OK)
		return answer(reply, reply_cap, FZN_REPLY_ERROR, fzn_node_shelf_err_str(err));
	return answer(reply, reply_cap, FZN_REPLY_OK, NULL);
}
