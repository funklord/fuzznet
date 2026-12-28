/* See piece_buckets.h. */

#define _POSIX_C_SOURCE 200809L

#include "piece_buckets.h"

#include "pieces.h"
#include "../wire/generated/piece_wire.h"
#include "../chunk/erasure.h"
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


static void hex_of(const uint8_t *in, size_t n, char *out)
{
	size_t i;

	for (i = 0; i < n; i++) {
		fzn_hex_byte(in[i], out + 2u * i);
	}
	out[2u * n] = '\0';
}

int fzn_piece_buckets_init(fzn_piece_buckets_t *pb, const fzn_buckets_t *b, const char *dir,
                           const fzn_hash_ops_t *hash, const fzn_sign_ops_t *sign,
                           const uint8_t self[32])
{
	size_t n;

	if (!pb || !b || !dir || !hash || !hash->hash || !sign || !sign->verify || !self)
		return 0;
	n = strlen(dir);
	if (n == 0u || n >= sizeof(pb->dir))
		return 0;
	memset(pb, 0, sizeof(*pb));
	pb->b = b;
	memcpy(pb->dir, dir, n + 1u);
	pb->hash = hash;
	pb->sign = sign;
	memcpy(pb->self, self, 32u);
	return 1;
}

static int by_id(const void *a, const void *b)
{
	return memcmp(a, b, FZN_BUCKETS_ID_LEN);
}

size_t fzn_piece_buckets_cuts(const fzn_piece_buckets_t *pb, const uint8_t after[FZN_BUCKETS_ID_LEN],
                              uint8_t (*ids)[FZN_BUCKETS_ID_LEN], size_t max, size_t *all)
{
	uint8_t (*held)[FZN_BUCKETS_ID_LEN] = NULL;
	size_t n = 0, cap = 0, from = 0, i;
	struct dirent *e;
	DIR *d;

	if (all)
		*all = 0;
	if (!pb || !after || !ids || !max || (d = opendir(pb->dir)) == NULL)
		return 0;
	while ((e = readdir(d)) != NULL) {
		/* `IDHEX.cut`: the id read from the name's first 64. */
		if (strlen(e->d_name) != 2u * FZN_BUCKETS_ID_LEN + 4u
		    || strcmp(e->d_name + 2u * FZN_BUCKETS_ID_LEN, ".cut") != 0
		    || strspn(e->d_name, "0123456789abcdef") != 2u * FZN_BUCKETS_ID_LEN)
			continue;
		e->d_name[2u * FZN_BUCKETS_ID_LEN] = '\0';
		if (n == cap) {
			void *more = realloc(held, (cap ? 2u * cap : 64u) * sizeof(*held));

			if (!more) {
				free(held);
				(void)closedir(d);
				return 0;
			}
			held = more;
			cap = cap ? 2u * cap : 64u;
		}
		if (fzn_hex_decode(e->d_name, held[n], FZN_BUCKETS_ID_LEN) == 0)
			n++;
	}
	(void)closedir(d);
	if (n)
		qsort(held, n, sizeof(*held), by_id);
	while (from < n && memcmp(held[from], after, FZN_BUCKETS_ID_LEN) <= 0)
		from++;
	if (all)
		*all = n;
	if (max > n)
		max = n;
	for (i = 0; i < max; i++)
		memcpy(ids[i], held[(from + i) % n], FZN_BUCKETS_ID_LEN);
	free(held);
	return max;
}

void fzn_piece_buckets_close(fzn_piece_buckets_t *pb)
{
	if (!pb)
		return;
	free(pb->staging);
	pb->staging = NULL;
	pb->staging_cap = pb->staged = 0;
}

/* ---- placing ------------------------------------------------------------------ */

int fzn_piece_buckets_rank(const fzn_hash_ops_t *hash, const uint8_t id[FZN_BUCKETS_ID_LEN],
                           const uint8_t (*hosts)[32], size_t n, size_t *order)
{
	uint8_t scores[FZN_PIECE_BUCKETS_HOSTS_MAX][32], in[FZN_BUCKETS_ID_LEN + 32u];
	size_t i, j;

	if (!hash || !hash->hash || !id || !hosts || !order || n > FZN_PIECE_BUCKETS_HOSTS_MAX)
		return 0;
	for (i = 0; i < n; i++) {
		memcpy(in, id, FZN_BUCKETS_ID_LEN);
		memcpy(in + FZN_BUCKETS_ID_LEN, hosts[i], 32u);
		if (!hash->hash(hash->ctx, scores[i], 32u, in, sizeof(in)))
			return 0;
		order[i] = i;
	}
	/* DESCENDING BY SCORE, a tie by the key: an insertion sort, n is a
	 * handful of hosts. */
	for (i = 1; i < n; i++)
		for (j = i; j > 0; j--) {
			size_t a = order[j - 1u], c = order[j];
			int by = memcmp(scores[a], scores[c], 32u);

			if (by > 0 || (by == 0 && memcmp(hosts[a], hosts[c], 32u) <= 0))
				break;
			order[j - 1u] = c;
			order[j] = a;
		}
	return 1;
}

/* A piece's ref and path: `p/IDHEX.INDEX`, `DIR/IDHEX.INDEX.piece`. */
static int piece_ref(const fzn_piece_buckets_t *pb, const uint8_t id[FZN_BUCKETS_ID_LEN],
                     unsigned index, char ref[FZN_BUCKETS_REF_MAX + 1u], char path[PATH_MAX_])
{
	char hex[2u * FZN_BUCKETS_ID_LEN + 1u];
	int k;

	hex_of(id, FZN_BUCKETS_ID_LEN, hex);
	k = snprintf(ref, FZN_BUCKETS_REF_MAX + 1u, "p/%s.%u", hex, index);
	if (k <= 0 || k > (int)FZN_BUCKETS_REF_MAX)
		return 0;
	k = snprintf(path, PATH_MAX_, "%s/%s.%u.piece", pb->dir, hex, index);
	return k > 0 && (size_t)k < PATH_MAX_;
}

/* The whole file at `path` into a buffer this allocates, `*len` bytes. */
static uint8_t *file_bytes(const char *path, size_t *len)
{
	struct stat st;
	uint8_t *out;
	size_t got = 0;
	ssize_t r;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) != 0 || st.st_size <= 0
	    || (uint64_t)st.st_size > FZN_BUCKETS_LARGE_MAX
	    || (out = malloc((size_t)st.st_size)) == NULL) {
		(void)close(fd);
		return NULL;
	}
	while (got < (size_t)st.st_size && (r = read(fd, out + got, (size_t)st.st_size - got)) > 0)
		got += (size_t)r;
	(void)close(fd);
	if (got != (size_t)st.st_size) {
		free(out);
		return NULL;
	}
	*len = got;
	return out;
}

/* `chunk/piece_wire.situ`'s fzn_erasure_cut: version, id, k, m, then a key
 * per piece, written and read through the code situ generates (sec 1371). */
#define CUT_HEAD (1u + FZN_BUCKETS_ID_LEN + 2u)

static int cut_path(const fzn_piece_buckets_t *pb, const uint8_t id[FZN_BUCKETS_ID_LEN],
                    const char *tail, char path[PATH_MAX_])
{
	char hex[2u * FZN_BUCKETS_ID_LEN + 1u];
	int k;

	hex_of(id, FZN_BUCKETS_ID_LEN, hex);
	k = snprintf(path, PATH_MAX_, "%s/%s.cut%s", pb->dir, hex, tail);
	return k > 0 && (size_t)k < PATH_MAX_;
}

/* The placement written beside its name, synced and renamed into place. */
static int write_cut(const fzn_piece_buckets_t *pb, const uint8_t id[FZN_BUCKETS_ID_LEN],
                     unsigned k, unsigned m, const uint8_t (*keepers)[32])
{
	uint8_t bytes[CUT_HEAD + FZN_ERASURE_PIECES_MAX * 32u];
	char path[PATH_MAX_], tmp[PATH_MAX_];
	size_t len = CUT_HEAD + (size_t)(k + m) * 32u, i;
	int fd, ok;

	situ_msg_t msg;
	situ_view_t v, keeper;

	if (!k || !m || k + m > FZN_ERASURE_PIECES_MAX)
		return 0;
	memset(bytes, 0, len);
	situ_msg_init(&msg, bytes, (uint32_t)len);
	if (fzn_piece_wire_fzn_erasure_cut_view(&msg, 0u, (uint32_t)len, &v) != SITU_OK)
		return 0;
	fzn_piece_wire_fzn_erasure_cut_version_set(v, 1u);
	memcpy(fzn_piece_wire_fzn_erasure_cut_item_id_ptr(v), id, FZN_BUCKETS_ID_LEN);
	fzn_piece_wire_fzn_erasure_cut_k_set(&msg, v, (uint8_t)k);
	fzn_piece_wire_fzn_erasure_cut_m_set(&msg, v, (uint8_t)m);
	for (i = 0; i < k + m; i++) {
		if (fzn_piece_wire_fzn_erasure_cut_keepers_at(v, (uint32_t)i, &keeper) != SITU_OK)
			return 0;
		memcpy(fzn_piece_wire_fzn_erasure_keeper_key_ptr(keeper), keepers[i], 32u);
	}
	if (!cut_path(pb, id, "", path) || !cut_path(pb, id, ".new", tmp))
		return 0;
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		return 0;
	ok = write(fd, bytes, len) == (ssize_t)len;
	ok = fsync(fd) == 0 && ok;
	ok = (close(fd) == 0) && ok;
	if (!ok || rename(tmp, path) != 0) {
		(void)remove(tmp);
		return 0;
	}
	return 1;
}

int fzn_piece_buckets_cut_of(const fzn_piece_buckets_t *pb, const uint8_t id[FZN_BUCKETS_ID_LEN],
                             unsigned *k, unsigned *m, uint8_t (*keepers)[32])
{
	uint8_t bytes[CUT_HEAD + FZN_ERASURE_PIECES_MAX * 32u + 1u];
	char path[PATH_MAX_];
	size_t got = 0, i;
	ssize_t r;
	int fd;

	if (!pb || !id || !k || !m || !keepers || !cut_path(pb, id, "", path))
		return 0;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	while (got < sizeof(bytes) && (r = read(fd, bytes + got, sizeof(bytes) - got)) > 0)
		got += (size_t)r;
	(void)close(fd);
	/* ITS OWN SHAPE, the schema's -- version, k and m each at least 1, at
	 * most 31 pieces, a key for each and nothing after -- and of this
	 * item. */
	{
		situ_msg_t msg;
		situ_view_t v, keeper;
		uint32_t need = 0;

		if (got < CUT_HEAD
		    || fzn_piece_wire_fzn_erasure_cut_required(bytes, (uint32_t)got, &need) != SITU_OK
		    || need != got)
			return 0;
		situ_msg_init(&msg, bytes, (uint32_t)got);
		if (fzn_piece_wire_fzn_erasure_cut_view(&msg, 0u, (uint32_t)got, &v) != SITU_OK
		    || fzn_piece_wire_fzn_erasure_cut_validate(v) != SITU_OK
		    || memcmp(fzn_piece_wire_fzn_erasure_cut_item_id_ptr(v), id, FZN_BUCKETS_ID_LEN) != 0)
			return 0;
		*k = fzn_piece_wire_fzn_erasure_cut_k_get(v);
		*m = fzn_piece_wire_fzn_erasure_cut_m_get(v);
		for (i = 0; i < *k + *m; i++) {
			if (fzn_piece_wire_fzn_erasure_cut_keepers_at(v, (uint32_t)i, &keeper) != SITU_OK)
				return 0;
			memcpy(keepers[i], fzn_piece_wire_fzn_erasure_keeper_key_ptr(keeper), 32u);
		}
	}
	return 1;
}

int fzn_piece_buckets_place(fzn_piece_buckets_t *pb, const uint8_t id[FZN_BUCKETS_ID_LEN],
                            uint32_t month, unsigned k, unsigned m,
                            const uint8_t (*keepers)[32], size_t *placed)
{
	size_t i, n = (size_t)k + m;

	if (placed)
		*placed = 0;
	if (!pb || !pb->b || !id || !keepers || !k || !m || n > FZN_ERASURE_PIECES_MAX
	    || !write_cut(pb, id, k, m, keepers))
		return 0;
	for (i = 0; i < n; i++) {
		char ref[FZN_BUCKETS_REF_MAX + 1u], path[PATH_MAX_];
		uint8_t piece_id[FZN_BUCKETS_ID_LEN], *bytes;
		size_t len = 0;
		int added = 0, ok;

		if (!piece_ref(pb, id, (unsigned)i, ref, path))
			return 0;
		bytes = file_bytes(path, &len);
		if (!bytes)
			return 0;
		ok = fzn_buckets_id(pb->hash, bytes, len, piece_id)
		     && fzn_buckets_add_ref(pb->b, FZN_BUCKETS_PIECES, keepers[i], month, piece_id,
		                            len, (const uint8_t *)ref, strlen(ref), &added)
		                == FZN_BUCKETS_OK;
		free(bytes);
		if (!ok)
			return 0;
		if (placed && added)
			(*placed)++;
	}
	return 1;
}

int fzn_piece_buckets_piece_id(const fzn_piece_buckets_t *pb, const uint8_t id[FZN_BUCKETS_ID_LEN],
                               unsigned index, uint8_t piece_id[FZN_BUCKETS_ID_LEN],
                               uint64_t *size)
{
	char ref[FZN_BUCKETS_REF_MAX + 1u], path[PATH_MAX_];
	uint64_t held = 0;

	if (size)
		*size = 0;
	if (!pb || !id || !piece_id || index >= FZN_ERASURE_PIECES_MAX
	    || !piece_ref(pb, id, index, ref, path)
	    || fzn_buckets_by_ref(pb->b, FZN_BUCKETS_PIECES, (const uint8_t *)ref, strlen(ref),
	                          piece_id, &held)
	               != FZN_BUCKETS_OK)
		return 0;
	if (size)
		*size = held;
	return 1;
}

int fzn_piece_buckets_let_go(fzn_piece_buckets_t *pb, const uint8_t id[FZN_BUCKETS_ID_LEN],
                             unsigned index)
{
	char ref[FZN_BUCKETS_REF_MAX + 1u], path[PATH_MAX_];
	uint8_t piece_id[FZN_BUCKETS_ID_LEN];
	fzn_buckets_err_t err;

	if (!fzn_piece_buckets_piece_id(pb, id, index, piece_id, NULL)
	    || !piece_ref(pb, id, index, ref, path))
		return 0;
	/* LET GO FIRST: a crash between leaves a file no bucket serves, which
	 * the next let-go removes, rather than a bucket naming no file. */
	err = fzn_buckets_let_go(pb->b, FZN_BUCKETS_PIECES, piece_id);
	if (err != FZN_BUCKETS_OK && err != FZN_BUCKETS_ABSENT)
		return 0;
	return remove(path) == 0 || errno == ENOENT;
}

/* ---- reading ------------------------------------------------------------------ */

/* A REF, read: `p/IDHEX.INDEX`, its path into `path`. 0 for anything else. */
static int ref_path(const fzn_piece_buckets_t *pb, const uint8_t *ref, size_t ref_len,
                    char path[PATH_MAX_])
{
	char r[FZN_BUCKETS_REF_MAX + 1u];
	unsigned index = 0;
	size_t i;
	int k;

	if (ref_len < 2u + 64u + 2u || ref_len > 2u + 64u + 3u || ref[0] != 'p' || ref[1] != '/'
	    || ref[66] != '.')
		return 0;
	memcpy(r, ref, ref_len);
	r[ref_len] = '\0';
	for (i = 2; i < 66u; i++)
		if (fzn_hex_digit_lower(r[i]) < 0)
			return 0;
	for (i = 67; i < ref_len; i++) {
		if (r[i] < '0' || r[i] > '9')
			return 0;
		index = index * 10u + (unsigned)(r[i] - '0');
	}
	if (index >= FZN_ERASURE_PIECES_MAX || (ref_len == 69u && r[67] == '0'))
		return 0;
	r[66] = '\0';
	k = snprintf(path, PATH_MAX_, "%s/%s.%u.piece", pb->dir, r + 2, index);
	return k > 0 && (size_t)k < PATH_MAX_;
}

int fzn_piece_buckets_host(const fzn_piece_buckets_t *pb,
                           const uint8_t piece_id[FZN_BUCKETS_ID_LEN], uint8_t host[32])
{
	uint8_t ref[FZN_BUCKETS_REF_MAX], head[FZN_PIECE_HEAD_LEN];
	char path[PATH_MAX_];
	size_t ref_len = 0;
	uint64_t size = 0;
	ssize_t got;
	int fd;

	if (!pb || !piece_id || !host
	    || fzn_buckets_ref(pb->b, FZN_BUCKETS_PIECES, piece_id, ref, &ref_len, &size)
	               != FZN_BUCKETS_OK
	    || !ref_path(pb, ref, ref_len, path))
		return 0;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	got = read(fd, head, sizeof(head));
	(void)close(fd);
	if (got != (ssize_t)sizeof(head))
		return 0;
	/* `chunk/piece_wire.situ`: the host after the version, the kind and the
	 * item's id. */
	memcpy(host, head + 2u + FZN_BUCKETS_ID_LEN, 32u);
	return 1;
}

static int item_read(void *ctx, const uint8_t *ref, size_t ref_len, uint64_t offset,
                     uint8_t *out, size_t n)
{
	fzn_piece_buckets_t *pb = (fzn_piece_buckets_t *)ctx;
	char path[PATH_MAX_];
	int fd;

	if (!pb || !out || !ref_path(pb, ref, ref_len, path))
		return 0;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	while (n) {
		ssize_t got = pread(fd, out, n, (off_t)offset);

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

/* ---- releasing ---------------------------------------------------------------- */

/* `chunk/piece_wire.situ`'s fzn_erasure_release, written and read through
 * the code situ generates (sec 1371): where its signature starts, and the
 * label the signature is over, so a signature over a log trailer or
 * anything else the same key signs is never one over a release. */
#define REL_SIG 99u
#define REL_LABEL "fuzznet.piece.release"

/* `rec`'s signed bytes, the label and its NUL first, into `msg`. */
static size_t release_msg(const uint8_t rec[FZN_PIECE_RELEASE_LEN],
                          uint8_t msg[sizeof(REL_LABEL) + REL_SIG])
{
	memcpy(msg, REL_LABEL, sizeof(REL_LABEL));
	memcpy(msg + sizeof(REL_LABEL), rec, REL_SIG);
	return sizeof(REL_LABEL) + REL_SIG;
}

int fzn_piece_buckets_release(fzn_piece_buckets_t *pb, const fzn_sign_ops_t *signer,
                              const uint8_t host[32], const uint8_t id[FZN_BUCKETS_ID_LEN],
                              unsigned index, const uint8_t piece_id[FZN_BUCKETS_ID_LEN],
                              const uint8_t keeper[32], uint32_t month)
{
	uint8_t rec[FZN_PIECE_RELEASE_LEN], msg[sizeof(REL_LABEL) + REL_SIG];
	situ_msg_t m;
	situ_view_t v;

	if (!pb || !pb->b || !signer || !signer->sign || !host || !id || !piece_id || !keeper
	    || index >= FZN_ERASURE_PIECES_MAX)
		return 0;
	memset(rec, 0, sizeof(rec));
	situ_msg_init(&m, rec, (uint32_t)sizeof(rec));
	if (fzn_piece_wire_fzn_erasure_release_view(&m, 0u, &v) != SITU_OK)
		return 0;
	fzn_piece_wire_fzn_erasure_release_version_set(v, 1u);
	fzn_piece_wire_fzn_erasure_release_marker_set(v, 255u);
	memcpy(fzn_piece_wire_fzn_erasure_release_item_id_ptr(v), id, FZN_BUCKETS_ID_LEN);
	memcpy(fzn_piece_wire_fzn_erasure_release_host_ptr(v), host, 32u);
	fzn_piece_wire_fzn_erasure_release_index_set(v, (uint8_t)index);
	memcpy(fzn_piece_wire_fzn_erasure_release_piece_id_ptr(v), piece_id, FZN_BUCKETS_ID_LEN);
	if (!signer->sign(signer->ctx, fzn_piece_wire_fzn_erasure_release_sig_ptr(v), msg,
	                  release_msg(rec, msg)))
		return 0;
	return fzn_buckets_add(pb->b, FZN_BUCKETS_PIECES, keeper, month, rec, sizeof(rec), NULL)
	       == FZN_BUCKETS_OK;
}

/* TAKE A RELEASE placed on this host: signed by the host it names, and the
 * piece it names let go here when this host keeps it -- its file's bytes
 * hash to the id released and its head says it is of that host. Kept as an
 * item either way, so this host's bucket agrees with the releaser's. */
static fzn_node_apply_outcome_t take_release(fzn_piece_buckets_t *pb, const uint8_t subject[32],
                                             uint32_t month, const uint8_t *rec)
{
	uint8_t msg[sizeof(REL_LABEL) + REL_SIG], got[FZN_BUCKETS_ID_LEN];
	char ref[FZN_BUCKETS_REF_MAX + 1u], path[PATH_MAX_];
	const uint8_t *host, *piece_id;
	uint8_t *bytes;
	size_t len = 0;
	situ_msg_t m;
	situ_view_t v;
	unsigned index;

	/* READ AS THE SCHEMA SAYS, sec 1371: version, marker and an index
	 * inside a cut the generated validate's. */
	situ_msg_init(&m, (uint8_t *)(uintptr_t)rec, FZN_PIECE_RELEASE_LEN);
	if (fzn_piece_wire_fzn_erasure_release_view(&m, 0u, &v) != SITU_OK
	    || fzn_piece_wire_fzn_erasure_release_validate(v) != SITU_OK)
		return FZN_NODE_APPLY_REFUSED;
	host = fzn_piece_wire_fzn_erasure_release_host_ptr(v);
	piece_id = fzn_piece_wire_fzn_erasure_release_piece_id_ptr(v);
	index = fzn_piece_wire_fzn_erasure_release_index_get(v);
	if (memcmp(subject, pb->self, 32u) != 0
	    || !pb->sign->verify(pb->sign->ctx, host, msg, release_msg(rec, msg),
	                         fzn_piece_wire_fzn_erasure_release_sig_ptr(v)))
		return FZN_NODE_APPLY_REFUSED;
	if (!piece_ref(pb, fzn_piece_wire_fzn_erasure_release_item_id_ptr(v), index, ref, path))
		return FZN_NODE_APPLY_REFUSED;
	bytes = file_bytes(path, &len);
	if (bytes) {
		int ours = len >= FZN_PIECE_HEAD_LEN && fzn_buckets_id(pb->hash, bytes, len, got)
		           && memcmp(got, piece_id, FZN_BUCKETS_ID_LEN) == 0
		           && memcmp(bytes + 2u + FZN_BUCKETS_ID_LEN, host, 32u) == 0;

		free(bytes);
		if (ours) {
			fzn_buckets_err_t err = fzn_buckets_let_go(pb->b, FZN_BUCKETS_PIECES, piece_id);

			if ((err != FZN_BUCKETS_OK && err != FZN_BUCKETS_ABSENT)
			    || (remove(path) != 0 && errno != ENOENT))
				return FZN_NODE_APPLY_NOT_SAVED;
		}
	}
	return fzn_buckets_add(pb->b, FZN_BUCKETS_PIECES, subject, month, rec,
	                       FZN_PIECE_RELEASE_LEN, NULL)
	               == FZN_BUCKETS_OK
	       ? FZN_NODE_APPLY_APPLIED
	       : FZN_NODE_APPLY_NOT_SAVED;
}

/* ---- keeping ------------------------------------------------------------------ */

/* KEEP `item`, a piece placed on `subject`: only one placed on this host,
 * and only a piece's shape -- kept under its own name and taken. */
static fzn_node_apply_outcome_t keep(fzn_piece_buckets_t *pb, const uint8_t subject[32],
                                     uint32_t month, const uint8_t *item, size_t len,
                                     const uint8_t id[FZN_BUCKETS_ID_LEN])
{
	char ref[FZN_BUCKETS_REF_MAX + 1u], path[PATH_MAX_];
	uint8_t of[FZN_BUCKETS_ID_LEN];
	unsigned index = 0;

	/* PLACED ON THIS HOST, by its bucket and by its own head, sec 601:
	 * `chunk/piece_wire.situ` names the keeper after the version, the kind, the
	 * item's id and host, its length, k, m and the index. */
	if (memcmp(subject, pb->self, 32u) != 0 || len < FZN_PIECE_HEAD_LEN
	    || memcmp(item + 77u, pb->self, 32u) != 0)
		return FZN_NODE_APPLY_REFUSED;
	switch (fzn_pieces_keep(pb->dir, item, len, of, &index)) {
	case FZN_PIECES_OK:
		break;
	case FZN_PIECES_ERR_FILE:
		return FZN_NODE_APPLY_NOT_SAVED;
	default:
		return FZN_NODE_APPLY_REFUSED;
	}
	if (!piece_ref(pb, of, index, ref, path))
		return FZN_NODE_APPLY_REFUSED;
	return fzn_buckets_add_ref(pb->b, FZN_BUCKETS_PIECES, subject, month, id, len,
	                           (const uint8_t *)ref, strlen(ref), NULL)
	                       == FZN_BUCKETS_OK
	               ? FZN_NODE_APPLY_APPLIED
	               : FZN_NODE_APPLY_NOT_SAVED;
}

static fzn_node_apply_outcome_t item_file(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
                                          uint32_t month, const uint8_t *item, size_t len)
{
	fzn_piece_buckets_t *pb = (fzn_piece_buckets_t *)ctx;
	uint8_t id[FZN_BUCKETS_ID_LEN];

	if (!pb || !fzn_buckets_id(pb->hash, item, len, id))
		return FZN_NODE_APPLY_REFUSED;
	/* A RELEASE, by its marker, which no piece's kind is. */
	if (len == FZN_PIECE_RELEASE_LEN && item[0] == 1u && item[1] == 255u)
		return take_release(pb, subject, month, item);
	return keep(pb, subject, month, item, len, id);
}

static int item_stage(void *ctx, const uint8_t id[FZN_BUCKETS_ID_LEN], uint64_t total,
                      uint64_t offset, const uint8_t *bytes, size_t n)
{
	fzn_piece_buckets_t *pb = (fzn_piece_buckets_t *)ctx;

	if (!pb || total == 0u || total > FZN_BUCKETS_LARGE_MAX)
		return 0;
	/* A PART AT 0 BEGINS AN ITEM afresh, whatever was staged. */
	if (offset == 0u) {
		if (pb->staging_cap < total) {
			uint8_t *grown = realloc(pb->staging, (size_t)total);

			if (!grown)
				return 0;
			pb->staging = grown;
			pb->staging_cap = (size_t)total;
		}
		memcpy(pb->stage_id, id, FZN_BUCKETS_ID_LEN);
		pb->stage_total = total;
		pb->staged = 0;
	}
	if (memcmp(pb->stage_id, id, FZN_BUCKETS_ID_LEN) != 0 || total != pb->stage_total
	    || offset != pb->staged || n > total - offset)
		return 0;
	memcpy(pb->staging + offset, bytes, n);
	pb->staged += n;
	return 1;
}

static fzn_node_apply_outcome_t item_finish(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN],
                                            uint32_t month, const uint8_t id[FZN_BUCKETS_ID_LEN],
                                            uint64_t total)
{
	fzn_piece_buckets_t *pb = (fzn_piece_buckets_t *)ctx;
	uint8_t got[FZN_BUCKETS_ID_LEN];

	if (!pb || pb->staged != total || pb->stage_total != total
	    || memcmp(pb->stage_id, id, FZN_BUCKETS_ID_LEN) != 0
	    || !fzn_buckets_id(pb->hash, pb->staging, pb->staged, got)
	    || memcmp(got, id, FZN_BUCKETS_ID_LEN) != 0)
		return FZN_NODE_APPLY_REFUSED;
	pb->staged = 0;
	return keep(pb, subject, month, pb->staging, (size_t)total, id);
}

/* ---- wanted -------------------------------------------------------------------- */

/* THE PIECES PLACED ON THIS HOST, and no others. */
static int item_wanted(void *ctx, const uint8_t subject[FZN_PUBKEY_LEN], uint32_t month)
{
	fzn_piece_buckets_t *pb = (fzn_piece_buckets_t *)ctx;

	(void)month;
	return pb && memcmp(subject, pb->self, 32u) == 0;
}

void fzn_piece_buckets_filer(fzn_piece_buckets_t *pb, fzn_reconcile_filer_t *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->file = item_file;
	out->wanted = item_wanted;
	out->ctx = pb;
	out->stage = item_stage;
	out->finish = item_finish;
	out->read = item_read;
}
