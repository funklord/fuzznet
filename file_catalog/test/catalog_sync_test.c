/* catalog_sync_test -- a file catalog pulled from another host, project.md
 * sec 2056: the grants kept and found, a version served a slice at a time
 * and pulled whole, restored to the same as the source's own, a second pull
 * of it fetching nothing, a pull cut off and resumed fetching only what it
 * lacked, a part of the tree pulled alone, the refusals, and a pull over a
 * slow link leaving room for what else crosses it; small pieces many in
 * flight beside a fetch of node/files' own, and a version's list read a step
 * at a time (sec 2059). The two hosts are two
 * stores here, the requests handed from one to the other in this process.
 * Over real files under a scratch directory made with mkdtemp and removed
 * whole at the end, failing when anything is left. */
#define _GNU_SOURCE

#include "../file_catalog.h"
#include "../sync.h"
#include "../version.h"

#include "../../wire/cmd.h"
#include "../../wire/status.h"
#include "../../wire/generated/catalog_sync.h"
#include "../../wire/generated/catalog_sync_build.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"

#ifdef FZN_FLOG_ON
#include "flog.h"
#endif

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL catalog_sync_test.c:%d: %s\n", __LINE__, what); \
		}                                                                             \
	} while (0)

static char base[256];
static fzn_hash_ops_t hash;
static fzn_aead_ops_t aead;
static fzn_random_ops_t rng;
static const uint8_t PULLER[32] = { 0xb1, 0xb2, 0xb3 };
static const uint8_t STRANGER[32] = { 0x5e, 0x5e };

static const char *at(const char *rel)
{
	static char p[16][512];
	static unsigned k;

	k = (k + 1u) % 16u;
	(void)snprintf(p[k], sizeof(p[k]), "%s/%s", base, rel);
	return p[k];
}

#ifdef FZN_FLOG_ON
static struct {
	int pull_info, pull_warn, pull_debug, serve_info, serve_note, serve_warn, serve_err, grants_info, grants_debug,
	    grants_err;
} seen;

static int capture(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	/* A SINK MAY TOUCH errno, as one whose write failed does, sec 2065: the
	 * library may not read an errno a log call stood between. */
	errno = EIO;
	if (!m->subsystem)
		return 0;
	if (strcmp(m->subsystem, "file_catalog/pull") == 0 && m->type == FLOG_INFO)
		seen.pull_info++;
	if (strcmp(m->subsystem, "file_catalog/pull") == 0 && m->type == FLOG_WARN)
		seen.pull_warn++;
	if (strcmp(m->subsystem, "file_catalog/serve") == 0 && m->type == FLOG_INFO)
		seen.serve_info++;
	if (strcmp(m->subsystem, "file_catalog/serve") == 0 && m->type == FLOG_NOTE)
		seen.serve_note++;
	if (strcmp(m->subsystem, "file_catalog/grants") == 0 && m->type == FLOG_INFO)
		seen.grants_info++;
	if (strcmp(m->subsystem, "file_catalog/grants") == 0 && m->type == FLOG_DEBUG)
		seen.grants_debug++;
	if (strcmp(m->subsystem, "file_catalog/grants") == 0 && m->type == FLOG_ERR)
		seen.grants_err++;
	if (strcmp(m->subsystem, "file_catalog/pull") == 0 && m->type == FLOG_DEBUG)
		seen.pull_debug++;
	if (strcmp(m->subsystem, "file_catalog/serve") == 0 && m->type == FLOG_WARN)
		seen.serve_warn++;
	if (strcmp(m->subsystem, "file_catalog/serve") == 0 && m->type == FLOG_ERR)
		seen.serve_err++;
	return 0;
}

static flog_t the_log;
#define LOG_OF (&the_log)
#else
#define LOG_OF NULL
#endif

/* ------------------------------------------------------------ fixtures */

static void put(const char *rel, size_t n, unsigned seed)
{
	static uint8_t buf[2000000];
	int fd = open(at(rel), O_WRONLY | O_CREAT | O_TRUNC, 0644);

	for (size_t i = 0; i < n && i < sizeof(buf); i++)
		buf[i] = (uint8_t)(seed * 131u + i * 7u + (i >> 9) * seed);
	if (fd < 0 || n > sizeof(buf) || write(fd, buf, n) != (ssize_t)n)
		fprintf(stderr, "  fixture: could not write %s\n", rel);
	if (fd >= 0)
		(void)close(fd);
}

/* THE SOURCE'S TREE: files of several pieces, a directory `sub` and one
 * `subling` beside it whose name `sub` begins, a symlink, many small files. */
static void make_tree(void)
{
	char name[64];

	(void)mkdir(at("src"), 0755);
	(void)mkdir(at("src/sub"), 0750);
	(void)mkdir(at("src/sub/deep"), 0700);
	(void)mkdir(at("src/subling"), 0755);
	put("src/a.txt", 300, 1);
	put("src/big", 200000, 2);
	put("src/sub/b", 50000, 3);
	put("src/sub/deep/c", 10000, 4);
	put("src/subling/d", 7000, 5);
	(void)symlink("../a.txt", at("src/sub/l"));
	for (unsigned i = 0; i < 24u; i++) {
		(void)snprintf(name, sizeof(name), "src/many%02u", i);
		put(name, 3000u + i * 100u, 10u + i);
	}
}

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)ftw;
	if (flag == FTW_DP || flag == FTW_D) {
		(void)chmod(path, 0700);
		return rmdir(path) == 0 ? 0 : (fprintf(stderr, "  left %s: %s\n", path, strerror(errno)), 1);
	}
	(void)st;
	return unlink(path) == 0 ? 0 : (fprintf(stderr, "  left %s: %s\n", path, strerror(errno)), 1);
}

static int open_up(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)ftw;
	(void)st;
	if (flag == FTW_D || flag == FTW_DNR || flag == FTW_F)
		(void)chmod(path, 0700);
	return 0;
}

static int remove_scratch(void)
{
	struct stat st;

	if (!strstr(base, "/fzn-catalog-sync-") || strlen(base) < 25u)
		return 0;
	(void)nftw(base, open_up, 32, FTW_PHYS);
	(void)nftw(base, rm_one, 32, FTW_PHYS | FTW_DEPTH);
	return lstat(base, &st) != 0;
}

static int open_store(fzn_file_catalog_store_t *s, const char *rel)
{
	memset(s, 0, sizeof(*s));
	s->log = LOG_OF;
	if (fzn_file_catalog_store_open(s, at(rel), 1, &hash, &aead, &rng) != FZN_FILE_CATALOG_OK)
		return 0;
	s->piece_max = 16384u; /* so `big` is thirteen pieces */
	return 1;
}

static uint64_t scan_into(const char *store_rel)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_scan_result_t res;
	char root[512];
	fzn_file_catalog_err_t err;

	if (!open_store(&s, store_rel))
		return 0;
	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&res, 0, sizeof(res));
	err = fzn_file_catalog_scan(&s, root, 0, NULL, NULL, &res);
	fzn_file_catalog_store_close(&s);
	return err == FZN_FILE_CATALOG_OK ? res.number : 0;
}

/* ---------------------------------------------- the requests between them */

typedef struct run {
	/* STOP after this many blob answers, 0 for never: the pull cut off. */
	unsigned blob_answers_until;
	unsigned blob_answers, version_answers, not_yet;
	uint64_t blob_bytes;
	/* A LINK, where `rate` is set: bytes a millisecond each way, and a
	 * delay each way; `waited` the most anything sent behind the pull's
	 * answers would wait in its queue. */
	uint64_t rate, delay_ms, waited_ms, took_ms;
	const uint8_t *sender;
	/* THE STEPS TAKEN WHILE THE VERSION'S LIST WAS READ, sec 2059. */
	unsigned listing_steps, laying_steps;
	/* A FETCH OF NODE/FILES' OWN BESIDE THE PULL, where `side` is set: in
	 * the module's one bitmap, a request each step, answered from
	 * `side_from` at once; its end's word in `side_err`. */
	fzn_node_files_fetching_t *side;
	const fzn_node_files_t *side_from;
	int side_done;
	fzn_node_files_err_t side_err;
	size_t side_steps_beside;
	/* A SOURCE BEFORE SEC 2104: an ask naming the version held is no
	 * request it reads, and is answered as such. */
	int old_source;
	/* A SOURCE ON A CONNECTION PAID BY AMOUNT, sec 2400: this many asks for
	 * the version, and then for pieces, refused as such before it is free. */
	unsigned metered_versions, metered_pieces;
} run_t;

#define OUT_MAX 256u

/* THE PULL DRIVEN TO ITS END, or to the run's stop: each request answered
 * by the source -- at once, or over the run's link -- and handed back. */
static void drive(fzn_file_catalog_pull_t *p, fzn_file_catalog_serve_t *s, const fzn_file_catalog_grants_t *g, run_t *r)
{
	static uint8_t request[8192], reply[FZN_NODE_FILES_REPLY_MAX + 64u];
	static struct {
		int kind;
		uint32_t tag;
		uint64_t due;
		size_t len;
		uint8_t reply[FZN_NODE_FILES_REPLY_MAX + 64u];
	} out[OUT_MAX];
	size_t n_out = 0, len = 0, steps = 0;
	uint64_t now = 1000, link_free = 1000;
	const uint64_t began = now;
	int kind;
	uint32_t tag;

	while (!fzn_file_catalog_pull_over(p) && steps++ < 2000000u) {
		while (n_out < OUT_MAX
		       && fzn_file_catalog_pull_next(p, now, 1, &kind, &tag, request, sizeof(request), &len)) {
			size_t n = r->old_source && len > 1u && request[1] == FZN_CATALOG_SYNC_OP_VERSION_FROM
			                   ? fzn_status_write(reply, sizeof(reply), FZN_STATUS_MALFORMED, "not a catalog's request")
			                   : fzn_file_catalog_serve_answer(s, g, r->sender ? r->sender : PULLER, request, len,
			                                                   reply, sizeof(reply));

			{
				unsigned *left = kind == FZN_FILE_CATALOG_PULL_ASK_BLOB ? &r->metered_pieces : &r->metered_versions;

				if (*left) {
					--*left;
					n = fzn_status_write(reply, sizeof(reply), FZN_STATUS_METERED, "paid by amount");
				}
			}
			if (kind == FZN_FILE_CATALOG_PULL_ASK_BLOB) {
				r->blob_answers++;
				r->blob_bytes += n;
			} else {
				r->version_answers++;
				r->not_yet += n > 2u && reply[0] == FZN_CMD_CATALOG && reply[2] == 0u;
			}
			out[n_out].kind = kind;
			out[n_out].tag = tag;
			out[n_out].len = n;
			memcpy(out[n_out].reply, reply, n);
			if (r->rate) {
				const uint64_t arrive = now + r->delay_ms;
				const uint64_t start = arrive > link_free ? arrive : link_free;

				link_free = start + n / r->rate + 1u;
				out[n_out].due = link_free + r->delay_ms;
			} else {
				out[n_out].due = now + 1u;
			}
			n_out++;
			if (r->blob_answers_until && r->blob_answers >= r->blob_answers_until)
				return;
		}
		if (p->stage == FZN_FILE_CATALOG_PULL_LISTING) {
			r->listing_steps += p->reading != 0;
			r->laying_steps += !p->reading && p->laid > 0u;
		}
		/* THE SIDE FETCH, a request a step, while the pull's run. */
		if (r->side && !r->side_done) {
			static uint8_t side_req[2048], side_reply[FZN_NODE_FILES_REPLY_MAX + 64u];
			size_t peer = 0, side_len = 0, got;
			uint32_t side_tag = 0;

			if (fzn_node_files_fetching_over(r->side)) {
				r->side_err = fzn_node_files_fetching_end(r->side, NULL, NULL);
				r->side_done = 1;
			} else if (fzn_node_files_fetching_next(r->side, now, &peer, &side_tag, side_req, sizeof(side_req),
			                                        &side_len)) {
				got = fzn_node_files_answer(r->side_from, side_req, side_len, side_reply, sizeof(side_reply));
				fzn_node_files_fetching_take(r->side, side_tag, got ? side_reply : NULL, got, now);
				if (fzn_file_catalog_pull_fetching(p))
					r->side_steps_beside++;
			}
		}
		/* WHAT ELSE WOULD WAIT, sent now behind the queue. */
		if (r->rate && link_free > now && link_free - now > r->waited_ms)
			r->waited_ms = link_free - now;
		if (!n_out) {
			now += 50u;
			continue;
		}
		{
			size_t first = 0;

			for (size_t i = 1; i < n_out; i++)
				if (out[i].due < out[first].due)
					first = i;
			if (out[first].due > now)
				now = out[first].due;
			fzn_file_catalog_pull_take(p, out[first].kind, out[first].tag, out[first].len ? out[first].reply : NULL,
			                           out[first].len, now);
			out[first] = out[--n_out];
		}
	}
	r->took_ms = now - began;
}

static fzn_file_catalog_err_t pull_of(fzn_file_catalog_pull_t *p, const char *into_rel, const char *root, uint64_t number)
{
	return fzn_file_catalog_pull_begin(p, at(into_rel), root, number, 8u, &hash, &aead, &rng, LOG_OF);
}

/* TWO VERSIONS THE SAME, item by item, in every attribute a restore sets. */
static int same_versions(const char *a_rel, uint64_t na, const char *b_rel, uint64_t nb)
{
	fzn_file_catalog_store_t a, b;
	fzn_file_catalog_reader_t ra, rb;
	fzn_file_catalog_entry_t *ea, *eb;
	int x = -1, y = -1, same = 1;

	if (!open_store(&a, a_rel))
		return 0;
	if (!open_store(&b, b_rel)) {
		fzn_file_catalog_store_close(&a);
		return 0;
	}
	if (fzn_file_catalog_reader_open(&a, na, &ra) != FZN_FILE_CATALOG_OK
	    || fzn_file_catalog_reader_open(&b, nb, &rb) != FZN_FILE_CATALOG_OK) {
		fzn_file_catalog_store_close(&a);
		fzn_file_catalog_store_close(&b);
		return 0;
	}
	same = strcmp(ra.root, rb.root) == 0;
	for (;;) {
		x = fzn_file_catalog_reader_next(&ra, &ea);
		y = fzn_file_catalog_reader_next(&rb, &eb);
		if (x != 1 || y != 1)
			break;
		if (strcmp(ea->path, eb->path) != 0
		    || (fzn_file_catalog_differs(ea, eb) & (FZN_FILE_CATALOG_DIFF_STATE | FZN_FILE_CATALOG_DIFF_ATIME))) {
			fprintf(stderr, "  differs: \"%s\" against \"%s\"\n", ea->path, eb->path);
			same = 0;
		}
	}
	same &= x == 0 && y == 0;
	fzn_file_catalog_reader_close(&ra);
	fzn_file_catalog_reader_close(&rb);
	fzn_file_catalog_store_close(&a);
	fzn_file_catalog_store_close(&b);
	return same;
}

static int same_bytes(const char *a_rel, const char *b_rel)
{
	static uint8_t x[1u << 18], y[1u << 18];
	FILE *a = fopen(at(a_rel), "rb"), *b = fopen(at(b_rel), "rb");
	size_t nx = a ? fread(x, 1, sizeof(x), a) : 0, ny = b ? fread(y, 1, sizeof(y), b) : 1;

	if (a)
		(void)fclose(a);
	if (b)
		(void)fclose(b);
	return a && b && nx == ny && memcmp(x, y, nx) == 0;
}

static void on_unset(void *ctx, const char *path, fzn_file_catalog_unset_t what, const char *detail, int error)
{
	(void)ctx;
	if (what != FZN_FILE_CATALOG_UNSET_OWNER)
		fprintf(stderr, "  not set: \"%s\" %d %s: %s\n", path, (int)what, detail ? detail : "", strerror(error));
}

static int restore_from(const char *store_rel, uint64_t number, const char *target_rel)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_restore_result_t res;
	fzn_file_catalog_err_t err;

	if (!open_store(&s, store_rel))
		return 0;
	memset(&res, 0, sizeof(res));
	err = fzn_file_catalog_restore(&s, number, at(target_rel), on_unset, NULL, &res);
	fzn_file_catalog_store_close(&s);
	return err == FZN_FILE_CATALOG_OK;
}

static int exists(const char *rel)
{
	struct stat st;

	return lstat(at(rel), &st) == 0;
}

/* ------------------------------------------------------------- the tests */

static void test_roots(void)
{
	CHECK(fzn_file_catalog_sync_root_ok("/", 1) && fzn_file_catalog_sync_root_ok("/srv/a", 6),
	      "an absolute path was refused");
	CHECK(!fzn_file_catalog_sync_root_ok("srv", 3) && !fzn_file_catalog_sync_root_ok("/srv/", 5)
	              && !fzn_file_catalog_sync_root_ok("/srv//a", 7) && !fzn_file_catalog_sync_root_ok("/srv/../etc", 11)
	              && !fzn_file_catalog_sync_root_ok("/srv/./a", 8) && !fzn_file_catalog_sync_root_ok("/a\0b", 4),
	      "a path that is not plainly absolute was taken");
	CHECK(fzn_file_catalog_sync_within("/srv", "/srv") && fzn_file_catalog_sync_within("/srv", "/srv/a")
	              && fzn_file_catalog_sync_within("/", "/etc"),
	      "a path in a tree was not within it");
	CHECK(!fzn_file_catalog_sync_within("/srv/a", "/srv/ab") && !fzn_file_catalog_sync_within("/srv/a", "/srv"),
	      "a path beside a tree, or above it, was within it");
}

static void test_grants(void)
{
	fzn_file_catalog_grants_t g, again;
	fzn_file_catalog_grant_t one;
	char path[512];
	int fd;

	(void)snprintf(path, sizeof(path), "%s", at("grants"));
	CHECK(fzn_file_catalog_grants_load(&g, path, LOG_OF) == FZN_FILE_CATALOG_OK && g.n == 0u,
	      "no grants file was not read as no grants");
	memset(&one, 0, sizeof(one));
	memcpy(one.host, PULLER, 32u);
	(void)snprintf(one.root, sizeof(one.root), "%s", at("src"));
	(void)snprintf(one.store, sizeof(one.store), "%s", at("source"));
	CHECK(fzn_file_catalog_grants_put(&g, &one, 1) == FZN_FILE_CATALOG_OK
	              && fzn_file_catalog_grants_put(&g, &one, 1) == FZN_FILE_CATALOG_OK && g.n == 1u,
	      "a grant made twice was not one");
	CHECK(fzn_file_catalog_grants_load(&again, path, LOG_OF) == FZN_FILE_CATALOG_OK && again.n == 1u
	              && memcmp(again.list[0].host, PULLER, 32u) == 0 && strcmp(again.list[0].root, one.root) == 0
	              && strcmp(again.list[0].store, one.store) == 0,
	      "a grant did not read back as it was made");
	CHECK(fzn_file_catalog_grants_find(&again, PULLER, at("src")) && fzn_file_catalog_grants_find(&again, PULLER, at("src/sub")),
	      "a grant did not reach its root and what is under it");
	CHECK(!fzn_file_catalog_grants_find(&again, STRANGER, at("src")), "a grant reached a host it was not made to");
	CHECK(!fzn_file_catalog_grants_find(&again, PULLER, base), "a grant reached above its root");
	fzn_file_catalog_grants_free(&again);
	{
		struct stat st;

		CHECK(stat(path, &st) == 0 && (st.st_mode & 0777u) == 0600u, "the grants file is not 0600");
	}
	CHECK(fzn_file_catalog_grants_put(&g, &one, 0) == FZN_FILE_CATALOG_OK && g.n == 0u
	              && fzn_file_catalog_grants_put(&g, &one, 0) == FZN_FILE_CATALOG_ERR_ABSENT,
	      "a grant taken back was not gone, or one never made was taken back");
	CHECK(fzn_file_catalog_grants_put(&g, &one, 1) == FZN_FILE_CATALOG_OK, "fixture: the grant made again");
	/* A FILE CUT SHORT grants nothing; one others may read is refused. */
	(void)truncate(path, 20);
	CHECK(fzn_file_catalog_grants_load(&again, path, LOG_OF) == FZN_FILE_CATALOG_ERR_DAMAGED && again.n == 0u,
	      "a grants file cut short granted something");
	CHECK(fzn_file_catalog_grants_put(&g, &one, 1) == FZN_FILE_CATALOG_OK, "fixture: the grants written whole again");
	(void)chmod(path, 0644);
	CHECK(fzn_file_catalog_grants_load(&again, path, LOG_OF) == FZN_FILE_CATALOG_ERR_EXPOSED,
	      "a grants file others may read was taken");
	(void)chmod(path, 0600);
	fzn_file_catalog_grants_free(&g);
	fd = open(path, O_RDONLY);
	CHECK(fd >= 0, "the grants file is gone");
	if (fd >= 0)
		(void)close(fd);
}

static fzn_file_catalog_grants_t grants;
static fzn_file_catalog_serve_t serve;
static uint64_t v1, v2;

static void test_whole_pull(void)
{
	static fzn_file_catalog_pull_t p;
	run_t r;
	char root[512];

	memset(&r, 0, sizeof(r));
	(void)snprintf(root, sizeof(root), "%s", at("src"));
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "a pull did not begin");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE, p.why[0] ? p.why : "a pull did not end done");
	CHECK(p.number == v1 && p.n_pieces > 30u && p.held == 0u && p.fetched == p.n_pieces && p.bytes_fetched > 0u
	              && p.bytes_fetched <= p.bytes,
	      "a first pull did not fetch every piece its version names");
	fzn_file_catalog_pull_end(&p);
	CHECK(same_versions("source", v1, "into", v1), "the version pulled is not the source's");
	CHECK(restore_from("into", v1, "restored") && same_bytes("src/big", "restored/big")
	              && same_bytes("src/sub/deep/c", "restored/sub/deep/c") && exists("restored/sub/l"),
	      "the version pulled did not restore the tree");
	/* AGAIN: held already, and nothing asked but the version. */
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "a second pull did not begin");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && r.blob_answers == 0u && strstr(p.why, "held here already"),
	      "a version held already was fetched again");
	fzn_file_catalog_pull_end(&p);
}

static void test_resume(void)
{
	static fzn_file_catalog_pull_t p;
	run_t r;
	char root[512], path[600];
	uint64_t held_then;
	struct stat st;

	put("src/new1", 120000, 31);
	put("src/new2", 90000, 32);
	CHECK((v2 = scan_into("source")) == v1 + 1u, "fixture: a second version");
	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&r, 0, sizeof(r));
	r.blob_answers_until = 12u;
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "a pull to cut off did not begin");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_PIECES, "the pull was not cut off among the pieces");
	fzn_file_catalog_pull_stop(&p, "cut off by the test");
	fzn_file_catalog_pull_end(&p);
	(void)snprintf(path, sizeof(path), "%s/versions/%012llu", at("into"), (unsigned long long)v2);
	CHECK(stat(path, &st) != 0, "a version was put in the store before its pieces were all there");
	held_then = p.held + p.fetched;
	/* THE REST: what the first pull held and fetched is not asked for. */
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "the pull did not begin again");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE, p.why[0] ? p.why : "the pull begun again did not end done");
	CHECK(p.held >= held_then && p.held + p.fetched == p.n_pieces, "a pull begun again did not count what it held");
	/* WHAT CAME IS WHAT WAS LACKED, give or take a span's proof each. */
	if (r.blob_bytes > p.bytes_fetched * 11u / 10u + 3u * 70000u)
		fprintf(stderr, "  begun again: %llu bytes answered for %llu fetched of %llu\n",
		        (unsigned long long)r.blob_bytes, (unsigned long long)p.bytes_fetched, (unsigned long long)p.bytes);
	CHECK(r.blob_bytes <= p.bytes_fetched * 11u / 10u + 3u * 70000u,
	      "a pull begun again fetched more than it lacked");
	fzn_file_catalog_pull_end(&p);
	CHECK(same_versions("source", v2, "into", v2) && restore_from("into", v2, "restored2")
	              && same_bytes("src/new1", "restored2/new1") && same_bytes("src/big", "restored2/big"),
	      "the version pulled after a cut did not restore the tree");
	/* A DELTA AT THE SOURCE: sent as a delta on the version the puller
	 * holds (sec 2104), and to a store holding nothing, whole -- never the
	 * source's own delta, on a base the puller may lack (sec 2083). */
	{
		fzn_file_catalog_store_t a, b;
		uint32_t at_source = 0, here = 9;

		CHECK(open_store(&a, "source") && open_store(&b, "into")
		              && fzn_file_catalog_version_size(&a, v2, NULL, NULL, &at_source) == FZN_FILE_CATALOG_OK
		              && fzn_file_catalog_version_size(&b, v2, NULL, NULL, &here) == FZN_FILE_CATALOG_OK
		              && at_source == 1u && here == 1u,
		      "a version kept as a delta at the source was not pulled as a delta on the version held");
		fzn_file_catalog_store_close(&a);
		fzn_file_catalog_store_close(&b);
		memset(&r, 0, sizeof(r));
		CHECK(pull_of(&p, "into-fresh", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull into an empty store");
		drive(&p, &serve, &grants, &r);
		CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && !p.delta, p.why[0] ? p.why : "a pull into an empty store failed");
		fzn_file_catalog_pull_end(&p);
		here = 9;
		CHECK(open_store(&b, "into-fresh")
		              && fzn_file_catalog_version_size(&b, v2, NULL, NULL, &here) == FZN_FILE_CATALOG_OK && here == 0u
		              && same_versions("source", v2, "into-fresh", v2),
		      "a version kept as a delta at the source was not pulled whole into a store holding no base");
		fzn_file_catalog_store_close(&b);
	}
}

/* A PIECE GONE FROM THE SOURCE'S STORE, sec 2440: the others come all the same, the pull says how
 * many it lacks and puts no version in the store; and with the piece back, that alone is asked. */
static void test_a_piece_the_source_lacks(void)
{
	static fzn_file_catalog_pull_t p;
	fzn_file_catalog_store_t a;
	char root[512], path[900], away[720], hex[65];
	uint64_t pieces;
	struct stat st;
	size_t i;
	run_t r;

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&r, 0, sizeof(r));
	r.blob_answers_until = 4u;
	CHECK(pull_of(&p, "into-lacks", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull begun for its list");
	drive(&p, &serve, &grants, &r);
	while (p.stage == FZN_FILE_CATALOG_PULL_VERSION || p.stage == FZN_FILE_CATALOG_PULL_LISTING) {
		r.blob_answers_until++;
		drive(&p, &serve, &grants, &r);
	}
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_PIECES && p.n_pieces > 30u, "fixture: the pull among its pieces");
	/* ONE NOT COME YET, named once, and most of the others after it. */
	for (i = 0; i < p.n_pieces; i++) {
		size_t same = 0;

		for (size_t k = 0; k < p.n_pieces; k++)
			same += !memcmp(p.pieces[k].root, p.pieces[i].root, sizeof(p.pieces[i].root));
		if (!p.pieces[i].done && i >= p.next && same == 1u)
			break;
	}
	CHECK(i < p.n_pieces / 2u, "fixture: a piece still to fetch, with others after it");
	for (size_t k = 0; i < p.n_pieces && k < 32u; k++)
		(void)snprintf(hex + 2u * k, 3u, "%02x", p.pieces[i].root[k]);
	pieces = p.n_pieces;
	fzn_file_catalog_pull_stop(&p, "its list read");
	fzn_file_catalog_pull_end(&p);
	CHECK(open_store(&a, "source"), "fixture: the source's store");
	(void)snprintf(path, sizeof(path), "%s/%s", a.files.dir, hex);
	(void)snprintf(away, sizeof(away), "%.700s.away", path);
	fzn_file_catalog_store_close(&a);
	CHECK(rename(path, away) == 0, "fixture: the piece taken out of the source's store");

	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into-lacks", root, 0) == FZN_FILE_CATALOG_OK, "a pull did not begin");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && p.lacked == 1u && p.held + p.fetched + 1u == pieces
	              && strstr(p.why, "does not hold 1 of the"),
	      "one piece the source lacks ended the pull, or was not said");
	fzn_file_catalog_pull_end(&p);
	(void)snprintf(path, sizeof(path), "%s/versions/%012llu", at("into-lacks"), (unsigned long long)v2);
	CHECK(stat(path, &st) != 0, "a version with a piece missing was put in the store");
	away[strlen(away) - 5u] = '\0';
	(void)snprintf(path, sizeof(path), "%s.away", away);
	CHECK(rename(path, away) == 0, "fixture: the piece put back");
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into-lacks", root, 0) == FZN_FILE_CATALOG_OK, "a pull did not begin again");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.fetched == 1u && p.held + 1u == pieces && !p.lacked,
	      "with the piece back, the pull did not end with that alone");
	fzn_file_catalog_pull_end(&p);
	CHECK(same_versions("source", v2, "into-lacks", v2), "the version pulled is not the source's");
}

/* STOPPED BY A PERSON, sec 2135: no failure, no version, what came kept --
 * and whatever it was at, the version's own list included. */
static void test_cancel(void)
{
	static fzn_file_catalog_pull_t p;
	run_t r;
	char root[512];
	uint64_t here;

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&r, 0, sizeof(r));
	r.blob_answers_until = 60u;
	CHECK(pull_of(&p, "into-stopped", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull to stop");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_PIECES && p.fetched > 0u, "fixture: a pull among its pieces");
	here = p.held + p.fetched;
	fzn_file_catalog_pull_cancel(&p);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_STOPPED && fzn_file_catalog_pull_over(&p) && p.in_flight == 0u
	              && strcmp(p.why, "stopped as asked") == 0,
	      "a pull stopped as asked did not end so");
	fzn_file_catalog_pull_end(&p);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_STOPPED && p.fetched + p.held == here, "a pull stopped forgot what it had");
	/* A LATE STOP changes nothing. */
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into-stopped", root, 0) == FZN_FILE_CATALOG_OK, "a pull stopped did not begin again");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.held >= here && p.held + p.fetched == p.n_pieces,
	      p.why[0] ? p.why : "a pull stopped and asked again did not go on from what it had");
	fzn_file_catalog_pull_cancel(&p);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE, "a pull done was said stopped by a late stop");
	fzn_file_catalog_pull_end(&p);
	CHECK(same_versions("source", v2, "into-stopped", v2), "the version pulled after a stop is not the source's");
}

/* A SOURCE THAT SAYS IT IS ON A CONNECTION PAID BY AMOUNT, sec 2400, asked for the version or
 * among its pieces, is asked again rather than taken to refuse. */
static void test_metered(void)
{
	static fzn_file_catalog_pull_t p;
	run_t r;
	char root[512];

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&r, 0, sizeof(r));
	r.metered_versions = 2u;
	CHECK(pull_of(&p, "into-metered", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull from a metered source");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && !r.metered_versions && p.fetched > 0u,
	      p.why[0] ? p.why : "a pull whose version was not to be had yet did not go on");
	fzn_file_catalog_pull_end(&p);
	memset(&r, 0, sizeof(r));
	r.metered_pieces = 24u;
	CHECK(pull_of(&p, "into-metered-pieces", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a second such pull");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && !r.metered_pieces && p.fetched == p.n_pieces,
	      p.why[0] ? p.why : "a pull whose source went on mobile data among the pieces did not go on");
	fzn_file_catalog_pull_end(&p);
}

static void test_part(void)
{
	static fzn_file_catalog_pull_t p;
	run_t r;
	char root[512];

	memset(&r, 0, sizeof(r));
	(void)snprintf(root, sizeof(root), "%s", at("src/sub"));
	CHECK(pull_of(&p, "part", root, 0) == FZN_FILE_CATALOG_OK, "a pull of a part did not begin");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE, p.why[0] ? p.why : "a part's pull did not end done");
	fzn_file_catalog_pull_end(&p);
	CHECK(restore_from("part", v2, "restored-part") && same_bytes("src/sub/b", "restored-part/b")
	              && same_bytes("src/sub/deep/c", "restored-part/deep/c") && exists("restored-part/l"),
	      "a part pulled did not restore its directory");
	CHECK(!exists("restored-part/a.txt") && !exists("restored-part/big") && !exists("restored-part/subling")
	              && !exists("restored-part/d") && !exists("restored-part/sub"),
	      "a part pulled held what is outside it");
	{
		struct stat st;

		CHECK(stat(at("restored-part"), &st) == 0 && (st.st_mode & 0777u) == 0750u,
		      "a part's own directory was not restored as it was");
	}
	/* A NAME THAT ANOTHER'S BEGINS is no directory of the version. */
	memset(&r, 0, sizeof(r));
	(void)snprintf(root, sizeof(root), "%s", at("src/subl"));
	CHECK(pull_of(&p, "part-none", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull of no directory");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "no directory"),
	      "a part that is no directory was pulled");
	fzn_file_catalog_pull_end(&p);
}

static void test_refusals(void)
{
	static fzn_file_catalog_pull_t p;
	static uint8_t reply[1024];
	fzn_file_catalog_grants_t narrow;
	fzn_file_catalog_grant_t sub;
	run_t r;
	char root[512];
	fzn_status_t code;
	const uint8_t want[] = { FZN_CMD_CATALOG, 3u, 0u, 2u, 1u, 2u };
	size_t n;

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&r, 0, sizeof(r));
	r.sender = STRANGER;
	CHECK(pull_of(&p, "stranger", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a stranger's pull");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "refused") && r.blob_answers == 0u,
	      "a host granted nothing was served a version");
	fzn_file_catalog_pull_end(&p);
	n = fzn_file_catalog_serve_answer(&serve, &grants, STRANGER, want, sizeof(want), reply, sizeof(reply));
	CHECK(fzn_status_read(reply, n, &code, NULL, NULL) && code == FZN_STATUS_DENIED,
	      "a host granted nothing was answered a blob's request");
	/* A GRANT OF A PART reaches nothing above it. */
	memset(&narrow, 0, sizeof(narrow));
	memset(&sub, 0, sizeof(sub));
	memcpy(sub.host, PULLER, 32u);
	(void)snprintf(sub.root, sizeof(sub.root), "%s", at("src/sub"));
	(void)snprintf(sub.store, sizeof(sub.store), "%s", at("source"));
	narrow.list = &sub;
	narrow.n = narrow.cap = 1u;
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "narrow", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull above a grant");
	drive(&p, &serve, &narrow, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "refused"), "a pull above its grant was served");
	fzn_file_catalog_pull_end(&p);
	/* NO SERVE AT ALL is refused by the guard, not read through, sec 2065. */
	CHECK(fzn_file_catalog_serve_version(NULL, &sub, root, 0u, reply, sizeof(reply)) == 0u,
	      "a version was asked of no serve and not refused");
	/* ANOTHER ROOT into a store keeping one. */
	(void)snprintf(root, sizeof(root), "%s", at("src/sub"));
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_ERR_ROOT, "a store keeping one root took another's pull");
	/* A STORE GRANTED THAT WILL NOT OPEN, and one whose blobs cannot be
	 * written: said, both, and the asker told. */
	(void)snprintf(sub.root, sizeof(sub.root), "%s", at("src"));
	(void)snprintf(sub.store, sizeof(sub.store), "%s", at("nowhere"));
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "none-open", sub.root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull from a store not there");
	drive(&p, &serve, &narrow, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "would not open"),
	      "a granted store that would not open was not said so");
	fzn_file_catalog_pull_end(&p);
	{
		char blobs[600];

		CHECK(scan_into("sealless") == 1u, "fixture: a store whose blobs will not take a version");
		(void)snprintf(sub.store, sizeof(sub.store), "%s", at("sealless"));
		(void)snprintf(blobs, sizeof(blobs), "%s/blobs", at("sealless"));
		(void)chmod(blobs, 0500);
		memset(&r, 0, sizeof(r));
		CHECK(pull_of(&p, "unsealed", sub.root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull from it");
		drive(&p, &serve, &narrow, &r);
		CHECK(geteuid() == 0 || (p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "could not be sealed")),
		      "a version that could not be sealed was not said so");
		fzn_file_catalog_pull_end(&p);
		(void)chmod(blobs, 0700);
	}
	/* NO SUCH VERSION. */
	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "none", root, 99u) == FZN_FILE_CATALOG_OK, "fixture: a pull of no version");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "no such version"),
	      "a version the source never had was not refused in words");
	fzn_file_catalog_pull_end(&p);
	/* ONE PULL OR SCAN AT A TIME in a store. */
	{
		static fzn_file_catalog_pull_t q;

		CHECK(pull_of(&p, "busy", root, 0) == FZN_FILE_CATALOG_OK
		              && pull_of(&q, "busy", root, 0) == FZN_FILE_CATALOG_ERR_BUSY,
		      "two pulls into one store at once were let begin");
		fzn_file_catalog_pull_end(&p);
	}
}

/* MADE READY A SLICE AT A TIME: a source that does a slice an ask answers
 * "not yet" until the version is sealed, and the pull waits and asks
 * again -- the part is cut, digested and sealed in many asks. */
static void test_slices(void)
{
	static fzn_file_catalog_pull_t p;
	run_t r;
	char root[512];

	serve.slice = 2048u;
	memset(&r, 0, sizeof(r));
	(void)snprintf(root, sizeof(root), "%s", at("src/sub/deep"));
	CHECK(pull_of(&p, "sliced", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull from a slow source");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && r.not_yet >= 2u && p.waited_ms > 0u,
	      "a version was made ready in one ask, or the pull did not wait for it");
	fzn_file_catalog_pull_end(&p);
	serve.slice = FZN_FILE_CATALOG_SYNC_SLICE;
}

/* OVER A SLOW LINK, sec 1996's pace: what else crosses the link waits a few
 * hundred milliseconds behind the pull's answers at the most, and the pull
 * still ends. 100 bytes a millisecond, 0.8 Mbit, 20 ms each way; a file of
 * a MiB in one piece, so the pace has spans to keep. */
/* A PULLER GONE while its version was being made ready -- switched off, or its
 * grant taken back -- asks no more for it, and another's ask went unanswered
 * but for "ask again" as long as the source ran (sec 2132): each ask of
 * another's does a slice of the work in hand, so its own comes. */
static void test_a_puller_gone(void)
{
	static fzn_file_catalog_pull_t p;
	static uint8_t request[8192], reply[FZN_NODE_FILES_REPLY_MAX + 64u];
	const uint64_t latest = v2 ? v2 : v1;
	size_t len = 0, n = 0, asks;
	uint32_t tag;
	int kind;
	char root[512];

	(void)snprintf(root, sizeof(root), "%s", at("src/sub"));
	CHECK(pull_of(&p, "gone", root, latest) == FZN_FILE_CATALOG_OK
	              && fzn_file_catalog_pull_next(&p, 1000, 1, &kind, &tag, request, sizeof(request), &len),
	      "fixture: a pull of a part asked");
	serve.slice = 2048u;
	n = fzn_file_catalog_serve_answer(&serve, &grants, PULLER, request, len, reply, sizeof(reply));
	CHECK(n > 2u && reply[0] == FZN_CMD_CATALOG && serve.stage != 0 && serve.stage != 4,
	      "fixture: its version part made, and it gone");
	fzn_file_catalog_pull_stop(&p, "gone");
	fzn_file_catalog_pull_end(&p);

	(void)snprintf(root, sizeof(root), "%s", at("src/subling"));
	CHECK(pull_of(&p, "after", root, latest) == FZN_FILE_CATALOG_OK
	              && fzn_file_catalog_pull_next(&p, 1000, 1, &kind, &tag, request, sizeof(request), &len),
	      "fixture: a pull of another part asked");
	for (asks = 0; asks < 2000u; asks++) {
		n = fzn_file_catalog_serve_answer(&serve, &grants, PULLER, request, len, reply, sizeof(reply));
		/* `ready`, the version message's first byte after its op. */
		if (n > 2u && reply[0] == FZN_CMD_CATALOG && reply[2] == 1u)
			break;
	}
	CHECK(asks > 1u && asks < 2000u, "a puller gone part way kept every other from its version");
	fzn_file_catalog_pull_stop(&p, "asked");
	fzn_file_catalog_pull_end(&p);
	serve.slice = FZN_FILE_CATALOG_SYNC_SLICE;
}

static void test_slow_link(void)
{
	static fzn_file_catalog_pull_t p;
	fzn_file_catalog_grants_t one;
	fzn_file_catalog_grant_t g;
	fzn_file_catalog_store_t st;
	fzn_file_catalog_scan_result_t res;
	run_t r;
	char root[512];

	(void)mkdir(at("large"), 0755);
	put("large/one", 1u << 20, 77);
	(void)snprintf(root, sizeof(root), "%s", at("large"));
	memset(&st, 0, sizeof(st));
	memset(&res, 0, sizeof(res));
	CHECK(fzn_file_catalog_store_open(&st, at("source-large"), 1, &hash, &aead, &rng) == FZN_FILE_CATALOG_OK
	              && fzn_file_catalog_scan(&st, root, 0, NULL, NULL, &res) == FZN_FILE_CATALOG_OK,
	      "fixture: a source whose file is one piece of a MiB");
	fzn_file_catalog_store_close(&st);
	memset(&g, 0, sizeof(g));
	memcpy(g.host, PULLER, 32u);
	(void)snprintf(g.root, sizeof(g.root), "%s", root);
	(void)snprintf(g.store, sizeof(g.store), "%s", at("source-large"));
	memset(&one, 0, sizeof(one));
	one.list = &g;
	one.n = one.cap = 1u;
	memset(&r, 0, sizeof(r));
	r.rate = 100u;
	r.delay_ms = 20u;
	CHECK(pull_of(&p, "slow", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull over a slow link");
	drive(&p, &serve, &one, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE, p.why[0] ? p.why : "a pull over a slow link did not end");
	if (r.waited_ms > 400u || r.took_ms > r.blob_bytes / r.rate * 6u / 5u + 2000u)
		fprintf(stderr, "  over a slow link: waited %llu ms behind the pull; %llu ms for %llu bytes\n",
		        (unsigned long long)r.waited_ms, (unsigned long long)r.took_ms, (unsigned long long)r.blob_bytes);
	CHECK(r.waited_ms <= 400u, "over a slow link the pull kept everything else waiting");
	CHECK(r.took_ms <= r.blob_bytes / r.rate * 6u / 5u + 2000u, "over a slow link the pull left the link idle");
	fzn_file_catalog_pull_end(&p);
}

/* MANY SMALL PIECES OVER THE SLOW LINK, sec 2059: 44 files of 16 KiB, each
 * a piece of its own, and one named twice in the version (the same bytes
 * under two names). One at a time, each piece's two round trips -- who
 * holds it, then its span -- leave the link idle: about 2.5 times the
 * link's time. Several in flight, paced as one, the link is kept busy and
 * nothing else waits longer for it. Beside the second pull, a fetch of
 * node/files' own in the module's bitmap runs to its end, each whole: the
 * pull's fetches keep bitmaps of their own. */
static void test_small_pieces(void)
{
	static fzn_file_catalog_pull_t p;
	static fzn_node_files_fetching_t side;
	static fzn_node_files_t side_src, side_dst;
	fzn_file_catalog_grants_t one;
	fzn_file_catalog_grant_t g;
	fzn_file_catalog_store_t st;
	fzn_file_catalog_scan_result_t res;
	fzn_node_file_ref_t ref;
	run_t r1, r8;
	char root[512], name[64];
	uint64_t have = 0;

	(void)mkdir(at("small"), 0755);
	for (unsigned i = 0; i < 44u; i++) {
		(void)snprintf(name, sizeof(name), "small/s%02u", i);
		put(name, 16384u, 200u + i);
	}
	put("small/twice", 16384u, 200u);
	(void)snprintf(root, sizeof(root), "%s", at("small"));
	memset(&st, 0, sizeof(st));
	memset(&res, 0, sizeof(res));
	CHECK(fzn_file_catalog_store_open(&st, at("source-small"), 1, &hash, &aead, &rng) == FZN_FILE_CATALOG_OK
	              && fzn_file_catalog_scan(&st, root, 0, NULL, NULL, &res) == FZN_FILE_CATALOG_OK,
	      "fixture: a source of 45 files of 16 KiB, two the same");
	fzn_file_catalog_store_close(&st);
	memset(&g, 0, sizeof(g));
	memcpy(g.host, PULLER, 32u);
	(void)snprintf(g.root, sizeof(g.root), "%s", root);
	(void)snprintf(g.store, sizeof(g.store), "%s", at("source-small"));
	memset(&one, 0, sizeof(one));
	one.list = &g;
	one.n = one.cap = 1u;

	/* ONE AT A TIME, as stage 2 pulled. */
	memset(&r1, 0, sizeof(r1));
	r1.rate = 100u;
	r1.delay_ms = 20u;
	CHECK(pull_of(&p, "small-one", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull of small pieces, one at a time");
	p.flight = 1u;
	drive(&p, &serve, &one, &r1);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.fetched == 45u && p.most_in_flight == 1u,
	      p.why[0] ? p.why : "a pull of small pieces one at a time did not end, or had more in flight");
	fzn_file_catalog_pull_end(&p);

	/* SEVERAL IN FLIGHT, and node/files' own fetch beside them. */
	put("side", 2000000u, 91u);
	CHECK(fzn_node_files_init(&side_src, at("side-src"), &hash, &aead, &rng) == FZN_NODE_FILES_OK
	              && fzn_node_files_put(&side_src, at("side"), &ref) == FZN_NODE_FILES_OK
	              && fzn_node_files_init(&side_dst, at("side-dst"), &hash, &aead, &rng) == FZN_NODE_FILES_OK
	              && fzn_node_files_want(&side_dst, ref.root, ref.length) == FZN_NODE_FILES_OK
	              && fzn_node_files_fetching_begin(&side, &side_dst, ref.root, 1u, 2u, 1u << 20) == FZN_NODE_FILES_OK,
	      "fixture: a fetch of node/files' own, in the module's bitmap");
	memset(&r8, 0, sizeof(r8));
	r8.rate = 100u;
	r8.delay_ms = 20u;
	r8.side = &side;
	r8.side_from = &side_src;
	CHECK(pull_of(&p, "small-many", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull of small pieces, many at once");
	drive(&p, &serve, &one, &r8);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.fetched == 45u,
	      p.why[0] ? p.why : "a pull of small pieces, many at once, did not end with every piece");
	CHECK(p.most_in_flight >= 4u, "a pull of small pieces never had several in flight");
	fprintf(stderr, "  45 pieces of 16 KiB over 0.8 Mbit: one at a time %llu ms, waited %llu; %zu at once %llu ms, "
	                "waited %llu; the link's time %llu ms\n",
	        (unsigned long long)r1.took_ms, (unsigned long long)r1.waited_ms, p.most_in_flight,
	        (unsigned long long)r8.took_ms, (unsigned long long)r8.waited_ms,
	        (unsigned long long)(r8.blob_bytes / r8.rate));
	CHECK(r8.waited_ms <= 400u, "several pieces in flight kept everything else waiting");
	CHECK(r8.took_ms <= r8.blob_bytes / r8.rate * 13u / 10u + 1000u,
	      "several pieces in flight still left the link idle between them");
	CHECK(r8.took_ms * 3u <= r1.took_ms * 2u, "several pieces in flight were not faster than one at a time");
	/* THE SIDE FETCH, whole, beside the pull's. */
	while (!r8.side_done) {
		static uint8_t req[2048], reply[FZN_NODE_FILES_REPLY_MAX + 64u];
		size_t peer = 0, len = 0, got;
		uint32_t tag = 0;

		if (fzn_node_files_fetching_over(&side)) {
			r8.side_err = fzn_node_files_fetching_end(&side, NULL, NULL);
			r8.side_done = 1;
		} else if (fzn_node_files_fetching_next(&side, 0, &peer, &tag, req, sizeof(req), &len)) {
			got = fzn_node_files_answer(&side_src, req, len, reply, sizeof(reply));
			fzn_node_files_fetching_take(&side, tag, got ? reply : NULL, got, 0);
		} else {
			break;
		}
	}
	CHECK(r8.side_steps_beside >= 4u && r8.side_err == FZN_NODE_FILES_OK
	              && fzn_node_files_held(&side_dst, ref.root, &have) == FZN_NODE_FILES_OK,
	      "node/files' own fetch did not run whole beside the pull's");
	fzn_file_catalog_pull_end(&p);
	fzn_node_files_release(&side_src);
	fzn_node_files_release(&side_dst);

	/* OVER A FAST LINK, a window of one span: the pieces in flight together
	 * keep no more leaves out than that span, what the caller's socket
	 * buffers (sec 494), however many fetches there are. */
	memset(&r8, 0, sizeof(r8));
	CHECK(fzn_file_catalog_pull_begin(&p, at("small-fast"), root, 0, 1u, &hash, &aead, &rng, LOG_OF)
	              == FZN_FILE_CATALOG_OK,
	      "fixture: a pull of small pieces over a fast link, a window of one");
	drive(&p, &serve, &one, &r8);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.fetched == 45u && p.most_in_flight >= 4u,
	      p.why[0] ? p.why : "a pull of small pieces over a fast link did not end, or had one in flight");
	CHECK(p.pace_out_most <= FZN_NODE_FILES_SPAN,
	      "the pieces in flight together kept more leaves out than a window of spans");
	fzn_file_catalog_pull_end(&p);
}

/* THE VERSION'S LIST READ A STEP AT A TIME, sec 2059: 1300 names, read over
 * several steps of FZN_FILE_CATALOG_SYNC_LIST_STEP, each a return to the
 * caller's loop, never in one. */
/* A VERSION'S DEPTH IN A STORE, 99 where it will not say. */
static uint32_t depth_in(const char *store_rel, uint64_t number)
{
	fzn_file_catalog_store_t st;
	uint32_t depth = 99;

	if (!open_store(&st, store_rel))
		return 99;
	if (fzn_file_catalog_version_size(&st, number, NULL, NULL, &depth) != FZN_FILE_CATALOG_OK)
		depth = 99;
	fzn_file_catalog_store_close(&st);
	return depth;
}

/* A VERSION_FROM ASKED of the source until it is ready, as the asker
 * holding version `have` whose end carries `digest`: 1 once ready. */
static int ask_from(const char *root, uint64_t have, const uint8_t digest[32], uint32_t depth)
{
	static uint8_t request[8192], reply[1024];
	uint8_t body[8u + 8u + 32u + 1u + 2u + 4096u];
	uint32_t body_len = 0, len = 0;

	if (fzn_catalog_sync_version_from_build(body, sizeof(body), 0u, have, digest, (uint8_t)depth, (const uint8_t *)root,
	                                        (uint32_t)strlen(root), &body_len)
	            != SITU_OK
	    || fzn_catalog_sync_message_build_version_from(request, sizeof(request), (uint8_t)FZN_CMD_CATALOG, body,
	                                                   body_len, &len)
	               != SITU_OK)
		return 0;
	for (unsigned i = 0; i < 10000u; i++) {
		const size_t n = fzn_file_catalog_serve_answer(&serve, &grants, PULLER, request, len, reply, sizeof(reply));

		if (n < 3u || reply[0] != FZN_CMD_CATALOG)
			return 0;
		if (reply[2] == 1u)
			return 1;
	}
	return 0;
}

/* A PULL OF A DELTA, sec 2104: a store holding the version before is sent
 * what changed since, and reads the whole version from it; a source before
 * sec 2104, and a puller before it, still pull whole; an asker naming a
 * version this store never sent it, or a change past the store's share, is
 * sent the version whole. */
static void test_delta_pull(void)
{
	static fzn_file_catalog_pull_t p;
	fzn_file_catalog_store_t st;
	run_t r, w;
	char root[512];
	uint64_t v3, v4, v5, v6, v7, delta_bytes;
	uint8_t digest[32];
	uint32_t depth = 0;
	char name[64];

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	put("src/many03", 3500, 77); /* bytes changed */
	(void)unlink(at("src/many05"));  /* a path gone */
	CHECK((v3 = scan_into("source")) == v2 + 1u, "fixture: a third version");
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK && p.have == v2,
	      "a pull into a store holding the version before did not name it");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.number == v3 && p.delta,
	      p.why[0] ? p.why : "a version was not pulled as a delta on the one held");
	delta_bytes = p.version_ref.length;
	fzn_file_catalog_pull_end(&p);
	CHECK(depth_in("into", v3) == 2u, "the version pulled as a delta is not kept as one on the version held");
	CHECK(same_versions("source", v3, "into", v3), "the version pulled as a delta does not read as the source's, path by path");
	CHECK(restore_from("into", v3, "restored3") && same_bytes("src/many03", "restored3/many03")
	              && !exists("restored3/many05") && same_bytes("src/big", "restored3/big"),
	      "the version pulled as a delta did not restore the tree");
	/* THE SAME VERSION WHOLE, into a store holding nothing: what the delta
	 * spared. */
	memset(&w, 0, sizeof(w));
	CHECK(pull_of(&p, "into-whole", root, 0) == FZN_FILE_CATALOG_OK, "fixture: the third version pulled whole");
	drive(&p, &serve, &grants, &w);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && !p.delta && p.number == v3,
	      p.why[0] ? p.why : "a pull into an empty store was not sent the version whole");
	printf("  version %llu: %llu bytes whole, %llu as a delta; the delta's pull %llu bytes of blobs, an empty store's %llu\n",
	       (unsigned long long)v3, (unsigned long long)p.version_ref.length, (unsigned long long)delta_bytes,
	       (unsigned long long)r.blob_bytes, (unsigned long long)w.blob_bytes);
	CHECK(delta_bytes * 3u < p.version_ref.length, "a delta moved no fewer bytes than the version whole");
	fzn_file_catalog_pull_end(&p);

	/* A PULLER BEFORE SEC 2104 asks with version_ask: whole. */
	put("src/many04", 3600, 78);
	CHECK((v4 = scan_into("source")) == v3 + 1u, "fixture: a fourth version");
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "fixture: an old puller's pull");
	p.whole_only = 1;
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && !p.delta && depth_in("into", v4) == 0u
	              && same_versions("source", v4, "into", v4),
	      p.why[0] ? p.why : "a version asked by version_ask was not sent whole");
	fzn_file_catalog_pull_end(&p);

	/* A SOURCE BEFORE SEC 2104 refuses the ask naming the version held as
	 * malformed: asked again whole. */
	put("src/many06", 3700, 79);
	CHECK((v5 = scan_into("source")) == v4 + 1u, "fixture: a fifth version");
	memset(&r, 0, sizeof(r));
	r.old_source = 1;
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull from an old source");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.whole_only && !p.delta && depth_in("into", v5) == 0u
	              && same_versions("source", v5, "into", v5),
	      p.why[0] ? p.why : "a source that reads no ask for a delta was not asked whole");
	fzn_file_catalog_pull_end(&p);

	/* AN ASKER NAMING A VERSION THIS STORE NEVER SENT IT -- the same number,
	 * another file -- is sent the version whole; naming the one it was sent,
	 * a delta. */
	put("src/many07", 3800, 80);
	CHECK((v6 = scan_into("source")) == v5 + 1u, "fixture: a sixth version");
	memset(digest, 0x5a, sizeof(digest));
	CHECK(ask_from(root, v5, digest, 0u) && serve.stage == 4 && !serve.delta,
	      "a delta was made on a version the asker names but this store never sent it");
	CHECK(open_store(&st, "into") && fzn_file_catalog_version_tail(&st, v5, &depth, digest),
	      "fixture: the version the puller holds");
	fzn_file_catalog_store_close(&st);
	CHECK(ask_from(root, v5, digest, depth) && serve.stage == 4 && serve.delta,
	      "no delta was made on the version this store sent the asker");

	/* PAST THE SOURCE'S SHARE of the paths: whole. */
	for (unsigned i = 0; i < 24u; i++) {
		(void)snprintf(name, sizeof(name), "src/many%02u", i);
		if (exists(name))
			put(name, 2000u + i, 90u + i);
	}
	CHECK((v7 = scan_into("source")) == v6 + 1u, "fixture: a seventh version");
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK && p.have == v5, "fixture: a pull of most paths changed");
	drive(&p, &serve, &grants, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.number == v7 && !p.delta && depth_in("into", v7) == 0u
	              && same_versions("source", v7, "into", v7),
	      p.why[0] ? p.why : "a delta past the source's share was sent as one");
	fzn_file_catalog_pull_end(&p);
}

/* ONE BYTE of a version's file changed, a store's for a damaged one. */
static int damage(const char *store_rel, uint64_t number, off_t at_byte)
{
	fzn_file_catalog_store_t st;
	char path[512];
	struct stat sb;
	uint8_t b = 0;
	int fd = -1, ok = 0;

	if (!open_store(&st, store_rel))
		return 0;
	if (fzn_file_catalog_version_path(&st, path, sizeof(path), number) && chmod(path, 0600) == 0
	    && (fd = open(path, O_RDWR)) >= 0 && fstat(fd, &sb) == 0) {
		if (at_byte < 0)
			at_byte = sb.st_size / 2;
		ok = pread(fd, &b, 1, at_byte) == 1;
		b ^= 1u;
		ok = ok && pwrite(fd, &b, 1, at_byte) == 1;
	}
	if (fd >= 0)
		(void)close(fd);
	fzn_file_catalog_store_close(&st);
	return ok;
}

/* THE VERSION UNDER A DELTA DAMAGED, sec 2440, at either end: every pull after
 * it failed. The version comes whole instead. */
static void test_a_damaged_base(void)
{
	static fzn_file_catalog_pull_t p;
	char root[512];
	uint64_t a, b;
	run_t r;

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	for (int end = 0; end < 3; end++) {
		put("src/many08", 3900u + (unsigned)end, 120u + (unsigned)end);
		CHECK((a = scan_into("source")) != 0, "fixture: a version to be damaged");
		memset(&r, 0, sizeof(r));
		CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "fixture: its pull");
		drive(&p, &serve, &grants, &r);
		CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.number == a, p.why[0] ? p.why : "fixture: its pull was not done");
		fzn_file_catalog_pull_end(&p);
		put("src/many09", 4000u + (unsigned)end, 130u + (unsigned)end);
		CHECK((b = scan_into("source")) == a + 1u, "fixture: the version after");
		/* 0 THE PULLER'S, 1 THE PULLER'S HEAD, 2 THE SOURCE'S. */
		CHECK(damage(end < 2 ? "into" : "source", a, end == 1 ? 8 : -1), "fixture: the version was not damaged");
		if (end == 2) {
			/* The version asked must read at the source without it. */
			CHECK((b = scan_into("source")) == a + 2u, "the source's damaged version was not replaced");
		}
		memset(&r, 0, sizeof(r));
		CHECK(pull_of(&p, "into", root, 0) == FZN_FILE_CATALOG_OK, "a store whose newest version is damaged took no pull");
		drive(&p, &serve, &grants, &r);
		CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.number == b && !p.delta && same_versions("source", b, "into", b),
		      p.why[0] ? p.why : "a version was not pulled whole over a damaged one");
		fzn_file_catalog_pull_end(&p);
	}
}

/* A SOURCE WHOSE CATALOG IS BEGUN AGAIN, sec 2222: its store lost, and its next scans numbered from 1.
 * Its versions 1 to 3 were called held already by a store that has others of those numbers, so what
 * was pulled each night stood still while the pulls said all was well. */
static void test_a_catalog_begun_again(void)
{
	static fzn_file_catalog_pull_t p;
	static fzn_file_catalog_serve_t s;
	fzn_file_catalog_grants_t g;
	fzn_file_catalog_grant_t one;
	char root[512], name[64];
	uint8_t blob[32];
	uint64_t length = 0;
	run_t r;

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&one, 0, sizeof(one));
	memcpy(one.host, STRANGER, 32u);
	(void)snprintf(one.root, sizeof(one.root), "%s", at("src"));
	(void)snprintf(one.store, sizeof(one.store), "%s", at("born"));
	CHECK(fzn_file_catalog_grants_load(&g, at("grants-born"), LOG_OF) == FZN_FILE_CATALOG_OK
	              && fzn_file_catalog_grants_put(&g, &one, 1) == FZN_FILE_CATALOG_OK,
	      "fixture: a grant of the store");
	fzn_file_catalog_serve_init(&s, &hash, &aead, &rng, LOG_OF);
	for (unsigned v = 1; v <= 3u; v++) {
		(void)snprintf(name, sizeof(name), "src/born%u", v);
		put(name, 5000u, 90u + v);
		CHECK(scan_into("born") == v, "fixture: a version of the first catalog");
		memset(&r, 0, sizeof(r));
		r.sender = STRANGER;
		CHECK(pull_of(&p, "kept", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull of it");
		drive(&p, &s, &g, &r);
		CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.number == v && p.delta == (v > 1u),
		      p.why[0] ? p.why : "fixture: a version pulled");
		fzn_file_catalog_pull_end(&p);
	}
	/* HELD AS A DELTA, and the source's whole: the same version for all that, by its head. */
	for (int old = 0; old < 2; old++) {
		memset(&r, 0, sizeof(r));
		r.sender = STRANGER;
		r.old_source = old;
		CHECK(pull_of(&p, "kept", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull with nothing new");
		drive(&p, &s, &g, &r);
		CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && strstr(p.why, "held here already"),
		      p.why[0] ? p.why : "a version held as a delta was not known for the source's");
		fzn_file_catalog_pull_end(&p);
	}
	memset(&r, 0, sizeof(r));
	r.sender = STRANGER;
	CHECK(pull_of(&p, "late", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a store of the third alone");
	drive(&p, &s, &g, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE, "fixture: the third alone");
	fzn_file_catalog_pull_end(&p);

	/* ITS STORE LOST, its third version ready to be pulled and its host running on. What it had cut
	 * out of the first catalog's versions is kept beside, and put back for the last pull. */
	CHECK(rename(at("born/parts"), at("born-parts")) == 0, "fixture: the parts made of the first catalog");
	(void)nftw(at("born"), open_up, 32, FTW_PHYS);
	(void)nftw(at("born"), rm_one, 32, FTW_PHYS | FTW_DEPTH);
	for (unsigned v = 1; v <= 3u; v++) {
		(void)snprintf(name, sizeof(name), "src/reborn%u", v);
		put(name, 5000u, 100u + v);
		CHECK(scan_into("born") == v, "fixture: a version of the catalog begun again");
	}
	for (unsigned i = 0; i < 5u; i++) {
		static const uint64_t ats[] = { 3, 0, 2, 1, 0 };

		if (i == 4u) {
			fzn_file_catalog_serve_close(&s);
			fzn_file_catalog_serve_init(&s, &hash, &aead, &rng, LOG_OF);
			(void)nftw(at("born/parts"), open_up, 32, FTW_PHYS);
			(void)nftw(at("born/parts"), rm_one, 32, FTW_PHYS | FTW_DEPTH);
			CHECK(rename(at("born-parts"), at("born/parts")) == 0, "fixture: the first catalog's parts back");
		}
		memset(&r, 0, sizeof(r));
		r.sender = STRANGER;
		r.old_source = i == 3u;
		CHECK(pull_of(&p, "kept", root, ats[i]) == FZN_FILE_CATALOG_OK, "fixture: a pull of the new one");
		drive(&p, &s, &g, &r);
		CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "begun again")
		              && strstr(p.why, "pull into another directory"),
		      i == 0u   ? "what was ready of the catalog before was named as the new one's version"
		      : i == 4u ? "a part cut out of the catalog before was sent as the new one's"
		                : "another catalog's version was called held already, or put beside those kept");
		memcpy(blob, p.version_ref.root, sizeof(blob));
		CHECK(fzn_node_files_held(&p.into.files, blob, &length) == FZN_NODE_FILES_OK
		              || fzn_node_files_status(&p.into.files, blob, &(fzn_node_file_status_t){ 0 })
		                         == FZN_NODE_FILES_ERR_ABSENT,
		      "what came of a version not taken stayed half here");
		fzn_file_catalog_pull_end(&p);
	}
	CHECK(restore_from("kept", 3, "restored-kept") && exists("restored-kept/born3") && !exists("restored-kept/reborn1"),
	      "the store no longer has what it had");
	/* ITS NEWEST OLDER than the one here, and none of that number here. */
	CHECK(rename(at("born/versions/000000000003"), at("born-third")) == 0, "fixture: the third not made yet");
	fzn_file_catalog_serve_close(&s);
	fzn_file_catalog_serve_init(&s, &hash, &aead, &rng, LOG_OF);
	memset(&r, 0, sizeof(r));
	r.sender = STRANGER;
	CHECK(pull_of(&p, "late", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull into the store of the third alone");
	drive(&p, &s, &g, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_FAILED && strstr(p.why, "newest version is 2") && strstr(p.why, "begun again"),
	      "another catalog's version was put under a newer one, which every restore goes on taking");
	fzn_file_catalog_pull_end(&p);
	/* INTO ANOTHER DIRECTORY, as it says. */
	memset(&r, 0, sizeof(r));
	r.sender = STRANGER;
	CHECK(pull_of(&p, "anew", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull into another directory");
	drive(&p, &s, &g, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.number == 2u, "the new catalog could not be pulled anew");
	fzn_file_catalog_pull_end(&p);
	fzn_file_catalog_serve_close(&s);
	fzn_file_catalog_grants_free(&g);
}

/* A VERSION HELD AS A DELTA IS KNOWN BY THE HEAD OF THE SOURCE'S WHOLE ONE, sec 2222, and not by all of
 * it; and what came of the rest is let go. */
static void test_held_by_its_head(void)
{
	static fzn_file_catalog_pull_t p;
	fzn_file_catalog_grants_t one;
	fzn_file_catalog_grant_t g;
	fzn_file_catalog_store_t st;
	fzn_file_catalog_scan_result_t res;
	fzn_node_file_status_t status;
	run_t r;
	char root[512], name[160], filler[91];

	memset(filler, 'x', sizeof(filler) - 1u);
	filler[sizeof(filler) - 1u] = '\0';
	(void)mkdir(at("long"), 0755);
	for (unsigned i = 0; i < 12000u; i++) {
		(void)snprintf(name, sizeof(name), "long/%05u%s", i, filler);
		put(name, 0u, 0u);
	}
	(void)snprintf(root, sizeof(root), "%s", at("long"));
	memset(&g, 0, sizeof(g));
	memcpy(g.host, PULLER, 32u);
	(void)snprintf(g.root, sizeof(g.root), "%s", root);
	(void)snprintf(g.store, sizeof(g.store), "%s", at("source-long"));
	memset(&one, 0, sizeof(one));
	one.list = &g;
	one.n = one.cap = 1u;
	for (unsigned v = 1; v <= 3u; v++) {
		(void)snprintf(name, sizeof(name), "long/new%u", v);
		if (v < 3u)
			put(name, 100u, v);
		memset(&st, 0, sizeof(st));
		memset(&res, 0, sizeof(res));
		if (v < 3u)
			CHECK(fzn_file_catalog_store_open(&st, at("source-long"), 1, &hash, &aead, &rng) == FZN_FILE_CATALOG_OK
			              && fzn_file_catalog_scan(&st, root, 0, NULL, NULL, &res) == FZN_FILE_CATALOG_OK
			              && res.number == v,
			      "fixture: a source of long names");
		fzn_file_catalog_store_close(&st);
		memset(&r, 0, sizeof(r));
		CHECK(pull_of(&p, "long-into", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull of long names");
		drive(&p, &serve, &one, &r);
		CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.number == (v < 3u ? v : 2u),
		      p.why[0] ? p.why : "fixture: long names pulled");
		if (v == 2u)
			CHECK(p.delta, "fixture: the second held as a delta");
		if (v == 3u) {
			CHECK(strstr(p.why, "held here already") && p.version_ref.length > 2000000u
			              && r.blob_bytes * 2u < p.version_ref.length,
			      "a version held was fetched again to learn that it is");
			CHECK(fzn_node_files_status(&p.into.files, p.version_ref.root, &status) == FZN_NODE_FILES_ERR_ABSENT,
			      "what came beside the head stayed, half here and wanted");
			printf("  a version held as a delta known by %llu bytes of its %llu\n", (unsigned long long)r.blob_bytes,
			       (unsigned long long)p.version_ref.length);
		}
		fzn_file_catalog_pull_end(&p);
	}
}

static void test_list_steps(void)
{
	static fzn_file_catalog_pull_t p;
	fzn_file_catalog_grants_t one;
	fzn_file_catalog_grant_t g;
	fzn_file_catalog_store_t st;
	fzn_file_catalog_scan_result_t res;
	run_t r;
	char root[512], name[64];

	(void)mkdir(at("wide"), 0755);
	for (unsigned i = 0; i < 1300u; i++) {
		(void)snprintf(name, sizeof(name), "wide/e%04u", i);
		put(name, i % 2u ? 0u : 40u, 300u + i);
	}
	(void)snprintf(root, sizeof(root), "%s", at("wide"));
	memset(&st, 0, sizeof(st));
	memset(&res, 0, sizeof(res));
	CHECK(fzn_file_catalog_store_open(&st, at("source-wide"), 1, &hash, &aead, &rng) == FZN_FILE_CATALOG_OK
	              && fzn_file_catalog_scan(&st, root, 0, NULL, NULL, &res) == FZN_FILE_CATALOG_OK,
	      "fixture: a source of 1300 names");
	fzn_file_catalog_store_close(&st);
	memset(&g, 0, sizeof(g));
	memcpy(g.host, PULLER, 32u);
	(void)snprintf(g.root, sizeof(g.root), "%s", root);
	(void)snprintf(g.store, sizeof(g.store), "%s", at("source-wide"));
	memset(&one, 0, sizeof(one));
	one.list = &g;
	one.n = one.cap = 1u;
	memset(&r, 0, sizeof(r));
	CHECK(pull_of(&p, "wide-into", root, 0) == FZN_FILE_CATALOG_OK, "fixture: a pull of 1300 names");
	drive(&p, &serve, &one, &r);
	CHECK(p.stage == FZN_FILE_CATALOG_PULL_DONE && p.n_pieces == 650u,
	      p.why[0] ? p.why : "a pull of 1300 names did not end with every piece");
	CHECK(r.laying_steps >= 2u, "the version's file was laid out in one step: held the loop (sec 2135)");
	CHECK(r.listing_steps >= 1300u / FZN_FILE_CATALOG_SYNC_LIST_STEP,
	      "the version's list was read in fewer steps than its names need: held the loop");
	fzn_file_catalog_pull_end(&p);
}

int main(void)
{
	const char *tmp = getenv("TMPDIR");
	fzn_file_catalog_grant_t g;

	(void)snprintf(base, sizeof(base), "%s/fzn-catalog-sync-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "catalog_sync_test: no scratch directory\n");
		return 1;
	}
#ifdef FZN_FLOG_ON
	init_flog_t(&the_log);
	the_log.name = NULL;
	the_log.accepted_msg_type = FLOG_ACCEPT_DEEP_DEBUG;
	the_log.output_func = capture;
#endif
	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng);
	umask(022);
	make_tree();
	test_roots();
	test_grants();
	CHECK((v1 = scan_into("source")) == 1u, "fixture: the source's first version");
	CHECK(fzn_file_catalog_grants_load(&grants, at("grants"), LOG_OF) == FZN_FILE_CATALOG_OK && grants.n == 1u,
	      "fixture: the grants read");
	memset(&g, 0, sizeof(g));
	fzn_file_catalog_serve_init(&serve, &hash, &aead, &rng, LOG_OF);
	test_whole_pull();
	test_resume();
	test_a_piece_the_source_lacks();
	test_cancel();
	test_metered();
	test_part();
	test_refusals();
	test_slices();
	test_a_puller_gone();
	test_slow_link();
	test_small_pieces();
	test_list_steps();
	test_delta_pull();
	test_a_damaged_base();
	test_a_catalog_begun_again();
	test_held_by_its_head();
	fzn_file_catalog_serve_close(&serve);
	fzn_file_catalog_grants_free(&grants);
#ifdef FZN_FLOG_ON
	CHECK(seen.pull_info >= 4, "a pull begun and done was not logged at info under file_catalog/pull");
	CHECK(seen.pull_warn >= 1, "a pull stopped was not logged at warning under file_catalog/pull");
	CHECK(seen.serve_info >= 1, "a version made ready was not logged at info under file_catalog/serve");
	CHECK(seen.serve_note >= 1, "a refusal was not logged at note under file_catalog/serve");
	CHECK(seen.grants_info >= 2, "a grant made and taken back was not logged at info under file_catalog/grants");
	CHECK(seen.grants_debug >= 1, "the grants read were not logged at debug under file_catalog/grants");
	CHECK(seen.grants_err >= 2, "a grants file damaged or exposed was not logged at error under file_catalog/grants");
	CHECK(seen.pull_debug >= 1, "the version named was not logged at debug under file_catalog/pull");
	CHECK(seen.serve_warn >= 1, "a store that would not open was not logged at warning under file_catalog/serve");
	CHECK(geteuid() == 0 || seen.serve_err >= 1,
	      "a version that could not be sealed was not logged at error under file_catalog/serve");
#endif
	CHECK(remove_scratch(), "the scratch directory was not removed whole");
	printf("catalog_sync_test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
