/*
 * A fuzz harness for a file catalog pulled from another host,
 * `file_catalog/sync.h`: sec 2132.
 *
 * WHY THIS ONE. A pull reads the source's answers -- which version, its
 * reference, how far it is made ready -- and node/files' pieces after them,
 * and writes what it is told into a store kept for years; and the source
 * reads a puller's requests, some naming a version the puller says it holds
 * (sec 2104). Either host may be one taken out of the estate a moment ago.
 *
 * EACH SIDE LIES BY MUTATION. An honest source holds two versions of a small
 * tree; each answer it gives is bent, or lost, with even odds in a bent pull;
 * and each request met is sent it bent beside the honest one.
 *
 * THE PROPERTY: a bent pull ends -- done, or failed with a reason -- within a
 * bounded number of asks; and AN HONEST PULL AFTER IT, into the same store,
 * ends done with the version the source has, item by item. A bent answer that
 * left the store holding a version of its own making, or refusing the true
 * one, shows as that. A bent request's answer is bounded by its room.
 *
 * FLOORS: a run whose bent pulls never ended done, never failed, never took a
 * delta, or whose bent requests were never answered has not tested what it
 * claims.
 */
#define _GNU_SOURCE

#include "../file_catalog.h"
#include "../sync.h"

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

#define FUZZ_DEFAULT_CASES 200u
#define FUZZ_MIN_CASES 100u
#define FUZZ_CASE_S 120u
/* ASKS a pull of this tree may take, honest or bent: some forty honest. */
#define ASKS_MOST 200000u

static fzn_hash_ops_t hash;
static fzn_aead_ops_t aead;
static fzn_random_ops_t rng_ops;
static char base[256];
static const uint8_t PULLER[32] = { 0xb1, 0xb2 };

static uint64_t rng;

static uint32_t next(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return (uint32_t)(rng >> 32);
}

static uint32_t below(uint32_t n)
{
	return n ? next() % n : 0u;
}

static const char *at(const char *rel)
{
	static char p[8][512];
	static unsigned k;

	k = (k + 1u) % 8u;
	(void)snprintf(p[k], sizeof(p[k]), "%s/%s", base, rel);
	return p[k];
}

static struct {
	unsigned long done, failed, delta, bent, lost, requests_bent, requests_answered;
} cov;

static size_t bend(uint8_t *buf, size_t len, size_t room)
{
	size_t i, at_byte, n;

	switch (below(5u)) {
	case 0:
		for (i = 1u + below(4u); i > 0 && len; i--)
			buf[below((uint32_t)len)] ^= (uint8_t)(1u << below(8u));
		return len;
	case 1:
		return len ? below((uint32_t)len) : 0u;
	case 2:
		n = below(64u);
		for (i = 0; i < n && len < room; i++)
			buf[len++] = (uint8_t)next();
		return len;
	case 3: /* a run of one value, in the head where the numbers are */
		if (len) {
			const uint8_t v = below(2u) ? 0xffu : 0u;

			at_byte = below(len < 64u ? (uint32_t)len : 64u);
			for (i = 0; i < 1u + below(8u) && at_byte + i < len; i++)
				buf[at_byte + i] = v;
		}
		return len;
	default:
		if (len)
			buf[below(len < 40u ? (uint32_t)len : 40u)] = (uint8_t)next();
		return len;
	}
}

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	return flag == FTW_DP || flag == FTW_D || flag == FTW_DNR ? rmdir(path) : unlink(path);
}

static void clear(const char *rel)
{
	struct stat st;

	if (strstr(base, "/fzn-pull-fuzz-") && *rel && lstat(at(rel), &st) == 0)
		(void)nftw(at(rel), rm_one, 32, FTW_PHYS | FTW_DEPTH);
}

static int put(const char *rel, size_t n, unsigned seed)
{
	static uint8_t buf[1u << 16];
	const int fd = open(at(rel), O_WRONLY | O_CREAT | O_TRUNC, 0644);
	size_t i;
	int ok;

	for (i = 0; i < n && i < sizeof(buf); i++)
		buf[i] = (uint8_t)(seed * 131u + i * 7u + (i >> 9) * seed);
	ok = fd >= 0 && write(fd, buf, n) == (ssize_t)n;
	if (fd >= 0)
		(void)close(fd);
	return ok;
}

static uint64_t scan(void)
{
	fzn_file_catalog_store_t s;
	fzn_file_catalog_scan_result_t res;
	char root[512];
	fzn_file_catalog_err_t err;

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	memset(&s, 0, sizeof(s));
	memset(&res, 0, sizeof(res));
	if (fzn_file_catalog_store_open(&s, at("source"), 1, &hash, &aead, &rng_ops) != FZN_FILE_CATALOG_OK)
		return 0;
	s.piece_max = 8192u;
	err = fzn_file_catalog_scan(&s, root, 0, NULL, NULL, &res);
	fzn_file_catalog_store_close(&s);
	return err == FZN_FILE_CATALOG_OK ? res.number : 0u;
}

static fzn_file_catalog_grants_t grants;
static fzn_file_catalog_serve_t serve;

/* A PULL DRIVEN TO ITS END, each answer bent or lost where `bending`: 0 where
 * it has none. */
static int drive(fzn_file_catalog_pull_t *p, int bending)
{
	static uint8_t request[8192], bent[8192 + 64], reply[FZN_NODE_FILES_REPLY_MAX + 128u];
	uint64_t now = 1000;
	size_t len = 0, n, asks = 0, idle = 0;
	uint32_t tag;
	int kind;

	while (!fzn_file_catalog_pull_over(p)) {
		if (!fzn_file_catalog_pull_next(p, now, 1, &kind, &tag, request, sizeof(request), &len)) {
			now += 50u;
			if (++idle > ASKS_MOST)
				return 0;
			continue;
		}
		if (++asks > ASKS_MOST)
			return 0;
		if (bending && below(4u) == 0u) {
			/* THE REQUEST BENT, beside the honest one. */
			const size_t room = 64u + below((uint32_t)(sizeof(reply) - 64u));

			memcpy(bent, request, len);
			n = fzn_file_catalog_serve_answer(&serve, &grants, PULLER, bent, bend(bent, len, sizeof(bent)), reply, room);
			cov.requests_bent++;
			cov.requests_answered += n > 0u;
			if (n > room) {
				printf("pull_fuzz: an answer of %zu bytes in room for %zu\n", n, room);
				return 0;
			}
		}
		n = fzn_file_catalog_serve_answer(&serve, &grants, PULLER, request, len, reply, FZN_NODE_FILES_REPLY_MAX + 64u);
		if (bending && below(3u) == 0u) {
			if (below(4u) == 0u) {
				n = 0;
				cov.lost++;
			} else {
				n = bend(reply, n, sizeof(reply));
				cov.bent++;
			}
		}
		now += 1u;
		fzn_file_catalog_pull_take(p, kind, tag, n ? reply : NULL, n, now);
	}
	return 1;
}

static int same_versions(uint64_t number)
{
	fzn_file_catalog_store_t a, b;
	fzn_file_catalog_reader_t ra, rb;
	fzn_file_catalog_entry_t *ea, *eb;
	int x = -1, y = -1, same = 1;

	memset(&a, 0, sizeof(a));
	memset(&b, 0, sizeof(b));
	if (fzn_file_catalog_store_open(&a, at("source"), 0, &hash, &aead, &rng_ops) != FZN_FILE_CATALOG_OK
	    || fzn_file_catalog_store_open(&b, at("into"), 0, &hash, &aead, &rng_ops) != FZN_FILE_CATALOG_OK
	    || fzn_file_catalog_reader_open(&a, number, &ra) != FZN_FILE_CATALOG_OK
	    || fzn_file_catalog_reader_open(&b, number, &rb) != FZN_FILE_CATALOG_OK)
		return 0;
	while ((x = fzn_file_catalog_reader_next(&ra, &ea)) == 1 && (y = fzn_file_catalog_reader_next(&rb, &eb)) == 1)
		same &= strcmp(ea->path, eb->path) == 0 && fzn_file_catalog_differs(ea, eb) == 0u;
	if (x == 0)
		y = fzn_file_catalog_reader_next(&rb, &eb);
	same &= x == 0 && y == 0 && b.latest == number;
	fzn_file_catalog_reader_close(&ra);
	fzn_file_catalog_reader_close(&rb);
	fzn_file_catalog_store_close(&a);
	fzn_file_catalog_store_close(&b);
	return same;
}

static int pull(fzn_file_catalog_pull_t *p, uint64_t number, int bending)
{
	char root[512];
	int ok;

	(void)snprintf(root, sizeof(root), "%s", at("src"));
	if (fzn_file_catalog_pull_begin(p, at("into"), root, number, 8u, &hash, &aead, &rng_ops, NULL) != FZN_FILE_CATALOG_OK)
		return 0;
	ok = drive(p, bending);
	if (!ok) {
		printf("pull_fuzz: no end: stage %d, %zu fetches on, %zu of %zu pieces given, %llu fetched\n", (int)p->stage,
		       fzn_file_catalog_pull_fetching(p), p->next, p->n_pieces, (unsigned long long)p->fetched);
		fzn_file_catalog_pull_stop(p, "the harness's bound");
	}
	fzn_file_catalog_pull_end(p);
	return ok;
}

static int fuzz_one(unsigned long c)
{
	static fzn_file_catalog_pull_t p;

	rng = (uint64_t)c * 0x9e3779b97f4a7c15ull ^ 0xc2b2ae3585ebca6bull;
	clear("into");
	(void)alarm(FUZZ_CASE_S);
	/* HALF HOLDING THE FIRST VERSION, so the second is asked as a delta. */
	if (below(2u) && (!pull(&p, 1u, 0) || p.stage != FZN_FILE_CATALOG_PULL_DONE)) {
		printf("pull_fuzz: case %lu: the first version would not be pulled: %s\n", c, p.why);
		return 0;
	}
	if (!pull(&p, below(2u) ? 2u : 0u, 1)) {
		printf("pull_fuzz: case %lu: a bent pull did not begin or did not end: %s\n", c, p.why);
		return 0;
	}
	cov.done += p.stage == FZN_FILE_CATALOG_PULL_DONE;
	cov.failed += p.stage == FZN_FILE_CATALOG_PULL_FAILED;
	cov.delta += p.delta != 0;
	if (!pull(&p, 0u, 0) || p.stage != FZN_FILE_CATALOG_PULL_DONE || !same_versions(2u)) {
		printf("pull_fuzz: case %lu: an honest pull after a bent one did not end with the source's version: "
		       "stage %d, \"%s\"\n", c, (int)p.stage, p.why);
		return 0;
	}
	(void)alarm(0);
	return 1;
}

static int fixture(void)
{
	fzn_file_catalog_grant_t one;
	char name[32];
	unsigned i;

	if (mkdir(at("src"), 0755) != 0 || mkdir(at("src/sub"), 0750) != 0 || !put("src/a", 300u, 1u)
	    || !put("src/big", 30000u, 2u) || !put("src/sub/b", 5000u, 3u))
		return 0;
	for (i = 0; i < 12u; i++) {
		(void)snprintf(name, sizeof(name), "src/m%02u", i);
		if (!put(name, 900u + i * 10u, 10u + i))
			return 0;
	}
	if (scan() != 1u || !put("src/a", 301u, 40u) || scan() != 2u)
		return 0;
	memset(&one, 0, sizeof(one));
	memcpy(one.host, PULLER, sizeof(one.host));
	(void)snprintf(one.root, sizeof(one.root), "%s", at("src"));
	(void)snprintf(one.store, sizeof(one.store), "%s", at("source"));
	if (fzn_file_catalog_grants_load(&grants, at("grants"), NULL) != FZN_FILE_CATALOG_OK
	    || fzn_file_catalog_grants_put(&grants, &one, 1) != FZN_FILE_CATALOG_OK)
		return 0;
	fzn_file_catalog_serve_init(&serve, &hash, &aead, &rng_ops, NULL);
	return 1;
}

int main(int argc, char **argv)
{
	unsigned long cases = FUZZ_DEFAULT_CASES, c;
	const char *tmp = getenv("TMPDIR");
	int ok;

	if (argc > 1)
		cases = strtoul(argv[1], NULL, 10);
	if (cases == 0)
		cases = FUZZ_DEFAULT_CASES;
	if (cases < FUZZ_MIN_CASES) {
		printf("pull_fuzz: %lu cases is below FUZZ_MIN_CASES (%u), so this run will not report success.\n", cases,
		       (unsigned)FUZZ_MIN_CASES);
		return 1;
	}
	fzn_hash_monocypher_init(&hash);
	fzn_aead_monocypher_init(&aead);
	fzn_random_system_init(&rng_ops);
	(void)snprintf(base, sizeof(base), "%s/fzn-pull-fuzz-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(base)) {
		printf("pull_fuzz: no scratch directory at %s: %s\n", base, strerror(errno));
		return 1;
	}
	ok = fixture();
	if (!ok)
		printf("pull_fuzz: the source would not be made: %s\n", strerror(errno));
	for (c = 0; c < cases && ok; c++)
		if (!(ok = fuzz_one(c + 1u)))
			printf("pull_fuzz: FAILED on case %lu\n", c + 1u);
	fzn_file_catalog_serve_close(&serve);
	fzn_file_catalog_grants_free(&grants);
	clear("src");
	clear("source");
	clear("into");
	(void)unlink(at("grants"));
	if (rmdir(base) != 0) {
		printf("pull_fuzz: left %s: %s\n", base, strerror(errno));
		ok = 0;
	}
	if (!ok)
		return 1;
	if (cov.done < cases / 20u || cov.failed < cases / 20u || cov.delta < cases / 20u || cov.bent < cases
	    || cov.requests_answered < cases / 2u) {
		printf("pull_fuzz: REACHED TOO LITTLE -- %lu bent pulls done, %lu failed, %lu by a delta, %lu answers bent, %lu "
		       "of %lu bent requests answered, in %lu cases\n", cov.done, cov.failed, cov.delta, cov.bent,
		       cov.requests_answered, cov.requests_bent, cases);
		return 1;
	}
	printf("pull_fuzz: %lu cases, %lu bent pulls done and %lu failed, %lu by a delta, %lu answers bent and %lu lost, %lu "
	       "of %lu bent requests answered; every honest pull after ended with the source's version\n", cases, cov.done,
	       cov.failed, cov.delta, cov.bent, cov.lost, cov.requests_answered, cov.requests_bent);
	return 0;
}
