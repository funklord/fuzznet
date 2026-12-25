/* See catalog_cli.h. project.md sec 2049. */
#define _GNU_SOURCE

#include "catalog_cli.h"

#include "tr.h"
#include "../file_catalog/file_catalog.h"
#include "../file_catalog/sync.h"
#include "../hex/hex.h"
#include "../local/rpc.h"
#include "../local/rpc_binary.h"
#include "../local/rpc_err.h"
#include "../wire/cmd.h"
#include "../wire/status.h"
#include "../wire/generated/catalog_sync.h"
#include "../wire/generated/catalog_sync_build.h"
#include "../session/aead_monocypher.h"
#include "../session/hash_monocypher.h"
#include "../session/random_system.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

const char fzn_catalog_cli_usage[] =
        "  catalog-scan [--store DIR] [--digest-only] ROOT\n"
        "                      a new version of the file catalog of ROOT, every attribute\n"
        "                      and the bytes; none where only access times moved\n"
        "  catalog-list [--store DIR] [--at N] [PATH...]\n"
        "                      the versions, or what PATH was at version N (the newest)\n"
        "  catalog-diff [--store DIR] N [M]\n"
        "                      what changed from version N to M (the newest)\n"
        "  catalog-restore [--store DIR] [--at N] TARGET\n"
        "                      version N (the newest) made again in TARGET, an empty\n"
        "                      directory; whatever could not be set is said\n"
        "                      The store is $XDG_DATA_HOME/fuzznet/catalog unless --store names one;\n"
        "                      it is the caller's alone, mode 0700.\n"
        "  catalog-grant --to HOST --root PATH [--store DIR] [--revoke]\n"
        "                      let HOST, another of this estate's, pull the catalog of PATH (or of\n"
        "                      any directory in it) from the store, asking the node; --revoke\n"
        "                      takes it back. The node's own user's alone\n"
        "  catalog-grants      the hosts granted a catalog here\n"
        "  catalog-pull --from HOST --root PATH --into DIR [--at N]\n"
        "                      version N (the newest) of the catalog of PATH on HOST, and every\n"
        "                      byte it names, into the store DIR, through the node; what DIR\n"
        "                      holds already is not fetched again, so a pull cut off is resumed\n"
        "                      by asking again\n";

typedef struct opts {
	const char *store;
	const char *at;
	const char *host, *root, *into;
	int digest_only, help, revoke;
	char **args;
	int n_args;
} opts_t;

static const char *g_program = "fuzznet";

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *format, ...)
{
	va_list ap;

	fprintf(stderr, "%s: ", g_program);
	va_start(ap, format);
	vfprintf(stderr, format, ap);
	va_end(ap);
}

/* A PATH PRINTED so that a newline or a byte that is no text in it cannot
 * pass for something else: quoted, `"` and `\` escaped, the rest as \xHH. */
static void put_path(FILE *to, const char *p, size_t n)
{
	fputc('"', to);
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)p[i];

		if (c == '"' || c == '\\')
			fprintf(to, "\\%c", c);
		else if (c < 0x20u || c == 0x7fu)
			fprintf(to, "\\x%02x", c);
		else
			fputc(c, to);
	}
	fputc('"', to);
}

static int default_store(char *out, size_t cap)
{
	const char *data = getenv("XDG_DATA_HOME"), *home = getenv("HOME");
	char parent[FZN_FILE_CATALOG_DIR_MAX];
	int n;

	if (data && data[0] == '/')
		n = snprintf(parent, sizeof(parent), "%s/fuzznet", data);
	else if (home && home[0] == '/')
		n = snprintf(parent, sizeof(parent), "%s/.local/share/fuzznet", home);
	else
		return 0;
	if (n < 0 || (size_t)n >= sizeof(parent))
		return 0;
	/* Its parents made as the node's own data directory is, mode 0700. */
	for (char *p = parent + 1; *p; p++)
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(parent, 0700);
			*p = '/';
		}
	(void)mkdir(parent, 0700);
	n = snprintf(out, cap, "%s/catalog", parent);
	return n > 0 && (size_t)n < cap;
}

static int parse(int argc, char **argv, opts_t *o, int takes_at, int takes_digest, int sync)
{
	memset(o, 0, sizeof(*o));
	if (!(o->args = calloc((size_t)argc, sizeof(*o->args)))) {
		say("%s", tr("out of memory\n"));
		return 2;
	}
	for (int i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			o->help = 1;
		} else if (strcmp(argv[i], "--store") == 0 && i + 1 < argc) {
			o->store = argv[++i];
		} else if (takes_at && strcmp(argv[i], "--at") == 0 && i + 1 < argc) {
			o->at = argv[++i];
		} else if (takes_digest && strcmp(argv[i], "--digest-only") == 0) {
			o->digest_only = 1;
		} else if (sync && strcmp(argv[i], "--node-socket") == 0 && i + 1 < argc) {
			i++; /* the node's, read before this */
		} else if (sync && (strcmp(argv[i], "--to") == 0 || strcmp(argv[i], "--from") == 0) && i + 1 < argc) {
			o->host = argv[++i];
		} else if (sync && strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
			o->root = argv[++i];
		} else if (sync && strcmp(argv[i], "--into") == 0 && i + 1 < argc) {
			o->into = argv[++i];
		} else if (sync && strcmp(argv[i], "--revoke") == 0) {
			o->revoke = 1;
		} else if (strcmp(argv[i], "--") == 0) {
			while (++i < argc)
				o->args[o->n_args++] = argv[i];
		} else if (argv[i][0] == '-' && argv[i][1]) {
			say(tr("%s does not take %s\n"), argv[1], argv[i]);
			return 2;
		} else {
			o->args[o->n_args++] = argv[i];
		}
	}
	return 0;
}

static int number_of(const char *text, uint64_t *out)
{
	char *end;
	unsigned long long n;

	errno = 0;
	n = strtoull(text, &end, 10);
	if (errno || end == text || *end || n == 0 || text[0] == '-')
		return 0;
	*out = (uint64_t)n;
	return 1;
}

static fzn_hash_ops_t g_hash;
static fzn_aead_ops_t g_aead;
static fzn_random_ops_t g_rng;

static int open_store(const opts_t *o, fzn_file_catalog_store_t *store, int create)
{
	char dir[FZN_FILE_CATALOG_DIR_MAX];
	fzn_file_catalog_err_t err;

	if (o->store) {
		if (o->store[0] != '/') {
			say("%s", tr("--store must name an absolute path\n"));
			return 0;
		}
		snprintf(dir, sizeof(dir), "%s", o->store);
	} else if (!default_store(dir, sizeof(dir))) {
		say("%s", tr("no store: name one with --store, as neither $XDG_DATA_HOME nor $HOME is set\n"));
		return 0;
	}
	fzn_hash_monocypher_init(&g_hash);
	fzn_aead_monocypher_init(&g_aead);
	fzn_random_system_init(&g_rng);
	memset(store, 0, sizeof(*store));
	if ((err = fzn_file_catalog_store_open(store, dir, create, &g_hash, &g_aead, &g_rng)) != FZN_FILE_CATALOG_OK) {
		if (err == FZN_FILE_CATALOG_ERR_EXPOSED)
			say(tr("refused the store %s: it must be a directory of yours alone, mode 0700, as the catalog says as much as the files do\n"),
			    dir);
		else if (err == FZN_FILE_CATALOG_ERR_ABSENT)
			say(tr("there is no store at %s: catalog-scan makes one\n"), dir);
		else
			say(tr("could not open the store %s: %s\n"), dir, strerror(errno));
		return 0;
	}
	return 1;
}

static const char *step_word(int step)
{
	switch (step) {
	case FZN_FILE_CATALOG_STEP_PATH: return tr("the path itself");
	case FZN_FILE_CATALOG_STEP_NAMES: return tr("the names in it");
	case FZN_FILE_CATALOG_STEP_XATTRS: return tr("its extended attributes");
	case FZN_FILE_CATALOG_STEP_FLAGS: return tr("its inode flags");
	case FZN_FILE_CATALOG_STEP_CONTENT: return tr("its bytes");
	case FZN_FILE_CATALOG_STEP_CHANGED: return tr("its bytes, which changed while they were read");
	}
	return "?";
}

static void on_unread(void *ctx, const char *path, int step, int error)
{
	(void)ctx;
	fprintf(stderr, "%s: %s", g_program, tr("not read: "));
	put_path(stderr, path, strlen(path));
	fprintf(stderr, ": %s%s%s\n", step_word(step), error ? ": " : "", error ? strerror(error) : "");
}

/* ------------------------------------------------------------- commands */

static int do_scan(const opts_t *o)
{
	fzn_file_catalog_store_t store;
	fzn_file_catalog_scan_result_t res;
	fzn_file_catalog_err_t err;
	char root[4097];

	if (o->n_args != 1) {
		say("%s", tr("catalog-scan takes one ROOT, the directory to catalog\n"));
		return 2;
	}
	if (!realpath(o->args[0], root)) {
		say(tr("cannot scan %s: %s\n"), o->args[0], strerror(errno));
		return 1;
	}
	if (!open_store(o, &store, 1))
		return 1;
	err = fzn_file_catalog_scan(&store, root, o->digest_only, on_unread, NULL, &res);
	fzn_file_catalog_store_close(&store);
	if (err != FZN_FILE_CATALOG_OK && err != FZN_FILE_CATALOG_ERR_INCOMPLETE) {
		if (err == FZN_FILE_CATALOG_ERR_ROOT)
			say(tr("the store %s keeps the catalog of another root; name another with --store\n"), store.dir);
		else if (err == FZN_FILE_CATALOG_ERR_BUSY)
			say(tr("another scan is using the store %s; nothing was written\n"), store.dir);
		else
			say(tr("the scan of %s stopped, nothing written: %s\n"), root, fzn_file_catalog_err_str(err));
		return 1;
	}
	if (res.number)
		printf(tr("version %llu of %s: %llu entries, %llu changed, %llu gone, %llu pieces stored, "
		          "%llu files unchanged and not read again, %llu bytes read\n"),
		       (unsigned long long)res.number, root, (unsigned long long)res.entries,
		       (unsigned long long)res.changed, (unsigned long long)res.removed,
		       (unsigned long long)res.pieces_put, (unsigned long long)res.reused,
		       (unsigned long long)res.bytes_read);
	else
		printf(tr("no new version: %s is as version %llu has it, but for access times and facts\n"), root,
		       (unsigned long long)store.latest);
	if (err == FZN_FILE_CATALOG_ERR_INCOMPLETE) {
		say(tr("%llu paths or parts of them were not read, each said above\n"), (unsigned long long)res.unread);
		return 1;
	}
	return 0;
}

static void put_time(const char *what, fzn_file_catalog_time_t t)
{
	time_t s = (time_t)t.s;
	struct tm tm;
	char text[64];

	if (gmtime_r(&s, &tm) && strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S", &tm))
		printf("  %-10s %s.%09u UTC\n", what, text, (unsigned)t.ns);
	else
		printf("  %-10s %lld.%09u\n", what, (long long)t.s, (unsigned)t.ns);
}

static const char *type_word(fzn_file_catalog_type_t t)
{
	switch (t) {
	case FZN_FILE_CATALOG_REGULAR: return tr("regular file");
	case FZN_FILE_CATALOG_DIRECTORY: return tr("directory");
	case FZN_FILE_CATALOG_SYMLINK: return tr("symlink");
	case FZN_FILE_CATALOG_CHAR_DEVICE: return tr("character device");
	case FZN_FILE_CATALOG_BLOCK_DEVICE: return tr("block device");
	case FZN_FILE_CATALOG_FIFO: return tr("fifo");
	case FZN_FILE_CATALOG_SOCKET: return tr("socket");
	}
	return "?";
}

static void put_bytes(const uint8_t *p, size_t n)
{
	int text = 1;

	for (size_t i = 0; i < n; i++)
		if (p[i] < 0x20u || p[i] >= 0x7fu)
			text = 0;
	if (text) {
		put_path(stdout, (const char *)p, n);
		return;
	}
	for (size_t i = 0; i < n; i++)
		printf("%02x", p[i]);
}

static void put_entry(const fzn_file_catalog_entry_t *e)
{
	char hex[65];

	put_path(stdout, e->path, e->path_len);
	if (!e->path_len)
		printf(" %s", tr("(the root)"));
	printf("\n");
	if (e->step) {
		printf("  %s %s%s%s\n", tr("not read:"), step_word(e->step), e->error ? ": " : "",
		       e->error ? strerror((int)e->error) : "");
		return;
	}
	printf("  %-10s %s%s\n", tr("type"), type_word(e->type), e->mount ? tr(", a mount point, not entered") : "");
	printf("  %-10s %04o\n", tr("mode"), (unsigned)e->mode);
	printf("  %-10s %u (%s) %u (%s)\n", tr("owner"), (unsigned)e->uid, e->user[0] ? e->user : tr("no name"),
	       (unsigned)e->gid, e->group[0] ? e->group : tr("no name"));
	printf("  %-10s %llu\n", tr("size"), (unsigned long long)e->size);
	put_time(tr("modified"), e->mtime);
	put_time(tr("accessed"), e->atime);
	put_time(tr("changed"), e->ctime);
	if (e->birth_known)
		put_time(tr("born"), e->birth);
	if (e->flags_known)
		printf("  %-10s 0x%08x\n", tr("flags"), (unsigned)e->flags);
	printf("  %-10s %llu, %s %llu\n", tr("inode"), (unsigned long long)e->inode, tr("links"),
	       (unsigned long long)e->nlink);
	if (e->link_group)
		printf("  %-10s %llu\n", tr("hard link"), (unsigned long long)e->link_group);
	if (e->type == FZN_FILE_CATALOG_SYMLINK) {
		printf("  %-10s ", tr("target"));
		put_path(stdout, e->target, e->target_len);
		printf("\n");
	}
	if (e->type == FZN_FILE_CATALOG_CHAR_DEVICE || e->type == FZN_FILE_CATALOG_BLOCK_DEVICE)
		printf("  %-10s %u:%u\n", tr("device"), (unsigned)e->rdev_major, (unsigned)e->rdev_minor);
	for (size_t i = 0; i < e->n_xattrs; i++) {
		printf("  %-10s %s = ", tr("xattr"), e->xattrs[i].name);
		put_bytes(e->xattrs[i].value, e->xattrs[i].value_len);
		printf("\n");
	}
	if (e->sparse) {
		printf("  %-10s %zu %s\n", tr("sparse"), e->n_extents, tr("data extents"));
		for (size_t i = 0; i < e->n_extents; i++)
			printf("             %llu+%llu\n", (unsigned long long)e->extents[i].offset,
			       (unsigned long long)e->extents[i].length);
	}
	if (e->type == FZN_FILE_CATALOG_REGULAR) {
		const char *how = e->content == FZN_FILE_CATALOG_CONTENT_PRESENT       ? tr("held in the store")
		                  : e->content == FZN_FILE_CATALOG_CONTENT_DIGEST_ONLY ? tr("digests only")
		                  : e->content == FZN_FILE_CATALOG_CONTENT_UNREAD      ? tr("not read")
		                                                                       : tr("no data");

		printf("  %-10s %s, %zu %s\n", tr("bytes"), how, e->n_pieces, tr("pieces"));
		for (size_t i = 0; i < e->n_pieces; i++) {
			fzn_hex_encode(e->pieces[i].digest, 32u, hex);
			hex[64] = '\0';
			printf("             %llu %s\n", (unsigned long long)e->pieces[i].length, hex);
		}
	}
}

/* PATH as the version names it: relative to its root, or absolute beneath
 * it, `.` the root. */
static const char *relative(const char *root, const char *path)
{
	size_t n = strlen(root);

	if (strcmp(path, ".") == 0 || strcmp(path, root) == 0)
		return "";
	if (strncmp(path, root, n) == 0 && path[n] == '/')
		return path + n + 1;
	while (path[0] == '.' && path[1] == '/')
		path += 2;
	return path;
}

static int do_list(const opts_t *o)
{
	fzn_file_catalog_store_t store;
	fzn_file_catalog_reader_t r;
	fzn_file_catalog_entry_t *e;
	uint64_t at;
	int rc, status = 0;

	if (o->at && !number_of(o->at, &at)) {
		say("%s", tr("--at takes a version's number, from 1\n"));
		return 2;
	}
	if (!open_store(o, &store, 0))
		return 1;
	if (o->n_args == 0) {
		for (uint64_t n = 1; n <= store.latest; n++) {
			uint64_t entries = 0, unread = 0;
			time_t made;
			struct tm tm;
			char when[32] = "";

			if (fzn_file_catalog_reader_open(&store, n, &r) != FZN_FILE_CATALOG_OK) {
				printf(tr("%llu  missing\n"), (unsigned long long)n);
				continue;
			}
			while ((rc = fzn_file_catalog_reader_next(&r, &e)) == 1)
				e->step ? unread++ : entries++;
			made = (time_t)(r.made_us / 1000000u);
			if (gmtime_r(&made, &tm))
				(void)strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", &tm);
			if (rc < 0) {
				printf(tr("%llu  %s UTC  damaged: %s\n"), (unsigned long long)n, when,
				       fzn_file_catalog_err_str((fzn_file_catalog_err_t)rc));
				status = 1;
			} else {
				printf(tr("%llu  %s UTC  %s  %llu entries, %llu not read\n"), (unsigned long long)n, when,
				       r.root, (unsigned long long)entries, (unsigned long long)unread);
			}
			fzn_file_catalog_reader_close(&r);
		}
		if (!store.latest)
			printf("%s", tr("no versions yet\n"));
		fzn_file_catalog_store_close(&store);
		return status;
	}
	if (!o->at)
		at = store.latest;
	if (fzn_file_catalog_reader_open(&store, at, &r) != FZN_FILE_CATALOG_OK) {
		say(tr("there is no version %llu\n"), (unsigned long long)at);
		fzn_file_catalog_store_close(&store);
		return 1;
	}
	printf(tr("version %llu of %s\n"), (unsigned long long)at, r.root);
	{
		int *found = calloc((size_t)o->n_args, sizeof(*found));

		while (found && (rc = fzn_file_catalog_reader_next(&r, &e)) == 1)
			for (int i = 0; i < o->n_args; i++) {
				const char *want = relative(r.root, o->args[i]);

				if (strlen(want) == e->path_len && memcmp(want, e->path, e->path_len) == 0) {
					put_entry(e);
					found[i] = 1;
				}
			}
		if (!found || rc < 0) {
			say(tr("the version %llu could not be read: %s\n"), (unsigned long long)at,
			    found ? fzn_file_catalog_err_str((fzn_file_catalog_err_t)rc) : tr("out of memory"));
			status = 1;
		}
		for (int i = 0; found && i < o->n_args; i++)
			if (!found[i]) {
				say(tr("%s is not in the version %llu\n"), o->args[i], (unsigned long long)at);
				status = 1;
			}
		free(found);
	}
	fzn_file_catalog_reader_close(&r);
	fzn_file_catalog_store_close(&store);
	return status;
}

static void put_diff(uint32_t d)
{
	static const struct {
		uint32_t bit;
		const char *word;
	} words[] = {
		{ FZN_FILE_CATALOG_DIFF_TYPE, tr_noop("type") },
		{ FZN_FILE_CATALOG_DIFF_MODE, tr_noop("mode") },
		{ FZN_FILE_CATALOG_DIFF_OWNER, tr_noop("owner") },
		{ FZN_FILE_CATALOG_DIFF_NAMES, tr_noop("owner's names") },
		{ FZN_FILE_CATALOG_DIFF_XATTRS, tr_noop("extended attributes") },
		{ FZN_FILE_CATALOG_DIFF_FLAGS, tr_noop("inode flags") },
		{ FZN_FILE_CATALOG_DIFF_MTIME, tr_noop("modified") },
		{ FZN_FILE_CATALOG_DIFF_SIZE, tr_noop("size") },
		{ FZN_FILE_CATALOG_DIFF_CONTENT, tr_noop("bytes") },
		{ FZN_FILE_CATALOG_DIFF_LAYOUT, tr_noop("holes") },
		{ FZN_FILE_CATALOG_DIFF_TARGET, tr_noop("target") },
		{ FZN_FILE_CATALOG_DIFF_DEVICE, tr_noop("device numbers") },
		{ FZN_FILE_CATALOG_DIFF_LINK, tr_noop("hard links") },
		{ FZN_FILE_CATALOG_DIFF_MOUNT, tr_noop("mount point") },
		{ FZN_FILE_CATALOG_DIFF_UNREAD, tr_noop("what was not read") },
	};
	const char *sep = ": ";

	for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++)
		if (d & words[i].bit) {
			printf("%s%s", sep, tr(words[i].word));
			sep = ", ";
		}
	printf("\n");
}

static int item_cmp(const fzn_file_catalog_entry_t *a, const fzn_file_catalog_entry_t *b)
{
	int c = fzn_file_catalog_path_cmp(a->path, a->path_len, b->path, b->path_len);

	return c ? c : a->step - b->step;
}

static int do_diff(const opts_t *o)
{
	fzn_file_catalog_store_t store;
	fzn_file_catalog_reader_t a, b;
	fzn_file_catalog_entry_t *ea = NULL, *eb = NULL;
	uint64_t na, nb = 0;
	int ra, rb, status = 0;
	uint64_t shown = 0;

	if (o->n_args < 1 || o->n_args > 2 || !number_of(o->args[0], &na)
	    || (o->n_args == 2 && !number_of(o->args[1], &nb))) {
		say("%s", tr("catalog-diff takes two versions' numbers, N and M, or N alone for N against the newest\n"));
		return 2;
	}
	if (!open_store(o, &store, 0))
		return 1;
	if (!nb)
		nb = store.latest;
	if (fzn_file_catalog_reader_open(&store, na, &a) != FZN_FILE_CATALOG_OK) {
		say(tr("there is no version %llu\n"), (unsigned long long)na);
		fzn_file_catalog_store_close(&store);
		return 1;
	}
	if (fzn_file_catalog_reader_open(&store, nb, &b) != FZN_FILE_CATALOG_OK) {
		say(tr("there is no version %llu\n"), (unsigned long long)nb);
		fzn_file_catalog_reader_close(&a);
		fzn_file_catalog_store_close(&store);
		return 1;
	}
	/* A's ITEMS AND B'S, merged as the two sorted lists they are. */
	ra = fzn_file_catalog_reader_next(&a, &ea);
	rb = fzn_file_catalog_reader_next(&b, &eb);
	while (ra == 1 || rb == 1) {
		int c = ra != 1 ? 1 : rb != 1 ? -1 : item_cmp(ea, eb);

		if (c < 0) {
			printf("- ");
			put_path(stdout, ea->path, ea->path_len);
			printf("%s\n", ea->step ? tr(" (not read)") : "");
			ra = fzn_file_catalog_reader_next(&a, &ea);
			shown++;
		} else if (c > 0) {
			printf("+ ");
			put_path(stdout, eb->path, eb->path_len);
			printf("%s\n", eb->step ? tr(" (not read)") : "");
			rb = fzn_file_catalog_reader_next(&b, &eb);
			shown++;
		} else {
			uint32_t d = fzn_file_catalog_differs(ea, eb) & FZN_FILE_CATALOG_DIFF_STATE;

			if (d) {
				printf("~ ");
				put_path(stdout, ea->path, ea->path_len);
				put_diff(d);
				shown++;
			}
			ra = fzn_file_catalog_reader_next(&a, &ea);
			rb = fzn_file_catalog_reader_next(&b, &eb);
		}
	}
	if (ra < 0 || rb < 0) {
		say(tr("a version could not be read to its end: %s\n"),
		    fzn_file_catalog_err_str((fzn_file_catalog_err_t)(ra < 0 ? ra : rb)));
		status = 1;
	} else if (!shown) {
		printf(tr("versions %llu and %llu hold the same\n"), (unsigned long long)na, (unsigned long long)nb);
	}
	fzn_file_catalog_reader_close(&a);
	fzn_file_catalog_reader_close(&b);
	fzn_file_catalog_store_close(&store);
	return status;
}

static const char *unset_word(fzn_file_catalog_unset_t what)
{
	switch (what) {
	case FZN_FILE_CATALOG_UNSET_MAKE: return tr("could not be made");
	case FZN_FILE_CATALOG_UNSET_CONTENT: return tr("its bytes were not written");
	case FZN_FILE_CATALOG_UNSET_OWNER: return tr("its owner was not set");
	case FZN_FILE_CATALOG_UNSET_MODE: return tr("its mode was not set");
	case FZN_FILE_CATALOG_UNSET_XATTR: return tr("an extended attribute was not set");
	case FZN_FILE_CATALOG_UNSET_FLAGS: return tr("its inode flags were not set");
	case FZN_FILE_CATALOG_UNSET_TIMES: return tr("its times were not set");
	case FZN_FILE_CATALOG_UNSET_LINK: return tr("it was not linked to the path it is a hard link of");
	case FZN_FILE_CATALOG_UNSET_UNREAD: return tr("the version does not have all of it, as it was not read");
	}
	return "?";
}

static void on_unset(void *ctx, const char *path, fzn_file_catalog_unset_t what, const char *detail, int error)
{
	(void)ctx;
	fprintf(stderr, "%s: ", g_program);
	put_path(stderr, path, strlen(path));
	fprintf(stderr, ": %s", unset_word(what));
	if (detail)
		fprintf(stderr, " (%s)", detail);
	fprintf(stderr, ": %s\n", error ? strerror(error) : tr("it reads back otherwise"));
}

static int do_restore(const opts_t *o)
{
	fzn_file_catalog_store_t store;
	fzn_file_catalog_restore_result_t res;
	fzn_file_catalog_err_t err;
	uint64_t at;

	if (o->n_args != 1) {
		say("%s", tr("catalog-restore takes one TARGET, an empty directory or a path to make one at\n"));
		return 2;
	}
	if (o->at && !number_of(o->at, &at)) {
		say("%s", tr("--at takes a version's number, from 1\n"));
		return 2;
	}
	if (!open_store(o, &store, 0))
		return 1;
	if (!o->at)
		at = store.latest;
	err = fzn_file_catalog_restore(&store, at, o->args[0], on_unset, NULL, &res);
	fzn_file_catalog_store_close(&store);
	switch (err) {
	case FZN_FILE_CATALOG_OK:
		printf(tr("restored version %llu into %s: %llu entries, every attribute set\n"), (unsigned long long)at,
		       o->args[0], (unsigned long long)res.entries);
		return 0;
	case FZN_FILE_CATALOG_ERR_INCOMPLETE:
		printf(tr("restored version %llu into %s: %llu entries, %llu attributes or paths not set, each said\n"),
		       (unsigned long long)at, o->args[0], (unsigned long long)res.entries,
		       (unsigned long long)res.unset);
		if (geteuid() != 0)
			say("%s", tr("without root an owner not yours, a device, trusted.* and security.* attributes and the "
			             "immutable and append-only flags cannot be set\n"));
		return 1;
	case FZN_FILE_CATALOG_ERR_ABSENT:
		say(tr("there is no version %llu\n"), (unsigned long long)at);
		return 1;
	case FZN_FILE_CATALOG_ERR_TARGET:
		say(tr("%s is not an empty directory: a restore makes everything anew, so nothing is restored over what is there\n"),
		    o->args[0]);
		return 1;
	default:
		say(tr("nothing restored into %s: %s\n"), o->args[0], fzn_file_catalog_err_str(err));
		return 1;
	}
}

/* ------------------------------------------- a catalog between hosts, sec 2056 */

/* A HOST OF THIS ESTATE by the name the node knows it by, or its key. */
struct host_seek {
	const char *want;
	uint8_t key[32];
	char name[FZN_RPC_PEER_NAME_MAX + 1];
	size_t found;
};

static void host_one(void *ctx, const fzn_rpc_sibling_entry_t *e)
{
	struct host_seek *s = ctx;
	char hex[65];

	fzn_hex_encode(e->host_pubkey, 32, hex);
	if (strcmp(hex, s->want) != 0 && (strlen(s->want) != e->name_len || memcmp(s->want, e->name, e->name_len) != 0))
		return;
	memcpy(s->key, e->host_pubkey, 32);
	(void)snprintf(s->name, sizeof(s->name), "%.*s", (int)e->name_len, e->name);
	s->found++;
}

static int host_of(fzn_rpc_t *node, const char *want, uint8_t key[32])
{
	struct host_seek s;
	int rc;

	memset(&s, 0, sizeof(s));
	s.want = want;
	if ((rc = fzn_rpc_siblings_each(node, host_one, &s)) != FZN_RPC_OK) {
		say(tr("the node did not say its hosts: %s\n"), node->error[0] ? node->error : "no reason given");
		return 0;
	}
	if (s.found != 1) {
		say(s.found ? tr("%zu hosts go by %s: name it by its key\n") : tr("no host of this estate (%zu) goes by %s\n"),
		    s.found, want);
		return 0;
	}
	memcpy(key, s.key, 32);
	return 1;
}

/* AN ANSWER OF THE CATALOG CATEGORY: its rows, each to `row`, and the STATUS. */
struct catalog_answer {
	int status_seen, bad;
	fzn_status_t code;
	char why[FZN_STATUS_WHY_MAX + 1];
	void (*row)(void *ctx, situ_view_t v);
	void *ctx;
};

static void catalog_each(void *ctx, const uint8_t *msg, size_t len)
{
	struct catalog_answer *a = ctx;
	const uint8_t *why = NULL;
	size_t why_len = 0;
	situ_msg_t m;
	situ_view_t v;

	if (a->bad)
		return;
	if (len && msg[0] == FZN_CMD_STATUS) {
		if (a->status_seen || !fzn_status_read(msg, len, &a->code, &why, &why_len)) {
			a->bad = 1;
			return;
		}
		a->status_seen = 1;
		(void)snprintf(a->why, sizeof(a->why), "%.*s", (int)why_len, why ? (const char *)why : "");
		return;
	}
	situ_msg_init(&m, (uint8_t *)(uintptr_t)msg, (uint32_t)len);
	if (a->status_seen || !a->row || fzn_catalog_sync_message_view(&m, 0u, (uint32_t)len, &v) != SITU_OK
	    || fzn_catalog_sync_message_validate(v) != SITU_OK) {
		a->bad = 1;
		return;
	}
	a->row(a->ctx, v);
}

/* ASKED OF THE NODE: 0 when it answered ok, else 1 with why said. */
static int catalog_ask(fzn_rpc_t *node, const uint8_t *req, size_t len, struct catalog_answer *a)
{
	int text = 0;
	const int rc = fzn_rpc_binary(node, req, len, catalog_each, a, &text);

	if (rc != FZN_RPC_OK) {
		say("%s\n", node->error[0] ? node->error : tr("the node did not answer"));
		return 1;
	}
	if (text) {
		say("%s", tr("this node does not grant or pull file catalogs: it is older than they are\n"));
		return 1;
	}
	if (a->bad || !a->status_seen) {
		say("%s", tr("the node's answer was cut short\n"));
		return 1;
	}
	if (a->code != FZN_STATUS_OK) {
		say(tr("the node refused: %s\n"), a->why[0] ? a->why : tr("no reason given"));
		return 1;
	}
	return 0;
}

static int absolute_of(const char *path, char *out, size_t cap)
{
	char cwd[FZN_FILE_CATALOG_DIR_MAX];
	int n;

	if (path[0] == '/')
		n = snprintf(out, cap, "%s", path);
	else if (getcwd(cwd, sizeof(cwd)))
		n = snprintf(out, cap, "%s/%s", cwd, path);
	else
		return 0;
	return n > 0 && (size_t)n < cap;
}

static int do_grant(const opts_t *o, fzn_rpc_t *node)
{
	static uint8_t body[32u + 4u + FZN_FILE_CATALOG_SYNC_ROOT_MAX + FZN_FILE_CATALOG_DIR_MAX],
	        req[sizeof(body) + 2u];
	char store[FZN_FILE_CATALOG_DIR_MAX];
	uint8_t host[32];
	uint32_t body_len = 0, req_len = 0;
	struct catalog_answer a;

	if (!o->host || !o->root || o->n_args) {
		say("%s", tr("catalog-grant takes --to HOST and --root PATH\n"));
		return 2;
	}
	if (!fzn_file_catalog_sync_root_ok(o->root, strlen(o->root))) {
		say("%s", tr("--root must name an absolute path, with no `.` or `..` in it and no `/` at its end\n"));
		return 2;
	}
	if (o->store ? !absolute_of(o->store, store, sizeof(store)) : !default_store(store, sizeof(store))) {
		say("%s", tr("no store: name one with --store\n"));
		return 2;
	}
	if (!host_of(node, o->host, host))
		return 1;
	if (o->revoke
	            ? fzn_catalog_sync_revoke_build(body, sizeof(body), host, (const uint8_t *)o->root, (uint32_t)strlen(o->root),
	                                            &body_len)
	                              != SITU_OK
	                      || fzn_catalog_sync_message_build_revoke(req, sizeof(req), (uint8_t)FZN_CMD_CATALOG, body, body_len,
	                                                               &req_len)
	                                 != SITU_OK
	            : fzn_catalog_sync_grant_build(body, sizeof(body), host, (const uint8_t *)o->root, (uint32_t)strlen(o->root),
	                                           (const uint8_t *)store, (uint32_t)strlen(store), &body_len)
	                              != SITU_OK
	                      || fzn_catalog_sync_message_build_grant(req, sizeof(req), (uint8_t)FZN_CMD_CATALOG, body, body_len,
	                                                              &req_len)
	                                 != SITU_OK) {
		say("%s", tr("the request would not write\n"));
		return 1;
	}
	memset(&a, 0, sizeof(a));
	if (catalog_ask(node, req, req_len, &a))
		return 1;
	if (o->revoke)
		printf(tr("%s may no longer pull the catalog of %s\n"), o->host, o->root);
	else
		printf(tr("%s may pull the catalog of %s, and of any directory in it, from %s\n"), o->host, o->root, store);
	return 0;
}

static void grant_row(void *ctx, situ_view_t v)
{
	situ_view_t b;
	char hex[65];

	(void)ctx;
	if (fzn_catalog_sync_message_op_get(v) != FZN_CATALOG_SYNC_OP_GRANT_ROW
	    || fzn_catalog_sync_message_body_grant_row_view(v, &b) != SITU_OK)
		return;
	fzn_hex_encode(fzn_catalog_sync_grant_host_ptr(b), 32, hex);
	printf("%s ", hex);
	put_path(stdout, (const char *)fzn_catalog_sync_grant_root_ptr(b), fzn_catalog_sync_grant_root_len(b));
	fputc(' ', stdout);
	put_path(stdout, (const char *)fzn_catalog_sync_grant_store_ptr(b), fzn_catalog_sync_grant_store_len(b));
	fputc('\n', stdout);
}

static int do_grants(const opts_t *o, fzn_rpc_t *node)
{
	static const uint8_t req[] = { FZN_CMD_CATALOG, FZN_CATALOG_SYNC_OP_GRANTS };
	struct catalog_answer a;

	if (o->n_args || o->host || o->root) {
		say("%s", tr("catalog-grants takes nothing\n"));
		return 2;
	}
	memset(&a, 0, sizeof(a));
	a.row = grant_row;
	return catalog_ask(node, req, sizeof(req), &a);
}

struct pull_seen {
	int have;
	fzn_catalog_sync_pull_stage_t stage;
	uint64_t number, pieces, held, fetched, bytes, bytes_fetched, waited_ms;
	char why[FZN_FILE_CATALOG_SYNC_WHY_MAX + 1u];
};

static void pull_row(void *ctx, situ_view_t v)
{
	struct pull_seen *p = ctx;
	situ_view_t b;

	if (fzn_catalog_sync_message_op_get(v) != FZN_CATALOG_SYNC_OP_PULL_ROW
	    || fzn_catalog_sync_message_body_pull_row_view(v, &b) != SITU_OK)
		return;
	p->have = 1;
	p->stage = fzn_catalog_sync_pull_row_stage_get(b);
	p->number = fzn_catalog_sync_pull_row_number_get(b);
	p->pieces = fzn_catalog_sync_pull_row_pieces_get(b);
	p->held = fzn_catalog_sync_pull_row_held_get(b);
	p->fetched = fzn_catalog_sync_pull_row_fetched_get(b);
	p->bytes = fzn_catalog_sync_pull_row_bytes_get(b);
	p->bytes_fetched = fzn_catalog_sync_pull_row_bytes_fetched_get(b);
	p->waited_ms = fzn_catalog_sync_pull_row_waited_ms_get(b);
	(void)snprintf(p->why, sizeof(p->why), "%.*s", (int)fzn_catalog_sync_pull_row_why_len(b),
	               (const char *)fzn_catalog_sync_pull_row_why_ptr(b));
}

/* WHERE THE NODE'S PULL STANDS, said on stderr as it moves, until it ends. */
static int pull_wait(fzn_rpc_t *node, const opts_t *o)
{
	static const uint8_t req[] = { FZN_CMD_CATALOG, FZN_CATALOG_SYNC_OP_PULL_STATE };
	const struct timespec little = { 0, 250000000 };
	struct pull_seen p, said;
	struct catalog_answer a;

	memset(&said, 0, sizeof(said));
	for (;;) {
		memset(&p, 0, sizeof(p));
		memset(&a, 0, sizeof(a));
		a.row = pull_row;
		a.ctx = &p;
		if (catalog_ask(node, req, sizeof(req), &a))
			return 1;
		if (!p.have) {
			say("%s", tr("the node did not say where the pull stands\n"));
			return 1;
		}
		if (p.stage == FZN_CATALOG_SYNC_PULL_STAGE_DONE) {
			if (p.why[0])
				printf(tr("%s: %s, nothing pulled\n"), o->root, p.why);
			else
				printf(tr("version %llu of %s pulled from %s into %s: %llu pieces, %llu held here already, %llu "
				          "fetched, %llu of %llu bytes\n"),
				       (unsigned long long)p.number, o->root, o->host, o->into, (unsigned long long)p.pieces,
				       (unsigned long long)p.held, (unsigned long long)p.fetched, (unsigned long long)p.bytes_fetched,
				       (unsigned long long)p.bytes);
			return 0;
		}
		if (p.stage == FZN_CATALOG_SYNC_PULL_STAGE_FAILED) {
			say(tr("the pull of %s stopped: %s; what came is kept, and asking again goes on from it\n"), o->root,
			    p.why);
			return 1;
		}
		if (p.stage != said.stage || p.fetched != said.fetched) {
			if (p.stage == FZN_CATALOG_SYNC_PULL_STAGE_ASKING)
				say("%s", tr("asking the source for the version\n"));
			else if (p.stage == FZN_CATALOG_SYNC_PULL_STAGE_VERSION)
				say(tr("fetching version %llu's list of the tree\n"), (unsigned long long)p.number);
			else if (p.stage == FZN_CATALOG_SYNC_PULL_STAGE_PIECES)
				say(tr("version %llu: %llu of %llu pieces here (%llu held already)\n"), (unsigned long long)p.number,
				    (unsigned long long)(p.held + p.fetched), (unsigned long long)p.pieces, (unsigned long long)p.held);
			said = p;
		}
		(void)nanosleep(&little, NULL);
	}
}

static int do_pull(const opts_t *o, fzn_rpc_t *node)
{
	static uint8_t body[32u + 12u + FZN_FILE_CATALOG_SYNC_ROOT_MAX + FZN_FILE_CATALOG_DIR_MAX], req[sizeof(body) + 2u];
	char into[FZN_FILE_CATALOG_DIR_MAX];
	uint8_t host[32];
	uint32_t body_len = 0, req_len = 0;
	uint64_t at = 0;
	struct catalog_answer a;
	opts_t shown = *o;
	int text = 0, rc;

	if (!o->host || !o->root || !o->into || o->n_args) {
		say("%s", tr("catalog-pull takes --from HOST, --root PATH and --into DIR\n"));
		return 2;
	}
	if (!fzn_file_catalog_sync_root_ok(o->root, strlen(o->root))) {
		say("%s", tr("--root must name an absolute path, with no `.` or `..` in it and no `/` at its end\n"));
		return 2;
	}
	if (o->at && !number_of(o->at, &at)) {
		say("%s", tr("--at takes a version's number, from 1\n"));
		return 2;
	}
	if (!absolute_of(o->into, into, sizeof(into))) {
		say("%s", tr("--into names a path too long\n"));
		return 2;
	}
	shown.into = into;
	if (!host_of(node, o->host, host))
		return 1;
	if (fzn_catalog_sync_pull_build(body, sizeof(body), host, at, (const uint8_t *)o->root, (uint32_t)strlen(o->root),
	                                (const uint8_t *)into, (uint32_t)strlen(into), &body_len)
	            != SITU_OK
	    || fzn_catalog_sync_message_build_pull(req, sizeof(req), (uint8_t)FZN_CMD_CATALOG, body, body_len, &req_len)
	               != SITU_OK) {
		say("%s", tr("the request would not write\n"));
		return 1;
	}
	memset(&a, 0, sizeof(a));
	rc = fzn_rpc_binary(node, req, req_len, catalog_each, &a, &text);
	if (rc != FZN_RPC_OK) {
		say("%s\n", node->error[0] ? node->error : tr("the node did not answer"));
		return 1;
	}
	if (text || a.bad || !a.status_seen) {
		say("%s", text ? tr("this node does not grant or pull file catalogs: it is older than they are\n")
		               : tr("the node's answer was cut short\n"));
		return 1;
	}
	/* A PULL RUNNING ALREADY, this one's own cut off or another's: waited
	 * for, and said so. */
	if (a.code == FZN_STATUS_BUSY && strstr(a.why, "a pull is running"))
		say("%s", tr("a pull is running in the node already; waiting for it\n"));
	else if (a.code != FZN_STATUS_OK) {
		say(tr("the node refused: %s\n"), a.why[0] ? a.why : tr("no reason given"));
		return 1;
	}
	return pull_wait(node, &shown);
}

int fzn_catalog_cli(int argc, char **argv, const char *program, fzn_rpc_t *node)
{
	opts_t o;
	int rc;
	const char *cmd = argc > 1 ? argv[1] : "";
	int scan = strcmp(cmd, "catalog-scan") == 0, list = strcmp(cmd, "catalog-list") == 0,
	    diff = strcmp(cmd, "catalog-diff") == 0, restore = strcmp(cmd, "catalog-restore") == 0,
	    grant = strcmp(cmd, "catalog-grant") == 0, grants = strcmp(cmd, "catalog-grants") == 0,
	    pull = strcmp(cmd, "catalog-pull") == 0;

	if (!scan && !list && !diff && !restore && !grant && !grants && !pull)
		return -1;
	if (program)
		g_program = program;
	if ((rc = parse(argc, argv, &o, list || restore || pull, scan, grant || grants || pull)) != 0) {
		free(o.args);
		return rc;
	}
	if (o.help) {
		fputs(fzn_catalog_cli_usage, stdout);
		rc = 0;
	} else if ((grant || grants || pull) && !node) {
		say("%s", tr("no node is named to ask\n"));
		rc = 1;
	} else {
		rc = scan      ? do_scan(&o)
		     : list    ? do_list(&o)
		     : diff    ? do_diff(&o)
		     : restore ? do_restore(&o)
		     : grant   ? do_grant(&o, node)
		     : grants  ? do_grants(&o, node)
		               : do_pull(&o, node);
	}
	free(o.args);
	return rc;
}
