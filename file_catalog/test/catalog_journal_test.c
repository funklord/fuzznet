/* catalog_journal_test -- the file catalog's change journal, project.md sec
 * 2072: a watcher run beside the scans, each kind of change made, the scan
 * that reads the journal making exactly the version a walk would (a walk
 * after it finds nothing, and a walk into a store of its own agrees entry by
 * entry), the losses that make a scan walk -- the kernel's queue overflowed,
 * the journal past its bound, a directory not watched, the watcher stopped
 * -- and the refusals. inotify as any user; fanotify where the test runs as
 * root (`--fanotify`, hull_file_catalog_root.py). Over real files under a
 * directory this test makes with mkdtemp and removes whole at its end. The
 * watcher is a child process, killed if it outlives a bounded wait. */
#define _GNU_SOURCE

#include "../file_catalog.h"
#include "../journal.h"
#include "../version.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <linux/fs.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include "../../session/aead_monocypher.h"
#include "../../session/hash_monocypher.h"
#include "../../session/random_system.h"

#ifdef FZN_FLOG_ON
#include "flog.h"
#endif

static int checks, failures;

#define CHECK(cond, what)                                                                          \
	do {                                                                                       \
		checks++;                                                                          \
		if (!(cond)) {                                                                     \
			failures++;                                                                \
			fprintf(stderr, "  FAIL catalog_journal_test.c:%d: %s\n", __LINE__, what); \
		}                                                                                  \
	} while (0)

static char base[256];
static fzn_hash_ops_t hash;
static fzn_aead_ops_t aead;
static fzn_random_ops_t rng;
static fzn_file_catalog_hearing_t hearing = FZN_FILE_CATALOG_HEAR_INOTIFY;
static int have_flags, have_xattr;

static const char *at(const char *rel)
{
	static char p[16][512];
	static unsigned k;

	k = (k + 1u) % 16u;
	(void)snprintf(p[k], sizeof(p[k]), "%s/%s", base, rel);
	return p[k];
}

static void skip(const char *what)
{
	printf("  skip: %s\n", what);
}

#ifdef FZN_FLOG_ON
static struct {
	int journal_info, journal_warn, journal_debug, scan_info;
} seen;

static int capture(flog_t *p, const flog_msg_t *m)
{
	(void)p;
	if (!m->subsystem)
		return 0;
	if (getenv("FZN_TEST_LOG"))
		fprintf(stderr, "    [%s %d] %s\n", m->subsystem, (int)m->type, m->text ? m->text : "");
	if (strcmp(m->subsystem, "file_catalog/journal") == 0 && m->type == FLOG_INFO)
		seen.journal_info++;
	if (strcmp(m->subsystem, "file_catalog/journal") == 0 && (m->type == FLOG_WARN || m->type == FLOG_NOTE))
		seen.journal_warn++;
	if (strcmp(m->subsystem, "file_catalog/journal") == 0 && m->type == FLOG_DEBUG)
		seen.journal_debug++;
	if (strcmp(m->subsystem, "file_catalog/scan") == 0 && m->type == FLOG_INFO)
		seen.scan_info++;
	return 0;
}

static flog_t the_log;
#define LOG_OF (&the_log)
#else
#define LOG_OF NULL
#endif

static int open_store(fzn_file_catalog_store_t *s, const char *rel)
{
	memset(s, 0, sizeof(*s));
	s->log = LOG_OF;
	if (fzn_file_catalog_store_open(s, at(rel), 1, &hash, &aead, &rng) != FZN_FILE_CATALOG_OK)
		return 0;
	s->piece_max = 4096u;
	return 1;
}

static void put(const char *rel, const char *text)
{
	int fd = open(at(rel), O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd >= 0) {
		if (write(fd, text, strlen(text)) != (ssize_t)strlen(text))
			fprintf(stderr, "  short write to %s\n", rel);
		(void)close(fd);
	}
}

static void append(const char *rel, const char *text)
{
	int fd = open(at(rel), O_WRONLY | O_APPEND);

	if (fd >= 0) {
		if (write(fd, text, strlen(text)) != (ssize_t)strlen(text))
			fprintf(stderr, "  short write to %s\n", rel);
		(void)close(fd);
	}
}

static int set_flag(const char *rel, int flag, int on)
{
	int fd = open(at(rel), O_RDONLY | O_NONBLOCK | O_NOFOLLOW), f = 0, ok = 0;

	if (fd < 0)
		return 0;
	if (ioctl(fd, FS_IOC_GETFLAGS, &f) == 0) {
		f = on ? f | flag : f & ~flag;
		ok = ioctl(fd, FS_IOC_SETFLAGS, &f) == 0;
	}
	(void)close(fd);
	return ok;
}

/* ------------------------------------------------------------ the watcher */

typedef struct watcher {
	pid_t pid;
	int ready_fd;
} watcher_t;

static volatile sig_atomic_t child_stop;

static void on_term(int sig)
{
	(void)sig;
	child_stop = 1;
}

static void child_ready(void *ctx, const fzn_file_catalog_watch_state_t *state)
{
	int fd = *(int *)ctx;
	char c = state->unwatched ? 'u' : 'r';

	if (write(fd, &c, 1) != 1)
		_exit(3);
}

/* A WATCHER BEGUN in a child of its own: 1 once it says it is ready. */
static int start_watcher(watcher_t *w, const char *store_rel, const char *root_rel, uint64_t journal_max,
                         uint64_t watches_max, char *said)
{
	int p[2];
	struct pollfd pf;

	if (pipe(p) != 0)
		return 0;
	w->pid = fork();
	if (w->pid < 0)
		return 0;
	if (w->pid == 0) {
		fzn_file_catalog_store_t s;
		fzn_file_catalog_watch_opts_t o;
		fzn_file_catalog_watch_state_t st;
		struct sigaction sa;
		fzn_file_catalog_err_t err;

		(void)close(p[0]);
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_term;
		(void)sigaction(SIGTERM, &sa, NULL);
		if (!open_store(&s, store_rel))
			_exit(4);
		memset(&o, 0, sizeof(o));
		o.hearing = hearing;
		o.journal_max = journal_max;
		o.watches_max = watches_max;
		err = fzn_file_catalog_watch(&s, at(root_rel), &o, &child_stop, child_ready, &p[1], &st);
		fzn_file_catalog_store_close(&s);
		_exit(err == FZN_FILE_CATALOG_OK ? 0 : err == FZN_FILE_CATALOG_ERR_BUSY ? 5
		                                       : err == FZN_FILE_CATALOG_ERR_ROOT ? 6
		                                                                          : 7);
	}
	(void)close(p[1]);
	w->ready_fd = p[0];
	pf.fd = p[0];
	pf.events = POLLIN;
	pf.revents = 0;
	*said = 0;
	if (poll(&pf, 1, 30000) != 1 || read(p[0], said, 1) != 1)
		return 0;
	return 1;
}

/* STOPPED, its exit status: or -1 where it would not stop within ten
 * seconds and was killed. */
static int stop_watcher(watcher_t *w, int sig)
{
	int status = 0;

	if (w->pid <= 0)
		return -1;
	if (sig)
		(void)kill(w->pid, sig);
	for (int i = 0; i < 1000; i++) {
		pid_t got = waitpid(w->pid, &status, WNOHANG);

		if (got == w->pid) {
			(void)close(w->ready_fd);
			w->pid = 0;
			return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
		}
		(void)usleep(10000);
	}
	(void)kill(w->pid, SIGKILL);
	(void)waitpid(w->pid, &status, 0);
	(void)close(w->ready_fd);
	w->pid = 0;
	return -1;
}

/* ------------------------------------------------------------- the checks */

static fzn_file_catalog_scan_result_t res;

/* STOPPED ONCE SO MANY PATHS are in, sec 2133. */
static int stop_at(void *ctx, const fzn_file_catalog_scan_progress_t *p)
{
	return p->entries >= *(const uint64_t *)ctx;
}

static fzn_file_catalog_err_t scan(fzn_file_catalog_store_t *s, const char *root_rel, int walk)
{
	return (walk ? fzn_file_catalog_scan_walk : fzn_file_catalog_scan)(s, at(root_rel), 0, NULL, NULL, &res);
}

/* THE BYTES THIS PROCESS HAS READ, as the kernel counts them (rchar): a
 * witness of how often a scan read the last version that is not the scan's
 * own count (sec 2103). 0 where /proc does not say. */
static uint64_t bytes_read(void)
{
	char line[128];
	unsigned long long n = 0;
	FILE *f = fopen("/proc/self/io", "r");

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f))
		if (sscanf(line, "rchar: %llu", &n) == 1)
			break;
	(void)fclose(f);
	return (uint64_t)n;
}

/* TWO VERSIONS THE SAME in everything a version is made for, link groups
 * included, path by path: 1, or 0 naming the first that is not. */
static int same_state(fzn_file_catalog_store_t *a, uint64_t na, fzn_file_catalog_store_t *b, uint64_t nb)
{
	fzn_file_catalog_reader_t ra, rb;
	fzn_file_catalog_entry_t *ea, *eb;
	int ok = 1, x, y;

	if (fzn_file_catalog_reader_open(a, na, &ra) != FZN_FILE_CATALOG_OK)
		return 0;
	if (fzn_file_catalog_reader_open(b, nb, &rb) != FZN_FILE_CATALOG_OK) {
		fzn_file_catalog_reader_close(&ra);
		return 0;
	}
	for (;;) {
		x = fzn_file_catalog_reader_next(&ra, &ea);
		y = fzn_file_catalog_reader_next(&rb, &eb);
		if (x != 1 || y != 1) {
			if (x != y) {
				fprintf(stderr, "  one version ends before the other (%d, %d)%s%s\n", x, y,
				        x == 1 ? " at " : "", x == 1 ? ea->path : (y == 1 ? eb->path : ""));
				ok = 0;
			}
			break;
		}
		if (strcmp(ea->path, eb->path) != 0 || ea->step != eb->step
		    || (fzn_file_catalog_differs(ea, eb) & FZN_FILE_CATALOG_DIFF_STATE)) {
			fprintf(stderr, "  \"%s\" (step %d) against \"%s\" (step %d): 0x%x\n", ea->path, ea->step, eb->path,
			        eb->step, fzn_file_catalog_differs(ea, eb));
			ok = 0;
			break;
		}
	}
	fzn_file_catalog_reader_close(&ra);
	fzn_file_catalog_reader_close(&rb);
	return ok;
}

/* THE PROOF, after a scan by the journal made version `n`: a walk now finds
 * nothing to write, and a walk into a fresh store makes the same version. */
static void walk_agrees_of(fzn_file_catalog_store_t *s, const char *root, uint64_t n, const char *fresh,
                           const char *what)
{
	fzn_file_catalog_store_t f;
	fzn_file_catalog_err_t err;
	char msg[256];

	err = scan(s, root, 1);
	(void)snprintf(msg, sizeof(msg), "%s: a walk after the journal's scan found something to write", what);
	CHECK((err == FZN_FILE_CATALOG_OK || err == FZN_FILE_CATALOG_ERR_INCOMPLETE) && res.number == 0 && res.changed == 0,
	      msg);
	if (res.number)
		fprintf(stderr, "  the walk wrote version %llu, %llu changed\n", (unsigned long long)res.number,
		        (unsigned long long)res.changed);
	(void)snprintf(msg, sizeof(msg), "%s: a walk into a store of its own made another version", what);
	if (!open_store(&f, fresh)) {
		CHECK(0, "a fresh store did not open");
		return;
	}
	err = fzn_file_catalog_scan_walk(&f, at(root), 0, NULL, NULL, &res);
	CHECK((err == FZN_FILE_CATALOG_OK || err == FZN_FILE_CATALOG_ERR_INCOMPLETE) && res.number == 1
	              && same_state(s, n, &f, 1),
	      msg);
	fzn_file_catalog_store_close(&f);
}

static void walk_agrees(fzn_file_catalog_store_t *s, uint64_t n, const char *fresh, const char *what)
{
	walk_agrees_of(s, "t", n, fresh, what);
}

static void make_tree(void)
{
	char name[64];

	(void)mkdir(at("t"), 0755);
	(void)mkdir(at("t/a"), 0755);
	(void)mkdir(at("t/a/deep"), 0755);
	(void)mkdir(at("t/b"), 0755);
	(void)mkdir(at("t/gone"), 0755);
	(void)mkdir(at("t/moving"), 0755);
	(void)mkdir(at("t/locked"), 0755);
	(void)mkdir(at("t/c"), 0755);
	(void)mkdir(at("t/c/empty-target"), 0755);
	for (int i = 0; i < 200; i++) {
		(void)snprintf(name, sizeof(name), "t/a/f%03d", i);
		put(name, "some bytes\n");
	}
	put("t/a/deep/file", "deep\n");
	put("t/b/plain", "plain\n");
	put("t/b/mode", "mode\n");
	put("t/b/times", "times\n");
	put("t/b/attr", "attr\n");
	put("t/b/flag", "flag\n");
	put("t/b/content", "content\n");
	put("t/b/rename-me", "renamed\n");
	put("t/gone/one", "1\n");
	put("t/gone/two", "2\n");
	put("t/moving/inside", "inside\n");
	put("t/locked/hidden", "hidden\n");
	/* HARD LINKS: a pair across directories, and one name alone so far. */
	put("t/a/pair", "pair\n");
	(void)link(at("t/a/pair"), at("t/b/pair-too"));
	put("t/a/single", "single\n");
	put("t/b/triple", "triple\n");
	(void)link(at("t/b/triple"), at("t/a/triple-2"));
	(void)link(at("t/b/triple"), at("t/a/deep/triple-3"));
	(void)symlink("../a/f000", at("t/b/link"));
	have_xattr = setxattr(at("t/b/plain"), "user.fuzznet", "x", 1, 0) == 0;
	if (!have_xattr)
		skip("no user.* extended attributes here: their change is not made");
	have_flags = set_flag("t/b/plain", FS_NODUMP_FL, 1);
	if (!have_flags)
		skip("no settable inode flags here: a flag changed alone is not made");
}

/* EVERY KIND OF CHANGE a scan by the journal must find. */
static void change_tree(void)
{
	struct timespec t[2] = { { 1600000000, 5 }, { 1700000000, 7 } };

	put("t/new", "new\n");                          /* a file made */
	(void)mkdir(at("t/a/newdir"), 0750);            /* a directory made, and filled */
	put("t/a/newdir/one", "one\n");
	(void)mkdir(at("t/a/newdir/two"), 0700);
	put("t/a/newdir/two/three", "three\n");
	(void)rename(at("t/b/rename-me"), at("t/a/renamed"));   /* a file moved */
	(void)rename(at("t/moving"), at("t/a/moved"));          /* a directory moved */
	put("t/a/moved/later", "written after the move\n");     /* in it, after */
	(void)unlink(at("t/a/f003"));                            /* removed */
	(void)unlink(at("t/gone/one"));
	(void)unlink(at("t/gone/two"));
	(void)rmdir(at("t/gone"));
	(void)chmod(at("t/b/mode"), 0600);                      /* an attribute alone */
	(void)utimensat(AT_FDCWD, at("t/b/times"), t, 0);
	if (have_xattr)
		(void)setxattr(at("t/b/attr"), "user.added", "yes", 3, 0);
	if (have_flags)
		(void)set_flag("t/b/flag", FS_NODUMP_FL, 1);    /* told by no event */
	append("t/b/content", "more\n");                        /* bytes */
	(void)link(at("t/a/single"), at("t/b/single-too"));     /* a name added to an inode */
	(void)unlink(at("t/b/pair-too"));                       /* a name taken from one */
	append("t/a/triple-2", "through another name\n");       /* bytes under another name */
	(void)chmod(at("t/locked"), 0300);                      /* names no longer readable */
	(void)unlink(at("t/b/link"));                           /* a symlink made a directory */
	(void)mkdir(at("t/b/link"), 0755);
	put("t/b/link/in", "in\n");
	/* A NAME MADE in a directory nothing else changed in: its times move. */
	put("t/c/added", "added\n");
	/* A DIRECTORY MOVED OVER AN EMPTY ONE of the same mode and owner: the
	 * path was a directory before and is one now, and what is in it is
	 * new. */
	(void)mkdir(at("t/full"), 0755);
	put("t/full/inner", "inner\n");
	(void)rename(at("t/full"), at("t/c/empty-target"));
}

static void test_journal(void)
{
	fzn_file_catalog_store_t s;
	watcher_t w;
	struct stat st;
	char said;
	uint64_t entries, n;
	int rc;

	make_tree();
	if (!open_store(&s, "s")) {
		CHECK(0, "the store did not open");
		return;
	}
	CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 1
	              && res.walk_why == FZN_FILE_CATALOG_WALK_NO_VERSION,
	      "the first scan was not a walk for want of a version");
	CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 0
	              && res.walk_why == FZN_FILE_CATALOG_WALK_NO_WATCHER,
	      "a scan with no watcher did not walk, saying so");
	entries = res.entries;
	if (!start_watcher(&w, "s", "t", 0, 0, &said)) {
		CHECK(0, "the watcher did not say it was ready");
		(void)stop_watcher(&w, SIGTERM);
		fzn_file_catalog_store_close(&s);
		return;
	}
	CHECK(said == 'r', "the watcher said some directory is not watched");
	CHECK(stat(at("s/journal"), &st) == 0 && (st.st_mode & 0777) == 0600, "the journal is not 0600");
	CHECK(stat(at("s/watch.sock"), &st) == 0 && (st.st_mode & 0077) == 0, "the watcher's socket others may reach");
	CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 0
	              && res.walk_why == FZN_FILE_CATALOG_WALK_NO_CUT,
	      "the first scan the watcher heard for did not walk, as no cut was left");
	/* THE WALK OPENED EVERY FILE, and an open is a mark: the next scan stats
	 * them, and reads none. */
	CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 0
	              && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED && res.bytes_read == 0,
	      "a scan by the journal after a walk read bytes or did not use the journal");
	CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 0
	              && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED && res.visited <= 2u,
	      "a scan by the journal of an unchanged tree stat()ed more than nothing");
	CHECK(res.reads == 1, "a scan by the journal of an unchanged tree read the last version more than once");
	printf("  unchanged: %llu entries, a scan by the journal stat()ed %llu\n", (unsigned long long)entries,
	       (unsigned long long)res.visited);
	/* A FILE READ, and nothing else: no version. BY ANOTHER PROGRAM: by fanotify
	 * this one's opens are its scan's until the watcher has seen that end. */
	{
		pid_t reader = fork();

		if (reader == 0) {
			char buf[64];
			int fd = open(at("t/a/f001"), O_RDONLY);

			_exit(fd < 0 || read(fd, buf, sizeof(buf)) < 0);
		}
		if (reader > 0) {
			int status = 0;

			CHECK(waitpid(reader, &status, 0) == reader && status == 0, "t/a/f001 could not be read");
		}
	}
	CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 0
	              && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED && res.visited >= 1u,
	      "a file read made a version, or its open was not stat()ed");
	change_tree();
	/* STOPPED AMONG THE PATHS IT COPIES, sec 2133: no version, and no cut,
	 * so the scan after it reads every mark this one had. */
	{
		uint64_t at_most = 40u;

		CHECK(fzn_file_catalog_scan_stepped(&s, at("t"), 0, 0, NULL, stop_at, &at_most, &res)
		                      == FZN_FILE_CATALOG_ERR_STOPPED
		              && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED && res.entries == 40u && res.number == 0
		              && s.latest == 1,
		      "a scan by the journal stopped did not stop at its path, or kept a version");
	}
	rc = scan(&s, "t", 0);
	n = res.number;
	CHECK((rc == FZN_FILE_CATALOG_OK || rc == FZN_FILE_CATALOG_ERR_INCOMPLETE) && n == 2
	              && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED,
	      "the changes did not make a version by the journal");
	printf("  changed: %llu entries, a scan by the journal stat()ed %llu of them (%llu marks), %llu changed\n",
	       (unsigned long long)res.entries, (unsigned long long)res.visited, (unsigned long long)res.marks,
	       (unsigned long long)res.changed);
	CHECK(res.visited * 2u < res.entries, "the scan by the journal stat()ed half the tree or more");
	/* A NAME TAKEN FROM AN INODE whose other name the walk meets first
	 * (t/b/pair-too, t/a/pair): that name was copied before the touch, so
	 * the version is written again, the last one read twice (sec 2103).
	 * fanotify marks the name left too, and once is then enough. */
	printf("  changed: the last version read %u time(s)\n", (unsigned)res.reads);
	CHECK(res.reads == 2 || (hearing == FZN_FILE_CATALOG_HEAR_FANOTIFY && res.reads == 1),
	      "a name taken from an inode whose other name came first did not write the version again");
	walk_agrees(&s, n, "fresh1", "the changes");
	/* AND BACK: a directory readable again, the flag taken off, the linked
	 * name gone. */
	(void)chmod(at("t/locked"), 0755);
	if (have_flags)
		(void)set_flag("t/b/flag", FS_NODUMP_FL, 0);
	(void)unlink(at("t/b/single-too"));
	rc = scan(&s, "t", 0);
	n = res.number;
	CHECK(rc == FZN_FILE_CATALOG_OK && n == 3 && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED,
	      "the changes back did not make a version by the journal");
	walk_agrees(&s, n, "fresh2", "the changes back");
	/* THE KERNEL'S QUEUE OVERFLOWED while the watcher was stopped: the next
	 * scan walks, and the one after reads the journal again. */
	{
		char name[64];
		int k = 0;

		/* THE DIRECTORY WATCHED FIRST: a scan's ask has the watcher read
		 * its making, and so watch it, before it stops. */
		(void)mkdir(at("t/flood"), 0755);
		CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 4, "the flood's directory made no version");
		(void)kill(w.pid, SIGSTOP);
		/* More events than the kernel queues: inotify tells four a file,
		 * fanotify may merge three of them into one. */
		int flood = hearing == FZN_FILE_CATALOG_HEAR_FANOTIFY ? 18500 : 9000;

		for (int i = 0; i < flood; i++) {
			(void)snprintf(name, sizeof(name), "t/flood/f%05d", i);
			put(name, "x");
			k++;
		}
		(void)kill(w.pid, SIGCONT);
		rc = scan(&s, "t", 0);
		CHECK(rc == FZN_FILE_CATALOG_OK && res.number == 5 && res.walk_why == FZN_FILE_CATALOG_WALK_LOST
		              && res.lost == FZN_FILE_CATALOG_LOST_OVERFLOW,
		      "a queue overflowed did not make the scan walk, saying why");
		printf("  %d files made with the watcher stopped: %s\n", k,
		       fzn_file_catalog_walk_why_str(res.walk_why, res.lost));
		(void)unlink(at("t/flood/f00001"));
		rc = scan(&s, "t", 0);
		CHECK(rc == FZN_FILE_CATALOG_OK && res.number == 6 && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED,
		      "the scan after a walk for an overflow did not read the journal again");
		/* MORE THAN A THOUSAND changed of a tree of nine: read by the
		 * journal, the bound half the tree as the last version counts it
		 * -- which its reader knows only at its end. */
		for (int i = 100; i < 1300; i++) {
			(void)snprintf(name, sizeof(name), "t/flood/f%05d", i);
			append(name, "y");
		}
		{
			uint64_t last = 0, before = bytes_read(), after;

			(void)fzn_file_catalog_version_size(&s, s.latest, NULL, &last, NULL);
			rc = scan(&s, "t", 0);
			after = bytes_read();
			CHECK(rc == FZN_FILE_CATALOG_OK && res.number == 7 && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED,
			      "1200 files changed of 9000 were not read by the journal");
			/* READ ONCE (sec 2103): by its own count, and by the kernel's
			 * count of the bytes read -- the last version's, the journal's
			 * and 1200 files of a few bytes. */
			printf("  1200 changed: the last version %llu bytes, read %u time(s); %llu bytes read by the scan\n",
			       (unsigned long long)last, (unsigned)res.reads, (unsigned long long)(after - before));
			CHECK(res.reads == 1, "a scan by the journal read the last version more than once");
			CHECK(!before || (after - before < last + last / 2u && after - before >= last),
			      "the bytes a scan by the journal read are not the last version's once");
		}
		walk_agrees(&s, res.number, "fresh3", "after the overflow");
	}
	/* A PATH THAT MOVES AGAIN WHILE A SCAN RUNS, after the scan's ask and
	 * before its cut, is marked again for the next: the watcher's memory of
	 * what it marked begins again at each ask. */
	{
		fzn_file_catalog_journal_t j1, j2;
		fzn_file_catalog_mark_t *marks = NULL;
		size_t n_marks = 0;
		int why = 0, lost = 0, found = 0;

		append("t/b/plain", "before the ask\n");
		if (fzn_file_catalog_journal_ask(&s, &j1, &why)) {
			append("t/b/plain", "between the ask and the cut\n");
			CHECK(fzn_file_catalog_journal_cut(&s, &j1), "a cut was not left");
			if (fzn_file_catalog_journal_ask(&s, &j2, &why)) {
				if (fzn_file_catalog_journal_marks(&s, &j2, &marks, &n_marks, &why, &lost))
					for (size_t i = 0; i < n_marks; i++)
						if (strcmp(marks[i].path, "b/plain") == 0)
							found = 1;
				fzn_file_catalog_marks_free(marks, n_marks);
				fzn_file_catalog_journal_close(&j2);
			}
			fzn_file_catalog_journal_close(&j1);
		}
		CHECK(found, "a path written between a scan's ask and its cut was not marked for the next scan");
		CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED
		              && res.number == 8,
		      "the path written during a scan did not make the next version");
	}
	/* REFUSED: a second watcher of the store, a watcher of another root. */
	{
		watcher_t two;
		char c;

		CHECK(!start_watcher(&two, "s", "t", 0, 0, &c) && stop_watcher(&two, 0) == 5,
		      "a second watcher of one store was not refused BUSY");
	}
	/* STOPPED CLEANLY: the journal and the socket gone, the next scan walks. */
	CHECK(stop_watcher(&w, SIGTERM) == 0, "the watcher did not stop cleanly on SIGTERM");
	CHECK(stat(at("s/journal"), &st) != 0 && stat(at("s/watch.sock"), &st) != 0,
	      "the watcher left its journal or socket behind");
	put("t/after-stop", "after\n");
	CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.number == 9
	              && res.walk_why == FZN_FILE_CATALOG_WALK_NO_WATCHER,
	      "a scan after the watcher stopped did not walk");
	{
		watcher_t other;
		char c;

		(void)mkdir(at("elsewhere"), 0755);
		CHECK(!start_watcher(&other, "s", "elsewhere", 0, 0, &c) && stop_watcher(&other, 0) == 6,
		      "a watcher of another root than the store keeps was not refused");
	}
	/* THE JOURNAL PAST ITS BOUND: a loss, and a walk. */
	if (start_watcher(&w, "s", "t", 300, 0, &said)) {
		CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.walk_why == FZN_FILE_CATALOG_WALK_NO_CUT,
		      "a new watcher's first scan did not walk");
		for (int i = 0; i < 20; i++) {
			char name[64];

			(void)snprintf(name, sizeof(name), "t/a/bound%02d", i);
			put(name, "b");
		}
		CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && res.walk_why == FZN_FILE_CATALOG_WALK_LOST
		              && res.lost == FZN_FILE_CATALOG_LOST_FULL,
		      "a journal past its bound did not make the scan walk");
		CHECK(stop_watcher(&w, SIGTERM) == 0, "the bounded watcher did not stop cleanly");
	} else {
		CHECK(0, "the bounded watcher did not start");
		(void)stop_watcher(&w, SIGTERM);
	}
	/* A DIRECTORY NOT WATCHED (inotify's bound): every scan walks. */
	if (hearing == FZN_FILE_CATALOG_HEAR_INOTIFY) {
		if (start_watcher(&w, "s", "t", 0, 2, &said)) {
			CHECK(said == 'u', "a watcher past its bound of watches did not say so");
			CHECK(scan(&s, "t", 0) == FZN_FILE_CATALOG_OK && scan(&s, "t", 0) == FZN_FILE_CATALOG_OK
			              && res.walk_why == FZN_FILE_CATALOG_WALK_INCOMPLETE,
			      "a scan with a directory not watched did not walk");
			CHECK(stop_watcher(&w, SIGTERM) == 0, "the watcher of two directories did not stop cleanly");
		} else {
			CHECK(0, "the watcher of two directories did not start");
			(void)stop_watcher(&w, SIGTERM);
		}
	}
	fzn_file_catalog_store_close(&s);
}

/* THE STORE IN THE TREE, sec 2133: its own writes are heard and marked, and
 * a scan by the journal reads none of them into the version, as a walk. */
static void test_own_store(void)
{
	fzn_file_catalog_store_t s;
	watcher_t w;
	char said;

	CHECK(mkdir(at("home"), 0755) == 0, "fixture: a tree to keep its own store");
	put("home/a", "one");
	if (!open_store(&s, "home/vault")) {
		CHECK(0, "the store in its tree did not open");
		return;
	}
	if (!start_watcher(&w, "home/vault", "home", 0, 0, &said)) {
		CHECK(0, "the watcher of a tree holding its store did not start");
		(void)stop_watcher(&w, SIGTERM);
		fzn_file_catalog_store_close(&s);
		return;
	}
	CHECK(scan(&s, "home", 0) == FZN_FILE_CATALOG_OK && res.number == 1 && res.entries == 2u,
	      "a store in the tree it keeps was put in its version");
	CHECK(scan(&s, "home", 0) == FZN_FILE_CATALOG_OK && res.number == 0
	              && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED && res.changed == 0,
	      "the store's own writes, marked, made a version");
	put("home/b", "two");
	CHECK(scan(&s, "home", 0) == FZN_FILE_CATALOG_OK && res.number == 2
	              && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED && res.entries == 3u,
	      "a scan by the journal read the store into its version, or missed a file beside it");
	CHECK(stop_watcher(&w, SIGTERM) == 0, "the watcher did not stop cleanly");
	fzn_file_catalog_store_close(&s);
}

/* A STORE KEPT BY A VERSION FROM BEFORE sec 2133, its watcher running on over
 * the change: all of it is gone from the next, its folder being marked.
 * The store is put where a directory the version has stands, piece by piece
 * so that the directory is the same one, behind a link both are reached by. */
static void test_own_store_before(void)
{
	fzn_file_catalog_store_t s;
	watcher_t w;
	char said, from[600], to[600];
	struct dirent *d;
	DIR *dir;

	CHECK(mkdir(at("old"), 0755) == 0 && mkdir(at("old/vault"), 0700) == 0 && mkdir(at("aside"), 0755) == 0
	              && mkdir(at("aside/vault"), 0700) == 0,
	      "fixture: a tree and a store beside it");
	put("old/a", "one");
	put("old/vault/x", "of the store's");
	(void)snprintf(from, sizeof(from), "%s", at("oldlink"));
	CHECK(symlink("aside", from) == 0, "fixture: the store's link");
	if (!open_store(&s, "oldlink/vault") || !start_watcher(&w, "oldlink/vault", "old", 0, 0, &said)) {
		CHECK(0, "the store or its watcher did not start");
		return;
	}
	CHECK(scan(&s, "old", 0) == FZN_FILE_CATALOG_OK && res.number == 1 && res.entries == 4u,
	      "a directory of the tree was taken for its store");
	fzn_file_catalog_store_close(&s);
	CHECK((dir = opendir(at("aside/vault"))) != NULL, "fixture: the store read");
	while (dir && (d = readdir(dir)))
		if (strcmp(d->d_name, ".") != 0 && strcmp(d->d_name, "..") != 0) {
			char rel[300];

			(void)snprintf(rel, sizeof(rel), "aside/vault/%s", d->d_name);
			(void)snprintf(from, sizeof(from), "%s", at(rel));
			(void)snprintf(rel, sizeof(rel), "old/vault/%s", d->d_name);
			(void)snprintf(to, sizeof(to), "%s", at(rel));
			CHECK(rename(from, to) == 0, "fixture: the store moved");
		}
	if (dir)
		(void)closedir(dir);
	(void)snprintf(from, sizeof(from), "%s", at("oldlink"));
	CHECK(unlink(from) == 0 && symlink("old", from) == 0, "fixture: the link moved");
	if (open_store(&s, "oldlink/vault")) {
		CHECK(scan(&s, "old", 0) == FZN_FILE_CATALOG_OK && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED
		              && res.number == 2 && res.entries == 2u,
		      "a store an earlier version kept is in the next one still");
		fzn_file_catalog_store_close(&s);
	} else {
		CHECK(0, "the store moved did not open");
	}
	(void)stop_watcher(&w, SIGTERM);
}

/* THE LAST VERSION DAMAGED under a scan by the journal: it copies what it
 * has not read from that version, so what the version would not give it
 * cannot be copied, and the scan walks (sec 2103), as the first pass of
 * sec 2072 made it. */
static void test_damaged(void)
{
	fzn_file_catalog_store_t s;
	watcher_t w;
	char name[64], path[512], said;
	struct stat st;
	int fd;

	(void)mkdir(at("dm"), 0755);
	for (int i = 0; i < 300; i++) {
		(void)snprintf(name, sizeof(name), "dm/f%03d", i);
		put(name, "d\n");
	}
	if (!open_store(&s, "dms")) {
		CHECK(0, "the damaged tree's store did not open");
		return;
	}
	CHECK(scan(&s, "dm", 0) == FZN_FILE_CATALOG_OK && res.number == 1, "the damaged tree's first scan made no version");
	if (!start_watcher(&w, "dms", "dm", 0, 0, &said)) {
		CHECK(0, "the damaged tree's watcher did not say it was ready");
		(void)stop_watcher(&w, SIGTERM);
		fzn_file_catalog_store_close(&s);
		return;
	}
	(void)scan(&s, "dm", 0); /* the cut */
	CHECK(scan(&s, "dm", 0) == FZN_FILE_CATALOG_OK && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED,
	      "the damaged tree's scan after its cut did not read the journal");
	append("dm/f150", "more\n");
	/* ONE BYTE of the version's middle changed: its chain no longer meets
	 * its end. */
	if (!fzn_file_catalog_version_path(&s, path, sizeof(path), 1) || chmod(path, 0600) != 0
	    || stat(path, &st) != 0 || (fd = open(path, O_RDWR)) < 0) {
		CHECK(0, "the damaged tree's version could not be opened to damage it");
	} else {
		uint8_t b = 0;

		if (pread(fd, &b, 1, st.st_size / 2) == 1) {
			b ^= 0x01u;
			if (pwrite(fd, &b, 1, st.st_size / 2) != 1)
				fprintf(stderr, "  could not damage the version\n");
		}
		(void)close(fd);
		(void)chmod(path, 0400);
		(void)scan(&s, "dm", 0);
		CHECK(res.walk_why == FZN_FILE_CATALOG_WALK_DAMAGED,
		      "a scan by the journal over a damaged last version did not walk, saying so");
		printf("  the last version damaged: %s, %llu entries\n", fzn_file_catalog_walk_why_str(res.walk_why, 0),
		       (unsigned long long)res.entries);
	}
	CHECK(stop_watcher(&w, SIGTERM) == 0, "the damaged tree's watcher did not stop cleanly");
	fzn_file_catalog_store_close(&s);
}

/* DIRECTORIES MADE IN DIRECTORIES JUST MADE, as an unpacking or a copy of
 * a tree makes them, beside a running watcher. Where one is made between
 * its parent's watch and the reading of the parent, it is found twice: by
 * that reading and by the making the parent's watch tells of. Either way it
 * is watched, so nothing is lost and the journal stays whole -- the first
 * build counted the second finding as a directory not watched, and every
 * scan after walked. Each made directory holds a file made before anything
 * could watch it: the walk's agreement says the journal's scan found them
 * all. Whether the two findings meet is timing; with 400 of them they met
 * in 10 runs of 10 at a load of 70 to 80 (sec 2098). */
static void test_nested(void)
{
	fzn_file_catalog_store_t s;
	watcher_t w;
	char name[64], said;
	int rc;

	(void)mkdir(at("n"), 0755);
	for (int i = 0; i < 3000; i++) {
		(void)snprintf(name, sizeof(name), "n/f%04d", i);
		put(name, "n\n");
	}
	if (!open_store(&s, "ns")) {
		CHECK(0, "the nested tree's store did not open");
		return;
	}
	CHECK(scan(&s, "n", 0) == FZN_FILE_CATALOG_OK && res.number == 1, "the nested tree's first scan made no version");
	if (!start_watcher(&w, "ns", "n", 0, 0, &said)) {
		CHECK(0, "the nested tree's watcher did not say it was ready");
		(void)stop_watcher(&w, SIGTERM);
		fzn_file_catalog_store_close(&s);
		return;
	}
	CHECK(scan(&s, "n", 0) == FZN_FILE_CATALOG_OK && res.walk_why == FZN_FILE_CATALOG_WALK_NO_CUT,
	      "the nested tree's first scan with a watcher did not walk for want of a cut");
	for (int i = 0; i < 400; i++) {
		(void)snprintf(name, sizeof(name), "n/d%03d", i);
		(void)mkdir(at(name), 0755);
		(void)snprintf(name, sizeof(name), "n/d%03d/e", i);
		(void)mkdir(at(name), 0755);
		(void)snprintf(name, sizeof(name), "n/d%03d/e/f", i);
		put(name, "inner\n");
	}
	rc = scan(&s, "n", 0);
	CHECK(rc == FZN_FILE_CATALOG_OK && res.number == 2 && res.walk_why == FZN_FILE_CATALOG_WALK_JOURNALED,
	      "directories made in directories just made left the journal saying some directory is not watched");
	printf("  400 directories made in directories just made: %s\n",
	       fzn_file_catalog_walk_why_str(res.walk_why, res.lost));
	walk_agrees_of(&s, "n", res.number, "nfresh", "the nested directories");
	CHECK(stop_watcher(&w, SIGTERM) == 0, "the nested tree's watcher did not stop cleanly");
	fzn_file_catalog_store_close(&s);
}

/* --------------------------------------------------------- remove it all */

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	if (flag == FTW_DP || flag == FTW_D) {
		(void)chmod(path, 0700);
		return rmdir(path) == 0 ? 0 : (fprintf(stderr, "  left %s: %s\n", path, strerror(errno)), 1);
	}
	return unlink(path) == 0 ? 0 : (fprintf(stderr, "  left %s: %s\n", path, strerror(errno)), 1);
}

static int open_up(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	if (flag == FTW_D || flag == FTW_DNR)
		(void)chmod(path, 0700);
	return 0;
}

static int remove_scratch(void)
{
	struct stat st;

	if (!strstr(base, "/fzn-journal-") || strlen(base) < 20u)
		return 0;
	(void)nftw(base, open_up, 32, FTW_PHYS);
	(void)nftw(base, rm_one, 32, FTW_PHYS | FTW_DEPTH);
	return lstat(base, &st) != 0;
}

int main(int argc, char **argv)
{
	const char *tmp = getenv("TMPDIR");

	if (argc > 1 && strcmp(argv[1], "--fanotify") == 0)
		hearing = FZN_FILE_CATALOG_HEAR_FANOTIFY;
	(void)snprintf(base, sizeof(base), "%s/fzn-journal-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	if (!mkdtemp(base)) {
		fprintf(stderr, "catalog_journal_test: no scratch directory\n");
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
	printf("  hearing by %s\n", hearing == FZN_FILE_CATALOG_HEAR_FANOTIFY ? "fanotify" : "inotify");
	test_journal();
	test_nested();
	test_damaged();
	test_own_store();
	test_own_store_before();
#ifdef FZN_FLOG_ON
	CHECK(seen.journal_info >= 1, "the journal was not logged at info under file_catalog/journal");
	CHECK(seen.journal_debug >= 1, "a cut was not logged at debug under file_catalog/journal");
	CHECK(seen.scan_info >= 1, "a scan was not logged at info under file_catalog/scan");
#endif
	CHECK(remove_scratch(), "the scratch directory was not removed whole");
	printf("catalog_journal_test: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
