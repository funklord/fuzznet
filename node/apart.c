/* See apart.h. */
#define _POSIX_C_SOURCE 200809L

#include "apart.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PATH_ROOM 4096u
#define CARRY_MAX (1u << 20)

static const char *const WORDS[] = { "", "leaving", "arriving", "apart", "returning", "restoring", "ending" };

static int no(const char **why, const char *what)
{
	if (why)
		*why = what;
	return 0;
}

static int named(char *out, size_t cap, const char *dir, const char *name)
{
	const int n = snprintf(out, cap, "%s/%s", dir, name);

	return n > 0 && (size_t)n < cap;
}

static int synced(const char *dir)
{
	const int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	int ok;

	if (fd < 0)
		return 0;
	ok = fsync(fd) == 0;
	(void)close(fd);
	return ok;
}

/* `len` BYTES AS THE FILE `name`, whole or not at all, and on the disk. */
static int written(const char *dir, const char *name, const char *bytes, size_t len)
{
	char path[PATH_ROOM], fresh[PATH_ROOM];
	size_t at = 0;
	int fd, ok = 1;

	if (!named(path, sizeof(path), dir, name) || (size_t)snprintf(fresh, sizeof(fresh), "%s.new", path) >= sizeof(fresh))
		return 0;
	fd = open(fresh, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return 0;
	while (ok && at < len) {
		const ssize_t w = write(fd, bytes + at, len - at);

		if (w > 0)
			at += (size_t)w;
		else if (w == 0 || errno != EINTR)
			ok = 0;
	}
	ok = fsync(fd) == 0 && ok;
	ok = close(fd) == 0 && ok;
	if (!ok || rename(fresh, path) != 0) {
		(void)unlink(fresh);
		return 0;
	}
	return synced(dir);
}

static int marked(const char *core, fzn_apart_t state)
{
	char line[32];
	const int n = snprintf(line, sizeof(line), "%s\n", WORDS[state]);

	return written(core, FZN_APART_MARK, line, (size_t)n);
}

int fzn_apart_state(const char *core)
{
	char path[PATH_ROOM], line[32] = "";
	FILE *f;
	size_t i;

	if (!core || !named(path, sizeof(path), core, FZN_APART_MARK))
		return FZN_APART_NONE;
	if (!(f = fopen(path, "r")))
		return errno == ENOENT ? (int)FZN_APART_NONE : -1;
	if (!fgets(line, sizeof(line), f))
		line[0] = '\0';
	(void)fclose(f);
	line[strcspn(line, "\n")] = '\0';
	for (i = 1; i < sizeof(WORDS) / sizeof(WORDS[0]); i++)
		if (strcmp(line, WORDS[i]) == 0)
			return (int)i;
	return -1;
}

/* A DIRECTORY TREE of plain files gone, its files emptied first, until `*files`
 * is `most`: 1 gone, 0 for more to do, -1 for one that would not go. One not
 * there is gone already. No link is followed. */
static int removed(const char *dir, size_t most, size_t *files, unsigned depth)
{
	char path[PATH_ROOM];
	struct dirent *e;
	struct stat st;
	DIR *d;
	int ok = 1, some;

	if (depth > 16u)
		return -1;
	if (lstat(dir, &st) != 0)
		return errno == ENOENT ? 1 : -1;
	if (!S_ISDIR(st.st_mode) || !(d = opendir(dir)))
		return -1;
	while (ok != 0 && (e = readdir(d)) != NULL) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (*files >= most) {
			ok = 0;
		} else if (!named(path, sizeof(path), dir, e->d_name) || lstat(path, &st) != 0) {
			ok = -1;
		} else if (S_ISDIR(st.st_mode)) {
			if ((some = removed(path, most, files, depth + 1u)) != 1)
				ok = some;
		} else if ((S_ISREG(st.st_mode) && truncate(path, 0) != 0) || unlink(path) != 0) {
			ok = -1;
		} else {
			(*files)++;
		}
	}
	(void)closedir(d);
	return ok == 1 && rmdir(dir) != 0 ? -1 : ok;
}

/* WHAT STAYS WHERE IT IS, whichever host's store is in place: what is being
 * done, the two beside it, and the claim this process holds. */
static int stays(const char *name)
{
	return !strcmp(name, ".") || !strcmp(name, "..") || !strcmp(name, FZN_APART_MARK)
	       || !strcmp(name, FZN_APART_MARK ".new") || !strcmp(name, FZN_APART_OLD) || !strcmp(name, FZN_APART_NEW)
	       || !strcmp(name, "claim");
}

/* EVERY FILE AND DIRECTORY of `from` into `to`, made where it is not there. A
 * name there already is another host's and is not written over. A socket stays:
 * it is the process's. Run again, it goes on with what is left. */
static int moved(const char *from, const char *to)
{
	char a[PATH_ROOM], b[PATH_ROOM];
	struct dirent *e;
	struct stat st;
	DIR *d;
	int ok = 1;

	if (mkdir(to, 0700) != 0 && errno != EEXIST)
		return 0;
	if (lstat(to, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;
	if (!(d = opendir(from)))
		return 0;
	while ((e = readdir(d)) != NULL) {
		if (stays(e->d_name))
			continue;
		if (!named(a, sizeof(a), from, e->d_name) || !named(b, sizeof(b), to, e->d_name) || lstat(a, &st) != 0) {
			ok = 0;
			continue;
		}
		if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
			continue;
		if (lstat(b, &st) == 0 || errno != ENOENT || rename(a, b) != 0)
			ok = 0;
	}
	(void)closedir(d);
	return synced(to) && synced(from) && ok;
}

static int under(const char *dir, const char *name, int out)
{
	char beside[PATH_ROOM];

	if (!dir)
		return 1;
	return named(beside, sizeof(beside), dir, name) && (out ? moved(dir, beside) : moved(beside, dir));
}

/* ONE STEP over both directories. */
static int step(const char *core, const char *store, const char *name, int out)
{
	return under(store, name, out) && under(core, name, out);
}

/* `name` GONE from both, as `removed` says it. */
static int dropped(const char *core, const char *store, const char *name, size_t most, size_t *files)
{
	char path[PATH_ROOM];
	int some = 1;

	if (store && (!named(path, sizeof(path), store, name) || (some = removed(path, most, files, 0u)) != 1))
		return store && some != 1 ? some : -1;
	return named(path, sizeof(path), core, name) ? removed(path, most, files, 0u) : -1;
}

static int there(const char *dir, const char *name)
{
	char path[PATH_ROOM];
	struct stat st;

	return named(path, sizeof(path), dir, name) && lstat(path, &st) == 0;
}

int fzn_apart_prepare(const char *core, char *path, size_t cap, const char **why)
{
	size_t files = 0;

	if (!core || !path || !named(path, cap, core, FZN_APART_NEW))
		return no(why, "this host keeps no state directory");
	if (fzn_apart_state(core) != FZN_APART_NONE || there(core, FZN_APART_OLD))
		return no(why, "another host's store is set aside here already");
	if (removed(path, SIZE_MAX, &files, 0u) != 1 || mkdir(path, 0700) != 0)
		return no(why, "no directory for the new host could be made");
	return 1;
}

int fzn_apart_leave(const char *core, const char *store, const char **why)
{
	if (!core || fzn_apart_state(core) != FZN_APART_NONE || there(core, FZN_APART_OLD)
	    || (store && there(store, FZN_APART_OLD)))
		return no(why, "another host's store is set aside here already");
	if (!there(core, FZN_APART_NEW))
		return no(why, "no new host has been made");
	if (!marked(core, FZN_APART_LEAVING))
		return no(why, "the disk would not take it");
	return 1;
}

int fzn_apart_return(const char *core, const char *store, const char **why)
{
	(void)store;
	if (!core || fzn_apart_state(core) != FZN_APART_IS || !there(core, FZN_APART_OLD))
		return no(why, "no host's store is set aside here");
	if (!marked(core, FZN_APART_RETURNING))
		return no(why, "the disk would not take it");
	return 1;
}

int fzn_apart_end(const char *core, const char **why)
{
	if (!core || fzn_apart_state(core) != FZN_APART_IS)
		return no(why, "no host's store is set aside here");
	/* SAID BEFORE THE FIRST FILE GOES: half a store put back would be a host
	 * that lost half of what it had. */
	if (!marked(core, FZN_APART_ENDING))
		return no(why, "the disk would not take it");
	return 1;
}

int fzn_apart_let_go(const char *core, const char *store, size_t most, size_t *files, const char **why)
{
	char path[PATH_ROOM];
	int gone;

	if (!files || !core || fzn_apart_state(core) != FZN_APART_ENDING) {
		(void)no(why, "no host's store is to go here");
		return -1;
	}
	*files = 0;
	gone = dropped(core, store, FZN_APART_OLD, most, files);
	if (gone == 0)
		return 0;
	if (gone < 0) {
		(void)no(why, "a file would not go");
		return -1;
	}
	if (!named(path, sizeof(path), core, FZN_APART_MARK) || unlink(path) != 0 || !synced(core)) {
		(void)no(why, "the disk would not take it");
		return -1;
	}
	return 1;
}

int fzn_apart_pending(const char *core)
{
	const int state = core ? fzn_apart_state(core) : (int)FZN_APART_NONE;

	return state != FZN_APART_NONE && state != FZN_APART_IS && state != FZN_APART_ENDING;
}

int fzn_apart_settle(const char *core, const char *store, const char **why)
{
	char path[PATH_ROOM];
	size_t files = 0;
	int state;

	if (!fzn_apart_pending(core))
		return 0;
	state = fzn_apart_state(core);
	if (state < 0) {
		(void)no(why, "the file `apart` in the state directory says nothing this reads, so nothing was moved");
		return -1;
	}
	(void)no(why, "one host's store would not be put in another's place: start it again");
	/* EACH IN ITS ORDER, the mark moved on once a step is whole. */
	if (state == FZN_APART_LEAVING) {
		if (!step(core, store, FZN_APART_OLD, 1) || !marked(core, FZN_APART_ARRIVING))
			return -1;
		state = FZN_APART_ARRIVING;
	}
	if (state == FZN_APART_ARRIVING) {
		/* THE NEW HOST'S is all core: its store fills as it goes. */
		if (!under(core, FZN_APART_NEW, 0) || !marked(core, FZN_APART_IS))
			return -1;
		if (named(path, sizeof(path), core, FZN_APART_NEW))
			(void)rmdir(path);
		return 1;
	}
	if (state == FZN_APART_RETURNING) {
		if (!step(core, store, FZN_APART_NEW, 1) || !marked(core, FZN_APART_RESTORING))
			return -1;
	}
	if (!step(core, store, FZN_APART_OLD, 0) || !named(path, sizeof(path), core, FZN_APART_MARK)
	    || unlink(path) != 0 || !synced(core))
		return -1;
	/* EMPTY NOW, and the host that was apart goes with nothing of anybody's. */
	if (named(path, sizeof(path), core, FZN_APART_OLD))
		(void)rmdir(path);
	if (store && named(path, sizeof(path), store, FZN_APART_OLD))
		(void)rmdir(path);
	(void)dropped(core, store, FZN_APART_NEW, SIZE_MAX, &files);
	return 1;
}

/* ---- what the new host is told --------------------------------------------- */

/* THE FILE WHOLE, NUL-ended: the caller's to free, NULL for none. */
static char *carried(const char *core, size_t *len)
{
	char path[PATH_ROOM], *bytes;
	struct stat st;
	FILE *f;

	*len = 0;
	if (!core || !named(path, sizeof(path), core, FZN_APART_CARRY) || lstat(path, &st) != 0
	    || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > CARRY_MAX || !(f = fopen(path, "r")))
		return NULL;
	bytes = malloc((size_t)st.st_size + 1u);
	if (bytes) {
		*len = fread(bytes, 1u, (size_t)st.st_size, f);
		bytes[*len] = '\0';
	}
	(void)fclose(f);
	return bytes;
}

size_t fzn_apart_carry_next(const char *core, char *line, size_t cap)
{
	for (;;) {
		size_t len, first, i, lines = 0;
		char *bytes;

		if (!line || !cap || !(bytes = carried(core, &len)))
			return 0;
		first = strcspn(bytes, "\n");
		for (i = 0; i < len; i++)
			lines += bytes[i] == '\n';
		if (first && first < cap && lines) {
			memcpy(line, bytes, first);
			line[first] = '\0';
			free(bytes);
			return lines;
		}
		free(bytes);
		if (!fzn_apart_carry_done(core) || lines < 2u)
			return 0;
	}
}

int fzn_apart_carry_later(const char *core)
{
	size_t len, first;
	char *bytes = carried(core, &len), *turned;
	int ok = 0;

	if (!bytes)
		return 0;
	first = strcspn(bytes, "\n");
	/* WRITTEN WHOLE IN ITS PLACE, as a line struck out is: a stop between
	 * leaves the one order or the other, and every line. */
	if (first + 1u < len && (turned = malloc(len + 1u)) != NULL) {
		size_t rest = len - first - 1u;

		memcpy(turned, bytes + first + 1u, rest);
		if (turned[rest - 1u] != '\n')
			turned[rest++] = '\n';
		memcpy(turned + rest, bytes, first);
		rest += first;
		turned[rest++] = '\n';
		ok = written(core, FZN_APART_CARRY, turned, rest);
		free(turned);
	}
	free(bytes);
	return ok;
}

int fzn_apart_carry_done(const char *core)
{
	char path[PATH_ROOM];
	size_t len, first;
	char *bytes = carried(core, &len);
	int ok;

	if (!bytes)
		return 0;
	first = strcspn(bytes, "\n");
	if (first + 1u < len) {
		ok = written(core, FZN_APART_CARRY, bytes + first + 1u, len - first - 1u);
	} else {
		ok = named(path, sizeof(path), core, FZN_APART_CARRY) && unlink(path) == 0;
		if (named(path, sizeof(path), core, FZN_APART_CARD))
			(void)unlink(path);
	}
	free(bytes);
	return ok;
}
