/* See schema_files.h. */
#define _POSIX_C_SOURCE 200809L

#include "schema_files.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "schema.h"
#include "../local/escape.h"
#include "../state/setting.h"

#define SCHEMA_DIR "schema"
#define PATH_ROOM 4400u
/* MORE THAN ANY PROGRAM DECLARES: fuzznet's own some 120 rows are 30 KB. */
#define FILE_MOST (1024u * 1024u)
#define PROGRAMS_MOST 64u

void fzn_schema_files_program(const char *path, char out[FZN_SCHEMA_PROGRAM_MAX + 1u])
{
	const char *slash = path ? strrchr(path, '/') : NULL, *name = slash ? slash + 1 : path ? path : "";
	size_t i;

	for (i = 0; name[i] && i < FZN_SCHEMA_PROGRAM_MAX; i++)
		out[i] = (name[i] >= 'a' && name[i] <= 'z') || (name[i] >= 'A' && name[i] <= 'Z') || (name[i] >= '0' && name[i] <= '9')
		                         || name[i] == '_' || name[i] == '-' || (name[i] == '.' && i)
		                 ? name[i]
		                 : '-';
	if (!i)
		out[i++] = '-';
	out[i] = '\0';
}

int fzn_schema_files_write(const char *core_dir, const char *program, const fzn_schema_entry_t *rows, size_t n)
{
	char dir[PATH_ROOM], path[PATH_ROOM + 64u], fresh[PATH_ROOM + 96u], row[900];
	FILE *f;
	size_t i;
	int fd, ok = 1, k;

	k = snprintf(dir, sizeof(dir), "%s/" SCHEMA_DIR, core_dir);
	if (k < 0 || (size_t)k >= sizeof(dir)) {
		errno = ENAMETOOLONG;
		return 0;
	}
	(void)snprintf(path, sizeof(path), "%s/%s", dir, program);
	(void)snprintf(fresh, sizeof(fresh), "%s/.%s.%ld", dir, program, (long)getpid());
	if (!n)
		return unlink(path) == 0 || errno == ENOENT || errno == ENOTDIR;
	if (mkdir(dir, 0700) != 0 && errno != EEXIST)
		return 0;
	if ((fd = open(fresh, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600)) < 0)
		return 0;
	if (!(f = fdopen(fd, "w"))) {
		(void)close(fd);
		return 0;
	}
	for (i = 0; i < n && ok; i++)
		ok = fzn_node_schema_row(&rows[i], row, sizeof(row)) && fprintf(f, "%s %lu\n", row, (unsigned long)rows[i].every_ms) > 0;
	if (fclose(f) != 0 || !ok || rename(fresh, path) != 0) {
		const int why = errno;

		(void)unlink(fresh);
		errno = why;
		return 0;
	}
	return 1;
}

uint64_t fzn_schema_files_stamp(const char *core_dir)
{
	char dir[PATH_ROOM];
	struct stat st;

	if (!core_dir || snprintf(dir, sizeof(dir), "%s/" SCHEMA_DIR, core_dir) >= (int)sizeof(dir) || stat(dir, &st) != 0)
		return 0;
	return (uint64_t)st.st_mtim.tv_sec * 1000000000u + (uint64_t)st.st_mtim.tv_nsec;
}

/* THE NEXT FIELD of a row, up to its comma, in place. */
static char *field(char **at)
{
	char *f = *at, *comma;

	if (!f)
		return NULL;
	comma = strchr(f, ',');
	if (comma)
		*comma = '\0';
	*at = comma ? comma + 1 : NULL;
	return f;
}

/* `-` FOR EMPTY, else unescaped over itself, which only shrinks. 0 for one that is neither. */
static int text_of(char *f)
{
	uint8_t plain[700];
	size_t n = 0;

	if (!strcmp(f, "-")) {
		f[0] = '\0';
		return 1;
	}
	if (!fzn_unescape((const uint8_t *)f, strlen(f), plain, sizeof(plain) - 1u, &n) || memchr(plain, '\0', n))
		return 0;
	memcpy(f, plain, n);
	f[n] = '\0';
	return 1;
}

static int number(const char *f, uint64_t *out)
{
	uint64_t v = 0;
	size_t i;

	for (i = 0; f[i]; i++) {
		if (f[i] < '0' || f[i] > '9' || v > (UINT64_MAX - 9u) / 10u)
			return 0;
		v = v * 10u + (uint64_t)(f[i] - '0');
	}
	*out = v;
	return i != 0u;
}

int fzn_schema_files_line(char *line, fzn_schema_entry_t *e)
{
	static const struct {
		const char *word;
		unsigned flag;
	} FLAGS[] = { { "restart", FZN_SCHEMA_RESTART },       { "sensitive", FZN_SCHEMA_SENSITIVE },
		      { "advanced", FZN_SCHEMA_ADVANCED },     { "verb", FZN_SCHEMA_VERB },
		      { "safe-lower", FZN_SCHEMA_SAFE_LOWER }, { "safe-higher", FZN_SCHEMA_SAFE_HIGHER },
		      { "advertised", FZN_SCHEMA_ADVERTISED } };
	char *at = line, *space = strrchr(line, ' '), *f[9], *flag, *save = NULL;
	uint64_t every = 0;
	size_t i, k;
	int type;

	memset(e, 0, sizeof(*e));
	if (!space)
		return 0;
	*space = '\0';
	for (i = 0; i < 9u; i++)
		if (!(f[i] = field(&at)))
			return 0;
	/* THE SUMMARY IS LAST, and escaped, so no comma is left over. */
	if (at || !number(space + 1, &every) || every > UINT32_MAX || !number(f[3], &e->min) || !number(f[4], &e->max) || !text_of(f[5])
	    || !text_of(f[6]) || !text_of(f[8]) || !fzn_setting_key_ok((const uint8_t *)f[0], strlen(f[0])))
		return 0;
	for (type = FZN_SCHEMA_FLAG; type <= FZN_SCHEMA_WORDS; type++)
		if (!strcmp(f[1], fzn_schema_type_name((fzn_schema_type_t)type)))
			e->type = (fzn_schema_type_t)type;
	e->scopes = !strcmp(f[2], "estate+host") ? FZN_SCHEMA_ESTATE | FZN_SCHEMA_HOST
	            : !strcmp(f[2], "estate")    ? FZN_SCHEMA_ESTATE
	            : !strcmp(f[2], "host")      ? FZN_SCHEMA_HOST
	                                         : 0u;
	if (!e->type || !e->scopes)
		return 0;
	/* A FLAG NOBODY HERE KNOWS is a newer program's, and left out. */
	for (flag = strtok_r(f[7], "+", &save); flag; flag = strtok_r(NULL, "+", &save))
		for (k = 0; k < sizeof(FLAGS) / sizeof(FLAGS[0]); k++)
			if (!strcmp(flag, FLAGS[k].word))
				e->flags |= FLAGS[k].flag;
	e->key = f[0];
	e->def = f[5];
	e->unit = f[6];
	e->summary = f[8];
	e->every_ms = (uint32_t)every;
	return 1;
}

void fzn_schema_files_free(fzn_schema_files_room_t *room)
{
	free(room->rows);
	free(room->text);
	room->rows = NULL;
	room->text = NULL;
}

/* ONE FILE'S BYTES at the end of `*text`: 1, or 0 with it as it was. */
static int file_in(const char *path, char **text, size_t *len)
{
	struct stat st;
	char *more;
	ssize_t got = 0;
	size_t n = 0;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);

	if (fd < 0)
		return 0;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size > FILE_MOST
	    || !(more = realloc(*text, *len + (size_t)st.st_size + 2u))) {
		(void)close(fd);
		return 0;
	}
	*text = more;
	while (n < (size_t)st.st_size && (got = read(fd, more + *len + n, (size_t)st.st_size - n)) > 0)
		n += (size_t)got;
	(void)close(fd);
	/* A NUL would end the whole early: such a file is none of ours. */
	if (n != (size_t)st.st_size || memchr(more + *len, '\0', n)) {
		more[*len] = '\0';
		return 0;
	}
	more[*len + n] = '\n';
	*len += n + 1u;
	more[*len] = '\0';
	return 1;
}

size_t fzn_schema_files_read(const char *core_dir, const char *program, const fzn_schema_entry_t *own, size_t n_own,
                             const fzn_schema_entry_t **out, fzn_schema_files_room_t *room)
{
	char dir[PATH_ROOM], path[PATH_ROOM + 300u], *text = NULL, *line, *save = NULL;
	struct dirent *e;
	size_t len = 0, lines = 0, n = 0, i, files = 0;
	fzn_schema_entry_t *rows;
	DIR *d;

	fzn_schema_files_free(room);
	*out = own;
	if (!core_dir || snprintf(dir, sizeof(dir), "%s/" SCHEMA_DIR, core_dir) >= (int)sizeof(dir) || !(d = opendir(dir)))
		return n_own;
	while ((e = readdir(d)) != NULL && files < PROGRAMS_MOST) {
		if (e->d_name[0] == '.' || !strcmp(e->d_name, program))
			continue;
		(void)snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
		files += (size_t)file_in(path, &text, &len);
	}
	(void)closedir(d);
	for (i = 0; i < len; i++)
		lines += text[i] == '\n';
	if (!lines || !(rows = calloc(n_own + lines, sizeof(*rows)))) {
		free(text);
		return n_own;
	}
	if (n_own)
		memcpy(rows, own, n_own * sizeof(*rows));
	n = n_own;
	for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (!fzn_schema_files_line(line, &rows[n]))
			continue;
		/* ITS CELL IS FUZZNET'S, or an earlier program's: theirs stands. */
		for (i = 0; i < fzn_node_schema_own_n && !fzn_schema_overlap(fzn_node_schema_own()[i].key, rows[n].key); i++)
			;
		if (i < fzn_node_schema_own_n)
			continue;
		for (i = 0; i < n && !fzn_schema_overlap(rows[i].key, rows[n].key); i++)
			;
		n += i == n;
	}
	room->rows = rows;
	room->text = text;
	*out = rows;
	return n;
}
