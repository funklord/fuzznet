/* See notes_out.h. */
#define _POSIX_C_SOURCE 200809L /* fdopen, futimens, gmtime_r, O_CLOEXEC */
#include "notes_out.h"

#include "rpc_err.h"
#include "../notes/note.h"
#include "../wire/bytes.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NAME_MOST 150u
#define DEEP 32u
#define PATH_ROOM 512u

/* THE KINDS THE NODE WRITES, a folder's in one file, by FZN_RPC_FOLDER_*. */
static const char *const TOGETHER[] = { "mail.mbox", "contacts.vcf", "calendar.ics" };

struct level {
	uint8_t id[32];
	char path[PATH_ROOM];
	fzn_rpc_notes_list_resp_t list;
	size_t at;
	int under;       /* a note's own children: its files are written with it */
	unsigned holds;  /* a bit for each of TOGETHER to write */
	size_t from;     /* the page of it to ask for */
	char file[PATH_ROOM];
};

struct fzn_notes_out {
	fzn_rpc_t *c;
	struct level level[DEEP];
	size_t depth;
	fzn_rpc_note_open_t note;
	/* THE NOTE IN HAND: its children, whose files go first, as it names them. */
	fzn_rpc_notes_list_resp_t kids;
	size_t kid;
	int in_hand;
	char stem[PATH_ROOM];
	char *links;
	size_t links_len, links_room;
	/* THE FILE IN HAND, a part a step. */
	uint8_t root[32], key[32];
	uint64_t offset;
	char file[PATH_ROOM];
	int filing;
};

void fzn_notes_out_name(const char *title, size_t len, char *out, size_t cap)
{
	size_t i, n;

	if (!cap)
		return;
	while (len && (title[len - 1u] == ' ' || title[len - 1u] == '.'))
		len--;
	n = len < NAME_MOST ? len : NAME_MOST;
	if (n > cap - 1u)
		n = cap - 1u;
	while (n && n < len && ((uint8_t)title[n] & 0xc0u) == 0x80u)
		n--;
	for (i = 0; i < n; i++) {
		const char c = title[i];

		out[i] = (uint8_t)c < 0x20u || (uint8_t)c == 0x7fu || strchr("/\\:*?\"<>|", c) ? '_' : c;
	}
	out[n] = '\0';
	if (n && out[0] == '.')
		out[0] = '_';
	if (!n)
		snprintf(out, cap, "untitled");
}

static void left(fzn_notes_out_said_t *said, const char *name, size_t len, const char *why)
{
	const size_t used = strlen(said->names);

	said->left++;
	if (len > 80u)
		for (len = 80u; len && ((uint8_t)name[len] & 0xc0u) == 0x80u; len--)
			;
	if (used + len + strlen(why) + 6u < sizeof(said->names))
		snprintf(said->names + used, sizeof(said->names) - used, "%s%.*s (%s)", used ? ", " : "", (int)len, name, why);
}

static int stopped(fzn_notes_out_said_t *said, const char *path)
{
	snprintf(said->why, sizeof(said->why), "%.160s: %s", path, strerror(errno));
	return -1;
}

/* A NEW NAME in `dir` for `title`, `end` after it: the file opened, or the directory
 * made where `end` is NULL; -1 where none could be. An ending of the title's own
 * stays last where `end` is empty. */
static int fresh(const char *dir, const char *title, size_t len, const char *end, char *path)
{
	char name[NAME_MOST + 1u], ending[24] = "";
	unsigned n;

	fzn_notes_out_name(title, len, name, sizeof(name));
	if (end && !end[0]) {
		char *dot = strrchr(name, '.');

		if (dot && dot != name && strlen(dot) < sizeof(ending)) {
			snprintf(ending, sizeof(ending), "%s", dot);
			*dot = '\0';
		}
	}
	for (n = 1u; n < 100000u; n++) {
		char again[16] = "";
		int fd, k;

		if (n > 1u)
			snprintf(again, sizeof(again), " (%u)", n);
		k = snprintf(path, PATH_ROOM, "%s/%s%s%s%s", dir, name, again, ending, end ? end : "");
		if (k < 0 || (size_t)k >= PATH_ROOM) {
			errno = ENAMETOOLONG;
			return -1;
		}
		fd = end ? open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : mkdir(path, 0700);
		if (fd >= 0 || errno != EEXIST)
			return fd;
	}
	return -1;
}

static int push(fzn_notes_out_t *o, const uint8_t id[32], const char *path, int under, fzn_notes_out_said_t *said)
{
	static const uint8_t mine[32];
	struct level *l = &o->level[o->depth];
	int rc;

	memcpy(l->id, id, 32);
	snprintf(l->path, sizeof(l->path), "%s", path);
	l->at = 0;
	l->under = under;
	l->holds = 0;
	l->from = 0;
	l->list.count = 0;
	rc = fzn_rpc_notes_list(o->c, id, mine, 0, &l->list);
	if (rc != FZN_RPC_OK) {
		snprintf(said->why, sizeof(said->why), "%s", o->c->error[0] ? o->c->error : fzn_rpc_err_str(rc));
		return -1;
	}
	if (l->list.truncated)
		left(said, strrchr(path, '/') + 1, strlen(strrchr(path, '/') + 1), "holds more than is listed");
	o->depth++;
	return 1;
}

fzn_notes_out_t *fzn_notes_out_begin(fzn_rpc_t *c, const uint8_t folder[32], const char *dir, const char *name,
                                     fzn_notes_out_said_t *said)
{
	fzn_notes_out_t *o = calloc(1u, sizeof(*o));

	memset(said, 0, sizeof(*said));
	if (!o) {
		snprintf(said->why, sizeof(said->why), "%s", strerror(ENOMEM));
		return NULL;
	}
	o->c = c;
	if (dir[0] != '/' || strpbrk(dir, "\r\n")) {
		snprintf(said->why, sizeof(said->why), "%.160s: not a directory's whole path", dir);
	} else if (fresh(dir, name, strlen(name), NULL, said->path) < 0) {
		(void)stopped(said, dir);
	} else if (push(o, folder, said->path, 0, said) < 0) {
		(void)rmdir(said->path);
	} else {
		return o;
	}
	said->path[0] = '\0';
	fzn_notes_out_end(o);
	return NULL;
}

void fzn_notes_out_end(fzn_notes_out_t *o)
{
	size_t i;

	if (!o)
		return;
	for (i = 0; i < DEEP; i++)
		fzn_rpc_notes_list_release(&o->level[i].list);
	fzn_rpc_notes_list_release(&o->kids);
	fzn_rpc_note_open_release(&o->note);
	free(o->links);
	free(o);
}

static void quoted(FILE *f, const char *s, size_t len)
{
	size_t i;

	(void)fputc('"', f);
	for (i = 0; i < len; i++) {
		if (s[i] == '"' || s[i] == '\\')
			(void)fputc('\\', f);
		if (s[i] == '\n')
			(void)fputs("\\n", f);
		else
			(void)fputc((uint8_t)s[i] < 0x20u ? ' ' : s[i], f);
	}
	(void)fputc('"', f);
}

static void items(FILE *f, const uint8_t *text, size_t len)
{
	size_t at = 0, i, n;

	while (len - at >= 3u && (n = fzn_get_be16(text + at + 1u)) <= len - at - 3u) {
		(void)fputs(text[at] & FZN_NOTE_ITEM_FLAG_CHECKED ? "- [x] " : "- [ ] ", f);
		/* AN ITEM IS A LINE. */
		for (i = 0; i < n; i++)
			(void)fputc(text[at + 3u + i] < 0x20u ? ' ' : text[at + 3u + i], f);
		(void)fputc('\n', f);
		at += 3u + n;
	}
}

static int note_written(fzn_notes_out_t *o, fzn_notes_out_said_t *said)
{
	const fzn_rpc_note_open_t *n = &o->note;
	const time_t s = (time_t)(n->created_ms / 1000u);
	char path[PATH_ROOM], when[32];
	struct timespec times[2];
	struct tm tm;
	size_t at;
	FILE *f;
	int fd = fresh(o->level[o->depth - 1u].path, n->title, n->title_len, ".md", path);

	if (fd < 0)
		return stopped(said, o->level[o->depth - 1u].path);
	f = fdopen(fd, "wb");
	if (!f) {
		(void)close(fd);
		return stopped(said, path);
	}
	snprintf(o->stem, sizeof(o->stem), "%.*s", (int)(strlen(path) - 3u), path);
	(void)fputs("---\ntitle: ", f);
	quoted(f, n->title, n->title_len);
	if (n->created_ms && gmtime_r(&s, &tm) && strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%S", &tm))
		(void)fprintf(f, "\ncreated: %s.%03uZ", when, (unsigned)(n->created_ms % 1000u));
	if (n->labels_len)
		(void)fputs("\ntags:", f);
	for (at = 0; at < n->labels_len;) {
		const char *end = memchr(n->labels + at, 0, n->labels_len - at);
		const size_t k = end ? (size_t)(end - (n->labels + at)) : n->labels_len - at;

		(void)fputs("\n  - ", f);
		quoted(f, n->labels + at, k);
		at += k + 1u;
	}
	if (n->colour)
		(void)fprintf(f, "\ncolor: \"#%06x\"", (unsigned)(n->colour >> 8));
	if (n->flags & FZN_NOTE_FLAG_PINNED)
		(void)fputs("\npinned: true", f);
	if (n->flags & FZN_NOTE_FLAG_ARCHIVED)
		(void)fputs("\narchived: true", f);
	(void)fputs("\n---\n\n", f);
	if (n->content_type == FZN_NOTE_TYPE_LIST) {
		items(f, (const uint8_t *)n->text, n->text_len);
	} else {
		(void)fwrite(n->text, 1u, n->text_len, f);
		if (n->text_len)
			(void)fputc('\n', f);
	}
	if (o->links_len) {
		(void)fputc('\n', f);
		(void)fwrite(o->links, 1u, o->links_len, f);
	}
	/* WHEN IT WAS WRITTEN LAST, for a file manager to sort by. */
	at = (size_t)(fflush(f) != 0 || ferror(f));
	times[0].tv_sec = times[1].tv_sec = (time_t)(n->edited_ms / 1000u);
	times[0].tv_nsec = times[1].tv_nsec = (long)(n->edited_ms % 1000u) * 1000000L;
	if (n->edited_ms)
		(void)futimens(fd, times);
	if (fclose(f) != 0 || at)
		return stopped(said, path);
	said->notes++;
	return 1;
}

/* THE FILE IN HAND IS OUT: named in the note it is of, one a line. */
static int linked(fzn_notes_out_t *o)
{
	const char *name = strrchr(o->file, '/') + 1;
	const size_t most = (3u * strlen(name)) + 8u;
	size_t i;

	if (o->links_len + most > o->links_room) {
		const size_t room = (o->links_room * 2u) + most + 1024u;
		char *grown = realloc(o->links, room);

		if (!grown)
			return -1;
		o->links = grown;
		o->links_room = room;
	}
	o->links_len += (size_t)snprintf(o->links + o->links_len, 5u, "![](");
	for (i = 0; name[i]; i++) {
		const int plain = name[i] != ' ' && name[i] != '(' && name[i] != ')' && name[i] != '%' && name[i] != '|';

		o->links_len += (size_t)snprintf(o->links + o->links_len, 4u, plain ? "%c" : "%%%02x", (uint8_t)name[i]);
	}
	o->links_len += (size_t)snprintf(o->links + o->links_len, 3u, ")\n");
	return 1;
}

/* AN ATTACHMENT BEGUN, `e`: the name taken, then left to the node, which makes the
 * file itself. 0 where it is not to be had. */
static int file_begun(fzn_notes_out_t *o, const fzn_rpc_notes_list_entry_t *e, fzn_notes_out_said_t *said)
{
	uint64_t length = 0;
	int fd;

	if (e->pending || fzn_rpc_note_ref(o->c, e->id, NULL, 0, o->root, o->key, &length) != FZN_RPC_OK) {
		left(said, e->pending ? "a file" : e->title, e->pending ? 6u : e->title_len, "not here yet");
		return 0;
	}
	fd = fresh(o->level[o->depth - 1u].path, e->title, e->title_len, "", o->file);
	if (fd < 0)
		return stopped(said, o->level[o->depth - 1u].path);
	(void)close(fd);
	(void)unlink(o->file);
	o->offset = 0;
	o->filing = 1;
	return 1;
}

static int file_part(fzn_notes_out_t *o, fzn_notes_out_said_t *said)
{
	const char *name = strrchr(o->file, '/') + 1;
	fzn_rpc_blob_export_resp_t r;
	uint64_t next = 0;
	const int rc = fzn_rpc_blob_export_part(o->c, o->root, o->key, o->file, strlen(o->file), o->offset, &next, &r);

	if (rc == FZN_RPC_OK && next) {
		o->offset = next;
		return 1;
	}
	o->filing = 0;
	if (rc != FZN_RPC_OK) {
		(void)unlink(o->file);
		left(said, name, strlen(name), o->c->error[0] ? o->c->error : "not here yet");
		return 1;
	}
	said->files++;
	if (o->in_hand && linked(o) < 0) {
		errno = ENOMEM;
		return stopped(said, o->file);
	}
	return 1;
}

/* ONE KIND OF THE FOLDER'S, a page: the node makes the file and adds to it. */
static int together(fzn_notes_out_t *o, struct level *l, fzn_notes_out_said_t *said)
{
	unsigned kind = 0;
	size_t w = 0, not_written = 0, next = 0;
	uint64_t bytes = 0;
	int rc;

	while (!(l->holds & (1u << kind)))
		kind++;
	if (!l->from) {
		const char *dot = strrchr(TOGETHER[kind], '.');
		const int fd = fresh(l->path, TOGETHER[kind], (size_t)(dot - TOGETHER[kind]), dot, l->file);

		if (fd < 0)
			return stopped(said, l->path);
		(void)close(fd);
	}
	rc = fzn_rpc_notes_folder_write_page(o->c, l->id, (enum fzn_rpc_folder_format)kind, l->file, l->from, &w,
	                                     &not_written, &bytes, &next);
	said->others += w;
	if (rc != FZN_RPC_OK || not_written)
		left(said, TOGETHER[kind], strlen(TOGETHER[kind]),
		     rc == FZN_RPC_OK ? "some of it is not here yet" : o->c->error[0] ? o->c->error : fzn_rpc_err_str(rc));
	said->left += not_written > 1u ? not_written - 1u : 0u;
	l->from = rc == FZN_RPC_OK ? next : 0u;
	if (!l->from)
		l->holds &= ~(1u << kind);
	return 1;
}

int fzn_notes_out_step(fzn_notes_out_t *o, fzn_notes_out_said_t *said)
{
	static const uint8_t mine[32];
	struct level *l = &o->level[o->depth - 1u];
	const fzn_rpc_notes_list_entry_t *e;
	char path[PATH_ROOM];
	int rc;

	if (o->filing)
		return file_part(o, said);
	if (o->in_hand) {
		const uint8_t *id = l->list.entries[l->at - 1u].id;
		size_t i;

		while (o->kid < o->kids.count) {
			e = &o->kids.entries[o->kid++];
			if (e->content_type == FZN_NOTE_TYPE_ATTACHMENT && !(e->flags & FZN_NOTE_FLAG_TRASHED) && e->version <= 0) {
				rc = file_begun(o, e, said);
				if (rc)
					return rc;
			}
		}
		o->in_hand = 0;
		rc = note_written(o, said);
		if (rc < 0)
			return rc;
		/* NOTES UNDER A NOTE, in a directory of its name. */
		for (i = 0; i < o->kids.count; i++)
			if (o->kids.entries[i].content_type != FZN_NOTE_TYPE_ATTACHMENT
			    && !(o->kids.entries[i].flags & FZN_NOTE_FLAG_TRASHED))
				break;
		if (i == o->kids.count)
			return 1;
		if (o->depth == DEEP) {
			left(said, o->note.title, o->note.title_len, "what is under it is too deep");
			return 1;
		}
		if (fresh(l->path, strrchr(o->stem, '/') + 1, strlen(strrchr(o->stem, '/') + 1), NULL, path) < 0)
			return stopped(said, l->path);
		said->folders++;
		return push(o, id, path, 1, said);
	}
	if (l->at == l->list.count) {
		if (l->holds)
			return together(o, l, said);
		fzn_rpc_notes_list_release(&l->list);
		return --o->depth != 0u;
	}
	e = &l->list.entries[l->at++];
	if (e->flags & FZN_NOTE_FLAG_TRASHED)
		return 1;
	if (e->pending) {
		left(said, "a note", 6u, "not here yet");
		return 1;
	}
	switch (e->content_type) {
	case FZN_NOTE_TYPE_FOLDER:
		if (e->version > 0)
			return 1; /* the same folder, by another name of it */
		if (o->depth == DEEP) {
			left(said, e->title, e->title_len, "too deep");
			return 1;
		}
		if (fresh(l->path, e->title, e->title_len, NULL, path) < 0)
			return stopped(said, l->path);
		said->folders++;
		return push(o, e->id, path, 0, said);
	case FZN_NOTE_TYPE_ATTACHMENT:
		if (l->under || e->version > 0)
			return 1;
		rc = file_begun(o, e, said);
		return rc < 0 ? rc : 1;
	case FZN_NOTE_TYPE_MAIL:
		l->holds |= 1u << FZN_RPC_FOLDER_MBOX;
		return 1;
	case FZN_NOTE_TYPE_PERSON:
		l->holds |= 1u << FZN_RPC_FOLDER_VCF;
		return 1;
	case FZN_NOTE_TYPE_EVENT:
	case FZN_NOTE_TYPE_TASK:
		l->holds |= 1u << FZN_RPC_FOLDER_ICS;
		return 1;
	case FZN_NOTE_TYPE_NOTE:
	case FZN_NOTE_TYPE_LIST:
		break;
	default:
		left(said, e->title, e->title_len, "of a kind this program does not know");
		return 1;
	}
	rc = fzn_rpc_note_open_at(o->c, NULL, e->id, e->versions > 1 ? e->version : -1, &o->note);
	if (rc != FZN_RPC_OK || o->note.pending) {
		left(said, e->title, e->title_len,
		     rc == FZN_RPC_OK ? "not here yet" : o->c->error[0] ? o->c->error : fzn_rpc_err_str(rc));
		return 1;
	}
	o->kids.count = 0;
	if (e->version <= 0 && fzn_rpc_notes_list(o->c, e->id, mine, 0, &o->kids) != FZN_RPC_OK) {
		o->kids.count = 0;
		left(said, e->title, e->title_len, "its files could not be read");
	}
	o->kid = 0;
	o->links_len = 0;
	o->in_hand = 1;
	return 1;
}
