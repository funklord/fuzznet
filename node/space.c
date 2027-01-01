/* See space.h. */
#define _GNU_SOURCE /* fstatat and the rest beside the program's own C */

#include "space.h"

#include "../messages/line.h"
#include "../persist/persist.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum stage { STAGE_NONE, STAGE_ENTRIES, STAGE_DIRS, STAGE_LINK, STAGE_WHAT, STAGE_COUNTED };

/* How a directory's names are read. */
enum how { HOW_FILES = -2, HOW_STATE = -1 }; /* else every name's kind */

static int room(void **p, size_t *cap, size_t want, size_t size)
{
	size_t n = *cap ? *cap : 64u;
	void *more;

	if (want <= *cap)
		return 1;
	while (n < want)
		n *= 2u;
	if (n > SIZE_MAX / size || !(more = realloc(*p, n * size)))
		return 0;
	*p = more;
	*cap = n;
	return 1;
}

fzn_space_what_t fzn_space_slot(unsigned slot)
{
	switch (slot) {
	case FZN_PERSIST_CONVERSATION_KEY:
	case FZN_PERSIST_MESSAGE_STATE:
	case FZN_PERSIST_MESSAGE_INDEX:
	case FZN_PERSIST_MESSAGE_LINE:
	/* THE LINES AS SIGNED, kept to be handed on, and the lists they are
	 * compared by: a log's copy is a segment in the logs' own directory. */
	case FZN_PERSIST_BUCKET:
	case FZN_PERSIST_BUCKET_IDS:
	case FZN_PERSIST_BUCKET_ITEM:
	case FZN_PERSIST_GROUP_LINE:
	case FZN_PERSIST_GROUP_LINE_HEAD:
	case FZN_PERSIST_GROUP_LINE_SENDER:
	case FZN_PERSIST_GROUP_LINE_WATER:
	case FZN_PERSIST_FILE_HOLD:
	case FZN_PERSIST_ATTACHMENT:
	case FZN_PERSIST_DRAFT:
	case FZN_PERSIST_LINE_FROM:
	case FZN_PERSIST_MESSAGE_LETGO:
	case FZN_PERSIST_MESSAGE_SLIP:
		return FZN_SPACE_MESSAGES;
	case FZN_PERSIST_NOTE:
	case FZN_PERSIST_NOTE_PURGE:
	case FZN_PERSIST_NOTE_PARTNER:
	case FZN_PERSIST_NOTE_SHARE:
	case FZN_PERSIST_SHARED_NOTE:
	case FZN_PERSIST_RECEIVED_SHARE:
	case FZN_PERSIST_NOTE_PURGED:
	case FZN_PERSIST_NOTE_WRAP:
	case FZN_PERSIST_NOTE_HISTORY:
	case FZN_PERSIST_NOTE_PURGE_HOSTS:
	case FZN_PERSIST_NOTE_ASKED:
		return FZN_SPACE_NOTES;
	default:
		return FZN_SPACE_REST;
	}
}

/* ---- the files here, by root ----------------------------------------- */

/* A ROOT IS A HASH, so its first bytes place it. */
static size_t place_of(const uint8_t root[32], size_t cap)
{
	uint64_t h;

	memcpy(&h, root, sizeof(h));
	return (size_t)h & (cap - 1u);
}

static uint32_t held_at(const fzn_space_t *s, const uint8_t root[32])
{
	size_t i;

	if (!s->table_cap)
		return FZN_SPACE_NOT_THERE;
	for (i = place_of(root, s->table_cap); s->table[i]; i = (i + 1u) & (s->table_cap - 1u))
		if (memcmp(s->held[s->table[i] - 1u].root, root, 32u) == 0)
			return s->table[i] - 1u;
	return FZN_SPACE_NOT_THERE;
}

static void table_put(uint32_t *table, size_t cap, const uint8_t root[32], uint32_t which)
{
	size_t i = place_of(root, cap);

	while (table[i])
		i = (i + 1u) & (cap - 1u);
	table[i] = which + 1u;
}

static int held_add(fzn_space_t *s, const uint8_t root[32], uint64_t bytes)
{
	uint32_t at = held_at(s, root);
	fzn_space_held_t *h;

	if (at != FZN_SPACE_NOT_THERE) {
		s->held[at].bytes += bytes;
		return 1;
	}
	if (s->n_held >= UINT32_MAX - 1u || !room((void **)&s->held, &s->held_cap, s->n_held + 1u, sizeof(*s->held)))
		return 0;
	if (2u * (s->n_held + 1u) > s->table_cap) {
		const size_t cap = s->table_cap ? 2u * s->table_cap : 256u;
		uint32_t *more = calloc(cap, sizeof(*more));
		size_t i;

		if (!more)
			return 0;
		for (i = 0; i < s->n_held; i++)
			table_put(more, cap, s->held[i].root, (uint32_t)i);
		free(s->table);
		s->table = more;
		s->table_cap = cap;
	}
	h = &s->held[s->n_held];
	memset(h, 0, sizeof(*h));
	memcpy(h->root, root, 32u);
	h->bytes = bytes;
	table_put(s->table, s->table_cap, root, (uint32_t)s->n_held++);
	return 1;
}

const fzn_space_held_t *fzn_space_file(const fzn_space_t *s, const uint8_t root[32])
{
	const uint32_t at = s && root && s->counted ? held_at(s, root) : FZN_SPACE_NOT_THERE;

	return at == FZN_SPACE_NOT_THERE || s->held[at].gone ? NULL : &s->held[at];
}

/* ---- the count -------------------------------------------------------- */

static void dirs_close(fzn_space_t *s)
{
	while (s->depth)
		(void)closedir(s->stack[--s->depth].d);
}

static void list_forget(fzn_space_t *s)
{
	size_t i;

	for (i = 0; i < s->n_rows; i++)
		s->held[s->rows[i].held].row = 0u;
	s->n_rows = s->words_n = s->unnamed = 0u;
	s->listing = s->listed = 0;
}

void fzn_space_forget(fzn_space_t *s)
{
	if (!s)
		return;
	dirs_close(s);
	free(s->talks);
	free(s->rows);
	free(s->words);
	free(s->entries);
	free(s->held);
	free(s->table);
	free(s->rules);
	memset(s, 0, sizeof(*s));
}

int fzn_space_begin(fzn_space_t *s, const fzn_attachments_t *a, const fzn_space_dir_t *dirs, size_t n_dirs,
                    const fzn_space_ops_t *ops, uint64_t when)
{
	uint64_t total;
	size_t i, k;

	if (!s || (!dirs && n_dirs) || n_dirs > FZN_SPACE_DIRS_MAX || !ops || !ops->mono_ms)
		return 0;
	/* AS MANY AS LAST TIME is the best guess there is of how many there are. */
	total = s->counted ? s->done : 0u;
	fzn_space_forget(s);
	s->a = a;
	s->ops = *ops;
	s->when = when;
	s->total = total;
	for (i = 0; i < n_dirs; i++) {
		struct stat st;
		const int len = dirs[i].path ? snprintf(s->paths[s->n_dirs], sizeof(s->paths[0]), "%s", dirs[i].path) : -1;

		if (len <= 0 || (size_t)len >= sizeof(s->paths[0]) || stat(s->paths[s->n_dirs], &st) != 0 || !S_ISDIR(st.st_mode))
			continue;
		for (k = 0; k < s->n_dirs && (s->dev[k] != (uint64_t)st.st_dev || s->ino[k] != (uint64_t)st.st_ino); k++)
			;
		if (k < s->n_dirs)
			continue;
		s->dirs[s->n_dirs].path = s->paths[s->n_dirs];
		s->dirs[s->n_dirs].what = dirs[i].what;
		s->dev[s->n_dirs] = (uint64_t)st.st_dev;
		s->ino[s->n_dirs++] = (uint64_t)st.st_ino;
	}
	s->stage = STAGE_ENTRIES;
	return 1;
}

/* ONE FILE NOTED in a conversation taken in. 0 when every one is. */
static int step_entries(fzn_space_t *s)
{
	fzn_attachments_entry_t e;
	fzn_space_entry_t *to;

	if (!s->of_talk || s->at_entry == s->of_talk) {
		uint8_t key[32];

		if (!s->a || !fzn_attachments_conversation(s->a, s->at_talk, key))
			return 0;
		s->at_talk++;
		s->at_entry = 0;
		s->of_talk = fzn_attachments_count(s->a, key);
		if (!room((void **)&s->talks, &s->talks_cap, s->n_talks + 1u, sizeof(*s->talks))) {
			s->failed = 1;
			return 0;
		}
		memset(&s->talks[s->n_talks], 0, sizeof(*s->talks));
		memcpy(s->talks[s->n_talks].key, key, 32u);
		s->talks[s->n_talks++].first = s->n_entries;
		return 1;
	}
	s->done++;
	/* ONE THAT DOES NOT READ is no file to let go of, and the rest are. */
	if (!fzn_attachments_entry(s->a, s->talks[s->n_talks - 1u].key, s->at_entry++, &e) || e.released)
		return 1;
	if (!room((void **)&s->entries, &s->entries_cap, s->n_entries + 1u, sizeof(*s->entries))) {
		s->failed = 1;
		return 0;
	}
	to = &s->entries[s->n_entries++];
	memcpy(to->root, e.root, 32u);
	to->size = e.size;
	to->epoch = e.epoch;
	to->talk = (uint32_t)(s->n_talks - 1u);
	to->held = FZN_SPACE_NOT_THERE;
	s->talks[s->n_talks - 1u].n++;
	return 1;
}

static int hex_digit(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* `<root hex><suffix>`, as node/files.c names all it has of a file. */
static int root_named(const char *name, uint8_t root[32])
{
	size_t i;

	for (i = 0; i < 32u; i++) {
		const int hi = hex_digit(name[2u * i]), lo = hi < 0 ? -1 : hex_digit(name[2u * i + 1u]);

		if (lo < 0)
			return 0;
		root[i] = (uint8_t)(hi << 4 | lo);
	}
	return 1;
}

/* `<slot>-...`, as persist_file.c names a row. */
static fzn_space_what_t state_name(const char *name)
{
	unsigned slot = 0;
	size_t i = 0;

	while (i < 2u && name[i] >= '0' && name[i] <= '9')
		slot = 10u * slot + (unsigned)(name[i++] - '0');
	return i && name[i] == '-' ? fzn_space_slot(slot) : FZN_SPACE_REST;
}

/* WHAT A DIRECTORY OF A STATE DIRECTORY has: the files, the texts of notes
 * that are long, and the copies of versions kept of files. */
static int state_dir_named(const char *name)
{
	return !strcmp(name, "files") ? (int)HOW_FILES : !strcmp(name, "text") ? (int)FZN_SPACE_NOTES
	       : !strcmp(name, "catalog") ? (int)FZN_SPACE_BACKUPS : (int)FZN_SPACE_REST;
}

/* ONE NAME LOOKED AT. 0 when every directory is through. */
static int step_dirs(fzn_space_t *s)
{
	struct dirent *e;
	struct stat st;
	int how, fd;
	uint64_t bytes;
	uint8_t root[32];

	if (!s->depth) {
		if (s->at_dir == s->n_dirs)
			return 0;
		s->stack[0].how = s->dirs[s->at_dir].what == FZN_SPACE_REST ? (int)HOW_STATE : (int)s->dirs[s->at_dir].what;
		s->stack[0].d = opendir(s->dirs[s->at_dir++].path);
		s->depth = s->stack[0].d ? 1u : 0u;
		return 1;
	}
	e = readdir(s->stack[s->depth - 1u].d);
	how = s->stack[s->depth - 1u].how;
	if (!e) {
		(void)closedir(s->stack[--s->depth].d);
		return 1;
	}
	if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
		return 1;
	s->done++;
	fd = dirfd(s->stack[s->depth - 1u].d);
	/* GONE SINCE IT WAS NAMED takes nothing. */
	if (fstatat(fd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
		return 1;
	if (S_ISDIR(st.st_mode)) {
		size_t k;
		int sub;

		/* ONE OF THE OTHERS, inside this one: looked through as itself. */
		for (k = 0; k < s->n_dirs; k++)
			if (s->dev[k] == (uint64_t)st.st_dev && s->ino[k] == (uint64_t)st.st_ino)
				return 1;
		if (s->depth == FZN_SPACE_DEPTH_MAX)
			return 1;
		sub = openat(fd, e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (sub < 0)
			return 1;
		s->stack[s->depth].how = how == (int)HOW_STATE ? state_dir_named(e->d_name) : how == (int)HOW_FILES ? (int)FZN_SPACE_REST : how;
		s->stack[s->depth].d = fdopendir(sub);
		if (s->stack[s->depth].d)
			s->depth++;
		else
			(void)close(sub);
		return 1;
	}
	if (!S_ISREG(st.st_mode))
		return 1;
	/* A SMALL FILE KEPT IN ITS OWN ENTRY has no block, and takes what it holds. */
	bytes = st.st_blocks > 0 ? (uint64_t)st.st_blocks * 512u : (uint64_t)st.st_size;
	if (how == (int)HOW_FILES && root_named(e->d_name, root)) {
		if (!held_add(s, root, bytes)) {
			s->failed = 1;
			return 0;
		}
		return 1;
	}
	s->bytes[how == (int)HOW_STATE ? state_name(e->d_name) : how == (int)HOW_FILES ? FZN_SPACE_REST : (fzn_space_what_t)how] += bytes;
	return 1;
}

/* EACH ENTRY'S FILE FOUND, once a conversation however often it was sent there. */
static int step_link(fzn_space_t *s)
{
	fzn_space_entry_t *e;
	fzn_space_held_t *h;

	if (s->at == s->n_entries)
		return 0;
	e = &s->entries[s->at++];
	e->held = held_at(s, e->root);
	if (e->held == FZN_SPACE_NOT_THERE)
		return 1;
	h = &s->held[e->held];
	h->sent++;
	if (h->last_talk == e->talk + 1u)
		return 1;
	h->last_talk = e->talk + 1u;
	h->talks++;
	s->talks[e->talk].files++;
	s->talks[e->talk].bytes += h->bytes;
	return 1;
}

static int step_what(fzn_space_t *s)
{
	fzn_space_held_t *h;

	if (s->at == s->n_held)
		return 0;
	h = &s->held[s->at++];
	h->what = (uint8_t)(h->talks ? FZN_SPACE_TALKS : s->ops.what_of ? s->ops.what_of(s->ops.ctx, h->root) : FZN_SPACE_REST);
	s->number[h->what]++;
	s->bytes[h->what] += h->bytes;
	return 1;
}

static int most_first(const void *x, const void *y)
{
	const fzn_space_talk_t *a = x, *b = y;

	return a->bytes != b->bytes ? (a->bytes < b->bytes ? 1 : -1) : memcmp(a->key, b->key, 32u);
}

/* THE CONVERSATIONS WITH MOST FIRST, the entries' places following them. */
static void talks_sorted(fzn_space_t *s)
{
	size_t i, k;

	if (s->n_talks > 1u)
		qsort(s->talks, s->n_talks, sizeof(*s->talks), most_first);
	for (i = 0; i < s->n_talks; i++)
		for (k = 0; k < s->talks[i].n; k++)
			s->entries[s->talks[i].first + k].talk = (uint32_t)i;
}

static fzn_space_talk_t *talk_of(const fzn_space_t *s, const uint8_t key[32])
{
	size_t i;

	for (i = 0; i < s->n_talks; i++)
		if (memcmp(s->talks[i].key, key, 32u) == 0)
			return &s->talks[i];
	return NULL;
}

int fzn_space_busy(const fzn_space_t *s)
{
	return s && ((s->stage != STAGE_NONE && s->stage != STAGE_COUNTED) || s->listing);
}

/* WHOSE CLOCK IS READ once so many names: a look at it costs what a name does. */
#define STEPS_A_LOOK 32u

int fzn_space_step(fzn_space_t *s, uint64_t budget_ms)
{
	const uint64_t began = fzn_space_busy(s) ? s->ops.mono_ms() : 0u;
	unsigned n = 0;

	while (fzn_space_busy(s)) {
		if (++n == STEPS_A_LOOK) {
			n = 0;
			if (s->ops.mono_ms() - began >= budget_ms)
				return 1;
		}
		if (s->failed) {
			dirs_close(s);
			s->stage = STAGE_NONE;
			s->listing = 0;
			return 0;
		}
		switch (s->stage) {
		case STAGE_ENTRIES:
			if (!step_entries(s))
				s->stage = STAGE_DIRS;
			break;
		case STAGE_DIRS:
			if (!step_dirs(s)) {
				s->stage = STAGE_LINK;
				s->at = 0;
			}
			break;
		case STAGE_LINK:
			if (!step_link(s)) {
				s->stage = STAGE_WHAT;
				s->at = 0;
			}
			break;
		case STAGE_WHAT:
			if (!step_what(s)) {
				talks_sorted(s);
				s->stage = STAGE_COUNTED;
				s->counted = 1;
				s->total = s->done;
			}
			break;
		default: {
			/* A PAGE OF LINES, which is many names' work. */
			const int more = s->unnamed && s->ops.lines ? s->ops.lines(s->ops.ctx, s->list_key, s->first_lines, s) : 0;

			s->first_lines = 0;
			n = STEPS_A_LOOK - 1u;
			if (!more || !s->unnamed) {
				s->listing = 0;
				s->listed = 1;
			}
		}
		}
	}
	return 0;
}

/* ---- one conversation's files ----------------------------------------- */

/* WHOSE ROWS ARE BEING SORTED, as qsort carries nothing. */
static const fzn_space_t *sorting;

static int largest_first(const void *x, const void *y)
{
	const fzn_space_held_t *a = &sorting->held[((const fzn_space_row_t *)x)->held], *b = &sorting->held[((const fzn_space_row_t *)y)->held];

	return a->bytes != b->bytes ? (a->bytes < b->bytes ? 1 : -1) : memcmp(a->root, b->root, 32u);
}

int fzn_space_list(fzn_space_t *s, const uint8_t key[32])
{
	const fzn_space_talk_t *t;
	size_t i;

	if (!s || !key || !s->counted || s->failed)
		return -1;
	if ((s->listing || s->listed) && memcmp(s->list_key, key, 32u) == 0)
		return s->listed;
	t = talk_of(s, key);
	if (!t || !t->files)
		return -1;
	list_forget(s);
	memcpy(s->list_key, key, 32u);
	for (i = t->first; i < t->first + t->n; i++) {
		const fzn_space_entry_t *e = &s->entries[i];
		fzn_space_row_t *r;

		if (e->held == FZN_SPACE_NOT_THERE || s->held[e->held].gone)
			continue;
		/* SENT TWICE, one row, of the month it was sent in last. */
		if (s->held[e->held].row) {
			r = &s->rows[s->held[e->held].row - 1u];
			if (fzn_message_epoch_start(e->epoch) > r->sent_ms)
				r->sent_ms = fzn_message_epoch_start(e->epoch);
			continue;
		}
		if (!room((void **)&s->rows, &s->rows_cap, s->n_rows + 1u, sizeof(*s->rows))) {
			s->failed = 1;
			return -1;
		}
		r = &s->rows[s->n_rows++];
		memset(r, 0, sizeof(*r));
		r->held = e->held;
		r->sent_ms = fzn_message_epoch_start(e->epoch);
		s->held[e->held].row = (uint32_t)s->n_rows;
	}
	sorting = s;
	if (s->n_rows > 1u)
		qsort(s->rows, s->n_rows, sizeof(*s->rows), largest_first);
	for (i = 0; i < s->n_rows; i++)
		s->held[s->rows[i].held].row = (uint32_t)i + 1u;
	s->unnamed = s->n_rows;
	s->first_lines = 1;
	s->listing = 1;
	return 0;
}

static int word_kept(fzn_space_t *s, const char *w, size_t len, uint32_t *at, uint32_t *kept)
{
	if (!w || !len || len > 4096u || s->words_n > UINT32_MAX - len || !room((void **)&s->words, &s->words_cap, s->words_n + len, 1u))
		return 0;
	memcpy(s->words + s->words_n, w, len);
	*at = (uint32_t)s->words_n;
	*kept = (uint32_t)len;
	s->words_n += len;
	return 1;
}

void fzn_space_line(fzn_space_t *s, const uint8_t root[32], uint64_t sent_ms, int outgoing, const char *sender,
                    size_t sender_len, const char *name, size_t name_len)
{
	const uint32_t at = s && root && s->listing ? held_at(s, root) : FZN_SPACE_NOT_THERE;
	fzn_space_row_t *r;

	if (at == FZN_SPACE_NOT_THERE || !s->held[at].row)
		return;
	r = &s->rows[s->held[at].row - 1u];
	/* THE NEWEST LINE that sent it is met first, and is the one said. */
	if (r->named)
		return;
	r->named = 1;
	r->sent_ms = sent_ms;
	r->outgoing = outgoing;
	(void)word_kept(s, name, name_len, &r->name, &r->name_len);
	/* ONE PERSON SENDS MANY IN A ROW: their name is kept once. */
	if (sender_len && s->unnamed < s->n_rows && r->sender_len == 0u) {
		size_t k;

		for (k = 0; k < s->n_rows && k < 64u; k++)
			if (s->rows[k].sender_len == sender_len && memcmp(s->words + s->rows[k].sender, sender, sender_len) == 0) {
				r->sender = s->rows[k].sender;
				r->sender_len = s->rows[k].sender_len;
				break;
			}
	}
	if (sender_len && !r->sender_len)
		(void)word_kept(s, sender, sender_len, &r->sender, &r->sender_len);
	s->unnamed--;
}

/* ---- what a rule keeps ------------------------------------------------- */

struct placed {
	uint32_t epoch;
	size_t entry;
};

static int newest_first(const void *x, const void *y)
{
	const struct placed *a = x, *b = y;

	return a->epoch != b->epoch ? (a->epoch < b->epoch ? 1 : -1) : a->entry < b->entry ? 1 : a->entry > b->entry ? -1 : 0;
}

/* WHAT IS NEWER than month `epoch` in every conversation. */
static void newer_than(const fzn_space_t *s, uint32_t epoch, uint64_t *count, uint64_t *bytes)
{
	size_t i;

	*count = *bytes = 0u;
	for (i = 0; i < s->n_entries; i++)
		if (s->entries[i].epoch > epoch) {
			(*count)++;
			*bytes += s->entries[i].size;
		}
}

static int pins_of(fzn_space_t *s, const fzn_space_talk_t *t, uint64_t now_us)
{
	uint64_t counted[FZN_RETAIN_RULES_MAX] = { 0 }, bytes[FZN_RETAIN_RULES_MAX] = { 0 }, n_all = 0, b_all = 0;
	int applies[FZN_RETAIN_RULES_MAX], any = 0, have_all = 0;
	struct placed *order;
	size_t i, r, from;

	for (r = 0; r < s->n_rules; r++) {
		applies[r] = s->rules[r].kind == FZN_RETAIN_KEEP && fzn_retain_applies_to(s->rules, s->n_rules, r, FZN_RETAIN_ATTACHMENTS, t->key);
		any |= applies[r];
	}
	if (!any || !t->n)
		return 1;
	order = malloc(t->n * sizeof(*order));
	if (!order)
		return 0;
	for (i = 0; i < t->n; i++) {
		order[i].epoch = s->entries[t->first + i].epoch;
		order[i].entry = t->first + i;
	}
	qsort(order, t->n, sizeof(*order), newest_first);
	/* A MONTH AT A TIME, as the trim lets a month go or keeps it whole. */
	for (from = i = 0; i < t->n; i++) {
		const fzn_space_entry_t *e = &s->entries[order[i].entry];
		size_t k;

		if (i == from)
			have_all = 0;
		for (r = 0; r < s->n_rules; r++) {
			const fzn_retain_rule_t *rule = &s->rules[r];
			int in;

			if (!applies[r])
				continue;
			if (rule->all_contacts && rule->limit != FZN_RETAIN_AGE && !have_all) {
				newer_than(s, e->epoch, &n_all, &b_all);
				have_all = 1;
			}
			in = rule->all_contacts ? fzn_attachments_within(rule, e->epoch, n_all, b_all, now_us)
			                        : fzn_attachments_within(rule, e->epoch, counted[r], bytes[r], now_us);
			for (k = from; in && k < t->n && order[k].epoch == e->epoch; k++) {
				const uint32_t held = s->entries[order[k].entry].held;

				if (held != FZN_SPACE_NOT_THERE && !s->held[held].pin)
					s->held[held].pin = (uint16_t)(r + 1u);
			}
			counted[r]++;
			bytes[r] += e->size;
		}
		if (i + 1u < t->n && order[i + 1u].epoch != e->epoch)
			from = i + 1u;
	}
	free(order);
	return 1;
}

int fzn_space_pins(fzn_space_t *s, const fzn_retain_rule_t *rules, size_t n_rules, uint64_t now_ms)
{
	size_t i;

	if (!s || !s->counted || (!rules && n_rules) || n_rules > FZN_RETAIN_RULES_MAX)
		return 0;
	/* THE SAME RULES WITHIN THE MINUTE keep the same. */
	if (s->pins_read && s->n_rules == n_rules && now_ms / 60000u == s->pinned_at
	    && (!n_rules || memcmp(s->rules, rules, n_rules * sizeof(*rules)) == 0))
		return 1;
	s->pins_read = 0;
	free(s->rules);
	s->rules = NULL;
	s->n_rules = 0;
	if (n_rules) {
		s->rules = malloc(n_rules * sizeof(*rules));
		if (!s->rules)
			return 0;
		memcpy(s->rules, rules, n_rules * sizeof(*rules));
		s->n_rules = n_rules;
	}
	for (i = 0; i < s->n_held; i++)
		s->held[i].pin = 0u;
	for (i = 0; i < s->n_talks; i++)
		if (!pins_of(s, &s->talks[i], now_ms * 1000u))
			return 0;
	s->pinned_at = now_ms / 60000u;
	s->pins_read = 1;
	return 1;
}

/* ---- let go of --------------------------------------------------------- */

int fzn_space_sent_in(const fzn_space_t *s, const uint8_t key[32], const uint8_t root[32])
{
	const fzn_space_talk_t *t = s && key && root && s->counted ? talk_of(s, key) : NULL;
	size_t i;

	for (i = 0; t && i < t->n; i++)
		if (memcmp(s->entries[t->first + i].root, root, 32u) == 0)
			return 1;
	return 0;
}

void fzn_space_gone(fzn_space_t *s, const uint8_t root[32])
{
	const uint32_t at = s && root && s->counted ? held_at(s, root) : FZN_SPACE_NOT_THERE;
	fzn_space_held_t *h;
	size_t i;

	if (at == FZN_SPACE_NOT_THERE || s->held[at].gone)
		return;
	h = &s->held[at];
	h->gone = 1;
	h->last_talk = 0u;
	s->when++;
	s->number[h->what]--;
	s->bytes[h->what] -= h->bytes;
	for (i = 0; h->talks && i < s->n_entries; i++) {
		const fzn_space_entry_t *e = &s->entries[i];

		if (e->held != at || h->last_talk == e->talk + 1u)
			continue;
		h->last_talk = e->talk + 1u;
		s->talks[e->talk].files--;
		s->talks[e->talk].bytes -= h->bytes;
	}
	/* OUT OF THE LIST TOO, the rest keeping their order. */
	if (h->row) {
		const size_t row = h->row - 1u;

		if (!s->rows[row].named && s->unnamed)
			s->unnamed--;
		memmove(&s->rows[row], &s->rows[row + 1u], (s->n_rows - row - 1u) * sizeof(*s->rows));
		s->n_rows--;
		for (i = row; i < s->n_rows; i++)
			s->held[s->rows[i].held].row = (uint32_t)i + 1u;
		h->row = 0u;
	}
}
