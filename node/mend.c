/* A restored host's own streams mended: node/mend.h, sec 1764. */
#define _POSIX_C_SOURCE 200809L

#include "mend.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../record/store_file.h"

#define PATH_ROOM 4400u
#define VAIN_MAX 3u

struct noted_stream {
	uint32_t stream;
	/* AFTER is where the stream ends as another device has it, LAST the end of what is
	 * aside, and FROM where that began: all of it aside as FROM + 1 to LAST. LAST is 0 in
	 * all of them until everything is aside, on the disk and read back. */
	uint64_t after, last, from;
};

struct noted {
	fzn_mend_state_t state;
	unsigned vain; /* mendings in a row that taught nothing */
	size_t n, room;
	struct noted_stream *at;
};

static void noted_free(struct noted *k)
{
	free(k->at);
	memset(k, 0, sizeof(*k));
}

/* ONE STREAM MORE, all zero but its number, or NULL for no memory. */
static struct noted_stream *noted_add(struct noted *k, uint32_t stream)
{
	struct noted_stream *more;

	if (k->n == k->room) {
		const size_t room = k->room ? 2u * k->room : 8u;

		if (!(more = realloc(k->at, room * sizeof(*more))))
			return NULL;
		k->at = more;
		k->room = room;
	}
	more = &k->at[k->n++];
	memset(more, 0, sizeof(*more));
	more->stream = stream;
	return more;
}

static int named(char out[PATH_ROOM], const char *core, const char *name)
{
	return core && (size_t)snprintf(out, PATH_ROOM, "%s/%s", core, name) < PATH_ROOM;
}

static int load(const char *core, struct noted *k)
{
	static const char *const NAME[] = { "", "noted", "forked", "taken", "putting" };
	char path[PATH_ROOM], line[128], word[16];
	unsigned long long after, last, from;
	unsigned long stream;
	size_t i;
	int got;
	FILE *f;

	memset(k, 0, sizeof(*k));
	if (!named(path, core, FZN_MEND_NOTES) || !(f = fopen(path, "r")))
		return 0;
	if (fgets(line, sizeof(line), f) && sscanf(line, "%15s %u", word, &k->vain) >= 1)
		for (i = 1; i < sizeof(NAME) / sizeof(NAME[0]); i++)
			if (!strcmp(word, NAME[i]))
				k->state = (fzn_mend_state_t)i;
	while (fgets(line, sizeof(line), f)
	       && (got = sscanf(line, "%lu %llu %llu %llu", &stream, &after, &last, &from)) >= 3) {
		struct noted_stream *one = noted_add(k, (uint32_t)stream);

		/* NOT HALF OF THEM: a stream left out would be taken for one that never parted. */
		if (!one) {
			noted_free(k);
			break;
		}
		one->after = after;
		one->from = got == 4 ? from : after;
		one->last = last;
	}
	(void)fclose(f);
	if (k->state == FZN_MEND_NONE)
		noted_free(k);
	return k->state != FZN_MEND_NONE;
}

/* THE DIRECTORY'S OWN ENTRIES on the disk: a file synced in one that is not can still be gone. */
static int dir_synced(const char *path)
{
	const int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	const int ok = fd >= 0 && fsync(fd) == 0;

	if (fd >= 0)
		(void)close(fd);
	return ok;
}

static int keep(const char *core, const struct noted *k)
{
	char path[PATH_ROOM], fresh[PATH_ROOM];
	size_t i;
	FILE *f;
	int ok;

	if (!named(path, core, FZN_MEND_NOTES) || !named(fresh, core, FZN_MEND_NOTES_NEW)
	    || !(f = fopen(fresh, "w")))
		return 0;
	ok = fprintf(f, "%s %u\n",
	             k->state == FZN_MEND_FORKED    ? "forked"
	             : k->state == FZN_MEND_TAKEN   ? "taken"
	             : k->state == FZN_MEND_PUTTING ? "putting"
	                                            : "noted",
	             k->vain)
	     > 0;
	for (i = 0; i < k->n; i++)
		ok = fprintf(f, "%lu %llu %llu %llu\n", (unsigned long)k->at[i].stream,
		             (unsigned long long)k->at[i].after, (unsigned long long)k->at[i].last,
		             (unsigned long long)k->at[i].from)
		             > 0
		     && ok;
	ok = fflush(f) == 0 && fsync(fileno(f)) == 0 && ok;
	ok = fclose(f) == 0 && ok;
	if (ok && rename(fresh, path) == 0)
		return dir_synced(core);
	(void)unlink(fresh);
	return 0;
}

/* Whether what is to go aside is there, all of it. */
static int all_aside(const struct noted *k)
{
	size_t i;

	for (i = 0; i < k->n; i++)
		if (k->at[i].last)
			return 1;
	return 0;
}

fzn_mend_state_t fzn_mend_state(const char *core)
{
	struct noted k;
	fzn_mend_state_t state;

	(void)load(core, &k);
	state = k.state == FZN_MEND_FORKED && all_aside(&k) ? FZN_MEND_TAKING : k.state;
	noted_free(&k);
	return state;
}

static int usable(const fzn_mend_t *m)
{
	return m && m->core && m->journal && m->self && m->sign;
}

int fzn_mend_note(const fzn_mend_t *m)
{
	struct noted k;
	size_t i;
	int ok = 1;

	if (!usable(m))
		return 0;
	memset(&k, 0, sizeof(k));
	k.state = FZN_MEND_NOTED;
	for (i = 0; ok && i < m->journal->journal.used; i++) {
		const fzn_journal_entry_t *e = &m->journal->journal.entries[i];
		struct noted_stream *one;

		if (memcmp(e->issuer, m->self, FZN_PUBKEY_LEN) != 0)
			continue;
		ok = (one = noted_add(&k, e->stream)) != NULL;
		if (ok)
			one->after = one->from = e->received;
	}
	ok = ok && keep(m->core, &k);
	noted_free(&k);
	return ok;
}

int fzn_mend_note_at(const char *core, uint32_t stream, uint64_t after)
{
	struct noted_stream *one = NULL;
	struct noted k;
	size_t i;
	int ok;

	if (!load(core, &k))
		k.state = FZN_MEND_NOTED;
	/* NOT WHILE A MENDING IS UNDER WAY past its first step: told again at the next start. */
	if (k.state != FZN_MEND_NOTED && (k.state != FZN_MEND_FORKED || all_aside(&k))) {
		noted_free(&k);
		return 0;
	}
	for (i = 0; i < k.n && !one; i++)
		one = k.at[i].stream == stream ? &k.at[i] : NULL;
	if (!one && (one = noted_add(&k, stream)) != NULL)
		one->after = UINT64_MAX;
	if (one && one->after > after)
		one->after = one->from = after;
	k.vain = 0;
	ok = one && keep(core, &k);
	noted_free(&k);
	return ok;
}

int fzn_mend_fork(const fzn_mend_t *m)
{
	struct noted k;
	size_t i;
	int gone, ok = 0;

	if (!usable(m) || !load(m->core, &k))
		return 0;
	gone = k.vain >= VAIN_MAX;
	for (i = 0; i < k.n; i++)
		gone |= fzn_node_journal_base(m->journal, m->self, k.at[i].stream) > k.at[i].after + 1u;
	if (k.state == FZN_MEND_TAKEN || k.state == FZN_MEND_PUTTING) {
		/* UNDER WAY */
	} else if (gone) {
		fzn_mend_over(m->core);
	} else {
		k.state = FZN_MEND_FORKED;
		ok = keep(m->core, &k);
	}
	noted_free(&k);
	return ok;
}

static int aside_open(const fzn_mend_t *m, fzn_record_store_file_t *file, fzn_record_store_t *store, int make)
{
	char path[PATH_ROOM];

	if (!named(path, m->core, FZN_MEND_ASIDE) || (make && mkdir(path, 0700) != 0 && errno != EEXIST))
		return 0;
	return fzn_record_store_init(store, fzn_record_store_file_open(file, path)) == FZN_RECORD_STORE_OK;
}

/* Record `seq` of this node's own `stream` out of `store`, where it proves. */
static int stands(const fzn_mend_t *m, fzn_record_store_t *store, uint32_t stream, uint64_t seq,
                  uint8_t buf[FZN_RECORD_MAX_LEN], fzn_record_t *rec)
{
	return fzn_record_store_get(store, m->self, stream, seq, buf, FZN_RECORD_MAX_LEN, rec) == FZN_RECORD_STORE_OK
	       && fzn_record_verify(*rec, m->journal->sign) == FZN_RECORD_OK;
}

/* RECORDS `from` + 1 TO `last` of one stream put aside, whatever they say, synced, and read back
 * as they were. */
static int put_aside(const fzn_mend_t *m, fzn_record_store_file_t *file, fzn_record_store_t *aside, uint32_t stream,
                     uint64_t from, uint64_t last)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], back[FZN_RECORD_MAX_LEN];
	uint64_t seq, inode, size, modified, changed;
	fzn_record_t rec, there;

	/* WHAT AN EARLIER MENDING LEFT there is of other records with these numbers. */
	if (!fzn_record_store_file_forget(file, m->self, stream))
		return 0;
	for (seq = from + 1u; seq <= last; seq++)
		if (!fzn_node_journal_found_lost(m->journal, stream, seq) || !stands(m, &m->journal->store, stream, seq, buf, &rec)
		    || fzn_record_store_put(aside, rec) != FZN_RECORD_STORE_OK)
			return 0;
	if (last > from && !fzn_record_store_file_stands(file, m->self, stream, 1, &inode, &size, &modified, &changed))
		return 0;
	for (seq = from + 1u; seq <= last; seq++)
		if (!stands(m, &m->journal->store, stream, seq, buf, &rec) || !stands(m, aside, stream, seq, back, &there)
		    || there.len != rec.len || memcmp(there.base, rec.base, rec.len) != 0)
			return 0;
	return 1;
}

int fzn_mend_take_back(const fzn_mend_t *m, size_t *n)
{
	fzn_record_store_file_t file;
	fzn_record_store_t aside;
	char path[PATH_ROOM];
	struct noted k;
	size_t i;
	int ok;

	if (n)
		*n = 0;
	if (!usable(m) || !n || !load(m->core, &k))
		return 0;
	if (k.state != FZN_MEND_FORKED || !named(path, m->core, FZN_MEND_ASIDE) || !aside_open(m, &file, &aside, 1)) {
		noted_free(&k);
		return 0;
	}
	/* EVERY ONE ASIDE FIRST, and that noted, before any stream loses one. A start cut short
	 * after goes on with the taking back: what the streams still hold is less. */
	ok = 1;
	for (i = 0; ok && i < k.n; i++)
		ok = fzn_node_journal_follow_stream(m->journal, m->self, k.at[i].stream, NULL) == FZN_NODE_JOURNAL_OK;
	if (ok && !all_aside(&k)) {
		for (i = 0; ok && i < k.n; i++) {
			k.at[i].from = k.at[i].after;
			k.at[i].last = fzn_node_journal_received(m->journal, m->self, k.at[i].stream);
			ok = put_aside(m, &file, &aside, k.at[i].stream, k.at[i].after, k.at[i].last);
		}
		ok = ok && dir_synced(path) && dir_synced(m->core) && keep(m->core, &k);
	}
	fzn_record_store_file_close(&file);
	for (i = 0; ok && i < k.n; i++) {
		ok = fzn_node_journal_received(m->journal, m->self, k.at[i].stream) <= k.at[i].after
		     || fzn_node_journal_take_back(m->journal, m->self, k.at[i].stream, k.at[i].after) == FZN_NODE_JOURNAL_OK;
		if (k.at[i].last > k.at[i].after)
			*n += (size_t)(k.at[i].last - k.at[i].after);
	}
	/* OFF THE DISK TOO before that is noted, or they would be there again as the true line. */
	for (i = 0; ok && i < k.n; i++)
		ok = fzn_node_journal_durable(m->journal, m->self, k.at[i].stream);
	if (ok) {
		k.state = FZN_MEND_TAKEN;
		ok = keep(m->core, &k);
	}
	noted_free(&k);
	return ok;
}

/* ONE PUT BACK AS IT WAS, sec 2184: 1 where it is still the stream's next, which
 * it is where nothing came between. Another may have taken it since, and the act
 * signed anew at the same number would be a fork of that one's copy: the next
 * mending learnt the copy as the true line, so that no mending ever taught
 * nothing and the node started again without end. */
static int put_back(const fzn_mend_t *m, uint32_t stream, fzn_record_t rec)
{
	const fzn_journal_entry_t *e = fzn_journal_entry(&m->journal->journal, m->self, stream);
	uint8_t id[FZN_RECORD_ID_LEN];

	return e && fzn_record_seq(rec) == e->received + 1u && (!e->has_head || fzn_record_links(e->head, rec))
	       && fzn_record_id(rec, m->journal->hash, id)
	       && fzn_record_store_put(&m->journal->store, rec) == FZN_RECORD_STORE_OK
	       && fzn_journal_admit_chained(&m->journal->journal, m->self, stream, fzn_record_seq(rec),
	                                    fzn_record_prev(rec), id)
	                  == FZN_JOURNAL_OK;
}

/* THE RECORD STANDS IN THE STREAM under its own number already, as one put back does. */
static int as_it_was(const fzn_mend_t *m, uint32_t stream, fzn_record_t rec)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t there;

	return fzn_record_seq(rec) <= fzn_node_journal_received(m->journal, m->self, stream)
	       && stands(m, &m->journal->store, stream, fzn_record_seq(rec), buf, &there) && there.len == rec.len
	       && memcmp(there.base, rec.base, rec.len) == 0;
}

/* ONE THAT WAS ASIDE AND CANNOT BE READ, or that was lost before: said so at the end, with what is
 * known of it, or where nothing came between, under its own number. */
static int put_lost(const fzn_mend_t *m, uint32_t stream, uint64_t *from, const fzn_journal_lost_t *row, int *wrote)
{
	const fzn_journal_entry_t *e = fzn_journal_entry(&m->journal->journal, m->self, stream);
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_t there;

	*wrote = 0;
	if (e && !row->gone && row->seq <= e->received && stands(m, &m->journal->store, stream, row->seq, buf, &there)
	    && fzn_record_nothing(there) == FZN_RECORD_LOST)
		return 1;
	if (e && !row->gone && row->seq == e->received + 1u
	    && (!e->has_head || fzn_record_ids_link(e->head, row->before))) {
		*wrote = fzn_node_journal_say_lost(m->journal, stream, row->id);
		return *wrote;
	}
	return fzn_node_journal_say_gone(m->journal, stream, from, row, wrote) == FZN_NODE_JOURNAL_OK;
}

/* THE STREAM SAYS THE RECORD IS LOST under its own number, as one put back before this and not on the
 * disk when the power went: here it is. */
static int put_where_lost(const fzn_mend_t *m, uint32_t stream, fzn_record_t rec)
{
	const fzn_journal_lost_t *there = fzn_journal_lost_of(&m->journal->lost, m->self, stream, fzn_record_seq(rec));
	uint8_t bytes[2u + FZN_RECORD_MAX_LEN];
	fzn_journal_lost_t row;

	if (!there || there->gone || fzn_record_nothing(rec))
		return 0;
	row = *there;
	fzn_put_be16(bytes, (uint16_t)rec.len);
	memcpy(bytes + 2, rec.base, rec.len);
	return fzn_node_journal_fill(m->journal, &row, bytes, 2u + rec.len, NULL, NULL) == 1u;
}

/* ONE STREAM PUT AGAIN: what is aside of it, `from` + 1 to `last`. 1, or 0 where a write was
 * refused. `*n` were written this time, and `*lost` of all of them are lost.
 *
 * WHAT IS THERE ALREADY IS KNOWN BY WHAT IT SAYS: by a time before that was cut short, or as
 * another had it. Counting them took whatever else was written meanwhile for them. */
static int put_stream(const fzn_mend_t *m, fzn_record_store_t *aside, const struct noted_stream *k, size_t *n, size_t *lost)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], head[FZN_RECORD_ID_LEN];
	uint64_t seq, from = k->from + 1u;
	fzn_journal_lost_t row;
	fzn_record_t rec;
	uint32_t kind;
	int wrote;

	memcpy(head, FZN_RECORD_ID_UNKNOWN, sizeof(head));
	(void)fzn_node_journal_id_at(m->journal, m->self, k->stream, k->from, head);
	for (seq = k->from + 1u; seq <= k->last; seq++) {
		wrote = 0;
		memset(&row, 0, sizeof(row));
		row.seq = seq;
		memcpy(row.before, head, sizeof(head));
		memcpy(row.id, FZN_RECORD_ID_UNKNOWN, sizeof(row.id));
		if (!stands(m, aside, k->stream, seq, buf, &rec)) {
			/* WHAT THE NEXT ONE SAYS OF IT. */
			if (seq < k->last && stands(m, aside, k->stream, seq + 1u, buf, &rec)) {
				memcpy(row.id, fzn_record_prev(rec), sizeof(row.id));
				row.when = fzn_record_issued_ms(rec);
			}
			memcpy(head, row.id, sizeof(head));
			(*lost)++;
			if (!put_lost(m, k->stream, &from, &row, &wrote))
				return 0;
			*n += (size_t)wrote;
			continue;
		}
		if (!fzn_record_id(rec, m->journal->hash, head))
			return 0;
		kind = fzn_record_nothing(rec);
		if (as_it_was(m, k->stream, rec)) {
			fzn_node_journal_lost_noted(m->journal, rec);
		} else if (put_back(m, k->stream, rec)) {
			fzn_node_journal_lost_noted(m->journal, rec);
			wrote = 1;
		} else if (put_where_lost(m, k->stream, rec)) {
			wrote = 1;
		} else if (kind == FZN_RECORD_LOST || kind == FZN_RECORD_GONE) {
			row.when = fzn_record_issued_ms(rec);
			memcpy(row.id, fzn_record_subject(rec), sizeof(row.id));
			memcpy(row.before, fzn_record_prev(rec), sizeof(row.before));
			row.gone = kind == FZN_RECORD_GONE && fzn_record_gone_read(rec, &row.seq, row.before);
			if (!put_lost(m, k->stream, &from, &row, &wrote))
				return 0;
		} else if (!kind && fzn_node_journal_say_again(m->journal, k->stream, &from, rec, &wrote) != FZN_NODE_JOURNAL_OK) {
			return 0;
		}
		/* A BRIDGE speaks of records below by their numbers: another is written if one is
		 * lacking there now. */
		m->journal->bridge |= kind == FZN_RECORD_BRIDGE;
		*lost += kind == FZN_RECORD_LOST || kind == FZN_RECORD_GONE;
		*n += (size_t)wrote;
	}
	return 1;
}

int fzn_mend_put_again(const fzn_mend_t *m, size_t *n, size_t *lost)
{
	fzn_record_store_file_t file;
	fzn_record_store_t aside;
	struct noted k;
	size_t i, more, seen;
	int ok, taught = 0;

	if (n)
		*n = 0;
	if (lost)
		*lost = 0;
	if (!usable(m) || !n || !lost || !load(m->core, &k))
		return 0;
	if ((k.state != FZN_MEND_TAKEN && k.state != FZN_MEND_PUTTING) || !aside_open(m, &file, &aside, 0)) {
		noted_free(&k);
		return 0;
	}
	/* WHERE THE TRUE LINE ENDS, kept before one is written: a later fork takes back from
	 * there, not from where part of what was learnt since would be put aside as this
	 * host's own. */
	ok = 1;
	if (k.state == FZN_MEND_TAKEN) {
		for (i = 0; ok && i < k.n; i++) {
			ok = fzn_node_journal_durable(m->journal, m->self, k.at[i].stream);
			k.at[i].after = fzn_node_journal_received(m->journal, m->self, k.at[i].stream);
		}
		k.state = FZN_MEND_PUTTING;
		ok = ok && keep(m->core, &k);
	}
	for (i = 0; ok && i < k.n; i++) {
		taught |= k.at[i].after > k.at[i].from;
		ok = put_stream(m, &aside, &k.at[i], n, lost);
	}
	/* ALL OF THEM ON THE DISK AND READ THERE: looked for once more, and none is found wanting. */
	for (i = 0; ok && i < k.n; i++) {
		more = seen = 0;
		ok = k.at[i].last <= k.at[i].from
		     || (fzn_node_journal_durable(m->journal, m->self, k.at[i].stream)
		         && put_stream(m, &aside, &k.at[i], &more, &seen) && !more);
		*n += more;
	}
	if (ok) {
		k.state = FZN_MEND_NOTED;
		k.vain = taught ? 0u : k.vain + 1u;
		for (i = 0; i < k.n; i++) {
			k.at[i].last = 0;
			k.at[i].from = k.at[i].after;
		}
		ok = keep(m->core, &k);
	}
	/* LET GO ONLY THEN: until it is noted done, a start goes on from them. */
	for (i = 0; ok && i < k.n; i++)
		(void)fzn_record_store_file_forget(&file, m->self, k.at[i].stream);
	fzn_record_store_file_close(&file);
	noted_free(&k);
	return ok;
}

int fzn_mend_refuses(const fzn_mend_t *m, const uint8_t issuer[FZN_PUBKEY_LEN], uint32_t stream, uint64_t seq,
                     const uint8_t id[FZN_RECORD_ID_LEN])
{
	static uint8_t buf[FZN_RECORD_MAX_LEN];
	uint8_t aside_id[FZN_RECORD_ID_LEN];
	fzn_record_store_file_t file;
	fzn_record_store_t aside;
	fzn_record_t rec;
	struct noted k;
	uint64_t from = 0, last = 0;
	size_t i;
	int same = 0;

	if (!usable(m) || !m->journal->hash || !issuer || !id || memcmp(issuer, m->self, FZN_PUBKEY_LEN) != 0
	    || !load(m->core, &k))
		return 0;
	for (i = 0; k.state == FZN_MEND_TAKEN && i < k.n; i++)
		if (k.at[i].stream == stream) {
			from = k.at[i].from;
			last = k.at[i].last;
		}
	noted_free(&k);
	if (seq <= from || seq > last || !aside_open(m, &file, &aside, 0))
		return 0;
	same = fzn_record_store_get(&aside, m->self, stream, seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK
	       && fzn_record_id(rec, m->journal->hash, aside_id) && memcmp(aside_id, id, FZN_RECORD_ID_LEN) == 0;
	fzn_record_store_file_close(&file);
	return same;
}

void fzn_mend_over(const char *core)
{
	char path[PATH_ROOM];

	if (named(path, core, FZN_MEND_NOTES))
		(void)unlink(path);
	if (named(path, core, FZN_MEND_ASIDE))
		(void)rmdir(path);
}
