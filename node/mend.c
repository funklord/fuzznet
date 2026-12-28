/* A restored host's own streams mended: node/mend.h, sec 1764. */
#define _POSIX_C_SOURCE 200809L

#include "mend.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../record/store_file.h"

#define STREAMS_MAX 16u
#define PATH_ROOM 4400u
#define VAIN_MAX 3u

struct noted {
	fzn_mend_state_t state;
	unsigned vain; /* mendings in a row that taught nothing */
	size_t n;
	struct {
		uint32_t stream;
		/* AFTER is where the stream ends as another device has it, LAST the
		 * end of what is aside, and FROM where that began: all of it aside
		 * as FROM + 1 to LAST. */
		uint64_t after, last, from;
	} at[STREAMS_MAX];
};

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
	while (k->n < STREAMS_MAX && fgets(line, sizeof(line), f)
	       && (got = sscanf(line, "%lu %llu %llu %llu", &stream, &after, &last, &from)) >= 3) {
		k->at[k->n].stream = (uint32_t)stream;
		k->at[k->n].after = after;
		k->at[k->n].from = got == 4 ? from : after;
		k->at[k->n++].last = last;
	}
	(void)fclose(f);
	return k->state != FZN_MEND_NONE;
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
		return 1;
	(void)unlink(fresh);
	return 0;
}

fzn_mend_state_t fzn_mend_state(const char *core)
{
	struct noted k;

	(void)load(core, &k);
	return k.state;
}

static int usable(const fzn_mend_t *m)
{
	return m && m->core && m->journal && m->self && m->sign;
}

int fzn_mend_note(const fzn_mend_t *m)
{
	struct noted k;
	size_t i;

	if (!usable(m))
		return 0;
	memset(&k, 0, sizeof(k));
	k.state = FZN_MEND_NOTED;
	for (i = 0; i < m->journal->journal.used; i++) {
		const fzn_journal_entry_t *e = &m->journal->journal.entries[i];

		if (memcmp(e->issuer, m->self, FZN_PUBKEY_LEN) != 0)
			continue;
		if (k.n == STREAMS_MAX)
			return 0;
		k.at[k.n].stream = e->stream;
		k.at[k.n].after = k.at[k.n].from = e->received;
		k.n++;
	}
	return keep(m->core, &k);
}

int fzn_mend_fork(const fzn_mend_t *m)
{
	struct noted k;
	size_t i;
	int gone;

	if (!usable(m) || !load(m->core, &k) || k.state == FZN_MEND_TAKEN || k.state == FZN_MEND_PUTTING)
		return 0;
	gone = k.vain >= VAIN_MAX;
	for (i = 0; i < k.n; i++)
		gone |= fzn_node_journal_base(m->journal, m->self, k.at[i].stream) > k.at[i].after + 1u;
	if (gone) {
		fzn_mend_over(m->core);
		return 0;
	}
	k.state = FZN_MEND_FORKED;
	return keep(m->core, &k);
}

static int aside_open(const fzn_mend_t *m, fzn_record_store_file_t *file, fzn_record_store_t *store, int make)
{
	char path[PATH_ROOM];

	if (!named(path, m->core, FZN_MEND_ASIDE) || (make && mkdir(path, 0700) != 0 && errno != EEXIST))
		return 0;
	return fzn_record_store_init(store, fzn_record_store_file_open(file, path)) == FZN_RECORD_STORE_OK;
}

int fzn_mend_take_back(const fzn_mend_t *m, size_t *n)
{
	uint8_t buf[FZN_RECORD_MAX_LEN];
	fzn_record_store_file_t file;
	fzn_record_store_t aside;
	struct noted k;
	size_t i;

	if (n)
		*n = 0;
	if (!usable(m) || !n || !load(m->core, &k) || k.state != FZN_MEND_FORKED
	    || !aside_open(m, &file, &aside, 1))
		return 0;
	/* EVERY ONE ASIDE FIRST, and how far noted, before any stream loses one.
	 * Taken back already, a stream ends at `after` and has none to give. */
	for (i = 0; i < k.n; i++) {
		uint64_t seq, last;

		if (fzn_node_journal_follow_stream(m->journal, m->self, k.at[i].stream, NULL) != FZN_NODE_JOURNAL_OK)
			goto refused;
		last = fzn_node_journal_received(m->journal, m->self, k.at[i].stream);
		for (seq = k.at[i].after + 1u; seq <= last; seq++) {
			fzn_record_t rec;

			if (fzn_record_store_get(&m->journal->store, m->self, k.at[i].stream, seq, buf, sizeof(buf),
			                         &rec)
			            != FZN_RECORD_STORE_OK
			    || fzn_record_store_put(&aside, rec) != FZN_RECORD_STORE_OK)
				goto refused;
		}
		if (last > k.at[i].last)
			k.at[i].last = last;
	}
	fzn_record_store_file_close(&file);
	if (!keep(m->core, &k))
		return 0;
	for (i = 0; i < k.n; i++) {
		if (fzn_node_journal_take_back(m->journal, m->self, k.at[i].stream, k.at[i].after)
		    != FZN_NODE_JOURNAL_OK)
			return 0;
		if (k.at[i].last > k.at[i].after)
			*n += (size_t)(k.at[i].last - k.at[i].after);
	}
	k.state = FZN_MEND_TAKEN;
	return keep(m->core, &k);
refused:
	fzn_record_store_file_close(&file);
	return 0;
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

	return e && e->has_head && fzn_record_seq(rec) == e->received + 1u
	       && memcmp(fzn_record_prev(rec), e->head, sizeof(e->head)) == 0
	       && m->journal->hash->hash(m->journal->hash->ctx, id, sizeof(id), rec.base, rec.len)
	       && fzn_record_store_put(&m->journal->store, rec) == FZN_RECORD_STORE_OK
	       && fzn_journal_admit_chained(&m->journal->journal, m->self, stream, fzn_record_seq(rec),
	                                    fzn_record_prev(rec), id)
	                  == FZN_JOURNAL_OK;
}

int fzn_mend_put_again(const fzn_mend_t *m, uint64_t now, size_t *n)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], made[FZN_RECORD_MAX_LEN];
	fzn_record_store_file_t file;
	fzn_record_store_t aside;
	struct noted k;
	size_t i, len;
	int ok = 1, taught = 0;

	if (n)
		*n = 0;
	if (!usable(m) || !n || !load(m->core, &k) || (k.state != FZN_MEND_TAKEN && k.state != FZN_MEND_PUTTING)
	    || !aside_open(m, &file, &aside, 0))
		return 0;
	/* WHERE THE TRUE LINE ENDS, kept before one is written: what a stream holds
	 * past it is then how many have been, whatever cut the last time short. And
	 * a later fork takes back from there, not from where part of what was learnt
	 * since would be put aside as this host's own. */
	if (k.state == FZN_MEND_TAKEN) {
		for (i = 0; i < k.n; i++)
			k.at[i].after = fzn_node_journal_received(m->journal, m->self, k.at[i].stream);
		k.state = FZN_MEND_PUTTING;
		if (!keep(m->core, &k)) {
			fzn_record_store_file_close(&file);
			return 0;
		}
	}
	for (i = 0; ok && i < k.n; i++) {
		const uint64_t have = fzn_node_journal_received(m->journal, m->self, k.at[i].stream);
		uint64_t seq = k.at[i].from + 1u + (have > k.at[i].after ? have - k.at[i].after : 0u);

		taught |= k.at[i].after > k.at[i].from;
		for (; ok && seq <= k.at[i].last; seq++) {
			fzn_record_t rec;

			ok = fzn_record_store_get(&aside, m->self, k.at[i].stream, seq, buf, sizeof(buf), &rec)
			             == FZN_RECORD_STORE_OK
			     && (put_back(m, k.at[i].stream, rec)
			         || fzn_node_journal_write(m->journal, m->self, k.at[i].stream, m->sign, fzn_record_kind(rec),
			                                   fzn_record_subject(rec), fzn_record_body(rec),
			                                   fzn_record_body_len(rec), now, made, sizeof(made), &len, NULL)
			                    == FZN_NODE_JOURNAL_OK);
			*n += ok ? 1u : 0u;
		}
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
	size_t i;
	int same = 0;

	if (!usable(m) || !m->journal->hash || !issuer || !id || memcmp(issuer, m->self, FZN_PUBKEY_LEN) != 0
	    || !load(m->core, &k)
	    || k.state != FZN_MEND_TAKEN)
		return 0;
	for (i = 0; i < k.n && k.at[i].stream != stream; i++)
		;
	if (i == k.n || seq <= k.at[i].from || seq > k.at[i].last || !aside_open(m, &file, &aside, 0))
		return 0;
	same = fzn_record_store_get(&aside, m->self, stream, seq, buf, sizeof(buf), &rec) == FZN_RECORD_STORE_OK
	       && m->journal->hash->hash(m->journal->hash->ctx, aside_id, sizeof(aside_id), rec.base, rec.len)
	       && memcmp(aside_id, id, FZN_RECORD_ID_LEN) == 0;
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
