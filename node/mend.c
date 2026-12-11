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

struct noted {
	fzn_mend_state_t state;
	size_t n;
	struct {
		uint32_t stream;
		uint64_t after, last;
	} at[STREAMS_MAX];
};

static int named(char out[PATH_ROOM], const char *core, const char *name)
{
	return core && (size_t)snprintf(out, PATH_ROOM, "%s/%s", core, name) < PATH_ROOM;
}

static int load(const char *core, struct noted *k)
{
	char path[PATH_ROOM], line[128];
	unsigned long long after, last;
	unsigned long stream;
	FILE *f;

	memset(k, 0, sizeof(*k));
	if (!named(path, core, FZN_MEND_NOTES) || !(f = fopen(path, "r")))
		return 0;
	if (fgets(line, sizeof(line), f))
		k->state = !strcmp(line, "noted\n")    ? FZN_MEND_NOTED
		           : !strcmp(line, "forked\n") ? FZN_MEND_FORKED
		           : !strcmp(line, "taken\n")  ? FZN_MEND_TAKEN
		                                       : FZN_MEND_NONE;
	while (k->n < STREAMS_MAX && fgets(line, sizeof(line), f)
	       && sscanf(line, "%lu %llu %llu", &stream, &after, &last) == 3) {
		k->at[k->n].stream = (uint32_t)stream;
		k->at[k->n].after = after;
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
	ok = fprintf(f, "%s\n",
	             k->state == FZN_MEND_FORKED  ? "forked"
	             : k->state == FZN_MEND_TAKEN ? "taken"
	                                          : "noted")
	     > 0;
	for (i = 0; i < k->n; i++)
		ok = fprintf(f, "%lu %llu %llu\n", (unsigned long)k->at[i].stream,
		             (unsigned long long)k->at[i].after, (unsigned long long)k->at[i].last)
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
		k.at[k.n++].after = e->received;
	}
	return keep(m->core, &k);
}

int fzn_mend_fork(const fzn_mend_t *m)
{
	struct noted k;

	if (!usable(m) || !load(m->core, &k))
		return 0;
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

int fzn_mend_put_again(const fzn_mend_t *m, uint64_t now, int noted, size_t *n)
{
	uint8_t buf[FZN_RECORD_MAX_LEN], made[FZN_RECORD_MAX_LEN];
	fzn_record_store_file_t file;
	fzn_record_store_t aside;
	struct noted k;
	size_t i, len;
	int ok = 1;

	if (n)
		*n = 0;
	if (!usable(m) || !n || !load(m->core, &k) || k.state != FZN_MEND_TAKEN)
		return 0;
	if (!aside_open(m, &file, &aside, 0))
		return 0;
	for (i = 0; ok && i < k.n; i++) {
		uint64_t seq;

		for (seq = k.at[i].after + 1u; ok && seq <= k.at[i].last; seq++) {
			fzn_record_t rec;
			const fzn_record_store_err_t err
			        = fzn_record_store_get(&aside, m->self, k.at[i].stream, seq, buf, sizeof(buf), &rec);

			/* ABSENT is one written again before a start cut short. */
			if (err == FZN_RECORD_STORE_ERR_ABSENT)
				continue;
			ok = err == FZN_RECORD_STORE_OK
			     && fzn_node_journal_write(m->journal, m->self, k.at[i].stream, m->sign, fzn_record_kind(rec),
			                               fzn_record_subject(rec), fzn_record_body(rec),
			                               fzn_record_body_len(rec), now, made, sizeof(made), &len, NULL)
			                == FZN_NODE_JOURNAL_OK
			     && fzn_record_store_cut(&aside, m->self, k.at[i].stream, seq, seq + 1u)
			                == FZN_RECORD_STORE_OK;
			*n += ok ? 1u : 0u;
		}
	}
	for (i = 0; ok && i < k.n; i++)
		(void)fzn_record_store_file_forget(&file, m->self, k.at[i].stream);
	fzn_record_store_file_close(&file);
	if (!ok)
		return 0;
	if (noted) {
		/* STILL NOBODY'S WORD of it: what is after `after` is this host's
		 * alone, as it was. */
		k.state = FZN_MEND_NOTED;
		for (i = 0; i < k.n; i++)
			k.at[i].last = 0;
		return keep(m->core, &k);
	}
	fzn_mend_over(m->core);
	return 1;
}

void fzn_mend_over(const char *core)
{
	char path[PATH_ROOM];

	if (named(path, core, FZN_MEND_NOTES))
		(void)unlink(path);
	if (named(path, core, FZN_MEND_ASIDE))
		(void)rmdir(path);
}
