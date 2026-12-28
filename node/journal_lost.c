/* See journal_lost.h. */

#include "journal_lost.h"
#include "journal_place.h"

#include "../wire/generated/journal_lost_record.h"
#include "../wire/generated/journal_lost_record_build.h"

#include <stdlib.h>
#include <string.h>

#define FILE_VERSION 1u
#define FILE_HEAD_LEN 5u
#define ROW_LEN FZN_JOURNAL_LOST_RECORD_FZN_JOURNAL_LOST_ROW_SIZE_FIXED

static int order_of(const uint8_t *key, uint32_t stream, uint64_t at, const fzn_journal_lost_t *b)
{
	const int c = memcmp(key, b->key, FZN_PUBKEY_LEN);

	if (c || stream != b->stream)
		return c ? c : (stream > b->stream) - (stream < b->stream);
	return (at > b->at) - (at < b->at);
}

size_t fzn_journal_lost_from(const fzn_journal_lost_list_t *l, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                             uint64_t at)
{
	size_t low = 0, high = l && key ? l->n : 0u;

	while (low < high) {
		const size_t mid = low + (high - low) / 2u;

		if (order_of(key, stream, at, &l->rows[mid]) > 0)
			low = mid + 1u;
		else
			high = mid;
	}
	return low;
}

fzn_journal_lost_t *fzn_journal_lost_of(const fzn_journal_lost_list_t *l, const uint8_t key[FZN_PUBKEY_LEN],
                                        uint32_t stream, uint64_t at)
{
	const size_t i = fzn_journal_lost_from(l, key, stream, at);

	return l && key && i < l->n && order_of(key, stream, at, &l->rows[i]) == 0 ? &l->rows[i] : NULL;
}

fzn_journal_lost_t *fzn_journal_lost_add(fzn_journal_lost_list_t *l, const fzn_journal_lost_t *row)
{
	const size_t i = l && row ? fzn_journal_lost_from(l, row->key, row->stream, row->at) : 0u;
	fzn_journal_lost_t *r;
	uint64_t found = 0, said = 0;
	int old = 0;

	if (!l || !row)
		return NULL;
	if (i < l->n && order_of(row->key, row->stream, row->at, &l->rows[i]) == 0) {
		found = l->rows[i].found;
		said = l->rows[i].said;
		old = l->rows[i].old;
	} else {
		if (l->n >= l->room) {
			const size_t room = l->n < 8u ? 8u : 2u * l->n;

			if (!(r = realloc(l->rows, room * sizeof(*r))))
				return NULL;
			l->rows = r;
			l->room = room;
		}
		memmove(l->rows + i + 1u, l->rows + i, (l->n - i) * sizeof(*l->rows));
		l->n++;
	}
	l->rows[i] = *row;
	l->rows[i].found = found ? found : row->found;
	l->rows[i].said = said ? said : row->said;
	l->rows[i].old = old || row->old;
	l->unsaved = 1;
	return &l->rows[i];
}

size_t fzn_journal_lost_drop(fzn_journal_lost_list_t *l, const uint8_t key[FZN_PUBKEY_LEN], uint32_t stream,
                             uint64_t from, uint64_t below)
{
	const size_t first = fzn_journal_lost_from(l, key, stream, from), past = fzn_journal_lost_from(l, key, stream, below);

	if (past <= first)
		return 0;
	memmove(l->rows + first, l->rows + past, (l->n - past) * sizeof(*l->rows));
	l->n -= past - first;
	l->unsaved = 1;
	return past - first;
}

int fzn_journal_lost_save(fzn_journal_lost_list_t *l, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                          const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	static const uint8_t unsigned_yet[FZN_SIG_LEN];
	uint8_t *file, *back = NULL;
	uint32_t wrote = 0;
	size_t i, len, back_len = 0;
	int ok = 1;

	if (!l || !path || !own || !sign || !sign->sign || !sign->verify || !hash || l->n > FZN_JOURNAL_LOST_MAX)
		return 0;
	len = FILE_HEAD_LEN + l->n * ROW_LEN + FZN_SIG_LEN;
	if (!(file = malloc(len)))
		return 0;
	for (i = 0; ok && i < l->n; i++) {
		const fzn_journal_lost_t *r = &l->rows[i];

		ok = fzn_journal_lost_record_fzn_journal_lost_row_build(file + FILE_HEAD_LEN + i * ROW_LEN, ROW_LEN, r->key,
		                                                        r->stream, r->at, r->seq, r->id, r->before, r->when,
		                                                        r->gone ? 1u : 0u, r->found, r->said, &wrote)
		     == SITU_OK;
	}
	/* AND READ BACK, as what is about to be written over goes by it. */
	ok = ok
	     && fzn_journal_lost_record_fzn_journal_lost_file_build(file, (uint32_t)len, FILE_VERSION, file + FILE_HEAD_LEN,
	                                                            (uint32_t)(l->n * ROW_LEN), unsigned_yet, &wrote)
	                == SITU_OK
	     && fzn_journal_signed_write(path, file, len, sign, hash)
	     && (back = fzn_journal_signed_read(path, len, len, own, sign, hash, &back_len)) != NULL
	     && memcmp(back, file, len) == 0;
	free(back);
	free(file);
	l->unsaved = !ok;
	return ok;
}

size_t fzn_journal_lost_load(fzn_journal_lost_list_t *l, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                             const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	fzn_journal_lost_t r;
	situ_msg_t msg;
	situ_view_t v, row;
	uint32_t need = 0, n = 0, i;
	uint8_t *file;
	size_t len = 0;
	int ok;

	if (!l
	    || !(file = fzn_journal_signed_read(path, FILE_HEAD_LEN + FZN_SIG_LEN,
	                                        FILE_HEAD_LEN + (uint64_t)FZN_JOURNAL_LOST_MAX * ROW_LEN + FZN_SIG_LEN, own,
	                                        sign, hash, &len)))
		return 0;
	fzn_journal_lost_free(l);
	situ_msg_init(&msg, file, (uint32_t)len);
	ok = fzn_journal_lost_record_fzn_journal_lost_file_required(file, (uint32_t)len, &need) == SITU_OK
	     && need == (uint32_t)len
	     && fzn_journal_lost_record_fzn_journal_lost_file_view(&msg, 0u, (uint32_t)len, &v) == SITU_OK
	     && fzn_journal_lost_record_fzn_journal_lost_file_validate(v) == SITU_OK;
	n = ok ? fzn_journal_lost_record_fzn_journal_lost_file_count_get(v) : 0u;
	for (i = 0; ok && i < n; i++) {
		ok = fzn_journal_lost_record_fzn_journal_lost_file_rows_at(v, i, &row) == SITU_OK;
		if (!ok)
			break;
		memset(&r, 0, sizeof(r));
		memcpy(r.key, fzn_journal_lost_record_fzn_journal_lost_row_key_ptr(row), sizeof(r.key));
		r.stream = fzn_journal_lost_record_fzn_journal_lost_row_stream_get(row);
		r.at = fzn_journal_lost_record_fzn_journal_lost_row_at_get(row);
		r.seq = fzn_journal_lost_record_fzn_journal_lost_row_seq_get(row);
		memcpy(r.id, fzn_journal_lost_record_fzn_journal_lost_row_id_ptr(row), sizeof(r.id));
		memcpy(r.before, fzn_journal_lost_record_fzn_journal_lost_row_before_ptr(row), sizeof(r.before));
		r.when = fzn_journal_lost_record_fzn_journal_lost_row_when_get(row);
		r.gone = fzn_journal_lost_record_fzn_journal_lost_row_gone_get(row);
		r.found = fzn_journal_lost_record_fzn_journal_lost_row_found_get(row);
		r.said = fzn_journal_lost_record_fzn_journal_lost_row_said_get(row);
		r.old = 1;
		ok = fzn_journal_lost_add(l, &r) != NULL;
	}
	free(file);
	if (!ok)
		fzn_journal_lost_free(l);
	l->unsaved = 0;
	return l->n;
}

void fzn_journal_lost_free(fzn_journal_lost_list_t *l)
{
	if (!l)
		return;
	free(l->rows);
	memset(l, 0, sizeof(*l));
}
