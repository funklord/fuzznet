/* See message_keys.h. */

#include "message_keys.h"
#include "journal_place.h"

#include "../wire/generated/message_keys_record.h"
#include "../wire/generated/message_keys_record_build.h"

#include <stdlib.h>
#include <string.h>

#define FILE_VERSION 1u
#define MARK_LEN FZN_MESSAGE_KEYS_RECORD_FZN_MESSAGE_KEYS_MARK_SIZE_FIXED
#define PLACE_LEN FZN_MESSAGE_KEYS_RECORD_FZN_MESSAGE_KEYS_PLACE_SIZE_FIXED
#define FILE_LEAST FZN_MESSAGE_KEYS_RECORD_FZN_MESSAGE_KEYS_FILE_SIZE_MIN
#define FILE_MOST FZN_MESSAGE_KEYS_RECORD_FZN_MESSAGE_KEYS_FILE_SIZE_MAX
#define MARKS_AT 5u

static int order_of(const uint8_t *contact, uint32_t epoch, const uint8_t *device, const fzn_message_keys_place_t *b)
{
	const int c = memcmp(contact, b->contact, FZN_PUBKEY_LEN);

	if (c)
		return c;
	return epoch != b->epoch ? (epoch > b->epoch ? 1 : -1) : memcmp(device, b->device, FZN_PUBKEY_LEN);
}

static int room_for_one(fzn_message_keys_t *k)
{
	const size_t room = k->room ? 2u * k->room : 64u;
	fzn_message_keys_place_t *more;

	if (k->n < k->room)
		return 1;
	if (!(more = realloc(k->rows, room * sizeof(*more))))
		return 0;
	k->rows = more;
	k->room = room;
	return 1;
}

void fzn_message_keys_note(fzn_message_keys_t *k, const uint8_t contact[FZN_PUBKEY_LEN], uint32_t epoch,
                           const uint8_t device[FZN_PUBKEY_LEN], uint64_t seq)
{
	fzn_message_keys_place_t *p;
	size_t low = 0, high;

	if (!k || !contact || !device)
		return;
	high = k->n;
	if (k->last < k->n && order_of(contact, epoch, device, &k->rows[k->last]) == 0)
		low = high = k->last;
	while (low < high) {
		const size_t mid = low + (high - low) / 2u;

		if (order_of(contact, epoch, device, &k->rows[mid]) > 0)
			low = mid + 1u;
		else
			high = mid;
	}
	k->last = low;
	if (low < k->n && order_of(contact, epoch, device, &k->rows[low]) == 0) {
		if (k->rows[low].newest < seq)
			k->rows[low].newest = seq;
		return;
	}
	if (!room_for_one(k)) {
		k->lost = 1;
		return;
	}
	p = &k->rows[low];
	memmove(p + 1, p, (k->n++ - low) * sizeof(*p));
	memset(p, 0, sizeof(*p));
	memcpy(p->contact, contact, FZN_PUBKEY_LEN);
	p->epoch = epoch;
	memcpy(p->device, device, FZN_PUBKEY_LEN);
	p->newest = seq;
}

const fzn_message_keys_mark_t *fzn_message_keys_mark_of(const fzn_message_keys_t *k,
                                                        const uint8_t device[FZN_PUBKEY_LEN])
{
	size_t i;

	for (i = 0; k && device && i < k->n_marks; i++)
		if (memcmp(k->marks[i].device, device, FZN_PUBKEY_LEN) == 0)
			return &k->marks[i];
	return NULL;
}

void fzn_message_keys_device(fzn_message_keys_t *k, const uint8_t device[FZN_PUBKEY_LEN], int believed,
                             uint64_t base)
{
	size_t i, n = 0;

	if (!k || !device)
		return;
	for (i = 0; i < k->n; i++) {
		fzn_message_keys_place_t *p = &k->rows[i];

		if (p->told == FZN_MESSAGE_KEYS_WAITS && memcmp(p->device, device, FZN_PUBKEY_LEN) == 0) {
			if (!believed || p->newest < base)
				continue;
			p->told = FZN_MESSAGE_KEYS_UNTOLD;
			k->untold++;
		}
		k->rows[n++] = *p;
	}
	k->n = n;
	k->last = 0;
}

const fzn_message_keys_place_t *fzn_message_keys_next(fzn_message_keys_t *k)
{
	while (k && k->untold && k->n) {
		/* ROUND AGAIN, as a row noted meanwhile moves those after it. */
		if (k->at >= k->n)
			k->at = 0;
		if (k->rows[k->at++].told == FZN_MESSAGE_KEYS_UNTOLD) {
			k->rows[k->at - 1u].told = FZN_MESSAGE_KEYS_TOLD;
			k->untold--;
			return &k->rows[k->at - 1u];
		}
	}
	return NULL;
}

void fzn_message_keys_again(fzn_message_keys_t *k)
{
	size_t i;

	for (i = 0; k && i < k->n; i++)
		if (k->rows[i].told == FZN_MESSAGE_KEYS_TOLD) {
			k->rows[i].told = FZN_MESSAGE_KEYS_UNTOLD;
			k->untold++;
		}
}

int fzn_message_keys_save(const fzn_message_keys_t *k, const fzn_message_keys_mark_t *marks, size_t n,
                          const char *path, const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	static const uint8_t unsigned_yet[FZN_SIG_LEN];
	uint8_t *file, *at, *places;
	uint32_t wrote = 0;
	size_t i;
	int ok;

	if (!k || k->lost || (n && !marks) || !path || !sign || !sign->sign || !hash || n > FZN_MESSAGE_KEYS_MARKS_MAX
	    || k->n > FZN_MESSAGE_KEYS_MAX || !(file = malloc(FILE_LEAST + n * MARK_LEN + k->n * PLACE_LEN)))
		return 0;
	/* THE ROWS WRITTEN WHERE THE FILE HOLDS THEM, and the file built round them. */
	for (i = 0, at = file + MARKS_AT; i < n; i++, at += MARK_LEN)
		(void)fzn_message_keys_record_fzn_message_keys_mark_build(at, MARK_LEN, marks[i].device, marks[i].seq,
		                                                          marks[i].id, &wrote);
	at += 4u; /* how many places */
	for (i = 0, places = at; i < k->n; i++, at += PLACE_LEN)
		(void)fzn_message_keys_record_fzn_message_keys_place_build(at, PLACE_LEN, k->rows[i].contact, k->rows[i].epoch,
		                                                           k->rows[i].device, k->rows[i].newest, &wrote);
	ok = fzn_message_keys_record_fzn_message_keys_file_build(
	             file, (uint32_t)(at + FZN_SIG_LEN - file), FILE_VERSION, file + MARKS_AT, (uint32_t)(n * MARK_LEN),
	             places, (uint32_t)(k->n * PLACE_LEN), unsigned_yet, &wrote)
	             == SITU_OK
	     && fzn_journal_signed_write(path, file, wrote, sign, hash);
	free(file);
	return ok;
}

int fzn_message_keys_load(fzn_message_keys_t *k, const char *path, const uint8_t own[FZN_PUBKEY_LEN],
                          const fzn_sign_ops_t *sign, const fzn_hash_ops_t *hash)
{
	situ_msg_t msg;
	situ_view_t v, row;
	uint32_t need = 0, i, n_marks = 0, n = 0;
	uint8_t *file;
	size_t len = 0;
	int ok;

	if (!k || k->n || k->n_marks
	    || !(file = fzn_journal_signed_read(path, FILE_LEAST, FILE_MOST, own, sign, hash, &len)))
		return 0;
	situ_msg_init(&msg, file, (uint32_t)len);
	ok = fzn_message_keys_record_fzn_message_keys_file_required(file, (uint32_t)len, &need) == SITU_OK
	     && need == (uint32_t)len
	     && fzn_message_keys_record_fzn_message_keys_file_view(&msg, 0u, (uint32_t)len, &v) == SITU_OK
	     && fzn_message_keys_record_fzn_message_keys_file_validate(v) == SITU_OK;
	if (ok) {
		n_marks = fzn_message_keys_record_fzn_message_keys_file_n_marks_get(v);
		n = fzn_message_keys_record_fzn_message_keys_file_n_places_get(v);
		k->marks = calloc((size_t)n_marks + 1u, sizeof(*k->marks));
		k->rows = calloc((size_t)n + 1u, sizeof(*k->rows));
		k->room = (size_t)n + 1u;
		ok = k->marks && k->rows;
	}
	for (i = 0; ok && i < n_marks; i++) {
		ok = fzn_message_keys_record_fzn_message_keys_file_marks_at(v, i, &row) == SITU_OK;
		if (!ok)
			break;
		memcpy(k->marks[i].device, fzn_message_keys_record_fzn_message_keys_mark_device_ptr(row), FZN_PUBKEY_LEN);
		k->marks[i].seq = fzn_message_keys_record_fzn_message_keys_mark_seq_get(row);
		memcpy(k->marks[i].id, fzn_message_keys_record_fzn_message_keys_mark_id_ptr(row), FZN_RECORD_ID_LEN);
	}
	for (i = 0; ok && i < n; i++) {
		fzn_message_keys_place_t *p = &k->rows[i];

		ok = fzn_message_keys_record_fzn_message_keys_file_places_at(v, i, &row) == SITU_OK;
		if (!ok)
			break;
		memcpy(p->contact, fzn_message_keys_record_fzn_message_keys_place_contact_ptr(row), FZN_PUBKEY_LEN);
		p->epoch = fzn_message_keys_record_fzn_message_keys_place_epoch_get(row);
		memcpy(p->device, fzn_message_keys_record_fzn_message_keys_place_device_ptr(row), FZN_PUBKEY_LEN);
		p->newest = fzn_message_keys_record_fzn_message_keys_place_newest_get(row);
		p->told = FZN_MESSAGE_KEYS_WAITS;
		/* IN ORDER, as they are looked up. */
		ok = !i || order_of(p->contact, p->epoch, p->device, p - 1) > 0;
	}
	free(file);
	if (!ok) {
		fzn_message_keys_free(k);
		return 0;
	}
	k->n_marks = n_marks;
	k->n = n;
	return 1;
}

void fzn_message_keys_free(fzn_message_keys_t *k)
{
	if (!k)
		return;
	free(k->marks);
	free(k->rows);
	memset(k, 0, sizeof(*k));
}
