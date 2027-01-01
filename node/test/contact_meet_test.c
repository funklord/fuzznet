/* node contact_meet_test -- one contact introduced to another, sec 2284: the rows kept of whom
 * this user asked for and of who was brought here, and what goes between hosts. An in-memory
 * store, no files. */

#include "../contact_meet.h"
#include "../contact_devices.h"
#include "../types.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                         \
	do {                                                                                      \
		checks++;                                                                         \
		if (!(cond)) {                                                                    \
			failures++;                                                               \
			fprintf(stderr, "  FAIL contact_meet_test.c:%d: %s\n", __LINE__, what);   \
		}                                                                                 \
	} while (0)

static struct {
	int live;
	uint8_t slot, key[32], bytes[512];
	size_t len;
} rows[16];

static int row_find(uint8_t slot, const uint8_t key[32])
{
	int i;

	for (i = 0; i < 16; i++)
		if (rows[i].live && rows[i].slot == slot && memcmp(rows[i].key, key, 32) == 0)
			return i;
	return -1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t key[32], const uint8_t *bytes, size_t len)
{
	int at = row_find((uint8_t)slot, key), i;

	(void)ctx;
	for (i = 0; at < 0 && i < 16; i++)
		if (!rows[i].live)
			at = i;
	if (at < 0 || len > sizeof(rows[0].bytes))
		return 0;
	rows[at].live = 1;
	rows[at].slot = (uint8_t)slot;
	memcpy(rows[at].key, key, 32);
	memcpy(rows[at].bytes, bytes, len);
	rows[at].len = len;
	return 1;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t key[32], uint8_t *out, size_t cap, size_t *len)
{
	const int at = row_find((uint8_t)slot, key);

	(void)ctx;
	if (at < 0 || rows[at].len > cap)
		return 0;
	memcpy(out, rows[at].bytes, rows[at].len);
	*len = rows[at].len;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t key[32])
{
	const int at = row_find((uint8_t)slot, key);

	(void)ctx;
	if (at >= 0)
		rows[at].live = 0;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t n = 0;
	int i;

	(void)ctx;
	for (i = 0; i < 16; i++)
		if (rows[i].live && rows[i].slot == (uint8_t)slot) {
			if (n == max)
				return 0;
			memcpy(out + 32u * n++, rows[i].key, 32);
		}
	*count = n;
	return 1;
}

static int counted(void *ctx, const fzn_contact_meet_t *m)
{
	int *n = ctx;

	n[m->brought]++;
	return 1;
}

int main(void)
{
	fzn_persist_ops_t store;
	fzn_contact_meet_t m, got;
	uint8_t who[32], by[32], line[16], request[FZN_CONTACT_REQUEST_MAX], out[FZN_CONTACT_MEET_ASK_MAX + 8u], a[16], b[32];
	const uint8_t *r = NULL;
	size_t n, r_len = 0;
	int kinds[2] = { 0, 0 };

	memset(&store, 0, sizeof(store));
	store.save = mem_save;
	store.load = mem_load;
	store.remove = mem_remove;
	store.list = mem_list;
	memset(who, 0xc1, sizeof(who));
	memset(by, 0xa1, sizeof(by));
	memset(line, 0x77, sizeof(line));
	memset(request, 0x5a, sizeof(request));

	/* THE ROWS: whom this user asked for, and who asks by another, of one person at once. */
	memset(&m, 0, sizeof(m));
	memcpy(m.who, who, 32);
	memcpy(m.by, by, 32);
	memcpy(m.line, line, 16);
	memset(m.nonce, 0x31, sizeof(m.nonce));
	m.expires_at = 9000u;
	strcpy(m.name, "Bob");
	CHECK(fzn_contact_meet_keep(&store, &m) && fzn_contact_meet_get(&store, who, 0, &got) && memcmp(&got, &m, sizeof(m)) == 0,
	      "whom this user asked for was not kept as it was");
	CHECK(!fzn_contact_meet_get(&store, who, 1, &got) && !fzn_contact_meet_get(&store, by, 0, &got), "one never kept was had");
	m.brought = 1;
	m.name[0] = '\0';
	memset(m.line, 0, sizeof(m.line));
	CHECK(fzn_contact_meet_keep(&store, &m) && fzn_contact_meet_get(&store, who, 1, &got) && got.brought && !got.name[0]
	              && fzn_contact_meet_get(&store, who, 0, &got) && !strcmp(got.name, "Bob"),
	      "one who asks took the place of the asking of them");
	CHECK(fzn_contact_meet_each(&store, counted, kinds) && kinds[0] == 1 && kinds[1] == 1, "not each was given");
	CHECK(fzn_contact_meet_drop(&store, who, 1) && !fzn_contact_meet_drop(&store, who, 1) && fzn_contact_meet_get(&store, who, 0, &got),
	      "one let go of took the other, or was there still");
	memset(m.name, 'x', sizeof(m.name));
	CHECK(!fzn_contact_meet_keep(&store, &m), "a name with no end was kept");
	rows[0].bytes[5] ^= 1u;
	CHECK(!fzn_contact_meet_get(&store, who, 0, &got), "a row that is another's was read as this one's");

	/* BETWEEN HOSTS. */
	n = fzn_contact_meet_ask(line, who, request, sizeof(request), out, sizeof(out));
	CHECK(n == FZN_CONTACT_MEET_ASK_MAX && out[0] == FZN_CMD_CONTACTS && out[1] == FZN_CONTACT_DEVICES_MEET_ASK
	              && fzn_contact_meet_ask_read(out, n, a, b, &r, &r_len) && !memcmp(a, line, 16) && !memcmp(b, who, 32)
	              && r_len == sizeof(request) && !memcmp(r, request, r_len),
	      "an asking, its request at its longest, was not read as it was written");
	CHECK(!fzn_contact_meet_ask_read(out, n + 1u, a, b, &r, &r_len) && !fzn_contact_meet_ask_read(out, 40u, a, b, &r, &r_len)
	              && !fzn_contact_meet_bring_read(out, n, &r, &r_len) && !fzn_contact_meet_ask(line, who, request, sizeof(request), out, n - 1u),
	      "one too long, cut short, or for another was read");
	n = fzn_contact_meet_bring(request, 300u, out, sizeof(out));
	CHECK(n == 302u && out[1] == FZN_CONTACT_DEVICES_MEET_BRING && fzn_contact_meet_bring_read(out, n, &r, &r_len) && r_len == 300u
	              && !memcmp(r, request, r_len) && !fzn_contact_meet_ask_read(out, n, a, b, &r, &r_len),
	      "a request brought was not read as it was written");
	for (int met = FZN_CONTACT_MET_NO; met <= FZN_CONTACT_MET_THERE; met++) {
		n = fzn_contact_met_write((fzn_contact_met_t)met, out, sizeof(out));
		CHECK(n == 3u && fzn_contact_met_read(out, n) == met, "an answer was not read as it was written");
	}
	out[2] = 9u;
	CHECK(fzn_contact_met_read(out, 3u) == -1 && fzn_contact_met_read(out, 2u) == -1 && fzn_contact_met_read(NULL, 0u) == -1,
	      "what is no answer was read as one");

	if (failures) {
		fprintf(stderr, "node contact_meet_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node contact_meet_test: all %d checks passed\n", checks);
	return 0;
}
