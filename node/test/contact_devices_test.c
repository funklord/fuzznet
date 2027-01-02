/* node contact_devices_test -- a contact's devices, sec 614: the entry's
 * encoding, what makes one hold, and the store. A stub signature keyed by a
 * key's first byte, as routing_test's, since what is tested is which key
 * signed, not the curve. */

#include "../contact_devices.h"
#include "../../record/record.h"
#include "../../state/setting.h"
#include "../../wire/status.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                       \
	do {                                                                                    \
		checks++;                                                                       \
		if (!(cond)) {                                                                  \
			failures++;                                                             \
			fprintf(stderr, "  FAIL contact_devices_test.c:%d: %s\n", __LINE__, what); \
		}                                                                               \
	} while (0)

static void mac(uint8_t out[FZN_SIG_LEN], uint8_t key, const uint8_t *msg, size_t len)
{
	uint64_t h = 0xcbf29ce484222325ull ^ key;
	size_t i;

	for (i = 0; i < len; i++)
		h = (h ^ msg[i]) * 0x100000001b3ull;
	for (i = 0; i < FZN_SIG_LEN; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 56);
	}
}

static uint8_t signing_as;

static int stub_sign(void *ctx, uint8_t sig[FZN_SIG_LEN], const uint8_t *msg, size_t len)
{
	(void)ctx;
	mac(sig, signing_as, msg, len);
	return 1;
}

static int stub_verify(void *ctx, const uint8_t pk[FZN_PUBKEY_LEN], const uint8_t *msg, size_t len,
                       const uint8_t sig[FZN_SIG_LEN])
{
	uint8_t want[FZN_SIG_LEN];

	(void)ctx;
	mac(want, pk[0], msg, len);
	return memcmp(want, sig, FZN_SIG_LEN) == 0;
}

static const fzn_sign_ops_t SIGN = { stub_verify, stub_sign, NULL };

/* ---- a store ------------------------------------------------------------ */

#define ROWS 32u

static struct {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[32];
	/* A WHOLE PIECE OF DISOWNS, sec 2062, the largest row kept here. */
	uint8_t bytes[FZN_CONTACT_DEVICE_MAX > 4096u ? FZN_CONTACT_DEVICE_MAX : 4096u];
	size_t len;
} rows[ROWS];

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && slot == rows[i].slot
		    && memcmp(rows[i].subject, subject, 32u) == 0 && rows[i].len <= cap) {
			memcpy(out, rows[i].bytes, rows[i].len);
			*len = rows[i].len;
			return 1;
		}
	return 0;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	size_t i, free_one = ROWS;

	(void)ctx;
	if ((slot != FZN_PERSIST_CONTACT_DEVICE && slot != FZN_PERSIST_CONTACT_REVOCATION
	     && slot != FZN_PERSIST_CONTACT_ESTATE && slot != FZN_PERSIST_CONTACT_HEARD && slot != FZN_PERSIST_LINE_FROM)
	    || len > sizeof(rows[0].bytes))
		return 0;
	for (i = 0; i < ROWS; i++) {
		if (rows[i].used && rows[i].slot == slot && memcmp(rows[i].subject, subject, 32u) == 0)
			break;
		if (!rows[i].used && free_one == ROWS)
			free_one = i;
	}
	if (i == ROWS)
		i = free_one;
	if (i == ROWS)
		return 0;
	rows[i].used = 1;
	rows[i].slot = slot;
	memcpy(rows[i].subject, subject, 32u);
	memcpy(rows[i].bytes, bytes, len);
	rows[i].len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	size_t i, n = 0;

	(void)ctx;
	if (slot != FZN_PERSIST_CONTACT_DEVICE && slot != FZN_PERSIST_CONTACT_REVOCATION
	    && slot != FZN_PERSIST_CONTACT_ESTATE && slot != FZN_PERSIST_CONTACT_HEARD)
		return 0;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && rows[i].slot == slot) {
			if (n == max)
				return 0;
			memcpy(out + 32u * n++, rows[i].subject, 32u);
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	size_t i;

	(void)ctx;
	for (i = 0; i < ROWS; i++)
		if (rows[i].used && slot == rows[i].slot
		    && memcmp(rows[i].subject, subject, 32u) == 0)
			rows[i].used = 0;
	return 1;
}

static const fzn_persist_ops_t STORE = { mem_load, mem_save, mem_list, mem_remove, NULL, NULL, NULL };

/* ---- fixtures ----------------------------------------------------------- */

static uint8_t owner[32], phone[32], other[32];
static fzn_cap_id_t member, share;

/* `d` for `host`, owned by `owner`, its record dated `at`. */
static void device(fzn_contact_device_t *d, const uint8_t host[32], uint64_t at)
{
	uint8_t agree[FZN_PREKEY_LEN];

	memset(d, 0, sizeof(*d));
	memcpy(d->owner, owner, 32u);
	memset(agree, host[0] ^ 0x5au, sizeof(agree));
	signing_as = host[0];
	(void)fzn_prekey_issue(host, agree, at, &SIGN, d->record);
}

/* The owner's chain to `host` for `cap`, one hop. */
static void granted(fzn_contact_device_t *d, const uint8_t host[32], const fzn_cap_id_t *cap)
{
	signing_as = owner[0];
	d->hop_count = fzn_chain_mint(owner, host, cap, 100u, FZN_NO_EXPIRY, 0, &SIGN, d->hops[0])
	                               == FZN_CHAIN_OK
	                       ? 1u
	                       : 0u;
}

static void test_an_entry_round_trips(void)
{
	static fzn_contact_device_t d, back;
	static uint8_t bytes[FZN_CONTACT_DEVICE_MAX];
	size_t len = 0;

	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	memcpy(d.address, "host-1.example", 14u);
	d.address_len = 14u;
	d.port = 47000u;
	CHECK(fzn_contact_device_encode(&d, bytes, sizeof(bytes), &len) == FZN_CONTACT_DEVICE_OK
	              && len == FZN_CONTACT_DEVICE_HEAD_LEN + 1u + 14u + 2u + 1u + FZN_HOP_LEN
	              && fzn_contact_device_decode(bytes, len, &back) == FZN_CONTACT_DEVICE_OK
	              && memcmp(back.owner, owner, 32u) == 0
	              && memcmp(fzn_contact_device_key(&back), phone, 32u) == 0
	              && back.address_len == 14u && memcmp(back.address, "host-1.example", 14u) == 0
	              && back.port == 47000u && back.hop_count == 1u
	              && memcmp(back.hops[0], d.hops[0], FZN_HOP_LEN) == 0,
	      "an entry with an address and a chain decodes to itself");
	CHECK(fzn_contact_device_decode(bytes, len - 1u, &back) == FZN_CONTACT_DEVICE_ERR_SHAPE
	              && (bytes[len] = 0, fzn_contact_device_decode(bytes, len + 1u, &back))
	                         == FZN_CONTACT_DEVICE_ERR_SHAPE,
	      "an entry a byte short or long decodes");
	bytes[0] = 2u;
	CHECK(fzn_contact_device_decode(bytes, len, &back) == FZN_CONTACT_DEVICE_ERR_SHAPE,
	      "another version decodes");
	d.port = 0u;
	CHECK(fzn_contact_device_encode(&d, bytes, sizeof(bytes), &len)
	              == FZN_CONTACT_DEVICE_ERR_MALFORMED,
	      "an address with no port encodes");
	d.port = 1u;
	memcpy(d.address, "a b", 3u);
	d.address_len = 3u;
	CHECK(fzn_contact_device_encode(&d, bytes, sizeof(bytes), &len)
	              == FZN_CONTACT_DEVICE_ERR_MALFORMED,
	      "an address with a space encodes");
	d.address_len = 0u;
	d.port = 0u;
	CHECK(fzn_contact_device_encode(&d, bytes, sizeof(bytes), &len) == FZN_CONTACT_DEVICE_OK
	              && (bytes[FZN_CONTACT_DEVICE_HEAD_LEN + 2u] = 9u,
	                  fzn_contact_device_decode(bytes, len, &back))
	                         == FZN_CONTACT_DEVICE_ERR_SHAPE,
	      "a port with no address decodes");
}

static void test_what_makes_one_hold(void)
{
	static fzn_contact_device_t d;

	device(&d, owner, 1000u);
	CHECK(fzn_contact_device_verify(&d, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_OK,
	      "the owner's own record, no chain, did not hold");
	device(&d, phone, 1000u);
	CHECK(fzn_contact_device_verify(&d, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "another key with no chain held");
	granted(&d, phone, &member);
	CHECK(fzn_contact_device_verify(&d, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_OK,
	      "a member by the owner's chain did not hold");
	granted(&d, phone, &share);
	CHECK(fzn_contact_device_verify(&d, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a key the owner granted another capability -- a contact of theirs -- held");
	granted(&d, other, &member);
	CHECK(fzn_contact_device_verify(&d, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a record carried with a chain to another key held");
	granted(&d, phone, &member);
	memcpy(d.owner, other, 32u);
	CHECK(fzn_contact_device_verify(&d, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "an entry naming another owner than its chain's held");
	memcpy(d.owner, owner, 32u);
	d.record[FZN_PREKEY_OFF_PREKEY] ^= 1u;
	CHECK(fzn_contact_device_verify(&d, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a record whose prekey was changed after signing held");
}

static void test_the_store(void)
{
	static fzn_contact_device_t d, got, list[FZN_CONTACT_DEVICES_MAX];
	size_t count = 0;

	memset(rows, 0, sizeof(rows));
	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	CHECK(fzn_contact_device_keep(&STORE, &d) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_device_get(&STORE, phone, &got) == FZN_CONTACT_DEVICE_OK
	              && got.hop_count == 1u && got.port == 0u,
	      "a device kept reads back");
	memcpy(d.address, "10.0.0.2", 8u);
	d.address_len = 8u;
	d.port = 47000u;
	CHECK(fzn_contact_device_keep(&STORE, &d) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_device_get(&STORE, phone, &got) == FZN_CONTACT_DEVICE_OK
	              && got.port == 47000u,
	      "the same record with an address replaces it");
	device(&d, phone, 900u);
	granted(&d, phone, &member);
	CHECK(fzn_contact_device_keep(&STORE, &d) == FZN_CONTACT_DEVICE_ERR_STALE
	              && fzn_contact_device_get(&STORE, phone, &got) == FZN_CONTACT_DEVICE_OK
	              && got.port == 47000u,
	      "an older record replaced the newer");
	device(&d, owner, 1000u);
	CHECK(fzn_contact_device_keep(&STORE, &d) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_device_list(&STORE, list, FZN_CONTACT_DEVICES_MAX, &count)
	                         == FZN_CONTACT_DEVICE_OK
	              && count == 2u,
	      "two devices list");
	/* A ROW UNDER ANOTHER KEY is one nobody kept. */
	memcpy(rows[0].subject, other, 32u);
	CHECK(fzn_contact_device_get(&STORE, other, &got) == FZN_CONTACT_DEVICE_ERR_ABSENT
	              && fzn_contact_device_list(&STORE, list, FZN_CONTACT_DEVICES_MAX, &count)
	                         == FZN_CONTACT_DEVICE_OK
	              && count == 1u,
	      "a row filed under another device's key read as that device");
	CHECK(fzn_contact_device_remove(&STORE, owner) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_device_get(&STORE, owner, &got) == FZN_CONTACT_DEVICE_ERR_ABSENT
	              && fzn_contact_device_remove(&STORE, owner) == FZN_CONTACT_DEVICE_ERR_ABSENT,
	      "a device removed is gone, and removing it again says so");
}

/* ---- the messages -------------------------------------------------------- */

/* THE ANSWERER: five hosts with full chains, so a page holds two; KEPT is
 * not answered. `mode` 1 echoes another `from`; 2 adds a trailing byte. */
static fzn_contact_device_t hosts[5];
static int mode;
static size_t taken_n, offered_n;

static int hosts_at(void *ctx, size_t i, fzn_contact_device_t *out)
{
	(void)ctx;
	if (i >= 5u)
		return 0;
	*out = hosts[i];
	return 1;
}

static int take_offer(void *ctx, const fzn_contact_device_t *d)
{
	(void)ctx;
	offered_n++;
	return memcmp(fzn_contact_device_key(d), phone, 32u) == 0;
}

static int link(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                size_t reply_cap, size_t *reply_len)
{
	size_t n;

	(void)ctx;
	n = fzn_contact_devices_offer_answer(request, request_len, take_offer, NULL, reply,
	                                     reply_cap);
	if (!n)
		n = fzn_contact_devices_query_answer(request, request_len, hosts_at, NULL, NULL, NULL,
		                                     reply, reply_cap);
	if (!n)
		return 0;
	if (mode == 1 && reply[1] == FZN_CONTACT_DEVICES_LIST)
		reply[2] ^= 1u;
	if (mode == 2 && n < reply_cap)
		reply[n++] = 0u;
	*reply_len = n;
	return 1;
}

static void take(void *ctx, const fzn_contact_device_t *d)
{
	(void)ctx;
	(void)d;
	taken_n++;
}

/* ---- AT THOUSANDS, sec 704 --------------------------------------------- *
 *
 * A store of 5000 rows that walks, past the generic fallback's room: every
 * contact's devices together were once read into 128, and past it the
 * listing failed and delivery to every contact stopped with nothing said. */
#define BIG_ROWS 5000u
static struct {
	uint8_t subject[FZN_PUBKEY_LEN];
	uint8_t bytes[FZN_CONTACT_DEVICE_MAX];
	size_t len;
} big[BIG_ROWS];
static size_t big_used;

static int big_find(const uint8_t *subject)
{
	size_t i;

	for (i = 0; i < big_used; i++)
		if (memcmp(big[i].subject, subject, FZN_PUBKEY_LEN) == 0)
			return (int)i;
	return -1;
}

static int big_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out,
                    size_t cap, size_t *len)
{
	int i = big_find(subject);

	(void)ctx;
	(void)slot;
	if (i < 0 || big[i].len > cap)
		return 0;
	memcpy(out, big[i].bytes, big[i].len);
	*len = big[i].len;
	return 1;
}

static int big_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject,
                    const uint8_t *bytes, size_t len)
{
	int i = big_find(subject);

	(void)ctx;
	(void)slot;
	if (i < 0) {
		if (big_used == BIG_ROWS || len > sizeof(big[0].bytes))
			return 0;
		i = (int)big_used++;
		memcpy(big[i].subject, subject, FZN_PUBKEY_LEN);
	}
	memcpy(big[i].bytes, bytes, len);
	big[i].len = len;
	return 1;
}

static int big_each(void *ctx, fzn_persist_slot_t slot,
                    int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]), void *arg)
{
	size_t i;

	(void)ctx;
	(void)slot;
	for (i = 0; i < big_used; i++)
		if (!fn(arg, big[i].subject))
			break;
	return 1;
}

static void test_thousands_of_devices(void)
{
	static fzn_contact_device_t d, list[BIG_ROWS];
	fzn_persist_ops_t store;
	uint8_t host[32];
	size_t k, kept = 0, count = 0;

	memset(&store, 0, sizeof(store));
	store.load = big_load;
	store.save = big_save;
	store.each = big_each;
	big_used = 0;
	for (k = 0; k < 4500u; k++) {
		memcpy(host, phone, sizeof(host));
		host[1] = (uint8_t)k;
		host[2] = (uint8_t)(k >> 8);
		device(&d, host, 1000u);
		kept += fzn_contact_device_keep(&store, &d) == FZN_CONTACT_DEVICE_OK;
	}
	CHECK(kept == 4500u, "fixture: 4500 devices kept");
	CHECK(fzn_contact_device_list(&store, list, FZN_CONTACT_DEVICES_MAX, &count)
	                      == FZN_CONTACT_DEVICE_ERR_ROOM
	              && count == 4500u,
	      "4500 devices in room for 128 did not answer room with the count");
	CHECK(fzn_contact_device_list(&store, list, BIG_ROWS, &count) == FZN_CONTACT_DEVICE_OK
	              && count == 4500u,
	      "4500 devices did not list into room for them");
}

static void test_the_messages(void)
{
	static fzn_contact_device_t d;
	size_t i, h, count = 0;

	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	offered_n = 0;
	CHECK(fzn_contact_devices_offer(&d, link, NULL) == 1 && offered_n == 1u,
	      "an offer reached the answerer and was taken");
	device(&d, other, 1000u);
	CHECK(fzn_contact_devices_offer(&d, link, NULL) == 0, "an offer refused read as taken");

	for (i = 0; i < 5u; i++) {
		uint8_t key[32];

		memset(key, 0x60 + (int)i, sizeof(key));
		device(&hosts[i], key, 1000u);
		memcpy(hosts[i].address, "10.0.0.1", 8u);
		hosts[i].address_len = 8u;
		hosts[i].port = (uint16_t)(47000u + i);
		signing_as = owner[0];
		for (h = 0; h < FZN_CHAIN_MAX_HOPS; h++)
			(void)fzn_chain_mint(owner, key, &member, 100u, FZN_NO_EXPIRY, 0, &SIGN,
			                     hosts[i].hops[h]);
		hosts[i].hop_count = FZN_CHAIN_MAX_HOPS;
	}
	mode = 0;
	taken_n = 0;
	CHECK(fzn_contact_devices_query(FZN_CONTACT_DEVICES_HOSTS, link, NULL, take, NULL, &count)
	              && count == 5u && taken_n == 5u,
	      "five of the largest entries, over pages, all arrived once");
	/* BY STEPS, sec 636: the same pages, each answer handed in; and no
	 * answer ending it. */
	{
		static uint8_t page[FZN_CONTACT_DEVICES_REPLY_MAX];
		fzn_contact_devices_querying_t q;
		uint8_t req[FZN_CONTACT_DEVICES_QUERY_LEN];
		size_t req_len = 0, page_len, pages = 0;
		int ok, done = 0;

		taken_n = 0;
		ok = fzn_contact_devices_query_begin(&q, FZN_CONTACT_DEVICES_HOSTS, take, NULL, req,
		                                     sizeof(req), &req_len);
		while (ok && !done && pages++ < 16u) {
			page_len = 0;
			(void)link(NULL, req, req_len, page, sizeof(page), &page_len);
			ok = fzn_contact_devices_query_step(&q, page, page_len, req, sizeof(req), &req_len,
			                                    &done);
		}
		CHECK(ok && done && pages > 1u && q.count == 5u && taken_n == 5u,
		      "the devices queried by steps, over pages, are not the five");
		CHECK(fzn_contact_devices_query_begin(&q, FZN_CONTACT_DEVICES_HOSTS, take, NULL, req,
		                                      sizeof(req), &req_len)
		              && !fzn_contact_devices_query_step(&q, NULL, 0, req, sizeof(req),
		                                                 &req_len, &done)
		              && done
		              && !fzn_contact_devices_query_step(&q, page, 8, req, sizeof(req),
		                                                 &req_len, &done),
		      "a devices query with no answer did not end, refusing a step after");
	}
	taken_n = 0;
	CHECK(!fzn_contact_devices_query(FZN_CONTACT_DEVICES_KEPT, link, NULL, take, NULL, &count)
	              && taken_n == 0u,
	      "a list the answerer does not answer read as one");
	mode = 1;
	CHECK(!fzn_contact_devices_query(FZN_CONTACT_DEVICES_HOSTS, link, NULL, take, NULL, &count),
	      "a page answering another `from` was taken");
	mode = 2;
	CHECK(!fzn_contact_devices_query(FZN_CONTACT_DEVICES_HOSTS, link, NULL, take, NULL, &count),
	      "a page with a trailing byte was taken");
	CHECK(fzn_contact_devices_offer(&d, link, NULL) == -1,
	      "a TAKEN with a trailing byte was read as an answer");
	mode = 0;
}

/* ---- a contact's revocations, sec 776 ------------------------------------ */

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0x84222325cbf29ce4ull;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 40);
	}
	return 1;
}

static const fzn_hash_ops_t HASH = { mix_hash, NULL };

/* ---- a listing by sums, sec 2140 ------------------------------------------ */

#define MANY 1000u
static fzn_contact_device_t many[MANY], few[MANY + 40u];
static uint8_t many_sums[MANY][16], few_sums[MANY + 40u][16];
static size_t many_n, in_asks, in_bytes, plain_asks;
static int older, asked_whose = FZN_CONTACT_DEVICES_HOSTS;

static int many_set(void *ctx, int whose, int first, fzn_contact_devices_set_t *out)
{
	(void)ctx;
	(void)first;
	if (whose != asked_whose)
		return 0;
	out->at = many;
	out->sums = (const uint8_t(*)[16])many_sums;
	out->n = many_n;
	return 1;
}

static int many_at(void *ctx, size_t i, fzn_contact_device_t *out)
{
	(void)ctx;
	if (i >= many_n)
		return 0;
	*out = many[i];
	return 1;
}

/* `held` ASKED ABOUT to its end, each device that came put into `few` past
 * what is there: 1 where the query ended well. */
static size_t few_n;

static void take_few(void *ctx, const fzn_contact_device_t *d)
{
	size_t i;

	(void)ctx;
	taken_n++;
	for (i = 0; i < few_n; i++)
		if (memcmp(fzn_contact_device_key(&few[i]), fzn_contact_device_key(d), 32u) == 0)
			break;
	if (i == MANY)
		return;
	few[i] = *d;
	few_n += i == few_n;
}

static int asked_by_sums(void)
{
	static uint8_t page[FZN_CONTACT_DEVICES_LIST_IN_MAX];
	static fzn_contact_devices_querying_t q;
	static uint8_t req[FZN_CONTACT_DEVICES_QUERY_IN_MAX];
	fzn_contact_devices_set_t held;
	size_t req_len = 0, len;
	int ok, done = 0;

	taken_n = in_asks = in_bytes = plain_asks = 0;
	if (!fzn_contact_devices_summed(few, few_n, &HASH, few_sums) || !fzn_contact_devices_summed(many, many_n, &HASH, many_sums))
		return 0;
	held.at = few;
	held.sums = (const uint8_t(*)[16])few_sums;
	held.n = few_n;
	ok = fzn_contact_devices_query_in_begin(&q, asked_whose, &held, owner, take_few, NULL, req, sizeof(req),
	                                        &req_len);
	while (ok && !done && in_asks < 2000u) {
		in_asks++;
		len = older ? 0u : fzn_contact_devices_query_in_answer(req, req_len, many_set, NULL, page, sizeof(page));
		if (!len && (len = fzn_contact_devices_query_answer(req, req_len, asked_whose == FZN_CONTACT_DEVICES_HOSTS ? many_at : NULL, NULL,
		                                                    asked_whose == FZN_CONTACT_DEVICES_HOSTS ? NULL : many_at, NULL, page, sizeof(page))) != 0u)
			plain_asks++;
		/* ANYTHING ELSE IS REFUSED IN WORDS, as a host from before the sums refuses it. */
		if (!len) {
			memcpy(page, "\x11unsupported", 12u);
			len = 12u;
		}
		in_bytes += req_len + len;
		ok = fzn_contact_devices_query_step(&q, page, len, req, sizeof(req), &req_len, &done);
	}
	return ok && done;
}

static void test_a_listing_by_sums(void)
{
	uint8_t key[32];
	size_t i;
	int same = 1;

	for (i = 0; i < MANY; i++) {
		memset(key, 0x31, sizeof(key));
		/* SPREAD as keys are. */
		(void)mix_hash(NULL, key, 8u, (const uint8_t *)&i, sizeof(i));
		device(&many[i], key, 1000u);
	}
	many_n = MANY;
	few_n = 0;
	older = 0;
	CHECK(asked_by_sums() && few_n == MANY && taken_n == MANY,
	      "a thousand devices asked by a host that holds none did not all come once: the plain listing ends at 255 (sec 2140)");
	CHECK(asked_by_sums() && taken_n == 0u && in_asks == 1u && in_bytes < 2100u,
	      "two hosts that hold the same thousand devices named some to each other (sec 2140)");
	/* ONE CHANGED: its bucket alone, a few devices. */
	many[500].port = 47001u;
	memcpy(many[500].address, "10.0.0.1", 9u);
	many[500].address_len = 8u;
	CHECK(asked_by_sums() && taken_n >= 1u && taken_n < 40u && in_asks <= 3u, "one device moved brought more than its bucket");
	for (i = 0; i < few_n; i++)
		if (memcmp(fzn_contact_device_key(&few[i]), fzn_contact_device_key(&many[500]), 32u) == 0)
			same = few[i].port == 47001u;
	CHECK(same && asked_by_sums() && taken_n == 0u, "a device that moved was not taken as it moved");
	/* ANOTHER OWNER'S DEVICES HELD are no part of what is asked of this one. */
	for (i = 0; i < 40u && few_n < sizeof(few) / sizeof(few[0]); i++) {
		few[few_n] = few[i];
		few[few_n].owner[0] ^= 1u;
		few_n++;
	}
	CHECK(asked_by_sums() && taken_n == 0u && in_asks == 1u, "devices held of another owner were summed as this one's");
	/* A HOST FROM BEFORE: the plain listing in the same talk. */
	many_n = 20u;
	few_n = 0;
	older = 1;
	CHECK(asked_by_sums() && few_n == 20u && plain_asks, "a host that answers the sums in words was not asked plainly");
	older = 0;
}

/* THOSE TAKEN OUT, sec 2331: asked for in both forms, and no other listing; and of two hosts
 * that hold a device's entry differently, one keeps its own and the other takes it. */
static void test_taken_out_told(void)
{
	static fzn_contact_device_t d, e, got;
	fzn_contact_devices_querying_t q;
	uint8_t req[FZN_CONTACT_DEVICES_QUERY_IN_MAX], page[FZN_CONTACT_DEVICES_LIST_IN_MAX];
	size_t req_len = 0;
	fzn_contact_device_err_t there, back;

	asked_whose = FZN_CONTACT_DEVICES_TAKEN_OUT;
	many_n = 30u;
	few_n = 0;
	older = 0;
	CHECK(asked_by_sums() && few_n == 30u, "the devices taken out were not told by sums");
	few_n = 0;
	older = 1;
	CHECK(asked_by_sums() && few_n == 30u && plain_asks, "the devices taken out were not told plainly");
	older = 0;
	asked_whose = FZN_CONTACT_DEVICES_HOSTS;
	CHECK(fzn_contact_devices_query_begin(&q, FZN_CONTACT_DEVICES_TAKEN_OUT, take, NULL, req, sizeof(req), &req_len)
	              && fzn_contact_devices_query_whose(req, req_len) == (int)FZN_CONTACT_DEVICES_TAKEN_OUT
	              && !fzn_contact_devices_query_answer(req, req_len, many_at, many_at, NULL, NULL, page, sizeof(page)),
	      "the devices taken out are asked as others, or answered with others");
	CHECK(!fzn_contact_devices_query_begin(&q, 3, take, NULL, req, sizeof(req), &req_len)
	              && fzn_contact_devices_query_whose(req, 1u) == -1 && fzn_contact_devices_query_whose(NULL, 0u) == -1,
	      "a listing there is none of is asked for, or a piece of a question read as one");

	memset(rows, 0, sizeof(rows));
	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	e = d;
	e.port = 47002u;
	memcpy(e.address, "10.0.0.3", 9u);
	e.address_len = 8u;
	CHECK(fzn_contact_heard_take(&STORE, &d) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_heard_take(&STORE, &d) == FZN_CONTACT_DEVICE_ERR_STALE,
	      "a device taken out is not kept as told, or kept again each round");
	there = fzn_contact_heard_take(&STORE, &e);
	(void)fzn_contact_heard_keep(&STORE, &e);
	back = fzn_contact_heard_take(&STORE, &d);
	CHECK((there == FZN_CONTACT_DEVICE_OK) != (back == FZN_CONTACT_DEVICE_OK),
	      "two hosts that hold an entry differently both take the other's, or neither does");
	device(&e, phone, 2000u);
	granted(&e, phone, &member);
	CHECK(fzn_contact_heard_take(&STORE, &e) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_heard_take(&STORE, &d) == FZN_CONTACT_DEVICE_ERR_STALE
	              && fzn_contact_heard_get(&STORE, phone, &got) == FZN_CONTACT_DEVICE_OK && !memcmp(&got, &e, sizeof(e)),
	      "an older entry of a device taken out was kept over a newer");
	memset(rows, 0, sizeof(rows));
}

/* `issuer` revokes `grantee` of `cap`, its line at `cut` (NULL none). */
static void revoked_by(uint8_t out[FZN_REVOCATION_LEN], const uint8_t issuer[32],
                       const fzn_cap_id_t *cap, const uint8_t grantee[32], uint64_t at,
                       const uint8_t *cut)
{
	signing_as = issuer[0];
	(void)fzn_revocation_issue(issuer, cap, grantee, at, 0u, cut, &SIGN, out);
}

static size_t rows_in(fzn_persist_slot_t slot)
{
	size_t i, n = 0;

	for (i = 0; i < ROWS; i++)
		n += rows[i].used && rows[i].slot == slot;
	return n;
}

static void test_a_contacts_revocations(void)
{
	static fzn_revocation_t e[8], e2[8];
	static fzn_contact_device_t d, mine, deep;
	fzn_revocation_store_t rs, fresh;
	uint8_t rec[FZN_REVOCATION_LEN], undo[FZN_REVOCATION_LEN], foreign[FZN_REVOCATION_LEN];
	uint8_t target[FZN_REVOCATION_ID_LEN], line[FZN_REVOCATION_ID_LEN];
	size_t count = 0, skipped = 0;

	memset(rows, 0, sizeof(rows));
	CHECK(fzn_revocation_store_init(&rs, e, 8u) == FZN_CHAIN_OK, "fixture: a store");
	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	device(&mine, owner, 1000u);
	CHECK(!fzn_contact_device_revoked(&d, &rs, &member), "a device fell with nothing held");

	/* THE OWNER'S, AND NOBODY ELSE'S. */
	revoked_by(foreign, other, &member, phone, 200u, NULL);
	CHECK(fzn_contact_revocation_take(&rs, &STORE, owner, &member, foreign, &SIGN, &HASH)
	                      == FZN_CONTACT_DEVICE_ERR_REFUSED
	              && rows_in(FZN_PERSIST_CONTACT_REVOCATION) == 0u,
	      "another key's revocation of the owner's device was taken");
	revoked_by(foreign, owner, &share, phone, 200u, NULL);
	CHECK(fzn_contact_revocation_take(&rs, &STORE, owner, &member, foreign, &SIGN, &HASH)
	              == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "the owner's revocation of another capability was taken");
	revoked_by(rec, owner, &member, phone, 200u, NULL);
	memcpy(foreign, rec, sizeof(rec));
	foreign[FZN_REV_OFF_GRANTEE] ^= 1u;
	CHECK(fzn_contact_revocation_take(&rs, &STORE, owner, &member, foreign, &SIGN, &HASH)
	              == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a record whose grantee was changed after signing was taken");
	CHECK(!fzn_contact_device_revoked(&d, &rs, &member), "a refused record dropped a device");

	/* TAKEN, SAVED, AND THE DEVICE FALLS; THE OWNER ITSELF NEVER. */
	CHECK(fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                      == FZN_CONTACT_DEVICE_OK
	              && rows_in(FZN_PERSIST_CONTACT_REVOCATION) == 1u
	              && fzn_contact_device_revoked(&d, &rs, &member),
	      "the owner's revocation was not taken and saved, or its device did not fall");
	revoked_by(foreign, owner, &member, owner, 200u, NULL);
	(void)fzn_contact_revocation_take(&rs, &STORE, owner, &member, foreign, &SIGN, &HASH);
	CHECK(!fzn_contact_device_revoked(&mine, &rs, &member), "the owner fell by its own record");
	{
		static fzn_contact_device_t elsewhere;

		elsewhere = d;
		memset(elsewhere.owner, 0x66, sizeof(elsewhere.owner));
		CHECK(!fzn_contact_device_revoked(&elsewhere, &rs, &member),
		      "a device of another owner fell by this owner's record");
	}

	/* WITHDRAWN: THE DEVICE STANDS, AND A STALE COPY IS NOT SAVED OVER IT. */
	(void)mix_hash(NULL, target, sizeof(target), rec, sizeof(rec));
	signing_as = owner[0];
	CHECK(fzn_revocation_issue_withdrawal(owner, &member, phone, 300u, 0u, target, &SIGN, undo)
	                      == FZN_CHAIN_OK
	              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, undo, &SIGN, &HASH)
	                         == FZN_CONTACT_DEVICE_OK
	              && !fzn_contact_device_revoked(&d, &rs, &member),
	      "the owner's withdrawal did not restore the device");
	CHECK(fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                      == FZN_CONTACT_DEVICE_OK
	              && !fzn_contact_device_revoked(&d, &rs, &member),
	      "the withdrawn revocation, handed over again, dropped the device");

	/* A RESTART: WHAT WAS SAVED ADMITS AGAIN, the withdrawal and not the
	 * stale copy. */
	CHECK(fzn_revocation_store_init(&fresh, e2, 8u) == FZN_CHAIN_OK
	              && fzn_contact_revocations_load(&fresh, &STORE, &SIGN, &HASH, &count,
	                                              &skipped)
	                         == FZN_CONTACT_DEVICE_OK
	              && count == 2u && skipped == 0u && !fzn_contact_device_revoked(&d, &fresh, &member),
	      "a restart did not load the two records saved, or read the device as revoked");
	CHECK(fzn_revocation_store_init(&fresh, e2, 1u) == FZN_CHAIN_OK
	              && fzn_contact_revocations_load(&fresh, &STORE, &SIGN, &HASH, &count,
	                                              &skipped)
	                         == FZN_CONTACT_DEVICE_ERR_ROOM,
	      "a load into a store with no room was not ROOM");

	/* LISTED FOR A MEMBER, sec 780: each row once, as saved. */
	{
		uint8_t listed[4][FZN_REVOCATION_LEN];
		size_t n = 0, i, withdrawals = 0;
		fzn_revocation_record_t got;

		CHECK(fzn_contact_revocations_list(&STORE, &HASH, listed, 4u, &n)
		                      == FZN_CONTACT_DEVICE_OK
		              && n == 2u,
		      "the two rows saved did not list");
		for (i = 0; i < n && i < 4u; i++)
			withdrawals += fzn_revocation_open(listed[i], FZN_REVOCATION_LEN, &got)
			                       == FZN_CHAIN_OK
			               && fzn_revocation_is_withdrawal(got);
		CHECK(withdrawals == 1u, "the withdrawal saved did not list as itself");
		n = 9u;
		CHECK(fzn_contact_revocations_list(&STORE, &HASH, listed, 1u, &n)
		                      == FZN_CONTACT_DEVICE_ERR_ROOM
		              && n == 2u,
		      "no room for the rows was not ROOM with the count");
	}

	/* A KEY ABOVE THE DEVICE: falls with it when its vote trusts none of
	 * its acts, and is not judged under a line. */
	memset(rows, 0, sizeof(rows));
	CHECK(fzn_revocation_store_init(&rs, e, 8u) == FZN_CHAIN_OK, "fixture: a store again");
	device(&deep, phone, 1000u);
	signing_as = owner[0];
	(void)fzn_chain_mint(owner, other, &member, 100u, FZN_NO_EXPIRY, 1, &SIGN, deep.hops[0]);
	signing_as = other[0];
	(void)fzn_chain_mint(other, phone, &member, 100u, FZN_NO_EXPIRY, 0, &SIGN, deep.hops[1]);
	deep.hop_count = 2u;
	memset(line, 0x99, sizeof(line));
	revoked_by(rec, owner, &member, other, 200u, line);
	CHECK(fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                      == FZN_CONTACT_DEVICE_OK
	              && !fzn_contact_device_revoked(&deep, &rs, &member),
	      "a device fell by its grantor's revocation under a line");
	memset(rows, 0, sizeof(rows));
	CHECK(fzn_revocation_store_init(&rs, e, 8u) == FZN_CHAIN_OK, "fixture: a store a third time");
	revoked_by(rec, owner, &member, other, 200u, NULL);
	CHECK(fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                      == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_device_revoked(&deep, &rs, &member),
	      "a device stood by its grantor's revocation that trusts none of its acts");

	/* A FULL STORE IS ROOM, so the caller grows it. */
	CHECK(fzn_revocation_store_init(&fresh, e2, 1u) == FZN_CHAIN_OK
	              && fzn_contact_revocation_take(&fresh, &STORE, owner, &member, rec, &SIGN,
	                                             &HASH)
	                         == FZN_CONTACT_DEVICE_OK
	              && (revoked_by(foreign, owner, &member, phone, 201u, NULL),
	                  fzn_contact_revocation_take(&fresh, &STORE, owner, &member, foreign,
	                                              &SIGN, &HASH))
	                         == FZN_CONTACT_DEVICE_ERR_ROOM,
	      "a record past a full store was not ROOM");
}

/* THE RECORDS' ANSWERER: twenty of them, so a page holds sixteen. `mode` 1
 * echoes another `from`; 2 adds a trailing byte; 3 says more with none. */
static uint8_t records[20][FZN_REVOCATION_LEN];
static size_t records_taken;

static int record_at(void *ctx, size_t i, uint8_t out[FZN_REVOCATION_LEN])
{
	(void)ctx;
	if (i >= 20u)
		return 0;
	memcpy(out, records[i], FZN_REVOCATION_LEN);
	return 1;
}

static void take_record(void *ctx, const uint8_t record[FZN_REVOCATION_LEN])
{
	(void)ctx;
	records_taken += memcmp(record, records[records_taken], FZN_REVOCATION_LEN) == 0;
}

static int revoked_link(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply,
                        size_t reply_cap, size_t *reply_len)
{
	(void)ctx;
	*reply_len = fzn_contact_revoked_answer(request, request_len, record_at, NULL, reply,
	                                        reply_cap);
	if (!*reply_len)
		return 0;
	if (mode == 1)
		reply[5] ^= 1u;
	if (mode == 2)
		reply[(*reply_len)++] = 0u;
	if (mode == 3) {
		reply[6] = 0u;
		reply[7] = 1u;
		*reply_len = FZN_CONTACT_DEVICES_RECORDS_HEAD_LEN;
	}
	return 1;
}

/* THE QUERY BY STEPS through `revoked_link`: 1 when it ended well. */
static int revoked_query(size_t *pages)
{
	static uint8_t page[FZN_CONTACT_DEVICES_REPLY_MAX + 1u];
	fzn_contact_revoked_querying_t q;
	uint8_t req[FZN_CONTACT_DEVICES_REVOKED_LEN];
	size_t req_len = 0, page_len = 0;
	int ok, done = 0;

	records_taken = 0;
	*pages = 0;
	ok = fzn_contact_revoked_query_begin(&q, take_record, NULL, req, sizeof(req), &req_len);
	/* BOUNDED HERE, so an asker that never ends fails rather than hangs. */
	while (ok && !done && *pages < 8u) {
		(*pages)++;
		ok = revoked_link(NULL, req, req_len, page, sizeof(page), &page_len)
		     && fzn_contact_revoked_query_step(&q, page, page_len, req, sizeof(req), &req_len,
		                                       &done);
	}
	return ok && done && q.count == records_taken;
}

static void test_the_revoked_messages(void)
{
	uint8_t req[FZN_CONTACT_DEVICES_QUERY_LEN], page[64];
	size_t i, pages = 0;

	for (i = 0; i < 20u; i++)
		revoked_by(records[i], owner, &member, phone, 1000u + i, NULL);
	mode = 0;
	CHECK(revoked_query(&pages) && records_taken == 20u && pages == 2u,
	      "twenty records over two pages were not each taken once, in order");
	mode = 1;
	CHECK(!revoked_query(&pages), "a page answering another `from` was taken");
	mode = 2;
	CHECK(!revoked_query(&pages), "a page with a trailing byte was taken");
	mode = 3;
	{
		static uint8_t one[FZN_CONTACT_DEVICES_REPLY_MAX + 1u];
		fzn_contact_revoked_querying_t q;
		uint8_t asked[FZN_CONTACT_DEVICES_REVOKED_LEN];
		size_t asked_len = 0, one_len = 0;
		int done = 0;

		/* REFUSED AT THE FIRST PAGE, not merely never finished: asked
		 * again from the same `from` it would go on for ever. */
		CHECK(fzn_contact_revoked_query_begin(&q, take_record, NULL, asked, sizeof(asked),
		                                      &asked_len)
		              && revoked_link(NULL, asked, asked_len, one, sizeof(one), &one_len)
		              && !fzn_contact_revoked_query_step(&q, one, one_len, asked, sizeof(asked),
		                                                 &asked_len, &done)
		              && done,
		      "a page saying more and naming none was taken");
	}
	mode = 0;
	/* A DEVICES QUERY IS NOT THIS ONE'S, and a reply too small for a head
	 * answers nothing. */
	req[0] = FZN_CMD_CONTACTS;
	req[1] = FZN_CONTACT_DEVICES_QUERY;
	req[2] = 0u;
	req[3] = FZN_CONTACT_DEVICES_HOSTS;
	CHECK(fzn_contact_revoked_answer(req, sizeof(req), record_at, NULL, page, sizeof(page))
	              == 0u,
	      "a devices query was answered with records");
	{
		uint8_t asked[FZN_CONTACT_DEVICES_REVOKED_LEN];
		fzn_contact_revoked_querying_t q;
		size_t len = 0;

		CHECK(fzn_contact_revoked_query_begin(&q, take_record, NULL, asked, sizeof(asked),
		                                      &len)
		              && fzn_contact_revoked_answer(asked, len, record_at, NULL, page, 7u) == 0u
		              && fzn_contact_revoked_answer(asked, len, record_at, NULL, page,
		                                            sizeof(page))
		                         == FZN_CONTACT_DEVICES_RECORDS_HEAD_LEN
		              && page[6] == 0u && page[7] == 1u,
		      "a reply with no room for a record did not say more follow, naming none");
	}
}

/* ---- a contact's estate, sec 781 ----------------------------------------- */

static fzn_cap_id_t admin_cap;
static uint8_t admin_a[32], admin_b[32], root2[32];

/* `it` as a vote: `issuer` revokes `grantee` of the member capability. */
static void vote_item(fzn_contact_estate_item_t *it, const uint8_t issuer[32],
                      const uint8_t grantee[32], uint64_t at)
{
	memset(it, 0, sizeof(*it));
	it->kind = FZN_CONTACT_ESTATE_VOTE;
	it->record_len = FZN_REVOCATION_LEN;
	revoked_by(it->record, issuer, &member, grantee, at, NULL);
}

/* `it`'s chain: the owner grants `key` the admin capability, delegable. */
static void admin_chain(fzn_contact_estate_item_t *it, const uint8_t key[32])
{
	signing_as = owner[0];
	(void)fzn_chain_mint(owner, key, &admin_cap, 100u, FZN_NO_EXPIRY, 1, &SIGN, it->hops[0]);
	it->hop_count = 1u;
}

static int judged(const fzn_contact_device_t *d, uint8_t *k)
{
	fzn_contact_estate_t *e =
	        fzn_contact_estate_open(&STORE, owner, &member, &admin_cap, &SIGN, &HASH);
	int r = e ? fzn_contact_estate_revoked(e, d) : -1;

	if (k)
		*k = fzn_contact_estate_k(e);
	fzn_contact_estate_close(e);
	return r;
}

/* THE FIRST HOST, whose key names the contact, taken back by another root, sec 1864. */
static int first_gone(void)
{
	fzn_contact_estate_t *e = fzn_contact_estate_open(&STORE, owner, &member, &admin_cap, &SIGN, &HASH);
	const int r = e ? fzn_contact_estate_first_gone(e) : -1;

	fzn_contact_estate_close(e);
	return r;
}

static void first_counted(void *ctx, const uint8_t key[FZN_PUBKEY_LEN])
{
	*(size_t *)ctx += (size_t)(memcmp(key, owner, FZN_PUBKEY_LEN) == 0);
}

static void root_change(const uint8_t signer[32], const uint8_t subject[32], int add)
{
	static fzn_contact_estate_item_t it;

	memset(&it, 0, sizeof(it));
	it.kind = FZN_CONTACT_ESTATE_CHANGE;
	signing_as = signer[0];
	it.record_len = add ? FZN_ROOT_ADD_LEN : FZN_ROOT_REMOVE_LEN;
	if (add)
		(void)fzn_root_add_issue(signer, subject, &SIGN, it.record);
	else
		(void)fzn_root_remove_issue(signer, subject, NULL, &SIGN, it.record);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK, "fixture: a root change");
}

static void test_the_first_host_taken_back(void)
{
	static fzn_contact_estate_item_t it;
	fzn_revocation_record_t rec;
	uint8_t target[FZN_REVOCATION_ID_LEN];
	size_t named = 0;

	memset(rows, 0, sizeof(rows));
	CHECK(first_gone() == 0 && fzn_contact_estate_first_named(&STORE, first_counted, &named) && named == 0u,
	      "a first host is gone with nothing said of it");
	vote_item(&it, root2, owner, 300u);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK && first_gone() == 0
	              && fzn_contact_estate_first_named(&STORE, first_counted, &named) && named == 1u,
	      "a key no root added takes the first host back, or its word is not found by the walk");
	root_change(owner, root2, 1);
	CHECK(first_gone() == 1, "another root does not take the first host back");
	/* ITS ANSWER, putting the other root out, does not bring it back once the other has
	 * put it out; and alone it does, the first host standing. */
	root_change(owner, root2, 0);
	CHECK(first_gone() == 0, "a root put out takes the first host back");
	root_change(root2, owner, 0);
	CHECK(first_gone() == 1, "a first host put out brings itself back by putting the other out");
	/* FOUND AGAIN: who said it takes it back. */
	CHECK(fzn_revocation_open(it.record, FZN_REVOCATION_LEN, &rec) == FZN_CHAIN_OK
	              && HASH.hash(HASH.ctx, target, sizeof(target), it.record, FZN_REVOCATION_LEN),
	      "fixture: the vote's id");
	signing_as = root2[0];
	CHECK(fzn_revocation_issue_withdrawal(root2, &member, owner, 400u, 0u, target, &SIGN, it.record) == FZN_CHAIN_OK
	              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK && first_gone() == 0,
	      "found again, the first host stays gone");

	/* IN CHARGE NO MORE, and nobody says it was taken back: an old computer in use. */
	memset(rows, 0, sizeof(rows));
	root_change(owner, root2, 1);
	root_change(root2, owner, 0);
	CHECK(first_gone() == 0, "a first host in charge no more is taken for one taken back");
	vote_item(&it, admin_b, owner, 500u);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK && first_gone() == 0,
	      "in charge no more, a first host is taken back by anybody's word");
}

static void test_a_contacts_estate(void)
{
	static fzn_contact_device_t d;
	static fzn_contact_estate_item_t it, back;
	static uint8_t bytes[FZN_CONTACT_ESTATE_ITEM_MAX + 1u];
	size_t len = 0;
	uint8_t k = 0;

	memset(rows, 0, sizeof(rows));
	device(&d, phone, 1000u);
	granted(&d, phone, &member);

	/* THE ITEM'S BYTES. */
	vote_item(&it, admin_a, phone, 300u);
	admin_chain(&it, admin_a);
	CHECK(fzn_contact_estate_item_encode(&it, bytes, sizeof(bytes), &len)
	                      == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_item_decode(bytes, len, &back) == FZN_CONTACT_DEVICE_OK
	              && back.kind == it.kind && back.record_len == it.record_len
	              && back.hop_count == 1u && memcmp(back.record, it.record, it.record_len) == 0
	              && memcmp(back.hops[0], it.hops[0], FZN_HOP_LEN) == 0,
	      "an estate item does not decode to itself");
	bytes[len] = 0u;
	CHECK(fzn_contact_estate_item_decode(bytes, len - 1u, &back) == FZN_CONTACT_DEVICE_ERR_SHAPE
	              && fzn_contact_estate_item_decode(bytes, len + 1u, &back)
	                         == FZN_CONTACT_DEVICE_ERR_SHAPE,
	      "an item a byte short or long decodes");
	bytes[0] = 5u;
	CHECK(fzn_contact_estate_item_decode(bytes, len, &back) == FZN_CONTACT_DEVICE_ERR_SHAPE,
	      "an item of a kind nobody reads decodes");

	/* KEPT ONLY SIGNED. */
	it.record[FZN_REV_OFF_GRANTEE] ^= 1u;
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it)
	              == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a vote changed after signing was kept");
	it.record[FZN_REV_OFF_GRANTEE] ^= 1u;

	/* AN ADMIN'S LONE VOTE: the device falls at k 1, the owner's default. */
	CHECK(judged(&d, &k) == 0 && k == 1u, "a device fell with nothing kept, or k was not 1");
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, NULL) == 1,
	      "an admin's vote at k 1 did not drop the device");

	/* AT k 2, said by the host, one admin is not enough; two are. */
	CHECK(fzn_contact_estate_keep_k(&STORE, &HASH, owner, 2u, 1000u) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 0 && k == 2u,
	      "one admin's vote at k 2 dropped the device");
	vote_item(&it, admin_b, phone, 301u);
	admin_chain(&it, admin_b);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, NULL) == 1,
	      "two admins' votes at k 2 did not drop the device");

	/* ANOTHER ROOT: its vote counts alone once a root-add names it, and not
	 * once it is removed. */
	memset(rows, 0, sizeof(rows));
	CHECK(fzn_contact_estate_keep_k(&STORE, &HASH, owner, 3u, 1000u) == FZN_CONTACT_DEVICE_OK,
	      "fixture: k 3");
	vote_item(&it, root2, phone, 302u);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, NULL) == 0,
	      "a vote of a key no root-add names dropped the device");
	memset(&back, 0, sizeof(back));
	back.kind = FZN_CONTACT_ESTATE_CHANGE;
	back.record_len = FZN_ROOT_ADD_LEN;
	signing_as = owner[0];
	(void)fzn_root_add_issue(owner, root2, &SIGN, back.record);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &back) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, NULL) == 1,
	      "another root's vote, alone at k 3, did not drop the device");
	back.record_len = FZN_ROOT_REMOVE_LEN;
	signing_as = owner[0];
	(void)fzn_root_remove_issue(owner, root2, NULL, &SIGN, back.record);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &back) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, NULL) == 0,
	      "a removed root's vote still dropped the device");

	/* k: A ROOT'S SETTING ABOVE THE HOST'S WORD holds. */
	memset(rows, 0, sizeof(rows));
	CHECK(fzn_contact_estate_keep_k(&STORE, &HASH, owner, 1u, 1000u) == FZN_CONTACT_DEVICE_OK,
	      "fixture: k 1 said");
	back.record_len = FZN_QUORUM_SET_LEN;
	signing_as = owner[0];
	(void)fzn_quorum_set_issue(owner, 2u, NULL, &SIGN, back.record);
	vote_item(&it, admin_a, phone, 303u);
	admin_chain(&it, admin_a);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &back) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it)
	                         == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 0 && k == 2u,
	      "a root's k of 2 under a host's 1 did not hold, or one admin dropped the device");

	/* THE OWNER'S OWN RECORD, sec 776's slot, counts here too. */
	{
		fzn_revocation_t e[4];
		fzn_revocation_store_t rs;
		uint8_t rec[FZN_REVOCATION_LEN];

		revoked_by(rec, owner, &member, phone, 304u, NULL);
		CHECK(fzn_revocation_store_init(&rs, e, 4u) == FZN_CHAIN_OK
		              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN,
		                                             &HASH)
		                         == FZN_CONTACT_DEVICE_OK
		              && judged(&d, NULL) == 1,
		      "the owner's own revocation did not drop the device in its estate");
	}
}

/* A CONTACT'S MEMBER AS GRANTOR (sec 781's open item): a delegable member's
 * vote on what it granted is one of k, as in its estate (secs 394, 397);
 * it is none on what it did not grant, and a chain the contact's root did
 * not sign gives it no standing. */
static uint8_t grantor[32];

static void member_chain(fzn_contact_estate_item_t *it, const uint8_t *by, const uint8_t key[32])
{
	signing_as = by[0];
	(void)fzn_chain_mint(by, key, &member, 100u, FZN_NO_EXPIRY, 1, &SIGN, it->hops[0]);
	it->hop_count = 1u;
}

static void test_a_contacts_member_as_grantor(void)
{
	static fzn_contact_device_t mine, theirs;
	static fzn_contact_estate_item_t it;

	memset(rows, 0, sizeof(rows));
	device(&mine, phone, 1000u);
	granted(&mine, phone, &member);
	/* `other`, granted by the member: owner -> grantor -> other. */
	device(&theirs, other, 1000u);
	signing_as = owner[0];
	(void)fzn_chain_mint(owner, grantor, &member, 100u, FZN_NO_EXPIRY, 1, &SIGN, theirs.hops[0]);
	signing_as = grantor[0];
	theirs.hop_count = fzn_chain_mint(grantor, other, &member, 110u, FZN_NO_EXPIRY, 0, &SIGN,
	                                  theirs.hops[1])
	                                   == FZN_CHAIN_OK
	                           ? 2u
	                           : 0u;
	CHECK(theirs.hop_count == 2u && judged(&theirs, NULL) == 0 && judged(&mine, NULL) == 0,
	      "fixture: a member's device, nothing voted");

	/* A STRANGER'S CHAIN to the member gives its vote no standing, at k 1. */
	vote_item(&it, grantor, other, 400u);
	member_chain(&it, root2, grantor);
	(void)fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it);
	CHECK(judged(&theirs, NULL) == 0,
	      "a member's vote on a chain the root did not sign dropped what it granted");

	/* NOT ITS GRANT: the member's vote leaves the owner's device, at k 1. */
	vote_item(&it, grantor, phone, 401u);
	member_chain(&it, owner, grantor);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && judged(&mine, NULL) == 0,
	      "a member's vote dropped a device it did not grant");

	/* ITS OWN GRANT at k 2: alone it is one vote; with an admin's, two. */
	CHECK(fzn_contact_estate_keep_k(&STORE, &HASH, owner, 2u, 1000u) == FZN_CONTACT_DEVICE_OK,
	      "fixture: k 2");
	vote_item(&it, grantor, other, 402u);
	member_chain(&it, owner, grantor);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && judged(&theirs, NULL) == 0,
	      "a member's lone vote at k 2 dropped the device it granted");
	vote_item(&it, admin_a, other, 403u);
	admin_chain(&it, admin_a);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && judged(&theirs, NULL) == 1,
	      "a member's vote and an admin's at k 2 did not drop the device it granted");

	/* AT k 1, the member's vote alone drops it. */
	memset(rows, 0, sizeof(rows));
	vote_item(&it, grantor, other, 404u);
	member_chain(&it, owner, grantor);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && judged(&theirs, NULL) == 1,
	      "a member's vote at k 1 did not drop the device it granted");
}

/* THE ESTATE'S PAGES: thirty votes, a page holding sixteen; k the largest
 * any page said. */
static fzn_contact_estate_item_t estate_items[30];
static size_t estate_taken;

static int estate_at(void *ctx, size_t i, fzn_contact_estate_item_t *out)
{
	(void)ctx;
	if (i >= 30u)
		return 0;
	*out = estate_items[i];
	return 1;
}

static void take_estate(void *ctx, const fzn_contact_estate_item_t *item)
{
	(void)ctx;
	estate_taken += memcmp(item->record, estate_items[estate_taken].record,
	                       item->record_len)
	                == 0;
}

static void test_the_estate_messages(void)
{
	static uint8_t page[FZN_CONTACT_DEVICES_REPLY_MAX + 1u];
	fzn_contact_estate_querying_t q;
	uint8_t req[FZN_CONTACT_DEVICES_ESTATE_LEN];
	size_t i, req_len = 0, page_len = 0, pages = 0;
	int ok, done = 0;

	for (i = 0; i < 30u; i++)
		vote_item(&estate_items[i], owner, phone, 500u + i);
	estate_taken = 0;
	ok = fzn_contact_estate_query_begin(&q, take_estate, NULL, req, sizeof(req), &req_len);
	while (ok && !done && pages < 8u) {
		pages++;
		page_len = fzn_contact_estate_answer(req, req_len, estate_at, pages == 1u ? 3u : 2u,
		                                     NULL, page, sizeof(page));
		ok = page_len && fzn_contact_estate_query_step(&q, page, page_len, req, sizeof(req),
		                                               &req_len, &done);
	}
	CHECK(ok && done && pages == 2u && estate_taken == 30u && q.count == 30u && q.k == 3u,
	      "thirty items over two pages were not each taken once, in order, k the largest");
	page_len = fzn_contact_estate_answer(req, req_len, estate_at, 2u, NULL, page, sizeof(page));
	(void)fzn_contact_estate_query_begin(&q, take_estate, NULL, req, sizeof(req), &req_len);
	page_len = fzn_contact_estate_answer(req, req_len, estate_at, 2u, NULL, page, sizeof(page));
	page[page_len] = 0u;
	estate_taken = 0;
	CHECK(!fzn_contact_estate_query_step(&q, page, page_len + 1u, req, sizeof(req), &req_len,
	                                     &done)
	              && estate_taken == 0u,
	      "a page with a trailing byte was taken, or taken in part");
}

/* ---- estate rows between members, sec 782 --------------------------------- */

static uint8_t row_bytes[40][FZN_CONTACT_ESTATE_ROW_MAX];
static size_t row_lens[40], rows_n, rows_taken;

static int row_listed(void *ctx, const uint8_t *row, size_t len)
{
	(void)ctx;
	if (rows_n < 40u) {
		memcpy(row_bytes[rows_n], row, len);
		row_lens[rows_n++] = len;
	}
	return 1;
}

static int row_at(void *ctx, size_t i, uint8_t *out, size_t *len)
{
	(void)ctx;
	if (i >= rows_n)
		return 0;
	memcpy(out, row_bytes[i], row_lens[i]);
	*len = row_lens[i];
	return 1;
}

static void row_taken(void *ctx, const uint8_t *row, size_t len)
{
	(void)ctx;
	rows_taken += len == row_lens[rows_taken]
	              && memcmp(row, row_bytes[rows_taken], len) == 0;
}

static void test_estate_rows_between_members(void)
{
	static fzn_contact_device_t d;
	static fzn_contact_estate_item_t it;
	static uint8_t page[FZN_CONTACT_DEVICES_REPLY_MAX + 1u];
	fzn_contact_rows_querying_t q;
	uint8_t req[FZN_CONTACT_DEVICES_KEPT_ESTATE_LEN], krow[FZN_PUBKEY_LEN + 2u + 8u];
	size_t i, req_len = 0, page_len = 0, pages = 0, held;
	uint8_t k = 0;
	int ok, done = 0;

	/* ONE MEMBER'S ROWS: an admin's vote with its chain, and k 2. */
	memset(rows, 0, sizeof(rows));
	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	vote_item(&it, admin_a, phone, 600u);
	admin_chain(&it, admin_a);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_keep_k(&STORE, &HASH, owner, 2u, 1000u) == FZN_CONTACT_DEVICE_OK,
	      "fixture: a member's rows");
	rows_n = 0;
	CHECK(fzn_contact_estate_each(&STORE, &HASH, row_listed, NULL) == FZN_CONTACT_DEVICE_OK
	              && rows_n == 2u
	              && fzn_contact_estate_row_owner(row_bytes[0], row_lens[0]) != NULL
	              && memcmp(fzn_contact_estate_row_owner(row_bytes[0], row_lens[0]), owner, 32u)
	                         == 0,
	      "the two rows kept did not list, each its owner's");

	/* OVER THE WIRE, each row once and whole. */
	for (i = 2u; i < 20u; i++) {
		memcpy(row_bytes[i], row_bytes[i % 2u], row_lens[i % 2u]);
		row_lens[i] = row_lens[i % 2u];
	}
	rows_n = 20u;
	rows_taken = 0;
	ok = fzn_contact_rows_query_begin(&q, row_taken, NULL, req, sizeof(req), &req_len);
	while (ok && !done && pages < 16u) {
		pages++;
		page_len = fzn_contact_rows_answer(req, req_len, row_at, NULL, page, sizeof(page));
		ok = page_len && fzn_contact_rows_query_step(&q, page, page_len, req, sizeof(req),
		                                             &req_len, &done);
	}
	CHECK(ok && done && pages > 1u && rows_taken == 20u && q.count == 20u,
	      "twenty rows over pages were not each taken once, whole, in order");
	(void)fzn_contact_rows_query_begin(&q, row_taken, NULL, req, sizeof(req), &req_len);
	page_len = fzn_contact_rows_answer(req, req_len, row_at, NULL, page, sizeof(page));
	page[page_len] = 0u;
	rows_taken = 0;
	CHECK(!fzn_contact_rows_query_step(&q, page, page_len + 1u, req, sizeof(req), &req_len,
	                                   &done)
	              && rows_taken == 0u,
	      "a rows page with a trailing byte was taken, or taken in part");
	rows_n = 2u;

	/* TAKEN AT ANOTHER MEMBER: its estate judges as the first's does. */
	memset(rows, 0, sizeof(rows));
	CHECK(judged(&d, &k) == 0 && k == 1u, "fixture: the second member holds nothing");
	for (i = 0; i < 2u; i++)
		(void)fzn_contact_estate_take_row(&STORE, &HASH, &SIGN, 1u, row_bytes[i], row_lens[i]);
	CHECK(judged(&d, &k) == 0 && k == 2u,
	      "a member's rows did not give the estate its k of 2, or one admin dropped the device");

	/* A k BY WHEN IT WAS HEARD: one heard earlier than the kept 2 is passed
	 * over, whatever its value; one heard later is kept, lower or higher --
	 * a contact that lowers k is heard so through any member. */
	memcpy(krow, owner, 32u);
	krow[32] = 0xffu;
	krow[33] = 3u;
	memset(krow + 34, 0, 8u);
	krow[41] = 0x01u; /* heard at 1 ms, before the kept 2's */
	CHECK(fzn_contact_estate_take_row(&STORE, &HASH, &SIGN, 1u, krow, sizeof(krow))
	                      == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 0 && k == 2u,
	      "a k heard before the one kept replaced it");
	krow[33] = 1u;
	krow[40] = 0x10u; /* 4097 ms, after */
	CHECK(fzn_contact_estate_take_row(&STORE, &HASH, &SIGN, 1u, krow, sizeof(krow))
	                      == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 1 && k == 1u,
	      "a lower k heard later, passed on by a member, was not kept, or at k 1 the admin's "
	      "vote did not drop the device");

	/* AN ITEM CHANGED IN TRANSIT is refused, and a row too short to be one. */
	held = 0;
	for (i = 0; i < ROWS; i++)
		held += (size_t)rows[i].used;
	/* THE VOTE'S ROW, not the k's: a k row changed is another k. Its record
	 * changed, the grantee: a chain changed is judged where the estate is
	 * built, and admitted there by nothing. */
	i = row_lens[0] > sizeof(krow) ? 0u : 1u;
	memcpy(page, row_bytes[i], row_lens[i]);
	page[32u + 3u + FZN_REV_OFF_GRANTEE] ^= 1u;
	CHECK(fzn_contact_estate_take_row(&STORE, &HASH, &SIGN, 1u, page, row_lens[i])
	                      != FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_take_row(&STORE, &HASH, &SIGN, 1u, page, 33u)
	                         == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a row changed after its owner's member listed it was kept");
	for (i = 0; i < ROWS; i++)
		held -= (size_t)rows[i].used;
	CHECK(held == 0u, "a refused row was kept all the same");
}

/* ---- a contact's act log, sec 783 ---------------------------------------- */

/* `key`'s act `seq` in its estate stream (1), after `prev`, about `subject`:
 * the record into `act`, its id into `id`. */
static void act_record(fzn_contact_act_t *act, uint8_t id[32], const uint8_t key[32],
                       uint64_t seq, const uint8_t prev[32], const uint8_t subject[32],
                       uint32_t stream)
{
	static const uint8_t body[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

	memset(act, 0, sizeof(*act));
	signing_as = key[0];
	(void)fzn_record_sign(key, subject, stream, 1u, seq, prev, 100u + seq, body, sizeof(body),
	                      &SIGN, act->bytes, sizeof(act->bytes), &act->len);
	(void)mix_hash(NULL, id, 32u, act->bytes, act->len);
}

static void test_a_contacts_act_log(void)
{
	static fzn_contact_device_t d;
	static fzn_contact_act_t r[3], spine, wrong;
	fzn_revocation_t e[4];
	fzn_revocation_store_t rs;
	uint8_t id[3][32], s1[32], s3[32], grant[32], zero[32], rec[FZN_REVOCATION_LEN];
	size_t i;

	/* THE OWNER GRANTS A, a member who may grant on; A GRANTS THE PHONE. */
	device(&d, phone, 1000u);
	signing_as = owner[0];
	(void)fzn_chain_mint(owner, other, &member, 100u, FZN_NO_EXPIRY, 1, &SIGN, d.hops[0]);
	signing_as = other[0];
	(void)fzn_chain_mint(other, phone, &member, 100u, FZN_NO_EXPIRY, 0, &SIGN, d.hops[1]);
	d.hop_count = 2u;
	/* A'S LOG: an act, the grant, an act -- each naming the one before. */
	memset(zero, 0, sizeof(zero));
	memset(s1, 0xa1, sizeof(s1));
	memset(s3, 0xa3, sizeof(s3));
	(void)mix_hash(NULL, grant, sizeof(grant), d.hops[1], FZN_HOP_LEN);
	act_record(&r[0], id[0], other, 1u, zero, s1, 1u);
	act_record(&r[1], id[1], other, 2u, id[0], grant, 1u);
	act_record(&r[2], id[2], other, 3u, id[1], s3, 1u);

	/* THE OWNER REVOKES A, trusting its acts up to the first: the grant is
	 * past the line. */
	memset(rows, 0, sizeof(rows));
	revoked_by(rec, owner, &member, other, 300u, id[0]);
	CHECK(fzn_revocation_store_init(&rs, e, 4u) == FZN_CHAIN_OK
	              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                         == FZN_CONTACT_DEVICE_OK,
	      "fixture: the owner's vote against A, drawing a line");
	CHECK(judged(&d, NULL) == 0,
	      "a device granted under a line fell with no act log held to say where");

	/* A'S LOG KEPT, in records: the grant lies past the line, and falls. */
	for (i = 0; i < 3u; i++)
		CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &r[i])
		              == FZN_CONTACT_DEVICE_OK,
		      "a record of A's estate stream, signed by A, was not kept");
	CHECK(judged(&d, NULL) == 1,
	      "a device granted past its grantor's line stood with the log held in records");

	/* AT A LINE PAST THE GRANT, it stands. */
	memset(rows, 0, sizeof(rows));
	revoked_by(rec, owner, &member, other, 301u, id[1]);
	CHECK(fzn_revocation_store_init(&rs, e, 4u) == FZN_CHAIN_OK
	              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                         == FZN_CONTACT_DEVICE_OK,
	      "fixture: the owner's vote against A, its line past the grant");
	for (i = 0; i < 3u; i++)
		(void)fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &r[i]);
	CHECK(judged(&d, NULL) == 0, "a device granted before its grantor's line fell");

	/* THE FIRST ACT ONLY AS A SPINE ENTRY, the host's word, as a journal
	 * whose window let it go answers it: the grant's own record names the
	 * line under its signature, so the grant is shown past it from above,
	 * and the device falls (sec 801). */
	memset(rows, 0, sizeof(rows));
	revoked_by(rec, owner, &member, other, 302u, id[0]);
	CHECK(fzn_revocation_store_init(&rs, e, 4u) == FZN_CHAIN_OK
	              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                         == FZN_CONTACT_DEVICE_OK,
	      "fixture: the line at the first act again");
	memset(&spine, 0, sizeof(spine));
	spine.spine = 1;
	spine.len = FZN_CONTACT_ACT_SPINE_LEN;
	memcpy(spine.bytes, id[0], 32u);
	memcpy(spine.bytes + 32, zero, 32u);
	memcpy(spine.bytes + 64, s1, 32u);
	CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &spine)
	                      == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &r[1])
	                         == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &r[2])
	                         == FZN_CONTACT_DEVICE_OK
	              && judged(&d, NULL) == 1,
	      "a grant whose record names the line, the line only a spine entry, stood");
	/* THE GRANT ITSELF ONLY AS A SPINE ENTRY: nothing signed shows where it
	 * lies, so it stands. */
	memset(rows, 0, sizeof(rows));
	revoked_by(rec, owner, &member, other, 303u, id[0]);
	CHECK(fzn_revocation_store_init(&rs, e, 4u) == FZN_CHAIN_OK
	              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH)
	                         == FZN_CONTACT_DEVICE_OK,
	      "fixture: the line at the first act once more");
	{
		fzn_contact_act_t grant_spine;

		memset(&grant_spine, 0, sizeof(grant_spine));
		grant_spine.spine = 1;
		grant_spine.len = FZN_CONTACT_ACT_SPINE_LEN;
		memcpy(grant_spine.bytes, id[1], 32u);
		memcpy(grant_spine.bytes + 32, id[0], 32u);
		memcpy(grant_spine.bytes + 64, grant, 32u);
		CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &spine)
		                      == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u,
		                                      &grant_spine)
		                         == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &r[2])
		                         == FZN_CONTACT_DEVICE_OK
		              && judged(&d, NULL) == 0,
		      "a device fell on a grant held only as a host's spine entry");
	}
	/* A SPINE ENTRY BETWEEN THE GRANT AND THE LINE: the line at the first
	 * act, the grant third, the second only the host's word -- not shown. */
	{
		fzn_contact_act_t mid_spine, late_grant;
		uint8_t late_id[32], s2[32];

		memset(s2, 0xa2, sizeof(s2));
		act_record(&late_grant, late_id, other, 3u, id[1], grant, 1u);
		memset(rows, 0, sizeof(rows));
		revoked_by(rec, owner, &member, other, 304u, id[0]);
		CHECK(fzn_revocation_store_init(&rs, e, 4u) == FZN_CHAIN_OK
		              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN,
		                                             &HASH)
		                         == FZN_CONTACT_DEVICE_OK,
		      "fixture: the line at the first act, for a grant third");
		memset(&mid_spine, 0, sizeof(mid_spine));
		mid_spine.spine = 1;
		mid_spine.len = FZN_CONTACT_ACT_SPINE_LEN;
		memcpy(mid_spine.bytes, id[1], 32u);
		memcpy(mid_spine.bytes + 32, id[0], 32u);
		memcpy(mid_spine.bytes + 64, s2, 32u);
		CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &spine)
		                      == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u,
		                                      &mid_spine)
		                         == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u,
		                                      &late_grant)
		                         == FZN_CONTACT_DEVICE_OK
		              && judged(&d, NULL) == 0,
		      "a device fell with a host's spine entry between its grant and the line");
		/* AND ONE THAT SAYS IT IS LOST, sec 2178: what was before it is A's word, as an entry's. */
		memset(rows, 0, sizeof(rows));
		memset(&mid_spine, 0, sizeof(mid_spine));
		signing_as = other[0];
		CHECK(fzn_record_sign_nothing(other, 1u, FZN_RECORD_LOST, 2u, id[1], id[0], 102u, NULL, 0u, &SIGN, mid_spine.bytes,
		                              sizeof(mid_spine.bytes), &mid_spine.len)
		                      == FZN_RECORD_OK
		              && fzn_revocation_store_init(&rs, e, 4u) == FZN_CHAIN_OK
		              && fzn_contact_revocation_take(&rs, &STORE, owner, &member, rec, &SIGN, &HASH) == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &spine) == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &mid_spine) == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &late_grant) == FZN_CONTACT_DEVICE_OK,
		      "fixture: a lost one between");
		CHECK(judged(&d, NULL) == 0, "a device fell with a lost act between its grant and the line");
	}

	/* A REMOVED ROOT, sec 783: R2 adds and is removed with a line at its
	 * vote against the phone. The vote counts when R2's log shows it at or
	 * below the line in records; through a spine entry, it does not. */
	{
		static fzn_contact_estate_item_t add, rem, vote;
		static fzn_contact_device_t d1;
		static fzn_contact_act_t vr, vs;
		uint8_t vid[32], vsubject[32];

		device(&d1, phone, 1000u);
		granted(&d1, phone, &member);
		vote_item(&vote, root2, phone, 400u);
		(void)mix_hash(NULL, vsubject, sizeof(vsubject), vote.record, vote.record_len);
		act_record(&vr, vid, root2, 1u, zero, vsubject, 1u);
		memset(&add, 0, sizeof(add));
		add.kind = FZN_CONTACT_ESTATE_CHANGE;
		add.record_len = FZN_ROOT_ADD_LEN;
		signing_as = owner[0];
		(void)fzn_root_add_issue(owner, root2, &SIGN, add.record);
		rem = add;
		rem.record_len = FZN_ROOT_REMOVE_LEN;
		signing_as = owner[0];
		(void)fzn_root_remove_issue(owner, root2, vid, &SIGN, rem.record);
		memset(rows, 0, sizeof(rows));
		CHECK(fzn_contact_estate_keep_k(&STORE, &HASH, owner, 3u, 1000u) == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &add)
		                         == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &rem)
		                         == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &vote)
		                         == FZN_CONTACT_DEVICE_OK
		              && judged(&d1, NULL) == 0,
		      "a removed root's vote counted with no log to show it before the line");
		CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, root2, 1u, &vr)
		                      == FZN_CONTACT_DEVICE_OK
		              && judged(&d1, NULL) == 1,
		      "a removed root's vote, shown in records at its line, did not count");
		memset(rows, 0, sizeof(rows));
		memset(&vs, 0, sizeof(vs));
		vs.spine = 1;
		vs.len = FZN_CONTACT_ACT_SPINE_LEN;
		memcpy(vs.bytes, vid, 32u);
		memcpy(vs.bytes + 32, zero, 32u);
		memcpy(vs.bytes + 64, vsubject, 32u);
		CHECK(fzn_contact_estate_keep_k(&STORE, &HASH, owner, 3u, 1000u) == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &add)
		                         == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &rem)
		                         == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &vote)
		                         == FZN_CONTACT_DEVICE_OK
		              && fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, root2, 1u, &vs)
		                         == FZN_CONTACT_DEVICE_OK
		              && judged(&d1, NULL) == 0,
		      "a removed root's vote counted on a host's spine entry alone");
	}

	/* WHAT IS NOT KEPT: another key's record, another stream's, a spine entry
	 * of the wrong length. */
	act_record(&wrong, id[2], phone, 1u, zero, s1, 1u);
	CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &wrong)
	              == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "another key's record was kept as A's");
	act_record(&wrong, id[2], other, 1u, zero, s1, 2u);
	CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &wrong)
	              == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a record of another stream was kept as A's act");
	spine.len = FZN_CONTACT_ACT_SPINE_LEN - 1u;
	CHECK(fzn_contact_act_keep(&STORE, &HASH, &SIGN, owner, other, 1u, &spine)
	              == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a spine entry of the wrong length was kept");
	{
		uint8_t keys[4][32];
		size_t n = 0;

		CHECK(fzn_contact_estate_cut_keys(&STORE, &HASH, owner, keys, 4u, &n)
		              == FZN_CONTACT_DEVICE_OK,
		      "the cut keys did not list");
		(void)n;
	}
}

/* THE ACT LOG'S PAGES: thirty records, a page holding about twenty; a trailing byte
 * refused. */
static fzn_contact_act_t log_entries[30];
static size_t log_taken;

static int log_at(void *ctx, const uint8_t key[32], size_t i, fzn_contact_act_t *out)
{
	(void)ctx;
	if (memcmp(key, other, 32u) != 0 || i >= 30u)
		return 0;
	*out = log_entries[i];
	return 1;
}

static void log_take(void *ctx, const uint8_t key[32], const fzn_contact_act_t *act)
{
	(void)ctx;
	log_taken += memcmp(key, other, 32u) == 0 && act->len == log_entries[log_taken].len
	             && memcmp(act->bytes, log_entries[log_taken].bytes, act->len) == 0;
}

/* `other`'s log, or `phone`'s of its last three; `*ctx` how often the first was listed. */
static int log_listed(void *ctx, const uint8_t key[32], fzn_contact_acts_kept_t *kept)
{
	const int first = memcmp(key, other, 32u) == 0;
	size_t i;

	*(size_t *)ctx += (size_t)first;
	for (i = first ? 0u : 27u; i < 30u; i++)
		if (!fzn_contact_acts_kept_add(kept, 0, log_entries[i].bytes, log_entries[i].len))
			return 0;
	return 1;
}

static void test_the_act_log_messages(void)
{
	static uint8_t page[FZN_CONTACT_DEVICES_REPLY_MAX + 1u];
	fzn_contact_acts_querying_t q;
	uint8_t req[FZN_CONTACT_DEVICES_ACTS_LEN], prev[32], id[32], subject[32];
	size_t i, req_len = 0, page_len = 0, pages = 0;
	int ok, done = 0;

	memset(prev, 0, sizeof(prev));
	memset(subject, 0x5e, sizeof(subject));
	for (i = 0; i < 30u; i++) {
		act_record(&log_entries[i], id, other, i + 1u, prev, subject, 1u);
		memcpy(prev, id, sizeof(prev));
	}
	log_taken = 0;
	ok = fzn_contact_acts_query_begin(&q, other, log_take, NULL, req, sizeof(req), &req_len);
	while (ok && !done && pages < 8u) {
		pages++;
		page_len = fzn_contact_acts_answer(req, req_len, log_at, NULL, page, sizeof(page));
		ok = page_len && fzn_contact_acts_query_step(&q, page, page_len, req, sizeof(req),
		                                             &req_len, &done);
	}
	CHECK(ok && done && pages > 1u && log_taken == 30u && q.count == 30u,
	      "thirty act-log records over pages were not each taken once, in order");
	(void)fzn_contact_acts_query_begin(&q, other, log_take, NULL, req, sizeof(req), &req_len);
	page_len = fzn_contact_acts_answer(req, req_len, log_at, NULL, page, sizeof(page));
	page[page_len] = 0u;
	log_taken = 0;
	CHECK(!fzn_contact_acts_query_step(&q, page, page_len + 1u, req, sizeof(req), &req_len,
	                                   &done)
	              && log_taken == 0u,
	      "an act-log page with a trailing byte was taken, or taken in part");
	/* TWO KEYS' LOGS ASKED BY TURNS, sec 2209, as two contacts' hosts do: each page is of
	 * the key it is asked for. */
	{
		static fzn_contact_acts_kept_t kept;
		fzn_contact_act_t got;
		size_t listed_other = 0;

		for (i = 0; i < 30u; i++) {
			if (i == 20u)
				(void)fzn_contact_acts_kept_at(&kept, log_listed, &listed_other, phone, 0u, &got);
			CHECK(fzn_contact_acts_kept_at(&kept, log_listed, &listed_other, other, i, &got)
			              && got.len == log_entries[i].len && memcmp(got.bytes, log_entries[i].bytes, got.len) == 0,
			      "a page of one key's act log was answered from another's");
		}
		CHECK(listed_other == 2u && !fzn_contact_acts_kept_at(&kept, log_listed, &listed_other, other, 30u, &got),
		      "a log was walked again for each entry of a page, or went past its end");
		free(kept.rows);
		memset(&kept, 0, sizeof(kept));
	}
	/* ANOTHER KEY ASKED is answered with nothing. */
	(void)fzn_contact_acts_query_begin(&q, phone, log_take, NULL, req, sizeof(req), &req_len);
	page_len = fzn_contact_acts_answer(req, req_len, log_at, NULL, page, sizeof(page));
	CHECK(page_len == FZN_CONTACT_DEVICES_ACT_ENTRIES_HEAD_LEN && page[6] == 0u,
	      "a key with no log answered entries");
}

/* sec 799: `setter`'s setting of the owner's k at `version`, `value` its
 * text, or a clear for NULL. */
static size_t k_setting(uint8_t out[FZN_SETTING_MAX], const uint8_t setter[32],
                        const uint8_t about[32], uint64_t version, const char *value)
{
	size_t len = 0;

	signing_as = setter[0];
	if (fzn_setting_issue_ranked(setter, &SIGN, FZN_SCOPE_ESTATE, about, version,
	                             (const uint8_t *)"revocation/k", 12u, value != NULL,
	                             (const uint8_t *)value, value ? strlen(value) : 0u,
	                             FZN_SETTING_RANK_ROOT, out, &len)
	    != FZN_SETTING_OK)
		return 0;
	return len;
}

static fzn_contact_device_err_t keep_setting(const uint8_t *bytes, size_t len)
{
	return fzn_contact_estate_keep_k_setting(&STORE, &HASH, &SIGN, owner, bytes, len);
}

static void test_a_root_setting_of_k(void)
{
	static fzn_contact_device_t d;
	static fzn_contact_estate_item_t it;
	static uint8_t one[FZN_SETTING_MAX], two[FZN_SETTING_MAX], other_k[FZN_SETTING_MAX];
	static uint8_t clear[FZN_SETTING_MAX], bad[FZN_SETTING_MAX];
	static uint8_t request[8], reply[FZN_CONTACT_DEVICES_REPLY_MAX];
	static uint8_t row[FZN_CONTACT_ESTATE_ROW_MAX];
	const uint8_t *got = NULL;
	size_t one_len, two_len, other_len, clear_len, bad_len, n = 0, got_len = 9;
	uint8_t k = 0;

	memset(rows, 0, sizeof(rows));
	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	vote_item(&it, admin_a, phone, 300u);
	admin_chain(&it, admin_a);
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_keep_k(&STORE, &HASH, owner, 2u, 1000u)
	                         == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 0 && k == 2u,
	      "fixture: an admin's vote under the host's k of 2 dropped the device");

	/* THE ROOT LOWERS k TO 1, as `set quorum 1` writes it. */
	one_len = k_setting(one, owner, owner, 10u, "1");
	CHECK(one_len && keep_setting(one, one_len) == FZN_CONTACT_DEVICE_OK && judged(&d, &k) == 1
	              && k == 1u,
	      "the root's setting of k 1 did not stand over the host's 2");

	/* A HOST BEHIND ITS JOURNAL: its word of 2, heard later, and the older
	 * setting it holds -- neither raises k again. */
	two_len = k_setting(two, owner, owner, 5u, "2");
	CHECK(fzn_contact_estate_keep_k(&STORE, &HASH, owner, 2u, 2000u) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 1 && k == 1u,
	      "a stale host's k of 2, heard later, raised k over the root's setting");
	CHECK(two_len && keep_setting(two, two_len) == FZN_CONTACT_DEVICE_OK && judged(&d, &k) == 1
	              && k == 1u,
	      "an older version of the root's setting replaced the newer");

	/* A KEY NO ROOT-ADD NAMES sets nothing, however new. */
	other_len = k_setting(other_k, admin_a, owner, 20u, "3");
	CHECK(other_len && keep_setting(other_k, other_len) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 1 && k == 1u,
	      "a setting by a key that is no root decided k");

	/* A CLEAR leaves the host's word and the records to decide. */
	clear_len = k_setting(clear, owner, owner, 30u, NULL);
	CHECK(clear_len && keep_setting(clear, clear_len) == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 0 && k == 2u,
	      "after the root's clear, k was not the host's 2 again");

	/* REFUSED: another estate's, another cell, a changed byte. */
	bad_len = k_setting(bad, owner, other, 40u, "1");
	CHECK(bad_len && keep_setting(bad, bad_len) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a setting about another estate was kept");
	signing_as = owner[0];
	CHECK(fzn_setting_issue_ranked(owner, &SIGN, FZN_SCOPE_ESTATE, owner, 41u,
	                               (const uint8_t *)"journal/window", 14u, 1,
	                               (const uint8_t *)"1", 1u, FZN_SETTING_RANK_ROOT, bad, &bad_len)
	                      == FZN_SETTING_OK
	              && keep_setting(bad, bad_len) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a setting of another cell was kept as k");
	memcpy(bad, one, one_len);
	bad[one_len - 70u] ^= 1u;
	CHECK(keep_setting(bad, one_len) == FZN_CONTACT_DEVICE_ERR_REFUSED,
	      "a setting changed after signing was kept");

	/* THE MESSAGES: asked, answered with the setting or with none. */
	CHECK(fzn_contact_estate_k_query(request, sizeof(request), &n) && n == 2u
	              && (n = fzn_contact_estate_k_answer(request, 2u, one, one_len, reply,
	                                                  sizeof(reply)))
	                         == 4u + one_len
	              && fzn_contact_estate_k_reply(reply, n, &got, &got_len) && got_len == one_len
	              && memcmp(got, one, one_len) == 0,
	      "the root's setting did not cross whole");
	CHECK((n = fzn_contact_estate_k_answer(request, 2u, NULL, 0u, reply, sizeof(reply))) == 4u
	              && fzn_contact_estate_k_reply(reply, n, &got, &got_len) && got_len == 0u,
	      "a host holding no setting did not answer none");
	CHECK(!fzn_contact_estate_k_reply(reply, n + 1u, &got, &got_len)
	              && !fzn_contact_estate_k_answer(request, 3u, one, one_len, reply, sizeof(reply)),
	      "a reply a byte long was read, or a request a byte long answered");

	/* PASSED ON between members as a row, kept as the host's would be. */
	memset(rows, 0, sizeof(rows));
	CHECK(fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_estate_keep_k(&STORE, &HASH, owner, 2u, 3000u)
	                         == FZN_CONTACT_DEVICE_OK,
	      "fixture: the vote and a host's 2 again, no setting");
	memcpy(row, owner, 32u);
	row[32] = 0xfdu;
	memcpy(row + 33u, one, one_len);
	CHECK(fzn_contact_estate_take_row(&STORE, &HASH, &SIGN, 0u, row, 33u + one_len)
	                      == FZN_CONTACT_DEVICE_OK
	              && judged(&d, &k) == 1 && k == 1u,
	      "a root's setting passed on by a member did not decide k");
}

/* sec 800: twenty keys a held cut names, past the old room of sixteen a
 * round asked, every one listed. */
static void test_every_cut_key_listed(void)
{
	static fzn_contact_estate_item_t it;
	uint8_t (*list)[32] = NULL, (*kept)[32];
	uint8_t grantee[32], cut[32], small[16][32], seen[20];
	size_t room = 0, n = 0, i, j;
	int ok = 1, distinct = 1;

	memset(rows, 0, sizeof(rows));
	memset(cut, 0x5c, sizeof(cut));
	for (i = 0; i < 20u && ok; i++) {
		memset(grantee, (int)(0x40u + i), sizeof(grantee));
		memset(&it, 0, sizeof(it));
		it.kind = FZN_CONTACT_ESTATE_VOTE;
		it.record_len = FZN_REVOCATION_LEN;
		revoked_by(it.record, owner, &member, grantee, 400u + i, cut);
		ok = fzn_contact_estate_keep(&STORE, &HASH, &SIGN, owner, &it) == FZN_CONTACT_DEVICE_OK;
	}
	CHECK(ok, "fixture: twenty votes of the owner's, each with a line");
	CHECK(fzn_contact_estate_cut_keys(&STORE, &HASH, owner, small, 16u, &n)
	                      == FZN_CONTACT_DEVICE_ERR_ROOM
	              && n == 20u,
	      "a room of sixteen held twenty cut keys, or did not count them");
	CHECK(fzn_contact_estate_cut_keys_all(&STORE, &HASH, owner, &list, &room, &n)
	                      == FZN_CONTACT_DEVICE_OK
	              && n == 20u && room >= 20u && list,
	      "not every one of twenty cut keys listed into a list grown to fit");
	memset(seen, 0, sizeof(seen));
	for (i = 0; list && i < n; i++) {
		for (j = 0; j < 32u && list[i][j] == list[i][0]; j++)
			;
		if (j != 32u || list[i][0] < 0x40u || list[i][0] >= 0x54u || seen[list[i][0] - 0x40u])
			distinct = 0;
		else
			seen[list[i][0] - 0x40u] = 1;
	}
	CHECK(distinct, "the twenty listed are not the twenty grantees, each once");
	kept = list;
	CHECK(fzn_contact_estate_cut_keys_all(&STORE, &HASH, owner, &list, &room, &n)
	                      == FZN_CONTACT_DEVICE_OK
	              && n == 20u && list == kept,
	      "listed again, the list kept between calls was grown again");
	free(list);
}

/* WHO STANDS HERE, by the first octet of a root; and a device its owner's estate took back. */
static uint8_t standing[4], given_up;

static int theirs(void *ctx, const uint8_t root[FZN_PUBKEY_LEN], const fzn_contact_device_t *held)
{
	(void)ctx;
	return memchr(standing, root[0], sizeof(standing)) && (!held || fzn_contact_device_key(held)[0] != given_up);
}

/* A DEVICE IS NOT ANOTHER'S FOR THE NAMING, sec 2221: `other`, a contact too, signs a chain to
 * `phone`, `owner`'s device, and offers it with phone's own record. The row stays `owner`'s; and
 * goes where the phone itself says, and where `owner` holds it no more. */
static void test_a_device_named_by_another(void)
{
	static fzn_contact_device_t mine, theirs_said, got;
	uint8_t was[32];

	memset(rows, 0, sizeof(rows));
	standing[0] = owner[0];
	standing[1] = other[0];
	device(&mine, phone, 1000u);
	granted(&mine, phone, &member);
	memcpy(was, owner, 32u);
	memcpy(owner, other, 32u);
	device(&theirs_said, phone, 1000u);
	granted(&theirs_said, phone, &member);
	memcpy(owner, was, 32u);
	CHECK(fzn_contact_device_verify(&theirs_said, &SIGN, &member, 2000u) == FZN_CONTACT_DEVICE_OK,
	      "fixture: anybody's chain to a key verifies");
	CHECK(fzn_contact_device_keep_shown(&STORE, &mine, 0, theirs, NULL) == FZN_CONTACT_DEVICE_OK, "a new device was not kept");
	CHECK(fzn_contact_device_keep_shown(&STORE, &theirs_said, 0, theirs, NULL) == FZN_CONTACT_DEVICE_ERR_ANOTHERS
	              && fzn_contact_device_get(&STORE, phone, &got) == FZN_CONTACT_DEVICE_OK && memcmp(got.owner, owner, 32u) == 0,
	      "a contact took another contact's device by naming it");
	/* ITS OWN WORD moves it, on an older record too; and back. */
	CHECK(fzn_contact_device_keep_shown(&STORE, &theirs_said, 1, theirs, NULL) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_device_get(&STORE, phone, &got) == FZN_CONTACT_DEVICE_OK && memcmp(got.owner, other, 32u) == 0,
	      "a device that changed account could not say so");
	device(&mine, phone, 900u);
	granted(&mine, phone, &member);
	CHECK(fzn_contact_device_keep_shown(&STORE, &mine, 1, theirs, NULL) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_device_get(&STORE, phone, &got) == FZN_CONTACT_DEVICE_OK && memcmp(got.owner, owner, 32u) == 0,
	      "a device restored to its account before could not say so");
	/* THE SAME PERSON'S OLDER RECORD is stale as ever. */
	device(&mine, phone, 800u);
	granted(&mine, phone, &member);
	CHECK(fzn_contact_device_keep_shown(&STORE, &mine, 1, theirs, NULL) == FZN_CONTACT_DEVICE_ERR_STALE,
	      "an older record of the same person's replaced the newer");
	/* GIVEN UP BY THE ONE IT IS KEPT FOR, or they stand here no more: anybody's to name. */
	given_up = phone[0];
	CHECK(fzn_contact_device_keep_shown(&STORE, &theirs_said, 0, theirs, NULL) == FZN_CONTACT_DEVICE_OK,
	      "a device its person's estate took back could not be another's");
	given_up = 0u;
	standing[1] = 0u;
	CHECK(fzn_contact_device_keep_shown(&STORE, &mine, 0, theirs, NULL) == FZN_CONTACT_DEVICE_OK,
	      "a device of one who is no contact now could not be another's");
	/* A CONTACT'S OWN FIRST KEY, no row of it kept: another's by its own word alone. */
	memset(rows, 0, sizeof(rows));
	standing[1] = phone[0];
	CHECK(fzn_contact_device_keep_shown(&STORE, &mine, 0, theirs, NULL) == FZN_CONTACT_DEVICE_ERR_ANOTHERS,
	      "a contact named another contact's own key as its device");
	CHECK(fzn_contact_device_keep_shown(&STORE, &mine, 1, theirs, NULL) == FZN_CONTACT_DEVICE_OK,
	      "a contact's first key could not say it is another's device now");
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failure counts");
	failures = before;
	checks -= 1;
}


/* ASK ME NOW, sec 1856: two bytes said and answered as an offer taken is, and
 * nothing else taken for it. */
static void test_news(void)
{
	uint8_t news[FZN_CONTACT_DEVICES_NEWS_LEN], reply[8], longer[FZN_CONTACT_DEVICES_NEWS_LEN + 1u] = { 0 };
	size_t n;

	CHECK(!fzn_contact_devices_news(news, 1u) && fzn_contact_devices_news(news, sizeof(news)), "news could not be said");
	n = fzn_contact_devices_news_answer(news, sizeof(news), reply, sizeof(reply));
	CHECK(n != 0u && fzn_contact_devices_offer_reply(reply, n), "news is not answered, or not as an offer taken");
	memcpy(longer, news, sizeof(news));
	CHECK(!fzn_contact_devices_news_answer(longer, sizeof(longer), reply, sizeof(reply))
	              && !fzn_contact_devices_news_answer(news, 1u, reply, sizeof(reply))
	              && !fzn_contact_devices_news_answer(news, sizeof(news), reply, 1u),
	      "news of another length is taken, or an answer written past its room");
	longer[1] = (uint8_t)FZN_CONTACT_DEVICES_QUERY;
	CHECK(!fzn_contact_devices_news_answer(longer, sizeof(news), reply, sizeof(reply)), "a query is taken for news");
}

static int told_taken(void *ctx, const uint8_t *record, size_t len)
{
	*(int *)ctx = record && record[0] == 0x5cu && record[len - 1u] == 0x5cu ? (int)len : -1;
	return 1;
}

/* A DEVICE DROPPED AS TAKEN OUT, sec 2032: kept apart from the devices, as it was, and
 * listed and let go by itself; and a record told, answered as an offer is. */
static void test_heard_and_told(void)
{
	static fzn_contact_device_t d, list[4];
	uint8_t request[2u + FZN_CONTACT_ESTATE_RECORD_MAX + 1u], reply[8], record[FZN_CONTACT_ESTATE_RECORD_MAX + 1u];
	size_t count = 0, len = 0, n;
	int seen = 0;

	memset(rows, 0, sizeof(rows));
	device(&d, phone, 1000u);
	granted(&d, phone, &member);
	d.port = 47000u;
	memcpy(d.address, "10.0.0.2", 9u);
	d.address_len = 8u;
	CHECK(fzn_contact_heard_keep(&STORE, &d) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_heard_list(&STORE, list, 4u, &count) == FZN_CONTACT_DEVICE_OK && count == 1u
	              && !memcmp(fzn_contact_device_key(&list[0]), phone, 32u) && list[0].port == 47000u && list[0].hop_count == 1u,
	      "a device dropped as taken out does not read back whole");
	CHECK(fzn_contact_device_list(&STORE, list, 4u, &count) == FZN_CONTACT_DEVICE_OK && count == 0u,
	      "a device dropped as taken out is listed among those kept");
	CHECK(fzn_contact_heard_get(&STORE, phone, &list[1]) == FZN_CONTACT_DEVICE_OK && !memcmp(&list[1], &list[0], sizeof(d))
	              && fzn_contact_device_get(&STORE, phone, &list[1]) == FZN_CONTACT_DEVICE_ERR_ABSENT,
	      "a device dropped as taken out is not found by its key, or is found as one kept");
	CHECK(fzn_contact_heard_remove(&STORE, phone) == FZN_CONTACT_DEVICE_OK
	              && fzn_contact_heard_remove(&STORE, phone) == FZN_CONTACT_DEVICE_ERR_ABSENT
	              && fzn_contact_heard_get(&STORE, phone, &list[1]) == FZN_CONTACT_DEVICE_ERR_ABSENT
	              && fzn_contact_heard_list(&STORE, list, 4u, &count) == FZN_CONTACT_DEVICE_OK && count == 0u,
	      "a device dropped as taken out is not let go, or let go twice");
	memset(record, 0x5c, sizeof(record));
	CHECK(fzn_contact_devices_told(record, 40u, request, sizeof(request), &len) && len == 42u
	              && !fzn_contact_devices_told(record, sizeof(record), request, sizeof(request), &len)
	              && !fzn_contact_devices_told(record, 40u, request, 41u, &len),
	      "a record is not told, or one too long or past its room is");
	(void)fzn_contact_devices_told(record, 40u, request, sizeof(request), &len);
	n = fzn_contact_devices_told_answer(request, len, told_taken, &seen, reply, sizeof(reply));
	CHECK(n && fzn_contact_devices_offer_reply(reply, n) == 1 && seen == 40, "a record told is not handed on whole, or answered");
	CHECK(!fzn_contact_devices_told_answer(request, 2u, told_taken, &seen, reply, sizeof(reply))
	              && !fzn_contact_devices_news_answer(request, len, reply, sizeof(reply)),
	      "an empty record is taken, or one told is taken for news");
}

/* WHAT A TOLD LINE'S TAKER IS HANDED, and answers. */
static uint8_t line_device[32], line_id[16], line_answer;
static char line_text[600];
static size_t line_len;
static uint64_t line_stime;

static uint8_t line_taken(void *ctx, const uint8_t device_key[32], const uint8_t id[16], uint64_t stime, const char *text,
                          size_t len)
{
	(void)ctx;
	memcpy(line_device, device_key, 32u);
	memcpy(line_id, id, 16u);
	line_stime = stime;
	line_len = len < sizeof(line_text) ? len : sizeof(line_text);
	memcpy(line_text, text, line_len);
	return line_answer;
}

/* LINES TOLD BACK, sec 2043: which device delivered a line is kept by line and read back, and
 * no other line's; how far a device was told reads all zero until kept, back whole after, and
 * so again once forgotten; a line told is handed on whole and answered as its taker says, an
 * answer about another line read as none. */
static void test_lines_told_back(void)
{
	static const uint8_t id[16] = { 1, 2, 3 }, other_id[16] = { 9 };
	uint8_t from[32], request[FZN_CONTACT_DEVICES_LINE_TOLD_MAX + 1u], reply[32];
	fzn_contact_lines_told_t t, back;
	uint64_t filed = 0;
	size_t len = 0, n;
	int seen = 0;

	memset(rows, 0, sizeof(rows));
	CHECK(fzn_contact_line_from_keep(&STORE, &HASH, owner, id, phone, 1234u)
	              && fzn_contact_line_from_get(&STORE, &HASH, owner, id, from, &filed) && !memcmp(from, phone, 32u)
	              && filed == 1234u && !fzn_contact_line_from_get(&STORE, &HASH, owner, other_id, from, NULL)
	              && !fzn_contact_line_from_get(&STORE, &HASH, other, id, from, NULL),
	      "which device delivered a line does not read back, or reads back for another line");
	CHECK(fzn_contact_lines_told_get(&STORE, &HASH, phone, &back) && !back.done && !back.told && !back.begun,
	      "a device never told of reads as told of");
	memset(&t, 0, sizeof(t));
	t.done = 1;
	t.told = 7u;
	t.begun = 1;
	t.at = 42u;
	memcpy(t.device, other, 32u);
	t.seq = 99u;
	CHECK(fzn_contact_lines_told_put(&STORE, &HASH, phone, &t) && fzn_contact_lines_told_get(&STORE, &HASH, phone, &back)
	              && back.done == 1 && back.told == 7u && back.begun == 1 && back.at == 42u
	              && !memcmp(back.device, other, 32u) && back.seq == 99u,
	      "how far a device was told does not read back whole");
	CHECK(fzn_contact_lines_told_forget(&STORE, &HASH, phone) && fzn_contact_lines_told_get(&STORE, &HASH, phone, &back)
	              && !back.done && !back.told,
	      "a device kept again is not told of afresh");
	CHECK(fzn_contact_devices_line_told(phone, id, 5555u, "night", 5u, request, sizeof(request), &len)
	              && len == 2u + 32u + 16u + 8u + 2u + 5u
	              && !fzn_contact_devices_line_told(phone, id, 1u, line_text, 513u, request, sizeof(request), &len),
	      "a line is not told, or one past its length is");
	(void)fzn_contact_devices_line_told(phone, id, 5555u, "night", 5u, request, sizeof(request), &len);
	line_answer = FZN_CONTACT_LINE_FILED;
	n = fzn_contact_devices_line_told_answer(request, len, line_taken, NULL, reply, sizeof(reply));
	CHECK(n == FZN_CONTACT_DEVICES_LINE_TAKEN_LEN && !memcmp(line_device, phone, 32u) && !memcmp(line_id, id, 16u)
	              && line_stime == 5555u && line_len == 5u && !memcmp(line_text, "night", 5u)
	              && fzn_contact_devices_line_taken_reply(reply, n, id) == FZN_CONTACT_LINE_FILED
	              && fzn_contact_devices_line_taken_reply(reply, n, other_id) == -1,
	      "a line told is not handed on whole, or its answer not read as given");
	CHECK(!fzn_contact_devices_line_told_answer(request, len - 1u, line_taken, NULL, reply, sizeof(reply))
	              && !fzn_contact_devices_told_answer(request, len, told_taken, &seen, reply, sizeof(reply)),
	      "a line told short of its text is taken, or a line told is taken for a record");
}

static uint8_t group_seen[32], disown_answer;
static int disown_grouped;

static uint8_t group_line_taken(void *ctx, const uint8_t device_key[32], const uint8_t group[32], const uint8_t id[16],
                                uint64_t stime, const char *text, size_t len)
{
	memcpy(group_seen, group, 32u);
	return line_taken(ctx, device_key, id, stime, text, len);
}

static uint8_t disown_taken(void *ctx, const uint8_t *group, const uint8_t id[16])
{
	(void)ctx;
	disown_grouped = group != NULL;
	if (group)
		memcpy(group_seen, group, 32u);
	memcpy(line_id, id, 16u);
	return disown_answer;
}

/* WHAT A GROUP'S LINE, A DISOWN AND THE ALARM KEEP AND SAY, sec 2062: which host sealed a group
 * line and its own id, by group and filed id; how far a device was told of in a group, apart
 * from its line between the two and from another group's; GROUP_LINE_TOLD, LINE_DISOWN and their
 * answers whole and refused short; the disowns asked of a contact kept once each, in pieces past
 * one, and let go whichever is answered; and the alarm's table read back, its empty slots not
 * kept. */
static void test_group_lines_and_disowns(void)
{
	static const uint8_t id[16] = { 5, 5, 5 }, filed[16] = { 7, 7 }, other_id[16] = { 8 };
	uint8_t group[32], group2[32], host[32], own_id[16], request[FZN_CONTACT_DEVICES_GROUP_LINE_TOLD_MAX + 1u], reply[32];
	fzn_contact_lines_told_t t, back;
	fzn_contact_disown_t d;
	fzn_contact_told_alarm_t alarms[FZN_CONTACT_TOLD_ALARMS_MAX], read[FZN_CONTACT_TOLD_ALARMS_MAX];
	size_t len = 0, n, i, count;
	int all, once;

	memset(rows, 0, sizeof(rows));
	memset(group, 0xc1, sizeof(group));
	memset(group2, 0xc2, sizeof(group2));
	CHECK(fzn_contact_group_line_from_keep(&STORE, &HASH, group, filed, phone, id, 99u)
	              && fzn_contact_group_line_from_get(&STORE, &HASH, group, filed, host, own_id) && !memcmp(host, phone, 32u)
	              && !memcmp(own_id, id, 16u) && !fzn_contact_group_line_from_get(&STORE, &HASH, group2, filed, host, own_id)
	              && !fzn_contact_group_line_from_get(&STORE, &HASH, group, other_id, host, own_id)
	              && !fzn_contact_line_from_get(&STORE, &HASH, group, filed, host, NULL),
	      "which host sealed a group's line does not read back, or reads back for another line or as a line between two");
	memset(&t, 0, sizeof(t));
	t.told = 3u;
	t.done = 1;
	CHECK(fzn_contact_group_lines_told_put(&STORE, &HASH, phone, group, &t)
	              && fzn_contact_group_lines_told_get(&STORE, &HASH, phone, group, &back) && back.done && back.told == 3u
	              && fzn_contact_group_lines_told_get(&STORE, &HASH, phone, group2, &back) && !back.done
	              && fzn_contact_lines_told_get(&STORE, &HASH, phone, &back) && !back.done
	              && fzn_contact_group_lines_told_forget(&STORE, &HASH, phone, group)
	              && fzn_contact_group_lines_told_get(&STORE, &HASH, phone, group, &back) && !back.done,
	      "how far a device was told of in a group reads for another group, or for its lines between two, or stays");
	CHECK(fzn_contact_devices_group_line_told(phone, group, id, 4444u, "night", 5u, request, sizeof(request), &len)
	              && len == 2u + 32u + 32u + 16u + 8u + 2u + 5u
	              && !fzn_contact_devices_group_line_told(phone, group, id, 1u, line_text, 513u, request, sizeof(request), &len),
	      "a group's line is not told, or one past its length is");
	(void)fzn_contact_devices_group_line_told(phone, group, id, 4444u, "night", 5u, request, sizeof(request), &len);
	line_answer = FZN_CONTACT_LINE_OWN;
	n = fzn_contact_devices_group_line_told_answer(request, len, group_line_taken, NULL, reply, sizeof(reply));
	CHECK(n == FZN_CONTACT_DEVICES_LINE_TAKEN_LEN && !memcmp(group_seen, group, 32u) && !memcmp(line_device, phone, 32u)
	              && !memcmp(line_id, id, 16u) && line_stime == 4444u && line_len == 5u && !memcmp(line_text, "night", 5u)
	              && fzn_contact_devices_line_taken_reply(reply, n, id) == FZN_CONTACT_LINE_OWN,
	      "a group's line told is not handed on whole, or its answer not read as given");
	CHECK(!fzn_contact_devices_group_line_told_answer(request, len - 1u, group_line_taken, NULL, reply, sizeof(reply))
	              && !fzn_contact_devices_line_told_answer(request, len, line_taken, NULL, reply, sizeof(reply)),
	      "a group's line told short is taken, or taken for a line between two");
	/* LINE_DISOWN, between two and in a group. */
	CHECK(fzn_contact_devices_line_disown(NULL, id, request, sizeof(request), &len) && len == FZN_CONTACT_DEVICES_LINE_DISOWN_LEN,
	      "a disown is not written, or not at its length");
	disown_answer = FZN_CONTACT_DISOWN_MARKED;
	disown_grouped = 1;
	n = fzn_contact_devices_line_disown_answer(request, len, disown_taken, NULL, reply, sizeof(reply));
	CHECK(n == FZN_CONTACT_DEVICES_LINE_DISOWNED_LEN && !disown_grouped && !memcmp(line_id, id, 16u)
	              && fzn_contact_devices_line_disowned_reply(reply, n, id) == FZN_CONTACT_DISOWN_MARKED
	              && fzn_contact_devices_line_disowned_reply(reply, n, other_id) == -1,
	      "a disown between two is handed on as a group's, or its answer not read as given");
	(void)fzn_contact_devices_line_disown(group, id, request, sizeof(request), &len);
	disown_answer = FZN_CONTACT_DISOWN_NONE + 1u;
	n = fzn_contact_devices_line_disown_answer(request, len, disown_taken, NULL, reply, sizeof(reply));
	CHECK(n && disown_grouped && !memcmp(group_seen, group, 32u)
	              && fzn_contact_devices_line_disowned_reply(reply, n, id) == FZN_CONTACT_DISOWN_REFUSED
	              && !fzn_contact_devices_line_disown_answer(request, len - 1u, disown_taken, NULL, reply, sizeof(reply))
	              && fzn_contact_devices_line_disowned_reply(reply, n - 1u, id) == -1,
	      "a group's disown loses its group, an outcome past the last is not refused, or one short is taken");
	/* THE DISOWNS ASKED OF A CONTACT: 70 of them, past a piece, each kept once. */
	memset(rows, 0, sizeof(rows));
	all = 1;
	for (i = 0; i < 70u; i++) {
		uint8_t each[16] = { 0 };

		each[0] = (uint8_t)i;
		all &= fzn_contact_disown_add(&STORE, &HASH, owner, i % 2u ? group : NULL, each, 1000u + i);
	}
	once = fzn_contact_disown_add(&STORE, &HASH, owner, NULL, (const uint8_t[16]){ 0 }, 1u);
	for (count = 0; fzn_contact_disown_get(&STORE, &HASH, owner, count, &d); count++)
		;
	CHECK(all && once && count == 70u && fzn_contact_disown_get(&STORE, &HASH, owner, 69u, &d) && d.id[0] == 69u
	              && !memcmp(d.group, group, 32u) && d.at == 1069u && !fzn_contact_disown_get(&STORE, &HASH, other, 0u, &d),
	      "the disowns asked of a contact are not kept once each in order, past a piece, or read for another contact");
	{
		uint8_t first[16] = { 0 }, odd[16] = { 0 };
		int gone_first, gone_odd, still = 1;

		odd[0] = 3u;
		gone_first = fzn_contact_disown_drop(&STORE, &HASH, owner, NULL, first)
		             && fzn_contact_disown_drop(&STORE, &HASH, owner, group, odd);
		for (count = 0; fzn_contact_disown_get(&STORE, &HASH, owner, count, &d); count++)
			still &= !(d.id[0] == 0u || d.id[0] == 3u);
		gone_odd = fzn_contact_disown_drop(&STORE, &HASH, owner, NULL, odd);
		CHECK(gone_first && gone_odd && still && count == 68u,
		      "a disown answered is not let go, another moves away with it, or one never kept is not gone");
	}
	/* EVERY ONE REFUSED, sec 2440: a talk asks 32, and the next goes on after them, so each is
	 * asked before any is asked again. */
	{
		static uint8_t asked[256];
		size_t place = 0, talk, at, sent, held = 0, first = 0, again = 0;

		memset(asked, 0, sizeof(asked));
		while (fzn_contact_disown_get(&STORE, &HASH, owner, held, &d))
			held++;
		for (talk = 0; talk * 32u < held; talk++)
			for (at = FZN_CONTACT_DISOWN_START, sent = 0;
			     fzn_contact_disown_next(&STORE, &HASH, owner, &place, &at, sent, 32u, &d); sent++, at++) {
				again += asked[d.id[0]] != 0u;
				first += !asked[d.id[0]]++;
			}
		CHECK(held > 64u && first == held && again == 0u && place == 0u,
		      "the first 32 refused kept the others from being asked");
		/* ONE THAT WOULD NOT GO INTO A REQUEST, every one of them, ends the talk too; and a
		 * place past a list grown shorter begins at the first. */
		place = 40u;
		for (at = FZN_CONTACT_DISOWN_START, talk = 0;
		     talk < 400u && fzn_contact_disown_next(&STORE, &HASH, owner, &place, &at, 0u, 32u, &d); talk++)
			at++;
		CHECK(talk == held - 40u, "a talk whose lines go into no request did not end");
		place = held + 9u;
		at = FZN_CONTACT_DISOWN_START;
		CHECK(fzn_contact_disown_next(&STORE, &HASH, owner, &place, &at, 0u, 32u, &d) && at == 0u && place == 0u,
		      "a list grown shorter than the place was not begun at its first");
	}
	while (fzn_contact_disown_get(&STORE, &HASH, owner, 0u, &d))
		if (!fzn_contact_disown_drop(&STORE, &HASH, owner, memcmp(d.group, group, 32u) ? NULL : group, d.id))
			break;
	CHECK(!fzn_contact_disown_get(&STORE, &HASH, owner, 0u, &d), "the disowns answered one by one do not all go");
	/* THE ALARM'S TABLE, across a restart. */
	memset(alarms, 0, sizeof(alarms));
	memcpy(alarms[2].key, owner, 32u);
	alarms[2].lines = 4u;
	alarms[2].at = 777u;
	memcpy(alarms[5].key, group, 32u);
	alarms[5].group = 1;
	alarms[5].lines = 1u;
	alarms[5].at = 888u;
	CHECK(fzn_contact_told_alarms_get(&STORE, &HASH, read, FZN_CONTACT_TOLD_ALARMS_MAX, &n) && n == 0u,
	      "an alarm table never kept reads as one");
	CHECK(fzn_contact_told_alarms_put(&STORE, &HASH, alarms, FZN_CONTACT_TOLD_ALARMS_MAX)
	              && fzn_contact_told_alarms_get(&STORE, &HASH, read, FZN_CONTACT_TOLD_ALARMS_MAX, &n) && n == 2u
	              && !memcmp(read[0].key, owner, 32u) && !read[0].group && read[0].lines == 4u && read[0].at == 777u
	              && !memcmp(read[1].key, group, 32u) && read[1].group && read[1].lines == 1u && read[1].at == 888u,
	      "the alarm's table does not read back as kept, or keeps its empty slots");
	memset(alarms, 0, sizeof(alarms));
	CHECK(fzn_contact_told_alarms_put(&STORE, &HASH, alarms, FZN_CONTACT_TOLD_ALARMS_MAX)
	              && fzn_contact_told_alarms_get(&STORE, &HASH, read, FZN_CONTACT_TOLD_ALARMS_MAX, &n) && n == 0u,
	      "an alarm table emptied reads back with what it had");
}

/* THE TWO BUILDS' LEVELS, sec 2167: asked and answered; and a refusal is a build of before. */
static void test_the_level_messages(void)
{
	uint8_t ask[8], reply[64], its = 9u;
	size_t len = 0, n;

	CHECK(fzn_contact_devices_level_ask(2u, ask, sizeof(ask), &len) && len == FZN_CONTACT_DEVICES_LEVEL_LEN && ask[2] == 2u
	              && !fzn_contact_devices_level_ask(2u, ask, 2u, &len),
	      "a level's question does not say the asker's");
	n = fzn_contact_devices_level_answer(ask, len, 5u, &its, reply, sizeof(reply));
	CHECK(n == FZN_CONTACT_DEVICES_LEVEL_LEN && its == 2u && fzn_contact_devices_level_reply(reply, n) == 5,
	      "a level's question does not tell each the other's");
	its = 9u;
	CHECK(!fzn_contact_devices_level_answer(reply, n, 5u, &its, ask, sizeof(ask)) && its == 9u,
	      "an answer was answered, as two hosts would for ever");
	(void)fzn_contact_devices_level_ask(2u, ask, sizeof(ask), &len);
	ask[1] = (uint8_t)FZN_CONTACT_DEVICES_TAKEN;
	CHECK(!fzn_contact_devices_level_answer(ask, len, 5u, &its, reply, sizeof(reply))
	              && !fzn_contact_devices_level_answer(ask, len - 1u, 5u, &its, reply, sizeof(reply)),
	      "another message was answered as a level's question");
	n = fzn_status_write(reply, sizeof(reply), FZN_STATUS_DENIED, "a contact may only fetch what is shared with it");
	CHECK(fzn_contact_devices_level_reply(reply, n) == 0, "a contact's host that refuses the question is not of level 0");
	n = fzn_status_write(reply, sizeof(reply), FZN_STATUS_UNSUPPORTED, NULL);
	CHECK(fzn_contact_devices_level_reply(reply, n) == 0, "a sibling that knows no such question is not of level 0");
	n = fzn_status_write(reply, sizeof(reply), FZN_STATUS_BUSY, NULL);
	CHECK(fzn_contact_devices_level_reply(reply, n) == -1, "a busy host was taken as an old one");
	n = fzn_status_write(reply, sizeof(reply), FZN_STATUS_SHEDDING, NULL);
	CHECK(fzn_contact_devices_level_reply(reply, n) == -1, "a host that sheds the question was taken as an old one");
	CHECK(fzn_contact_devices_level_reply(NULL, 0u) == -1, "no answer was taken as an old host's");
}

int main(void)
{
	test_news();
	memset(owner, 0x11, sizeof(owner));
	memset(phone, 0x22, sizeof(phone));
	memset(other, 0x33, sizeof(other));
	memset(member.b, 0x44, sizeof(member.b));
	memset(share.b, 0x55, sizeof(share.b));
	memset(admin_cap.b, 0x66, sizeof(admin_cap.b));
	memset(admin_a, 0x77, sizeof(admin_a));
	memset(admin_b, 0x88, sizeof(admin_b));
	memset(root2, 0x99, sizeof(root2));
	memset(grantor, 0xaa, sizeof(grantor));
	test_the_suite_can_tell_pass_from_fail();
	test_an_entry_round_trips();
	test_what_makes_one_hold();
	test_the_store();
	test_a_device_named_by_another();
	test_the_messages();
	test_a_listing_by_sums();
	test_thousands_of_devices();
	test_a_contacts_revocations();
	test_the_revoked_messages();
	test_a_contacts_estate();
	test_the_first_host_taken_back();
	test_a_contacts_member_as_grantor();
	test_the_estate_messages();
	test_estate_rows_between_members();
	test_a_contacts_act_log();
	test_the_act_log_messages();
	test_a_root_setting_of_k();
	test_every_cut_key_listed();
	test_heard_and_told();
	test_taken_out_told();
	test_lines_told_back();
	test_group_lines_and_disowns();
	test_the_level_messages();
	if (failures) {
		fprintf(stderr, "node contact_devices_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node contact_devices_test: all %d checks passed\n", checks);
	return 0;
}
