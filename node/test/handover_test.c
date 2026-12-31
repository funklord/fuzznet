/* node handover_test -- whether another host has everything here, sec 1883:
 * two stores in memory, one asking the other through the real messages. */

#include "../handover.h"

#include <stdio.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, what)                                                                     \
	do {                                                                                  \
		checks++;                                                                     \
		if (!(cond)) {                                                                \
			failures++;                                                           \
			fprintf(stderr, "  FAIL handover_test.c:%d: %s\n", __LINE__, what);   \
		}                                                                             \
	} while (0)

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0xcbf29ce484222325u;
	size_t i;

	(void)ctx;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3u;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (i + 1u)) * 0x100000001b3u;
		out[i] = (uint8_t)(h >> 32);
	}
	return 1;
}
static const fzn_hash_ops_t HASH = { mix_hash, NULL };

#define ROWS 128u
struct mem {
	struct {
		unsigned slot;
		uint8_t subject[32];
		char text[32];
	} rows[ROWS];
	size_t n;
	int blind; /* lists nothing */
	int unread; /* lists, and reads nothing */
	uint8_t blobs[4][32];
	size_t n_blobs;
};

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap,
                    size_t *len)
{
	const struct mem *m = ctx;
	size_t i;

	for (i = 0; i < m->n; i++)
		if (m->rows[i].slot == (unsigned)slot && memcmp(m->rows[i].subject, subject, 32u) == 0) {
			*len = strlen(m->rows[i].text);
			if (m->unread) {
				*len = cap + 1u;
				return 1;
			}
			memcpy(out, m->rows[i].text, *len);
			return 1;
		}
	return 0;
}

static int mem_each(void *ctx, fzn_persist_slot_t slot, int (*fn)(void *arg, const uint8_t subject[FZN_PUBKEY_LEN]),
                    void *arg)
{
	const struct mem *m = ctx;
	size_t i;

	if (m->blind)
		return 0;
	for (i = 0; i < m->n; i++)
		if (m->rows[i].slot == (unsigned)slot && !fn(arg, m->rows[i].subject))
			break;
	return 1;
}

static void put(struct mem *m, unsigned slot, unsigned which, const char *text)
{
	m->rows[m->n].slot = slot;
	memset(m->rows[m->n].subject, (int)which, 32u);
	(void)snprintf(m->rows[m->n].text, sizeof(m->rows[m->n].text), "%s", text);
	m->n++;
}

static int mem_blob(void *ctx, const uint8_t root[32])
{
	const struct mem *m = ctx;
	size_t i;

	for (i = 0; i < m->n_blobs; i++)
		if (memcmp(m->blobs[i], root, 32u) == 0)
			return 1;
	return 0;
}

static int mem_blobs(void *ctx, int (*fn)(void *arg, const uint8_t root[32]), void *arg)
{
	const struct mem *m = ctx;
	size_t i;

	for (i = 0; i < m->n_blobs; i++)
		if (!fn(arg, m->blobs[i]))
			break;
	return 1;
}

static size_t mem_card(void *ctx, uint8_t *out, size_t cap)
{
	(void)ctx;
	if (cap < 4u)
		return 0;
	memcpy(out, "card", 4u);
	return 4u;
}

static int taken;

/* THE OTHER TAKES what is offered of one slot, unless it begins with `no`. */
static int mem_take(void *ctx, unsigned slot, const uint8_t *bytes, size_t len)
{
	(void)ctx;
	taken++;
	return slot == FZN_PERSIST_NOTE_HISTORY && len > 2u && memcmp(bytes, "no", 2u) != 0;
}

static size_t mem_offer(void *ctx, unsigned slot, const uint8_t subject[32], uint8_t *out, size_t cap)
{
	size_t len = 0;

	return slot == FZN_PERSIST_NOTE_HISTORY && mem_load(ctx, (fzn_persist_slot_t)slot, subject, out, cap, &len) ? len : 0u;
}

static struct mem here, over;
static fzn_persist_ops_t here_ops, over_ops;
static fzn_handover_server_t server;
static int silent, old, asks;

static int ask(void *ctx, const uint8_t *request, size_t request_len, uint8_t *reply, size_t reply_cap,
               size_t *reply_len)
{
	(void)ctx;
	asks++;
	if (silent)
		return 0;
	if (old) {
		memcpy(reply, "malformed", 9u);
		*reply_len = 9u;
		return 1;
	}
	*reply_len = fzn_handover_answer(&server, request, request_len, reply, reply_cap);
	return *reply_len > 0u;
}

static uint8_t reply[4096];

static fzn_handover_err_t walked(fzn_handover_t *h)
{
	fzn_handover_err_t err;
	int i;

	fzn_handover_begin(h);
	for (i = 0; i < 200; i++)
		if ((err = fzn_handover_step(h, ask, NULL, reply, sizeof(reply))) != FZN_HANDOVER_MORE)
			return err;
	return FZN_HANDOVER_MORE;
}

static void test_sorted(void)
{
	unsigned slot, named = 0;

	/* RETIRED NUMBERS hold nothing and are in no table. */
	static const uint8_t RETIRED[] = { 10u, 12u, 18u, 25u };

	for (slot = 1u; slot < FZN_PERSIST_SLOT_END; slot++) {
		if (memchr(RETIRED, (int)slot, sizeof(RETIRED)))
			continue;
		if (fzn_handover_rule(slot) == FZN_HANDOVER_UNSORTED)
			fprintf(stderr, "  slot %u\n", slot);
		CHECK(fzn_handover_rule(slot) != FZN_HANDOVER_UNSORTED,
		      "a slot nobody sorted: say in handover.c whether a person would miss it");
		if (fzn_handover_rule(slot) > FZN_HANDOVER_OWN) {
			CHECK(fzn_handover_word(slot)[0] != '\0', "what is asked about has a word for it");
			named++;
		}
	}
	CHECK(named > 10u, "a person's slots are asked about");
	CHECK(fzn_handover_rule(FZN_PERSIST_OWN_IDENTITY) == FZN_HANDOVER_OWN, "a host's key is its own");
}

static int known_by_the_line(void *ctx, unsigned slot, const uint8_t subject[32])
{
	(void)ctx;
	return slot == FZN_PERSIST_FILE_SHARE && subject[0] == 7u;
}

static void test_walk(void)
{
	fzn_handover_t h;
	unsigned i;

	memset(&h, 0, sizeof(h));
	h.store = &here_ops;
	h.hash = &HASH;
	h.blobs = mem_blobs;
	h.ctx = &here;

	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 0u && h.asked == 0u && asks == 0,
	      "nothing here is had by anybody, with nothing asked");

	for (i = 0; i < 40u; i++) {
		put(&here, FZN_PERSIST_MESSAGE_LINE, i, "a line");
		put(&over, FZN_PERSIST_MESSAGE_LINE, i, "a line, read there");
	}
	put(&here, FZN_PERSIST_NOTE, 1u, "a note");
	put(&over, FZN_PERSIST_NOTE, 1u, "a note");
	put(&here, FZN_PERSIST_OWN_IDENTITY, 0u, "a key");
	memset(here.blobs[0], 0x51, 32u);
	memset(over.blobs[0], 0x51, 32u);
	here.n_blobs = over.n_blobs = 1u;
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 0u && h.asked == 42u,
	      "every row and file had, and this host's own key not asked about");
	CHECK(asks == 4, "thirty-two rows an ask");

	put(&here, FZN_PERSIST_MESSAGE_LINE, 60u, "a line");
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 1u && h.lacking[FZN_PERSIST_MESSAGE_LINE] == 1u,
	      "a line not had is counted, by what it is");
	here.n--;

	(void)snprintf(here.rows[80 - 40].text, sizeof(here.rows[0].text), "a newer note");
	CHECK(here.rows[40].slot == FZN_PERSIST_NOTE, "the note");
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 1u && h.lacking[FZN_PERSIST_NOTE] == 1u,
	      "an older note there is not this one had");
	(void)snprintf(here.rows[40].text, sizeof(here.rows[0].text), "a note");

	/* A SETTING, its row begun with a rank and when each host learned it. */
	put(&here, FZN_PERSIST_SETTING, 2u, "\x81" "AAAAAAAAas signed");
	put(&over, FZN_PERSIST_SETTING, 2u, "\x81" "BBBBBBBBas signed");
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 0u, "one setting, learned at another time");
	(void)snprintf(over.rows[over.n - 1u].text, sizeof(over.rows[0].text), "%s", "\x81" "BBBBBBBBas it was");
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking[FZN_PERSIST_SETTING] == 1u, "an older one is not it");
	here.n--;
	over.n--;

	memset(here.blobs[1], 0x52, 32u);
	here.n_blobs = 2u;
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking[FZN_HANDOVER_BLOBS] == 1u, "a file here alone");
	here.n_blobs = 1u;

	here.unread = 1;
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 41u, "a row that will not be read is not had");
	here.unread = 0;
	here.blind = 1;
	CHECK(walked(&h) == FZN_HANDOVER_ERR_STORE, "a store that will not list is no empty one");
	here.blind = 0;

	silent = 1;
	CHECK(walked(&h) == FZN_HANDOVER_ERR_NO_ANSWER, "nobody answering");
	silent = 0;
	CHECK(fzn_handover_step(&h, ask, NULL, reply, sizeof(reply)) == FZN_HANDOVER_MORE && h.asked == 1u,
	      "and gone on with from there");
	old = 1;
	CHECK(walked(&h) == FZN_HANDOVER_ERR_SHAPE, "a host of before this says so, and is not taken for a yes");
	old = 0;

	/* A ROW THE OTHER KNOWS WITHOUT IT. */
	put(&here, FZN_PERSIST_FILE_SHARE, 7u, "sent in a line");
	put(&here, FZN_PERSIST_FILE_SHARE, 8u, "shared by hand");
	h.own = known_by_the_line;
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking[FZN_PERSIST_FILE_SHARE] == 1u && h.asked == 43u,
	      "a row the other knows without it is asked about, or one it does not is not");
	h.own = NULL;
	here.n -= 2u;

	/* AN EARLIER VERSION, which comes by nothing but being given. */
	put(&here, FZN_PERSIST_NOTE_HISTORY, 4u, "version one");
	put(&here, FZN_PERSIST_NOTE_HISTORY, 5u, "no version of its");
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 2u && taken == 0, "offered only where this host offers");
	h.offer = mem_offer;
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 1u && taken == 2,
	      "what it takes it has, and what it will not it lacks");
	server.take = NULL;
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 2u, "a host that takes nothing lacks both");
	server.take = mem_take;
	here.n -= 2u;

	put(&here, 10u, 3u, "what nobody sorted");
	CHECK(walked(&h) == FZN_HANDOVER_DONE && h.lacking_all == 1u, "a slot nobody sorted holds the leaving up");
	here.n--;
	fzn_handover_free(&h);
}

static fzn_handover_leaves_t leave_said = FZN_HANDOVER_LEAVES_OUT;
static fzn_handover_leaves_t mem_leave(void *ctx, unsigned *more)
{
	(void)ctx;
	*more = 3u;
	return leave_said;
}

static void test_answer(void)
{
	fzn_handover_leaves_t said;
	unsigned more;
	uint8_t request[4u + 64u] = { FZN_CMD_RECONCILE, FZN_RECONCILE_HELD_QUERY, FZN_PERSIST_NOTE, 1u };
	uint8_t card[8];
	size_t len = 0;

	memset(request + 4, 1, 32u);
	CHECK(fzn_handover_answer(&server, request, sizeof(request), reply, sizeof(reply)) == 5u
	              && reply[4] == FZN_RECONCILE_HAS_ANOTHER,
	      "a note of other bytes is another");
	CHECK(fzn_handover_answer(&server, request, sizeof(request) - 1u, reply, sizeof(reply)) == 0u, "cut short");
	CHECK(fzn_handover_answer(&server, request, sizeof(request), reply, 4u) == 0u, "no room");
	put(&over, FZN_PERSIST_LOST, 1u, "marked");
	request[2] = FZN_PERSIST_LOST;
	CHECK(fzn_handover_answer(&server, request, sizeof(request), reply, sizeof(reply)) == 0u,
	      "who a host marked lost is told nobody");
	request[2] = 200u;
	CHECK(fzn_handover_answer(&server, request, sizeof(request), reply, sizeof(reply)) == 0u, "no such slot");
	request[3] = 0u;
	CHECK(fzn_handover_answer(&server, request, 4u, reply, sizeof(reply)) == 0u, "none asked about");

	CHECK(fzn_handover_card(ask, NULL, card, sizeof(card), &len, reply, sizeof(reply)) == FZN_HANDOVER_DONE
	              && len == 4u && memcmp(card, "card", 4u) == 0,
	      "its card");
	CHECK(fzn_handover_card(ask, NULL, card, 3u, &len, reply, sizeof(reply)) == FZN_HANDOVER_ERR_SHAPE && len == 0u,
	      "a card there is no room for");
	CHECK(fzn_handover_leave(ask, NULL, &said, &more, reply, sizeof(reply)) != FZN_HANDOVER_DONE,
	      "a device that takes nobody out said it did");
	server.leave = mem_leave;
	CHECK(fzn_handover_leave(ask, NULL, &said, &more, reply, sizeof(reply)) == FZN_HANDOVER_DONE
	              && said == FZN_HANDOVER_LEAVES_OUT && more == 0u,
	      "out, with nobody waited for");
	leave_said = FZN_HANDOVER_LEAVES_WAITS;
	CHECK(fzn_handover_leave(ask, NULL, &said, &more, reply, sizeof(reply)) == FZN_HANDOVER_DONE
	              && said == FZN_HANDOVER_LEAVES_WAITS && more == 3u,
	      "how many more are waited for");
	leave_said = FZN_HANDOVER_LEAVES_NOT_MINE;
	CHECK(fzn_handover_leave(ask, NULL, &said, &more, reply, sizeof(reply)) == FZN_HANDOVER_DONE
	              && said == FZN_HANDOVER_LEAVES_NOT_MINE && more == 0u,
	      "one that would not");
	{
		const uint8_t longer[3] = { (uint8_t)FZN_CMD_RECONCILE, (uint8_t)FZN_RECONCILE_LEAVE_QUERY, 0u };

		CHECK(fzn_handover_answer(&server, longer, sizeof(longer), reply, sizeof(reply)) == 0u
		              && fzn_handover_answer(&server, longer, 2u, reply, 3u) == 0u,
		      "a leaving with more in it, or no room for its answer");
	}
	server.card = NULL;
	CHECK(fzn_handover_card(ask, NULL, card, sizeof(card), &len, reply, sizeof(reply)) != FZN_HANDOVER_DONE,
	      "a host with none to give");
}

int main(void)
{
	here_ops.load = mem_load;
	here_ops.each = mem_each;
	here_ops.ctx = &here;
	over_ops = here_ops;
	over_ops.ctx = &over;
	server.store = &over_ops;
	server.hash = &HASH;
	server.blob = mem_blob;
	server.card = mem_card;
	server.take = mem_take;
	server.ctx = &over;

	test_sorted();
	test_walk();
	test_answer();
	printf("handover_test: %d checks, %d failures\n", checks, failures);
	return failures != 0;
}
