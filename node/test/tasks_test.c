/* node tasks_test -- a task done once, by the best host, and by the next where that fails, sec
 * 2212. What a task says is read with every word asked for; who may, in which order and when; and
 * then an estate of hosts, each with a store and a clock of its own, between which records are
 * carried where they are joined: hosts die, are cut off and come back, and the count of who is
 * at it at one time is what is tested. */

#define _POSIX_C_SOURCE 200809L

#include "../task.h"
#include "../tasks.h"
#include "../../messages/line.h"
#include "../../state/setting.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures, checks;

#define CHECK(cond, what)                                                                                              \
	do {                                                                                                           \
		checks++;                                                                                              \
		if (!(cond)) {                                                                                         \
			failures++;                                                                                    \
			fprintf(stderr, "  FAIL tasks_test.c:%d: %s\n", __LINE__, what);                               \
		}                                                                                                      \
	} while (0)

static uint8_t signing_as;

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

static uint64_t hashed; /* how often: a host weighed for a task is a hash */

static int mix_hash(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	uint64_t h = 0x84222325cbf29ce4ull;
	size_t i;

	(void)ctx;
	hashed++;
	for (i = 0; i < in_len; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	for (i = 0; i < out_len; i++) {
		h = (h ^ (uint64_t)i ^ h >> 29) * 0x100000001b3ull;
		out[i] = (uint8_t)(h >> 40);
	}
	return 1;
}

static const fzn_hash_ops_t HASH = { mix_hash, NULL };

/* ---- what a task says ------------------------------------------------------- */

#define ALL "do=backup needs=disk>=100,system=linux best=most:disk,is:power=mains wake=no until=never next=1m alive=4m " \
	"longest=1h twice=harmless"

static int reads(const char *text, fzn_task_t *t, char why[1024])
{
	return fzn_task_read(text, strlen(text), t, why, 1024u);
}

static void test_what_it_says(void)
{
	static const char *const NOT[] = {
		"do=Backup", "do=backup do=backup", "needs=", "needs=disk>=many", "needs=a,,b", "best=disk", "best=most:",
		"best=is:power", "wake=yes", "until=5", "next=0s", "alive=4x", "longest=99999d", "twice=maybe",
		"from=now", "from=5", "from=2:00", "from=24:00", "from=02:60", "from=2027-02-29T02:00", "from=2027-1-05T02:00",
		"from=2027-01-05", "phase=x", "every=", "with=%zz", "with=%", "with=%4", "voters=12", "whatever=1", "word",
	};
	static const char *const SAID[][2] = {
		{ "needs=disk>100", "needs=disk>100: write >= or <=, not >" },
		{ "needs=system=linux,disk<9", "needs=disk<9: write >= or <=, not <" },
		{ "needs=os!linux", "needs=os!linux: write !=, not !" },
		{ "needs=os==linux", "needs=os==linux: write = once" },
		{ "needs=disk>=100GB", "needs=disk>=100GB: 100GB is no whole number, in the unit that fact-list shows: 100, not 100GB" },
		{ "needs=disk>=", "needs=disk>=: disk>= what?" },
		{ "needs=", "needs=: say what a host must have, a comma between two, or nothing" },
		{ "best=disk", "best=disk: the most of it or the least? most:disk, least:disk, or is:disk=VALUE" },
		{ "best=any:disk", "best=any:disk: before the colon comes most, least or is, not any" },
		{ "best=is:power", "best=is:power: is what? as is:power=mains" },
		{ "wake=10", "wake=10: 10 what? 10s, 10m, 10h or 1d" },
		{ "wake=yes", "wake=yes: write a whole number and s, m, h or d, as 90s, 10m, 4h or 1d; or no" },
		{ "until=0h", "until=0h: that is no time at all: write never" },
		{ "longest=9999d", "longest=9999d: 3650d is the most" },
		{ "twice=no", "twice=no: write harmless, or harmful where two hosts at it at once would do harm" },
		{ "from=2:00", "from=2:00: write 02:00, not 2:00" },
		{ "from=24:00", "from=24:00: no clock says 24:00: 00:00 to 23:59" },
		{ "from=2027-02-29T02:00", "from=2027-02-29T02:00: there is no such day" },
		{ "from=2027-01-05", "from=2027-01-05: at what time of that day? 2027-01-05T02:00" },
		{ "do=Backup", "do=Backup: write the name that task-run was given, a-z 0-9 . _ - to 64 bytes" },
		{ "with=100%", "with=100%: a % in it is written %25, and a space %20" },
		{ "do=backup nightly", "nightly: a word of a task's is WORD=VALUE" },
	};
	static fzn_task_t t;
	char why[1024] = "", text[FZN_TASK_TEXT_MAX + 64u];
	const char *all;
	size_t i;

	CHECK(reads(ALL, &t, why) && !strcmp(t.does, "backup") && t.n_needs == 2u && t.needs[0].how == '>' && t.needs[0].number == 100
	              && t.n_best == 2u && t.best[1].how == 'i' && !strcmp(t.best[1].value, "mains") && !t.wake_ms
	              && !t.until_ms && t.next_ms == 60000u && t.alive_ms == 240000u && t.longest_ms == 3600000u && !t.harmful,
	      "a task that says all it is asked was not read as it says");
	CHECK(!reads("", &t, why) && strstr(why, "do= (") && strstr(why, "needs= (") && strstr(why, "best= (") && strstr(why, "wake= (")
	              && strstr(why, "until= (") && strstr(why, "next= (") && strstr(why, "alive= (") && strstr(why, "longest= (")
	              && strstr(why, "twice= ("),
	      "a task that says nothing was not told all that it lacks at once");
	/* EACH WORD LEFT OUT BY ITSELF is asked for by its name. */
	for (all = ALL; *all;) {
		const size_t n = strcspn(all, " "), head = (size_t)(all - ALL);
		char name[32];

		(void)snprintf(text, sizeof(text), "%.*s%s", (int)head, ALL, all[n] ? all + n + 1u : "");
		(void)snprintf(name, sizeof(name), "say %.*s= (", (int)strcspn(all, "="), all);
		CHECK(!reads(text, &t, why) && strstr(why, name) && !strchr(why, ';'), text);
		all += n + (all[n] != '\0');
	}
	/* WHAT IS WRONG WITH WHAT WAS TYPED, and what to type for it. */
	for (i = 0; i < sizeof(SAID) / sizeof(SAID[0]); i++) {
		char got[1100];

		(void)reads(SAID[i][0], &t, why);
		(void)snprintf(got, sizeof(got), "%s <-- %s", why, SAID[i][0]);
		CHECK(!strcmp(why, SAID[i][1]), got);
	}
	for (i = 0; i < sizeof(NOT) / sizeof(NOT[0]); i++) {
		CHECK(!reads(NOT[i], &t, why) && !strstr(why, "does not say"), NOT[i]);
	}
	CHECK(!reads("do=a needs=nothing best=any wake=no until=never next=1m alive=1m longest=1h twice=harmless", &t, why)
	              && strstr(why, "alive"),
	      "a host was to be called silent before its word could have come");
	CHECK(!reads(ALL " every=10m", &t, why) && strstr(why, "every"), "a run was to begin inside the last");
	CHECK(reads(ALL " with=a%20b with=c every=1d from=1900000012345", &t, why) && t.every_ms == 86400000u && t.from_ms == 1900000012345u,
	      "arguments, a time to begin and one to go again were not read");
	CHECK(!reads(ALL " from=1798700000", &t, why) && strstr(why, "from=1798700000000"), "seconds were taken for ms, or what they are in ms is not said");
	CHECK(reads(ALL " from=02:05", &t, why) && t.clock.said && !t.clock.year && t.clock.hour == 2 && t.clock.minute == 5 && !t.from_ms,
	      "a time of the clock was not read");
	CHECK(reads(ALL " from=2028-02-29T23:59 phase=1835477940000", &t, why) && t.clock.year == 2028 && t.clock.month == 2 && t.clock.day == 29
	              && t.clock.hour == 23 && t.from_ms == 1835477940000u,
	      "a day and its time were not read, or which moment the host that took it said that is");
}

/* WHAT IS FREE IS SAID SELDOM: a disk in use is never as it was a minute ago. */
static void test_how_much_is_free(void)
{
	const uint64_t gib = 1ull << 30;
	uint64_t said = fzn_task_free_said(UINT64_MAX, 803u * gib);
	unsigned times = 0;
	uint64_t i;

	CHECK(said == 803u && fzn_task_free_said(said, 703u * gib) == 803u && fzn_task_free_said(said, 904u * gib) == 803u,
	      "what is free is said again before an eighth of it came or went");
	CHECK(fzn_task_free_said(said, 702u * gib) == 702u && fzn_task_free_said(said, 905u * gib) == 905u,
	      "an eighth of what was free is gone, or free again, and is not said");
	/* NEARLY FULL, on either side of a whole one, and none at all. */
	for (i = 0, said = 1u; i < 100u; i++) {
		const uint64_t now = fzn_task_free_said(said, i % 2u ? gib - 1u : gib);

		times += now != said;
		said = now;
	}
	CHECK(!times, "one that stands at a whole GiB is said at each look");
	CHECK(fzn_task_free_said(1u, gib / 2u) == 0 && fzn_task_free_said(0, gib / 2u) == 0 && fzn_task_free_said(0, 2u * gib) == 2u,
	      "a full disk is not said to be full, or for good");
}

static void test_who_may(void)
{
	fzn_task_host_t h[4];
	static fzn_task_t t;
	char why[1024];
	size_t order[4], i;

	memset(h, 0, sizeof(h));
	for (i = 0; i < 4u; i++)
		memset(h[i].key, (int)i + 1, 32u);
	h[0].facts = "do.backup=1 disk=100 system=linux power=battery";
	h[1].facts = "do.backup=1 disk=900 system=linux power=battery";
	h[2].facts = "do.backup=1 disk=900 system=linux power=mains";
	h[3].facts = "disk=9000 system=linux power=mains";
	CHECK(reads(ALL, &t, why), "the fixture was not read");
	CHECK(fzn_task_order(&t, 1, &HASH, h, 4, order) == 3u && order[0] == 2u && order[1] == 1u && order[2] == 0u,
	      "the hosts are not ordered by the wishes, the first deciding first, or one that does not offer it is among them");
	CHECK(!fzn_task_may(&t, &h[3], why, sizeof(why)) && strstr(why, "no program there offers backup"), "why a host may not is not said");
	h[0].facts = "do.backup=1 disk=99 system=linux";
	CHECK(!fzn_task_may(&t, &h[0], why, sizeof(why)) && !strcmp(why, "its disk is 99"), "a host with too small a disk may, or why not is not said");
	h[0].facts = "do.backup=1 system=linux";
	CHECK(!fzn_task_may(&t, &h[0], why, sizeof(why)) && strstr(why, "does not say its disk"), "a host that does not say its disk may");
	h[0].facts = "do.backup=0 disk=100 system=linux";
	CHECK(!fzn_task_may(&t, &h[0], why, sizeof(why)), "a program that has no room offers it");
	h[0].facts = "xdo.backup=1 do.backups=1 disk=100 system=linux";
	CHECK(!fzn_task_may(&t, &h[0], why, sizeof(why)), "another operation was taken for this one");

	/* ALIKE BY EVERY WISH: a place each all the same, and another first for another run. */
	{
		unsigned firsts[4] = { 0, 0, 0, 0 };
		uint64_t run;

		for (i = 0; i < 4u; i++)
			h[i].facts = "do.backup=1 disk=500 system=linux power=mains";
		for (run = 1; run <= 64u; run++) {
			CHECK(fzn_task_order(&t, run, &HASH, h, 4, order) == 4u, "four alike are not four");
			firsts[order[0]]++;
		}
		CHECK(firsts[0] && firsts[1] && firsts[2] && firsts[3], "of hosts alike one has every run");
		h[2].underway = 1;
		CHECK(fzn_task_order(&t, 3, &HASH, h, 4, order) == 4u && order[3] == 2u, "one that is at something already is not the last of its equals");
	}
}

/* A VOTE IS HELD: whoever was told yes may be at it, until it says it is not or has been unheard
 * for longer than it may go on. */
static void test_a_vote_held(void)
{
	static fzn_task_t t;
	fzn_task_vote_t mine;
	fzn_task_word_t first, other;
	char why[1024];
	const uint64_t now = 1798700000000ull;

	CHECK(reads(ALL, &t, why), "the fixture was not read");
	t.at_ms = 5u;
	memset(&mine, 0, sizeof(mine));
	memset(&first, 0, sizeof(first));
	memset(first.host, 1, sizeof(first.host));
	first.says = FZN_TASK_SAYS_WORKING;
	first.stated_ms = 5u;
	first.run = first.turn = 1u;
	first.said_ms = now;
	other = first;
	memset(other.host, 2, sizeof(other.host));
	other.says = FZN_TASK_SAYS_CLAIMED;
	other.turn = 2u;
	CHECK(fzn_task_may_vote(&t, NULL, &first, 1u, &first, now), "a first vote was not given");
	memcpy(mine.claimer, first.host, sizeof(mine.claimer));
	mine.stated_ms = 5u;
	mine.run = mine.turn = 1u;
	mine.beat_ms = now;
	mine.held_ms = fzn_task_vote_until(&t, now);
	CHECK(fzn_task_may_vote(&t, &mine, &first, 1u, &first, now + 60000u), "a vote was not given again to who has it");
	CHECK(!fzn_task_may_vote(&t, &mine, &first, 1u, &other, now + t.alive_ms), "a vote went to a second host while the first may be at it");
	CHECK(fzn_task_may_vote(&t, &mine, &first, 1u, &other, now + 2u * t.alive_ms), "a vote is held for a host unheard for twice as long as it may be");
	first.says = FZN_TASK_SAYS_FAILED;
	CHECK(fzn_task_may_vote(&t, &mine, &first, 1u, &other, now + 1000u), "a vote is held for a host that says it has ended");
	other.turn = 1u;
	mine.turn = 2u;
	CHECK(!fzn_task_may_vote(&t, &mine, &first, 1u, &other, now + 9u * t.alive_ms), "a vote went back to a turn that is over");
	/* IT HAS LOST ITS TURN, and its program has not said that it has stopped. */
	mine.turn = 1u;
	other.turn = 2u;
	first.until_ms = now + t.alive_ms;
	CHECK(!fzn_task_may_vote(&t, &mine, &first, 1u, &other, now + t.alive_ms), "a vote went to a second host while the first one's program may be at it");
	CHECK(fzn_task_may_vote(&t, &mine, &first, 1u, &other, first.until_ms + t.alive_ms / 4u), "a vote is held for a program that cannot be at it any more");
	/* AT WHAT THE TASK SAID BEFORE, by the word of one this voter never agreed on. */
	first.says = FZN_TASK_SAYS_WORKING;
	first.stated_ms = 4u;
	CHECK(!fzn_task_may_vote(&t, NULL, &first, 1u, &other, now), "a vote was given while a program may be at the task as it was stated before");
	CHECK(fzn_task_may_vote(&t, NULL, &first, 1u, &other, first.until_ms + t.alive_ms / 4u), "a vote is held for what was stated before for good");
	/* A TIME FAR OFF, as a stolen device may write before it is taken out, sec 2460. */
	first.until_ms = now + 3650u * 86400000ull;
	CHECK(!fzn_task_may_vote(&t, NULL, &first, 1u, &other, now + 86400000u)
	              && fzn_task_may_vote(&t, NULL, &first, 1u, &other, now + 8u * 86400000u),
	      "one word of what was stated before holds a task up for years");
	first.said_ms = now + 3650u * 86400000ull;
	first.until_ms = first.said_ms + t.alive_ms;
	CHECK(fzn_task_may_vote(&t, NULL, &first, 1u, &other, now), "a word said years ahead holds a task up until then");
	first.stated_ms = 5u;
	first.says = FZN_TASK_SAYS_FAILED;
	first.said_ms = now;
	first.until_ms = now + 3650u * 86400000ull;
	CHECK(fzn_task_may_vote(&t, &mine, &first, 1u, &other, now + 2u * t.alive_ms), "one word of a program at it holds a task up for years");
	{
		fzn_task_standing_t st;

		t.harmful = 1;
		t.at_ms = 5u;
		first.began_ms = now;
		fzn_task_stands(&t, &first, 1u, now + 2u * t.alive_ms, NULL, NULL, &st);
		CHECK(st.state == FZN_TASK_OPEN && st.turn == 2u, "one word of a program at it keeps the turn from everybody for years");
		first.until_ms = 0;
		first.says = FZN_TASK_SAYS_LATER;
		first.again_ms = now + 3650u * 86400000ull;
		fzn_task_stands(&t, &first, 1u, now + 86400000u, NULL, NULL, &st);
		CHECK(st.state == FZN_TASK_WAITING, "one put off is tried again before its time");
		fzn_task_stands(&t, &first, 1u, now + 8u * 86400000u, NULL, NULL, &st);
		CHECK(st.state == FZN_TASK_OPEN, "one word puts a task off for years");
	}
}

/* ---- an estate ----------------------------------------------------------------- */

#define HOSTS 7
#define ROWS 1500
#define SENT 6000

struct row {
	int used;
	fzn_persist_slot_t slot;
	uint8_t subject[FZN_PUBKEY_LEN];
	size_t len;
	uint8_t *bytes;
};

struct sent {
	uint8_t bytes[FZN_SETTING_MAX];
	size_t len;
	unsigned to; /* a bit for each host that has it */
};

static struct host {
	struct row rows[ROWS];
	fzn_persist_ops_t store;
	fzn_buckets_t b;
	fzn_node_identity_t id;
	fzn_node_records_cache_t cache;
	fzn_node_records_t nr;
	fzn_node_tasks_t tasks;
	uint64_t heard[HOSTS];
	int on;
	int64_t clock; /* how far its clock is from the true one, ms */
	const char *facts;
	/* ITS PROGRAM. */
	int offers;
	int frozen; /* it does its work and says nothing any longer */
	int at, does_fail;
	uint64_t asks_ms; /* it says that it is alive so often; 0, at every step */
	uint64_t dies_ms; /* and takes so long to stop */
	uint64_t asked, heard_ok, stops;
	const char *says; /* its last line; NULL "that was it" */
	unsigned loses;   /* so many answers that gave it a turn are lost on their way */
	uint64_t back;    /* on again since then, nobody's records heard yet; 0 where they were */
	fzn_node_task_turn_t turn;
	uint64_t began, takes, kept_on;
	unsigned done;
} hosts[HOSTS];

static struct sent sent[SENT];
static size_t n_sent;
static uint64_t true_ms;
static unsigned side[HOSTS]; /* hosts of one side reach each other */
static int current, n_hosts, trace;
static uint64_t work_ms;
static char undone[128];

static struct row *row_of(struct host *h, fzn_persist_slot_t slot, const uint8_t *subject, int make)
{
	size_t at = ((size_t)subject[0] * 251u + (size_t)subject[1] * 7u + subject[2] + (size_t)slot * 13u) % ROWS, i;
	struct row *spare = NULL;

	for (i = 0; i < ROWS; i++, at = (at + 1u) % ROWS) {
		struct row *const r = &h->rows[at];

		if (!r->used) {
			spare = r;
			break;
		}
		if (r->slot == slot && !memcmp(r->subject, subject, FZN_PUBKEY_LEN))
			return r;
	}
	if (!make || !spare)
		return NULL;
	spare->used = 1;
	spare->slot = slot;
	memcpy(spare->subject, subject, FZN_PUBKEY_LEN);
	return spare;
}

static int mem_load(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, uint8_t *out, size_t cap, size_t *len)
{
	struct row *r = row_of(ctx, slot, subject, 0);

	if (!r || !r->bytes || r->len > cap)
		return 0;
	memcpy(out, r->bytes, r->len);
	*len = r->len;
	return 1;
}

static int mem_save(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject, const uint8_t *bytes, size_t len)
{
	struct host *h = ctx;
	struct row *r = row_of(h, slot, subject, 1);
	uint8_t *copy = malloc(len + 1u);

	if (!r || !copy) {
		free(copy);
		fprintf(stderr, "tasks_test: the fixture's store is full\n");
		exit(2);
	}
	memcpy(copy, bytes, len);
	free(r->bytes);
	r->bytes = copy;
	r->len = len;
	return 1;
}

static int mem_list(void *ctx, fzn_persist_slot_t slot, uint8_t *out, size_t max, size_t *count)
{
	struct host *h = ctx;
	size_t n = 0, i;

	for (i = 0; i < ROWS; i++)
		if (h->rows[i].used && h->rows[i].bytes && h->rows[i].slot == slot) {
			if (n >= max)
				return 0;
			memcpy(out + n++ * FZN_PUBKEY_LEN, h->rows[i].subject, FZN_PUBKEY_LEN);
		}
	*count = n;
	return 1;
}

static int mem_remove(void *ctx, fzn_persist_slot_t slot, const uint8_t *subject)
{
	struct row *r = row_of(ctx, slot, subject, 0);

	if (r) {
		free(r->bytes);
		r->bytes = NULL;
	}
	return 1;
}

static uint64_t now_ms(void)
{
	return (uint64_t)((int64_t)true_ms + hosts[current].clock);
}

static int host_at(void *ctx, size_t i, uint8_t key[32], uint64_t *heard_ms, char name[FZN_TASK_WORD_MAX + 1u])
{
	struct host *h = ctx;

	if (i >= (size_t)n_hosts)
		return 0;
	memset(key, (int)i + 1, 32u);
	*heard_ms = h == &hosts[i] ? now_ms() : h->heard[i];
	(void)snprintf(name, FZN_TASK_WORD_MAX + 1u, "host %zu", i);
	return 1;
}

static void keep_on(void *ctx, const uint8_t key[32], uint64_t for_ms)
{
	(void)ctx;
	(void)for_ms;
	hosts[key[0] - 1u].kept_on++;
}

static uint64_t unheard_ms(void *ctx)
{
	const struct host *const h = ctx;

	return h->back && n_hosts > 1 ? true_ms - h->back + 1u : 0u;
}

/* ON AGAIN, its daemon begun anew, with what it held as it went off. */
static void on_again(int i)
{
	current = i;
	fzn_node_tasks_free(&hosts[i].tasks);
	hosts[i].on = 1;
	hosts[i].at = 0;
	hosts[i].back = true_ms;
}

static void on_undone(void *ctx, const fzn_task_t *t, const char *why)
{
	(void)ctx;
	(void)snprintf(undone, sizeof(undone), "%s: %s", t->name, why);
}

static void on_said(void *ctx, fzn_entry_level_t level, const char *line)
{
	(void)level;
	if (trace)
		fprintf(stderr, "%8" PRIu64 " s host %d: %s\n", true_ms / 1000u % 1000000u, (int)((struct host *)ctx - hosts), line);
}

/* EVERY RECORD WRITTEN goes to be carried: found by reading what a host holds that nobody has
 * been told of. */
static void one_held(void *ctx, const struct fzn_setting *s)
{
	uint8_t bytes[FZN_SETTING_MAX];
	size_t len = 0, i;

	(void)ctx;
	if (s->setter[0] != current + 1)
		return;
	signing_as = s->setter[0];
	if (fzn_setting_issue_ranked(s->setter, &SIGN, s->scope, s->about, s->version, s->key, s->key_len, s->set, s->value,
	                             s->value_len, s->rank, bytes, &len)
	    != FZN_SETTING_OK)
		return;
	for (i = 0; i < n_sent; i++)
		if (sent[i].len == len && !memcmp(sent[i].bytes, bytes, len))
			return;
	if (n_sent == SENT) {
		fprintf(stderr, "tasks_test: more records than the fixture carries\n");
		exit(2);
	}
	memcpy(sent[n_sent].bytes, bytes, len);
	sent[n_sent].len = len;
	sent[n_sent++].to = 1u << current;
}

static void carried(void)
{
	size_t i;
	int a, b;

	for (current = 0; current < n_hosts; current++) {
		static uint64_t had[HOSTS];

		if (!hosts[current].on)
			continue;
		if (hosts[current].cache.written != had[current])
			(void)fzn_node_records_under(&hosts[current].nr, (const uint8_t *)"list/", 5u, one_held, NULL);
		had[current] = hosts[current].cache.written;
	}
	for (a = 0; a < n_hosts; a++)
		for (b = 0; b < n_hosts; b++) {
			if (a == b || !hosts[a].on || !hosts[b].on || side[a] != side[b])
				continue;
			current = b;
			hosts[b].heard[a] = now_ms();
			hosts[b].back = 0;
			for (i = 0; i < n_sent; i++) {
				uint8_t subject[FZN_PUBKEY_LEN];
				uint32_t month;

				if (!(sent[i].to & 1u << a) || (sent[i].to & 1u << b))
					continue;
				sent[i].to |= 1u << b;
				if (fzn_node_records_place(&hosts[b].nr, sent[i].bytes, sent[i].len, subject, &month, NULL))
					(void)fzn_node_records_file(&hosts[b].nr, subject, month, sent[i].bytes, sent[i].len);
				fzn_node_tasks_moved(&hosts[b].tasks);
			}
		}
}

static void estate(int n)
{
	int i;
	size_t k;

	for (i = 0; i < HOSTS; i++) {
		struct host *h = &hosts[i];

		current = i;
		fzn_node_tasks_free(&h->tasks);
		fzn_node_records_cache_free(&h->cache);
		for (k = 0; k < ROWS; k++)
			free(h->rows[k].bytes);
		memset(h, 0, sizeof(*h));
		h->store.load = mem_load;
		h->store.save = mem_save;
		h->store.list = mem_list;
		h->store.remove = mem_remove;
		h->store.ctx = h;
		h->b.store = &h->store;
		h->b.hash = &HASH;
		memset(h->id.pubkey, i + 1, sizeof(h->id.pubkey));
		h->id.sign = &SIGN;
		h->nr.b = &h->b;
		h->nr.verify = &SIGN;
		h->nr.id = &h->id;
		h->nr.now_ms = now_ms;
		h->nr.cache = &h->cache;
		h->tasks.records = &h->nr;
		h->tasks.hash = &HASH;
		h->tasks.self = h->id.pubkey;
		h->tasks.host_at = host_at;
		h->tasks.keep_on = keep_on;
		h->tasks.undone = on_undone;
		h->tasks.unheard_ms = unheard_ms;
		h->tasks.said = on_said;
		h->tasks.ctx = h;
		h->on = 1;
		h->offers = 1;
		side[i] = 0;
	}
	n_hosts = n;
	n_sent = 0;
	true_ms = 1798700000000ull;
	work_ms = 600000u;
	undone[0] = '\0';
}

static void as(int i)
{
	current = i;
	signing_as = (uint8_t)(i + 1);
}

/* HOW MANY PROGRAMS ARE AT IT now. */
static int at_it(void)
{
	int i, n = 0;

	for (i = 0; i < n_hosts; i++)
		n += hosts[i].on && hosts[i].at;
	return n;
}

static int who(void)
{
	int i;

	for (i = 0; i < n_hosts; i++)
		if (hosts[i].at)
			return i;
	return -1;
}

static char finished[64];

static void steps(uint64_t ms, uint64_t step)
{
	const uint64_t end = true_ms + ms;

	while (true_ms < end) {
		int i;

		true_ms += step;
		carried();
		for (i = 0; i < n_hosts; i++) {
			struct host *h = &hosts[i];
			fzn_node_task_turn_t turn;
			int found = 0;

			if (!h->on)
				continue;
			as(i);
			fzn_node_tasks_pass(&h->tasks);
			if (h->frozen)
				continue;
			if (h->at && h->stops) {
				if (true_ms >= h->stops) {
					(void)fzn_node_tasks_ended(&h->tasks, h->turn.name, strlen(h->turn.name), h->turn.stated_ms, h->turn.run,
					                           h->turn.turn, FZN_TASK_SAYS_FAILED, 0, "stopped", 7u);
					h->at = 0;
				}
			} else if (h->at) {
				if (true_ms - h->began >= work_ms) {
					const size_t k = strlen(finished);

					/* WHAT WAS DONE, in order: the first letter of its name, a capital for one that failed. */
					if (k + 1u < sizeof(finished)) {
						finished[k] = (char)(h->does_fail ? h->turn.name[0] - 'a' + 'A' : h->turn.name[0]);
						finished[k + 1u] = '\0';
					}
					h->done += fzn_node_tasks_ended(&h->tasks, h->turn.name, strlen(h->turn.name), h->turn.stated_ms, h->turn.run,
					                                h->turn.turn, h->does_fail ? (fzn_task_says_t)h->does_fail : FZN_TASK_SAYS_DONE, 0,
					                                h->says ? h->says : "that was it", h->says ? strlen(h->says) : 11u)
					                   == FZN_NODE_TASKS_OK && !h->does_fail;
					h->at = 0;
				} else if (true_ms - h->asked >= h->asks_ms) {
					const fzn_node_tasks_err_t err = fzn_node_tasks_alive(&h->tasks, h->turn.name, strlen(h->turn.name),
					                                                      h->turn.stated_ms, h->turn.run, h->turn.turn);

					h->asked = true_ms;
					if (err == FZN_NODE_TASKS_OK)
						h->heard_ok = true_ms;
					if (err == FZN_NODE_TASKS_OVER)
						h->stops = true_ms + h->dies_ms;
				}
				/* AS node/tasks.h HAS IT STOP of itself. */
				if (h->at && !h->stops
				    && (true_ms - h->heard_ok >= h->turn.alive_ms - h->turn.alive_ms / 8u
				        || (strstr(h->turn.text, "twice=harmful") && true_ms - h->began + 15000u >= h->turn.left_ms)))
					h->stops = true_ms + h->dies_ms;
				if (h->stops && !h->dies_ms) {
					(void)fzn_node_tasks_ended(&h->tasks, h->turn.name, strlen(h->turn.name), h->turn.stated_ms, h->turn.run,
					                           h->turn.turn, FZN_TASK_SAYS_FAILED, 0, "stopped", 7u);
					h->at = 0;
				}
			}
			if (h->offers && !h->at
			    && fzn_node_tasks_take(&h->tasks, "backup", 6u, 1u, &turn, &found) == FZN_NODE_TASKS_OK && found
			    && !(h->loses && h->loses--)) {
				h->turn = turn;
				h->began = h->asked = h->heard_ok = true_ms;
				h->stops = 0;
				h->at = 1;
				h->takes++;
			}
		}
	}
}

#define SAYS(more) "do=backup needs=nothing best=most:disk until=never next=1m alive=4m longest=1h " more

static int state_on(int i, const char *name, const char *text)
{
	char why[1024] = "";

	as(i);
	if (fzn_node_tasks_state(&hosts[i].tasks, name, strlen(name), text, strlen(text), why, sizeof(why)) == FZN_NODE_TASKS_OK)
		return 1;
	if (why[0])
		fprintf(stderr, "  %s\n", why);
	return 0;
}

static fzn_node_task_row_t seen;
static size_t n_seen;

/* ITS WORDS TOO, good only while the row is. */
static void see(const fzn_node_task_row_t *row)
{
	static char why[1024];

	seen = *row;
	if (row->undone) {
		(void)snprintf(why, sizeof(why), "%s", row->undone);
		seen.undone = why;
	}
}

static void on_row(void *ctx, const fzn_node_task_row_t *row)
{
	(void)ctx;
	see(row);
	n_seen++;
}

static fzn_task_state_t state_at(int i)
{
	as(i);
	n_seen = 0;
	memset(&seen, 0, sizeof(seen));
	(void)fzn_node_tasks_each(&hosts[i].tasks, on_row, NULL);
	return n_seen ? seen.stands.state : 0;
}

static void facts(int n)
{
	static const char *const DISK[HOSTS] = { "disk=100", "disk=700", "disk=300", "disk=200", "disk=150", "disk=140", "disk=130" };
	int i;

	for (i = 0; i < n; i++) {
		as(i);
		CHECK(fzn_node_tasks_fact(&hosts[i].tasks, "store", 5u, DISK[i], strlen(DISK[i]), 0, NULL, 0) == FZN_NODE_TASKS_OK,
		      "a host's fact was not kept");
	}
}

static unsigned done_all(void)
{
	unsigned n = 0;
	int i;

	for (i = 0; i < n_hosts; i++)
		n += hosts[i].done;
	return n;
}

static uint64_t takes_all(void)
{
	uint64_t n = 0;
	int i;

	for (i = 0; i < n_hosts; i++)
		n += hosts[i].takes;
	return n;
}

static void test_once_and_by_the_best(void)
{
	estate(5);
	facts(5);
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	as(0);
	CHECK(fzn_node_tasks_state(&hosts[0].tasks, "nightly", 7u, SAYS("wake=no twice=harmless"), strlen(SAYS("wake=no twice=harmless")), NULL, 0)
	              == FZN_NODE_TASKS_SAME,
	      "the same task stated twice is two");
	steps(20000u, 1000u);
	CHECK(at_it() == 1 && who() == 1, "the best host is not at it alone within some seconds");
	CHECK(state_at(4) == FZN_TASK_WORKING && seen.by[0] == 2u && seen.able == 5u, "a host far from it does not see who is at it");
	steps(3600000u, 1000u);
	CHECK(done_all() == 1u && takes_all() == 1u, "it was not done exactly once");
	CHECK(state_at(3) == FZN_TASK_DONE && !strcmp(seen.stands.by->text, "that was it"), "that it is done, and what was said of it, is not known everywhere");
	as(3);
	CHECK(fzn_node_tasks_again(&hosts[3].tasks, "nightly", 7u, NULL, 0) == FZN_NODE_TASKS_OK, "a task could not be stated again");
	steps(1200000u, 1000u);
	CHECK(done_all() == 2u, "stated again, it was not done again");
	/* AND UNLESS IT IS UNDER WAY, sec 2242, asked at another host than the one that is at it: then
	 * nothing changes; before it is under way, and once it is over, it is done once more. */
	as(2);
	CHECK(fzn_node_tasks_again_unless(&hosts[2].tasks, "nightly", 7u, NULL, 0) == FZN_NODE_TASKS_OK, "one done is not begun again");
	CHECK(fzn_node_tasks_again_unless(&hosts[2].tasks, "nightly", 7u, NULL, 0) == FZN_NODE_TASKS_UNDER_WAY,
	      "one that is to be done now is stated once more");
	for (int i = 0; i < 200 && at_it() != 1; i++)
		steps(1000u, 1000u);
	steps(3000u, 1000u);
	as(3);
	CHECK(at_it() == 1 && fzn_node_tasks_again_unless(&hosts[3].tasks, "nightly", 7u, NULL, 0) == FZN_NODE_TASKS_UNDER_WAY,
	      "one that another host is at is begun anew");
	steps(1200000u, 1000u);
	CHECK(done_all() == 3u, "asked for while it was under way, it was not done just once");
	as(3);
	CHECK(fzn_node_tasks_again_unless(&hosts[3].tasks, "nightlx", 7u, NULL, 0) == FZN_NODE_TASKS_ABSENT, "a task there is not is under way");
}

static void test_the_next_where_one_fails(void)
{
	/* A HOST THAT DIES: the next best has it once it has been silent as long as may be. */
	estate(4);
	facts(4);
	steps(10000u, 1000u);
	CHECK(state_on(3, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(60000u, 1000u);
	CHECK(who() == 1, "the best is not at it");
	hosts[1].on = 0;
	hosts[1].at = 0;
	/* ITS LAST WORD is a minute old at most, a quarter of the four it may be silent. */
	steps(170000u, 1000u);
	CHECK(at_it() == 0, "a host is passed over before it was silent for as long as it may");
	steps(150000u, 1000u);
	CHECK(at_it() == 1 && who() == 2 && hosts[2].turn.turn == 2u, "the next best has not taken over from one that died");
	/* THE FIRST BACK, late: it is told that its turn is over and does not begin again. */
	hosts[1].on = 1;
	hosts[1].at = 1;
	hosts[1].stops = 0;
	hosts[1].asked = hosts[1].heard_ok = true_ms;
	steps(5000u, 1000u);
	CHECK(!hosts[1].at && at_it() == 1, "one that comes back goes on with what another has now");
	steps(3600000u, 1000u);
	CHECK(done_all() == 1u, "it was not done once in the end");

	/* BACK AFTER LONGER THAN IT MAY BE SILENT, nobody heard yet: its turn is over by its own
	 * clock, and the next one's work is not begun beside. */
	estate(4);
	facts(4);
	work_ms = 1800000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(30000u, 1000u);
	hosts[1].on = 0;
	hosts[1].at = 0;
	steps(400000u, 1000u);
	CHECK(hosts[2].at, "nobody took over from one that fell silent");
	side[1] = 1;
	hosts[1].on = 1;
	{
		fzn_node_task_turn_t turn;
		int found = 1;

		/* ITS PROGRAM MAY ASK before anything else is looked at, the daemon begun anew. */
		as(1);
		fzn_node_tasks_free(&hosts[1].tasks);
		CHECK(fzn_node_tasks_take(&hosts[1].tasks, "backup", 6u, 1u, &turn, &found) == FZN_NODE_TASKS_OK && !found,
		      "a turn that is over by this host's own clock was given to the program that asked first");
	}
	steps(20000u, 1000u);
	CHECK(hosts[1].takes == 1u && at_it() == 1, "one back after its turn went on with it, before it heard whose it is");
	/* AND WHERE IT IS THE ONLY ONE there is, it does it after all. */
	estate(1);
	facts(1);
	work_ms = 600000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(30000u, 1000u);
	hosts[0].on = 0;
	hosts[0].at = 0;
	steps(3000000u, 5000u);
	hosts[0].on = 1;
	steps(1000000u, 1000u);
	CHECK(done_all() == 1u, "the only host was off in the middle of it, and never does it again");

	/* ONE THAT SAYS IT CANNOT: at once, and each in turn, till nobody is left. */
	estate(4);
	facts(4);
	work_ms = 2000u;
	hosts[1].does_fail = hosts[2].does_fail = FZN_TASK_SAYS_FAILED;
	steps(10000u, 1000u);
	CHECK(state_on(3, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(30000u, 1000u);
	CHECK(hosts[1].takes == 1u && hosts[2].takes == 1u && hosts[3].done == 1u && done_all() == 1u,
	      "a failure said is not followed at once by the next best");
	estate(3);
	facts(3);
	work_ms = 2000u;
	hosts[0].does_fail = hosts[1].does_fail = hosts[2].does_fail = FZN_TASK_SAYS_FAILED;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(600000u, 1000u);
	CHECK(takes_all() == 3u && !strcmp(undone, "nightly: every host that may do it has failed"),
	      "a task every host failed is tried for ever, or nobody is told");
	/* WHAT NOBODY WILL DO ANY MORE is not under way, sec 2242: a script that asks for it once more has it. */
	as(0);
	CHECK(fzn_node_tasks_again_unless(&hosts[0].tasks, "nightly", 7u, NULL, 0) == FZN_NODE_TASKS_OK,
	      "one that every host failed at counts as under way");

	/* NOT NOW, FOR NOBODY: tried again after a while, by the best again. */
	estate(3);
	facts(3);
	work_ms = 2000u;
	hosts[1].does_fail = FZN_TASK_SAYS_LATER;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(50000u, 1000u);
	CHECK(hosts[1].takes == 1u && takes_all() == 1u, "one not possible now went to the next host");
	hosts[1].does_fail = 0;
	steps(60000u, 1000u);
	CHECK(hosts[1].takes == 2u && done_all() == 1u, "it was not tried again");

	/* WRONG FOR EVERYBODY: tried once, and told. */
	estate(3);
	facts(3);
	work_ms = 2000u;
	hosts[1].does_fail = FZN_TASK_SAYS_WRONG;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(600000u, 1000u);
	CHECK(takes_all() == 1u && strstr(undone, "no host could"), "a task that is wrong goes from host to host, or nobody is told");

	/* A PROGRAM THAT HANGS, its daemon well: the daemon says so for it. */
	estate(3);
	facts(3);
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(30000u, 1000u);
	hosts[1].frozen = 1;
	steps(150000u, 1000u);
	CHECK(hosts[2].at && hosts[2].turn.turn == 2u, "a program that hangs keeps its turn");
	/* AND A TURN LONGER THAN IT MAY BE. */
	estate(3);
	facts(3);
	work_ms = 86400000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(3660000u, 2000u);
	CHECK(!hosts[1].at && hosts[2].at, "a turn goes on for longer than it may");
}

static void test_who_is_off(void)
{
	estate(4);
	facts(4);
	steps(10000u, 1000u);
	/* THE BEST IS OFF, and nobody has heard it for two hours. */
	hosts[1].on = 0;
	steps(7200000u, 5000u);
	CHECK(state_on(0, "nightly", SAYS("wake=5m twice=harmless")), "a whole task was not taken");
	steps(140000u, 1000u);
	CHECK(hosts[1].kept_on == 1u, "the best host, off, was not woken by one host alone");
	steps(100000u, 1000u);
	CHECK(hosts[1].kept_on == 2u, "one waking that did nothing was not followed by another host's");
	CHECK(at_it() == 0, "a host did not wait for the best to come on");
	hosts[1].on = 1;
	steps(20000u, 1000u);
	CHECK(hosts[1].at, "the best has come on and is not at it");
	CHECK(takes_all() == 1u, "those that waited for the best began beside it as it came on");

	estate(4);
	facts(4);
	steps(10000u, 1000u);
	hosts[1].on = 0;
	steps(7200000u, 5000u);
	CHECK(state_on(0, "nightly", SAYS("wake=5m twice=harmless")), "a whole task was not taken");
	steps(330000u, 1000u);
	CHECK(hosts[2].at && at_it() == 1, "the best did not come on, and the next has not taken it");

	estate(4);
	facts(4);
	steps(10000u, 1000u);
	hosts[1].on = 0;
	steps(7200000u, 5000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(10000u, 1000u);
	CHECK(hosts[2].at && !hosts[1].kept_on, "a host that is off and not to be woken was waited for");

	/* NO PROGRAM ANYWHERE. */
	estate(3);
	hosts[0].offers = hosts[1].offers = hosts[2].offers = 0;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(120000u, 1000u);
	CHECK(!strcmp(undone, "nightly: no host of the estate may do it"), "that nobody can do it is not told");
	hosts[2].offers = 1;
	steps(10000u, 1000u);
	CHECK(hosts[2].at, "a program that comes later is not given it");
	hosts[2].offers = 0;
	hosts[2].at = 0;
}

/* THOSE WHO MUST AGREE ARE GONE for good: it is told, and stated again it asks who is there. */
static void test_nobody_agrees(void)
{
	int i;

	estate(7);
	facts(7);
	/* TWO KEPT ON, five alone there as it is stated: they are the voters, and are scrapped. */
	hosts[5].on = hosts[6].on = 0;
	steps(7200000u, 5000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmful from=1798707800000")), "a whole task was not taken");
	steps(20000u, 1000u);
	hosts[5].on = hosts[6].on = 1;
	steps(60000u, 1000u);
	CHECK(state_at(6) != 0, "a host that comes on is not told of the task");
	for (i = 1; i < 5; i++)
		hosts[i].on = 0;
	steps(1500000u, 2000u);
	CHECK(at_it() == 0, "it was begun with too few to agree on it");
	CHECK(!strncmp(undone, "nightly: too few of the hosts", 29u), "that too few are there to agree on it is not told");
	/* WHO WAS HEARD WITHIN THE HOUR is taken for one that is there. */
	steps(3600000u, 5000u);
	as(6);
	CHECK(fzn_node_tasks_again(&hosts[6].tasks, "nightly", 7u, NULL, 0) == FZN_NODE_TASKS_OK, "a task could not be stated again");
	steps(60000u, 1000u);
	CHECK(at_it() == 1, "stated again among those there, nobody is at it");
}

static void test_again_each_day(void)
{
	estate(3);
	facts(3);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "daily", "do=backup needs=nothing best=most:disk until=30m next=1m alive=4m longest=1h wake=no twice=harmless "
	                           "every=2h"),
	      "a whole task was not taken");
	steps(5400000u, 2000u);
	CHECK(done_all() == 1u && state_at(1) == FZN_TASK_DONE && seen.stands.next_run_ms > now_ms(), "a run is not done once and its next one told");
	steps(7200000u, 2000u);
	CHECK(done_all() == 2u, "the second run is not done once");
	/* ALL OFF as a run is due, and on again too late for it: the one after is done. */
	hosts[0].offers = hosts[1].offers = hosts[2].offers = 0;
	steps(5400000u, 2000u);
	CHECK(state_at(0) == FZN_TASK_LATE && !strcmp(undone, "daily: nobody began it in time"), "a run nobody began in time is still waited for, or nobody is told");
	hosts[0].offers = hosts[1].offers = hosts[2].offers = 1;
	steps(600000u, 2000u);
	CHECK(done_all() == 2u, "a run was begun later than it was wanted");
	steps(3600000u, 2000u);
	CHECK(done_all() == 3u, "the run after one that nobody did is not done");
	as(1);
	CHECK(fzn_node_tasks_drop(&hosts[1].tasks, "daily", 5u) == FZN_NODE_TASKS_OK, "a task could not be dropped");
	steps(10800000u, 2000u);
	CHECK(done_all() == 3u && !state_at(2), "a task dropped is still done, or still there");
}

#define DAILY "do=backup needs=nothing best=most:disk next=1m alive=4m longest=1h wake=no twice=harmless "

static int says_undone(int i, const char *what)
{
	(void)state_at(i);
	return seen.undone && strstr(seen.undone, what);
}

static const char *wanted;

static void on_named(void *ctx, const fzn_node_task_row_t *row)
{
	(void)ctx;
	if (!strcmp(row->task->name, wanted))
		see(row);
}

static fzn_task_state_t state_named(int i, const char *name)
{
	as(i);
	wanted = name;
	memset(&seen, 0, sizeof(seen));
	(void)fzn_node_tasks_each(&hosts[i].tasks, on_named, NULL);
	return seen.stands.state;
}

static const char *refused_on(int i, const char *name, const char *text)
{
	static char why[1024];

	why[0] = '\0';
	as(i);
	return fzn_node_tasks_state(&hosts[i].tasks, name, strlen(name), text, strlen(text), why, sizeof(why)) == FZN_NODE_TASKS_MALFORMED
	               ? why
	               : "it was taken";
}

/* DONE ONCE EACH TIME ANOTHER HAS BEEN, sec 2226. */
static void test_one_after_another(void)
{
	fzn_task_t t;
	char why[1024];

	CHECK(reads(ALL " after=copy", &t, why) && !strcmp(t.after, "copy"), "after= is not read");
	CHECK(!reads(ALL " after=copy every=1d", &t, why) && strstr(why, "each time the other"), "after= beside every= was taken");
	CHECK(!reads(ALL " after=copy from=02:00", &t, why) && strstr(why, "from"), "after= beside from= was taken");
	CHECK(!reads(ALL " after=a,b", &t, why) && strstr(why, "one task"), "two names were taken, or not said why not");

	/* DONE IS OF THE LATEST RUN: one of before by a host that has not had a turn since is no more so. */
	{
		fzn_task_word_t w[3];

		memset(w, 0, sizeof(w));
		t.at_ms = 7u;
		w[0].stated_ms = w[1].stated_ms = w[2].stated_ms = 7u;
		w[0].host[0] = 1u, w[0].run = 1u, w[0].says = FZN_TASK_SAYS_DONE, w[0].said_ms = 100u;
		w[1].host[0] = 2u, w[1].run = 2u, w[1].says = FZN_TASK_SAYS_DONE, w[1].said_ms = 300u;
		w[2].host[0] = 3u, w[2].run = 2u, w[2].says = FZN_TASK_SAYS_DONE, w[2].said_ms = 250u;
		CHECK(fzn_task_done_ms(&t, w, 1u, 1000u) == 100u && fzn_task_done_ms(&t, w, 3u, 1000u) == 250u, "when it was last done is not the first of its latest run");
		w[2].run = 3u, w[2].says = FZN_TASK_SAYS_WORKING;
		CHECK(!fzn_task_done_ms(&t, w, 3u, 1000u), "while it is being done again it is taken as done");
		w[2].stated_ms = 6u;
		CHECK(fzn_task_done_ms(&t, w, 3u, 1000u) == 300u, "a word of what it said before counts");
	}

	estate(4);
	facts(4);
	work_ms = 300000u;
	finished[0] = '\0';
	steps(10000u, 1000u);
	CHECK(strstr(refused_on(0, "verify", DAILY "until=never after=copy"), "no task of that name"), "it is to come after what is not there");
	CHECK(state_on(0, "copy", DAILY "until=never every=2h") && state_on(0, "verify", DAILY "until=2h after=copy"), "a whole task was not taken");
	CHECK(strstr(refused_on(0, "verify", DAILY "until=2h after=verify"), "itself"), "it is to come after itself");
	CHECK(state_on(0, "write", DAILY "until=never after=verify"), "one after one that comes after another was not taken");
	CHECK(strstr(refused_on(0, "copy", DAILY "until=never after=write"), "neither"), "three were to come after each other in a ring");
	steps(200000u, 1000u);
	CHECK(state_named(2, "verify") == FZN_TASK_WAITING && !seen.stands.since_ms && !seen.undone, "it does not wait for the other");
	steps(3000000u, 1000u);
	CHECK(!strcmp(finished, "cvw"), "one after another they were not done, or not once each");
	CHECK(state_named(3, "verify") == FZN_TASK_DONE, "that it is done is not known everywhere");

	/* THE OTHER FAILS: this is not begun, and is once a later host has done that. */
	hosts[1].does_fail = FZN_TASK_SAYS_FAILED;
	finished[0] = '\0';
	steps(7200000u, 1000u);
	CHECK(!strncmp(finished, "Cc", 2u) && strchr(finished, 'v') && !strchr(strchr(finished, 'v') + 1, 'v'),
	      "with the other failed at first, it was done before it, or not once");
	CHECK(state_named(0, "copy") == FZN_TASK_DONE, "the other was not done by the next host");
	hosts[1].does_fail = 0;

	/* STATED AGAIN, the other is done over, and so is this, and what comes after this. */
	finished[0] = '\0';
	as(3);
	CHECK(fzn_node_tasks_again(&hosts[3].tasks, "copy", 4u, NULL, 0) == FZN_NODE_TASKS_OK, "a task could not be stated again");
	steps(1500000u, 1000u);
	CHECK(!strcmp(finished, "cvw"), "the other done over, it was not done once more after it");

	/* AND STATED ANEW ITSELF, it is done after what has been done already. */
	finished[0] = '\0';
	CHECK(state_on(2, "verify", DAILY "until=3h after=copy"), "a whole task was not taken");
	steps(700000u, 1000u);
	CHECK(finished[0] == 'v', "stated when the other was done, it waits for the next time");

	/* NOBODY BEGINS IT, and the other is done again and again meanwhile: told once it is late. */
	estate(3);
	facts(3);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "copy", DAILY "until=never every=2h") && state_on(0, "verify", "do=backup needs=print=yes best=any next=1m alive=4m "
	                                                                                  "longest=1h wake=no twice=harmless until=3h after=copy"),
	      "a whole task was not taken");
	steps(9000000u, 2000u);
	(void)state_named(1, "verify");
	CHECK(seen.undone && strstr(seen.undone, "no host"), "that no host may do it is not said");
	steps(3600000u, 2000u);
	(void)state_named(1, "verify");
	CHECK(seen.undone && strstr(seen.undone, "in time"), "runs went by that nobody began, and nobody is told");

	/* WHAT IT COMES AFTER IS DROPPED: it never will be done, and that is told. */
	as(1);
	CHECK(fzn_node_tasks_drop(&hosts[1].tasks, "copy", 4u) == FZN_NODE_TASKS_OK, "a task could not be dropped");
	CHECK(state_on(1, "verify", DAILY "until=never after=copy") == 0, "it is to come after what was dropped");
	steps(600000u, 2000u);
	(void)state_named(2, "verify");
	CHECK(seen.undone && strstr(seen.undone, "no such task"), "it waits for good for a task that was dropped, and nobody is told");
	work_ms = 1800000u;
}

/* THE HOUR AND THE MINUTE of a moment, by this machine's clock. */
static int clock_of(uint64_t ms)
{
	const time_t t = (time_t)(ms / 1000u);
	struct tm tm;

	return localtime_r(&t, &tm) ? tm.tm_hour * 100 + tm.tm_min : -1;
}

/* AT TWO EACH NIGHT, as a person says it; and over again in the morning, the nights stay. */
static void test_at_night(void)
{
	uint64_t first;

	estate(3);
	facts(3);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "night", DAILY "from=02:00 every=1d until=4h"), "a time of the clock was not taken");
	CHECK(state_at(0) == FZN_TASK_WAITING && clock_of(seen.stands.since_ms) == 200 && seen.stands.since_ms > now_ms()
	              && seen.stands.since_ms <= now_ms() + 86400000u,
	      "from=02:00 is not the next time that the clock says two");
	first = seen.stands.since_ms;
	as(0);
	CHECK(fzn_node_tasks_state(&hosts[0].tasks, "night", 5u, DAILY "from=02:00 every=1d until=4h", strlen(DAILY "from=02:00 every=1d until=4h"), NULL, 0)
	              == FZN_NODE_TASKS_SAME,
	      "the same words again are another task, once a clock's time is in them");
	steps(5000u, 1000u);
	true_ms = first - 5000u;
	steps(200000u, 1000u);
	CHECK(done_all() == 1u && state_at(2) == FZN_TASK_DONE, "it was not done at two");
	/* DONE OVER at noon: now, though it is ten hours past two; and the next night at two again. */
	true_ms = first + 36000000u;
	steps(10000u, 1000u);
	as(1);
	CHECK(fzn_node_tasks_again(&hosts[1].tasks, "night", 5u, NULL, 0) == FZN_NODE_TASKS_OK, "a task could not be stated again");
	steps(200000u, 1000u);
	CHECK(done_all() == 2u, "stated again long after its time, it is too late at once");
	CHECK(state_at(0) == FZN_TASK_DONE && seen.stands.next_run_ms == first + 86400000u, "stated again, its next run is no longer at two");
	true_ms = first + 86400000u - 5000u;
	steps(200000u, 1000u);
	CHECK(done_all() == 3u, "the night after it was not done at two");
	/* AND ONE THAT IS TO BEGIN NOW, each so often, keeps its phase as well. */
	estate(2);
	facts(2);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "often", DAILY "every=2h until=never"), "a whole task was not taken");
	first = true_ms;
	steps(3600000u, 5000u);
	as(0);
	CHECK(fzn_node_tasks_again(&hosts[0].tasks, "often", 5u, NULL, 0) == FZN_NODE_TASKS_OK, "a task could not be stated again");
	CHECK(state_at(0) && seen.stands.next_run_ms == first + 7200000u, "stated again, its next run is counted from then");
}

/* WHAT IS NEVER DONE and never was told: each of these went by in silence. */
static void test_nobody_is_told(void)
{
	int i;

	/* NOT JUST NOW, for days. */
	estate(3);
	facts(3);
	work_ms = 2000u;
	hosts[1].does_fail = FZN_TASK_SAYS_LATER;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(400000u, 1000u);
	CHECK(hosts[1].takes > 4u && !undone[0], "one put off some times is told already");
	hosts[1].offers = 0;
	hosts[2].does_fail = FZN_TASK_SAYS_LATER;
	steps(1200000u, 1000u);
	CHECK(strstr(undone, "nightly: each of the last 1") && strstr(undone, "put off") && strstr(undone, ": that was it"),
	      "one put off again and again, by one host and then another, is told to nobody, or not what the program said");
	hosts[2].does_fail = 0;
	steps(120000u, 1000u);
	CHECK(done_all() == 1u && state_at(0) == FZN_TASK_DONE && !seen.undone, "done after all, it is told yet");

	/* A RUN NOBODY BEGAN, where the next is due as the last grows late. */
	estate(3);
	facts(3);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "daily", DAILY "every=2h until=2h"), "a whole task was not taken");
	steps(600000u, 2000u);
	CHECK(done_all() == 1u, "the fixture: the first run is done");
	for (i = 0; i < 3; i++)
		hosts[i].offers = 0;
	steps(7200000u, 5000u);
	undone[0] = '\0';
	steps(7200000u, 5000u);
	CHECK(says_undone(0, "the last time it was due"), "a run nobody began is told to nobody");
	for (i = 0; i < 3; i++)
		hosts[i].offers = 1;
	steps(300000u, 2000u);
	CHECK(done_all() == 2u && !says_undone(0, ""), "a later run begun, the one that was not is told yet");

	/* THOSE THAT MAY ARE ALL OFF. */
	estate(3);
	facts(3);
	hosts[0].offers = 0;
	steps(10000u, 1000u);
	hosts[1].on = hosts[2].on = 0;
	steps(7200000u, 5000u);
	CHECK(state_on(0, "nightly", SAYS("wake=5m twice=harmless")), "a whole task was not taken");
	steps(240000u, 1000u);
	CHECK(!says_undone(0, ""), "that they are off is told before they could have come on");
	steps(300000u, 1000u);
	CHECK(says_undone(0, "is off") && strstr(undone, "is off"), "that every host that may do it is off is told to nobody");

	/* TOO FEW TO AGREE until it is too late, and again at the next. */
	estate(5);
	facts(5);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "daily", "do=backup needs=nothing best=most:disk next=1m alive=4m longest=1h wake=no twice=harmful every=2h until=20m"),
	      "a whole task was not taken");
	steps(120000u, 1000u);
	CHECK(done_all() == 1u, "the fixture: the first run is done");
	side[0] = side[1] = 1;
	side[2] = 2;
	side[3] = 3;
	side[4] = 4;
	steps(10800000u, 5000u);
	CHECK(state_at(1) == FZN_TASK_LATE, "one that would do it waits for others to agree long after it is too late");
	for (i = 0; i < 5; i++)
		side[i] = 0;
	steps(7200000u, 5000u);
	CHECK(state_at(0) == FZN_TASK_DONE && done_all() >= 2u, "the run after one too few agreed on is not done");
}

/* A PROGRAM GONE while the daemon was: what it offered is taken back. */
static void test_an_offer_nobody_keeps(void)
{
	estate(2);
	facts(2);
	steps(10000u, 1000u);
	hosts[1].offers = 0;
	on_again(1);
	steps(5000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(20000u, 1000u);
	CHECK(!hosts[1].takes && state_at(1) != 0 && seen.able == 2u, "the fixture: what is offered there is not known any more");
	CHECK(!seen.stands.by || memcmp(seen.stands.by->host, hosts[1].id.pubkey, FZN_TASK_ID_LEN) != 0,
	      "work was begun for a program that has not asked since the daemon began");
	steps(120000u, 1000u);
	CHECK(state_at(0) != 0 && seen.able == 1u, "what no program does any more is offered for good, its daemon begun anew");
}

/* WHAT IT COSTS to have work that waits, and work of others: both were weighed at every pass. */
static void test_what_waits_costs(void)
{
	uint64_t had;
	char name[8];
	int i;

	/* TWO BETTER ONES OFF, woken once each. */
	estate(3);
	facts(3);
	hosts[0].offers = hosts[1].offers = hosts[2].offers = 1;
	steps(10000u, 1000u);
	hosts[1].on = hosts[2].on = 0;
	steps(7200000u, 5000u);
	CHECK(state_on(0, "nightly", SAYS("wake=1h twice=harmless")), "a whole task was not taken");
	steps(3000000u, 5000u);
	CHECK(hosts[1].kept_on == 1u && hosts[2].kept_on == 1u, "each of two better hosts that are off is not woken once for the turn");

	estate(5);
	facts(5);
	steps(10000u, 1000u);
	for (i = 0; i < 20; i++) {
		(void)snprintf(name, sizeof(name), "w%d", i);
		CHECK(state_on(0, name, SAYS("wake=no twice=harmless from=1800000000000")), "a whole task was not taken");
	}
	steps(30000u, 1000u);
	had = hashed;
	steps(600000u, 5000u);
	CHECK(hashed - had < 100u, "every host is weighed at each pass for work whose time is to come");
	for (i = 0; i < 20; i++) {
		(void)snprintf(name, sizeof(name), "w%d", i);
		CHECK(state_on(0, name, "do=other needs=nothing best=any until=never next=1m alive=4m longest=1h wake=no twice=harmless"), "a whole task was not taken");
	}
	steps(30000u, 1000u);
	CHECK(strstr(undone, "no host of the estate may do it") == NULL, "that nobody offers it is told at once");
	steps(60000u, 1000u);
	CHECK(strstr(undone, "no host of the estate may do it") != NULL, "that nobody offers it is told to nobody");
}

/* WHAT IS LEFT OF A TASK DROPPED: each host's word and each voter's vote, for good. */
static size_t n_left;
static void one_left(void *ctx, const fzn_node_list_member_t *m)
{
	(void)ctx;
	n_left += m->in != 0;
}

static size_t left_of(int i, const char *list)
{
	current = i;
	n_left = 0;
	(void)fzn_node_records_list_each(&hosts[i].nr, (const uint8_t *)list, strlen(list), one_left, NULL);
	return n_left;
}

static void test_what_is_dropped_goes(void)
{
	estate(3);
	facts(3);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmful")), "a whole task was not taken");
	steps(200000u, 1000u);
	CHECK(done_all() == 1u && left_of(0, "taskword") == 1u && left_of(0, "taskvote") == 3u, "the fixture: done, and agreed on by three");
	as(0);
	CHECK(fzn_node_tasks_drop(&hosts[0].tasks, "nightly", 7u) == FZN_NODE_TASKS_OK, "a task could not be dropped");
	hosts[0].offers = hosts[1].offers = hosts[2].offers = 0;
	steps(86400000u, 60000u);
	CHECK(left_of(0, "taskvote") == 3u, "what a voter agreed to is forgotten while it may bind");
	steps(604800000u, 600000u);
	CHECK(!left_of(0, "taskword") && !left_of(0, "taskvote"), "what was said of a task that is gone is kept for good");
}

/* WHAT A TURN IS OF: the words the task had as it was given. */
static void test_other_words_at_work(void)
{
	fzn_node_task_turn_t old;

	estate(3);
	facts(3);
	work_ms = 1800000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(20000u, 1000u);
	CHECK(hosts[1].at, "nobody is at it");
	old = hosts[1].turn;
	/* STATED ANEW, and the same host has the first turn of its first run again. */
	hosts[1].frozen = 1;
	as(1);
	CHECK(fzn_node_tasks_take(&hosts[1].tasks, "backup", 6u, 2u, &hosts[1].turn, &hosts[1].at) == FZN_NODE_TASKS_OK, "an offer of two at once was not taken");
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless with=/new")), "a task in other words was not taken");
	steps(20000u, 1000u);
	CHECK(state_at(1) == FZN_TASK_WORKING && seen.by[0] == 2u && seen.stands.run == old.run && seen.stands.turn == old.turn, "the fixture: the same host has it again");
	as(1);
	CHECK(fzn_node_tasks_alive(&hosts[1].tasks, "nightly", 7u, old.stated_ms, old.run, old.turn) == FZN_NODE_TASKS_OVER,
	      "a program at what the task said before is told to go on");
	CHECK(fzn_node_tasks_ended(&hosts[1].tasks, "nightly", 7u, old.stated_ms, old.run, old.turn, FZN_TASK_SAYS_DONE, 0, "old", 3u) == FZN_NODE_TASKS_OVER
	              && state_at(1) == FZN_TASK_WORKING,
	      "the end of what the task said before is taken for the end of what it says now");
	/* SAID AGAIN, its answer lost: it was heard the first time, and is not told to be over. */
	as(1);
	(void)fzn_node_tasks_take(&hosts[1].tasks, "backup", 6u, 2u, &old, &hosts[1].at);
	CHECK(fzn_node_tasks_ended(&hosts[1].tasks, "nightly", 7u, old.stated_ms, old.run, old.turn, FZN_TASK_SAYS_DONE, 0, "", 0u) == FZN_NODE_TASKS_OK
	              && fzn_node_tasks_ended(&hosts[1].tasks, "nightly", 7u, old.stated_ms, old.run, old.turn, FZN_TASK_SAYS_DONE, 0, "", 0u) == FZN_NODE_TASKS_OK
	              && fzn_node_tasks_ended(&hosts[1].tasks, "nightly", 7u, old.stated_ms, old.run, old.turn, FZN_TASK_SAYS_FAILED, 0, "", 0u) == FZN_NODE_TASKS_OVER,
	      "an end said again, its answer lost, is told to be over, or said otherwise is taken");
}

/* A PROGRAM THAT IS SLOW TO HEAR, where two at once would harm: nobody begins beside it, whether
 * its turn grew too long, its daemon lost it, or the task was stated anew. */
static unsigned overlaps(uint64_t ms)
{
	const uint64_t end = true_ms + ms;
	unsigned n = 0;

	while (true_ms < end) {
		steps(1000u, 1000u);
		n += at_it() > 1;
	}
	return n;
}

static void test_no_second_beside_one_unheard(void)
{
	static const char *const POWER[3] = { "power=mains", "power=mains", "power=mains" };
	char voters[128];
	int i;

	/* TOO LONG AT IT: its own margin has it gone before its turn is over. */
	estate(3);
	facts(3);
	work_ms = 86400000u;
	for (i = 0; i < 3; i++) {
		hosts[i].asks_ms = 30000u;
		hosts[i].dies_ms = 10000u;
	}
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", "do=backup needs=nothing best=most:disk until=never next=10s alive=3m longest=10m wake=no twice=harmful"), "a whole task was not taken");
	CHECK(!overlaps(1500000u), "a second host began beside one whose turn grew too long");
	CHECK(hosts[1].takes && hosts[2].takes, "the next one did not get it after one that took too long");

	/* STATED ANEW beside it by a host that would name others to agree. */
	estate(5);
	facts(5);
	for (i = 0; i < 3; i++) {
		as(i);
		CHECK(fzn_node_tasks_fact(&hosts[i].tasks, "power", 5u, POWER[i], strlen(POWER[i]), 0, NULL, 0) == FZN_NODE_TASKS_OK, "a fact was not kept");
	}
	work_ms = 86400000u;
	for (i = 0; i < 5; i++) {
		hosts[i].asks_ms = 30000u;
		hosts[i].dies_ms = 10000u;
	}
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmful")), "a whole task was not taken");
	steps(35000u, 1000u);
	CHECK(hosts[1].at, "nobody is at it");
	for (i = 0; i < 5; i++) {
		as(i);
		CHECK(fzn_node_tasks_fact(&hosts[i].tasks, "power", 5u, i < 3 ? "power=battery" : "power=mains", i < 3 ? 13u : 11u, 0, NULL, 0) == FZN_NODE_TASKS_OK, "a fact was not kept");
		CHECK(fzn_node_tasks_fact(&hosts[i].tasks, "store", 5u, i == 2 ? "disk=9000" : "disk=1", i == 2 ? 9u : 6u, 0, NULL, 0) == FZN_NODE_TASKS_OK, "a fact was not kept");
	}
	steps(5000u, 1000u);
	CHECK(state_on(4, "nightly", SAYS("wake=no twice=harmful with=/new")), "a task in other words was not taken");
	CHECK(!overlaps(600000u), "stated anew, a second host began while the first was at the old one");
	CHECK(hosts[2].at, "stated anew, nobody has begun it");

	/* THE SAME ARE ASKED, though others would be chosen now: they know what is under way. */
	estate(7);
	for (i = 0; i < 7; i++) {
		as(i);
		CHECK(fzn_node_tasks_fact(&hosts[i].tasks, "power", 5u, i < 5 ? "power=mains" : "power=battery", i < 5 ? 11u : 13u, 0, NULL, 0) == FZN_NODE_TASKS_OK, "a fact was not kept");
	}
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmful")), "a whole task was not taken");
	CHECK(state_at(0) && strstr(seen.task->text, " voters="), "the voters do not stand in the statement");
	(void)snprintf(voters, sizeof(voters), "%s", strstr(seen.task->text, " voters="));
	for (i = 0; i < 3; i++) {
		as(i);
		CHECK(fzn_node_tasks_fact(&hosts[i].tasks, "power", 5u, "power=battery", 13u, 0, NULL, 0) == FZN_NODE_TASKS_OK, "a fact was not kept");
	}
	steps(5000u, 1000u);
	CHECK(state_on(6, "nightly", SAYS("wake=no twice=harmful with=/new")), "a task in other words was not taken");
	CHECK(state_at(6) && strstr(seen.task->text, voters), "stated anew, others are to agree than those who know what is under way");
}

/* HOSTS THAT WERE OFF while it was done, on again with what they held then. */
static void test_back_with_old_records(void)
{
	estate(3);
	facts(3);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless from=1798700100000")), "a whole task was not taken");
	steps(20000u, 1000u);
	hosts[1].on = 0;
	steps(600000u, 1000u);
	CHECK(done_all() == 1u && !hosts[1].takes, "the fixture: done by another while the best is off");
	on_again(1);
	side[1] = 1;
	steps(40000u, 1000u);
	CHECK(!hosts[1].takes, "one back from being off began what was done meanwhile, before it had heard anybody");
	side[1] = 0;
	steps(120000u, 1000u);
	CHECK(done_all() == 1u, "it was done twice");
	/* AND WHERE NOBODY IS TO BE HEARD, it begins all the same after a while. */
	estate(3);
	facts(3);
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless from=1798700100000")), "a whole task was not taken");
	steps(20000u, 1000u);
	hosts[0].on = hosts[1].on = hosts[2].on = 0;
	steps(600000u, 1000u);
	on_again(1);
	steps(70000u, 1000u);
	CHECK(hosts[1].takes == 1u, "one that is alone, and hears nobody, waits for good");
}

/* OFF IN THE MIDDLE OF IT and back: its program died with it, and the others wait no longer for
 * that one's end than they would have for the host. */
static void test_back_from_a_crash(void)
{
	estate(3);
	facts(3);
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmful")), "a whole task was not taken");
	steps(30000u, 1000u);
	CHECK(hosts[1].at, "nobody is at it");
	hosts[1].on = hosts[1].at = 0;
	hosts[0].offers = hosts[2].offers = 0;
	steps(250000u, 1000u);
	on_again(1);
	hosts[0].offers = hosts[2].offers = 1;
	steps(130000u, 1000u);
	CHECK(at_it() == 1, "one back from a crash has the others wait anew for a program that is gone");
}

/* VOTERS AWAY for longer than a turn may be: whoever would do it has done nothing yet, and does
 * it as they come back. */
static void test_voters_away_for_long(void)
{
	int i;

	estate(5);
	facts(5);
	hosts[0].offers = hosts[2].offers = hosts[3].offers = hosts[4].offers = 0;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", "do=backup needs=nothing best=most:disk until=never next=10s alive=3m longest=10m wake=no twice=harmful from=1798700100000"), "a whole task was not taken");
	steps(20000u, 1000u);
	for (i = 0; i < 5; i++)
		if (i != 1)
			hosts[i].on = 0;
	steps(3000000u, 2000u);
	CHECK(!hosts[1].takes && state_at(1) == FZN_TASK_CLAIMED, "one that waits for the voters has given up");
	for (i = 0; i < 5; i++)
		if (i != 1)
			on_again(i);
	steps(60000u, 1000u);
	CHECK(hosts[1].takes == 1u, "the voters are back, and it is not begun");
}

/* THE SAME WORDS BY TWO who have not heard each other: one task, done once. */
static void test_stated_by_two(void)
{
	int i;

	estate(4);
	facts(4);
	work_ms = 60000u;
	steps(10000u, 1000u);
	side[2] = side[3] = 1;
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(3000u, 1000u);
	hosts[2].offers = hosts[3].offers = 0;
	CHECK(state_on(3, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	hosts[2].offers = hosts[3].offers = 1;
	steps(200000u, 1000u);
	CHECK(hosts[1].done == 1u && hosts[2].done == 1u, "the fixture: each side does its own");
	side[2] = side[3] = 0;
	steps(600000u, 1000u);
	CHECK(done_all() == 2u, "joined, it is done once more though both sides had done it");
	for (i = 0; i < 4; i++)
		CHECK(state_at(i) == FZN_TASK_DONE, "stated by two, it is not one task done");
	/* DONE BY THE SIDE THAT STATED IT LATER, before the other has begun: its word counts. */
	estate(4);
	facts(4);
	work_ms = 5000u;
	hosts[0].offers = hosts[1].offers = 0;
	steps(100000u, 1000u);
	side[2] = side[3] = 1;
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(2000u, 1000u);
	CHECK(state_on(3, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(30000u, 1000u);
	CHECK(done_all() == 1u, "the fixture: one side has done it, and the other cannot");
	side[2] = side[3] = 0;
	hosts[0].offers = hosts[1].offers = 1;
	steps(300000u, 1000u);
	CHECK(done_all() == 1u, "what the later of two that stated it had done is done again");
	/* AND STATED AGAIN, or in other words, it is another. */
	as(2);
	CHECK(fzn_node_tasks_again(&hosts[2].tasks, "nightly", 7u, NULL, 0) == FZN_NODE_TASKS_OK, "a task could not be stated again");
	steps(300000u, 1000u);
	CHECK(done_all() == 2u, "a task two had stated is not done again when stated again");
	steps(4200000u, 5000u);
	CHECK(done_all() == 2u && state_at(0) == FZN_TASK_DONE, "the statements before took over again");
	as(1);
	CHECK(fzn_node_tasks_drop(&hosts[1].tasks, "nightly", 7u) == FZN_NODE_TASKS_OK, "a task could not be dropped");
	steps(10000u, 1000u);
	for (i = 0; i < 4; i++)
		CHECK(!state_at(i), "dropped, what another host had stated is there yet");
}

/* CUT IN TWO, and joined again, over and over, hosts dying and coming back: never two at it
 * where that would harm, and it is done all the same. */
static uint32_t dice_state;
static uint32_t dice(uint32_t n)
{
	dice_state ^= dice_state << 13;
	dice_state ^= dice_state >> 17;
	dice_state ^= dice_state << 5;
	return dice_state % n;
}

static void test_never_two(uint32_t seed, int harmful, unsigned *twice, unsigned *undone_at_all)
{
	int i, k;

	dice_state = seed * 2654435761u + 1u;
	estate(5 + (int)(seed % 3u));
	facts(n_hosts);
	for (i = 0; i < n_hosts; i++)
		hosts[i].clock = (int64_t)dice(20000u) - 10000;
	/* PROGRAMS THAT ARE TOLD LATE and take their time to stop. */
	for (i = 0; i < n_hosts; i++) {
		hosts[i].asks_ms = 5000u + dice(25000u);
		hosts[i].dies_ms = dice(10000u);
	}
	work_ms = 900000u;
	steps(20000u, 2000u);
	CHECK(state_on(0, "nightly", harmful ? SAYS("wake=no twice=harmful") : SAYS("wake=no twice=harmless")), "a whole task was not taken");
	for (k = 0; k < 40; k++) {
		const uint32_t what = dice(6u);

		if (what < 2u)
			for (i = 0; i < n_hosts; i++)
				side[i] = dice(2u);
		else if (what == 2u)
			for (i = 0; i < n_hosts; i++)
				side[i] = 0;
		else if (what == 5u) {
			/* STATED AGAIN in the middle of it, or in other words. */
			i = (int)dice((uint32_t)n_hosts);
			as(i);
			if (hosts[i].on && dice(2u))
				(void)fzn_node_tasks_again(&hosts[i].tasks, "nightly", 7u, NULL, 0);
			else if (hosts[i].on)
				(void)state_on(i, "nightly", harmful ? dice(2u) ? SAYS("wake=no twice=harmful with=x") : SAYS("wake=no twice=harmful")
				                                     : SAYS("wake=no twice=harmless with=x"));
		} else if ((i = (int)dice((uint32_t)n_hosts)) >= 0) {
			if (hosts[i].on)
				hosts[i].on = hosts[i].at = 0;
			else
				on_again(i);
		}
		for (i = 0; i < 40; i++) {
			steps(5000u, 5000u);
			*twice += at_it() > 1;
		}
	}
	for (i = 0; i < n_hosts; i++) {
		side[i] = 0;
		if (!hosts[i].on)
			on_again(i);
	}
	for (i = 0; i < 1500 && state_at(0) != FZN_TASK_DONE; i++) {
		steps(5000u, 5000u);
		*twice += at_it() > 1;
	}
	*undone_at_all += state_at(0) != FZN_TASK_DONE;
}

/* ---- by the review of 2026-12-31, sec 2249 -------------------------------------- */

static void test_any_last_line(void)
{
	static const char *const SAID[][2] = {
		{ "caf\xe9 copied", "caf? copied" }, { "\xff\xfe\x80", "??" }, { "cut \xe2\x82", "cut ?" }, { "\xc3\xa9t\xc3\xa9\tok", "\xc3\xa9t\xc3\xa9 ok" },
	};
	char longest[400];
	size_t i;

	for (i = 0; i < sizeof(SAID) / sizeof(SAID[0]); i++) {
		estate(3);
		facts(3);
		steps(10000u, 1000u);
		hosts[0].says = hosts[1].says = hosts[2].says = SAID[i][0];
		CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
		steps(1800000u, 1000u);
		CHECK(done_all() == 1u && takes_all() == 1u, "work whose last line is no clean text was done by more than one");
		CHECK(state_at(2) == FZN_TASK_DONE && !strcmp(seen.stands.by->text, SAID[i][1]), "what it said last is not told as it can be");
	}
	/* LONGER THAN A WORD HOLDS, a character of three bytes at every place it may be cut. */
	for (i = 0; i < 3u; i++) {
		size_t at = i;

		memset(longest, 'x', i);
		while (at + 3u < sizeof(longest)) {
			memcpy(longest + at, "\xe2\x82\xac", 3u);
			at += 3u;
		}
		longest[at] = '\0';
		estate(2);
		facts(2);
		steps(10000u, 1000u);
		hosts[0].says = hosts[1].says = longest;
		CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
		steps(1800000u, 1000u);
		CHECK(done_all() == 1u && takes_all() == 1u, "work whose last line is long was done by more than one");
	}
}

static void test_a_clock_far_ahead(void)
{
	const char *const DAY = SAYS("wake=no twice=harmless every=1h");
	unsigned had;

	/* ITS CLOCK THREE DAYS AHEAD, and it the best: what it says of runs to come counts for nobody. */
	estate(4);
	facts(4);
	work_ms = 60000u;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", DAY), "a whole task was not taken");
	steps(1200000u, 2000u);
	CHECK(done_all() == 1u, "the first run was not done once");
	hosts[1].clock = 3 * 86400000;
	steps(600000u, 2000u);
	had = hosts[0].done + hosts[2].done + hosts[3].done;
	steps(4u * 3600000u, 5000u);
	CHECK(hosts[0].done + hosts[2].done + hosts[3].done >= had + 3u, "one host's clock ahead stops what is done each hour, for the others too");
	/* PUT RIGHT, by the word of the others: what it said before its time is taken back, and it is done
	 * once an hour, three days from now as well. */
	hosts[1].clock = 0;
	as(1);
	fzn_node_tasks_clock_moved(&hosts[1].tasks, -3 * (int64_t)86400000);
	hosts[1].tasks.clock_known = 1;
	/* AND DOES IT NO MORE, so that no later word takes the place of the last it said. */
	hosts[1].offers = 0;
	steps(3600000u, 2000u);
	had = done_all();
	steps(3u * 86400000u + 7200000u, 20000u);
	CHECK(done_all() == had + 74u, "once its clock was right, runs were passed over or done twice");

	/* PUT BACK AND ON AGAIN, nobody hearing it meanwhile, while this host is at it: it goes on. */
	estate(3);
	facts(3);
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(120000u, 1000u);
	CHECK(who() == 1, "the best is not at it");
	side[1] = 1;
	hosts[1].clock = -7200000;
	as(1);
	fzn_node_tasks_clock_moved(&hosts[1].tasks, -7200000);
	steps(5000u, 1000u);
	hosts[1].clock = 0;
	as(1);
	fzn_node_tasks_clock_moved(&hosts[1].tasks, 7200000);
	side[1] = 0;
	steps(1200000u, 1000u);
	CHECK(done_all() == 1u && takes_all() == 1u, "a host whose clock was put on and back lost the turn it had");
}

static void test_an_answer_lost(void)
{
	/* THE ONE THAT GAVE THE TURN: its program asks once more, and has it within the minute. */
	estate(3);
	facts(3);
	hosts[1].loses = 1;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(110000u, 1000u);
	CHECK(who() == 1 && at_it() == 1, "a turn whose giving was lost is not given again");
	steps(1200000u, 1000u);
	CHECK(done_all() == 1u, "it was not done once");
	/* WHERE TWO WOULD HARM it is not given again; and it is no failure of that host's. */
	estate(3);
	facts(3);
	hosts[0].offers = hosts[2].offers = 0;
	hosts[1].loses = 1;
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmful")), "a whole task was not taken");
	steps(3600000u, 1000u);
	CHECK(done_all() == 1u, "a host given a turn that it never heard of is held to have failed at it");
}

/* AS node/tasks.c WRITES a statement of one part, the text not read first. */
static void stated_by_newer(int i, const char *name, const char *text)
{
	char whole[512], member[4u * FZN_TASK_ID_LEN + 8u], value[512], is_hex[2u * FZN_TASK_ID_LEN + 1u];
	uint8_t id[32], is[32];
	size_t k;

	as(i);
	(void)snprintf(whole, sizeof(whole), "%s %s", name, text);
	CHECK(strlen(whole) < 160u, "the fixture states in one part alone");
	(void)mix_hash(NULL, id, 32u, (const uint8_t *)name, strlen(name));
	(void)mix_hash(NULL, is, 32u, (const uint8_t *)whole, strlen(whole));
	for (k = 0; k < FZN_TASK_ID_LEN; k++) {
		(void)snprintf(member + 2u * k, 3u, "%02x", id[k]);
		(void)snprintf(member + 2u * FZN_TASK_ID_LEN + 1u + 2u * k, 3u, "%02x", hosts[i].id.pubkey[k]);
		(void)snprintf(is_hex + 2u * k, 3u, "%02x", is[k]);
	}
	member[2u * FZN_TASK_ID_LEN] = '.';
	(void)snprintf(member + 4u * FZN_TASK_ID_LEN + 1u, 4u, ".00");
	(void)snprintf(value, sizeof(value), "0 1 %" PRIu64 " 0 %s %.160s", now_ms(), is_hex, whole);
	CHECK(fzn_node_records_list_change(&hosts[i].nr, (const uint8_t *)FZN_NODE_TASK_LIST, strlen(FZN_NODE_TASK_LIST),
	                                   (const uint8_t *)member, strlen(member), 1, (const uint8_t *)value, strlen(value))
	              == FZN_NODE_RECORDS_OK,
	      "the fixture could not state in newer words");
	fzn_node_tasks_moved(&hosts[i].tasks);
}

static void test_words_of_a_newer_build(void)
{
	/* AT IT, and stated again in words this build does not know: it stops, and nobody goes on. */
	estate(3);
	facts(3);
	steps(10000u, 1000u);
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless")), "a whole task was not taken");
	steps(120000u, 1000u);
	CHECK(at_it() == 1, "nobody is at it");
	stated_by_newer(2, "nightly", "do=backup moon=full");
	steps(60000u, 1000u);
	CHECK(!at_it(), "a host goes on with a task as it was stated before, where it cannot read what it says now");
	steps(3600000u, 1000u);
	CHECK(!done_all() && !at_it(), "a task is done as it said before");
	/* AND STATED IN WORDS IT KNOWS here, it is done; or dropped. */
	CHECK(state_on(0, "nightly", SAYS("wake=no twice=harmless every=9h")), "a task in newer words cannot be stated again");
	steps(1200000u, 1000u);
	CHECK(done_all() == 1u, "a task stated over one in newer words is not done");
	stated_by_newer(2, "nightly", "do=backup moon=new");
	steps(5000u, 1000u);
	as(0);
	CHECK(fzn_node_tasks_drop(&hosts[0].tasks, "nightly", 7u) == FZN_NODE_TASKS_OK, "a task in newer words cannot be dropped");
	CHECK(fzn_node_tasks_drop(&hosts[0].tasks, "nightlx", 7u) == FZN_NODE_TASKS_ABSENT, "a task there is not was dropped");
}

int main(int argc, char **argv)
{
	unsigned twice = 0, never = 0;
	/* `tasks_test FROM TO` runs those estates alone; `t` as well says what is decided. */
	const uint32_t from = argc > 2 ? (uint32_t)strtoul(argv[1], NULL, 10) : 1u;
	const uint32_t to = argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 10) : 12u;
	uint32_t seed;

	/* A CLOCK THAT MOVES AN HOUR each spring and autumn, whatever machine this is. */
	(void)setenv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3", 1);
	tzset();
	trace = argc == 2 || argc > 3;
	test_what_it_says();
	test_how_much_is_free();
	test_who_may();
	test_a_vote_held();
	test_once_and_by_the_best();
	test_the_next_where_one_fails();
	test_who_is_off();
	test_nobody_agrees();
	test_again_each_day();
	test_at_night();
	test_one_after_another();
	test_nobody_is_told();
	test_an_offer_nobody_keeps();
	test_what_waits_costs();
	test_what_is_dropped_goes();
	test_other_words_at_work();
	test_no_second_beside_one_unheard();
	test_back_with_old_records();
	test_back_from_a_crash();
	test_voters_away_for_long();
	test_stated_by_two();
	test_any_last_line();
	test_a_clock_far_ahead();
	test_an_answer_lost();
	test_words_of_a_newer_build();
	for (seed = from; seed <= to; seed++) {
		const unsigned had = twice;

		test_never_two(seed, 1, &twice, &never);
		if (twice > had)
			fprintf(stderr, "  two at once with seed %" PRIu32 "\n", seed);
	}
	CHECK(!twice, "two hosts were at once at what may never be done by two");
	CHECK(!never, "a task was not done once the estate was whole again");
	estate(0);
	if (failures) {
		fprintf(stderr, "node tasks_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node tasks_test: all %d checks passed\n", checks);
	return 0;
}
