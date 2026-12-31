/* reach_test -- `node/reach.h`, sec 1036: a host's candidate pairs, and the one
 * rule that chooses among them, holding each order the readers it replaces kept
 * -- the contact round's, `session_ask`'s -- and what lapses, ties and a full
 * table do. */
#include "../reach.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures, checks;

static void check_at(int ok, int line, const char *what)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "  FAIL reach_test.c:%d: %s\n", line, what);
}

#define CHECK(cond, what) check_at((cond) ? 1 : 0, __LINE__, what)

static fzn_udp_addr_t at(unsigned char tag)
{
	fzn_udp_addr_t a;

	memset(&a, 0, sizeof(a));
	a.storage[0] = tag;
	a.len = 16u;
	return a;
}

static int picks(const fzn_reach_t *r, const uint8_t *host, uint64_t now, unsigned char tag,
                 fzn_reach_local_t local)
{
	fzn_reach_pair_t p;

	return fzn_reach_best(r, host, now, &p) && p.remote.storage[0] == tag && p.local == local;
}

/* THE CONTACT ROUND'S ORDER, sec 697 and 698: a hello, else an introduction, else
 * the advertised address -- and each as its hold lapses. */
static void test_contact_order(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN];
	fzn_udp_addr_t adv = at(1), intro = at(2), hello = at(3);

	memset(b, 0xbb, sizeof(b));
	fzn_reach_init(&r, pairs, 8u);
	CHECK(!fzn_reach_best(&r, b, 100u, NULL), "a host nothing was learnt of had a way");
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &adv, FZN_REACH_ADVERTISED, 100u);
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &intro, FZN_REACH_INTRODUCED, 100u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &hello, FZN_REACH_HELLO, 100u);
	CHECK(picks(&r, b, 101u, 3u, FZN_REACH_SERVING),
	      "a fresh hello was not chosen, from the serving socket");
	CHECK(picks(&r, b, 100u + FZN_REACH_HELLO_S, 2u, FZN_REACH_TARGET),
	      "a lapsed hello did not give way to the introduction");
	CHECK(picks(&r, b, 100u + FZN_REACH_INTRODUCED_S, 1u, FZN_REACH_TARGET),
	      "with both lapsed, the advertised address was not chosen");
}

/* SESSION_ASK'S ORDER, sec 1031: where it said hello, from the serving socket,
 * over a manifest's address; and a session's frame over a told address. */
static void test_ask_order(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN];
	fzn_udp_addr_t told = at(4), framed = at(5), hello = at(6);

	memset(b, 0xbc, sizeof(b));
	fzn_reach_init(&r, pairs, 8u);
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &told, FZN_REACH_MANIFEST, 50u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &framed, FZN_REACH_SESSION, 50u);
	CHECK(picks(&r, b, 51u, 5u, FZN_REACH_SERVING), "a session's frame lost to a told address");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &hello, FZN_REACH_HELLO, 60u);
	CHECK(picks(&r, b, 61u, 6u, FZN_REACH_SERVING), "a hello lost to a session's frame");
}

/* TIES, DEMOTION AND ROOM: the newer of one source; a told address repeating a
 * proven one leaves it proven; another host's ways are not this one's; a full
 * table gives a lapsed pair way first, then the oldest. */
static void test_rules(void)
{
	static fzn_reach_pair_t pairs[3];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN], c[FZN_PUBKEY_LEN];
	fzn_udp_addr_t one = at(7), two = at(8), three = at(9);
	fzn_reach_pair_t p;

	memset(b, 0xbd, sizeof(b));
	memset(c, 0xcd, sizeof(c));
	fzn_reach_init(&r, pairs, 3u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 10u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &two, FZN_REACH_HELLO, 20u);
	CHECK(picks(&r, b, 21u, 8u, FZN_REACH_SERVING), "of two hellos the older was chosen");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &two, FZN_REACH_ADVERTISED, 30u);
	CHECK(fzn_reach_best(&r, b, 31u, &p) && p.source == FZN_REACH_HELLO
	              && p.until == 20u + FZN_REACH_HELLO_S,
	      "a told address demoted the hello that proved the same way");
	CHECK(!fzn_reach_best(&r, c, 31u, NULL), "another host's ways were this one's");
	/* FULL: c's pair takes the third slot; a fourth way takes a lapsed one. */
	fzn_reach_learn(&r, c, FZN_REACH_TARGET, &three, FZN_REACH_ADVERTISED, 40u);
	fzn_reach_learn(&r, c, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 10u + FZN_REACH_HELLO_S);
	CHECK(picks(&r, c, 11u + FZN_REACH_HELLO_S, 7u, FZN_REACH_SERVING)
	              && picks(&r, b, 11u + FZN_REACH_HELLO_S, 8u, FZN_REACH_SERVING)
	              && fzn_reach_best(&r, c, 11u + FZN_REACH_HELLO_S, &p),
	      "a full table did not give its lapsed pair way, keeping the held ones");
}

/* EVERY WAY HELD, sec 1907: a host's ways each once, from either socket, and
 * none lapsed or another host's. */
static void test_ways(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN], c[FZN_PUBKEY_LEN];
	fzn_udp_addr_t was = at(7), now_at = at(8), other = at(9), out[4];
	size_t n;

	memset(b, 0xbd, sizeof(b));
	memset(c, 0xbe, sizeof(c));
	fzn_reach_init(&r, pairs, 8u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &was, FZN_REACH_HELLO, 100u);
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &was, FZN_REACH_INTRODUCED, 100u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &now_at, FZN_REACH_HELLO, 200u);
	fzn_reach_learn(&r, c, FZN_REACH_SERVING, &other, FZN_REACH_HELLO, 200u);
	n = fzn_reach_ways(&r, b, 201u, out, 4u);
	CHECK(n == 2u && out[0].storage[0] + out[1].storage[0] == 7u + 8u,
	      "the ways held were not each given once, and only the host's");
	CHECK(fzn_reach_ways(&r, b, 201u, out, 1u) == 1u, "more ways were written than there was room for");
	n = fzn_reach_ways(&r, b, 200u + FZN_REACH_HELLO_S, out, 4u);
	CHECK(n == 1u && out[0].storage[0] == 7u, "a lapsed way was given, or a held one not");
}

/* EVERY WAY HEARD LATELY, sec 2014: each hello heard within FZN_REACH_LIVE_S, once, the old
 * mapping beside the new while both are; neither a told address nor an introduction, nor one
 * last heard longer ago, nor another host's. */
static void test_live(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN], c[FZN_PUBKEY_LEN];
	fzn_udp_addr_t was = at(7), now_at = at(8), told = at(9), other = at(10), out[4];
	size_t n;

	memset(b, 0xbd, sizeof(b));
	memset(c, 0xbe, sizeof(c));
	fzn_reach_init(&r, pairs, 8u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &was, FZN_REACH_HELLO, 100u);
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &was, FZN_REACH_INTRODUCED, 100u);
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &told, FZN_REACH_ADVERTISED, 100u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &now_at, FZN_REACH_HELLO, 120u);
	fzn_reach_learn(&r, c, FZN_REACH_SERVING, &other, FZN_REACH_HELLO, 120u);
	n = fzn_reach_live(&r, b, 121u, out, 4u);
	CHECK(n == 2u && out[0].storage[0] + out[1].storage[0] == 7u + 8u,
	      "the ways heard lately were not each given once, the old mapping beside the new");
	CHECK(fzn_reach_live(&r, b, 121u, out, 1u) == 1u, "more ways were written than there was room for");
	n = fzn_reach_live(&r, b, 101u + FZN_REACH_LIVE_S, out, 4u);
	CHECK(n == 1u && out[0].storage[0] == 8u, "a way unheard for longer than a live one was given, or the live one not");
	CHECK(fzn_reach_live(&r, b, 121u + FZN_REACH_LIVE_S + 1u, out, 4u) == 0u, "a way unheard past its window was given");
}

static int picks_now(const fzn_reach_t *r, const uint8_t *host, const fzn_udp_addr_t *using, int failed,
                     uint64_t now)
{
	fzn_reach_pair_t p;

	return fzn_reach_pick(r, host, using, failed, now, &p) ? p.remote.storage[0] : 0;
}

/* THE WAY IN USE, sec 1916: kept while it is live, whichever of two was heard last; left at
 * once for one that began since, for a live one where it failed, and for an introduction
 * newer than the hello that failed. */
static void test_in_use(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN];
	fzn_udp_addr_t lan = at(1), vpn = at(2), told = at(3), nowhere = at(9);
	uint64_t t;
	int stayed = 1;

	memset(b, 0xbf, sizeof(b));
	fzn_reach_init(&r, pairs, 8u);
	CHECK(!picks_now(&r, b, &lan, 0, 100u), "a host nothing was learnt of had a way");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &lan, FZN_REACH_HELLO, 100u);
	CHECK(picks_now(&r, b, NULL, 0, 100u) == 1 && picks_now(&r, b, &nowhere, 0, 100u) == 1,
	      "with no way of it in use the best was not chosen");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &vpn, FZN_REACH_HELLO, 110u);
	CHECK(picks_now(&r, b, &lan, 0, 110u) == 2, "a host heard somewhere new was not asked there at once");
	for (t = 120u; t <= 200u; t += 20u) {
		fzn_reach_learn(&r, b, FZN_REACH_SERVING, &lan, FZN_REACH_HELLO, t);
		stayed &= picks_now(&r, b, &vpn, 0, t) == 2;
		fzn_reach_learn(&r, b, FZN_REACH_SERVING, &vpn, FZN_REACH_HELLO, t + 1u);
		stayed &= picks_now(&r, b, &vpn, 0, t + 1u) == 2 && picks_now(&r, b, &lan, 0, t + 1u) == 1;
	}
	CHECK(stayed, "of two live ways the one in use was left for the other");
	CHECK(picks_now(&r, b, &vpn, 1, 201u) == 1, "a way that failed was kept beside a live one");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &lan, FZN_REACH_HELLO, 220u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &lan, FZN_REACH_HELLO, 240u);
	CHECK(picks_now(&r, b, &vpn, 0, 240u) == 2, "one hello lost, and the way in use was left");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &lan, FZN_REACH_HELLO, 260u);
	CHECK(picks_now(&r, b, &vpn, 0, 260u) == 1, "a way no longer heard was kept beside one that is");
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &told, FZN_REACH_INTRODUCED, 330u);
	CHECK(picks_now(&r, b, &lan, 0, 330u) == 1, "an introduction was taken over a hello that serves");
	CHECK(picks_now(&r, b, &lan, 1, 330u) == 3, "a hello that led nowhere was kept over a newer introduction");
	CHECK(picks_now(&r, b, &told, 0, 331u) == 3, "an introduced way was left for the older hello that failed");
	CHECK(picks_now(&r, b, &told, 1, 331u) == 3, "an introduced way that failed was left for the hello that failed before it");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &vpn, FZN_REACH_HELLO, 340u);
	CHECK(picks_now(&r, b, &told, 1, 340u) == 2, "a hello since the introduction that failed was not taken");
	CHECK(picks_now(&r, b, &told, 0, 340u) == 2, "a hello since the introduction was not taken");
}

/* WHAT CAME HERE GOES ON, sec 1918, only to whom its giver may not reach. */
static void test_onward(void)
{
	CHECK(fzn_reach_onward("203.0.113.21", "203.0.113.22", 0), "a host behind a router was passed nothing on");
	CHECK(fzn_reach_onward("192.168.1.5", "203.0.113.22", 0), "a phone outside was passed nothing from home");
	CHECK(fzn_reach_onward("203.0.113.21", "192.168.1.5", 1) && fzn_reach_onward("::ffff:203.0.113.21", "::ffff:10.0.0.5", 1)
	              && fzn_reach_onward("2001:db8::1", "fd00::5", 1) && fzn_reach_onward("203.0.113.21", "172.20.1.1", 1),
	      "a laptop at home was passed nothing from a phone outside");
	CHECK(!fzn_reach_onward("192.168.1.6", "192.168.1.5", 1) && !fzn_reach_onward("127.0.0.1", "127.0.0.1", 1)
	              && !fzn_reach_onward("fe80::1", "fd00::5", 1),
	      "in one home each was passed what the other sent it already");
	CHECK(!fzn_reach_onward("203.0.113.21", "198.51.100.7", 1) && !fzn_reach_onward("203.0.113.21", "172.32.1.1", 1)
	              && !fzn_reach_onward("203.0.113.21", "nas.example.org", 1) && !fzn_reach_onward("203.0.113.21", "2001:db8::2", 1),
	      "a server anybody reaches was passed what it is sent");
}

/* A FASTER WAY, sec 1934: left for only by a wide margin, and never back by the same. */
static void test_faster(void)
{
	CHECK(fzn_reach_faster(200u, 2u) && fzn_reach_faster(60u, 29u), "a way far faster is not worth leaving for");
	CHECK(!fzn_reach_faster(30u, 14u), "two ways a few milliseconds apart are changed for each other");
	CHECK(!fzn_reach_faster(100u, 60u) && !fzn_reach_faster(2u, 200u) && !fzn_reach_faster(0u, 0u),
	      "a way not twice as fast, a slower one, or no measure at all, is left for");
	CHECK(!(fzn_reach_faster(200u, 2u) && fzn_reach_faster(2u, 200u)), "both ways are faster than each other");
}

static int beside_now(const fzn_reach_t *r, const uint8_t *host, const fzn_udp_addr_t *using, uint64_t now)
{
	fzn_reach_pair_t p;

	return fzn_reach_beside(r, host, using, now, &p) ? p.remote.storage[0] : 0;
}

/* THE WAY BESIDE THE ONE IN USE, sec 1994: a host that moved left its old way behind, heard
 * before the new one began; it was taken as a faster way beside it, by a measure from before
 * the move, and asked where nobody was (tool/live_together.py a, five runs in eight). */
static void test_beside(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN];
	fzn_udp_addr_t old = at(1), moved = at(2), nowhere = at(9);
	uint64_t t;

	memset(b, 0xbe, sizeof(b));
	fzn_reach_init(&r, pairs, 8u);
	for (t = 100u; t <= 200u; t += 20u)
		fzn_reach_learn(&r, b, FZN_REACH_SERVING, &old, FZN_REACH_HELLO, t);
	CHECK(!beside_now(&r, b, &old, 200u), "a host heard at one way had another beside it");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &moved, FZN_REACH_HELLO, 210u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &moved, FZN_REACH_HELLO, 230u);
	CHECK(!beside_now(&r, b, &moved, 230u), "the way a host moved from was live beside the one it moved to");
	CHECK(!beside_now(&r, b, &nowhere, 230u), "a way beside one not in use");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &old, FZN_REACH_HELLO, 240u);
	CHECK(beside_now(&r, b, &moved, 241u) == 1 && !beside_now(&r, b, &old, 241u),
	      "two ways heard at once were not live beside each other, or one heard again after 40 s was");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &moved, FZN_REACH_HELLO, 250u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &old, FZN_REACH_HELLO, 260u);
	CHECK(beside_now(&r, b, &old, 261u) == 2, "two ways heard at once, again and again, were not live beside each other");
	CHECK(beside_now(&r, b, &moved, 290u) == 1 && !beside_now(&r, b, &moved, 311u),
	      "a way unheard for longer than a live one was live beside the one in use");
	/* AWAY AND BACK within a minute, sec 1914's b: the way it came back to never began again,
	 * and the one it was at between was heard since. */
	fzn_reach_init(&r, pairs, 8u);
	for (t = 100u; t <= 200u; t += 20u)
		fzn_reach_learn(&r, b, FZN_REACH_SERVING, &old, FZN_REACH_HELLO, t);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &moved, FZN_REACH_HELLO, 205u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &moved, FZN_REACH_HELLO, 225u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &old, FZN_REACH_HELLO, 238u);
	CHECK(!beside_now(&r, b, &old, 238u), "the way a host was at for 30 s was live beside the one it came back to");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &old, FZN_REACH_HELLO, 258u);
	CHECK(!beside_now(&r, b, &old, 258u), "a way last heard before the last two hellos was live beside them");
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &nowhere, FZN_REACH_INTRODUCED, 259u);
	CHECK(!beside_now(&r, b, &old, 259u), "an introduction was a live way beside the hellos");
}

/* HEARD AGAIN, sec 1994: a way's first hello, and its first after more than FZN_REACH_LIVE_S
 * unheard, begin it; the hellos between do not, nor does one learnt at another moment. */
static void test_begun(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	uint8_t b[FZN_PUBKEY_LEN];
	fzn_udp_addr_t one = at(1), other = at(2);
	uint64_t silent = 99u;

	memset(b, 0xbe, sizeof(b));
	fzn_reach_init(&r, pairs, 8u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 100u);
	CHECK(fzn_reach_begun(&r, b, &one, 100u, &silent) && silent == 0u, "a way's first hello did not begin it");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 120u);
	CHECK(!fzn_reach_begun(&r, b, &one, 120u, &silent), "a hello 20 s after the last began its way again");
	CHECK(!fzn_reach_begun(&r, b, &other, 120u, &silent), "a way never heard began");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 170u);
	CHECK(!fzn_reach_begun(&r, b, &one, 170u, &silent), "a hello 50 s after the last began its way again");
	silent = 99u;
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 290u);
	CHECK(fzn_reach_begun(&r, b, &one, 290u, &silent) && silent == 120u,
	      "a way heard again after two minutes unheard did not begin again, or said another silence");
	CHECK(!fzn_reach_begun(&r, b, &one, 291u, &silent), "a way began at a moment nothing was heard");
	fzn_reach_learn(&r, b, FZN_REACH_TARGET, &other, FZN_REACH_INTRODUCED, 300u);
	CHECK(!fzn_reach_begun(&r, b, &other, 300u, &silent), "an introduction began a way as a hello does");
}

/* A WAY'S FLOOR, sec 1994: the least of its last answers, so one slow answer of a busy host
 * is not the way's, and a way slow in every one is. */
static void test_floor(void)
{
	fzn_reach_floor_t f;
	uint32_t ms = 7u;
	unsigned i;

	memset(&f, 0, sizeof(f));
	CHECK(!fzn_reach_floor_of(&f, &ms) && ms == 7u, "a way never answered had a floor");
	fzn_reach_floor_note(&f, 140u);
	fzn_reach_floor_note(&f, 6u);
	fzn_reach_floor_note(&f, 500u);
	CHECK(fzn_reach_floor_of(&f, &ms) && ms == 6u, "the floor was not the least answer");
	for (i = 0; i < FZN_REACH_FLOOR_N; i++)
		fzn_reach_floor_note(&f, 300u + i);
	CHECK(fzn_reach_floor_of(&f, &ms) && ms == 300u, "a way slowed kept the floor of its answers before");
}

/* What `n` answers of `ms` each leave a way's times at. */
static void answers(fzn_reach_floor_t *f, fzn_reach_times_t *t, uint32_t ms, unsigned n)
{
	for (; n; n--) {
		fzn_reach_floor_note(f, ms);
		t->measure = ms > t->measure ? t->measure + (ms - t->measure) / 8u : t->measure - (t->measure - ms) / 8u;
	}
	(void)fzn_reach_floor_last(f, &t->last);
	(void)fzn_reach_floor_of(f, &t->floor);
}

/* TWO WAYS IN DOUBT, sec 2174: from the first answer that says the way in use is the slower until
 * what is held says so too, or one answers otherwise; and never while they answer alike. */
static void test_in_doubt(void)
{
	const uint64_t t = 1000000u;
	fzn_reach_floor_t f, g;
	fzn_reach_times_t used = { 0u, 6u, 0u }, other = { 0u, 6u, 0u };
	uint32_t last = 7u;
	unsigned i;

	memset(&f, 0, sizeof(f));
	memset(&g, 0, sizeof(g));
	CHECK(!fzn_reach_floor_last(&f, &last) && last == 7u, "a way never answered had a last answer");
	for (i = 0; i < 2u * FZN_REACH_FLOOR_N + 3u; i++) {
		fzn_reach_floor_note(&f, 4u + i % 3u);
		CHECK(fzn_reach_floor_last(&f, &last) && last == 4u + i % 3u, "the last answer was not the last noted");
	}
	/* THE WAY IN USE SLOWED. */
	answers(&f, &used, 5u, FZN_REACH_FLOOR_N);
	answers(&g, &other, 5u, FZN_REACH_FLOOR_N);
	CHECK(!fzn_reach_in_doubt(&used, &other), "ways that answer alike were in doubt");
	answers(&f, &used, 22u, 1u);
	CHECK(!fzn_reach_in_doubt(&used, &other), "a way a few ms slower was in doubt");
	for (i = 1; i <= FZN_REACH_FLOOR_N; i++) {
		CHECK(!fzn_reach_outdone(&used, &other), "a way slowed was left before its floor was slow");
		answers(&f, &used, 300u, 1u);
		CHECK(fzn_reach_in_doubt(&used, &other) == (i < FZN_REACH_FLOOR_N),
		      "a way slowed was not in doubt from its first slow answer to its last");
	}
	CHECK(fzn_reach_outdone(&used, &other), "a way slowed was not measured slower by as many answers as its floor is of");
	answers(&f, &used, 5u, 1u);
	CHECK(!fzn_reach_in_doubt(&used, &other) && !fzn_reach_outdone(&used, &other), "a way that answered quickly was still in doubt");
	/* THE WAY BESIDE IT SLOW ONCE, and quick now: its measure is minutes behind. */
	answers(&f, &used, 150u, 40u);
	answers(&g, &other, 300u, 40u);
	CHECK(!fzn_reach_in_doubt(&used, &other), "a way was in doubt beside one that answers slower");
	answers(&g, &other, 1u, 1u);
	for (i = 1; fzn_reach_in_doubt(&used, &other) && i < FZN_REACH_PROBE_SETTLE; i++)
		answers(&g, &other, 1u, 1u);
	CHECK(i > 1u && i < FZN_REACH_PROBE_SETTLE && fzn_reach_outdone(&used, &other),
	      "a way quick again was not taken for its answers within those a measure settles in");
	/* HOW OFTEN. */
	CHECK(fzn_reach_doubt_due(0u, 0u, 0u, t) && !fzn_reach_doubt_due(0u, 0u, t, t + FZN_REACH_DOUBT_MS - 1u)
	              && fzn_reach_doubt_due(FZN_REACH_PROBE_SETTLE - 1u, FZN_REACH_PROBE_LOST - 1u, t, t + FZN_REACH_DOUBT_MS),
	      "a way in doubt was not asked every FZN_REACH_DOUBT_MS, or more often");
	CHECK(!fzn_reach_doubt_due(0u, FZN_REACH_PROBE_LOST, t, t + FZN_REACH_PROBE_SOON_MS)
	              && fzn_reach_doubt_due(0u, FZN_REACH_PROBE_LOST, t, t + FZN_REACH_PROBE_EVERY_MS),
	      "a way in doubt that answers nothing was asked every moment, or never again");
	CHECK(!fzn_reach_doubt_due(FZN_REACH_PROBE_SETTLE, 0u, t, t + FZN_REACH_PROBE_EVERY_MS - 1u)
	              && fzn_reach_doubt_due(FZN_REACH_PROBE_SETTLE, 0u, t, t + FZN_REACH_PROBE_EVERY_MS),
	      "ways that no number of answers settles were asked every moment for good, or never again");
}

/* AN UNUSED WAY ASKED, sec 2107: soon until its measure has left the prior, then once a minute,
 * and once a minute where it answers nothing. */
static void test_probe_due(void)
{
	const uint64_t t = 1000000u;

	CHECK(fzn_reach_probe_due(0u, 0u, 0u, t), "a way never asked was not asked");
	CHECK(!fzn_reach_probe_due(0u, 0u, t, t + FZN_REACH_PROBE_SOON_MS - 1u)
	              && fzn_reach_probe_due(0u, 0u, t, t + FZN_REACH_PROBE_SOON_MS),
	      "a way settling was not asked every FZN_REACH_PROBE_SOON_MS, or more often");
	CHECK(fzn_reach_probe_due(FZN_REACH_PROBE_SETTLE - 1u, 0u, t, t + FZN_REACH_PROBE_SOON_MS),
	      "a way one answer short of settled was asked as one settled");
	CHECK(!fzn_reach_probe_due(FZN_REACH_PROBE_SETTLE, 0u, t, t + FZN_REACH_PROBE_EVERY_MS - 1u)
	              && fzn_reach_probe_due(FZN_REACH_PROBE_SETTLE, 0u, t, t + FZN_REACH_PROBE_EVERY_MS),
	      "a way settled was asked more often than once a minute, or never again");
	CHECK(!fzn_reach_probe_due(1u, FZN_REACH_PROBE_LOST, t, t + FZN_REACH_PROBE_SOON_MS)
	              && fzn_reach_probe_due(1u, FZN_REACH_PROBE_LOST, t, t + FZN_REACH_PROBE_EVERY_MS)
	              && fzn_reach_probe_due(1u, FZN_REACH_PROBE_LOST - 1u, t, t + FZN_REACH_PROBE_SOON_MS),
	      "a way answering nothing was asked every few seconds, or never again");
}

/* GROWN AS FILLED, sec 2066: a table full of held pairs says so, one with a
 * lapsed pair does not, and moved onto a larger one it keeps every pair where
 * it was -- so a learnt way lands where it would have in a table that large
 * from the start. */
static void test_grown(void)
{
	static fzn_reach_pair_t small[2], large[4], whole[4];
	fzn_reach_t r, w;
	uint8_t b[FZN_PUBKEY_LEN], c[FZN_PUBKEY_LEN], d[FZN_PUBKEY_LEN];
	fzn_udp_addr_t one = at(11), two = at(12), three = at(13);
	size_t i;

	memset(b, 0xb1, sizeof(b));
	memset(c, 0xc1, sizeof(c));
	memset(d, 0xd1, sizeof(d));
	fzn_reach_init(&r, small, 2u);
	fzn_reach_init(&w, whole, 4u);
	CHECK(!fzn_reach_full(&r, 10u), "an empty table said it was full");
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 10u);
	fzn_reach_learn(&w, b, FZN_REACH_SERVING, &one, FZN_REACH_HELLO, 10u);
	CHECK(!fzn_reach_full(&r, 10u), "a table with a free pair said it was full");
	fzn_reach_learn(&r, c, FZN_REACH_SERVING, &two, FZN_REACH_HELLO, 10u);
	fzn_reach_learn(&w, c, FZN_REACH_SERVING, &two, FZN_REACH_HELLO, 10u);
	CHECK(fzn_reach_full(&r, 11u), "a table of held pairs did not say it was full");
	CHECK(!fzn_reach_full(&r, 10u + FZN_REACH_HELLO_S), "a table of lapsed pairs said it was full");
	CHECK(!fzn_reach_use(&r, large, 1u), "a table moved onto fewer pairs than it holds");
	CHECK(r.pairs == small && r.cap == 2u, "a refused move changed the table");
	memset(large, 0xee, sizeof(large));
	CHECK(fzn_reach_use(&r, large, 4u) && r.pairs == large && r.cap == 4u, "the table did not move");
	CHECK(!fzn_reach_full(&r, 11u), "a grown table said it was full");
	fzn_reach_learn(&r, d, FZN_REACH_SERVING, &three, FZN_REACH_HELLO, 12u);
	fzn_reach_learn(&w, d, FZN_REACH_SERVING, &three, FZN_REACH_HELLO, 12u);
	for (i = 0; i < 4u; i++)
		CHECK(memcmp(&large[i], &whole[i], sizeof(large[i])) == 0,
		      "a grown table's pairs are not where a table that large from the start has them");
	CHECK(picks(&r, b, 13u, 11u, FZN_REACH_SERVING) && picks(&r, d, 13u, 13u, FZN_REACH_SERVING),
	      "a way held before the move, or learnt after it, was not chosen");
}

/* ROOM GIVEN, sec 2074: the pairs looked at go no further than the last
 * taken, and more room keeps every way held -- a table of 4096 forgot the
 * oldest live way of an estate past some 1500 hosts. */
static void test_room(void)
{
	static fzn_reach_pair_t pairs[4], more[16];
	fzn_reach_t r;
	uint8_t h[FZN_PUBKEY_LEN];
	fzn_udp_addr_t a;
	unsigned i, held = 0;

	fzn_reach_init(&r, pairs, 4u);
	memset(h, 0x40, sizeof(h));
	a = at(1);
	fzn_reach_learn(&r, h, FZN_REACH_SERVING, &a, FZN_REACH_HELLO, 10u);
	h[0] = 0x41;
	a = at(2);
	fzn_reach_learn(&r, h, FZN_REACH_SERVING, &a, FZN_REACH_HELLO, 10u);
	CHECK(r.top == 2u, "two ways learnt did not take the first two pairs");
	CHECK(!fzn_reach_use(&r, more, 1u), "room smaller than what is held was taken");
	CHECK(fzn_reach_use(&r, more, 16u) && r.cap == 16u && r.top == 2u && r.pairs == more,
	      "more room was not taken, what was held moved over");
	for (i = 2u; i < 12u; i++) {
		h[0] = (uint8_t)(0x40u + i);
		a = at((unsigned char)(i + 1u));
		fzn_reach_learn(&r, h, FZN_REACH_SERVING, &a, FZN_REACH_HELLO, 10u + i);
	}
	for (i = 0; i < 12u; i++) {
		h[0] = (uint8_t)(0x40u + i);
		held += (unsigned)picks(&r, h, 30u, (unsigned char)(i + 1u), FZN_REACH_SERVING);
	}
	CHECK(held == 12u && r.top == 12u,
	      "past the first room, a way was forgotten, or looked for past the last taken");
}

/* PAST 4096 PAIRS, sec 2092: a table grown by `fzn_reach_room` holds every
 * live way of 5000 hosts -- half by a hello, half advertised -- where it stopped
 * at 4096 and put out the oldest live way; and grows no further while a
 * lapsed pair can be taken. */
#define WIDE_HOSTS 5000u
static void wide_host(uint8_t key[FZN_PUBKEY_LEN], fzn_udp_addr_t *remote, size_t i)
{
	memset(key, 0x5a, FZN_PUBKEY_LEN);
	key[0] = (uint8_t)(i >> 8);
	key[1] = (uint8_t)i;
	memset(remote, 0, sizeof(*remote));
	remote->storage[0] = (uint8_t)(i >> 8);
	remote->storage[1] = (uint8_t)i;
	remote->len = 16u;
}

static void test_wide(void)
{
	fzn_reach_t r;
	uint8_t key[FZN_PUBKEY_LEN];
	fzn_udp_addr_t remote;
	fzn_reach_pair_t p;
	size_t i, grown, lost = 0, refused = 0, cap;

	fzn_reach_init(&r, NULL, 0u);
	CHECK(fzn_reach_room(&r, 64u, 10u, &grown) && r.cap == 64u && grown == 64u,
	      "an empty table was not made at its first size");
	for (i = 0; i < WIDE_HOSTS; i++) {
		wide_host(key, &remote, i);
		/* REFUSED, the way is learnt still, as the daemon learns it: the oldest goes. */
		refused += !fzn_reach_room(&r, 64u, 10u, NULL);
		fzn_reach_learn(&r, key, FZN_REACH_SERVING, &remote,
		                i % 2u ? FZN_REACH_ADVERTISED : FZN_REACH_HELLO, 10u);
	}
	CHECK(refused == 0u, "the table found no room before every host's way was learnt");
	CHECK(r.cap >= WIDE_HOSTS && r.cap <= 2u * WIDE_HOSTS,
	      "the table was not grown to the ways there are, and no further");
	for (i = 0; i < WIDE_HOSTS; i++) {
		wide_host(key, &remote, i);
		if (!fzn_reach_best(&r, key, 11u, &p) || memcmp(&p.remote, &remote, sizeof(remote)) != 0)
			lost++;
	}
	CHECK(lost == 0u, "a live way was put out of a table past 4096 pairs");
	/* THE HELLOS LAPSED: new ways take their pairs, the table as it was. */
	cap = r.cap;
	for (i = WIDE_HOSTS; i < WIDE_HOSTS + 1000u; i++) {
		wide_host(key, &remote, i);
		CHECK(fzn_reach_room(&r, 64u, 11u + FZN_REACH_HELLO_S, &grown), "no room with lapsed ways");
		fzn_reach_learn(&r, key, FZN_REACH_SERVING, &remote, FZN_REACH_HELLO, 11u + FZN_REACH_HELLO_S);
	}
	CHECK(r.cap == cap, "the table grew while a lapsed way could be taken");
	for (i = 1, lost = 0; i < WIDE_HOSTS; i += 2u) {
		wide_host(key, &remote, i);
		if (!fzn_reach_best(&r, key, 11u + FZN_REACH_HELLO_S, &p))
			lost++;
	}
	CHECK(lost == 0u, "an advertised way, held until replaced, went for a lapsed one's");
	free(r.pairs);
}

/* THE CLOCK PUT BACK, sec 2250: where a host was heard before is no newer than where it is since. */
static void test_clock_moved(void)
{
	static fzn_reach_pair_t pairs[8];
	fzn_reach_t r;
	fzn_reach_pair_t p;
	uint8_t b[FZN_PUBKEY_LEN];
	fzn_udp_addr_t was = at(7), now_at = at(8), told = at(9);

	memset(b, 0xbd, sizeof(b));
	fzn_reach_init(&r, pairs, 8u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &was, FZN_REACH_HELLO, 90000u);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &told, FZN_REACH_ADVERTISED, 90000u);
	fzn_reach_clock_moved(&r, -3600);
	fzn_reach_learn(&r, b, FZN_REACH_SERVING, &now_at, FZN_REACH_HELLO, 86410u);
	CHECK(fzn_reach_best(&r, b, 86411u, &p) && p.remote.storage[0] == 8u, "a clock put back has the way a host left go before its new one");
	fzn_reach_clock_moved(&r, 3600);
	CHECK(fzn_reach_best(&r, b, 90011u, &p) && p.remote.storage[0] == 8u && p.learnt == 90010u, "a clock put on lets the ways lapse");
	/* ONE HELD UNTIL REPLACED has no end, and gets none. */
	CHECK(fzn_reach_best(&r, b, 90011u + 10u * FZN_REACH_HELLO_S, &p) && p.remote.storage[0] == 9u, "a way with no end was given one");
	fzn_reach_clock_moved(&r, -900000);
	CHECK(fzn_reach_best(&r, b, 5u, &p), "put back past its own time a way is lost");
}

int main(void)
{
	test_clock_moved();
	test_grown();
	test_wide();
	test_beside();
	test_begun();
	test_floor();
	test_in_doubt();
	test_probe_due();
	test_faster();
	test_onward();
	test_in_use();
	test_contact_order();
	test_ways();
	test_live();
	test_ask_order();
	test_rules();
	test_room();
	printf("reach_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
