/* node relay_test -- relaying's two tables, sec 622: a route back for a
 * forwarded frame's answers, and where each peer last said hello. */

#include "../relay.h"

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static int checks, failures;

#define CHECK(cond, what)                                                                  \
	do {                                                                               \
		checks++;                                                                  \
		if (!(cond)) {                                                             \
			failures++;                                                        \
			fprintf(stderr, "  FAIL relay_test.c:%d: %s\n", __LINE__, what);   \
		}                                                                          \
	} while (0)

static fzn_udp_addr_t addr_of(const char *host, uint16_t port)
{
	fzn_udp_addr_t a;

	memset(&a, 0, sizeof(a));
	(void)fzn_udp_resolve(AF_INET, host, port, &a);
	return a;
}

static int same(const fzn_udp_addr_t *a, const fzn_udp_addr_t *b)
{
	return a->len == b->len && memcmp(a->storage, b->storage, a->len) == 0;
}

static void test_routes_back(void)
{
	static fzn_node_relay_t r;
	uint8_t t[32], other[32], key[32];
	fzn_udp_addr_t a = addr_of("127.0.0.1", 4000u), b = addr_of("127.0.0.1", 4001u), got;
	size_t i;

	fzn_node_relay_init(&r);
	memset(t, 0x11, sizeof(t));
	memset(other, 0x22, sizeof(other));
	fzn_node_relay_route(&r, t, 5u, &a, 100u);
	CHECK(fzn_node_relay_back(&r, t, 5u, 105u, &got) && same(&got, &a),
	      "an answer within the route's life did not go back");
	CHECK(fzn_node_relay_back(&r, t, 5u, 106u, &got) && same(&got, &a),
	      "the route did not stand for a second frame of the answer");
	CHECK(!fzn_node_relay_back(&r, t, 5u, 100u + FZN_NODE_RELAY_ROUTE_S, &got),
	      "an answer past the route's life went back");
	CHECK(!fzn_node_relay_back(&r, t, 6u, 105u, &got)
	              && !fzn_node_relay_back(&r, other, 5u, 105u, &got),
	      "a frame of another message or another sender went back");
	fzn_node_relay_route(&r, t, 5u, &b, 107u);
	CHECK(fzn_node_relay_back(&r, t, 5u, 108u, &got) && same(&got, &b),
	      "routing the same pair again did not replace the route");
	/* THIS HOST'S OWN, sec 1031: marked so while it stands, and a relayed
	 * route for the same pair taking its place is no longer. */
	CHECK(!fzn_node_relay_owns(&r, t, 5u, 108u), "a relayed route read as this host's own");
	fzn_node_relay_route_own(&r, t, 5u, &a, 109u);
	CHECK(fzn_node_relay_owns(&r, t, 5u, 110u) && fzn_node_relay_back(&r, t, 5u, 110u, &got)
	              && same(&got, &a) && !fzn_node_relay_owns(&r, t, 6u, 110u),
	      "this host's own route did not stand as its own");
	CHECK(!fzn_node_relay_owns(&r, t, 5u, 109u + FZN_NODE_RELAY_ROUTE_S),
	      "this host's own route stood past its life");
	fzn_node_relay_route(&r, t, 5u, &b, 111u);
	CHECK(!fzn_node_relay_owns(&r, t, 5u, 112u), "a route made again for relaying stayed own");
	/* FULL: the route nearest its end gives way, not a fresh one. */
	fzn_node_relay_init(&r);
	for (i = 0; i < FZN_NODE_RELAY_ROUTES_MAX; i++) {
		memset(key, (int)(i + 1u), sizeof(key));
		/* EVERY ROUTE LIVE at 1009, eight to a second. */
		fzn_node_relay_route(&r, key, 1u, &a, 1000u + i / 8u);
	}
	fzn_node_relay_route(&r, other, 9u, &b, 1009u);
	memset(key, 1, sizeof(key));
	CHECK(!fzn_node_relay_back(&r, key, 1u, 1009u, &got)
	              && fzn_node_relay_back(&r, other, 9u, 1009u, &got),
	      "a full table did not give the route nearest its end way");
	memset(key, 2, sizeof(key));
	CHECK(fzn_node_relay_back(&r, key, 1u, 1009u, &got)
	              && fzn_node_relay_back(&r, other, 9u, 1009u, &got),
	      "a full table gave more than one route way");
}

/* WHAT `on_saw` WAS TOLD, sec 1916: how many hellos. */
static void saw_noted(void *ctx, const uint8_t key[32], const fzn_udp_addr_t *at, uint64_t now)
{
	(void)key;
	(void)at;
	(void)now;
	++*(size_t *)ctx;
}

static void test_where_peers_said_hello(void)
{
	static fzn_node_relay_t r;
	uint8_t key[32], first[32];
	fzn_udp_addr_t a = addr_of("127.0.0.1", 5000u), b = addr_of("127.0.0.1", 5001u), got;
	uint64_t when = 0;
	size_t i, noted = 0;

	fzn_node_relay_init(&r);
	memset(key, 0x33, sizeof(key));
	CHECK(!fzn_node_relay_where(&r, key, &got, &when), "a peer never seen was found");
	r.on_saw = saw_noted;
	r.on_saw_ctx = &noted;
	r.moved = 0;
	fzn_node_relay_saw(&r, key, &a, 10u);
	CHECK(r.moved, "a host first heard is not told as one");
	r.moved = 0;
	fzn_node_relay_saw(&r, key, &a, 11u);
	CHECK(!r.moved, "a host heard where it was is told as moved, and turned to every time");
	fzn_node_relay_saw(&r, key, &b, 20u);
	CHECK(r.moved, "a host heard somewhere else is not told as moved");
	CHECK(noted == 3u, "each hello heard was not told of");
	CHECK(fzn_node_relay_where(&r, key, &got, &when) && same(&got, &b) && when == 20u,
	      "a peer's latest hello did not replace its earlier");
	fzn_node_relay_clock_moved(&r, 3600);
	CHECK(fzn_node_relay_where(&r, key, &got, &when) && when == 3620u, "a clock put on makes a hello older");
	fzn_node_relay_clock_moved(&r, -7200);
	CHECK(fzn_node_relay_where(&r, key, &got, &when) && when == 0u, "a clock put back past a hello puts it in time to come");
	fzn_node_relay_init(&r);
	for (i = 0; i < FZN_NODE_RELAY_SEEN_MAX; i++) {
		memset(key, (int)(i + 1u), sizeof(key));
		fzn_node_relay_saw(&r, key, &a, 100u + i);
	}
	memset(key, 0xee, sizeof(key));
	fzn_node_relay_saw(&r, key, &b, 500u);
	memset(first, 1, sizeof(first));
	CHECK(fzn_node_relay_where(&r, key, &got, &when) && same(&got, &b)
	              && !fzn_node_relay_where(&r, first, &got, &when),
	      "a full table did not give its oldest hello way");
}

/* GIVEN ROOM, sec 704: a relay told its tables are larger keeps what it
 * held, and every one of 100 devices' hellos, where its own 64 let the
 * oldest go. */
static void test_a_relay_given_room(void)
{
	static fzn_node_relay_t r;
	static fzn_node_relay_route_t routes[256];
	static fzn_node_relay_seen_t seen[4096];
	uint8_t key[32];
	fzn_udp_addr_t a = addr_of("127.0.0.1", 5000u), got;
	uint64_t when = 0;
	size_t i, found = 0;

	fzn_node_relay_init(&r);
	memset(key, 0x77, sizeof(key));
	fzn_node_relay_saw(&r, key, &a, 5u);
	memset(&seen[4095], 0xa5, sizeof(seen[4095]));
	CHECK(!fzn_node_relay_use(&r, routes, 16u, seen, 4096u)
	              && fzn_node_relay_use(&r, routes, 256u, seen, 4096u)
	              && fzn_node_relay_where(&r, key, &got, &when) && when == 5u,
	      "room smaller than the own was taken, or the move lost a hello");
	/* ROOM NOT USED IS NOT WRITTEN, so a calloc'd table costs no memory. */
	memset(key, 0xa5, sizeof(key));
	CHECK(!memcmp(&seen[4095], key, sizeof(key) < sizeof(seen[4095]) ? sizeof(key) : sizeof(seen[4095])),
	      "rows nobody uses were written");
	memset(&seen[4095], 0, sizeof(seen[4095]));
	for (i = 0; i < 100u; i++) {
		memset(key, 0x10, sizeof(key));
		key[0] = (uint8_t)i;
		fzn_node_relay_saw(&r, key, &a, 100u + i);
	}
	for (i = 0; i < 100u; i++) {
		memset(key, 0x10, sizeof(key));
		key[0] = (uint8_t)i;
		found += (size_t)fzn_node_relay_where(&r, key, &got, &when);
	}
	CHECK(found == 100u, "a relay given room for 4096 did not keep 100 devices' hellos");
}

/* WHO MAY ASK, sec 762: journey 4's authorization bar, every request with
 * each wrong caller. The askers: a member, a host of contact X, a host of
 * contact Y, and neither -- a removed contact, or any host whose frame
 * opened and nothing more. Each allowed is NULL, each refused its reason,
 * as fuzznetd says and answers it. */
static int is(const char *got, const char *want)
{
	return want ? got && strcmp(got, want) == 0 : got == NULL;
}

/* NO HASH TO TRUST, but one that tells its inputs apart, which is all this asks of it. */
static int mixed(void *ctx, uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len)
{
	size_t i, k;

	(void)ctx;
	for (k = 0; k < out_len; k++) {
		uint32_t h = 2166136261u + (uint32_t)k;

		for (i = 0; i < in_len; i++)
			h = (h ^ in[i]) * 16777619u;
		out[k] = (uint8_t)(h >> 24);
	}
	return 1;
}

static void test_who_may_ask(void)
{
	static const char *const NO_RELAY = "this host relays nothing",
	                         *const NOT_OURS = "relayed only for this estate and its contacts",
	                         *const TWO_HOPS = "relayed already: one hop and never two",
	                         *const NOT_OWN = "not a frame of the asker's own",
	                         *const NO_INTRO = "introductions only within this estate",
	                         *const NO_NOTIFY =
	                                 "only this estate, or a contact about its own, introduces",
	                         *const UNKNOWN = "not a host this one knows",
	                         *const NO_TIME = "clocks only for this estate, its contacts and its apps",
	                         *const NO_SEARCH = "a search only for this estate, its contacts and its groups' members",
	                         *const OWN_USER = "where this host is reached is its own user's";
	fzn_node_relay_asker_t member, x, y, neither;
	const fzn_node_relay_asker_t *all[4] = { &member, &x, &y, &neither };
	size_t i;

	memset(&member, 0, sizeof(member));
	member.member = 1;
	memset(&x, 0, sizeof(x));
	x.contact = 1;
	memset(x.owner, 0x0a, sizeof(x.owner));
	y = x;
	memset(y.owner, 0x0b, sizeof(y.owner));
	memset(&neither, 0, sizeof(neither));

	/* THE RELAY: off for everyone; on, for the estate and its contacts,
	 * one hop, the asker's own frame. */
	for (i = 0; i < 4u; i++)
		CHECK(is(fzn_node_relay_refuse_relay(all[i], 0, 1u, 1), NO_RELAY),
		      "a relay that relays nothing relayed for someone");
	CHECK(is(fzn_node_relay_refuse_relay(&member, 1, 1u, 1), NULL)
	              && is(fzn_node_relay_refuse_relay(&x, 1, 1u, 1), NULL)
	              && is(fzn_node_relay_refuse_relay(&y, 1, 1u, 1), NULL),
	      "a member or a contact's host was refused a relay it may have");
	CHECK(is(fzn_node_relay_refuse_relay(&neither, 1, 1u, 1), NOT_OURS)
	              && is(fzn_node_relay_refuse_relay(NULL, 1, 1u, 1), NOT_OURS),
	      "a host neither of the estate nor a standing contact's was relayed for");
	CHECK(is(fzn_node_relay_refuse_relay(&member, 1, 0u, 1), TWO_HOPS)
	              && is(fzn_node_relay_refuse_relay(&x, 1, 0u, 1), TWO_HOPS),
	      "a frame relayed once was relayed again");
	CHECK(is(fzn_node_relay_refuse_relay(&member, 1, 1u, 0), NOT_OWN)
	              && is(fzn_node_relay_refuse_relay(&x, 1, 1u, 0), NOT_OWN),
	      "a frame another host sealed was relayed for its asker");

	/* BETWEEN TWO CONTACTS, sec 1905: only where let; this estate's own and the asker's own
	 * devices whatever that says, and a host nobody knows never. */
	for (i = 0; i < 2u; i++)
		CHECK(is(fzn_node_relay_refuse_between(&member, &x, (int)i), NULL)
		              && is(fzn_node_relay_refuse_between(&x, &member, (int)i), NULL)
		              && is(fzn_node_relay_refuse_between(&x, &x, (int)i), NULL)
		              && !is(fzn_node_relay_refuse_between(&x, &neither, (int)i), NULL)
		              && !is(fzn_node_relay_refuse_between(&neither, &x, 0), NULL)
		              && !is(fzn_node_relay_refuse_between(NULL, &x, (int)i), NULL)
		              && !is(fzn_node_relay_refuse_between(&x, NULL, (int)i), NULL),
		      "who is carried to hangs on a word that is about two contacts");
	CHECK(is(fzn_node_relay_refuse_between(&x, &y, 1), NULL) && !is(fzn_node_relay_refuse_between(&x, &y, 0), NULL),
	      "two contacts were carried between against the user's word, or not with it");

	/* THE KEY MEANT: the same question gives the same mark, another question or key another. */
	{
		static const fzn_hash_ops_t hash = { mixed, NULL };
		uint8_t nonce[16] = { 1 }, other[16] = { 2 }, m[4][32];

		CHECK(fzn_node_relay_mark(&hash, nonce, x.owner, m[0]) && fzn_node_relay_mark(&hash, nonce, x.owner, m[1])
		              && fzn_node_relay_mark(&hash, other, x.owner, m[2]) && fzn_node_relay_mark(&hash, nonce, y.owner, m[3])
		              && !memcmp(m[0], m[1], 32u) && memcmp(m[0], m[2], 32u) != 0 && memcmp(m[0], m[3], 32u) != 0,
		      "a key is asked for by a mark that is not its own, or not of this question alone");
		CHECK(!fzn_node_relay_mark(NULL, nonce, x.owner, m[0]), "a mark with no hash");
	}

	/* AN INTRODUCTION: the estate's own. */
	CHECK(is(fzn_node_relay_refuse_introduce(&member), NULL),
	      "a member was refused an introduction");
	CHECK(is(fzn_node_relay_refuse_introduce(&x), NO_INTRO)
	              && is(fzn_node_relay_refuse_introduce(&y), NO_INTRO)
	              && is(fzn_node_relay_refuse_introduce(&neither), NO_INTRO)
	              && is(fzn_node_relay_refuse_introduce(NULL), NO_INTRO),
	      "a host outside the estate was told where one of its hosts is");

	/* A NOTIFY: a member about a host this one knows; a contact's host
	 * about another of the same contact's. */
	CHECK(is(fzn_node_relay_refuse_notify(&member, &member), NULL)
	              && is(fzn_node_relay_refuse_notify(&member, &x), NULL),
	      "a member's notify about a known host was refused");
	CHECK(is(fzn_node_relay_refuse_notify(&member, &neither), UNKNOWN),
	      "a member's notify about a host this one does not know was taken");
	CHECK(is(fzn_node_relay_refuse_notify(&x, &x), NULL),
	      "a contact's notify about its own other host was refused");
	CHECK(is(fzn_node_relay_refuse_notify(&x, &y), NO_NOTIFY)
	              && is(fzn_node_relay_refuse_notify(&x, &member), NO_NOTIFY)
	              && is(fzn_node_relay_refuse_notify(&x, &neither), NO_NOTIFY),
	      "a contact's notify about another user's host, or this estate's, was taken");
	for (i = 0; i < 4u; i++)
		CHECK(is(fzn_node_relay_refuse_notify(&neither, all[i]), NO_NOTIFY),
		      "a notify from a host neither of the estate nor a contact's was taken");

	/* A TIME ASK: the estate's and its contacts'. */
	CHECK(is(fzn_node_relay_refuse_time(&member), NULL)
	              && is(fzn_node_relay_refuse_time(&x), NULL),
	      "a member or a contact's host was refused this host's clock");
	CHECK(is(fzn_node_relay_refuse_time(&neither), NO_TIME)
	              && is(fzn_node_relay_refuse_time(NULL), NO_TIME),
	      "a host neither of the estate nor a standing contact's was told this host's clock");
	/* AND AN APP LET IN AS A CLIENT, sec 1928, which has no clock of its own to go by. */
	{
		fzn_node_relay_asker_t app = neither;

		app.client = 1;
		CHECK(is(fzn_node_relay_refuse_time(&app), NULL), "an app let in here was refused this host's clock");
	}

	/* A SEARCH: the estate's and its contacts', sec 1287 -- a contact's
	 * stores answering only what it reads here (sec 1291). */
	CHECK(is(fzn_node_relay_refuse_search(&member), NULL) && is(fzn_node_relay_refuse_search(&x), NULL),
	      "a host of this estate, or a contact's, was refused a search");
	CHECK(is(fzn_node_relay_refuse_search(&neither), NO_SEARCH)
	              && is(fzn_node_relay_refuse_search(NULL), NO_SEARCH),
	      "a host of neither was answered a search");
	/* AND A SHARED GROUP'S MEMBER, sec 1406 -- for a search alone: no other
	 * gate here reads the mark. */
	{
		fzn_node_relay_asker_t in_group = neither;

		in_group.group_member = 1;
		CHECK(is(fzn_node_relay_refuse_search(&in_group), NULL),
		      "a host a shared group lists was refused a search");
		CHECK(is(fzn_node_relay_refuse_time(&in_group), NO_TIME)
		              && fzn_node_relay_refuse_relay(&in_group, 1, 1u, 1) != NULL
		              && fzn_node_relay_refuse_introduce(&in_group) != NULL,
		      "a group's member was let past a gate other than the search's");
	}

	/* THE LOCAL VERBS: the node's own user alone, as `get relay` is. */
	CHECK(is(fzn_node_relay_refuse_local(FZN_ORIGIN_SAME_USER), NULL),
	      "this node's own user was refused its own reachability");
	CHECK(is(fzn_node_relay_refuse_local(FZN_ORIGIN_LOCAL), OWN_USER)
	              && is(fzn_node_relay_refuse_local(FZN_ORIGIN_REMOTE), OWN_USER)
	              && is(fzn_node_relay_refuse_local(FZN_ORIGIN_NONE), OWN_USER),
	      "another user, a remote origin or none was told who this host hears or where it is "
	      "reached");
}

/* A SESSION RELAYED, sec 1045: each way forwards its own handle from its own
 * end, and nothing else; a frame moves the way's end on; ended, it forwards
 * nothing; a full table gives way the nearest its end, never the way just made. */
static void test_a_session_relayed(void)
{
	static fzn_node_relay_t r;
	fzn_udp_addr_t a = addr_of("127.0.0.1", 5000u), b = addr_of("127.0.0.1", 5001u),
	               c = addr_of("127.0.0.1", 5002u), got;
	unsigned i;

	fzn_node_relay_init(&r);
	{
		/* ITS OWNER, sec 1050, handed back with either way. */
		uint8_t owner[32], seen_owner[32];

		memset(owner, 0x5a, sizeof(owner));
		memset(seen_owner, 0, sizeof(seen_owner));
		CHECK(fzn_node_relay_session(&r, &a, 0xa1u, &b, 0xb1u, 100u, owner, NULL)
		              && fzn_node_relay_session_to(&r, &b, 0xa1u, 100u, &got, seen_owner)
		              && memcmp(seen_owner, owner, sizeof(owner)) == 0,
		      "a session's way did not name who asked for it");
	}
	/* NOT WITH ANOTHER HOST'S ADDRESS on the ask, sec 2276, nor from the far end to itself. */
	{
		uint8_t mine[FZN_PUBKEY_LEN], other[FZN_PUBKEY_LEN];

		memset(mine, 0x5a, sizeof(mine));
		memset(other, 0x44, sizeof(other));
		fzn_node_relay_saw(&r, other, &a, 100u);
		CHECK(!fzn_node_relay_session(&r, &a, 0xa1u, &b, 0xb1u, 100u, mine, NULL), "a session's way goes to where another host is");
		CHECK(fzn_node_relay_session(&r, &a, 0xa1u, &b, 0xb1u, 101u + FZN_NODE_RELAY_ANOTHERS_S, mine, NULL)
		              && fzn_node_relay_session(&r, &a, 0xa1u, &b, 0xb1u, 100u, other, NULL),
		      "nor where one was long ago, or for that host itself");
		CHECK(!fzn_node_relay_session(&r, &b, 0xa1u, &b, 0xb1u, 100u, NULL, NULL), "a session is relayed from a host to itself");
	}
	CHECK(fzn_node_relay_session(&r, &a, 0xa1u, &b, 0xb1u, 100u, NULL, NULL), "a session was not relayed");
	CHECK(fzn_node_relay_session_to(&r, &a, 0xb1u, 101u, &got, NULL) && same(&got, &b),
	      "a frame from A for B's handle did not go to B");
	CHECK(fzn_node_relay_session_to(&r, &b, 0xa1u, 101u, &got, NULL) && same(&got, &a),
	      "a frame from B for A's handle did not go to A");
	CHECK(!fzn_node_relay_session_to(&r, &a, 0xa1u, 101u, &got, NULL)
	              && !fzn_node_relay_session_to(&r, &c, 0xb1u, 101u, &got, NULL),
	      "a frame for its sender's own handle, or from a third host, was forwarded");
	CHECK(fzn_node_relay_session_to(&r, &a, 0xb1u, 100u + FZN_NODE_RELAY_SESSION_S - 1u, &got, NULL)
	              && fzn_node_relay_session_to(&r, &a, 0xb1u,
	                                           100u + 2u * FZN_NODE_RELAY_SESSION_S - 2u, &got, NULL),
	      "a frame did not move its way's end on");
	/* B's way last moved on at 101. */
	CHECK(!fzn_node_relay_session_to(&r, &b, 0xa1u, 101u + FZN_NODE_RELAY_SESSION_S, &got, NULL),
	      "a way neither end used went on forwarding past its end");
	CHECK(fzn_node_relay_session(&r, &a, 0xa1u, &c, 0xb1u, 300u, NULL, NULL)
	              && fzn_node_relay_session_to(&r, &a, 0xb1u, 301u, &got, NULL) && same(&got, &c),
	      "the same way relayed again did not replace where it goes");
	for (i = 0; i < FZN_NODE_RELAY_SESSIONS_MAX; i++) {
		fzn_udp_addr_t x = addr_of("127.0.0.1", (uint16_t)(6000u + i));

		(void)fzn_node_relay_session(&r, &x, 0x1000u + i, &b, 0x2000u + i, 400u + i, NULL, NULL);
	}
	{
		fzn_udp_addr_t last = addr_of("127.0.0.1", (uint16_t)(6000u + FZN_NODE_RELAY_SESSIONS_MAX - 1u));

		CHECK(fzn_node_relay_session_to(&r, &last, 0x2000u + FZN_NODE_RELAY_SESSIONS_MAX - 1u,
		                                400u + FZN_NODE_RELAY_SESSIONS_MAX, &got, NULL)
		              && fzn_node_relay_session_to(&r, &b, 0x1000u + FZN_NODE_RELAY_SESSIONS_MAX - 1u,
		                                           400u + FZN_NODE_RELAY_SESSIONS_MAX, &got, NULL)
		              && same(&got, &last),
		      "a full table gave way a way just made");
	}
	/* ROOM OF THE CALLER'S, sec 2252: a hundred talk at once and none is cut, what was held is kept, and a
	 * clock put forward ends none. */
	{
		static fzn_node_relay_session_t ways[400];
		fzn_udp_addr_t last = addr_of("127.0.0.1", (uint16_t)(6000u + FZN_NODE_RELAY_SESSIONS_MAX - 1u));
		uint32_t cut = 0;

		CHECK(fzn_node_relay_use_sessions(&r, ways, 400u)
		              && fzn_node_relay_session_to(&r, &last, 0x2000u + FZN_NODE_RELAY_SESSIONS_MAX - 1u, 440u, &got, NULL),
		      "larger room lost what was held");
		for (i = 0; i < 100u; i++) {
			fzn_udp_addr_t x = addr_of("127.0.0.1", (uint16_t)(7000u + i));

			(void)fzn_node_relay_session(&r, &x, 0x3000u + i, &c, 0x4000u + i, 500u, NULL, NULL);
		}
		fzn_node_relay_clock_moved(&r, 86400);
		for (i = 0; i < 100u; i++) {
			fzn_udp_addr_t x = addr_of("127.0.0.1", (uint16_t)(7000u + i));

			cut += !fzn_node_relay_session_to(&r, &x, 0x4000u + i, 86901u, &got, NULL)
			       || !fzn_node_relay_session_to(&r, &c, 0x3000u + i, 86901u, &got, NULL);
		}
		CHECK(!cut && r.sessions_top <= 250u, "of a hundred sessions relayed some were cut, or ended places were not used again");
	}
}

/* WHO IS STILL CARRIED BETWEEN, for the judging below: nobody the key in `ctx` is an end of. */
static const char *not_with(void *ctx, const uint8_t owner[FZN_PUBKEY_LEN], const uint8_t other[FZN_PUBKEY_LEN])
{
	return memcmp(ctx, owner, FZN_PUBKEY_LEN) == 0 || memcmp(ctx, other, FZN_PUBKEY_LEN) == 0 ? "no more" : NULL;
}

/* A SESSION'S WAYS END WITH WHAT THEY WERE GIVEN FOR, sec 2460, either end being the one it is
 * over for, while another's go on. */
static void test_a_sessions_ways_are_judged_again(void)
{
	static fzn_node_relay_t r;
	fzn_udp_addr_t a = addr_of("127.0.0.1", 5001), b = addr_of("127.0.0.1", 5002), c = addr_of("127.0.0.1", 5003), got;
	uint8_t key[3][FZN_PUBKEY_LEN];
	size_t gone;

	memset(key[0], 0x0a, FZN_PUBKEY_LEN);
	memset(key[1], 0x0b, FZN_PUBKEY_LEN);
	memset(key[2], 0x0c, FZN_PUBKEY_LEN);
	for (gone = 0; gone < 2u; gone++) {
		fzn_node_relay_init(&r);
		CHECK(fzn_node_relay_session(&r, &a, 0xa1u, &b, 0xb1u, 100u, key[0], key[1])
		              && fzn_node_relay_session(&r, &c, 0xc1u, &b, 0xb2u, 100u, key[2], key[2]),
		      "two sessions were not relayed");
		CHECK(fzn_node_relay_sessions_judge(&r, 101u, not_with, key[gone]) == 2u, "a session's two ways did not end");
		CHECK(!fzn_node_relay_session_to(&r, &a, 0xb1u, 101u, &got, NULL)
		              && !fzn_node_relay_session_to(&r, &b, 0xa1u, 101u, &got, NULL),
		      "a session goes on by ways that ended");
		CHECK(fzn_node_relay_session_to(&r, &c, 0xb2u, 101u, &got, NULL)
		              && fzn_node_relay_session_to(&r, &b, 0xc1u, 101u, &got, NULL),
		      "and ended another's with them");
	}
}

static void test_the_suite_can_tell_pass_from_fail(void)
{
	int before = failures;

	CHECK(0, "deliberate");
	CHECK(failures == before + 1, "a failure counts");
	failures = before;
	checks -= 1;
}

int main(void)
{
	test_who_may_ask();
	test_the_suite_can_tell_pass_from_fail();
	test_routes_back();
	test_where_peers_said_hello();
	test_a_relay_given_room();
	test_a_session_relayed();
	test_a_sessions_ways_are_judged_again();
	if (failures) {
		fprintf(stderr, "node relay_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("node relay_test: all %d checks passed\n", checks);
	return 0;
}
