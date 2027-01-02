/* What a network manager says of the connection, project.md sec 2400, against a
 * bus of this test's own, which reads each call by its own head and answers as
 * a bus does: signals between the answers, one longer than is read, an error
 * for a manager that is not there, an answer that never comes. Time is the
 * test's own, so nothing is waited for.
 *
 * Exit 0 only if every check passes. */

#define _GNU_SOURCE 1 /* mkdtemp, setenv */

#include "../netman.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int checks, failed;

#define CHECK(ok, why) \
	do { \
		checks++; \
		if (!(ok)) { \
			failed++; \
			fprintf(stderr, "  FAIL netman_test.c:%d: %s\n", __LINE__, why); \
		} \
	} while (0)

static int listening = -1, bus = -1;
static uint8_t heard[4096];
static size_t heard_len;

static void le32(uint8_t *at, uint32_t v)
{
	at[0] = (uint8_t)v;
	at[1] = (uint8_t)(v >> 8);
	at[2] = (uint8_t)(v >> 16);
	at[3] = (uint8_t)(v >> 24);
}

static uint32_t of_le32(const uint8_t *at)
{
	return (uint32_t)at[0] | (uint32_t)at[1] << 8 | (uint32_t)at[2] << 16 | (uint32_t)at[3] << 24;
}

/* WHAT THE MODULE HAS WRITTEN, added to what was heard. */
static void hear(void)
{
	ssize_t r;

	while ((r = recv(bus, heard + heard_len, sizeof(heard) - heard_len, MSG_DONTWAIT)) > 0)
		heard_len += (size_t)r;
}

static int holds(const uint8_t *bytes, size_t len, const char *text)
{
	return memmem(bytes, len, text, strlen(text)) != NULL;
}

/* THE NEXT CALL HEARD, which must be `member` with its lengths as its head
 * says and every value on its own alignment: its flags, or -1. */
static int called(const char *member, const char *holding)
{
	size_t fields, body, whole, at;
	uint8_t flags;
	int ok = 1;

	if (heard_len < 16u || heard[0] != 'l' || heard[1] != 1u || heard[3] != 1u || !of_le32(heard + 8))
		return -1;
	flags = heard[2];
	body = of_le32(heard + 4);
	fields = of_le32(heard + 12);
	whole = 16u + ((fields + 7u) & ~(size_t)7u) + body;
	if (heard_len < whole)
		return -1;
	for (at = 0; at < fields; at = (at + 7u) & ~(size_t)7u) {
		const uint8_t *f = heard + 16u + at;

		if (f[1] != 1u || f[3] != 0u)
			return -1;
		if (f[2] == 'g') {
			at += 4u + 1u + f[4] + 1u;
			continue;
		}
		if (at + 8u + of_le32(f + 4) + 1u > fields || f[8u + of_le32(f + 4)] != 0u)
			return -1;
		if (f[0] == 3u)
			ok &= of_le32(f + 4) == strlen(member) && !memcmp(f + 8, member, strlen(member));
		at += 8u + of_le32(f + 4) + 1u;
	}
	ok &= at >= fields && (!holding || holds(heard + whole - body, body, holding));
	memmove(heard, heard + whole, heard_len - whole);
	heard_len -= whole;
	return ok ? flags : -1;
}

/* A MESSAGE OF `type` SAID, `pad` bytes of header fields before its body. */
static void say_message(uint8_t type, size_t pad, const void *body, size_t len)
{
	uint8_t head[16] = { 'l', type, 1, 1 };
	static const uint8_t zeros[8192];

	le32(head + 4, (uint32_t)len);
	le32(head + 8, 7u);
	le32(head + 12, (uint32_t)pad);
	CHECK(send(bus, head, sizeof(head), 0) == (ssize_t)sizeof(head)
	              && send(bus, zeros, (pad + 7u) & ~(size_t)7u, 0) >= 0
	              && (!len || send(bus, body, len, 0) == (ssize_t)len),
	      "the test's bus could not speak");
}

static void say_value(uint32_t v)
{
	uint8_t body[8] = { 1, 'u', 0, 0 };

	le32(body + 4, v);
	say_message(2, 9u, body, sizeof(body));
}

/* CONNECTED, greeted, and the three calls that begin answered: the first
 * question is out. */
static void begin(fzn_netman_t *n, uint64_t now)
{
	if (bus >= 0)
		close(bus);
	heard_len = 0;
	CHECK(!fzn_netman_tick(n, now) && n->fd >= 0, "the bus was not reached");
	bus = accept(listening, NULL, NULL);
	hear();
	CHECK(heard_len > 16u && !heard[0] && !memcmp(heard + 1, "AUTH EXTERNAL ", 14u) && heard[heard_len - 1u] == '\n',
	      "the greeting is not one");
	heard_len = 0;
	/* A GREETING IN TWO PIECES, as a stream may bring it. */
	CHECK(send(bus, "OK 0123", 7u, 0) == 7 && !fzn_netman_tick(n, now), "half a greeting was taken for one");
	hear();
	CHECK(!heard_len && send(bus, "4567\r\n", 6u, 0) == 6, "the calls were made before the greeting was over");
	(void)fzn_netman_tick(n, now);
	hear();
	CHECK(heard_len > 7u && !memcmp(heard, "BEGIN\r\n", 7u), "nothing was begun");
	memmove(heard, heard + 7, heard_len - 7u);
	heard_len -= 7u;
	CHECK(called("Hello", NULL) == 0, "Hello was not called first");
	CHECK(called("AddMatch", "interface='org.freedesktop.DBus.Properties'") == 0, "no match for a property's change");
	CHECK(called("AddMatch", "member='NameOwnerChanged'") == 0, "no match for a manager that comes or goes");
	CHECK(!heard_len, "the property was asked for before the bus had answered");
	say_message(2, 30u, "\3\0\0\0:1.7", 8u);
	say_message(4, 61u, "\0\0\0\0", 4u); /* the bus's NameAcquired */
	say_message(2, 30u, NULL, 0u);
	say_message(2, 30u, NULL, 0u);
	(void)fzn_netman_tick(n, now);
	hear();
	CHECK(called("Get", "Metered") == 2, "the property was not asked for, or the bus may start a manager to answer");
}

static void test_the_numbers(void)
{
	CHECK(fzn_netman_word(1u) == FZN_METERED_PAID && fzn_netman_word(3u) == FZN_METERED_PAID, "a yes is not one");
	CHECK(fzn_netman_word(2u) == FZN_METERED_FREE && fzn_netman_word(4u) == FZN_METERED_FREE, "a no is not one");
	CHECK(fzn_netman_word(0u) == FZN_METERED_UNKNOWN && fzn_netman_word(9u) == FZN_METERED_UNKNOWN,
	      "what nobody knows was taken for a word");
}

static void test_a_manager(void)
{
	fzn_netman_t n;
	uint64_t now = 1000u;

	fzn_netman_init(&n);
	begin(&n, now);
	CHECK(!fzn_netman_tick(&n, now) && n.says == FZN_METERED_UNKNOWN, "an answer not come was read");
	say_value(3u);
	CHECK(fzn_netman_tick(&n, now) && n.says == FZN_METERED_PAID && n.value == 3u && !n.why, "its guess of yes was not taken");
	hear();
	CHECK(!heard_len && !fzn_netman_tick(&n, now + 60000u), "it is asked again with nothing changed");
	hear();
	CHECK(!heard_len, "it is asked again with nothing changed");
	/* A CHANGE, in a signal longer than is read here, said in pieces. */
	now += 60000u;
	{
		static const uint8_t long_body[5000];

		say_message(4, 200u, long_body, sizeof(long_body));
	}
	(void)fzn_netman_tick(&n, now);
	(void)fzn_netman_tick(&n, now);
	hear();
	CHECK(called("Get", "Metered") == 2 && n.says == FZN_METERED_PAID, "a change was not asked about, or its word let go");
	say_value(2u);
	CHECK(fzn_netman_tick(&n, now) && n.says == FZN_METERED_FREE, "what is said after a long signal was not read");
	/* TWO CHANGES AT ONCE are one question, and not at once. */
	say_message(4, 40u, NULL, 0u);
	say_message(4, 40u, NULL, 0u);
	(void)fzn_netman_tick(&n, now);
	hear();
	CHECK(!heard_len, "asked again within the gap");
	now += FZN_NETMAN_GAP_MS;
	(void)fzn_netman_tick(&n, now);
	hear();
	CHECK(called("Get", NULL) == 2 && !heard_len, "two changes were not one question");
	/* THE MANAGER GONE: an error, and nothing is known. */
	say_message(3, 50u, NULL, 0u);
	CHECK(fzn_netman_tick(&n, now) && n.says == FZN_METERED_UNKNOWN && n.why, "a manager that is gone still says");
	/* ASKED WITHOUT A CHANGE, after a while. */
	now += FZN_NETMAN_EVERY_MS;
	(void)fzn_netman_tick(&n, now);
	hear();
	CHECK(called("Get", NULL) == 2, "it is never asked again");
	say_value(1u);
	CHECK(fzn_netman_tick(&n, now) && n.says == FZN_METERED_PAID, "the later answer was not taken");
	/* THE BUS GONE: not known, and tried again after a while only. */
	close(bus);
	bus = -1;
	CHECK(fzn_netman_tick(&n, now) && n.says == FZN_METERED_UNKNOWN && n.fd < 0, "a bus that is gone still says");
	CHECK(!fzn_netman_tick(&n, now + FZN_NETMAN_AGAIN_MS - 1u) && n.fd < 0, "the bus is tried without a rest");
	begin(&n, now + FZN_NETMAN_AGAIN_MS);
	fzn_netman_close(&n);
}

static void test_a_bus_that_does_not_answer(void)
{
	fzn_netman_t n;

	fzn_netman_init(&n);
	begin(&n, 1000u);
	CHECK(!fzn_netman_tick(&n, 1000u + FZN_NETMAN_WAIT_MS - 1u) && n.fd >= 0, "given up on early");
	CHECK(!fzn_netman_tick(&n, 1000u + FZN_NETMAN_WAIT_MS) && n.fd < 0 && n.why, "a question never answered waits for ever");
	begin(&n, 900000u);
	CHECK(send(bus, "not a bus's message at all, but words", 37u, 0) == 37 && !fzn_netman_tick(&n, 900000u) && n.fd < 0,
	      "bytes that are no message were read on");
	fzn_netman_close(&n);
}

int main(void)
{
	struct sockaddr_un at = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/fzn-netman-XXXXXX", path[64], env[96];

	(void)signal(SIGPIPE, SIG_IGN);
	if (!mkdtemp(dir))
		return 1;
	(void)snprintf(path, sizeof(path), "%s/bus", dir);
	(void)snprintf(env, sizeof(env), "unix:path=%s,guid=12", path);
	(void)snprintf(at.sun_path, sizeof(at.sun_path), "%s", path);
	listening = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (listening < 0 || bind(listening, (const struct sockaddr *)&at, sizeof(at)) != 0 || listen(listening, 4) != 0
	    || setenv("DBUS_SYSTEM_BUS_ADDRESS", env, 1) != 0)
		return 1;
	test_the_numbers();
	test_a_manager();
	test_a_bus_that_does_not_answer();
	close(listening);
	CHECK(unlink(path) == 0, "the bus's socket was not removed");
	{
		fzn_netman_t n;

		fzn_netman_init(&n);
		CHECK(!fzn_netman_tick(&n, 1u) && n.fd < 0 && n.says == FZN_METERED_UNKNOWN && n.why,
		      "a machine with no bus is not one that says nothing");
	}
	CHECK(rmdir(dir) == 0, "the test's directory was left");
	printf("netman_test: %d check(s), %d failed\n", checks, failed);
	return failed ? 1 : 0;
}
