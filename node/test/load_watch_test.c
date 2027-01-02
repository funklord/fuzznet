/* load_watch_test -- who is sent a machine's load, whom this host asks, and when. */

#include "../load_watch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, failures;

#define CHECK(cond, ...)                                                                       \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL load_watch_test.c:%d: ", __LINE__);            \
			fprintf(stderr, __VA_ARGS__);                                          \
			fprintf(stderr, "\n");                                                 \
		}                                                                              \
	} while (0)

static const uint8_t A[FZN_PUBKEY_LEN] = { 1 }, B[FZN_PUBKEY_LEN] = { 2 };

static void messages(void)
{
	static uint8_t out[FZN_LOAD_SAMPLE_MAX + 1u];
	static fzn_machine_cpu_t many[FZN_LOAD_CPUS_MAX + 1u];
	fzn_machine_cpu_t cpus[2];
	fzn_machine_load_t l;
	unsigned every = 0, how_long = 0;
	size_t n, i;

	CHECK(fzn_load_watch_write(2u, 60u, out, sizeof(out)) == FZN_LOAD_WATCH_LEN
	              && fzn_load_watch_read(out, FZN_LOAD_WATCH_LEN, &every, &how_long) && every == 2u && how_long == 60u,
	      "a watch does not read as it was written");
	CHECK(!fzn_load_watch_read(out, FZN_LOAD_WATCH_LEN - 1u, &every, &how_long) && !fzn_load_sample_ok(out, FZN_LOAD_WATCH_LEN),
	      "a watch cut short, or taken for a sample");
	out[FZN_LOAD_WATCH_LEN] = 0;
	CHECK(!fzn_load_watch_read(out, FZN_LOAD_WATCH_LEN + 1u, &every, &how_long), "a watch with a byte after it is read");
	CHECK(!fzn_load_watch_write(0u, 60u, out, sizeof(out)) && !fzn_load_watch_write(61u, 60u, out, sizeof(out))
	              && !fzn_load_watch_write(2u, 301u, out, sizeof(out)) && !fzn_load_watch_write(258u, 60u, out, sizeof(out)),
	      "a watch out of range is written");

	memset(&l, 0, sizeof(l));
	memset(cpus, 0, sizeof(cpus));
	cpus[0].busy = 10u;
	cpus[1].number = 2u;
	cpus[1].busy = 90u;
	l.cpus = cpus;
	l.cpu_count = 2u;
	l.load_100 = 1207u;
	l.total.busy = 50u;
	l.memory = 1000u;
	l.memory_used = 250u;
	l.card_count = 1u;
	l.cards[0].number = 1u;
	l.cards[0].busy = 40u;
	n = fzn_load_sample_write(&l, out, sizeof(out));
	/* CMD, op, load, busy, the memory's two, then the processors: the one between is off. */
	CHECK(n == 2u + 4u + 1u + 16u + 2u + 3u + 1u + 18u && fzn_load_sample_ok(out, n) && out[24] == 3u && out[25] == 10u
	              && out[26] == FZN_MACHINE_LOAD_UNKNOWN && out[27] == 90u && out[28] == 1u,
	      "a sample is not what the machine is");
	for (i = 0; i < n; i++)
		CHECK(!fzn_load_sample_ok(out, i), "a sample cut at %zu is taken", i);
	out[n] = 0;
	CHECK(!fzn_load_sample_ok(out, n + 1u), "a sample with a byte after it is taken");
	CHECK(!fzn_load_sample_write(&l, out, n - 1u), "a sample written past its room");

	/* AS BIG AS THEY GET: one processor more than it can say, and every card. */
	for (i = 0; i < FZN_LOAD_CPUS_MAX + 1u; i++)
		many[i].number = (uint32_t)i;
	l.cpus = many;
	l.cpu_count = FZN_LOAD_CPUS_MAX + 1u;
	l.card_count = FZN_MACHINE_LOAD_CARDS_MAX;
	n = fzn_load_sample_write(&l, out, sizeof(out));
	CHECK(n == FZN_LOAD_SAMPLE_MAX && fzn_load_sample_ok(out, n), "the largest machine has no sample: %zu", n);
}

static void watched(void)
{
	fzn_load_watchers_t w = { 0 };
	const fzn_load_watcher_t *d;
	uint8_t key[FZN_PUBKEY_LEN] = { 9 };
	unsigned i, sent;
	uint64_t t;

	CHECK(!fzn_load_watchers_due(&w, 5u), "a sample due with nobody watching");
	CHECK(fzn_load_watchers_take(&w, A, 2u, 60u, 1000u) && w.count == 1u && !fzn_load_watchers_due(&w, 2999u),
	      "one is sent before its time, its asking having been answered with one");
	d = fzn_load_watchers_due(&w, 3000u);
	CHECK(d && !memcmp(d->key, A, sizeof(A)) && !fzn_load_watchers_due(&w, 3000u), "one is due once every two seconds");
	CHECK(fzn_load_watchers_take(&w, A, 2u, 60u, 3000u) && w.count == 1u, "asking again makes another watcher");
	for (t = 3001u, sent = 0; t < 200000u; t += 500u)
		while (fzn_load_watchers_due(&w, t))
			sent++;
	CHECK(!w.count && sent >= 28u && sent <= 30u, "a watcher that is gone was sent %u, and %zu stay", sent, w.count);
	/* HELD UP a long while: one, not all that were missed. */
	CHECK(fzn_load_watchers_take(&w, A, 1u, 60u, 0u) && fzn_load_watchers_due(&w, 30000u) && !fzn_load_watchers_due(&w, 30000u),
	      "a node held up sends all it missed");
	for (i = 0; i < 40u; i++) {
		key[1] = (uint8_t)i;
		CHECK(fzn_load_watchers_take(&w, key, 1u, 60u, 0u), "no room for watcher %u", i);
	}
	CHECK(w.count == 41u && fzn_load_watchers_take(&w, A, 1u, 0u, 1u) && w.count == 40u
	              && fzn_load_watchers_take(&w, A, 1u, 0u, 1u) && w.count == 40u,
	      "one that watches no longer stays, or takes another along");
	fzn_load_watchers_free(&w);
}

static void watching(void)
{
	uint8_t sample[FZN_LOAD_SAMPLE_MAX], status[] = { 19u, 3u };
	fzn_machine_load_t l;
	fzn_load_hosts_t h = { 0 };
	fzn_load_host_t *a;
	unsigned asked;
	uint64_t t;
	size_t n;

	memset(&l, 0, sizeof(l));
	n = fzn_load_sample_write(&l, sample, sizeof(sample));
	CHECK(n && !fzn_load_hosts_wanted(&h, 100u), "a machine with nothing to say has no sample, or hosts are wanted by nobody");
	fzn_load_hosts_looked(&h, 2u, 0u);
	a = fzn_load_hosts_of(&h, A, 1);
	CHECK(fzn_load_hosts_wanted(&h, 0u) && a && fzn_load_hosts_of(&h, A, 1) == a && !fzn_load_hosts_of(&h, B, 0)
	              && fzn_load_host_due(&h, a, 0u),
	      "a host somebody looks for is not asked");
	fzn_load_host_asked(a, 0u);
	CHECK(!fzn_load_host_due(&h, a, 60000u), "one is asked while its answer is out");

	/* SENT TO AS IT ASKED: asked again only as its time runs out. */
	CHECK(fzn_load_host_said(a, sample, n, 10u) && a->sample_len == n && a->heard_ms == 10u, "a sample is not kept");
	for (t = 2000u, asked = 0; t <= 120000u; t += 2000u) {
		fzn_load_hosts_looked(&h, 2u, t);
		if (fzn_load_host_due(&h, a, t)) {
			fzn_load_host_asked(a, t);
			asked++;
		}
		(void)fzn_load_host_said(a, sample, n, t + 10u);
	}
	CHECK(asked == 3u, "a host whose samples come was asked %u times in two minutes", asked);

	/* WHAT IT SENDS NEVER COMES: asked each time, its answers all there is. */
	for (asked = 0; t <= 180000u; t += 1000u) {
		fzn_load_hosts_looked(&h, 2u, t);
		if (fzn_load_host_due(&h, a, t)) {
			fzn_load_host_asked(a, t);
			(void)fzn_load_host_said(a, sample, n, t + 10u);
			asked++;
		}
	}
	CHECK(asked >= 9u && asked <= 31u, "a host that cannot send was asked %u times in a minute", asked);

	/* SILENT: less and less often, and its last sample kept. */
	for (asked = 0; t <= 480000u; t += 1000u) {
		fzn_load_hosts_looked(&h, 2u, t);
		if (fzn_load_host_due(&h, a, t)) {
			fzn_load_host_asked(a, t);
			(void)fzn_load_host_said(a, NULL, 0u, t + 900u);
			asked++;
		}
	}
	CHECK(asked >= 10u && asked <= 16u && a->sample_len == n, "a host switched off was asked %u times in five minutes", asked);
	CHECK(fzn_load_host_said(a, sample, n, t) && !a->silences, "one back is not heard");

	/* AN OLDER ONE: answered, and not with a sample. */
	CHECK(!fzn_load_host_said(a, status, sizeof(status), t) && a->old && !a->silences, "a refusal is a sample, or silence");
	fzn_load_host_asked(a, t);
	a->waiting = 0;
	fzn_load_hosts_looked(&h, 2u, t + 30000u);
	CHECK(!fzn_load_host_due(&h, a, t + 30000u), "a host that does not know the question is asked as one that does");
	fzn_load_hosts_looked(&h, 2u, t + FZN_LOAD_OLD_MS);
	CHECK(fzn_load_host_due(&h, a, t + FZN_LOAD_OLD_MS), "one that has been updated since is never asked");

	/* TWO WHO LOOK: the sooner's pace, and all asked for it. */
	(void)fzn_load_host_said(a, sample, n, t + 60000u);
	fzn_load_hosts_looked(&h, 1u, t + 60001u);
	CHECK(h.every_s == 1u && fzn_load_host_due(&h, a, t + 60001u), "one who wants them sooner waits for the slower");
	fzn_load_host_asked(a, t + 60001u);
	fzn_load_hosts_looked(&h, 10u, t + 60002u);
	CHECK(h.every_s == 1u && a->asked_ms == t + 60001u, "one who looks seldom slows who looks often");
	CHECK(fzn_load_hosts_wanted(&h, t + 75000u) && !fzn_load_hosts_wanted(&h, t + 78000u)
	              && !fzn_load_host_due(&h, a, t + 500000u),
	      "hosts are asked with nobody looking any more");
	/* ONE WHO LOOKS EACH MINUTE keeps the watch between two looks. */
	fzn_load_hosts_looked(&h, 60u, t + 600000u);
	CHECK(h.every_s == 60u && fzn_load_hosts_wanted(&h, t + 661000u), "a slow look loses its watch before the next");
	fzn_load_hosts_free(&h);
	CHECK(!h.count && !fzn_load_hosts_wanted(&h, t + 661000u), "what was let go is wanted still");
}

int main(void)
{
	messages();
	watched();
	watching();
	if (failures) {
		fprintf(stderr, "load_watch_test: %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("load_watch_test: all %d checks passed\n", checks);
	return 0;
}
