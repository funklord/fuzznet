/* machine_load_test -- this machine's load read from files written here, and once from
 * the machine's own. */
#define _POSIX_C_SOURCE 200809L

#include "../machine_load.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int checks, failures;

#define CHECK(cond, ...)                                                                       \
	do {                                                                                   \
		checks++;                                                                      \
		if (!(cond)) {                                                                 \
			failures++;                                                            \
			fprintf(stderr, "  FAIL machine_load_test.c:%d: ", __LINE__);          \
			fprintf(stderr, __VA_ARGS__);                                          \
			fprintf(stderr, "\n");                                                 \
		}                                                                              \
	} while (0)

static char root[] = "/tmp/fzn-machine-load.XXXXXX";
static const char *const DIRS[] = { "/proc", "/sys", "/sys/class", "/sys/class/drm", "/sys/class/drm/card1", "/sys/class/drm/card1/device" };
static const char *const FILES[] = { "/proc/stat", "/proc/loadavg", "/proc/meminfo", "/sys/class/drm/card1/device/gpu_busy_percent",
	                             "/sys/class/drm/card1/device/mem_info_vram_total", "/sys/class/drm/card1/device/mem_info_vram_used" };

static void say(const char *path, const char *text)
{
	char name[256];
	FILE *f;

	(void)snprintf(name, sizeof(name), "%s%s", root, path);
	f = fopen(name, "w");
	CHECK(f && fputs(text, f) >= 0 && !fclose(f), "fixture: %s", path);
}

/* A DRIVER of three cards: one that says both, one nothing, one its memory alone. */
static int three(unsigned *n)
{
	*n = 3u;
	return 0;
}

static int none(unsigned *n)
{
	(void)n;
	return 1;
}

static int nth(unsigned i, void **card)
{
	static unsigned numbers[3] = { 0u, 1u, 2u };

	*card = &numbers[i];
	return 0;
}

static int used(void *card, fzn_nvidia_use_t *out)
{
	out->gpu = 42u;
	return *(unsigned *)card != 0u;
}

static int held(void *card, fzn_nvidia_memory_t *out)
{
	out->total = 12000u;
	out->used = 9000u;
	return *(unsigned *)card == 1u;
}

static void nvidia(void)
{
	fzn_nvidia_t n = { 0 };
	fzn_machine_card_t cards[3];

	memset(cards, 0, sizeof(cards));
	cards[0].number = 1u;
	CHECK(fzn_nvidia_cards(&n, cards, 1u, 3u) == 1u, "with no driver there are its cards");
	n.count = three;
	n.card = nth;
	n.use = used;
	n.memory = held;
	CHECK(fzn_nvidia_cards(&n, cards, 1u, 3u) == 3u && cards[1].number == 2u && cards[1].busy == 42u && cards[1].memory == 12000u
	              && cards[1].memory_used == 9000u && cards[2].number == 3u && cards[2].busy == FZN_MACHINE_LOAD_UNKNOWN
	              && cards[2].memory == 12000u,
	      "a driver's cards were read wrong");
	CHECK(fzn_nvidia_cards(&n, cards, 2u, 2u) == 2u, "a card past the room for them");
	n.count = none;
	CHECK(fzn_nvidia_cards(&n, cards, 1u, 3u) == 1u, "a driver that fails has cards");
}

int main(void)
{
	fzn_machine_load_t l = { 0 };
	char name[256];
	size_t i;

	CHECK(mkdtemp(root) != NULL, "fixture: a directory");
	for (i = 0; i < sizeof(DIRS) / sizeof(DIRS[0]); i++) {
		(void)snprintf(name, sizeof(name), "%s%s", root, DIRS[i]);
		CHECK(mkdir(name, 0700) == 0, "fixture: %s", DIRS[i]);
	}
	CHECK(!fzn_machine_load_read(&l, root) && !l.cpus, "a machine that says nothing was read");
	say("/proc/stat", "cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0 0 0\ncpu2 50 0 50 400 0 0 0 0 0 0\nintr 1\n");
	say("/proc/loadavg", "12.07 3.00 1.00 2/300 4242\n");
	say("/proc/meminfo", "MemTotal:        1000 kB\nMemFree:          100 kB\nMemAvailable:     250 kB\n");
	CHECK(fzn_machine_load_read(&l, root) && l.load_100 == 1207u && l.cpu_count == 2u && l.cpus[1].number == 2u
	              && l.memory == 1024000u && l.memory_used == 768000u && l.card_count == 0u,
	      "the load, the processors or the memory were read wrong");
	CHECK(l.total.busy == FZN_MACHINE_LOAD_UNKNOWN && l.cpus[0].busy == FZN_MACHINE_LOAD_UNKNOWN,
	      "a first reading says how busy a processor is");

	/* A HUNDRED TICKS EACH: the first worked 25 of them, the other waited for a disk. One
	 * switched on since has no reading before this. */
	say("/proc/stat", "cpu  125 0 100 875 100 0 0 0 0 0\ncpu0 75 0 50 475 0 0 0 0 0 0\ncpu1 1 0 1 1 0 0 0 0 0 0\n"
	                  "cpu2 50 0 50 400 100 0 0 0 0 0\nintr 1\n");
	say("/sys/class/drm/card1/device/gpu_busy_percent", "37\n");
	say("/sys/class/drm/card1/device/mem_info_vram_total", "8000\n");
	say("/sys/class/drm/card1/device/mem_info_vram_used", "2000\n");
	CHECK(fzn_machine_load_read(&l, root) && l.total.busy == 13u && l.cpu_count == 3u && l.cpus[0].busy == 25u
	              && l.cpus[1].busy == FZN_MACHINE_LOAD_UNKNOWN && l.cpus[2].number == 2u && l.cpus[2].busy == 0u,
	      "how busy: %u, and %u %u %u", l.total.busy, l.cpus[0].busy, l.cpus[1].busy, l.cpus[2].busy);
	CHECK(l.card_count == 1u && l.cards[0].number == 1u && l.cards[0].busy == 37u && l.cards[0].memory == 8000u
	              && l.cards[0].memory_used == 2000u,
	      "the graphics card was read wrong");

	/* COUNTS GONE BACK say nothing, and a file gone leaves what there was. */
	say("/proc/stat", "cpu  1 0 1 8 0 0 0 0 0 0\ncpu0 1 0 1 8 0 0 0 0 0 0\n");
	CHECK(fzn_machine_load_read(&l, root) && l.total.busy == FZN_MACHINE_LOAD_UNKNOWN && l.cpus[0].busy == FZN_MACHINE_LOAD_UNKNOWN,
	      "counts that went back were taken for work");
	/* AN APP ON ANDROID: its memory, and neither its load nor its processors. */
	for (i = 0; i < 2u; i++) {
		(void)snprintf(name, sizeof(name), "%s%s", root, FILES[i]);
		(void)unlink(name);
	}
	CHECK(fzn_machine_load_read(&l, root) && !l.cpu_count && l.total.busy == FZN_MACHINE_LOAD_UNKNOWN
	              && l.load_100 == FZN_MACHINE_LOAD_NO_LOAD && l.memory == 1024000u,
	      "a machine that says its memory alone says nothing, or is said to be idle");
	say("/proc/stat", "cpu  1 0 1 8 0 0 0 0 0 0\ncpu0 1 0 1 8 0 0 0 0 0 0\n");
	CHECK(fzn_machine_load_read(&l, root) && l.cpu_count == 1u, "fixture: processors again");
	for (i = 0; i < 3u; i++) {
		(void)snprintf(name, sizeof(name), "%s%s", root, FILES[i]);
		(void)unlink(name);
	}
	CHECK(!fzn_machine_load_read(&l, root) && l.cpu_count == 1u && l.memory == 1024000u, "a reading that failed took away the last");
	fzn_machine_load_free(&l);
	CHECK(!l.cpus && !l.cpu_count, "freed, it still names processors");

	/* THIS MACHINE'S OWN, where it is a Linux one. */
	if (access("/proc/stat", R_OK) == 0)
		CHECK(fzn_machine_load_read(&l, "") && l.cpu_count > 0u && l.memory > l.memory_used, "this machine's own load does not read");
	fzn_machine_load_free(&l);
	nvidia();

	for (i = 0; i < sizeof(FILES) / sizeof(FILES[0]); i++) {
		(void)snprintf(name, sizeof(name), "%s%s", root, FILES[i]);
		(void)unlink(name);
	}
	for (i = sizeof(DIRS) / sizeof(DIRS[0]); i-- > 0u;) {
		(void)snprintf(name, sizeof(name), "%s%s", root, DIRS[i]);
		CHECK(rmdir(name) == 0, "%s was left behind", DIRS[i]);
	}
	CHECK(rmdir(root) == 0, "the test's directory was left behind");
	printf("machine_load_test: %d checks, %d failure(s)\n", checks, failures);
	return failures != 0;
}
