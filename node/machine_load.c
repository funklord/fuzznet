/* See machine_load.h. */

#include "machine_load.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static FILE *opened(const char *root, const char *path)
{
	char name[512];
	const int n = snprintf(name, sizeof(name), "%s%s", root, path);

	return n > 0 && (size_t)n < sizeof(name) ? fopen(name, "r") : NULL;
}

/* ONE NUMBER, alone in a file: 1 with it. */
static int number_in(const char *root, const char *path, uint64_t *out)
{
	FILE *const f = opened(root, path);
	const int got = f && fscanf(f, "%" SCNu64, out) == 1;

	if (f)
		(void)fclose(f);
	return got;
}

/* HOW BUSY `now` was since `before`. A count that went back is a processor switched off
 * and on again, of which nothing is known until the next. */
static uint8_t busy_since(const fzn_machine_cpu_t *before, uint64_t worked, uint64_t all)
{
	if (!before || !before->all || all <= before->all || worked < before->worked
	    || worked - before->worked > all - before->all)
		return FZN_MACHINE_LOAD_UNKNOWN;
	return (uint8_t)(((worked - before->worked) * 100u + (all - before->all) / 2u) / (all - before->all));
}

static const fzn_machine_cpu_t *cpu_before(const fzn_machine_load_t *load, uint32_t number)
{
	size_t i;

	for (i = 0; i < load->cpu_count; i++)
		if (load->cpus[i].number == number)
			return &load->cpus[i];
	return NULL;
}

/* A LINE of /proc/stat: `cpu  user nice system idle iowait irq softirq steal guest ...`,
 * `cpu3` for one of them. Guest time is in user's already. Waiting for a disk is idle. */
static int cpu_line(const char *line, int *each, fzn_machine_cpu_t *out)
{
	uint64_t v[8] = { 0 };
	int at = 0, i;

	if (strncmp(line, "cpu", 3u) != 0)
		return 0;
	*each = line[3] != ' ';
	memset(out, 0, sizeof(*out));
	if (*each ? sscanf(line + 3, "%" SCNu32 "%n", &out->number, &at) != 1 : (at = 0, 0))
		return 0;
	if (sscanf(line + 3 + at, "%" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
	           &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7])
	    < 4)
		return 0;
	for (i = 0; i < 8; i++)
		out->all += v[i];
	out->worked = out->all - v[3] - v[4];
	return 1;
}

static int cpus_read(fzn_machine_load_t *load, const char *root)
{
	FILE *const f = opened(root, "/proc/stat");
	fzn_machine_cpu_t total = { 0 }, one, *now = NULL;
	size_t n = 0, room = 0;
	int each = 0, whole = 0, ok = f != NULL;
	char line[1024];

	while (ok && fgets(line, sizeof(line), f) && cpu_line(line, &each, &one)) {
		if (!each) {
			one.busy = busy_since(&load->total, one.worked, one.all);
			total = one;
			whole = 1;
			continue;
		}
		if (n == room) {
			const size_t more = room ? room * 2u : 16u;
			fzn_machine_cpu_t *const grown = realloc(now, more * sizeof(*grown));

			if (!grown) {
				ok = 0;
				break;
			}
			now = grown;
			room = more;
		}
		one.busy = busy_since(cpu_before(load, one.number), one.worked, one.all);
		now[n++] = one;
	}
	if (f)
		(void)fclose(f);
	if (!ok || !whole) {
		free(now);
		return 0;
	}
	free(load->cpus);
	load->cpus = now;
	load->cpu_count = n;
	load->total = total;
	return 1;
}

static void memory_read(fzn_machine_load_t *load, const char *root)
{
	FILE *const f = opened(root, "/proc/meminfo");
	uint64_t all = 0, available = 0, v;
	int said = 0;
	char line[256];

	while (f && said != 3 && fgets(line, sizeof(line), f)) {
		if (sscanf(line, "MemTotal: %" SCNu64, &v) == 1) {
			all = v;
			said |= 1;
		} else if (sscanf(line, "MemAvailable: %" SCNu64, &v) == 1) {
			available = v;
			said |= 2;
		}
	}
	if (f)
		(void)fclose(f);
	load->memory = said == 3 ? all * 1024u : 0u;
	load->memory_used = said == 3 && available <= all ? (all - available) * 1024u : 0u;
}

static void cards_read(fzn_machine_load_t *load, const char *root)
{
	uint32_t i;

	load->card_count = 0;
	for (i = 0; i < FZN_MACHINE_LOAD_CARDS_MAX; i++) {
		fzn_machine_card_t *const c = &load->cards[load->card_count];
		char path[96];
		uint64_t v = 0;
		int said;

		memset(c, 0, sizeof(*c));
		c->number = i;
		c->busy = FZN_MACHINE_LOAD_UNKNOWN;
		(void)snprintf(path, sizeof(path), "/sys/class/drm/card%u/device/gpu_busy_percent", (unsigned)i);
		said = number_in(root, path, &v) && v <= 100u;
		if (said)
			c->busy = (uint8_t)v;
		(void)snprintf(path, sizeof(path), "/sys/class/drm/card%u/device/mem_info_vram_total", (unsigned)i);
		if (number_in(root, path, &c->memory) && c->memory) {
			said = 1;
			(void)snprintf(path, sizeof(path), "/sys/class/drm/card%u/device/mem_info_vram_used", (unsigned)i);
			if (!number_in(root, path, &c->memory_used) || c->memory_used > c->memory)
				c->memory = c->memory_used = 0;
		}
		/* A CARD THAT SAYS NEITHER is no row of dashes: it is not listed. */
		load->card_count += (size_t)said;
	}
}

int fzn_machine_load_read(fzn_machine_load_t *load, const char *root)
{
	const fzn_machine_load_t was = load ? *load : (fzn_machine_load_t){ 0 };
	unsigned whole = 0, part = 0;
	int cpus;
	FILE *f;

	if (!load || !root)
		return 0;
	f = opened(root, "/proc/loadavg");
	load->load_100 = f && fscanf(f, "%u.%2u", &whole, &part) == 2 && whole < 10000000u ? whole * 100u + part
	                                                                               : FZN_MACHINE_LOAD_NO_LOAD;
	if (f)
		(void)fclose(f);
	memory_read(load, root);
	cpus = cpus_read(load, root);
	if (!cpus && !load->memory && load->load_100 == FZN_MACHINE_LOAD_NO_LOAD) {
		*load = was;
		return 0;
	}
	if (!cpus) {
		free(load->cpus);
		load->cpus = NULL;
		load->cpu_count = 0;
		memset(&load->total, 0, sizeof(load->total));
		load->total.busy = FZN_MACHINE_LOAD_UNKNOWN;
	}
	cards_read(load, root);
	/* THIS MACHINE'S OWN DRIVER, and a test's files have none. */
	if (!root[0] && fzn_nvidia_open(&load->nvidia))
		load->card_count = fzn_nvidia_cards(&load->nvidia, load->cards, load->card_count, FZN_MACHINE_LOAD_CARDS_MAX);
	return 1;
}

void fzn_machine_load_free(fzn_machine_load_t *load)
{
	if (!load)
		return;
	free(load->cpus);
	fzn_nvidia_close(&load->nvidia);
	memset(load, 0, sizeof(*load));
}
