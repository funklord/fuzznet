/* See nvidia_load.h. */

#define _POSIX_C_SOURCE 200809L

#include "nvidia_load.h"

#include <string.h>

#include "machine_load.h"

size_t fzn_nvidia_cards(fzn_nvidia_t *n, struct fzn_machine_card *cards, size_t have, size_t max)
{
	unsigned i, all = 0;

	if (!n || !n->count || n->count(&all))
		return have;
	for (i = 0; i < all && have < max; i++) {
		fzn_machine_card_t *const c = &cards[have];
		fzn_nvidia_memory_t memory = { 0 };
		fzn_nvidia_use_t use = { 0 };
		void *card = NULL;
		int says;

		if (n->card(i, &card))
			continue;
		memset(c, 0, sizeof(*c));
		c->number = have ? cards[have - 1u].number + 1u : 0u;
		says = !n->use(card, &use) && use.gpu <= 100u;
		c->busy = says ? (uint8_t)use.gpu : (uint8_t)FZN_MACHINE_LOAD_UNKNOWN;
		if (!n->memory(card, &memory) && memory.total && memory.used <= memory.total) {
			c->memory = memory.total;
			c->memory_used = memory.used;
			says = 1;
		}
		have += (size_t)says;
	}
	return have;
}

#if defined(__linux__) && !defined(__ANDROID__)

#include <dlfcn.h>
#include <unistd.h>

/* A FUNCTION FROM AN OBJECT'S ADDRESS, which C says nothing of and POSIX does. */
static int named(void *library, const char *name, void *call, size_t size)
{
	void *const at = dlsym(library, name);

	if (!at || size != sizeof(at))
		return 0;
	memcpy(call, &at, size);
	return 1;
}

int fzn_nvidia_open(fzn_nvidia_t *n)
{
	int (*start)(void) = NULL;

	if (!n)
		return 0;
	if (n->count || n->tried)
		return n->count != NULL;
	n->tried = 1;
	/* NOT WITHOUT THE DRIVER: the library can outlive it, and looks for it then. LEFT IN PLACE
	 * once closed: what it keeps at each start is then named as its own in a leak report. */
	if (access("/proc/driver/nvidia/version", F_OK) != 0 || !(n->library = dlopen("libnvidia-ml.so.1", RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE)))
		return 0;
	if (!named(n->library, "nvmlInit_v2", &start, sizeof(start)) || !named(n->library, "nvmlShutdown", &n->stop, sizeof(n->stop))
	    || !named(n->library, "nvmlDeviceGetCount_v2", &n->count, sizeof(n->count))
	    || !named(n->library, "nvmlDeviceGetHandleByIndex_v2", &n->card, sizeof(n->card))
	    || !named(n->library, "nvmlDeviceGetUtilizationRates", &n->use, sizeof(n->use))
	    || !named(n->library, "nvmlDeviceGetMemoryInfo", &n->memory, sizeof(n->memory)) || start()) {
		(void)dlclose(n->library);
		memset(n, 0, sizeof(*n));
		n->tried = 1;
		return 0;
	}
	return 1;
}

void fzn_nvidia_close(fzn_nvidia_t *n)
{
	if (!n)
		return;
	if (n->library) {
		(void)n->stop();
		(void)dlclose(n->library);
	}
	memset(n, 0, sizeof(*n));
}

#else /* a system whose driver comes with no such library */

int fzn_nvidia_open(fzn_nvidia_t *n)
{
	return n && n->count;
}

void fzn_nvidia_close(fzn_nvidia_t *n)
{
	if (n)
		memset(n, 0, sizeof(*n));
}

#endif
