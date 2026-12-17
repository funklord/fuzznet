/* How hard this machine works now: its load, each processor, its memory, its graphics
 * cards and theirs. project.md sec 1867, the first piece of watching every host's.
 *
 * READ WHILE SOMEBODY WATCHES and not otherwise: a reading is the difference between two,
 * so the first answers the load and the memory and says nothing of how busy anything is.
 * Linux's own files, all of them readable by anybody: /proc/loadavg, /proc/stat,
 * /proc/meminfo and, for a card whose driver says (amdgpu does), the card's directory under
 * /sys/class/drm; NVIDIA's, whose driver does not, through `nvidia_load.h`. What a machine does not say is FZN_MACHINE_LOAD_UNKNOWN or 0 in all, never
 * a guess. Nothing is written, spawned or logged: the caller says what went wrong.
 */
#ifndef FZN_NODE_MACHINE_LOAD_H
#define FZN_NODE_MACHINE_LOAD_H

#include <stddef.h>
#include <stdint.h>

#include "nvidia_load.h"

#define FZN_MACHINE_LOAD_UNKNOWN 255u /* a share in percent that is not known */
#define FZN_MACHINE_LOAD_CARDS_MAX 16u
#define FZN_MACHINE_LOAD_NO_LOAD 0xffffffffu /* a load that is not known, as 0.00 is one */

typedef struct fzn_machine_cpu {
	uint32_t number;      /* as the system numbers it; one switched off leaves a gap */
	uint8_t busy;         /* percent since the reading before, or UNKNOWN */
	uint64_t worked, all; /* the system's counts, which the next reading goes by */
} fzn_machine_cpu_t;

typedef struct fzn_machine_card {
	uint32_t number; /* card0, card1 */
	uint8_t busy;
	uint64_t memory, memory_used; /* bytes; `memory` 0 where the driver does not say */
} fzn_machine_card_t;

/* ZEROED BEFORE THE FIRST READING, and then kept: `cpus` grows to as many as there are. */
typedef struct fzn_machine_load {
	uint32_t load_100; /* the last minute's load, in hundredths, or NO_LOAD */
	fzn_machine_cpu_t total, *cpus;
	size_t cpu_count;
	uint64_t memory, memory_used; /* bytes; used is what is not available to programs */
	fzn_machine_card_t cards[FZN_MACHINE_LOAD_CARDS_MAX];
	size_t card_count;
	fzn_nvidia_t nvidia; /* open from the first reading of this machine until it is freed */
} fzn_machine_load_t;

/* A READING into `load`, of the machine whose files are under `root`: "" for this one, a
 * directory for a test. 1 where ANY of it is known, the rest said not to be: an app on
 * Android may read its memory and neither its load nor its processors. 0 where nothing is,
 * and `load` is what it was. */
int fzn_machine_load_read(fzn_machine_load_t *load, const char *root);

void fzn_machine_load_free(fzn_machine_load_t *load);

#endif /* FZN_NODE_MACHINE_LOAD_H */
