/* How hard NVIDIA's cards work, which their driver says in no file: asked through its own
 * library, libnvidia-ml, where the driver is loaded. project.md sec 1867.
 *
 * OPENED BY NAME AS IT IS NEEDED, so nothing is linked and a machine without it needs
 * nothing. It is the driver's own, and talks to nothing but the driver. While it is open a
 * card cannot sleep, so it is closed as soon as nobody watches.
 */
#ifndef FZN_NODE_NVIDIA_LOAD_H
#define FZN_NODE_NVIDIA_LOAD_H

#include <stddef.h>

struct fzn_machine_card;

/* What is called of the library, by its own names and layouts: 0 is success in each. */
typedef struct fzn_nvidia_use {
	unsigned gpu, memory; /* percent since its last sample, some tenths of a second */
} fzn_nvidia_use_t;
typedef struct fzn_nvidia_memory {
	unsigned long long total, unused, used; /* bytes */
} fzn_nvidia_memory_t;

/* ZEROED TO BEGIN WITH. A test fills the calls in and leaves `library` NULL. */
typedef struct fzn_nvidia {
	void *library;
	int tried;
	int (*stop)(void);
	int (*count)(unsigned *n);
	int (*card)(unsigned i, void **card);
	int (*use)(void *card, fzn_nvidia_use_t *out);
	int (*memory)(void *card, fzn_nvidia_memory_t *out);
} fzn_nvidia_t;

/* ITS CARDS after the `have` already in `cards`, which has room for `max`: how many there
 * are then. Numbered on from those there. One that says nothing is left out. */
size_t fzn_nvidia_cards(fzn_nvidia_t *n, struct fzn_machine_card *cards, size_t have, size_t max);

/* OPENED, once until closed; 0 where there is no driver, or no library that answers. */
int fzn_nvidia_open(fzn_nvidia_t *n);
void fzn_nvidia_close(fzn_nvidia_t *n);

#endif /* FZN_NODE_NVIDIA_LOAD_H */
