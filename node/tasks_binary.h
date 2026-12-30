/* Tasks asked in binary on the local leg, sec 2212: node/tasks_local.situ's messages
 * answered from node/tasks.h. There is no text verb beside them. */
#ifndef FZN_NODE_TASKS_BINARY_H
#define FZN_NODE_TASKS_BINARY_H

#include "tasks.h"

typedef int (*fzn_node_tasks_put_t)(void *ctx, const uint8_t *msg, size_t len);

/* WHAT A MESSAGE NEEDS of whoever sends it: to read, to do work -- take a turn, say how it
 * goes, say what is so of this host -- or to change what work there is. */
typedef enum fzn_node_tasks_needs {
	FZN_NODE_TASKS_READS = 1,
	FZN_NODE_TASKS_WORKS = 2,
	FZN_NODE_TASKS_CHANGES = 3
} fzn_node_tasks_needs_t;
fzn_node_tasks_needs_t fzn_node_tasks_binary_needs(const uint8_t *msg, size_t len);

/* ONE MESSAGE ANSWERED through `put`: rows, and then a STATUS. 1, or 0 where `put` failed. */
int fzn_node_tasks_binary(fzn_node_tasks_t *n, const uint8_t *msg, size_t len, fzn_node_tasks_put_t put, void *ctx);

#endif /* FZN_NODE_TASKS_BINARY_H */
