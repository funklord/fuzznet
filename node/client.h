/* A client: an app that uses one host and holds nothing. project.md sec 1928, which
 * builds sec 1860.
 *
 * A client is a key paired with one host and known to no other. It is in no trusted set,
 * has no vote and is never synced with; what it may do is the list its app ships, as the
 * host kept it when a person let the app in, and the host is what holds it to that.
 *
 * THE LIST'S TEXT, in the file beside the program and in the host's setting alike: words
 * between spaces or lines, `#` to the end of a line a comment. The first is the app's name;
 * each after it a procedure the app calls, `NAME` or `NAME:LEVEL`, LEVEL `look`, `use` or
 * `manage` and `use` where none is said. A procedure is called for a client as for a
 * visitor let in at that level (sec 1899), so a program that judges visitors judges it.
 */
#ifndef FZN_NODE_CLIENT_H
#define FZN_NODE_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "rule.h"
#include "types.h"

/* Where a host keeps a client's list: this and the first 28 bytes of the client's key in hex,
 * a host setting. */
#define FZN_CLIENT_SETTING "client/"
#define FZN_CLIENT_NAME_MAX 32u
#define FZN_CLIENT_CALLS_MAX 16u

typedef struct fzn_client_list {
	char name[FZN_CLIENT_NAME_MAX + 1u];
	size_t count;
	struct fzn_client_call {
		char name[FZN_RRPC_NAME_MAX + 1u];
		fzn_rule_level_t level;
	} calls[FZN_CLIENT_CALLS_MAX];
} fzn_client_list_t;

/* READ `len` bytes of text. NULL, or why not, in words for whoever wrote the list. */
const char *fzn_client_list_read(const char *text, size_t len, fzn_client_list_t *out);

/* WRITTEN as one line, `name call:level ...`, which reads back the same: its length, or 0
 * where it does not fit `cap` with its NUL. */
size_t fzn_client_list_write(const fzn_client_list_t *list, char *out, size_t cap);

/* THE LEVEL `list` GIVES the procedure `name`, `len` bytes: FZN_RULE_NOTHING for one it
 * does not name. */
fzn_rule_level_t fzn_client_list_allows(const fzn_client_list_t *list, const uint8_t *name, size_t len);

#endif /* FZN_NODE_CLIENT_H */
