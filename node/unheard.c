/* See unheard.h. */
#define _POSIX_C_SOURCE 200809L

#include "unheard.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char *word_of(fzn_node_unheard_why_t why)
{
	return why == FZN_NODE_UNHEARD_RESTORED ? "restored\n" : "joined\n";
}

static int path_of(char out[4200], const char *core)
{
	const int n = core ? snprintf(out, 4200u, "%s/" FZN_NODE_UNHEARD_FILE, core) : -1;

	return n > 0 && n < 4200;
}

int fzn_node_unheard_mark(const char *core, fzn_node_unheard_why_t why)
{
	const char *const word = word_of(why);
	const size_t len = strlen(word);
	char path[4200];
	int fd, ok;

	if (why == FZN_NODE_UNHEARD_NONE || !path_of(path, core))
		return 0;
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return 0;
	ok = write(fd, word, len) == (ssize_t)len && fsync(fd) == 0;
	return close(fd) == 0 && ok;
}

void fzn_node_unheard_begin(fzn_node_unheard_t *u, const char *core, int restored, int *noted)
{
	char path[4200], word[16] = "";
	int fd;

	memset(u, 0, sizeof(*u));
	*noted = 1;
	if (restored) {
		u->why = FZN_NODE_UNHEARD_RESTORED;
		*noted = fzn_node_unheard_mark(core, u->why);
		return;
	}
	if (!path_of(path, core) || (fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) < 0)
		return;
	/* THERE AND NOT READABLE, or cut short by a stop, is joined: the one that waits for
	 * another device. */
	u->why = FZN_NODE_UNHEARD_JOINED;
	if (read(fd, word, sizeof(word) - 1u) > 0 && strcmp(word, word_of(FZN_NODE_UNHEARD_RESTORED)) == 0)
		u->why = FZN_NODE_UNHEARD_RESTORED;
	(void)close(fd);
}

void fzn_node_unheard_pulled(fzn_node_unheard_t *u, int answered, size_t lacked)
{
	if (!answered)
		return;
	u->pulls++;
	u->level |= !lacked || u->pulls >= 2u;
}

void fzn_node_unheard_round(fzn_node_unheard_t *u, int catching_up)
{
	u->level_then = u->level;
	u->caught_then = !catching_up;
}

int fzn_node_unheard_settled(fzn_node_unheard_t *u, const char *core, fzn_node_unheard_others_t others, size_t members,
                             size_t unheard, int two_rounds)
{
	char path[4200];
	int over;

	if (u->why == FZN_NODE_UNHEARD_NONE)
		return 0;
	over = u->level_then && members;
	if (u->why == FZN_NODE_UNHEARD_RESTORED)
		over |= u->caught_then && (others != FZN_NODE_UNHEARD_OTHERS_THERE || (!members && (!u->pulls || unheard)));
	else
		over |= others == FZN_NODE_UNHEARD_OTHERS_OUT;
	u->told |= over;
	if (!over || (u->why == FZN_NODE_UNHEARD_RESTORED && !two_rounds))
		return 0;
	u->why = FZN_NODE_UNHEARD_NONE;
	if (path_of(path, core))
		(void)unlink(path);
	return 1;
}
