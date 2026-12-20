/* See deploy.h. */
#include "deploy.h"

#include <stdio.h>
#include <string.h>

#include "rpc_err.h"

/* WHERE A USER'S STORE IS, as fuzznetd finds it with no --fuzznet-dir: the scripts hold
 * nothing typed here, and no single quote, as they go inside one. */
#define STORE_DIR "d=\"${XDG_DATA_HOME:-$HOME/.local/share}/fuzznet\"; "
#define STORE_THERE "[ -d \"$d\" ] && [ -n \"$(ls -A \"$d\" 2>/dev/null)\" ]"
static const char PROBE[] = STORE_DIR "if " STORE_THERE "; then echo \"there $d\"; else echo \"free $(uname -n) $d\"; fi";
static const char PLACE[] = "umask 077; " STORE_DIR "if " STORE_THERE "; then echo \"there $d\"; exit 3; fi; "
                            "mkdir -p \"$d\" && cat > \"$d/join\" && echo \"placed $d\"";

/* LETTERS, DIGITS AND `._@:-`, none first a `-`: nothing ssh or sudo takes for an option,
 * and nothing a shell there reads but as a word. */
static int word_ok(const char *w, size_t n)
{
	size_t i;

	if (!n || n > FZN_DEPLOY_WORD_MAX || w[0] == '-')
		return 0;
	for (i = 0; i < n; i++)
		if (!((w[i] >= 'a' && w[i] <= 'z') || (w[i] >= 'A' && w[i] <= 'Z') || (w[i] >= '0' && w[i] <= '9') || w[i] == '.'
		      || w[i] == '_' || w[i] == '@' || w[i] == ':' || w[i] == '-'))
			return 0;
	return 1;
}

int fzn_deploy_begin(fzn_deploy_t *d, const char *at, const char *users)
{
	const char *w = users ? users : "";

	memset(d, 0, sizeof(*d));
	d->over = 1;
	if (!at || !word_ok(at, strlen(at)))
		return 0;
	memcpy(d->at, at, strlen(at) + 1u);
	while (*(w += strspn(w, ", "))) {
		const size_t n = strcspn(w, ", ");

		if (d->count == FZN_DEPLOY_USERS_MAX || !word_ok(w, n) || memchr(w, '@', n))
			return -1;
		memcpy(d->users[d->count], w, n);
		d->users[d->count++][n] = '\0';
		w += n;
	}
	d->over = 0;
	return 1;
}

int fzn_deploy_next(fzn_deploy_t *d, const char *const **argv, const char **input)
{
	const char *script = d->placing ? PLACE : PROBE;
	size_t n = 0;

	if (d->over || d->next > d->count)
		return 0;
	if (d->next)
		(void)snprintf(d->cmd, sizeof(d->cmd), "sudo -n -H -u %s sh -c '%s'", d->users[d->next - 1u], script);
	else
		(void)snprintf(d->cmd, sizeof(d->cmd), "sh -c '%s'", script);
	d->argv[n++] = "ssh";
	d->argv[n++] = "-o";
	d->argv[n++] = "BatchMode=yes";
	d->argv[n++] = "-o";
	d->argv[n++] = "ConnectTimeout=15";
	d->argv[n++] = "--";
	d->argv[n++] = d->at;
	d->argv[n++] = d->cmd;
	d->argv[n] = NULL;
	*argv = d->argv;
	*input = d->placing ? d->code : NULL;
	return 1;
}

static void code_forgotten(fzn_deploy_t *d)
{
	volatile char *p = d->code;
	size_t i;

	for (i = 0; i < sizeof(d->code); i++)
		p[i] = '\0';
	d->placing = 0;
}

void fzn_deploy_stop(fzn_deploy_t *d, fzn_rpc_t *c)
{
	if (d->placing) {
		d->code[strcspn(d->code, "\n")] = '\0';
		(void)fzn_rpc_invite_end(c, d->code);
		code_forgotten(d);
	}
	d->over = 1;
}

/* ITS LINE, whole words to the end of it. */
static void detail_of(fzn_deploy_one_t *one, const char *words)
{
	(void)snprintf(one->detail, sizeof(one->detail), "%.*s", (int)strcspn(words, "\r\n"), words);
}

int fzn_deploy_took(fzn_deploy_t *d, fzn_rpc_t *c, int status, const char *out, fzn_deploy_one_t *one)
{
	memset(one, 0, sizeof(*one));
	if (d->over || d->next > d->count)
		return 0;
	if (d->next)
		memcpy(one->user, d->users[d->next - 1u], sizeof(one->user));

	if (!d->placing) {
		/* ASKED FIRST, so no device is let in for a store that would be left alone. */
		const char *name = out + 5, *sp;
		size_t name_len;

		if (status == 255 || status < 0) {
			one->what = FZN_DEPLOY_UNREACHED;
			d->over = 1;
			return 1;
		}
		if (status != 0 && d->next) {
			one->what = FZN_DEPLOY_NO_SUDO;
		} else if (status == 0 && !strncmp(out, "there ", 6u)) {
			one->what = FZN_DEPLOY_HAS_STORE;
			detail_of(one, out + 6);
		} else if (status != 0 || strncmp(out, "free ", 5u) != 0 || !(sp = strchr(name, ' '))
		           || (name_len = (size_t)(sp - name)) > 64u || !word_ok(name, name_len)
		           || memchr(name, '@', name_len) || memchr(name, ':', name_len)) {
			one->what = FZN_DEPLOY_STRANGE;
			detail_of(one, out);
			d->over = status != 0;
		} else {
			/* AN INVITE, KEPT by the running node until it is used, for that machine as
			 * it calls itself (sec 1895). */
			char machine[65];
			int rc;

			memcpy(machine, name, name_len);
			machine[name_len] = '\0';
			rc = fzn_rpc_invite_for(c, machine, d->code, sizeof(d->code) - 1u);
			if (rc == FZN_RPC_OK) {
				memcpy(d->code + strlen(d->code), "\n", 2u);
				d->placing = 1;
				return 0;
			}
			one->what = FZN_DEPLOY_NO_INVITE;
			detail_of(one, c->error);
			d->over = 1;
			return 1;
		}
		d->next++;
		return 1;
	}

	if (status == 0 && !strncmp(out, "placed ", 7u)) {
		one->what = FZN_DEPLOY_PLACED;
		detail_of(one, out + 7);
		code_forgotten(d);
	} else {
		/* NOT THERE, so nobody holds it: ended, rather than open for a month. */
		const int over = strncmp(out, "there ", 6u) != 0;

		one->what = over ? FZN_DEPLOY_NOT_PLACED : FZN_DEPLOY_HAS_STORE;
		detail_of(one, over ? out : out + 6);
		fzn_deploy_stop(d, c);
		d->over = over;
	}
	d->next++;
	return 1;
}
