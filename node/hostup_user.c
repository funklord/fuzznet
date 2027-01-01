/*
 * HOSTUP FOR A MACHINE'S OWN USERS, sec 1944: see hostup_user.h. Over the node's own verbs
 * alone, so it holds nothing of its own and can drift from nothing; and the face's way off,
 * written beside its claim and read back, sec 2070.
 */
#define _POSIX_C_SOURCE 200809L
#include "hostup_user.h"
#include "../local/escape.h"
#include "../state/setting.h"

#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define HOLD_MOST_S 604800ul
#define WHY_DEFAULT "local"

static size_t said(char *reply, size_t cap, const char *word, const char *sentence)
{
	const int n = snprintf(reply, cap, "%s %s", word, sentence);

	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

/* WHY, one word: a-z, 0-9, `_` and `-`, at most 40. */
static int why_word(const char *w)
{
	size_t at;

	for (at = 0; w[at]; at++)
		if (at >= 40u || !((w[at] >= 'a' && w[at] <= 'z') || (w[at] >= '0' && w[at] <= '9') || w[at] == '_' || w[at] == '-'))
			return 0;
	return at > 0u;
}

/* A MACHINE as the line names it, sec 2094: one word, `self`, a key or its start, or a host's
 * name as `host/name` holds it -- UTF-8 that draws (sec 2087), "\xc3\x85sas telefon" -- with a
 * space, a `%`, a comma or a control written %XX, as `get hostup` reads it: "\xc3\x85sas%20telefon".
 * 1 to 64 bytes unescaped, held to fzn_setting_value_ok, so what hides or acts on a terminal
 * never reaches the node; it was letters, digits, `.`, `_` and `-` alone, and a host named past
 * ASCII could not be held by its name (netcfgd, 2026-12-26). */
static int machine_word(const char *w)
{
	uint8_t plain[FZN_HOSTUP_USER_NAME_MAX];
	size_t len = 0;

	return w && *w && fzn_unescape((const uint8_t *)w, strlen(w), plain, sizeof(plain), &len) && len > 0u
	       && fzn_setting_value_ok(plain, len);
}

/* THE NAME `get setting` answers, `ok SCOPE VALUE`, into `out` as a row carries it, sec 2094:
 * unescaped, held to fzn_setting_value_ok and FZN_HOSTUP_USER_NAME_MAX bytes, and escaped again,
 * so a space or a comma in it cannot break the row. 0 for none, or one out of shape. */
static int setting_value(const char *answer, char *out, size_t cap)
{
	const char *v;
	uint8_t plain[FZN_HOSTUP_USER_NAME_MAX];
	size_t len = 0, written = 0, word;

	if (strncmp(answer, "ok ", 3) != 0 || !strncmp(answer, "ok absent", 9) || !(v = strchr(answer + 3, ' ')))
		return 0;
	v++;
	word = strcspn(v, " \r\n");
	if (!word || !fzn_unescape((const uint8_t *)v, word, plain, sizeof(plain), &len) || !len
	    || !fzn_setting_value_ok(plain, len) || cap < 1u
	    || fzn_escape(plain, len, out, cap - 1u, &written) != len)
		return 0;
	out[written] = '\0';
	return 1;
}

/* THE ESTATE'S HOSTS, every page of `list sibling`, into rows of `KEY,...` kept as they came;
 * each a word in `*out`, allocated, `*n` of them. 0 where the node would not list. */
static int siblings(fzn_hostup_user_ask_t ask, void *ctx, char ***out, size_t *n, char *err, size_t err_cap)
{
	unsigned long from = 0, total = 0, first = 0;
	size_t cap = 0;
	char line[48], *buf = malloc(65536u);

	*out = NULL;
	*n = 0;
	if (!buf)
		return 0;
	for (;;) {
		size_t got, rows = 0;
		char *row, *save = NULL;

		(void)snprintf(line, sizeof(line), "list sibling %lu", from);
		got = ask(ctx, line, buf, 65535u);
		buf[got] = '\0';
		if (sscanf(buf, "ok %lu %lu", &total, &first) != 2) {
			(void)snprintf(err, err_cap, "the estate's hosts could not be listed: %.*s", (int)strcspn(buf, "\n"),
			               got ? buf : "no answer");
			free(buf);
			return 0;
		}
		for (row = strtok_r(buf, " \n", &save); row; row = strtok_r(NULL, " \n", &save)) {
			char *copy;

			if (strcspn(row, ",") != 64u || row[64] != ',')
				continue; /* `ok`, TOTAL and FROM */
			rows++;
			if (*n == cap) {
				char **more = realloc(*out, (cap ? 2u * cap : 16u) * sizeof(*more));

				if (!more)
					break;
				*out = more;
				cap = cap ? 2u * cap : 16u;
			}
			if (!(copy = malloc(65u)))
				break;
			memcpy(copy, row, 64u);
			copy[64] = '\0';
			(*out)[(*n)++] = copy;
		}
		from = first + rows;
		if (!rows || from >= total)
			break;
	}
	free(buf);
	return 1;
}

static void siblings_free(char **keys, size_t n)
{
	while (n)
		free(keys[--n]);
	free(keys);
}

/* A START OF A KEY made whole among the estate's hosts, into `whole`; 0 with `err` said for
 * none, or for one two hosts share. */
static int whole_key(const char *start, fzn_hostup_user_ask_t ask, void *ctx, char whole[65], char *err, size_t err_cap)
{
	char **keys = NULL;
	size_t n = 0, i, len = strlen(start);
	int found = 0;

	if (!siblings(ask, ctx, &keys, &n, err, err_cap)) {
		siblings_free(keys, n); /* the pages read before the one refused */
		return 0;
	}
	for (i = 0; i < n; i++) {
		if (strncmp(keys[i], start, len) != 0)
			continue;
		if (found && strcmp(whole, keys[i]) != 0) {
			(void)snprintf(err, err_cap, "`%.15s` starts both %.16s and %.16s: give more of the key", start, whole, keys[i]);
			siblings_free(keys, n);
			return 0;
		}
		memcpy(whole, keys[i], 65u);
		found = 1;
	}
	siblings_free(keys, n);
	if (!found)
		(void)snprintf(err, err_cap, "no host of this estate has a key starting `%.15s`", start);
	return found;
}

/* `list hostup`'s rows, `TARGET,HOLDER,...`, each with the two hosts' names after it, `-` for
 * one the estate does not name: a key's sixteen digits are what fuzznet keeps, not what a person
 * reads. This host too, which `list sibling` leaves out. */
/* The bytes `row` is, escaped as the answer to a caller in text is. */
static size_t twice_escaped(const char *row, size_t len)
{
	size_t i, n = 0;

	for (i = 0; i < len; i++) {
		char out[4];
		size_t w = 0;

		(void)fzn_escape((const uint8_t *)row + i, 1u, out, sizeof(out), &w);
		n += w;
	}
	return n;
}

/* NAMED, the rows are longer, and a caller in text takes no more than FZN_HOSTUP_USER_PAGE_MAX
 * bytes, escaped once more: a page is cut there, says so, and the next is asked for from
 * there, sec 2262. */
static size_t named(char *reply, size_t cap, size_t len, fzn_hostup_user_ask_t ask, void *ctx)
{
	struct known {
		char id[17], name[FZN_HOSTUP_USER_NAME_SHOWN_MAX + 1u];
	} *known = NULL;
	size_t n_known = 0, i, used, at;
	char **keys = NULL, err[128], answer[512], value[FZN_HOSTUP_USER_NAME_SHOWN_MAX + 1u], asked[160], *out;
	const char *row, *row_first;
	unsigned long from = 0, shown = 0, kept = 0;
	int more = 0, skip, head;
	size_t n_keys = 0, page, k_head;

	if (!len || len >= cap)
		return len;
	reply[len] = '\0';
	if (sscanf(reply, "ok %lu %lu %d", &from, &shown, &more) != 3 || !shown)
		return len;
	(void)siblings(ask, ctx, &keys, &n_keys, err, sizeof(err));
	if (!(known = calloc(n_keys + 1u, sizeof(*known)))) {
		siblings_free(keys, n_keys);
		return len;
	}
	at = ask(ctx, "get identity", answer, sizeof(answer) - 1u);
	answer[at] = '\0';
	if (!strncmp(answer, "ok ", 3) && strspn(answer + 3, "0123456789abcdef") >= 64u) {
		(void)snprintf(known[0].id, sizeof(known[0].id), "%.16s", answer + 3);
		at = ask(ctx, "get setting host host/name", answer, sizeof(answer) - 1u);
		answer[at] = '\0';
		(void)snprintf(known[0].name, sizeof(known[0].name), "%s",
		               setting_value(answer, value, sizeof(value)) ? value : "-");
		n_known = 1;
	}
	for (i = 0; i < n_keys; i++) {
		(void)snprintf(known[n_known].id, sizeof(known[0].id), "%.16s", keys[i]);
		(void)snprintf(asked, sizeof(asked), "get setting host=%s host/name", keys[i]);
		at = ask(ctx, asked, answer, sizeof(answer) - 1u);
		answer[at] = '\0';
		(void)snprintf(known[n_known].name, sizeof(known[0].name), "%s",
		               setting_value(answer, value, sizeof(value)) ? value : "-");
		n_known++;
	}
	siblings_free(keys, n_keys);
	for (row = reply, skip = 0; skip < 4 && row; skip++) {
		row = strchr(row, ' ');
		row = row ? row + 1 : NULL;
	}
	if (!row || !(out = malloc(cap))) {
		free(known);
		return len;
	}
	/* THE HEAD WRITTEN LAST, when it is known how many rows there are: no longer than it was. */
	row_first = row;
	used = (size_t)(row - reply);
	page = twice_escaped(reply, used);
	while (*row && *row != '\n') {
		const size_t field = strcspn(row, " \n");
		const char *names[2] = { "-", "-" }, *id;
		size_t which, k;
		int w;

		for (which = 0; which < 2u; which++) {
			id = which ? strchr(row, ',') : row;
			if (which && id)
				id++;
			for (k = 0; id && k < n_known; k++)
				if (!strncmp(known[k].id, id, 16)) {
					names[which] = known[k].name;
					break;
				}
		}
		w = snprintf(out + used, cap - used, "%.*s,%s,%s%s", (int)field, row, names[0], names[1], row[field] == ' ' ? " " : "");
		if (w < 0 || (size_t)w >= cap - used || (kept && page + twice_escaped(out + used, (size_t)w) > FZN_HOSTUP_USER_PAGE_MAX)) {
			if (!kept) {
				free(out);
				free(known);
				return len; /* as it came, rather than none */
			}
			more = 1;
			break;
		}
		page += twice_escaped(out + used, (size_t)w);
		used += (size_t)w;
		kept++;
		row += field;
		if (*row == ' ')
			row++;
	}
	/* THE ROWS BEGIN WHERE THEY BEGAN, or nearer: the count shown is no larger. */
	k_head = (size_t)(row_first - reply);
	head = snprintf(reply, k_head + 1u, "ok %lu %lu %d ", from, kept, more);
	if (head < 0 || (size_t)head > k_head)
		head = (int)k_head;
	used -= k_head;
	memcpy(reply + head, out + k_head, used);
	used += (size_t)head;
	while (used && reply[used - 1u] == ' ')
		used--;
	reply[used] = '\0';
	free(out);
	free(known);
	return used;
}

/* WHO: the user's name in the tag's alphabet -- lower case, anything else a `-` -- and the uid
 * after it. */
static void who_of(uid_t uid, char *who, size_t cap)
{
	struct passwd entry, *found = NULL;
	char buf[1024];
	size_t at = 0;

	if (getpwuid_r(uid, &entry, buf, sizeof(buf), &found) == 0 && found && found->pw_name && found->pw_name[0]) {
		for (; found->pw_name[at] && at + 1u < 33u && at + 1u < cap; at++) {
			const char c = found->pw_name[at];

			who[at] = (c >= 'A' && c <= 'Z')                               ? (char)(c - 'A' + 'a')
			          : ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) ? c
			                                                               : '-';
		}
		(void)snprintf(who + at, cap - at, "-%lu", (unsigned long)uid);
	} else {
		(void)snprintf(who, cap, "uid-%lu", (unsigned long)uid);
	}
}

static size_t answered(char *reply, size_t cap, const char *line, size_t len, uid_t uid, fzn_hostup_user_may_t may,
                       void *may_ctx, fzn_hostup_user_ask_t ask, void *ask_ctx)
{
	char text[256], w[4][256], request[640], err[200], who[48], whole[65];
	const char *no;
	int count, writes, switched, self, listing;
	fzn_hostup_user_kind_t kind;
	size_t n;

	if (!line || len >= sizeof(text) || memchr(line, '\n', len))
		return said(reply, cap, "malformed", "a hostup request is one short line");
	memcpy(text, line, len);
	text[len] = '\0';
	memset(w, 0, sizeof(w));
	count = sscanf(text, "%255s %255s %255s %255s", w[0], w[1], w[2], w[3]);
	if (count < 1)
		return said(reply, cap, "malformed", "hostup takes hold, release, on, off, get, list or switch-off");
	/* WHO SWITCHES THIS MACHINE OFF, sec 2070: the store's face, as it says beside its claim. */
	if (!strcmp(w[0], "switch-off")) {
		if (count != 1)
			return said(reply, cap, "malformed", "`switch-off` takes nothing more: it is this machine's");
		if (!may)
			return said(reply, cap, "denied", "this program lets nobody hold its machine");
		if ((no = may(may_ctx, FZN_HOSTUP_USER_READ, 0)) != NULL)
			return said(reply, cap, "denied", no);
		if (!(n = ask(ask_ctx, FZN_HOSTUP_USER_SWITCH_OFF_ASK, reply, cap - 1u)))
			return said(reply, cap, "busy", "fuzznet is waiting on a peer; ask again");
		reply[n] = '\0';
		return n;
	}
	switched = !strcmp(w[0], "on") || !strcmp(w[0], "off");
	writes = switched || !strcmp(w[0], "hold") || !strcmp(w[0], "release");
	listing = !strcmp(w[0], "list");
	if (!writes && !listing && strcmp(w[0], "get") != 0)
		return said(reply, cap, "malformed", "hostup takes hold, release, on, off, get, list or switch-off");
	if (switched && count != 2)
		return said(reply, cap, "malformed", "`on MACHINE` and `off MACHINE` take nothing more");
	if (!listing && (count < 2 || !machine_word(w[1])))
		return said(reply, cap, "malformed", "a machine is `self`, a host's name or the start of its key");
	self = !listing && !strcmp(w[1], "self");
	kind = !strcmp(w[0], "off") ? FZN_HOSTUP_USER_OFF : writes ? FZN_HOSTUP_USER_HOLD : FZN_HOSTUP_USER_READ;
	if (!may)
		return said(reply, cap, "denied", "this program lets nobody hold its machine");
	if ((no = may(may_ctx, kind, !listing && !self)) != NULL)
		return said(reply, cap, "denied", no);
	/* THE START OF A KEY made whole, four hex digits to fifteen. */
	if (!listing && !self) {
		const size_t typed = strlen(w[1]);

		if (typed >= 4u && typed < 16u && strspn(w[1], "0123456789abcdef") == typed) {
			if (!whole_key(w[1], ask, ask_ctx, whole, err, sizeof(err)))
				return said(reply, cap, "error", err);
			(void)snprintf(w[1], sizeof(w[1]), "%s", whole);
		}
	}
	who_of(uid, who, sizeof(who));
	if (switched) {
		(void)snprintf(request, sizeof(request), "set hostup %s %s", w[1], w[0]);
	} else if (!strcmp(w[0], "hold")) {
		char *end = NULL;
		const unsigned long seconds = count >= 3 ? strtoul(w[2], &end, 10) : 0ul;

		if (count < 3 || !end || *end || !seconds || seconds > HOLD_MOST_S)
			return said(reply, cap, "malformed", "a hold lasts 1 to 604800 seconds");
		if (count == 4 && !why_word(w[3]))
			return said(reply, cap, "malformed", "why is one word: a-z, 0-9, `_` and `-`");
		(void)snprintf(request, sizeof(request), "add hostup %s %s_%s %lu", w[1], who, count == 4 ? w[3] : WHY_DEFAULT,
		               seconds);
	} else if (!strcmp(w[0], "release")) {
		if (count > 3 || (count == 3 && !why_word(w[2])))
			return said(reply, cap, "malformed", "why is one word: a-z, 0-9, `_` and `-`");
		(void)snprintf(request, sizeof(request), "remove hostup %s %s_%s", w[1], who, count == 3 ? w[2] : WHY_DEFAULT);
	} else if (!listing) {
		(void)snprintf(request, sizeof(request), "get hostup %s", w[1]);
	} else {
		char *end = NULL;
		const unsigned long from = count > 1 ? strtoul(w[1], &end, 10) : 0ul;

		if (count > 2 || (count > 1 && (!end || *end)))
			return said(reply, cap, "malformed", "`list` takes FROM, or nothing");
		(void)snprintf(request, sizeof(request), "list hostup %lu", from);
	}
	if (!(n = ask(ask_ctx, request, reply, cap - 1u)))
		return said(reply, cap, "busy", "fuzznet is waiting on a peer; ask again");
	reply[n] = '\0';
	return listing ? named(reply, cap, n, ask, ask_ctx) : n;
}

size_t fzn_hostup_user(const char *line, size_t len, uid_t uid, fzn_hostup_user_may_t may, void *may_ctx,
                       fzn_hostup_user_ask_t ask, void *ask_ctx, char *reply, size_t cap)
{
	size_t n;

	if (!reply || cap < 2u || !ask)
		return 0;
	n = answered(reply, cap, line, len, uid, may, may_ctx, ask, ask_ctx);
	while (n && (reply[n - 1u] == '\n' || reply[n - 1u] == '\r'))
		reply[--n] = '\0';
	return n;
}

/* ---- the face's way off, sec 2070 ---------------------------------------------- */

unsigned fzn_face_carries(unsigned parts, int own_verbs, int way_off, unsigned fewer)
{
	unsigned n = 1u + parts + (own_verbs ? 1u : 0u) + (way_off ? 1u : 0u);

	return fewer < n ? n - fewer : 0u;
}

/* ONE WORD, as a value of the file is: no space, no line end, something there. */
static int one_word(const char *w)
{
	return w && *w && !strpbrk(w, " \t\r\n");
}

int fzn_face_off_write(const char *dir, const fzn_face_off_t *off)
{
	char path[1100], tmp[1110];
	FILE *f;
	int k;

	if (!dir || !off || !one_word(off->by) || !one_word(off->version))
		return 0;
	k = snprintf(path, sizeof(path), "%s/" FZN_FACE_OFF_FILE, dir);
	if (k <= 0 || (size_t)k >= sizeof(path))
		return 0;
	(void)snprintf(tmp, sizeof(tmp), "%s.new", path);
	if (!(f = fopen(tmp, "w")))
		return 0;
	(void)fprintf(f, "switches-off %s\nby %s\nidle-off %llu\ncarries %u\nversion %s\npid %ld\n",
	              off->switches_off ? "yes" : "no", off->by, off->idle_off_s, off->carries, off->version, off->pid);
	if (fclose(f) != 0 || rename(tmp, path) != 0) {
		(void)unlink(tmp);
		return 0;
	}
	return 1;
}

int fzn_face_off_read(const char *dir, fzn_face_off_t *off)
{
	char path[1100], line[128], key[32], value[64];
	int seen = 0, k;
	FILE *f;

	if (!dir || !off)
		return -1;
	memset(off, 0, sizeof(*off));
	k = snprintf(path, sizeof(path), "%s/" FZN_FACE_OFF_FILE, dir);
	if (k <= 0 || (size_t)k >= sizeof(path))
		return -1;
	if (!(f = fopen(path, "r")))
		return errno == ENOENT ? 0 : -1;
	while (fgets(line, sizeof(line), f)) {
		char *end = NULL;

		if (sscanf(line, "%31s %63s", key, value) != 2)
			continue;
		if (!strcmp(key, "switches-off") && (!strcmp(value, "yes") || !strcmp(value, "no"))) {
			off->switches_off = !strcmp(value, "yes");
			seen |= 1;
		} else if (!strcmp(key, "by") && strlen(value) < sizeof(off->by)) {
			memcpy(off->by, value, strlen(value) + 1u);
			seen |= 2;
		} else if (!strcmp(key, "idle-off")) {
			off->idle_off_s = strtoull(value, &end, 10);
			if (end && !*end)
				seen |= 4;
		} else if (!strcmp(key, "carries")) {
			off->carries = (unsigned)strtoul(value, &end, 10);
			if (end && !*end)
				seen |= 8;
		} else if (!strcmp(key, "version") && strlen(value) < sizeof(off->version)) {
			memcpy(off->version, value, strlen(value) + 1u);
			seen |= 16;
		} else if (!strcmp(key, "pid")) {
			off->pid = strtol(value, &end, 10);
			if (end && !*end && off->pid > 0)
				seen |= 32;
		}
	}
	(void)fclose(f);
	if (seen != 63)
		return -1;
	/* ITS FACE ENDED UNCLEAN, and whoever holds the claim now said nothing. */
	if (kill((pid_t)off->pid, 0) != 0 && errno == ESRCH)
		return 0;
	return 1;
}

size_t fzn_face_off_said(int read, const fzn_face_off_t *off, char *out, size_t cap)
{
	int n;

	if (!out || !cap)
		return 0;
	if (read <= 0 || !off)
		n = snprintf(out, cap, "ok unknown");
	else
		n = snprintf(out, cap, "ok %s %s %llu %s %ld", off->switches_off ? "yes" : "no",
		             off->switches_off ? off->by : "-", off->idle_off_s, off->version, off->pid);
	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}
