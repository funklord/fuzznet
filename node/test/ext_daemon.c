/* A DAEMON WITH AN EXTENSION, sec 673: fuzznetd's node called with options
 * and verbs of this program's own, as fzpd will call it. `tool/live_ext.py`
 * starts it and asks.
 *
 *   --greeting=WORD   what `get greeting` answers; `--greeting=no` is
 *                     refused, ending the start
 *   --quiet           taken, and nothing else
 *   --poke=PATH       a FIFO to watch among its own descriptors (sec 831);
 *                     of what is written there, `T<ms>\n` is a time on the
 *                     monotonic clock to measure the read's lateness
 *                     against, `L` asks the next tick for an in-process
 *                     `status`, `H` for the value in force of three keys
 *                     (sec 882), `E` for `event ext-poke -` to the node's
 *                     subscribers (sec 843), `D` asks for a tick in 1.5 s
 *                     (sec 1923) and `d` only measures one, and `S` stops
 *                     the node (sec 835)
 *   --own-word=WORD   this program's own option, parsed here and NOT
 *                     handed to fuzznet, as netcfgd's are: kept over a
 *                     restart only through `restart_argv` (sec 835)
 *
 *   get greeting      `ok WORD`, or `ok hello` with no --greeting
 *   get garbled       an answer outside the reply vocabulary, which
 *                     fuzznet must answer `error` in its place
 *   add stamp WORD    a journal record of kind 5, the consumer half's
 *                     (sec 675), written into this host's estate stream
 *   get stamps        `ok N LAST`: the stamps applied, from every host this
 *                     one follows, and the last one's word; `ok 0` for none
 *   get pokes         `ok N`: the bytes read from --poke's FIFO, each read
 *                     when the node's loop said it was readable
 *   get ticks         `ok N`: the times the node's loop called its tick
 *   get late          `ok MS`: the latest a `T` poke was read, past its time
 *   get due           `ok N MS`: how many of `D`'s and `d`'s ticks came, and
 *                     the latest of them since last asked, past its time
 *   get reads         `ok N M`: the reads `R` asked from `ready`, and how
 *                     many were answered (sec 1925)
 *   get inproc        the reply `fzn_daemon_local` gave the last `L`'s tick,
 *                     or `ok none`
 *   get nested        `ok N`: what `fzn_daemon_local` answers asked from
 *                     inside a local request, which must be 0
 *   get own           `ok WORD`, --own-word's, or `ok none`
 *   get caller        `ok UID`, the caller's, as `local_from` is handed it
 *                     (sec 849)
 *   add said HOST W   W said to host HOST in a session, sec 1018: `ok said`,
 *                     or `ok asked` while one is being asked of it
 *   get heard-level   `ok L`: the last one's level where the estate let it to
 *                     less than manage, sec 1952, else `ok -1`
 *   get heard         `ok N HOST WORD`: the words heard, and the last one's
 *                     host and word; `ok 0` for none. One opening `noecho:`
 *                     is kept and not said back
 *
 * And `outsidelogin`, sec 1737: an outside authority for `radius:corp/bob`.
 *
 * And one procedure, sec 853: `echo` answers `local ARGS` to a local
 * caller and `remote ARGS` to another host's. `--echo-as=NAME` names it
 * NAME instead, so a follower can offer a procedure its face has none of
 * (sec 853 step 3).
 *   status,           answers this program gives and must never be
 *   list contact      asked for: fuzznet answers both itself, `list
 *                     contact` from the same chain of handlers it asks
 *                     this one after
 *
 * Anything else it declines, and fuzznet answers `unsupported`. A remote
 * request of SUBCMD 128 under the extension's CMD (`wire/cmd.h`), it answers
 * with SUBCMD 129 and the bytes it was sent; every other it declines. */
#define _POSIX_C_SOURCE 200809L

#include "../daemon.h"
#include "../../wire/bytes.h"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static char greeting[64] = "hello";
static char own_word[32] = "none";

/* ITS OWN DESCRIPTOR AND TIMER, sec 831. The FIFO opened read and write,
 * so it is never at its end of file: opened to read alone, a FIFO whose
 * writer has gone is readable for ever, and the loop would spin. */
static char poke_path[256];
static int poke_fd = -1;
static unsigned long pokes, ticks;
static unsigned long reads, reads_answered; /* `R` */
static unsigned long due_at, dues, due_late; /* `D` and `d`: when, how many came, the latest */
static char whovisits_name[33] = "whovisits";
static char shut_name[33] = "shut";
static char whose_name[33] = "whose";
/* WHAT THE POKES ASKED, sec 835. */
static char poke_line[32];
static size_t poke_line_len;
static unsigned long late_ms;
static int want_inproc, want_event, want_here, want_burst;
static char inproc[256] = "ok none\n";

static unsigned long mono_ms(void)
{
	struct timespec ts;

	(void)clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long)ts.tv_sec * 1000ul + (unsigned long)ts.tv_nsec / 1000000ul;
}

/* THE MARKS APPLIED, each kept once: a start replays the journal from the
 * beginning and hands every one over again. */
#define MARK_KIND 5u
#define MARKS_MAX 32u
static struct {
	uint8_t signer[FZN_PUBKEY_LEN];
	char word[32];
} marks[MARKS_MAX];
static size_t n_marks, last_mark = (size_t)-1;

static char echo_name[33] = "echo";
static char setting_name[33] = "setting";
static char asks_name[33] = "asks";
static char outside_name[33] = "outsidelogin";

static const char *option(void *ctx, const char *name, const char *value)
{
	(void)ctx;
	if (strcmp(name, "--greeting") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(greeting)
		    || strcspn(value, " %,\n") != strlen(value))
			return "a greeting is one word";
		if (strcmp(value, "no") == 0)
			return "this daemon will not say no";
		memcpy(greeting, value, strlen(value) + 1u);
	}
	if (strcmp(name, "--shut-as") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(shut_name))
			return "--shut-as is a procedure's name";
		memcpy(shut_name, value, strlen(value) + 1u);
		return NULL;
	}
	if (strcmp(name, "--whose-as") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(whose_name))
			return "--whose-as is a procedure's name";
		memcpy(whose_name, value, strlen(value) + 1u);
		return NULL;
	}
	if (strcmp(name, "--visits-as") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(whovisits_name))
			return "a procedure's name is 1 to 32 of a-z and 0-9";
		memcpy(whovisits_name, value, strlen(value) + 1u);
		return NULL;
	}
	if (strcmp(name, "--echo-as") == 0) {
		size_t i, n = value ? strlen(value) : 0u;

		if (n == 0u || n >= sizeof(echo_name))
			return "a procedure's name is 1 to 32 of a-z and 0-9";
		for (i = 0; i < n; i++)
			if (!((value[i] >= 'a' && value[i] <= 'z') || (value[i] >= '0' && value[i] <= '9')))
				return "a procedure's name is 1 to 32 of a-z and 0-9";
		memcpy(echo_name, value, n + 1u);
	}
	if (strcmp(name, "--outside-as") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(outside_name))
			return "a procedure's name is a-z and 0-9, at most 32";
		memcpy(outside_name, value, strlen(value) + 1u);
		return NULL;
	}
	if (strcmp(name, "--setting-as") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(setting_name))
			return "a procedure's name is 1 to 32 of a-z and 0-9";
		memcpy(setting_name, value, strlen(value) + 1u);
	}
	if (strcmp(name, "--asks-as") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(asks_name))
			return "a procedure's name is 1 to 32 of a-z and 0-9";
		memcpy(asks_name, value, strlen(value) + 1u);
	}
	if (strcmp(name, "--poke") == 0) {
		if (!value || !*value || strlen(value) >= sizeof(poke_path))
			return "a poke is a FIFO's path";
		memcpy(poke_path, value, strlen(value) + 1u);
	}
	return NULL;
}

static size_t own_fds(void *ctx, int *out, size_t cap)
{
	(void)ctx;
	if (poke_fd < 0 && poke_path[0])
		poke_fd = open(poke_path, O_RDWR | O_NONBLOCK);
	if (poke_fd < 0 || cap < 1u)
		return 0;
	out[0] = poke_fd;
	return 1;
}

static void own_ready(void *ctx, int fd)
{
	char buf[256];
	ssize_t n, i;

	(void)ctx;
	if ((n = read(fd, buf, sizeof(buf))) <= 0)
		return;
	pokes += (unsigned long)n;
	/* ONLY WHAT `ready` MAY DO, sec 835: the bytes taken into memory, and
	 * a stop. */
	for (i = 0; i < n; i++) {
		char c = buf[i];

		if (poke_line_len) {
			if (c == '\n') {
				unsigned long at, now = mono_ms();

				poke_line[poke_line_len] = '\0';
				at = strtoul(poke_line + 1, NULL, 10);
				if (now > at && now - at > late_ms)
					late_ms = now - at;
				poke_line_len = 0;
			} else if (poke_line_len + 1u < sizeof(poke_line))
				poke_line[poke_line_len++] = c;
		} else if (c == 'D' || c == 'd') {
			/* A TICK WANTED IN 1.5 s, sec 1923: asked for by `D`, and by `d` only
			 * measured against, which is how late one comes with nothing said. */
			due_at = mono_ms() + 1500u;
			if (c == 'D')
				fzn_daemon_due(1500u);
		} else if (c == 'T')
			poke_line[poke_line_len++] = c;
		else if (c == 'L')
			want_inproc = 1;
		else if (c == 'R') {
			/* A READ FROM `ready`, sec 1925, in the middle of a wait or not. */
			static char got[4096];

			reads++;
			reads_answered += fzn_daemon_local("list alarm", got, sizeof(got)) != 0u && strncmp(got, "ok", 2u) == 0;
		} else if (c == 'H')
			want_here = 1;
		else if (c == 'B')
			want_burst = 1;
		else if (c == 'E')
			want_event = 1;
		else if (c == 'S')
			fzn_daemon_stop();
	}
}

static uint64_t now_ms(void)
{
	struct timespec t;

	(void)clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

static void own_tick(void *ctx, uint64_t now)
{
	(void)ctx;
	(void)now;
	ticks++;
	if (due_at && mono_ms() >= due_at) {
		const unsigned long by = mono_ms() - due_at;

		due_at = 0;
		dues++;
		if (by > due_late)
			due_late = by;
	}
	if (want_event) {
		/* SAID, so a follower's publish through the face (sec 1419) is
		 * told from the face's own: how many subscribers it reached. */
		want_event = 0;
		fprintf(stderr, "ext_daemon: published %zu\n", fzn_daemon_publish("ext-poke", NULL));
		fflush(stderr);
	}
	/* THE VALUE IN FORCE, read from the tick, sec 882: said, as `inproc` is. */
	if (want_here) {
		static const char *const KEYS[] = { "ext/plain", "ext/sealed", "ext/none" };
		size_t i;

		want_here = 0;
		for (i = 0; i < 3u; i++) {
			uint8_t value[256];
			size_t len = 0;
			int here = fzn_daemon_setting_here((const uint8_t *)KEYS[i], strlen(KEYS[i]), value,
			                                   sizeof(value), &len);

			fprintf(stderr, "ext_daemon: here %s %d %.*s\n", KEYS[i], here, (int)len,
			        (const char *)value);
		}
		fflush(stderr);
	}
	/* A HUNDRED ASKS IN ONE TICK, sec 1837, as a follower raising its alarms
	 * makes: how many were answered and how long the longest held it. */
	if (want_burst) {
		uint64_t longest = 0;
		unsigned i, answered = 0;

		want_burst = 0;
		for (i = 0; i < 100u; i++) {
			const uint64_t began = now_ms();

			answered += fzn_daemon_local("status", inproc, sizeof(inproc) - 1u) != 0u;
			if (now_ms() - began > longest)
				longest = now_ms() - began;
		}
		fprintf(stderr, "ext_daemon: burst %u answered, the longest %llu ms\n", answered,
		        (unsigned long long)longest);
		fflush(stderr);
	}
	if (want_inproc) {
		size_t n = fzn_daemon_local("status", inproc, sizeof(inproc) - 1u);

		want_inproc = 0;
		if (n)
			inproc[n] = '\0';
		else
			(void)snprintf(inproc, sizeof(inproc), "ok refused\n");
		/* SAID, for a follower, whose own verbs nobody can ask: its socket
		 * passes every request to the face (sec 838). */
		fprintf(stderr, "ext_daemon: inproc %s", inproc);
		fflush(stderr);
	}
}

static int is(const fzn_request_t *request, fzn_verb_t verb, const char *arg)
{
	return request->parsed == verb && request->arg && request->arg_len == strlen(arg)
	       && memcmp(request->arg, arg, request->arg_len) == 0;
}

/* THE LAST WORD HEARD, sec 1018, and how many. */
static unsigned long n_heard;
static uint8_t heard_from[FZN_PUBKEY_LEN];
static char heard_word[64];
/* HOW MUCH THE ESTATE LET THE LAST ONE HEARD, sec 1952: its level where it was let to
 * less than manage, -1 where nobody visiting said it. */
static int heard_level = -1;

static size_t local(void *ctx, fzn_origin_t origin, const fzn_request_t *request, char *reply,
                    size_t cap)
{
	int n = 0;

	(void)ctx;
	(void)origin;
	if (is(request, FZN_VERB_GET, "greeting"))
		n = snprintf(reply, cap, "ok %s\n", greeting);
	else if (request->parsed == FZN_VERB_ADD && request->arg && request->arg_len > 6u
	         && request->arg_len < 6u + 32u && memcmp(request->arg, "stamp ", 6u) == 0) {
		uint8_t object[2u + 32u];
		size_t w = request->arg_len - 6u;

		object[0] = FZN_SIGNED_VERSION;
		object[1] = (uint8_t)MARK_KIND;
		memcpy(object + 2, request->arg + 6, w);
		n = fzn_daemon_journal_append(object, 2u + w)
		    ? snprintf(reply, cap, "ok\n")
		    : snprintf(reply, cap, "error the stamp was not written\n");
	} else if (is(request, FZN_VERB_GET, "stamps"))
		n = n_marks ? snprintf(reply, cap, "ok %zu %s\n", n_marks, marks[last_mark].word)
		            : snprintf(reply, cap, "ok 0\n");
	else if (is(request, FZN_VERB_GET, "pokes"))
		n = snprintf(reply, cap, "ok %lu\n", pokes);
	else if (is(request, FZN_VERB_GET, "ticks"))
		n = snprintf(reply, cap, "ok %lu\n", ticks);
	else if (is(request, FZN_VERB_GET, "late"))
		n = snprintf(reply, cap, "ok %lu\n", late_ms);
	else if (is(request, FZN_VERB_GET, "reads"))
		n = snprintf(reply, cap, "ok %lu %lu\n", reads, reads_answered);
	else if (is(request, FZN_VERB_GET, "due")) {
		n = snprintf(reply, cap, "ok %lu %lu\n", dues, due_late);
		due_late = 0;
	} else if (is(request, FZN_VERB_GET, "inproc"))
		n = snprintf(reply, cap, "%s", inproc);
	else if (is(request, FZN_VERB_GET, "nested")) {
		char inner[64];

		n = snprintf(reply, cap, "ok %zu\n", fzn_daemon_local("status", inner, sizeof(inner)));
	} else if (is(request, FZN_VERB_GET, "own"))
		n = snprintf(reply, cap, "ok %s\n", own_word);
	else if (request->parsed == FZN_VERB_ADD && request->arg && request->arg_len > 6u + 64u + 1u
	         && memcmp(request->arg, "said ", 5u) == 0) {
		/* `add said HOST WORD`, sec 1018: said to another host, `ok said`,
		 * or `ok asked` while a session is being asked of it. */
		uint8_t host[FZN_PUBKEY_LEN];
		size_t k;
		int ok = 1;

		for (k = 0; k < FZN_PUBKEY_LEN; k++) {
			unsigned v;

			ok &= sscanf((const char *)request->arg + 5u + 2u * k, "%2x", &v) == 1;
			host[k] = (uint8_t)v;
		}
		n = !ok ? snprintf(reply, cap, "malformed add said HOST WORD\n")
		    : fzn_daemon_say(host, request->arg + 6u + 64u, request->arg_len - 6u - 64u)
		            ? snprintf(reply, cap, "ok said\n")
		            : snprintf(reply, cap, "ok asked\n");
	} else if (is(request, FZN_VERB_GET, "heard")) {
		char from[2u * FZN_PUBKEY_LEN + 1u];
		size_t k;

		for (k = 0; k < FZN_PUBKEY_LEN; k++)
			snprintf(from + 2u * k, 3u, "%02x", heard_from[k]);
		n = n_heard ? snprintf(reply, cap, "ok %lu %s %s\n", n_heard, from, heard_word)
		            : snprintf(reply, cap, "ok 0\n");
	} else if (is(request, FZN_VERB_GET, "heard-level"))
		n = snprintf(reply, cap, "ok %d\n", heard_level);
	else if (is(request, FZN_VERB_GET, "garbled"))
		n = snprintf(reply, cap, "garbled words\n");
	else if (request->parsed == FZN_VERB_STATUS || is(request, FZN_VERB_LIST, "contact"))
		n = snprintf(reply, cap, "ok the extension answered\n");
	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

/* WHO MAY, for `get hostup-user`: anybody but to turn off (sec 1944). */
static const char *hostup_may(void *ctx, fzn_hostup_user_kind_t kind, int other)
{
	(void)ctx;
	(void)other;
	return kind == FZN_HOSTUP_USER_OFF ? "turning off is this test's administrator's" : NULL;
}

/* `local`, with the caller's credentials: `get caller` answers its uid. */
static size_t local_from(void *ctx, fzn_origin_t origin, const fzn_peer_t *peer,
                         const fzn_request_t *request, char *reply, size_t cap)
{
	/* `get hostup-user LINE`, sec 1944: LINE as this machine's user who asked would type it. */
	if (request->parsed == FZN_VERB_GET && request->arg && request->arg_len > 12u
	    && memcmp(request->arg, "hostup-user ", 12u) == 0 && peer && cap > 1u) {
		size_t n = fzn_daemon_hostup_user((const char *)request->arg + 12u, request->arg_len - 12u, (uid_t)peer->uid,
		                                  hostup_may, NULL, reply, cap - 1u);

		reply[n++] = '\n';
		return n;
	}
	/* `set derived KEY VALUE`, sec 1944: `ok WRITTEN[ WHY]`. */
	if (request->parsed == FZN_VERB_SET && request->arg && request->arg_len > 8u && request->arg_len < 512u
	    && memcmp(request->arg, "derived ", 8u) == 0) {
		char key[256], *value;
		const char *why = NULL;
		int n, got;

		(void)snprintf(key, sizeof(key), "%.*s", (int)(request->arg_len - 8u), (const char *)request->arg + 8u);
		if (!(value = strchr(key, ' ')))
			return 0;
		*value++ = '\0';
		/* `-` FOR NONE: taken back. */
		got = fzn_daemon_setting_derived(key, strcmp(value, "-") ? value : "", &why);
		n = snprintf(reply, cap, "ok %d%s%s\n", got, why ? " " : "", why ? why : "");
		return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
	}
	if (is(request, FZN_VERB_GET, "caller")) {
		int n = peer ? snprintf(reply, cap, "ok %lu\n", (unsigned long)peer->uid)
		             : snprintf(reply, cap, "error no caller\n");

		return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
	}
	return local(ctx, origin, request, reply, cap);
}

static size_t echo(void *ctx, const uint8_t *caller, const fzn_peer_t *peer,
                   const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	const char *who = caller ? "remote " : "local ";
	size_t w = strlen(who);

	(void)ctx;
	(void)peer;
	if (w + args_len > cap)
		return 0;
	memcpy(answer, who, w);
	memcpy(answer + w, args, args_len);
	return w + args_len;
}

/* WHO ASKED, as the calling node claims it, sec 1824: `claimed NAME`, or
 * `claimed -` where it said none. */
static size_t whoasked(void *ctx, const uint8_t *caller, const fzn_peer_t *peer,
                       const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	const char *who = fzn_daemon_call_claimed_user();
	const int n = snprintf((char *)answer, cap, "claimed %s", who ? who : "-");

	(void)ctx;
	(void)caller;
	(void)peer;
	(void)args;
	(void)args_len;
	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

/* `fill N [s]`, sec 863: an answer of N bytes, `a` or with `s` spaces,
 * which escape to three -- to stand on FZN_DAEMON_CALL_ESCAPED_MAX's
 * edge. */
static size_t fill(void *ctx, const uint8_t *caller, const fzn_peer_t *peer,
                   const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	size_t n = 0, i = 0;

	(void)ctx;
	(void)caller;
	(void)peer;
	while (i < args_len && args[i] >= '0' && args[i] <= '9' && n < 100000u)
		n = n * 10u + (size_t)(args[i++] - '0');
	if (!n || n > cap)
		return 0;
	memset(answer, i + 2u == args_len && args[i + 1u] == 's' ? ' ' : 'a', n);
	return n;
}

/* `page TOTAL FROM`, sec 2082: a status of TOTAL bytes read a page at a time, as
 * netcfgd's `ask` pages one -- `TOTAL FROM COUNT`, a newline, and COUNT of its
 * bytes from FROM: as many as the caller reads whole where it reads bytes
 * (`fzn_daemon_call_room`), else as many as one escaped line holds. */
static size_t page(void *ctx, const uint8_t *caller, const fzn_peer_t *peer,
                   const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	const size_t room = fzn_daemon_call_room();
	char line[64];
	unsigned long total = 0, from = 0;
	size_t head, count, most;
	int n;

	(void)ctx;
	(void)caller;
	(void)peer;
	if (args_len >= sizeof(line))
		return 0;
	memcpy(line, args, args_len);
	line[args_len] = '\0';
	if (sscanf(line, "%lu %lu", &total, &from) != 2 || from > total || total > 1000000ul)
		return 0;
	/* THE HEAD WITH THE MOST COUNT IT COULD SAY, so the bytes after it fit. */
	n = snprintf((char *)answer, cap, "%lu %lu %lu\n", total, from, total - from);
	if (n <= 0 || (size_t)n >= cap)
		return 0;
	head = (size_t)n;
	most = room ? (room < cap ? room : cap) : FZN_DAEMON_CALL_ESCAPED_MAX - 3u * 4u;
	if (head + 2u * 3u >= most)
		return 0;
	/* ESCAPED, its spaces and newline cost three each: 'a' costs one. */
	count = most - head - (room ? 0u : 2u * 3u);
	if (count > total - from)
		count = total - from;
	n = snprintf((char *)answer, cap, "%lu %lu %lu\n", total, from, (unsigned long)count);
	if (n <= 0 || (size_t)n + count > cap)
		return 0;
	memset(answer + n, 'a', count);
	return (size_t)n + count;
}

/* `setting KEY`, sec 877: the value in force here, read from inside a
 * procedure -- `in VALUE`, `absent`, or `sealed` for one this host cannot
 * open. */
static size_t setting(void *ctx, const uint8_t *caller, const fzn_peer_t *peer,
                      const uint8_t *args, size_t args_len, uint8_t *answer, size_t cap)
{
	uint8_t value[256];
	size_t len = 0;
	int here;

	(void)ctx;
	(void)caller;
	(void)peer;
	here = fzn_daemon_setting_here(args, args_len, value, sizeof(value), &len);
	if (here < 0 && cap >= 6u) {
		memcpy(answer, "sealed", 6u);
		return 6u;
	}
	if (!here && cap >= 6u) {
		memcpy(answer, "absent", 6u);
		return 6u;
	}
	if (here <= 0 || len + 3u > cap)
		return 0;
	memcpy(answer, "in ", 3u);
	memcpy(answer + 3, value, len);
	return 3u + len;
}

/* `asks LINE`, sec 2325: what the node answers LINE, asked from inside a procedure; `nothing`
 * where it cannot be asked. */
static size_t asks(void *ctx, const uint8_t *caller, const fzn_peer_t *peer, const uint8_t *args, size_t args_len,
                   uint8_t *answer, size_t cap)
{
	char line[256];
	size_t n;

	(void)ctx;
	(void)caller;
	(void)peer;
	if (args_len >= sizeof(line) || cap < 8u)
		return 0;
	memcpy(line, args, args_len);
	line[args_len] = '\0';
	n = fzn_daemon_local(line, (char *)answer, cap);
	return n ? n - 1u : (size_t)snprintf((char *)answer, cap, "nothing");
}

/* SPEAKS FIRST, sec 935: `chime` says `ring` in the caller's session, then answers. */
static size_t chime(void *ctx, const uint8_t *caller, const fzn_peer_t *peer, const uint8_t *args,
                   size_t args_len, uint8_t *answer, size_t cap)
{
	(void)ctx;
	(void)peer;
	(void)args;
	(void)args_len;
	if (cap < 4u || !caller)
		return 0;
	memcpy(answer, fzn_daemon_say(caller, (const uint8_t *)"ring", 4u) ? "rung" : "mute", 4u);
	return 4u;
}

/* WHAT A HOST SAYS IN A SESSION, said back, sec 935 -- kept, and said back
 * unless it opens `noecho:`, so two of these hosts saying to each other do not
 * echo for ever (sec 1018). */
static void said_back(void *ctx, const uint8_t host[FZN_PUBKEY_LEN], const uint8_t *bytes,
                      size_t len)
{
	size_t k = len < sizeof(heard_word) - 1u ? len : sizeof(heard_word) - 1u;

	(void)ctx;
	n_heard++;
	memcpy(heard_from, host, FZN_PUBKEY_LEN);
	memcpy(heard_word, bytes, k);
	heard_word[k] = '\0';
	heard_level = fzn_daemon_visiting() ? fzn_daemon_visiting()->level : -1;
	if (len >= 7u && memcmp(bytes, "noecho:", 7u) == 0)
		return;
	(void)fzn_daemon_say(host, bytes, len);
}

/* AN OUTSIDE AUTHORITY, sec 1737 stage 3: `radius:corp/bob`, whose password
 * is hunter; `radius:corp/down` fails; nobody else is known. It also says
 * when asked of fuzznet's own logins, which it never must be. */
static size_t outside(void *ctx, const uint8_t *caller, const fzn_peer_t *peer, const uint8_t *args,
                      size_t args_len, uint8_t *answer, size_t cap)
{
	static const char BOB[] = "network password radius:corp/bob ";
	const char *said = "unknown";

	(void)ctx;
	(void)caller;
	(void)peer;
	if (args_len > sizeof(BOB) - 1u && !memcmp(args, BOB, sizeof(BOB) - 1u))
		said = args_len == sizeof(BOB) + 5u && !memcmp(args + sizeof(BOB) - 1u, "hunter", 6u)
		               ? "admit vlan=30 zone=corp"
		               : "refuse corp says no";
	else if (args_len > 33u && !memcmp(args, "network password radius:corp/down ", 34u))
		said = "garbled";
	else if (args_len > 23u && !memcmp(args, "network password login:", 23u))
		said = "admit asked-outside";
	if (strlen(said) > cap)
		return 0;
	memcpy(answer, said, strlen(said));
	return strlen(said);
}

/* WHO IS VISITING, sec 1840: `PRINCIPAL ATTRIBUTES ADMIN READ CHANGE`, or the
 * words of one nobody visiting called. */
static size_t whovisits(void *ctx, const uint8_t *caller, const fzn_peer_t *peer, const uint8_t *args, size_t args_len,
                        uint8_t *answer, size_t cap)
{
	const fzn_daemon_visiting_t *v = fzn_daemon_visiting();
	int n;

	(void)ctx;
	(void)args;
	(void)args_len;
	/* AND A MEMBER'S LEVEL, sec 1912, for a host of the estate let to less: a visitor's is said
	 * as it always was. */
	n = v && v->member ? snprintf((char *)answer, cap, "%s|%s|%s|%d%d%d|member %d%s", v->principal, v->audience, v->attributes,
	                              v->admin, v->may_read, v->may_change, v->level, caller || peer ? " and a caller" : "")
	    : v ? snprintf((char *)answer, cap, "%s|%s|%s|%d%d%d%s", v->principal, v->audience, v->attributes, v->admin,
	                   v->may_read, v->may_change, caller || peer ? " and a caller" : "")
	        : snprintf((char *)answer, cap, "nobody");
	return n > 0 && (size_t)n < cap ? (size_t)n : 0u;
}

/* WHETHER THE CALLER IS ITS MACHINE'S OWN, sec 1900, as a program judging it would ask. */
static size_t whose(void *ctx, const uint8_t *caller, const fzn_peer_t *peer, const uint8_t *args, size_t args_len,
                    uint8_t *answer, size_t cap)
{
	(void)ctx;
	(void)peer;
	(void)args;
	(void)args_len;
	return caller ? (size_t)snprintf((char *)answer, cap, "own%d", fzn_daemon_machine_own(caller)) : 0u;
}

static const fzn_daemon_procedure_t procedures[] = {
	{ whose_name, whose, NULL },
	{ whovisits_name, whovisits, NULL },
	{ outside_name, outside, "none" },
	{ echo_name, echo, NULL },
	{ "chime", chime, NULL },
	{ "whoasked", whoasked, NULL },
	{ "fill", fill, NULL },
	{ "page", page, NULL },
	{ setting_name, setting, NULL },
	{ asks_name, asks, NULL },
	/* SHUT UNTIL A HOST SAYS OTHERWISE, as a shell would be, sec 921. */
	{ shut_name, echo, "none" },
};

static size_t remote(void *ctx, const uint8_t sender[FZN_PUBKEY_LEN], int contact,
                     const uint8_t *request, size_t request_len, uint8_t *reply, size_t cap)
{
	(void)ctx;
	(void)sender;
	(void)contact;
	if (request_len < 2u || request[1] != 128u || request_len > cap)
		return 0;
	memcpy(reply, request, request_len);
	reply[1] = 129u;
	return request_len;
}

static int apply(void *ctx, uint32_t kind, const uint8_t *body, size_t len,
                 const uint8_t signer[FZN_PUBKEY_LEN])
{
	size_t i, w = len - 2u;

	(void)ctx;
	if (kind != MARK_KIND || len < 3u || w >= sizeof(marks[0].word))
		return 0;
	for (i = 0; i < n_marks; i++)
		if (memcmp(marks[i].signer, signer, FZN_PUBKEY_LEN) == 0
		    && strlen(marks[i].word) == w && memcmp(marks[i].word, body + 2, w) == 0) {
			last_mark = i;
			return 1;
		}
	if (n_marks == MARKS_MAX)
		return 0;
	memcpy(marks[n_marks].signer, signer, FZN_PUBKEY_LEN);
	memcpy(marks[n_marks].word, body + 2, w);
	marks[n_marks].word[w] = '\0';
	last_mark = n_marks++;
	return 1;
}

static const fzn_daemon_option_t options[] = {
	{ "--greeting", 1, "what `get greeting` answers" },
	{ "--quiet", 0, "taken, and nothing else" },
	{ "--poke", 1, "a FIFO to watch among its own descriptors" },
	{ "--echo-as", 1, "the name its echo procedure is called by" },
	{ "--outside-as", 1, "the name its outside authority is called by (sec 1737)" },
	{ "--setting-as", 1, "the name its setting procedure is called by" },
	{ "--asks-as", 1, "the name its asks procedure is called by (sec 2325)" },
	{ "--whose-as", 1, "the name its whose procedure is called by (sec 1900)" },
	{ "--shut-as", 1, "the name its shut procedure is called by (sec 1899)" },
	{ "--visits-as", 1, "the name its whovisits procedure is called by (sec 1840)" },
};

/* ITS SETTINGS, sec 686: one of its own, and -- with FZN_EXT_CLASH set in
 * the environment -- one that claims fuzznet's, which must end the start. */
static const fzn_schema_entry_t settings[] = {
	{ "ext/greeting", FZN_SCHEMA_TEXT, FZN_SCHEMA_HOST, 1u, 16u, "hello", "", 0u,
	  "a greeting the extension may read", NULL, 0u },
};
static const fzn_schema_entry_t clashing[] = {
	{ "location/enabled", FZN_SCHEMA_FLAG, FZN_SCHEMA_HOST, 0u, 0u, "off", "", 0u,
	  "fuzznet's, claimed", NULL, 0u },
};

/* SOMEBODY ANSWERS AT `path`: a socket a live process listens on, which a
 * stopped one cannot be. 1, or 0 for none or a stale path. */
static int answered_at(const char *path)
{
	struct sockaddr_un a;
	int fd, ok;

	if (strlen(path) >= sizeof(a.sun_path) || (fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0)
		return 0;
	memset(&a, 0, sizeof(a));
	a.sun_family = AF_UNIX;
	memcpy(a.sun_path, path, strlen(path) + 1u);
	ok = connect(fd, (const struct sockaddr *)&a, sizeof(a)) == 0;
	(void)close(fd);
	return ok;
}

int main(int argc, char **argv)
{
	/* FIRST, before anything is opened, as a daemon with an extension
	 * should (sec 862). */
	fzn_daemon_refuse_huge_pages(argv);
	static fzn_daemon_ext_t ext = {
		NULL, options, sizeof(options) / sizeof(options[0]), option, local, remote, apply,
		settings, sizeof(settings) / sizeof(settings[0]), own_fds, own_ready, own_tick,
		NULL, local_from, procedures, sizeof(procedures) / sizeof(procedures[0]), NULL, NULL,
		0u, 0u, said_back,
	};

	static char *given[64];
	int i, n = 0;

	/* VISITORS TAKEN, sec 1840, in `whovisits` alone; and at 2 in its own verbs
	 * too. Unset, in nothing, as a program from before visits. */
	if (getenv("FZN_EXT_VISITORS")) {
		/* AND WHAT IS SAID, sec 1952, judged by its level in said_back. */
		static const char *const names[] = { whovisits_name, "said", NULL };

		fzn_daemon_welcome_visitors(names, strcmp(getenv("FZN_EXT_VISITORS"), "2") == 0);
	}
	if (getenv("FZN_EXT_CLASH"))
		ext.settings = clashing;
	/* ITS OWN OPTION TAKEN OUT, as netcfgd takes its own before calling
	 * the node, and the whole argv kept for a restart, sec 835. */
	if (argc >= (int)(sizeof(given) / sizeof(given[0])))
		return 2;
	for (i = 0; i < argc; i++) {
		if (strncmp(argv[i], "--own-word=", 11u) == 0) {
			if (strlen(argv[i] + 11) >= sizeof(own_word))
				return 2;
			memcpy(own_word, argv[i] + 11, strlen(argv[i] + 11) + 1u);
			continue;
		}
		given[n++] = argv[i];
	}
	given[n] = NULL;
	ext.restart_argv = argv;
	n = fzn_daemon_main(n, given, &ext);
	/* RETURNED FROM A STOP, sec 835: the socket gone already, before this
	 * program's own shutdown work and its exit -- and, where this process
	 * was the face, the face file and the claim too: the atexit that
	 * removes the face at an exit is not what a follower can wait for. A
	 * face file naming another socket is another process's, this one
	 * having followed it (sec 838). 3 when anything of its own is left. */
	{
		const char *dir = NULL, *sock = NULL;
		char path[300], named[300];
		int theirs = 0;

		for (i = 0; i < argc; i++) {
			if (strncmp(argv[i], "--fuzznet-dir=", 14u) == 0)
				dir = argv[i] + 14;
			if (strncmp(argv[i], "--socket=", 9u) == 0)
				sock = argv[i] + 9;
		}
		/* A SOCKET STILL ANSWERED is the face's, this process having
		 * followed on the face's own path (sec 841); one left that nobody
		 * answers is this process's own. */
		if (sock && access(sock, F_OK) == 0 && !answered_at(sock)) {
			fprintf(stderr, "ext_daemon: returned with %s left\n", sock);
			return 3;
		}
		if (dir && (size_t)snprintf(path, sizeof(path), "%s/face", dir) < sizeof(path)) {
			FILE *f = fopen(path, "r");

			if (f) {
				size_t got = fread(named, 1u, sizeof(named) - 1u, f);

				(void)fclose(f);
				named[got] = '\0';
				if (got && named[got - 1u] == '\n')
					named[got - 1u] = '\0';
				if (!sock || (strcmp(named, sock) == 0 && !answered_at(named))) {
					fprintf(stderr, "ext_daemon: returned with %s left\n", path);
					return 3;
				}
				theirs = 1;
			}
		}
		/* AND THE CLAIM FREE, unless another process is the face: a lock of
		 * this process's own, on another open of the file, is refused while
		 * the node still holds it. */
		if (dir && !theirs
		    && (size_t)snprintf(path, sizeof(path), "%s/claim", dir) < sizeof(path)) {
			int cfd = open(path, O_RDWR);

			if (cfd >= 0 && flock(cfd, LOCK_EX | LOCK_NB) != 0) {
				fprintf(stderr, "ext_daemon: returned with the claim held\n");
				return 3;
			}
			if (cfd >= 0)
				(void)close(cfd);
		}
	}
	return n;
}
