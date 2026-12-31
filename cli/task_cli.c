/* See task_cli.h. */
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include "task_cli.h"

#include "../local/rpc_encoding.h"
#include "../local/rpc_err.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

#define WORDS_MAX 4096u /* what a task's text holds */
#define STOPS_MS 10000u /* a command told to stop is killed after so long */
#define SPARE_MS 5000u  /* and is dead, all of it, so long before anybody else may begin */

typedef const char *(*called_t)(const char *key, char *out, size_t cap);

struct showing {
	called_t called;
	size_t n;
	uint64_t now_ms;
	int all; /* what is so of each host, and not who may do it */
	const char *only; /* this task alone, or this fact, or NULL */
	int stands;       /* a task: how it does */
};

/* A LENGTH OF TIME in the two units that say it: `1h 30m`. */
static const char *length_words(uint64_t ms, char out[48])
{
	const uint64_t s = ms / 1000u;

	if (s < 60u)
		(void)snprintf(out, 48u, "%" PRIu64 " s", s);
	else if (s < 3600u)
		(void)snprintf(out, 48u, "%" PRIu64 " min", s / 60u);
	else if (s < 86400u)
		(void)snprintf(out, 48u, "%" PRIu64 " h%s", s / 3600u, s % 3600u >= 60u ? " and some" : "");
	else
		(void)snprintf(out, 48u, "%" PRIu64 " day(s)", s / 86400u);
	return out;
}

static const char *time_words(uint64_t ms, char out[32])
{
	const time_t t = (time_t)(ms / 1000u);
	struct tm tm;

	if (!localtime_r(&t, &tm) || !strftime(out, 32u, "%Y-%m-%d %H:%M:%S", &tm))
		(void)snprintf(out, 32u, "%" PRIu64, ms / 1000u);
	return out;
}

/* WHAT ANOTHER HOST WROTE, made harmless to a terminal. */
static void safe_text(const char *label, const char *text)
{
	const size_t room = 4u * strlen(text) + 1u;
	char *const out = malloc(room);

	if (out)
		printf("%s%s\n", label, fzn_rpc_tty_escape(text, strlen(text), out, room));
	free(out);
}

/* THE TASK IT COMES AFTER, by its own words, and 0 where it says none. */
static int comes_after(const char *text, char out[80])
{
	const char *w = strstr(text, "after=");

	while (w && w != text && w[-1] != ' ')
		w = strstr(w + 1, "after=");
	if (!w)
		return 0;
	(void)snprintf(out, 80u, "%.*s", (int)strspn(w + 6, "abcdefghijklmnopqrstuvwxyz0123456789._-"), w + 6);
	return out[0] != '\0';
}

/* FOR A PROGRAM TO READ, sec 2242: a word, then `name=value` each, and nothing another host wrote
 * among them. Times in seconds since 1970, 0 for none, as `date +%s` and `test` have them. */
static const char *const STATE_WORDS[] = { "?", "waiting", "open", "claimed", "working", "done", "wrong", "late" };

static void state_said(void *ctx, const fzn_rpc_task_t *t)
{
	struct showing *const s = ctx;
	const size_t at = (size_t)t->state < sizeof(STATE_WORDS) / sizeof(*STATE_WORDS) ? (size_t)t->state : 0u;

	if (strcmp(t->name, s->only) != 0)
		return;
	s->n++;
	s->stands = (int)t->state;
	printf("%s host=%s since=%" PRIu64 " next=%" PRIu64 " run=%" PRIu64 " turn=%" PRIu64 " able=%u tried=%u\n", STATE_WORDS[at],
	       t->by[0] ? t->by : "-", t->since_ms / 1000u, t->next_ms / 1000u, t->run, t->turn, t->able, t->tried);
}

/* ONE FACT of a host, each source's of that name: `HOST VALUE`, the value as whoever set it did. */
static void fact_said(void *ctx, const fzn_rpc_task_place_t *p)
{
	struct showing *const s = ctx;
	const size_t len = strlen(s->only);
	const char *w = p->facts;

	while (*w) {
		const size_t n = strcspn(w, " ");

		if (n > len && w[len] == '=' && !memcmp(w, s->only, len)) {
			char value[1100], safe[4u * sizeof(value)];

			(void)snprintf(value, sizeof(value), "%.*s", (int)(n - len - 1u), w + len + 1u);
			printf("%s %s\n", p->host, fzn_rpc_tty_escape(value, strlen(value), safe, sizeof(safe)));
			s->n++;
		}
		w += n;
		w += strspn(w, " ");
	}
}

static void task_shown(void *ctx, const fzn_rpc_task_t *t)
{
	struct showing *const s = ctx;
	char at[32], next[32], who[256], other[80];
	const int follows = comes_after(t->text, other);
	const char *const by = t->by[0] ? s->called(t->by, who, sizeof(who)) : "";

	if (s->only && strcmp(t->name, s->only) != 0)
		return;
	s->n++;
	printf("%s: ", t->name);
	switch (t->state) {
	case FZN_RPC_TASK_WAITING:
		if (follows && !t->since_ms)
			printf("to be done once %s has been", other);
		else
			printf("to be done from %s", time_words(t->since_ms, at));
		break;
	case FZN_RPC_TASK_OPEN:
		printf("to be done since %s, by one of %u host(s), %u of them tried", time_words(t->since_ms, at), t->able, t->tried);
		break;
	case FZN_RPC_TASK_CLAIMED:
		printf("%s would do it, and asks the others first", by);
		break;
	case FZN_RPC_TASK_WORKING:
		printf("%s is at it since %s", by, time_words(t->since_ms, at));
		break;
	case FZN_RPC_TASK_DONE:
		printf("done by %s, %s", by, time_words(t->since_ms, at));
		break;
	case FZN_RPC_TASK_WRONG:
		printf("%s found it cannot be done anywhere, and it is tried no more", by);
		break;
	case FZN_RPC_TASK_LATE:
		printf("nobody began it in time");
		break;
	}
	if (t->next_ms)
		printf(", again at %s", time_words(t->next_ms, next));
	else if (follows && t->since_ms && t->state != FZN_RPC_TASK_OPEN && t->state != FZN_RPC_TASK_CLAIMED)
		printf(", again once %s has been again", other);
	printf("\n");
	if (t->undone[0])
		safe_text("    not done: ", t->undone);
	if (t->said[0])
		safe_text("    said: ", t->said);
	safe_text("    ", t->text);
}

static void place_shown(void *ctx, const fzn_rpc_task_place_t *p)
{
	struct showing *const s = ctx;
	char who[256], after[48], at[32];

	/* WHEN, before who: a time typed as `from=02:00` is read back as the day it is. */
	if (!s->n++ && !s->all && !p->since_ms)
		printf("to be done once the task it comes after has been\n");
	else if (s->n == 1u && !s->all && p->since_ms > s->now_ms + 2000u) /* what is due now is so a moment later */
		printf("to be done from %s\n", time_words(p->since_ms, at));
	s->called(p->host, who, sizeof(who));
	if (s->all) {
		printf("%s%s\n", who, p->there ? "" : " (not heard for an hour: taken as off)");
	} else if (!p->place) {
		/* WHY holds what that host says of itself. */
		printf(" no  %s", who);
		safe_text(": ", p->why);
	} else if (p->spent) {
		printf("%2u.  %s: had its turn, and is passed over\n", p->place, who);
	} else {
		printf("%2u.  %s: %s%s%s\n", p->place, who, p->after_ms ? "after " : "at once",
		       p->after_ms ? length_words(p->after_ms, after) : "", p->there ? "" : ", but it is off now");
	}
	safe_text("       ", p->facts);
}

/* THE WORDS AS THE TASK HOLDS THEM: a `with=` is what was typed, spaces and all, so the program
 * that does the work gets it whole; the rest are the task's own words, given as they are. */
static int joined(char **words, char out[WORDS_MAX + 1u])
{
	size_t at = 0;

	out[0] = '\0';
	for (; words && *words; words++) {
		const int with = !strncmp(*words, "with=", 5u);
		const char *p;

		if (at && at < WORDS_MAX)
			out[at++] = ' ';
		for (p = *words; *p; p++) {
			const unsigned char ch = (unsigned char)*p;

			if (at + 3u > WORDS_MAX)
				return 0;
			if (with && (ch <= ' ' || ch == '%' || ch == 0x7fu))
				at += (size_t)sprintf(out + at, "%%%02x", ch);
			else
				out[at++] = (char)ch;
		}
	}
	out[at] = '\0';
	return 1;
}

static int failed(const fzn_rpc_t *c, const char *why)
{
	if (why && *why) {
		/* ONE TO A LINE: a task that says nothing of what is asked lacks nine. */
		const char *p = why;

		while (*p) {
			const char *const end = strstr(p, "; ");

			fprintf(stderr, "%.*s\n", end ? (int)(end - p) : (int)strlen(p), p);
			p = end ? end + 2 : p + strlen(p);
		}
	} else {
		fprintf(stderr, "%s\n", c->error);
	}
	return 1;
}

#ifndef _WIN32

static volatile sig_atomic_t stopped;
static void on_stop(int sig)
{
	stopped = sig;
}

/* TIME ASLEEP COUNTS, where the system tells it: the other hosts did not sleep. */
#ifdef CLOCK_BOOTTIME
#define CLOCK_OF_TURNS CLOCK_BOOTTIME
#else
#define CLOCK_OF_TURNS CLOCK_MONOTONIC
#endif

static uint64_t mono(void)
{
	struct timespec t;

	(void)clock_gettime(CLOCK_OF_TURNS, &t);
	return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

/* THE COMMAND'S WORDS, and after them each `with=` of the task: one argument each, read by no
 * shell. */
static char **command_with(char **command, char *text)
{
	size_t n = 0, k = 0, i;
	char **argv, *w;

	while (command[n])
		n++;
	for (w = text; (w = strstr(w, "with=")); w++)
		k++;
	if (!(argv = calloc(n + k + 1u, sizeof(*argv))))
		return NULL;
	for (i = 0; i < n; i++)
		argv[i] = command[i];
	for (w = strtok(text, " "); w; w = strtok(NULL, " ")) {
		char *in = w + 5, *out = in;

		if (strncmp(w, "with=", 5u) != 0)
			continue;
		argv[i++] = in;
		for (; *in; out++) {
			unsigned byte;

			if (*in == '%' && sscanf(in + 1, "%2x", &byte) == 1) {
				*out = (char)byte;
				in += 3;
			} else {
				*out = *in++;
			}
		}
		*out = '\0';
	}
	return argv;
}

/* WHAT IT PRINTS goes on to where this does, its last line kept: that is what is said of it. */
struct last_line {
	char line[257], building[257];
	size_t len;
};

static int output_read(int fd, struct last_line *l)
{
	char buf[4096];
	const ssize_t n = read(fd, buf, sizeof(buf));
	ssize_t i;

	if (n <= 0)
		return n < 0 && (errno == EAGAIN || errno == EINTR);
	(void)fwrite(buf, 1u, (size_t)n, stdout);
	(void)fflush(stdout);
	for (i = 0; i < n; i++) {
		if (buf[i] == '\n') {
			if (l->len)
				(void)snprintf(l->line, sizeof(l->line), "%s", l->building);
			l->len = 0;
		} else if (l->len < sizeof(l->building) - 1u) {
			l->building[l->len++] = (char)((unsigned char)buf[i] < ' ' ? ' ' : buf[i]);
			l->building[l->len] = '\0';
		}
	}
	return 1;
}

/* THE KEEPER, a process of its own that does nothing but wait: where this program is gone without a
 * word, killed or crashed, it kills the command and all that one started, as nobody else would while
 * the next host is at it. The end of the pipe that this program holds says that it is gone. Told to
 * stop with it, by a terminal or whoever runs it, it stays: what it is for is what comes after. */
static pid_t keeper_begun(pid_t command, int *held)
{
	int fds[2];
	pid_t pid;

	*held = -1;
	if (pipe(fds) != 0)
		return -1;
	(void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
	if ((pid = fork()) == 0) {
		const int none = open("/dev/null", O_RDWR);
		char byte;
		ssize_t n;

		(void)setsid();
		(void)signal(SIGTERM, SIG_IGN);
		(void)signal(SIGINT, SIG_IGN);
		(void)signal(SIGHUP, SIG_IGN);
		/* NOTHING ELSE IS HELD OPEN, or who reads what this program prints waits for the keeper. */
		(void)dup2(fds[0], 3);
		for (int fd = 0; fd < 3; fd++)
			(void)dup2(none, fd);
		for (long fd = 4, most = sysconf(_SC_OPEN_MAX); fd < (most > 0 && most < 4096 ? most : 4096); fd++)
			(void)close((int)fd);
		while ((n = read(3, &byte, 1u)) < 0 && errno == EINTR)
			;
		if (n != 1)
			(void)kill(-command, SIGKILL);
		_exit(0);
	}
	(void)close(fds[0]);
	if (pid < 0)
		(void)close(fds[1]);
	else
		*held = fds[1];
	return pid;
}

static void keeper_ended(pid_t keeper, int held)
{
	if (keeper <= 0)
		return;
	/* TOLD, it ends; and one that was killed itself is no reason to end with it. */
	{
		struct sigaction none, had;

		memset(&none, 0, sizeof(none));
		none.sa_handler = SIG_IGN;
		(void)sigaction(SIGPIPE, &none, &had);
		if (write(held, "", 1u) != 1)
			fprintf(stderr, "what would have stopped the command, had this program been killed, was gone\n");
		(void)sigaction(SIGPIPE, &had, NULL);
	}
	(void)close(held);
	while (waitpid(keeper, NULL, 0) < 0 && errno == EINTR)
		;
}

/* WHETHER ASKING AGAIN CAN HELP: a node that is slow, down or not ready yet will answer another
 * time; one that does not let this program, or does not know the question, will not. */
static int to_ask_again(int rc)
{
	return rc != FZN_RPC_OK && rc != FZN_RPC_ERR_NOT_AUTHORIZED && rc != FZN_RPC_ERR_MALFORMED
	       && rc != FZN_RPC_ERR_UNSUPPORTED_VERSION && rc != FZN_RPC_ERR_UNKNOWN_MSG_TYPE;
}

/* TOLD UNTIL IT IS HEARD, or the work is done again elsewhere: `for_ms`, and ten seconds where this
 * program is to stop, as whoever stops it waits no longer. */
static int end_told(fzn_rpc_t *c, const fzn_rpc_task_turn_t *t, fzn_rpc_task_how_t how, const char *text, uint64_t for_ms, int *over)
{
	const uint64_t since = mono();
	int rc;

	while (to_ask_again(rc = fzn_rpc_task_ended(c, t, how, 0, text, over)) && !*over && mono() - since < (stopped ? 10000u : for_ms))
		(void)poll(NULL, 0, 2000);
	return rc;
}

/* ONE TURN: the command run, said alive while it goes, stopped with all it started where the turn
 * is over, and how it ended told. */
static void turn_run(fzn_rpc_t *c, const char *operation, char **command, fzn_rpc_task_turn_t *t)
{
	const uint64_t each = t->alive_ms / 3u < 30000u ? t->alive_ms / 3u : 30000u;
	/* WHERE TWO AT ONCE WOULD HARM it is dead before its time is over, since the next host begins
	 * then; else the node says that it is over, and it stops. */
	const uint64_t room = STOPS_MS + SPARE_MS, begun = mono();
	const int harmful = !strncmp(t->text, "twice=harmful", 13u) || strstr(t->text, " twice=harmful");
	const uint64_t longest = !harmful ? UINT64_MAX : t->left_ms > room ? t->left_ms - room : 0u;
	char **const argv = command_with(command, t->text);
	struct last_line said;
	uint64_t heard = begun, next = heard + each, killed = 0;
	const pid_t self = getpid();
	int fds[2], status = 0, over = 0, open_yet = 1, to_stop = 0, held = -1, rc;
	const char *why = NULL;
	fzn_rpc_task_how_t how;
	pid_t pid = -1, keeper = -1;

	memset(&said, 0, sizeof(said));
	if (argv && pipe(fds) == 0) {
		(void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
		(void)fflush(stdout);
		if ((pid = fork()) == 0) {
			char run[24], turn[24];

			(void)setpgid(0, 0);
#ifdef __linux__
			/* NOT LEFT AT IT where this program is killed: nobody would stop it as the turn ends. */
			(void)prctl(PR_SET_PDEATHSIG, SIGKILL);
			if (getppid() != self)
				_exit(1);
#else
			(void)self;
#endif
			(void)signal(SIGTERM, SIG_DFL);
			(void)signal(SIGINT, SIG_DFL);
			(void)dup2(fds[1], 1);
			(void)close(fds[1]);
			/* NOT WHAT IS TYPED HERE, nor a wait for it: nobody sits at a task. */
			if ((fds[1] = open("/dev/null", O_RDONLY)) > 0) {
				(void)dup2(fds[1], 0);
				(void)close(fds[1]);
			}
			(void)snprintf(run, sizeof(run), "%" PRIu64, t->run);
			(void)snprintf(turn, sizeof(turn), "%" PRIu64, t->turn);
			(void)setenv("FZN_TASK", t->name, 1);
			(void)setenv("FZN_TASK_RUN", run, 1);
			(void)setenv("FZN_TASK_TURN", turn, 1);
			execvp(argv[0], argv);
			fprintf(stderr, "%s: %s\n", argv[0], strerror(errno));
			_exit(127);
		}
		(void)close(fds[1]);
		if (pid < 0)
			(void)close(fds[0]);
		else
			(void)setpgid(pid, pid);
	}
	if (pid < 0) {
		free(argv);
		(void)end_told(c, t, FZN_RPC_TASK_ENDED_FAILED, "the command could not be started", t->alive_ms, &over);
		return;
	}
	if ((keeper = keeper_begun(pid, &held)) < 0)
		fprintf(stderr, "%s: nothing would stop all of it, were this program killed: %s\n", t->name, strerror(errno));
	(void)fcntl(fds[0], F_SETFL, O_NONBLOCK);
	fprintf(stderr, "%s, run %" PRIu64 " turn %" PRIu64 ": begun\n", t->name, t->run, t->turn);
	for (;;) {
		struct pollfd p = { fds[0], POLLIN, 0 };
		const pid_t done = waitpid(pid, &status, WNOHANG);
		uint64_t now;

		if (done == pid || (done < 0 && errno == ECHILD))
			break;
		(void)poll(open_yet ? &p : NULL, open_yet ? 1u : 0u, 500);
		if (open_yet && p.revents)
			open_yet = output_read(fds[0], &said);
		now = mono();
		if (now >= next && !why) {
			rc = fzn_rpc_task_alive(c, t, &over);
			if (rc == FZN_RPC_OK && !over)
				heard = now;
			else if (over)
				why = "its turn is over";
			next = now + each;
		}
		/* A NODE THAT DOES NOT ANSWER leaves the others hearing nothing of this turn, and one of
		 * them has it once `alive` is over: this one stops before that. */
		if (!why && now - heard >= t->alive_ms - t->alive_ms / 8u)
			why = "the node here has not answered for as long as this turn may be silent";
		if (!why && now - begun >= longest)
			why = "it took longer than it may";
		if (!why && stopped) {
			why = "this program was told to stop";
			to_stop = 1;
		}
		if (why && !killed) {
			fprintf(stderr, "%s: stopped: %s\n", t->name, why);
			(void)kill(-pid, SIGTERM);
			killed = now ? now : 1u;
		}
		/* NO TIME TO STOP WELL where another host may be at it by now, as after this one slept. */
		if (killed && (now - killed > STOPS_MS || now - heard >= t->alive_ms || (harmful && now - begun >= t->left_ms))) {
			(void)kill(-pid, SIGKILL);
		}
	}
	/* ALL IT STARTED too, where it was stopped; and what is left in the pipe. */
	if (killed)
		(void)kill(-pid, SIGKILL);
	keeper_ended(keeper, held);
	while (open_yet) {
		struct pollfd p = { fds[0], POLLIN, 0 };

		if (poll(&p, 1u, 200) <= 0)
			break;
		open_yet = output_read(fds[0], &said);
	}
	(void)close(fds[0]);
	free(argv);
	/* THAT IT HAS STOPPED, so that nobody need wait for as long as it might have gone on. */
	if (over) {
		over = 0;
		(void)end_told(c, t, FZN_RPC_TASK_ENDED_FAILED, "stopped", t->alive_ms, &over);
		return;
	}
	{
		const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
		char ended[300];

		/* STOPPED WITH THIS PROGRAM it did not fail: a machine that is switched off, or a service
		 * begun anew. */
		how = to_stop          ? FZN_RPC_TASK_ENDED_LATER
		      : why || code < 0 ? FZN_RPC_TASK_ENDED_FAILED
		      : !code          ? FZN_RPC_TASK_ENDED_DONE
		      : code == 75     ? FZN_RPC_TASK_ENDED_LATER
		      : code == 64 || code == 65 ? FZN_RPC_TASK_ENDED_WRONG
		                       : FZN_RPC_TASK_ENDED_FAILED;
		if (why)
			(void)snprintf(ended, sizeof(ended), "%s", why);
		else if (said.len || said.line[0])
			(void)snprintf(ended, sizeof(ended), "%s", said.len ? said.building : said.line);
		else if (code < 0)
			(void)snprintf(ended, sizeof(ended), "%s ended by signal %d", operation, WTERMSIG(status));
		else
			(void)snprintf(ended, sizeof(ended), code ? "%s exited with %d" : "%s", operation, code);
		rc = end_told(c, t, how, ended, t->alive_ms, &over);
		fprintf(stderr, "%s: %s: %s\n", t->name,
		        over ? "ended, but its turn was over"
		        : how == FZN_RPC_TASK_ENDED_DONE ? "done"
		        : how == FZN_RPC_TASK_ENDED_LATER ? "to be tried later"
		        : how == FZN_RPC_TASK_ENDED_WRONG ? "it can be done nowhere"
		                                          : "it could not be done here",
		        rc == FZN_RPC_OK ? ended : c->error);
	}
}

/* THIS HOST DOES `operation`, by running the command for each turn it is given, until it is told
 * to stop. */
static int offered(fzn_rpc_t *c, const char *operation, char **command)
{
	fzn_rpc_task_turn_t *const t = malloc(sizeof(*t));
	struct sigaction sa;
	int found = 0, silent = 0, rc;

	if (!t)
		return 1;
	stopped = 0;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_stop;
	(void)sigaction(SIGINT, &sa, NULL);
	(void)sigaction(SIGTERM, &sa, NULL);
	while (!stopped) {
		rc = fzn_rpc_task_take(c, operation, 1u, t, &found);
		if (rc != FZN_RPC_OK && !to_ask_again(rc)) {
			free(t);
			return failed(c, NULL);
		}
		/* A NODE THAT IS DOWN is waited for, and said once. */
		if (rc != FZN_RPC_OK && !silent)
			fprintf(stderr, "%s: asked again until it answers\n", c->error);
		silent = rc != FZN_RPC_OK;
		if (rc == FZN_RPC_OK && found)
			turn_run(c, operation, command, t);
		else if (!stopped)
			(void)poll(NULL, 0, 5000);
	}
	(void)fzn_rpc_task_take(c, operation, 0u, t, &found);
	free(t);
	return 0;
}
#endif

int fzn_cli_task(fzn_rpc_t *c, const char *cmd, const char *name, char **words, called_t called)
{
	struct showing s = { called, 0, (uint64_t)time(NULL) * 1000u, 0, name, 0 };
	char text[WORDS_MAX + 1u], why[1025] = "";
	int rc, under_way = 0;

	if (!strcmp(cmd, "task-list")) {
		if (fzn_rpc_task_list(c, task_shown, &s) != FZN_RPC_OK)
			return failed(c, NULL);
		if (!s.n && name)
			return failed(c, "no such task");
		if (!s.n)
			printf("(none)\n");
		return 0;
	}
	if (!strcmp(cmd, "fact-list")) {
		s.all = 1;
		if (fzn_rpc_task_plan(c, "fact-list",
		                      "do=fact-list needs=nothing best=any wake=no until=never next=1m alive=3m longest=1h twice=harmless",
		                      why, sizeof(why), name ? fact_said : place_shown, &s)
		    != FZN_RPC_OK)
			return failed(c, why);
		return name && !s.n ? failed(c, "no host says that of itself") : 0;
	}
	if (!name) {
		fprintf(stderr, "%s requires --name N\n", cmd);
		return 2;
	}
	if (!joined(words, text)) {
		fprintf(stderr, "a task holds %u bytes of words at most\n", WORDS_MAX);
		return 2;
	}
	if (!strcmp(cmd, "task-state")) {
		if (fzn_rpc_task_list(c, state_said, &s) != FZN_RPC_OK)
			return failed(c, NULL);
		if (!s.n)
			return failed(c, "no such task");
		/* 0 DONE, 3 NOT YET, 4 not unless somebody says so again. */
		return s.stands == FZN_RPC_TASK_DONE ? 0 : s.stands == FZN_RPC_TASK_WRONG || s.stands == FZN_RPC_TASK_LATE ? 4 : 3;
	}
	if (!strcmp(cmd, "task-add")) {
		rc = fzn_rpc_task_add(c, name, text, why, sizeof(why));
	} else if (!strcmp(cmd, "task-plan")) {
		rc = fzn_rpc_task_plan(c, name, text, why, sizeof(why), place_shown, &s);
		if (rc != FZN_RPC_OK)
			return failed(c, why);
		return 0;
	} else if (!strcmp(cmd, "task-again")) {
		/* `-- unless=under-way`, for what asks each hour whatever became of the hour before. */
		if (text[0] && strcmp(text, "unless=under-way") != 0) {
			fprintf(stderr, "task-again takes unless=under-way after --, and nothing else\n");
			return 2;
		}
		rc = text[0] ? fzn_rpc_task_again_unless(c, name, &under_way) : fzn_rpc_task_again(c, name);
	} else if (!strcmp(cmd, "task-drop")) {
		rc = fzn_rpc_task_drop(c, name);
	} else if (!strcmp(cmd, "fact-set")) {
		rc = fzn_rpc_fact_set(c, name, text, why, sizeof(why));
#ifndef _WIN32
	} else if (!strcmp(cmd, "task-run")) {
		if (!words || !*words) {
			fprintf(stderr, "task-run requires --name OPERATION -- COMMAND [ARG...]\n");
			return 2;
		}
		return offered(c, name, words);
#endif
	} else {
		return -1;
	}
	if (rc != FZN_RPC_OK)
		return failed(c, why);
	printf(under_way ? "under way already\n" : "ok\n");
	return 0;
}
