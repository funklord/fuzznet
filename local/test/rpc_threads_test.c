/* TWO THREADS, EACH CALLING ITS OWN NODE AT ONCE, sec 2090.
 *
 * The typed client is safe for calls from several threads on separate
 * handles: every room a call writes is the thread's own. Before, the binary
 * answer was read into one static buffer and the binary call's request built
 * in static room, so two threads asking at once were given each other's
 * answers -- fuzzypickles measured 42 of 4000 status calls answered OK with
 * the other node's key, and 19 failed.
 *
 *   rpc_threads_test                       two scripted nodes, in process
 *   rpc_threads_test SOCKET-A SOCKET-B N   two running nodes, N calls each
 *
 * In process, each handle is answered by a node of its own, which waits a
 * little after reading the request and after writing the answer, so that a
 * room the two threads share is overwritten between the writing and the
 * reading in most rounds rather than in a few. Each thread asks its node's
 * status (the binary answer's buffer) and calls a procedure with arguments
 * of its own, which the node gives back (the binary call's request room):
 * any status with the other's key, any procedure answered with the other's
 * arguments, and any call that failed, is a failure. Against running nodes,
 * the status alone, each node's keys read first one call at a time.
 *
 * Each thread then makes a call that keeps a room of its own on the heap,
 * freed as the thread ends; under `make sancheck` LeakSanitizer reports one
 * that is not.
 *
 * BOUNDED FROM INSIDE: a fixed count of calls, an alarm of 120 s, and two
 * threads joined before it returns. */
#define _POSIX_C_SOURCE 200809L
#include "../rpc.h"
#include "../rpc_binary.h"
#include "../rpc_err.h"
#include "../vocabulary.h"
#include "../../node/rrpc_binary.h"
#include "../../wire/cmd.h"
#include "../../wire/status.h"
#include "../../wire/generated/members_local_build.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define ROUNDS 2000
#define ARGS_LEN 48u

/* A NODE IN PROCESS: its status answer framed once, its keys, and a room of
 * its own for what the procedure answerer writes. */
struct node {
	uint8_t key[32];
	uint8_t status[512];
	size_t status_len;
	uint8_t reply[2u * FZN_LOCAL_BINARY_MAX + 4u];
	size_t reply_len;
	uint8_t room[FZN_LOCAL_BINARY_MAX];
};

struct asker {
	fzn_rpc_t c;
	struct node *node;
	const char *socket;
	uint8_t key[32];
	uint8_t tag;
	int rounds, failed, other, procedure_failed, procedure_other;
	char why[sizeof(((fzn_rpc_t *)0)->error)];
};

/* A FEW MICROSECONDS, long enough for the other thread to write in between. */
static void linger(void)
{
	struct timespec t = { 0, 20000 };

	(void)nanosleep(&t, NULL);
}

static void framed(uint8_t *out, size_t *len, const uint8_t *msg, size_t n)
{
	out[*len] = (uint8_t)(n >> 8);
	out[*len + 1u] = (uint8_t)n;
	memcpy(out + *len + 2u, msg, n);
	*len += 2u + n;
}

static int node_make(struct node *n, uint8_t fill)
{
	uint8_t host[32], row[200], m[220], s[FZN_STATUS_LEN_MAX];
	uint32_t row_len = 0, len = 0;

	memset(n, 0, sizeof *n);
	memset(host, fill ^ 0x55, sizeof host);
	memset(n->key, fill, sizeof n->key);
	if (fzn_members_local_self_row_build(row, sizeof row, host, n->key, (const uint8_t *)"kitchen", 7u, 1u, 0u, 0u,
	                                     45524u, &row_len)
	            != SITU_OK
	    || fzn_members_local_message_build_self_row(m, sizeof m, (uint8_t)FZN_CMD_MEMBERS, row, row_len, &len)
	               != SITU_OK)
		return 0;
	framed(n->status, &n->status_len, m, len);
	framed(n->status, &n->status_len, s, fzn_status_write(s, sizeof s, FZN_STATUS_OK, NULL));
	return 1;
}

/* THE PROCEDURE `echo`: its arguments are its answer. */
static size_t echo_run(void *ctx, const uint8_t *host, const uint8_t *name, size_t name_len, const uint8_t *args,
                       size_t args_len, uint8_t *answer, size_t cap, fzn_status_t *status, const char **why)
{
	(void)ctx;
	(void)host;
	(void)why;
	if (name_len != 4u || memcmp(name, "echo", 4u) || args_len > cap) {
		*status = FZN_STATUS_UNSUPPORTED;
		return 0;
	}
	memcpy(answer, args, args_len);
	*status = FZN_STATUS_OK;
	return args_len;
}

static int put(void *ctx, const uint8_t *msg, size_t len)
{
	struct node *n = ctx;

	if (n->reply_len + 2u + len > sizeof n->reply)
		return 0;
	framed(n->reply, &n->reply_len, msg, len);
	return 1;
}

/* EACH NODE ANSWERS ITS OWN HANDLE: the request read after a pause, the
 * answer written into the client's room and left there a moment before the
 * client reads it. */
static int answer(void *ctx, const uint8_t *msg, size_t len, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
	struct node *n = ctx;

	linger();
	if (len >= 2u && msg[0] == FZN_CMD_MEMBERS) {
		if (n->status_len > reply_cap)
			return FZN_RPC_ERR_SEND_FAILED;
		memcpy(reply, n->status, n->status_len);
		*reply_len = n->status_len;
	} else if (len >= 2u && msg[0] == FZN_CMD_RRPC) {
		n->reply_len = 0;
		if (!fzn_node_rrpc_binary(msg, len, echo_run, n, n->room, sizeof n->room, put, n)
		    || n->reply_len > reply_cap)
			return FZN_RPC_ERR_SEND_FAILED;
		memcpy(reply, n->reply, n->reply_len);
		*reply_len = n->reply_len;
	} else {
		return FZN_RPC_ERR_SEND_FAILED; /* no other category here */
	}
	linger();
	return FZN_RPC_OK;
}

static void *ask(void *p)
{
	struct asker *a = p;
	fzn_rpc_status_resp_t *s = calloc(1, sizeof *s);
	uint8_t args[ARGS_LEN], got[ARGS_LEN + 16u];

	if (!s) {
		a->failed = a->rounds;
		return NULL;
	}
	for (int i = 0; i < a->rounds; i++) {
		size_t n = 0;

		if (fzn_rpc_status(&a->c, s) != FZN_RPC_OK) {
			a->failed++;
			(void)snprintf(a->why, sizeof a->why, "%s", a->c.error);
		} else if (memcmp(s->user_pubkey, a->key, 32)) {
			a->other++;
		}
		if (!a->node)
			continue;
		memset(args, a->tag, sizeof args);
		args[0] = (uint8_t)i;
		if (fzn_rpc_procedure(&a->c, "echo", args, sizeof args, got, sizeof got, &n) != FZN_RPC_OK) {
			a->procedure_failed++;
			(void)snprintf(a->why, sizeof a->why, "%s", a->c.error);
		} else if (n != sizeof args || memcmp(got, args, sizeof args)) {
			a->procedure_other++;
		}
	}
	/* A ROOM THE THREAD KEEPS ON THE HEAP, made by a call before it asks --
	 * here a pack's stickers, which this node does not answer -- and freed as
	 * the thread ends: `sancheck`'s LeakSanitizer says so where it is not. */
	if (a->node) {
		fzn_sticker_manifest_t m;

		if (fzn_rpc_sticker_manifest(&a->c, "pack", 4u, &m) == FZN_RPC_OK)
			a->procedure_other++; /* nothing here answers a pack */
		fzn_rpc_sticker_manifest_release(&m);
	}
	free(s);
	return NULL;
}

int main(int argc, char **argv)
{
	static struct node nodes[2];
	static struct asker askers[2];
	pthread_t t[2];
	int bad = 0, started = 0;

	alarm(120);
	if (argc != 1 && argc != 4) {
		fprintf(stderr, "usage: rpc_threads_test [SOCKET-A SOCKET-B ROUNDS]\n");
		return 2;
	}
	for (int i = 0; i < 2; i++) {
		struct asker *a = &askers[i];

		fzn_rpc_init(&a->c);
		a->tag = (uint8_t)(0xa0 + i);
		a->rounds = argc == 4 ? atoi(argv[3]) : ROUNDS;
		if (argc == 4) {
			fzn_rpc_status_resp_t *s = calloc(1, sizeof *s);

			a->socket = argv[1 + i];
			fzn_rpc_set_node_socket(&a->c, a->socket);
			/* EACH NODE'S KEY, asked one call at a time. */
			if (!s || fzn_rpc_status(&a->c, s) != FZN_RPC_OK) {
				fprintf(stderr, "  FAIL rpc_threads_test: no node at %s: %s\n", a->socket, a->c.error);
				free(s);
				return 1;
			}
			memcpy(a->key, s->user_pubkey, 32);
			free(s);
		} else {
			if (!node_make(&nodes[i], (uint8_t)(0x11 * (i + 1)))) {
				fprintf(stderr, "  FAIL rpc_threads_test: a node's answer could not be built\n");
				return 1;
			}
			a->node = &nodes[i];
			memcpy(a->key, nodes[i].key, 32);
			a->c.binary_answer = answer;
			a->c.binary_ctx = a->node;
		}
	}
	if (argc == 4 && !memcmp(askers[0].key, askers[1].key, 32)) {
		fprintf(stderr, "  FAIL rpc_threads_test: the two nodes are one user's, so a crossed answer reads right\n");
		return 1;
	}
	for (int i = 0; i < 2 && started == i; i++) {
		if (pthread_create(&t[i], NULL, ask, &askers[i]) == 0)
			started++;
	}
	for (int i = 0; i < started; i++)
		(void)pthread_join(t[i], NULL);
	if (started != 2) {
		fprintf(stderr, "  FAIL rpc_threads_test: a thread could not be started\n");
		return 1;
	}
	for (int i = 0; i < 2; i++) {
		const struct asker *a = &askers[i];

		if (a->failed || a->other || a->procedure_failed || a->procedure_other) {
			fprintf(stderr,
			        "  FAIL rpc_threads_test: thread %d of %d calls each: status %d failed, %d answered with "
			        "the other node's key; procedure %d failed, %d answered with the other's arguments (%s)\n",
			        i, a->rounds, a->failed, a->other, a->procedure_failed, a->procedure_other,
			        a->why[0] ? a->why : "-");
			bad = 1;
		}
	}
	if (bad)
		return 1;
	printf("local rpc_threads_test: all passed -- two threads, %d %s each at once, every answer its own node's\n",
	       askers[0].rounds, argc == 4 ? "status calls of a running node" : "status and procedure calls");
	return 0;
}
