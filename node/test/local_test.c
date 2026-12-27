/* The local access methods over a real socketpair: write a request, serve on
 * the node end, read the status. SAME_USER, LOCAL, a stranger's denial, an
 * unserved-but-authenticated denial, and an overlong request are all driven
 * over an actual AF_UNIX stream, with the peer credentials constructed since
 * a socketpair carries the test's own. */

#include "local.h"

#include "../../local/vocabulary.h"

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int checks;
static int failures;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		failures++;
		printf("  FAIL local_test.c: %s\n", what);
	}
}

static void mk_peer(fzn_peer_t *p, uint32_t uid, int in_group, uint32_t gid)
{
	memset(p, 0, sizeof(*p));
	p->pid = 1;
	p->uid = uid;
	p->primary_gid = uid;
	p->groups_known = 1;
	if (in_group) {
		p->groups[0] = gid;
		p->group_count = 1;
	}
}

static void wr(int fd, const char *buf, size_t len)
{
	size_t off = 0;

	while (off < len) {
		ssize_t n = write(fd, buf + off, len - off);

		if (n <= 0)
			return;
		off += (size_t)n;
	}
}

/* One request/response exchange over a socketpair. Fills `resp` with the
 * node's reply and returns the serve result. */
static fzn_node_serve_err_t exchange_with(const fzn_node_config_t *cfg,
                                     const fzn_peer_t *peer, const char *request,
                                     fzn_node_local_handler_t on_local, void *ctx,
                                     char *resp, size_t resp_cap)
{
	int sv[2];
	fzn_node_serve_err_t r;
	ssize_t n;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return FZN_NODE_SERVE_IO;
	wr(sv[0], request, strlen(request));
	wr(sv[0], "\n", 1);
	r = fzn_node_serve_local(cfg, sv[1], peer, on_local, ctx);
	n = read(sv[0], resp, resp_cap - 1);
	resp[n > 0 ? (size_t)n : 0] = '\0';
	close(sv[0]);
	close(sv[1]);
	return r;
}

/* AN EXCHANGE THAT MAY SUBSCRIBE, sec 609: `subscribed` handed on (NULL
 * serves as `fzn_node_serve_local` does), and the reply read. */
static fzn_node_serve_err_t exchange_kept(const fzn_node_config_t *cfg, const fzn_peer_t *peer,
                                          const char *request, fzn_node_local_handler_t on_local,
                                          void *ctx, char *resp, size_t resp_cap,
                                          int *subscribed)
{
	int sv[2];
	fzn_node_serve_err_t r;
	ssize_t n;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return FZN_NODE_SERVE_IO;
	wr(sv[0], request, strlen(request));
	wr(sv[0], "\n", 1);
	r = fzn_node_serve_local_kept(cfg, sv[1], peer, on_local, ctx, subscribed);
	n = read(sv[0], resp, resp_cap - 1);
	resp[n > 0 ? (size_t)n : 0] = '\0';
	close(sv[0]);
	close(sv[1]);
	return r;
}

/* The same exchange with no handler -- the node answering for itself, which
 * is what every case written before the seam existed drives. */
static fzn_node_serve_err_t exchange(const fzn_node_config_t *cfg,
                                     const fzn_peer_t *peer, const char *request,
                                     char *resp, size_t resp_cap)
{
	return exchange_with(cfg, peer, request, NULL, NULL, resp, resp_cap);
}

static fzn_node_config_t base_config(void)
{
	fzn_node_config_t cfg;

	memset(&cfg, 0, sizeof(cfg));
	cfg.uid = 1000;
	cfg.has_service_gid = 1;
	cfg.service_gid = 44;
	cfg.local_origins = FZN_ORIGIN_BIT(FZN_ORIGIN_SAME_USER) |
	                    FZN_ORIGIN_BIT(FZN_ORIGIN_LOCAL);
	cfg.serves_remote = 1;
	return cfg;
}


/* WHAT A HANDLER SAW, so the test can assert on bytes the node passed rather
 * than on the node having called something. */
struct seen {
	int calls;
	size_t len;
	char bytes[64];
	size_t claim;	/* what `reply` should claim to have written */
	const char *say;	/* what it writes, or NULL to write nothing */
	fzn_verb_t parsed;
	size_t arg_len;
};

static size_t record(void *ctx, fzn_authz_verdict_t verdict, fzn_origin_t origin,
                     const fzn_peer_t *peer, const fzn_request_t *request,
                     char *reply, size_t reply_cap)
{
	struct seen *s = (struct seen *)ctx;

	(void)verdict;
	(void)origin;
	(void)peer;
	s->calls++;
	s->len = request ? request->verb_len : 0u;
	s->parsed = request ? request->parsed : FZN_VERB_NONE;
	s->arg_len = request ? request->arg_len : 0u;
	if (request && request->verb && request->verb_len < sizeof(s->bytes)) {
		memcpy(s->bytes, request->verb, request->verb_len);
		s->bytes[request->verb_len] = '\0';
	}
	if (!s->say)
		return s->claim;	/* 0 for "node, answer for yourself" */
	if (strlen(s->say) <= reply_cap)
		memcpy(reply, s->say, strlen(s->say));
	return s->claim ? s->claim : strlen(s->say);
}

/* A CONSUMER'S VOCABULARY, which is the whole point of the seam: the node
 * hands over bytes, and the table that says which group may ask for what
 * lives out here. `local/vocabulary.h` is raidcfgd's requirement and until
 * the seam existed nothing on the local path could reach it. */
static size_t bounded(void *ctx, fzn_authz_verdict_t verdict, fzn_origin_t origin,
                      const fzn_peer_t *peer, const fzn_request_t *request,
                      char *reply, size_t reply_cap)
{
	/* The rule is built from fuzznet's own verb rather than from bytes
	 * spelled out here, which is what sec 361 added and what stops three
	 * consumers spelling `status` three ways. */
	const fzn_verb_rule_t rules[] = {
		{ 0u, NULL, 0u },
	};
	fzn_verb_rule_t table[1];
	const char *out;

	(void)verdict;
	(void)origin;
	(void)ctx;
	(void)rules;
	table[0] = fzn_verb_rule(44u, FZN_VERB_STATUS);
	out = (fzn_vocabulary_admit(peer, request->verb, request->verb_len, table, 1)
	       == FZN_PEER_MEMBER) ? "ok\n" : "refused\n";
	if (strlen(out) > reply_cap)
		return 0;
	memcpy(reply, out, strlen(out));
	return strlen(out);
}

/* A CLIENT GONE BEFORE ITS ANSWER: the request is read, the reply written
 * to nobody, and the serve returns IO rather than the process ending on
 * SIGPIPE -- which, left at its default here, would end this test too. */
static fzn_node_serve_err_t gone_before_the_answer(const fzn_node_config_t *cfg,
                                                   const fzn_peer_t *peer)
{
	int sv[2];
	fzn_node_serve_err_t r;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return FZN_NODE_SERVE_OK;
	wr(sv[0], "hello\n", 6u);
	close(sv[0]);
	r = fzn_node_serve_local(cfg, sv[1], peer, NULL, NULL);
	close(sv[1]);
	return r;
}

/* AN EXCHANGE WHOSE DENIED CALLERS ARE JUDGED, sec 852. */
static fzn_node_serve_err_t exchange_judged(const fzn_node_config_t *cfg, const fzn_peer_t *peer,
                                            const char *request, struct seen *mine,
                                            struct seen *judge, char *resp, size_t resp_cap)
{
	int sv[2];
	fzn_node_serve_err_t r;
	ssize_t n;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return FZN_NODE_SERVE_IO;
	wr(sv[0], request, strlen(request));
	wr(sv[0], "\n", 1);
	r = fzn_node_serve_local_judged(cfg, sv[1], peer, record, mine, NULL, record, judge);
	n = read(sv[0], resp, resp_cap - 1);
	resp[n > 0 ? (size_t)n : 0] = '\0';
	close(sv[0]);
	close(sv[1]);
	return r;
}

/* HELD, sec 899: another user `hears` lets is subscribed as held, whatever the
 * policy says of it; one it does not is refused; and this node's own user holds
 * a whole subscription, never asking. */
static int hears_said, hears_asked;

static int hears_stub(void *ctx, const fzn_peer_t *peer)
{
	(void)ctx;
	(void)peer;
	hears_asked++;
	return hears_said;
}

static void held_exchange(const fzn_node_config_t *cfg, const fzn_peer_t *p, const char *line,
                          int *subscribed, int *held, char *resp, size_t cap)
{
	int sv[2];
	ssize_t n;

	*subscribed = *held = 0;
	resp[0] = '\0';
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return;
	wr(sv[0], line, strlen(line));
	wr(sv[0], "\n", 1);
	(void)fzn_node_serve_local_held(cfg, sv[1], p, record, NULL, subscribed, NULL, NULL,
	                                hears_stub, NULL, held);
	n = read(sv[0], resp, cap - 1u);
	resp[n > 0 ? (size_t)n : 0] = '\0';
	close(sv[0]);
	close(sv[1]);
}

static void test_a_caller_held(void)
{
	fzn_node_config_t cfg = base_config();
	fzn_peer_t stranger, own;
	int subscribed, held;
	char resp[128];

	mk_peer(&stranger, 2000, 0, 0);
	mk_peer(&own, cfg.uid, 0, 0);
	hears_said = 1;
	held_exchange(&cfg, &stranger, "get events", &subscribed, &held, resp, sizeof(resp));
	ok(subscribed && held && strcmp(resp, "ok events\n") == 0,
	   "a caller that hears lets was not held");
	hears_said = 0;
	held_exchange(&cfg, &stranger, "get events", &subscribed, &held, resp, sizeof(resp));
	ok(!subscribed && !held && strncmp(resp, "denied", 6) == 0,
	   "a caller that hears does not let was subscribed");
	hears_said = 1;
	held_exchange(&cfg, &stranger, "get status", &subscribed, &held, resp, sizeof(resp));
	ok(!subscribed && !held, "another verb subscribed");
	hears_asked = 0;
	held_exchange(&cfg, &own, "get events", &subscribed, &held, resp, sizeof(resp));
	ok(subscribed && !held && hears_asked == 0, "this node's own user was held, or asked about");
}

/* A DENIED CALLER JUDGED, sec 852 -- in fuzznetd by the node's own user's
 * grants (`node/permit.h`): another user, of no
 * group this node serves, reaches the judge alone -- never the node's own
 * handler -- and the judge's answer is the reply; no answer, or one that is
 * no reply, leaves the denial; the node's own user never reaches the
 * judge. */
static void test_a_denied_caller_judged(void)
{
	fzn_node_config_t cfg = base_config();
	fzn_peer_t p;
	struct seen mine, judge;
	char resp[256];

	mk_peer(&p, 2000, 0, 0);
	memset(&mine, 0, sizeof(mine));
	memset(&judge, 0, sizeof(judge));
	judge.say = "ok judged\n";
	(void)exchange_judged(&cfg, &p, "get status", &mine, &judge, resp, sizeof(resp));
	ok(strcmp(resp, "ok judged\n") == 0 && judge.calls == 1 && mine.calls == 0,
	   "a denied caller was not answered by its judge alone");
	memset(&judge, 0, sizeof(judge));
	(void)exchange_judged(&cfg, &p, "get status", &mine, &judge, resp, sizeof(resp));
	ok(judge.calls == 1 && strncmp(resp, "denied", 6) == 0 && mine.calls == 0,
	   "a judge that answered nothing did not leave the denial");
	memset(&judge, 0, sizeof(judge));
	judge.say = "garbled words\n";
	(void)exchange_judged(&cfg, &p, "get status", &mine, &judge, resp, sizeof(resp));
	ok(strncmp(resp, "denied", 6) == 0, "a judge's answer that is no reply was sent");
	mk_peer(&p, 1000, 0, 0);
	memset(&judge, 0, sizeof(judge));
	judge.say = "ok judged\n";
	mine.say = "ok mine\n";
	(void)exchange_judged(&cfg, &p, "get status", &mine, &judge, resp, sizeof(resp));
	ok(strcmp(resp, "ok mine\n") == 0 && judge.calls == 0,
	   "the node's own user reached the judge of denied callers");
}

/* A LINE TAKEN TO BE ANSWERED LATER, sec 2020: the handler sets the flag it
 * was given; nothing is written, and the connection is the handler's still. */
static int *taking;

static size_t takes(void *ctx, fzn_authz_verdict_t verdict, fzn_origin_t origin, const fzn_peer_t *peer,
                    const fzn_request_t *request, char *reply, size_t reply_cap)
{
	(void)ctx;
	(void)verdict;
	(void)origin;
	(void)peer;
	if (request->verb_len == 4u && memcmp(request->verb, "take", 4u) == 0)
		*taking = 1;
	return (size_t)snprintf(reply, reply_cap, "ok now\n");
}

static void test_a_line_taken(void)
{
	fzn_node_config_t cfg = base_config();
	fzn_peer_t p;
	char resp[64];
	int sv[2], taken = 0;
	ssize_t n;

	mk_peer(&p, 1000, 0, 0);
	taking = &taken;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		ok(0, "no socketpair for a line taken");
		return;
	}
	wr(sv[0], "take it\n", 8u);
	ok(fzn_node_serve_local_taken(&cfg, sv[1], &p, takes, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &taken)
	           == FZN_NODE_SERVE_OK && taken == 1,
	   "a line taken was not served as taken");
	n = recv(sv[0], resp, sizeof(resp), MSG_DONTWAIT);
	ok(n < 0, "a line taken was answered at once");
	wr(sv[1], "ok later\n", 9u);
	n = read(sv[0], resp, sizeof(resp) - 1u);
	resp[n > 0 ? (size_t)n : 0] = '\0';
	ok(strcmp(resp, "ok later\n") == 0, "a line taken was not the handler's to answer later");
	close(sv[0]);
	close(sv[1]);
	/* AND FROM A CALLER DENIED BUT FOR ITS JUDGE, sec 2128, who was told `ok now` at once. */
	taken = 0;
	mk_peer(&p, 4242, 0, 0);
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return;
	wr(sv[0], "take it\n", 8u);
	ok(fzn_node_serve_local_taken(&cfg, sv[1], &p, NULL, NULL, NULL, takes, NULL, NULL, NULL, NULL, &taken)
	           == FZN_NODE_SERVE_OK && taken == 1,
	   "a judged caller's line taken was not served as taken");
	ok(recv(sv[0], resp, sizeof(resp), MSG_DONTWAIT) < 0, "a judged caller's line taken was answered at once");
	close(sv[0]);
	close(sv[1]);
	mk_peer(&p, 1000, 0, 0);
	/* ONE NOT TAKEN is answered as ever. */
	taken = 0;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return;
	wr(sv[0], "status\n", 7u);
	ok(fzn_node_serve_local_taken(&cfg, sv[1], &p, takes, NULL, NULL, NULL, NULL, NULL, NULL, NULL, &taken)
	           == FZN_NODE_SERVE_OK && taken == 0,
	   "a line not taken was taken");
	n = read(sv[0], resp, sizeof(resp) - 1u);
	resp[n > 0 ? (size_t)n : 0] = '\0';
	ok(strcmp(resp, "ok now\n") == 0, "a line not taken was not answered");
	close(sv[0]);
	close(sv[1]);
}

int main(void)
{
	fzn_node_config_t cfg = base_config();
	fzn_node_config_t c2;
	fzn_peer_t p;
	char resp[256];
	char big[700];
	size_t n;
	struct seen seen;

	/* SAME_USER, over a real stream. */
	mk_peer(&p, 1000, 0, 0);
	ok(exchange(&cfg, &p, "hello", resp, sizeof(resp)) == FZN_NODE_SERVE_OK,
	   "the node's own user is served");
	ok(strstr(resp, "served") && strstr(resp, "origin 1"),
	   "the reply names SAME_USER");

	ok(gone_before_the_answer(&cfg, &p) == FZN_NODE_SERVE_IO,
	   "a client gone before its answer is an IO error, and the process goes on");

	/* LOCAL, a service-group member. */
	mk_peer(&p, 2000, 1, 44);
	ok(exchange(&cfg, &p, "hello", resp, sizeof(resp)) == FZN_NODE_SERVE_OK,
	   "a group member is served");
	ok(strstr(resp, "origin 2") != NULL, "the reply names LOCAL");

	/* A stranger is denied over the wire. */
	mk_peer(&p, 2000, 0, 0);
	ok(exchange(&cfg, &p, "hello", resp, sizeof(resp)) == FZN_NODE_SERVE_DENIED,
	   "a stranger is denied");
	ok(strstr(resp, "denied") != NULL, "the denial says so");

	/* Authenticated but not served: a group member of a node that serves
	 * only SAME_USER. */
	c2 = cfg;
	c2.local_origins = FZN_ORIGIN_BIT(FZN_ORIGIN_SAME_USER);
	mk_peer(&p, 2000, 1, 44);
	ok(exchange(&c2, &p, "hello", resp, sizeof(resp)) == FZN_NODE_SERVE_DENIED,
	   "an unserved LOCAL is denied though authenticated");

	/* An overlong request is refused, not grown. */
	memset(big, 'x', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';
	mk_peer(&p, 1000, 0, 0);
	ok(exchange(&cfg, &p, big, resp, sizeof(resp)) == FZN_NODE_SERVE_DENIED,
	   "an overlong request is refused");
	/* AND SAID AS MALFORMED, with the bound, sec 772: it was `denied`,
	 * which reads as a refusal of permission. */
	ok(strncmp(resp, "malformed a request is at most 512 bytes", 40) == 0,
	   "an overlong request is answered malformed, with the bound");

	/* The pure status line, both answers. */
	n = fzn_node_status_line(FZN_AUTHZ_GRANTED_UNGUARDED, FZN_ORIGIN_SAME_USER,
	                         resp, sizeof(resp));
	ok(n > 0 && strstr(resp, "served") != NULL, "a grant renders a served line");
	n = fzn_node_status_line(FZN_AUTHZ_DENIED, FZN_ORIGIN_LOCAL, resp,
	                         sizeof(resp));
	ok(n > 0 && strstr(resp, "denied") != NULL && strstr(resp, "origin") == NULL,
	   "a denial names no origin");

	/* THE SEAM. The node reads the line and hands it on; until it did,
	 * local.c carried a literal `(void)line;` and the one access method
	 * whose peer the kernel had named was the one with nowhere to put a
	 * verb. */
	mk_peer(&p, 1000, 0, 0);
	memset(&seen, 0, sizeof(seen));
	ok(exchange_with(&cfg, &p, "status", record, &seen, resp, sizeof(resp))
	       == FZN_NODE_SERVE_OK, "a served caller with a handler is still served");
	ok(seen.calls == 1, "the handler was not called once");
	ok(seen.len == 6u && strcmp(seen.bytes, "status") == 0,
	   "the handler did not get the request bytes -- the node is reading or "
	   "trimming a line it is only meant to pass on");
	ok(strstr(resp, "served") != NULL,
	   "a handler that wrote nothing did not fall back to the status line");

	/* A handler's reply is what reaches the wire. */
	memset(&seen, 0, sizeof(seen));
	seen.say = "pong\n";
	ok(exchange_with(&cfg, &p, "ping", record, &seen, resp, sizeof(resp))
	       == FZN_NODE_SERVE_OK, "a handler-answered caller is served");
	ok(strcmp(resp, "pong\n") == 0 && strstr(resp, "served") == NULL,
	   "the node sent its own status line over the handler's reply");

	/* A handler claiming more than it was given wrote nothing sendable.
	 * Truncating would send a DIFFERENT reply, which is the failure
	 * `fzn_node_status_line` and the verb bound both already refuse. */
	memset(&seen, 0, sizeof(seen));
	seen.say = "pong\n";
	seen.claim = FZN_NODE_LOCAL_REPLY_MAX + 1u;
	ok(exchange_with(&cfg, &p, "ping", record, &seen, resp, sizeof(resp))
	       == FZN_NODE_SERVE_OK, "an over-claiming handler broke the exchange");
	ok(strstr(resp, "served") != NULL && strstr(resp, "pong") == NULL,
	   "a reply claiming more than the cap was sent anyway");

	/* NOT ON A DENIAL, which is where this seam differs from on_remote.
	 * A handler that is never called cannot widen a refusal. */
	mk_peer(&p, 2000, 0, 0);
	memset(&seen, 0, sizeof(seen));
	seen.say = "let-me-in\n";
	ok(exchange_with(&cfg, &p, "status", record, &seen, resp, sizeof(resp))
	       == FZN_NODE_SERVE_DENIED, "a stranger with a handler is still denied");
	ok(seen.calls == 0,
	   "the handler ran for a denied caller, so a seam can answer someone "
	   "the node just refused");
	ok(strcmp(resp, "denied\n") == 0,
	   "a denied caller got something other than the denial");

	/* THE REQUIREMENT THE SEAM EXISTS FOR, end to end: a group member may
	 * ask for the verb its group names and not for another. raidcfgd's
	 * rule -- a gid check that gates a connection is not enough. */
	mk_peer(&p, 2000, 1, 44);
	ok(exchange_with(&cfg, &p, "status", bounded, NULL, resp, sizeof(resp))
	       == FZN_NODE_SERVE_OK, "the bounded exchange did not complete");
	ok(strcmp(resp, "ok\n") == 0,
	   "a group member was refused the verb its group names");
	ok(exchange_with(&cfg, &p, "destroy", bounded, NULL, resp, sizeof(resp))
	       == FZN_NODE_SERVE_OK, "the bounded exchange did not complete");
	ok(strcmp(resp, "refused\n") == 0,
	   "a group member was admitted a verb no rule names, so the group "
	   "boundary is a root boundary wearing a different name");

	/* THE NODE'S OWN LINES READ AS REPLIES, which is the property that
	 * makes sec 365 worth anything: the daemon composes with the reply
	 * vocabulary and a client reads with it, so neither is matching
	 * substrings the other happens to emit. */
	{
		const uint8_t *detail = NULL;
		size_t detail_len = 0;
		size_t ln;

		mk_peer(&p, 1000, 0, 0);
		ok(exchange(&cfg, &p, "status", resp, sizeof(resp))
		       == FZN_NODE_SERVE_OK, "the served exchange did not complete");
		ln = strlen(resp);
		ok(ln > 0 && resp[ln - 1u] == '\n', "the reply has no terminator");
		ok(fzn_reply_of((const uint8_t *)resp, ln - 1u, &detail, &detail_len)
		       == FZN_REPLY_OK,
		   "a served caller's line does not read as FZN_REPLY_OK, so the node "
		   "and the client disagree about the wire");
		ok(detail_len > 0 && detail != NULL,
		   "the grant carries no detail, so `ok` says nothing about what was "
		   "served");

		mk_peer(&p, 2000, 0, 0);
		ok(exchange(&cfg, &p, "status", resp, sizeof(resp))
		       == FZN_NODE_SERVE_DENIED, "the denied exchange did not complete");
		ln = strlen(resp);
		ok(fzn_reply_of((const uint8_t *)resp, ln - 1u, &detail, &detail_len)
		       == FZN_REPLY_DENIED,
		   "a denial does not read as FZN_REPLY_DENIED");
		ok(detail == NULL && detail_len == 0u,
		   "a denial carries a detail, so it says more about the caller than "
		   "the refusal does");

		/* AND IT IS STILL THE OLD LINE. sec 365 added a leading token and
		 * changed nothing after it, so anything that matched the previous
		 * wording still matches -- which is what made the change safe to
		 * make while a consumer was mid-integration. */
		ok(strstr(resp, "denied") != NULL, "the denial stopped saying denied");
	}

	/* A SUBSCRIPTION, sec 609: the node's own user's `get events` is the
	 * node's to answer, and the handler never sees it. */
	{
		int sub = 9;

		memset(&seen, 0, sizeof(seen));
		seen.say = "handled\n";
		mk_peer(&p, 1000, 0, 0);
		ok(exchange_kept(&cfg, &p, "get events", record, &seen, resp, sizeof(resp), &sub)
		           == FZN_NODE_SERVE_OK
		           && sub == 1 && strcmp(resp, "ok events\n") == 0 && seen.calls == 0,
		   "the node's own user's `get events` was not a subscription the node answered");
		/* NO ROOM, or a consumer that takes none: the handler's, as any. */
		ok(exchange_kept(&cfg, &p, "get events", record, &seen, resp, sizeof(resp), NULL)
		           == FZN_NODE_SERVE_OK
		           && seen.calls == 1 && strcmp(resp, "handled\n") == 0,
		   "with nowhere to keep it, `get events` did not reach the handler");
		/* ONLY ITS OWN USER: a service-group member's is the handler's. */
		sub = 9;
		mk_peer(&p, 2000, 1, 44);
		ok(exchange_kept(&cfg, &p, "get events", record, &seen, resp, sizeof(resp), &sub)
		           == FZN_NODE_SERVE_OK
		           && sub == 0 && seen.calls == 2,
		   "a service-group member subscribed, though events tell what changed");
		/* A STRANGER: denied, and not subscribed. */
		sub = 9;
		mk_peer(&p, 2000, 0, 0);
		ok(exchange_kept(&cfg, &p, "get events", record, &seen, resp, sizeof(resp), &sub)
		           == FZN_NODE_SERVE_DENIED
		           && sub == 0 && seen.calls == 2,
		   "a stranger subscribed, or reached the handler");
		/* ONLY `get events` ITSELF. */
		sub = 9;
		mk_peer(&p, 1000, 0, 0);
		ok(exchange_kept(&cfg, &p, "get eventsx", record, &seen, resp, sizeof(resp), &sub)
		           == FZN_NODE_SERVE_OK
		           && sub == 0 && seen.calls == 3
		           && exchange_kept(&cfg, &p, "list events", record, &seen, resp, sizeof(resp),
		                            &sub)
		                      == FZN_NODE_SERVE_OK
		           && sub == 0 && seen.calls == 4,
		   "a request that is not `get events` subscribed");
	}

	test_a_denied_caller_judged();
	test_a_caller_held();
	test_a_line_taken();
	printf("local_test: %d checks, %d failure(s)\n", checks, failures);
	return failures ? 1 : 0;
}
